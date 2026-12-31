/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs_ut.c                                                                                    */
/* Provides unit test for the NOR flash file system.                                             */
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
#include <stdlib.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfcrc32.h"
#include "ssffs.h"
#if SSF_FS_ENABLE_ENCRYPTION == 1
#include "ssfaescmac.h"
#endif
#if SSF_FS_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#endif

#if SSF_CONFIG_FS_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Outcome contract (C01): every call with an outcome is checked against its doc Returns row     */
/* --------------------------------------------------------------------------------------------- */
#define FSC_WRAP_FS
#include "fs_contract.h"

static void FSContractFail(const char *call, bool result, int outcome)
{
    printf("%s returned %s with outcome %d, not in its doc row\n", call,
           result ? "true" : "false", outcome);
    SSF_ASSERT(false);
}

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_SECTORS (8u)

/* Options the fixed-geometry tests were written for (D102); each runs only where its own hold.  */
/* The model test (_SSFFSUTModel) runs at any options.                                           */
#define SSF_FS_UT_SECTOR_4K (SSF_FS_SECTOR_SIZE == 4096u)
#define SSF_FS_UT_SECTORS_12 (SSF_FS_MAX_SECTORS >= 12u)
#define SSF_FS_UT_FILES_32 (SSF_FS_MAX_FILES >= 32u)
#define SSF_FS_UT_FILE_12K (SSF_FS_MAX_FILE_SIZE >= 12288u)
#define SSF_FS_UT_MIN_EXT_256 (SSF_FS_MIN_EXTENT == 256u)
#define SSF_FS_UT_WORK_64 (SSF_FS_WORK_BUF_SIZE <= 64u)
/* The cut sweeps cut at every op, or below an 8-byte work buffer, where nearly every byte is an */
/* op, at every 31st and the last                                                                */
#define SSF_FS_UT_CUT_STEP ((SSF_FS_WORK_BUF_SIZE >= 8u) ? 1u : 31u)
/* The excluded-tombstone tests wait for reclaim to pick a sector holding an unchanging file,    */
/* which only some write sizes force (wear leveling is dynamic): the program units they were     */
/* checked at                                                                                    */
#define SSF_FS_UT_PU_CHECKED ((SSF_FS_PROGRAM_UNIT <= 4u) || (SSF_FS_PROGRAM_UNIT == 16u))
/* A file that nearly fills a sector of its own and leaves the room for a deletion record and its */
/* copy (and a tag), so that it can be written at any SSF_FS_MIN_EXTENT (C9-05)                   */
#define SSF_FS_UT_WHOLE_LEN (SSF_FS_EXTENT_MAX_LEN - (2u * SSF_FS_SLOT_REGION) - \
                             SSF_FS_ROUND_UP_PU(16u))
/* Runaway bound on a cut or fail-at sweep; small work buffers take many ops per write */
#define SSF_FS_UT_MAX_OPS (100000ul)
#define SSF_FS_UT_NO_CUT (0xfffffffful)       /* A cut op index never reached: disarms */
/* A sector keeps room for the file's slot and a deletion record with its copy: at 512 bytes and */
/* program unit 16 that leaves 64 bytes and a tag, which matters where one sector holds data     */
#define SSF_FS_UT_SMALL_ROOM (((SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION) - \
                               (3u * SSF_FS_SLOT_REGION)) - SSF_FS_TAG_SIZE)
#define SSF_FS_UT_SMALL_MAX (((SSF_FS_MAX_SECTORS < 3u) && (SSF_FS_UT_SMALL_ROOM < 100u)) ? \
                             SSF_FS_UT_SMALL_ROOM : 100u)
#define SSF_FS_UT_SMALL ((SSF_FS_MAX_FILE_SIZE < SSF_FS_UT_SMALL_MAX) ? SSF_FS_MAX_FILE_SIZE : \
                         SSF_FS_UT_SMALL_MAX)
/* A small volume for tests that run at any options: 3 sectors, or 6 of those too small for a    */
/* few records each, or fewer if the build caps them                                             */
#define SSF_FS_UT_FEW_WANTED ((SSF_FS_SECTOR_SIZE < 1024u) ? 6u : 3u)
#define SSF_FS_UT_FEW_SECTORS ((SSF_FS_MAX_SECTORS < SSF_FS_UT_FEW_WANTED) ? \
                               SSF_FS_MAX_SECTORS : SSF_FS_UT_FEW_WANTED)
/* Two sectors under 1 KB have no room for a second version of a small file (_ROOMY is 0). For    */
/* _STD the largest file also has to leave room for others in an 8-sector volume */
#define SSF_FS_UT_ROOMY ((SSF_FS_MAX_SECTORS >= 3u) || (SSF_FS_SECTOR_SIZE >= 1024u))
#define SSF_FS_UT_STD (SSF_FS_UT_SECTOR_4K && SSF_FS_UT_SECTORS_12 && SSF_FS_UT_FILES_32 && \
                       SSF_FS_UT_FILE_12K && (SSF_FS_MAX_FILE_SIZE <= 16384u))
/* Bytes of a sector for slots and data */
#define SSF_FS_UT_CAP (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION)
/* Does a full index of files of len bytes fit in the given sectors of this geometry? The tests  */
/* that fill the index return at once when it does not (C9-05)                                   */
#define SSF_FS_UT_INDEX_FITS(sectors, len) \
    (((uint32_t)SSF_FS_MAX_FILES * (SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU((uint32_t)(len)))) <= \
     ((uint32_t)(sectors) * SSF_FS_UT_CAP))
/* Tests whose sizes follow the sector size, down to 512 bytes at a program unit that leaves a   */
/* sector room for a few records (C5-06)                                                         */
#define SSF_FS_UT_SCALED (SSF_FS_UT_SECTORS_12 && SSF_FS_UT_FILES_32 && \
                          (SSF_FS_MAX_FILE_SIZE >= (3u * SSF_FS_SECTOR_SIZE)) && \
                          (SSF_FS_SECTOR_SIZE <= 4096u) && \
                          ((SSF_FS_SECTOR_SIZE >= 1024u) || (SSF_FS_PROGRAM_UNIT == 1u)))

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t _ssfFSUTKey[SSF_FS_KEY_SIZE] = { 0x01u };
static const uint8_t _ssfFSUTKey2[SSF_FS_KEY_SIZE] = { 0x02u };
static const uint8_t *_ssfFSUTKeyOpt;  /* Key the helpers format and mount with, or NULL */
static uint8_t _ssfFSUTSalt[SSF_FS_SALT_SIZE] = { 0x51u, 0x52u, 0x53u };   /* Keyed Formats' */

/* Pinned on-flash encryption (D91, D92, USE-08), from an independent HKDF / AES-SIV: the key  */
/* check value of _ssfFSUTKey under the default _ssfFSUTSalt and the stored bytes (tag,          */
/* ciphertext) of "e02", 15 pattern bytes seed 2                                                 */
static const uint8_t _ssfFSUTKCVImage[SSF_FS_KCV_SIZE] =
{
    0x72u, 0x81u, 0x64u, 0x59u, 0xa0u, 0x4au, 0x98u, 0xc3u
};
static const uint8_t _ssfFSUTE02Image[SSF_FS_TAG_SIZE + 15u] =
{
    0x3eu, 0x12u, 0x7eu, 0x89u, 0x15u, 0xd1u, 0x16u, 0xa2u, 0x38u, 0xe7u, 0x8bu, 0x3du,
    0x75u, 0x38u, 0x3cu, 0x98u, 0x59u, 0x4bu, 0x69u, 0x62u, 0x90u, 0xfdu, 0xf1u, 0x6du,
    0x0au, 0x6au, 0xe9u, 0x20u, 0x63u, 0x59u, 0xe9u
};
/* Record tags (FS-30) from an independent HKDF / AES-CMAC under the same key and salt: the       */
/* header of sector 2 of a new 8-sector volume (program unit 16, 4 KB sectors, 12 KB files), and */
/* the deletion record of "p", sequence 2, in slot 1 of sector 0                                 */
static const uint8_t _ssfFSUTHeaderTag[SSF_FS_TAG_SIZE] =
{
    0x52u, 0x23u, 0x66u, 0x01u, 0xfau, 0xcfu, 0xf6u, 0x59u,
    0x1eu, 0x36u, 0x3cu, 0xa3u, 0x66u, 0x12u, 0x33u, 0x4bu
};
static const uint8_t _ssfFSUTTombTag[SSF_FS_TAG_SIZE] =
{
    0x64u, 0xc3u, 0xd5u, 0x1du, 0x75u, 0xaeu, 0xcbu, 0x1eu,
    0xf0u, 0x13u, 0xd5u, 0x6cu, 0x0eu, 0x3eu, 0xd4u, 0xc2u
};
#define SSF_FS_UT_KEY_LEN(k) (((k) != NULL) ? SSF_FS_KEY_SIZE : 0u)
#define SSF_FS_UT_SALT(k) (((k) != NULL) ? _ssfFSUTSalt : NULL)

/* Pinned encodings (D73, D74) of the records built by _SSFFSUTKnownHeader/_SSFFSUTKnownSlot */
static const uint8_t _ssfFSUTHeaderImage[SSF_FS_HEADER_SIZE] =
{
    0x53u, 0x46u, 0x53u, 0x53u, 0x01u, 0x00u, 0x10u, 0x0fu, 0x00u, 0x10u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x02u, 0x00u, 0x04u, 0x03u, 0x02u, 0x01u, 0x0du, 0x0cu, 0x0bu, 0x0au,
    0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u, 0x18u, 0x34u, 0x33u, 0x32u, 0x31u,
    0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u, 0x48u, 0x49u, 0x4au, 0x4bu, 0x4cu,
    0x4du, 0x4eu, 0x4fu, 0x50u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x32u, 0xcbu, 0x93u, 0x4cu
};
static const uint8_t _ssfFSUTSlotImage[] =
{
    0x5au, 0x00u, 0x01u, 0x03u, 0x08u, 0x07u, 0x06u, 0x05u, 0x04u, 0x03u, 0x02u, 0x01u,
    0x00u, 0x0fu, 0x00u, 0x01u, 0xddu, 0xccu, 0xbbu, 0xaau, 0x04u, 0x03u, 0x02u, 0x01u,
    0x63u, 0x66u, 0x67u, 0x2eu, 0x62u, 0x69u, 0x6eu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x8fu, 0x64u, 0x70u, 0xd1u
};

#if SSF_FS_ENABLE_STORAGE_SIM == 1
static SSFFSSim_t _ssfFSUTSim;
static bool _ssfFSUTSimUp;
static uint8_t _ssfFSUTMem[SSF_FS_UT_SECTORS * SSF_FS_SECTOR_SIZE];
static uint8_t _ssfFSUTSnap[SSF_FS_UT_SECTORS * SSF_FS_SECTOR_SIZE];
static uint16_t _ssfFSUTSlotNext[SSF_FS_UT_SECTORS];  /* Image builder: next slot index */
static uint32_t _ssfFSUTBottom[SSF_FS_UT_SECTORS];    /* Image builder: lowest data offset */
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Sets hdr to the record pinned by _ssfFSUTHeaderImage.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTKnownHeader(SSFFSHeader_t *hdr)
{
    uint8_t i;

    memset(hdr, 0, sizeof(SSFFSHeader_t));
    hdr->version = 1;
    hdr->programUnit = 16;
    hdr->nameMaxLen = 15;
    hdr->sectorSize = 4096;
    hdr->sectorCount = 4;
    hdr->sectorIndex = 2;
    hdr->generation = 0x01020304ul;
    hdr->eraseCount = 0x0a0b0c0dul;
    for (i = 0; i < SSF_FS_KCV_SIZE; i++) hdr->kcv[i] = (uint8_t)(0x11u + i);
    hdr->maxFileSize = 0x31323334ul;
    for (i = 0; i < SSF_FS_SALT_SIZE; i++) hdr->salt[i] = (uint8_t)(0x41u + i);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets slot to the record pinned by _ssfFSUTSlotImage.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTKnownSlot(SSFFSSlot_t *slot)
{
    memset(slot, 0, sizeof(SSFFSSlot_t));
    slot->extIndex = 1;
    slot->extCount = 3;
    slot->sequence = 0x0102030405060708ull;
    slot->offset = 0x0f00u;
    slot->length = 0x0100u;
    slot->extCRC = 0xaabbccddul;
    slot->fileCRC = 0x01020304ul;
    memcpy(slot->name, "cfg.bin", 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Rewrites the trailing CRC-32 of a len byte record after a deliberate field change.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFixCRC(uint8_t *buf, size_t len)
{
    SSF_PUTU32LE(&buf[len - 4u], SSFCRC32(buf, (uint32_t)(len - 4u), SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at buf all equal val.                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTAllEqual(const uint8_t *buf, size_t len, uint8_t val)
{
    size_t i;

    for (i = 0; i < len; i++) { if (buf[i] != val) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests sector header encode and decode.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTHeaderCodec(void)
{
    SSFFSHeader_t hdr;
    SSFFSHeader_t out;
    uint8_t buf[SSF_FS_HEADER_PROG_SIZE];
    uint8_t mod[SSF_FS_HEADER_PROG_SIZE];
    size_t i;

    /* Exact image, zero padding, round trip */
    _SSFFSUTKnownHeader(&hdr);
    memset(buf, 0x5a, sizeof(buf));
    _SSFFSHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(memcmp(buf, _ssfFSUTHeaderImage, SSF_FS_HEADER_SIZE) == 0);
    SSF_ASSERT(_SSFFSUTAllEqual(&buf[SSF_FS_HEADER_SIZE], sizeof(buf) - SSF_FS_HEADER_SIZE, 0));
    memset(&out, 0x5a, sizeof(out));
    SSF_ASSERT(_SSFFSHeaderDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&hdr, &out, sizeof(hdr)) == 0);

    /* Extreme values round trip */
    memset(&hdr, 0xff, sizeof(hdr));
    _SSFFSHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(_SSFFSHeaderDecodeForTest(buf, SSF_FS_HEADER_SIZE, &out));
    SSF_ASSERT(memcmp(&hdr, &out, sizeof(hdr)) == 0);

    /* Every single-bit flip is rejected; padding is ignored */
    _SSFFSUTKnownHeader(&hdr);
    _SSFFSHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    for (i = 0; i < (SSF_FS_HEADER_SIZE * 8u); i++)
    {
        memcpy(mod, buf, sizeof(mod));
        mod[i >> 3] ^= (uint8_t)(1u << (i & 7u));
        SSF_ASSERT(_SSFFSHeaderDecodeForTest(mod, sizeof(mod), &out) == false);
    }
    memcpy(mod, buf, sizeof(mod));
    for (i = SSF_FS_HEADER_SIZE; i < sizeof(mod); i++) mod[i] = 0xa5u;
    SSF_ASSERT(_SSFFSHeaderDecodeForTest(mod, sizeof(mod), &out));

    /* Bad magic rejected even with a good CRC; other version and flags returned for Mount */
    memcpy(mod, buf, sizeof(mod));
    mod[0] ^= 1u;
    _SSFFSUTFixCRC(mod, SSF_FS_HEADER_SIZE);
    SSF_ASSERT(_SSFFSHeaderDecodeForTest(mod, sizeof(mod), &out) == false);
    memcpy(mod, buf, sizeof(mod));
    mod[4] = 2u;
    mod[5] = 0x80u;
    _SSFFSUTFixCRC(mod, SSF_FS_HEADER_SIZE);
    SSF_ASSERT(_SSFFSHeaderDecodeForTest(mod, sizeof(mod), &out));
    SSF_ASSERT((out.version == 2u) && (out.flags == 0x80u));

    /* Erased and zeroed sectors are not headers */
    memset(mod, 0xff, sizeof(mod));
    SSF_ASSERT(_SSFFSHeaderDecodeForTest(mod, sizeof(mod), &out) == false);
    memset(mod, 0x00, sizeof(mod));
    SSF_ASSERT(_SSFFSHeaderDecodeForTest(mod, sizeof(mod), &out) == false);

    /* Argument contracts */
    SSF_ASSERT_TEST(_SSFFSHeaderEncodeForTest(NULL, buf, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSHeaderEncodeForTest(&hdr, NULL, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSHeaderEncodeForTest(&hdr, buf, SSF_FS_HEADER_PROG_SIZE - 1u));
    SSF_ASSERT_TEST(_SSFFSHeaderDecodeForTest(NULL, sizeof(buf), &out));
    SSF_ASSERT_TEST(_SSFFSHeaderDecodeForTest(buf, SSF_FS_HEADER_SIZE - 1u, &out));
    SSF_ASSERT_TEST(_SSFFSHeaderDecodeForTest(buf, sizeof(buf), NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the result of decoding the known slot image after setting byte at to val.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTSlotModDecodes(size_t at, uint8_t val)
{
    uint8_t mod[SSF_FS_SLOT_PROG_SIZE];
    SSFFSSlot_t out;

    memset(mod, 0, sizeof(mod));
    memcpy(mod, _ssfFSUTSlotImage, SSF_FS_SLOT_SIZE);
    mod[at] = val;
    _SSFFSUTFixCRC(mod, SSF_FS_SLOT_SIZE);
    return _SSFFSSlotDecodeForTest(mod, sizeof(mod), &out);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the result of decoding an encoded valid slot with offset/length fields replaced.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTSlotPlaceDecodes(uint8_t flags, uint32_t offset, uint32_t length)
{
    uint8_t mod[SSF_FS_SLOT_PROG_SIZE];
    SSFFSSlot_t slot;
    SSFFSSlot_t out;

    _SSFFSUTKnownSlot(&slot);
    _SSFFSSlotEncodeForTest(&slot, mod, sizeof(mod));
    mod[1] = flags;
    if (flags != 0) { mod[2] = 0; mod[3] = 1; memset(&mod[16], 0, 8); }
    mod[12] = (uint8_t)offset; mod[13] = (uint8_t)(offset >> 8);
    mod[14] = (uint8_t)length; mod[15] = (uint8_t)(length >> 8);
    _SSFFSUTFixCRC(mod, SSF_FS_SLOT_SIZE);
    return _SSFFSSlotDecodeForTest(mod, sizeof(mod), &out);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests slot encode and decode.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSlotCodec(void)
{
    SSFFSSlot_t slot;
    SSFFSSlot_t out;
    uint8_t buf[SSF_FS_SLOT_PROG_SIZE];
    uint8_t mod[SSF_FS_SLOT_PROG_SIZE];
    size_t i;

    /* Exact image (D74: 64-bit sequence at 4..11), zero padding, round trip */
    SSF_ASSERT(sizeof(_ssfFSUTSlotImage) == SSF_FS_SLOT_SIZE);
    _SSFFSUTKnownSlot(&slot);
    memset(buf, 0x5a, sizeof(buf));
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    SSF_ASSERT(memcmp(buf, _ssfFSUTSlotImage, SSF_FS_SLOT_SIZE) == 0);
    SSF_ASSERT(_SSFFSUTAllEqual(&buf[SSF_FS_SLOT_SIZE], sizeof(buf) - SSF_FS_SLOT_SIZE, 0));
    memset(&out, 0x5a, sizeof(out));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&slot, &out, sizeof(slot)) == 0);

    /* 15 character name, extreme numbers */
    memset(&slot.name, 0, sizeof(slot.name));
    memcpy(slot.name, "Az09._-Az09._-z", SSF_FS_NAME_MAX_LEN);
    slot.sequence = 0xffffffffffffffffull;
    slot.extCRC = 0xfffffffful;
    slot.fileCRC = 0;
    slot.extIndex = 254;
    slot.extCount = 255;
    slot.offset = (uint16_t)SSF_FS_HEADER_REGION;
    slot.length = (uint16_t)(SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION);
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    memset(&out, 0x5a, sizeof(out));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, SSF_FS_SLOT_SIZE, &out));
    SSF_ASSERT(memcmp(&slot, &out, sizeof(slot)) == 0);

    /* Sequences past 32 bits keep every bit */
    for (i = 0; i < 3u; i++)
    {
        _SSFFSUTKnownSlot(&slot);
        slot.sequence = (i == 0) ? 0x100000000ull : ((i == 1) ? 0x8000000000000000ull :
                                                     0xfffffffeffffffffull);
        _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
        SSF_ASSERT(SSF_GETU32LE(&buf[8]) == (uint32_t)(slot.sequence >> 32));
        memset(&out, 0x5a, sizeof(out));
        SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out));
        SSF_ASSERT(out.sequence == slot.sequence);
    }

    /* Tombstone */
    memset(&slot, 0, sizeof(slot));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1;
    slot.sequence = 7;
    memcpy(slot.name, "gone", 5);
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    memset(&out, 0x5a, sizeof(out));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&slot, &out, sizeof(slot)) == 0);

    /* Every single-bit flip is rejected */
    _SSFFSUTKnownSlot(&slot);
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    for (i = 0; i < (SSF_FS_SLOT_SIZE * 8u); i++)
    {
        memcpy(mod, buf, sizeof(mod));
        mod[i >> 3] ^= (uint8_t)(1u << (i & 7u));
        SSF_ASSERT(_SSFFSSlotDecodeForTest(mod, sizeof(mod), &out) == false);
    }

    /* Malformed fields rejected even with a good CRC */
    SSF_ASSERT(_SSFFSUTSlotModDecodes(0, 0x5au));
    SSF_ASSERT(_SSFFSUTSlotModDecodes(0, 0x5bu) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(1, 0x02u));          /* Copy generations (D105) */
    SSF_ASSERT(_SSFFSUTSlotModDecodes(1, 0x06u));
    SSF_ASSERT(_SSFFSUTSlotModDecodes(1, 0x08u) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(1, 0x80u) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(2, 3) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(3, 0) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(3, 1) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(24, 0) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(24, '/') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(27, ' ') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(32, 'x') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(38, 'x') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(31, 'x'));

    /* Data placement */
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(0, SSF_FS_HEADER_REGION, 0));
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(0, SSF_FS_SECTOR_SIZE - SSF_FS_PROGRAM_UNIT,
                                        SSF_FS_PROGRAM_UNIT));
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(0, SSF_FS_HEADER_REGION - SSF_FS_PROGRAM_UNIT, 1) ==
               false);
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(0, SSF_FS_SECTOR_SIZE - SSF_FS_PROGRAM_UNIT,
                                        SSF_FS_PROGRAM_UNIT + 1u) == false);
#if SSF_FS_PROGRAM_UNIT > 1
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(0, SSF_FS_HEADER_REGION + 1u, 1) == false);
#endif
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(SSF_FS_SLOT_FLAG_TOMBSTONE, 0, 0));
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(SSF_FS_SLOT_FLAG_TOMBSTONE, SSF_FS_HEADER_REGION, 0) ==
               false);
    SSF_ASSERT(_SSFFSUTSlotPlaceDecodes(SSF_FS_SLOT_FLAG_TOMBSTONE, 0, 1) == false);
    memset(&slot, 0, sizeof(slot));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1;
    memcpy(slot.name, "gone", 5);
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    buf[3] = 2;
    _SSFFSUTFixCRC(buf, SSF_FS_SLOT_SIZE);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out) == false);
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    buf[16] = 1;
    _SSFFSUTFixCRC(buf, SSF_FS_SLOT_SIZE);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out) == false);
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    buf[20] = 1;
    _SSFFSUTFixCRC(buf, SSF_FS_SLOT_SIZE);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out) == false);

    /* Erased slot is not a slot */
    memset(mod, 0xff, sizeof(mod));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(mod, sizeof(mod), &out) == false);

    /* Argument contracts, including encoding an invalid slot */
    _SSFFSUTKnownSlot(&slot);
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(NULL, buf, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(&slot, NULL, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(&slot, buf, SSF_FS_SLOT_PROG_SIZE - 1u));
    SSF_ASSERT_TEST(_SSFFSSlotDecodeForTest(NULL, sizeof(buf), &out));
    SSF_ASSERT_TEST(_SSFFSSlotDecodeForTest(buf, SSF_FS_SLOT_SIZE - 1u, &out));
    SSF_ASSERT_TEST(_SSFFSSlotDecodeForTest(buf, sizeof(buf), NULL));
    slot.name[0] = 0;
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf)));
    _SSFFSUTKnownSlot(&slot);
    slot.extIndex = slot.extCount;
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf)));
    _SSFFSUTKnownSlot(&slot);
    slot.flags = 0x08u;
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf)));
    _SSFFSUTKnownSlot(&slot);
    slot.offset = (uint16_t)(SSF_FS_HEADER_REGION - SSF_FS_PROGRAM_UNIT);
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf)));
    _SSFFSUTKnownSlot(&slot);
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    SSF_ASSERT_TEST(_SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf)));
}

#if SSF_FS_ENABLE_STORAGE_SIM == 1
/* --------------------------------------------------------------------------------------------- */
/* (Re)initializes the unit test simulator over blank memory with the build's geometry.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSimInit(void)
{
    static uint32_t inits;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];

    if (_ssfFSUTSimUp)
    {
        /* No cut was weaker than asked: each marked every unreadable unit it drew (C1-02) */
        SSF_ASSERT(_ssfFSUTSim.counters.unreadableDropped == 0);
        SSFFSSimDeInit(&_ssfFSUTSim);
    }
    memset(&_ssfFSUTSim, 0, sizeof(_ssfFSUTSim));
    SSFFSSimInit(&_ssfFSUTSim, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS,
                 SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT, NULL);
    /* A seed of its own for each device, the same every run: cuts land at different places */
    memset(seed, 0, sizeof(seed));
    SSF_PUTU32LE(seed, inits);
    inits++;
    SSFFSSimSetSeed(&_ssfFSUTSim, seed, sizeof(seed));
    _ssfFSUTSimUp = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i of the unit test memory holds a valid header, copied to hdr.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTGetHeader(uint16_t i, SSFFSHeader_t *hdr)
{
    return _SSFFSHeaderDecodeForTest(&_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE],
                                     SSF_FS_HEADER_PROG_SIZE, hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes hdr into both header copies of sector i of the unit test memory (D96).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEncodeHeaders(uint16_t i, const SSFFSHeader_t *hdr)
{
    uint8_t *sector = &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE];
    uint8_t c;

    for (c = 0; c < 2u; c++)
    {
        _SSFFSHeaderEncodeForTest(hdr, &sector[SSF_FS_HEADER_COPY_OFFSET(c)],
                                  SSF_FS_HEADER_PROG_SIZE);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Places a header for this build's geometry directly in erased unit test memory.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTPutHeader(uint16_t i, uint32_t generation, uint32_t eraseCount)
{
    SSFFSHeader_t hdr;

    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FS_FORMAT_VERSION;
    hdr.programUnit = SSF_FS_PROGRAM_UNIT;
    hdr.nameMaxLen = SSF_FS_NAME_MAX_LEN;
    hdr.sectorSize = SSF_FS_SECTOR_SIZE;
    hdr.sectorCount = SSF_FS_UT_SECTORS;
    hdr.sectorIndex = i;
    hdr.generation = generation;
    hdr.eraseCount = eraseCount;
    hdr.maxFileSize = SSF_FS_MAX_FILE_SIZE;
    _SSFFSUTEncodeHeaders(i, &hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Places a one-extent file (slot 0 and 64 data bytes) directly in sector i.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTPutFile(uint16_t i, const char *nameStr, uint64_t sequence)
{
    SSFFSSlot_t slot;
    uint8_t *sector = &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE];

    memset(&slot, 0, sizeof(slot));
    slot.extCount = 1;
    slot.sequence = sequence;
    slot.offset = (uint16_t)(SSF_FS_SECTOR_SIZE - 64u);
    slot.length = 64;
    memset(&sector[slot.offset], (int)(uint8_t)sequence, slot.length);
    slot.extCRC = SSFCRC32(&sector[slot.offset], slot.length, SSF_CRC32_INITIAL);
    slot.fileCRC = slot.extCRC;
    memcpy(slot.name, nameStr, strlen(nameStr));
    _SSFFSSlotEncodeForTest(&slot, &sector[SSF_FS_HEADER_REGION], SSF_FS_SLOT_PROG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts sector i holds a header of this build (count sectors, generation), the rest erased.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckSector(uint16_t i, uint16_t count, uint32_t generation)
{
    SSFFSHeader_t hdr;
    uint8_t *sector;

    sector = &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE];
    SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
    SSF_ASSERT((hdr.version == SSF_FS_FORMAT_VERSION) && (hdr.flags == 0));
    SSF_ASSERT((hdr.programUnit == SSF_FS_PROGRAM_UNIT) &&
               (hdr.nameMaxLen == SSF_FS_NAME_MAX_LEN));
    SSF_ASSERT((hdr.sectorSize == SSF_FS_SECTOR_SIZE) && (hdr.sectorCount == count));
    SSF_ASSERT((hdr.sectorIndex == i) && (hdr.generation == generation));
    SSF_ASSERT(_SSFFSUTAllEqual(hdr.kcv, sizeof(hdr.kcv), 0));
    SSF_ASSERT(hdr.maxFileSize == SSF_FS_MAX_FILE_SIZE);
    SSF_ASSERT(memcmp(&sector[SSF_FS_HEADER_COPY_OFFSET(1)], sector,
                      SSF_FS_HEADER_PROG_SIZE) == 0);
    SSF_ASSERT(_SSFFSUTAllEqual(&sector[SSF_FS_OBSOLETE_OFFSET(0)],
                                SSF_FS_SECTOR_SIZE - SSF_FS_OBSOLETE_OFFSET(0), 0xffu));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts sectors 0..count-1 all hold headers of this build with the given generation.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckFormatted(uint16_t count, uint32_t generation)
{
    uint16_t i;

    for (i = 0; i < count; i++) _SSFFSUTCheckSector(i, count, generation);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the erase count in the valid header of sector i.                                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTEraseCount(uint16_t i)
{
    SSFFSHeader_t hdr;

    SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
    return hdr.eraseCount;
}
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSFormat().                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatDBC(void)
{
#if SSF_FS_ENABLE_STORAGE_SIM == 1
    SSFFSOutcome_t outcome;
    SSFFSSim_t sim2;
    void *ctx = &_ssfFSUTSim;

    _SSFFSUTSimInit();
    SSF_ASSERT_TEST(SSFFSFormat(ctx, 0, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_MIN_SECTORS - 1u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_MAX_SECTORS + 1u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, NULL, SSF_FS_KEY_SIZE, NULL,
                                &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, 0, _ssfFSUTSalt,
                                &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE - 1u,
                                _ssfFSUTSalt, &outcome));

    /* A salt with a key only (USE-08) */
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, NULL, 0, _ssfFSUTSalt, &outcome));
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE, NULL,
                                &outcome));
#else
    /* Without encryption a key is a contract error */
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                                _ssfFSUTSalt, &outcome));
#endif

    /* The simulator instance must match the build's geometry and hold the volume (D71) */
    SSF_ASSERT_TEST(SSFFSFormat(NULL, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS + 1u, NULL, 0, NULL, &outcome));
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
    memset(&sim2, 0, sizeof(sim2));
#if (SSF_FS_PROGRAM_UNIT > 1u) || ((SSF_FS_SECTOR_SIZE % 2u) == 0)   /* Else 1 is the only unit */
    SSFFSSimInit(&sim2, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS,
                 SSF_FS_SECTOR_SIZE, (SSF_FS_PROGRAM_UNIT == 1u) ? 2u : 1u, NULL);
    SSF_ASSERT_TEST(SSFFSFormat(&sim2, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSFFSSimDeInit(&sim2);
#endif
    /* A sector one unit smaller */
    SSFFSSimInit(&sim2, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS,
                 SSF_FS_SECTOR_SIZE - SSF_FS_PROGRAM_UNIT, SSF_FS_PROGRAM_UNIT, NULL);
    SSF_ASSERT_TEST(SSFFSFormat(&sim2, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSFFSSimDeInit(&sim2);
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
}

#if SSF_FS_ENABLE_STORAGE_SIM == 1
/* Defined with the file tests below */
static bool _SSFFSUTMount(SSFFSVol_t *vol, uint16_t sectorCount, SSFFSOutcome_t *outcome);
static void _SSFFSUTRestoreN(SSFFSVol_t *vol, uint16_t sectorCount);
static void _SSFFSUTCheckAbsent(SSFFSVol_t *vol, const char *nameStr);
static bool _SSFFSUTIsVoided(uint16_t i, uint16_t k);
static uint64_t _SSFFSUTWrites(void);
static void _SSFFSUTPump(SSFFSVol_t *vol);
static bool _SSFFSUTWrite(SSFFSVol_t *vol, const char *nameStr, size_t len, uint8_t seed,
                          SSFFSOutcome_t expect);
static void _SSFFSUTCheckRead(SSFFSVol_t *vol, const char *nameStr, size_t len, uint8_t seed,
                              SSFFSOutcome_t expect);

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSFormat() results, erase counts, generations and failures.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormat(void)
{
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSHeader_t hdr;
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    uint32_t k;
    uint32_t newCount;
    uint16_t i;
    bool more;

    /* Blank device: generation 1, a header in every sector, no erase (D119), counts 0 */
    _SSFFSUTSimInit();
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckFormatted(SSF_FS_UT_SECTORS, 1);
    for (k = 0; k < SSF_FS_UT_SECTORS; k++) SSF_ASSERT(_SSFFSUTEraseCount((uint16_t)k) == 0);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == SSF_FS_UT_SECTORS));
    SSF_ASSERT(counters.bytesProgrammed == (SSF_FS_UT_SECTORS * 2u * SSF_FS_HEADER_PROG_SIZE));

    /* Formatted device: two erased sectors get generation 2 and count + 1, the rest keep their */
    /* generation 1 headers for reclaim; outcome optional                                      */
    SSFFSSimResetCounters(&_ssfFSUTSim);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, NULL));
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT((counters.erases == 2) && (counters.programs == 4));
    _SSFFSUTCheckSector(0, SSF_FS_UT_SECTORS, 2);
    _SSFFSUTCheckSector(1, SSF_FS_UT_SECTORS, 2);
    SSF_ASSERT((_SSFFSUTEraseCount(0) == 1) && (_SSFFSUTEraseCount(1) == 1));
    for (k = 2; k < SSF_FS_UT_SECTORS; k++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader((uint16_t)k, &hdr) && (hdr.generation == 1u));
    }

    /* Mount sees the rest as needing erase; the pump erases them, keeping their counts (D37) */
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.needsEraseSectors == (SSF_FS_UT_SECTORS - 2u)) && (stat.fileCount == 0));
    _SSFFSUTWrite(&vol, "a", SSF_FS_UT_SMALL, 1, SSF_FS_OUTCOME_OK);
    for (k = 0, more = true; more && (k < (4u * SSF_FS_UT_SECTORS)); k++)
    { SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL)); }
    SSF_ASSERT(more == false);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.needsEraseSectors == 0) && (stat.minEraseCount == 1) &&
               (stat.maxEraseCount == 1));
    _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_SMALL, 1, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    SSFFSUnmount(&vol);

    /* Erase counts kept per sector; blank sectors take the highest found, not erased (D37) */
    _SSFFSUTSimInit();
    _SSFFSUTPutHeader(0, 5, 10);
    _SSFFSUTPutHeader(1, 5, 5);
    memset(&_ssfFSUTMem[2u * SSF_FS_SECTOR_SIZE], 0, 100);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    for (k = 3; k < SSF_FS_UT_SECTORS; k++)
    {
        _SSFFSUTCheckSector((uint16_t)k, SSF_FS_UT_SECTORS, 6);
        SSF_ASSERT(_SSFFSUTEraseCount((uint16_t)k) == 10);
    }
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr) && (hdr.generation == 5u));
    SSF_ASSERT(_SSFFSUTGetHeader(1, &hdr) && (hdr.generation == 5u));
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTMem[2u * SSF_FS_SECTOR_SIZE], 100, 0));

    /* Erased sectors: their own count + 1, which saturates; file-free ones in sector order */
    _SSFFSUTSimInit();
    for (k = 0; k < SSF_FS_UT_SECTORS; k++) _SSFFSUTPutHeader((uint16_t)k, 1, 3);
    _SSFFSUTPutHeader(1, 1, 0xfffffffful);
    _SSFFSUTPutFile(0, "a.cfg", 1);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSUTCheckSector(1, SSF_FS_UT_SECTORS, 2);
    _SSFFSUTCheckSector(2, SSF_FS_UT_SECTORS, 2);
    SSF_ASSERT((_SSFFSUTEraseCount(1) == 0xfffffffful) && (_SSFFSUTEraseCount(2) == 4));
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr) && (hdr.generation == 1u));

    /* Only sectors with files: two of them are erased */
    _SSFFSUTSimInit();
    for (k = 0; k < SSF_FS_UT_SECTORS; k++)
    {
        _SSFFSUTPutHeader((uint16_t)k, 1, 3);
        _SSFFSUTPutFile((uint16_t)k, "a.cfg", k + 1u);
    }
    SSFFSSimResetCounters(&_ssfFSUTSim);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT(counters.erases == 2);
    _SSFFSUTCheckSector(0, SSF_FS_UT_SECTORS, 2);
    _SSFFSUTCheckSector(1, SSF_FS_UT_SECTORS, 2);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "a.cfg");
    SSFFSUnmount(&vol);

    /* A smaller volume touches only its own sectors */
    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_MIN_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSUTCheckFormatted(SSF_FS_MIN_SECTORS, 1);
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTMem[SSF_FS_MIN_SECTORS * SSF_FS_SECTOR_SIZE],
                                (SSF_FS_UT_SECTORS - SSF_FS_MIN_SECTORS) * SSF_FS_SECTOR_SIZE,
                                0xffu));

    /* Generation exhausted: MISMATCH with no flash activity */
    _SSFFSUTSimInit();
    _SSFFSUTPutHeader(2, 0xfffffffful, 1);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));

    /* One device failure at every program/erase op: blank device (programs only), then       */
    /* formatted: another sector, or the same one erased, takes the header (H1-03 of          */
    /* wip/fs_audit_7.txt)                                                                    */
    for (k = 0; k < SSF_FS_UT_SECTORS; k++)
    {
        _SSFFSUTSimInit();
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        SSF_ASSERT(_ssfFSUTSim.isFailArmed == false);
    }
    for (k = 0; k < 6u; k++)
    {
        _SSFFSUTSimInit();
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, NULL));
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        SSF_ASSERT(_ssfFSUTSim.isFailArmed == false);
        for (i = 0, newCount = 0; i < SSF_FS_UT_SECTORS; i++)
        { if (_SSFFSUTGetHeader(i, &hdr) && (hdr.generation == 2u)) newCount++; }
        SSF_ASSERT(newCount >= 2u);
    }

    /* A sector whose header copies cannot be read is neither blank nor file-free: left for    */
    /* reclaim; one readable copy keeps its erase count (D96)                                   */
    _SSFFSUTSimInit();
    for (k = 0; k < SSF_FS_UT_SECTORS; k++) _SSFFSUTPutHeader((uint16_t)k, 3, 4);
    _SSFFSUTPutHeader(1, 3, 9);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, 0));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, SSF_FS_HEADER_COPY_OFFSET(1)));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, SSF_FS_SECTOR_SIZE));
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSUTCheckSector(1, SSF_FS_UT_SECTORS, 4);
    _SSFFSUTCheckSector(2, SSF_FS_UT_SECTORS, 4);
    SSF_ASSERT((_SSFFSUTEraseCount(1) == 10) && (_SSFFSUTEraseCount(2) == 5));
    SSF_ASSERT(_SSFFSUTGetHeader(3, &hdr) && (hdr.generation == 3u));

    /* ... and is erased last, as if it held files (D75): a cut after the first sector         */
    /* formatted leaves it untouched                                                           */
    _SSFFSUTSimInit();
    for (k = 0; k < SSF_FS_UT_SECTORS; k++) _SSFFSUTPutHeader((uint16_t)k, 3, 4);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, 0));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, SSF_FS_HEADER_COPY_OFFSET(1)));
    SSFFSSimCutAt(&_ssfFSUTSim, 4, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome) == false);
    SSFFSSimPowerOn(&_ssfFSUTSim);
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr) && (hdr.generation == 3u));
    SSF_ASSERT(_SSFFSUTGetHeader(1, &hdr) && (hdr.generation == 4u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Format with sectors that no longer erase (H1-03 of wip/fs_audit_7.txt): it goes on */
/* with the others, and is DEVICE only if two do not work.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatBadSector(void)
{
    static const uint8_t data[100] = { 1 };
    SSFFSOutcome_t outcome;
    SSFFSVol_t vol;
    SSFFSHeader_t hdr;
    size_t len;
    uint16_t bad;
    uint16_t files;
    uint16_t held = 0;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE] = { 0 };
    uint16_t i;
    uint8_t calls;

    /* One sector never erases; files in none, or in every sector (then the old volume loses at */
    /* most one sector's files in a call, so a second call may be needed)                       */
    for (files = 0; files <= SSF_FS_UT_SECTORS; files++)
    {
        for (bad = 0; bad < SSF_FS_UT_SECTORS; bad++)
        {
            _SSFFSUTSimInit();
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, NULL));
            for (i = 0; i < files; i++) _SSFFSUTPutFile(i, "a.cfg", (uint64_t)i + 1u);
            SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSUTSim, (uint32_t)bad * SSF_FS_SECTOR_SIZE));
            for (calls = 1;
                 SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome) == false;
                 calls++) SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) && (calls < 2u));
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
            SSF_ASSERT((_SSFFSUTGetHeader(bad, &hdr) == false) || (hdr.generation == 1u));
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
            SSF_ASSERT(SSFFSSize(&vol, "a.cfg", &len, &outcome) == false);
            /* The first write may need the bad sector, and finds it so: the next one works */
            if (SSFFSWriteFile(&vol, "b", data, sizeof(data), &outcome) == false)
            {
                SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
                SSF_ASSERT(SSFFSWriteFile(&vol, "b", data, sizeof(data), &outcome));
            }
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
    }

    /* Files in every sector and an erase that fails with part of its effect: if the files of */
    /* its sector are gone, no second sector is touched in that call                          */
    for (calls = 0; calls < 32u; calls++)
    {
        _SSFFSUTSimInit();
        seed[0] = calls;
        SSFFSSimSetSeed(&_ssfFSUTSim, seed, sizeof(seed));
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, NULL));
        for (i = 0; i < SSF_FS_UT_SECTORS; i++) _SSFFSUTPutFile(i, "a.cfg", (uint64_t)i + 1u);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
        SSFFSSimFailKindAt(&_ssfFSUTSim, 0, SSF_FS_SIM_FAIL_TORN);
        if (SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome)) continue;
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
        SSF_ASSERT(memcmp(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE], &_ssfFSUTSnap[SSF_FS_SECTOR_SIZE],
                          (SSF_FS_UT_SECTORS - 1u) * SSF_FS_SECTOR_SIZE) == 0);
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
        held++;
    }
    SSF_ASSERT(held > 0u);

    /* Only one sector still erases: no volume with two empty sectors can be made */
    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, NULL));
    for (i = 1; i < SSF_FS_UT_SECTORS; i++)
    { SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSUTSim, (uint32_t)i * SSF_FS_SECTOR_SIZE)); }
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);

    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reads that fail for a while, or for good, from any read of Format on, with erases  */
/* and programs that still work (H1-05 of wip/fs_audit_7.txt). OK is a new empty volume; DEVICE  */
/* leaves the new one or the old one, less at most the files of one sector.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatOutage(void)
{
    static const uint32_t lens[] = { 1, 2, 3, 4, 6, 10, 16, 38, 0xfffffffful };
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    char name[3] = "f0";
    size_t len;
    uint64_t reads;
    uint32_t n;
    uint32_t left;
    uint32_t devices = 0;
    uint32_t late = 0;
    uint16_t i;
    uint8_t l;
    uint8_t what;
    bool isDone;

    /* what: the old volume's generation is in every header, or only in sector 1 (H1-05) with */
    /* file-free sectors of an older one around it                                            */
    for (what = 0; what < 2u; what++)
    {
        for (l = 0; l < (sizeof(lens) / sizeof(lens[0])); l++)
        {
            /* The first run, with no outage, tells how many reads there are. Each is a start; */
            /* with a small work buffer, where a blank check takes many, only some past 200     */
            for (n = 0xfffffffful, reads = 0; (n == 0xfffffffful) || (n < reads);
                 n += ((n < 200u) || (n == 0xfffffffful)) ? 1u :
                      (1u + (63u / SSF_FS_WORK_BUF_SIZE)))
            {
                _SSFFSUTSimInit();
                for (i = 0; i < SSF_FS_UT_SECTORS; i++)
                {
                    _SSFFSUTPutHeader(i, ((what == 0u) || (i == 1u)) ? 2u : 1u, 1);
                    name[1] = (char)('0' + i);
                    if ((what == 0u) || (i == 1u)) _SSFFSUTPutFile(i, name, (uint64_t)i + 1u);
                }
                SSFFSSimResetCounters(&_ssfFSUTSim);
                if (n != 0xfffffffful) SSFFSSimReadOutageAt(&_ssfFSUTSim, n, lens[l]);
                isDone = SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome);
                SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                if (n == 0xfffffffful) reads = counters.reads;
                SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
                SSF_ASSERT(isDone || (outcome == SSF_FS_OUTCOME_DEVICE));
                if (isDone == false) devices++;
                /* Was a sector with files erased by a flash that never reads again? */
                if ((what == 0u) && (lens[l] == 0xfffffffful) && (counters.erases == 1u)) late++;
                memset(&vol, 0, sizeof(vol));
                SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
                SSFFSStat(&vol, &stat);
                SSF_ASSERT((isDone == false) || (stat.fileCount == 0));
                /* Is the old volume still there? */
                if (stat.fileCount != 0)
                {
                    for (i = 0, left = 0; i < SSF_FS_UT_SECTORS; i++)
                    {
                        name[1] = (char)('0' + i);
                        if (SSFFSSize(&vol, name, &len, &outcome)) left++;
                    }
                    SSF_ASSERT(left == stat.fileCount);
                    SSF_ASSERT(left >= ((what == 0u) ? (SSF_FS_UT_SECTORS - 1u) : 1u));
                }
                SSF_ASSERT(_SSFFSCheckForTest(&vol));
                SSFFSUnmount(&vol);
            }
        }
    }
    /* Only an outage from the last looks before the erase on is seen too late: 24 starts and   */
    /* the reads of one blank check (32 with sectors of 512 bytes); 136 more without the look   */
    SSF_ASSERT((devices > 0u) && (late > 0u));
    SSF_ASSERT(late < (100u + ((SSF_FS_SECTOR_SIZE + 128u) / SSF_FS_WORK_BUF_SIZE)));
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a power cut at every program/erase op of Format over a volume with files (D75).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatCut(void)
{
    SSFFSOutcome_t outcome;
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSHeader_t hdr;
    uint32_t k;
    uint16_t i;
    uint16_t newCount;
    SSFFSSimCut_t kind;
    const size_t ss = SSF_FS_SECTOR_SIZE;

    /* Old volume, generation 1, files in sectors 1 and 3; Format erases sectors 0 and 2 */
    /* (file-free, D75: six ops with the two obsolete marks of sector 0, G1-02 of         */
    /* wip/fs_audit_6.txt) and never touches the sectors with files                       */
    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSUTPutFile(1, "a.cfg", 1);
    _SSFFSUTPutFile(3, "b.cfg", 2);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < 6u; k++)
        {
            _SSFFSUTSimInit();
            memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            outcome = SSF_FS_OUTCOME_MAX;
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome) ==
                       false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            /* The erase of sector 0 is the third op: by then both its obsolete units are */
            /* programmed, so a header that the cut erase leaves cannot bring it back     */
            if ((k == 2u) && _SSFFSUTGetHeader(0, &hdr) && (hdr.generation == 1u))
            {
                SSF_ASSERT(_ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(0)] != 0xffu);
                SSF_ASSERT(_ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(1)] != 0xffu);
            }
            SSF_ASSERT(memcmp(&_ssfFSUTMem[ss], &_ssfFSUTSnap[ss], ss) == 0);
            SSF_ASSERT(memcmp(&_ssfFSUTMem[3u * ss], &_ssfFSUTSnap[3u * ss], ss) == 0);

            /* A new Format after the cut completes; until a generation 2 header exists the old */
            /* volume is current and its file sectors are still left alone                        */
            newCount = 0;
            for (i = 0; i < SSF_FS_UT_SECTORS; i++)
            {
                /* Either copy: a cut may leave only the second whole */
                if ((_SSFFSUTGetHeader(i, &hdr) ||
                     _SSFFSHeaderDecodeForTest(&_ssfFSUTMem[(i * ss) +
                                                            SSF_FS_HEADER_COPY_OFFSET(1)],
                                               SSF_FS_HEADER_PROG_SIZE, &hdr)) &&
                    (hdr.generation == 2u)) newCount++;
            }
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
            if (newCount == 0)
            {
                SSF_ASSERT(memcmp(&_ssfFSUTMem[ss], &_ssfFSUTSnap[ss], ss) == 0);
                SSF_ASSERT(memcmp(&_ssfFSUTMem[3u * ss], &_ssfFSUTSnap[3u * ss], ss) == 0);
            }
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
            SSFFSStat(&vol, &stat);
            SSF_ASSERT((stat.fileCount == 0) && (stat.needsEraseSectors >= 2u));
            SSF_ASSERT(_SSFFSCheckForTest(&vol));
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(_ssfFSUTSim.counters.unreadableDropped == 0);
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Format of 2 sectors where sector 0 holds the only header and no files, and sector 1 is not    */
/* blank and has no header (FS-27): a cut anywhere leaves a volume that mounts.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatCutNoHeader(void)
{
    SSFFSOutcome_t outcome;
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    uint32_t k;
    SSFFSSimCut_t kind;
    const size_t ss = SSF_FS_SECTOR_SIZE;

    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_MIN_SECTORS, NULL, 0, NULL, &outcome));
    memset(&_ssfFSUTMem[ss], 0xff, ss);
    memset(&_ssfFSUTMem[ss + (ss / 2u)], 0, 8);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    /* Format: two erases, each followed by a header program */
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < 4u; k++)
        {
            _SSFFSUTSimInit();
            memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            outcome = SSF_FS_OUTCOME_MAX;
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_MIN_SECTORS, NULL, 0, NULL, &outcome) ==
                       false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            SSFFSSimPowerOn(&_ssfFSUTSim);

            /* The old volume or the new empty one mounts, and a Format again completes */
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_MIN_SECTORS, &outcome));
            SSFFSStat(&vol, &stat);
            SSF_ASSERT(stat.fileCount == 0);
            SSF_ASSERT(_SSFFSCheckForTest(&vol));
            SSFFSUnmount(&vol);
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_MIN_SECTORS, NULL, 0, NULL, &outcome));
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_MIN_SECTORS, &outcome));
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(_ssfFSUTSim.counters.unreadableDropped == 0);
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests two cut Formats (F4-04): the first is cut once sector 0 alone has a new header, so */
/* the volume mounts empty; the second is cut at each op. The files are never back.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatCutTwice(void)
{
    SSFFSOutcome_t outcome;
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSHeader_t hdr;
    uint32_t k;
    uint16_t count;
    uint16_t i;
    SSFFSSimCut_t kind;
    bool isDone;

    for (count = SSF_FS_MIN_SECTORS; count <= SSF_FS_UT_SECTORS; count++)
    {
        /* Generation 1 with a file in each sector but 0; then a Format cut in its second erase */
        _SSFFSUTSimInit();
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, count, NULL, 0, NULL, &outcome));
        for (i = 1; i < count; i++) _SSFFSUTPutFile(i, (i == 1u) ? "a.cfg" : "b.cfg", i);
        SSFFSSimCutAt(&_ssfFSUTSim, 4, SSF_FS_SIM_CUT_CLEAN);
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, count, NULL, 0, NULL, &outcome) == false);
        SSFFSSimPowerOn(&_ssfFSUTSim);
        SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr) && (hdr.generation == 2u));
        SSF_ASSERT(_SSFFSUTGetHeader(1, &hdr) && (hdr.generation == 1u));
        SSF_ASSERT(_SSFFSUTMount(&vol, count, &outcome));
        SSFFSStat(&vol, &stat);
        SSF_ASSERT(stat.fileCount == 0);
        SSFFSUnmount(&vol);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

        for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            for (k = 0, isDone = false; isDone == false; k++)
            {
                SSF_ASSERT(k < 20u);
                _SSFFSUTSimInit();
                memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
                SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
                isDone = SSFFSFormat(&_ssfFSUTSim, count, NULL, 0, NULL, &outcome);
                SSFFSSimPowerOn(&_ssfFSUTSim);
                SSF_ASSERT(_SSFFSUTMount(&vol, count, &outcome));
                SSFFSStat(&vol, &stat);
                SSF_ASSERT(stat.fileCount == 0);
                SSFFSUnmount(&vol);
            }
        }
    }
    SSF_ASSERT(_ssfFSUTSim.counters.unreadableDropped == 0);
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Format of 2 sectors where one holds the only header and the other has none, with a */
/* header unit that does not read, as a cut Format leaves it (A4-04): the sector with no header  */
/* gets its header first, so a cut at each op leaves a volume that mounts.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatOnlyHeader(void)
{
    SSFFSOutcome_t outcome;
    SSFFSVol_t vol;
    uint32_t k;
    uint16_t only;
    SSFFSSimCut_t kind;
    bool isDone;

    for (only = 0; only < 2u; only++)
    {
        for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            for (k = 0, isDone = false; isDone == false; k++)
            {
                SSF_ASSERT(k < 20u);
                _SSFFSUTSimInit();
                SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 2, NULL, 0, NULL, &outcome));
                memset(&_ssfFSUTMem[(size_t)(1u - only) * SSF_FS_SECTOR_SIZE], 0xff,
                       SSF_FS_SECTOR_SIZE);
                SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim,
                                                 (1u - only) * SSF_FS_SECTOR_SIZE));
                SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
                isDone = SSFFSFormat(&_ssfFSUTSim, 2, NULL, 0, NULL, &outcome);
                SSFFSSimPowerOn(&_ssfFSUTSim);
                outcome = SSF_FS_OUTCOME_MAX;
                (void)SSFFSMount(&vol, &_ssfFSUTSim, 2, NULL, 0, &outcome);
                SSF_ASSERT(outcome != SSF_FS_OUTCOME_NOT_FORMATTED);
                if (outcome == SSF_FS_OUTCOME_OK) SSFFSUnmount(&vol);
            }
        }
    }
    SSF_ASSERT(_ssfFSUTSim.counters.unreadableDropped == 0);
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
}
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

#if SSF_FS_ENABLE_STORAGE_SIM == 1
/* --------------------------------------------------------------------------------------------- */
/* Formats count sectors of the unit test simulator and resets the image builder.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormattedN(uint16_t count)
{
    uint16_t i;

    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, count, NULL, 0, NULL, NULL));
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        _ssfFSUTSlotNext[i] = 0;
        _ssfFSUTBottom[i] = SSF_FS_SECTOR_SIZE;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Formats the unit test simulator's sectors and resets the image builder.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatted(void)
{
    _SSFFSUTFormattedN(SSF_FS_UT_SECTORS);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a pointer to slot k of sector i in the unit test memory.                              */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_SSFFSUTSlotPtr(uint16_t i, uint16_t k)
{
    return &_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_REGION +
                        ((size_t)k * SSF_FS_SLOT_REGION)];
}

/* --------------------------------------------------------------------------------------------- */
/* Appends slot to sector i's slot area; returns its slot index.                                 */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTAddSlot(uint16_t i, const SSFFSSlot_t *slot)
{
    uint16_t k = _ssfFSUTSlotNext[i];

    _SSFFSSlotEncodeForTest(slot, _SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_PROG_SIZE);
    _ssfFSUTSlotNext[i]++;
    return k;
}

/* --------------------------------------------------------------------------------------------- */
/* Places len data bytes at the bottom of sector i's data area; returns their offset.            */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTAddData(uint16_t i, const uint8_t *data, size_t len)
{
    uint32_t offset = (uint32_t)(_ssfFSUTBottom[i] - len);

    offset -= offset % SSF_FS_PROGRAM_UNIT;
    memcpy(&_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + offset], data, len);
    _ssfFSUTBottom[i] = offset;
    return (uint16_t)offset;
}

/* --------------------------------------------------------------------------------------------- */
/* Places a file version of len bytes (byte j = fill + j) as nExt extents in sectors[], with    */
/* the given whole-file CRC, or the right one if fileCRCOpt is NULL.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAddFileEx(const char *nameStr, uint64_t sequence, size_t len, uint8_t fill,
                              uint8_t nExt, const uint16_t *sectors, const uint32_t *fileCRCOpt)
{
    static uint8_t data[SSF_FS_MAX_FILE_SIZE];
    SSFFSSlot_t slot;
    size_t j;
    size_t at = 0;
    size_t piece;
    uint8_t x;

    SSF_ASSERT((len <= sizeof(data)) && (nExt > 0));
    for (j = 0; j < len; j++) data[j] = (uint8_t)(fill + j);
    memset(&slot, 0, sizeof(slot));
    memcpy(slot.name, nameStr, strlen(nameStr));
    slot.sequence = sequence;
    slot.extCount = nExt;
    slot.fileCRC = (fileCRCOpt != NULL) ? *fileCRCOpt :
                   SSFCRC32(data, (uint32_t)len, SSF_CRC32_INITIAL);
    for (x = 0; x < nExt; x++)
    {
        piece = (x == (nExt - 1u)) ? (len - at) : (len / nExt);
        slot.extIndex = x;
        slot.length = (uint16_t)piece;
        slot.offset = _SSFFSUTAddData(sectors[x], &data[at], piece);
        slot.extCRC = SSFCRC32(&data[at], (uint32_t)piece, SSF_CRC32_INITIAL);
        (void)_SSFFSUTAddSlot(sectors[x], &slot);
        at += piece;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Places a one-extent file version in sector i.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAddFile(uint16_t i, const char *nameStr, uint64_t sequence, size_t len)
{
    _SSFFSUTAddFileEx(nameStr, sequence, len, (uint8_t)sequence, 1, &i, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Places a tombstone in sector i.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAddTomb(uint16_t i, const char *nameStr, uint64_t sequence)
{
    SSFFSSlot_t slot;

    memset(&slot, 0, sizeof(slot));
    memcpy(slot.name, nameStr, strlen(nameStr));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1;
    slot.sequence = sequence;
    (void)_SSFFSUTAddSlot(i, &slot);
}

/* --------------------------------------------------------------------------------------------- */
/* Flips one bit of the data of the extent described by slot k of sector i.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCorruptData(uint16_t i, uint16_t k)
{
    SSFFSSlot_t slot;

    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_SIZE, &slot));
    SSF_ASSERT(slot.length > 0);
    _ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + slot.offset] ^= 0x01u;
}

/* --------------------------------------------------------------------------------------------- */
/* Rewrites sector i's header with hdr (the header area is erased first).                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSetHeader(uint16_t i, const SSFFSHeader_t *hdr)
{
    memset(&_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE], 0xff, 2u * SSF_FS_HEADER_PROG_SIZE);
    _SSFFSUTEncodeHeaders(i, hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the unit test volume; returns the Mount result and asserts it did no program/erase.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTMount(SSFFSVol_t *vol, uint16_t sectorCount, SSFFSOutcome_t *outcome)
{
    SSFFSSimCounters_t counters;
    bool result;

    memset(vol, 0, sizeof(SSFFSVol_t));
    SSFFSSimResetCounters(&_ssfFSUTSim);
    *outcome = SSF_FS_OUTCOME_MAX;
    result = SSFFSMount(vol, &_ssfFSUTSim, sectorCount, _ssfFSUTKeyOpt,
                        SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), outcome);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT((counters.programs == 0) && (counters.erases == 0));
    if (result == false) SSF_ASSERT_TEST(SSFFSUnmount(vol));
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index entry named nameStr, or NULL.                                               */
/* --------------------------------------------------------------------------------------------- */
static const SSFFSEntry_t *_SSFFSUTEntry(const SSFFSVol_t *vol, const char *nameStr)
{
    uint16_t e;

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        if ((vol->entry[e].flags & SSF_FS_ENTRY_IN_USE) &&
            (strcmp(vol->entry[e].name, nameStr) == 0)) return &vol->entry[e];
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts Size of nameStr returns true with len and outcome.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckSize(SSFFSVol_t *vol, const char *nameStr, size_t len,
                              SSFFSOutcome_t outcome)
{
    SSFFSOutcome_t out = SSF_FS_OUTCOME_MAX;
    size_t fileLen = 0x5a5au;

    SSF_ASSERT(SSFFSSize(vol, nameStr, &fileLen, &out));
    SSF_ASSERT((fileLen == len) && (out == outcome));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts nameStr is absent: Size false NOT_FOUND.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckAbsent(SSFFSVol_t *vol, const char *nameStr)
{
    SSFFSOutcome_t out = SSF_FS_OUTCOME_MAX;
    size_t fileLen = 0x5a5au;

    SSF_ASSERT(SSFFSSize(vol, nameStr, &fileLen, &out) == false);
    SSF_ASSERT((out == SSF_FS_OUTCOME_NOT_FOUND) && (fileLen == 0x5a5au));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSMount() and SSFFSUnmount().                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountDBC(void)
{
    SSFFSVol_t vol;
    SSFFSSim_t sim2;
    SSFFSOutcome_t outcome;
    void *ctx = &_ssfFSUTSim;

    _SSFFSUTFormatted();
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT_TEST(SSFFSMount(NULL, ctx, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_MIN_SECTORS - 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_MAX_SECTORS + 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS, NULL, SSF_FS_KEY_SIZE, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, 0, &outcome));
#if SSF_FS_ENABLE_ENCRYPTION == 0
    /* Without encryption a key is a contract error */
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                               &outcome));
#endif
    SSF_ASSERT_TEST(SSFFSMount(&vol, NULL, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS + 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSUnmount(NULL));
    SSF_ASSERT_TEST(SSFFSUnmount(&vol));

    /* Mount with and without the optional outcome; double mount and unmount assert */
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSFFSUnmount(&vol);
    SSF_ASSERT_TEST(SSFFSUnmount(&vol));
    SSF_ASSERT(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS, NULL, 0, NULL));
    SSFFSUnmount(&vol);

    /* The simulator instance must match the build's geometry (D71) */
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
    memset(&sim2, 0, sizeof(sim2));
    SSFFSSimInit(&sim2, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS,
                 SSF_FS_SECTOR_SIZE - SSF_FS_PROGRAM_UNIT, SSF_FS_PROGRAM_UNIT, NULL);
    SSF_ASSERT_TEST(SSFFSMount(&vol, &sim2, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSFFSSimDeInit(&sim2);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sum of the gaps of closed sectors (data sectors with slots, not active), which    */
/* Stat counts as reclaimable (D88).                                                             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTDeadGaps(const SSFFSVol_t *vol)
{
    uint32_t total = 0;
    uint16_t i;

    for (i = 0; i < vol->sectorCount; i++)
    {
        if ((vol->sector[i].state != SSF_FS_SECTOR_DATA) || (vol->sector[i].slotCount == 0) ||
            (i == vol->activeSector)) continue;
        total += vol->sector[i].dataBottom - SSF_FS_HEADER_REGION -
                 ((uint32_t)vol->sector[i].slotCount * SSF_FS_SLOT_REGION);
    }
    return total;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Mount, Stat, Size and ListNext on volumes of complete files.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountBasic(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    size_t len;
    const size_t aLen = SSF_MIN(3000u, SSF_FS_EXTENT_MAX_LEN);
    const uint16_t three[3] = { 0, 1, 2 };

    /* Blank device */
    _SSFFSUTSimInit();
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FORMATTED);

    /* Empty volume */
    _SSFFSUTFormatted();
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.fileCount == 0) && (stat.maxFiles == SSF_FS_MAX_FILES));
    SSF_ASSERT(stat.totalBytes == ((SSF_FS_UT_SECTORS - 1u) *
                                   (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION)));
    SSF_ASSERT(stat.freeBytes == (((SSF_FS_UT_SECTORS - 1u) * SSF_FS_EXTENT_MAX_LEN) -
                                  (2u * SSF_FS_SLOT_REGION)));
    SSF_ASSERT((stat.reclaimableBytes == 0) && (stat.needsEraseSectors == 0));
    SSF_ASSERT((stat.excludedSectors == 0) && (stat.encrypted == false));
    SSF_ASSERT((stat.minEraseCount == 0) && (stat.maxEraseCount == 0));   /* Never erased (D119) */
    SSF_ASSERT((stat.maxWriteBytes > 0) && (stat.maxWriteBytes <= SSF_FS_MAX_FILE_SIZE) &&
               (stat.maxWriteBytes <= stat.freeBytes));
    name[0] = 0;
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
    _SSFFSUTCheckAbsent(&vol, "a");
    SSF_ASSERT(vol.nextSequence == 1);
    SSFFSUnmount(&vol);

    /* Files: one extent, three extents across sectors, zero length, 15-character name */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "b", 1, 100);
    _SSFFSUTAddFileEx("a", 2, aLen, 7, 3, three, NULL);
    _SSFFSUTAddFile(2, "z", 3, 0);
    _SSFFSUTAddFile(1, "Az09._-Az09._-z", 4, 5);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "b", 100, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "a", aLen, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "z", 0, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "Az09._-Az09._-z", 5, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "c");
    SSF_ASSERT(SSF_FS_VER_EXT_COUNT(&_SSFFSUTEntry(&vol, "a")->current) == 3);
    SSF_ASSERT((vol.nextSequence == 5) && (vol.activeSector == 1));

    /* ListNext: byte order, cursor need not exist, length optional, end NOT_FOUND */
    name[0] = 0;
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, &outcome));
    SSF_ASSERT((strcmp(name, "Az09._-Az09._-z") == 0) && (len == 5));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, NULL));
    SSF_ASSERT((strcmp(name, "a") == 0) && (len == aLen));
    memcpy(name, "aa", 3);
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), NULL, NULL));
    SSF_ASSERT(strcmp(name, "b") == 0);
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, NULL));
    SSF_ASSERT((strcmp(name, "z") == 0) && (len == 0));
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_NOT_FOUND) && (strcmp(name, "z") == 0));

    /* Everything is live */
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.fileCount == 4) && (stat.reclaimableBytes == _SSFFSUTDeadGaps(&vol)));
    SSF_ASSERT(stat.freeBytes < (((SSF_FS_UT_SECTORS - 1u) * SSF_FS_EXTENT_MAX_LEN) -
                                 SSF_FS_SLOT_REGION));
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests version selection: fallback, incomplete versions, duplicates, stale hints (D77).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountVersions(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSSlot_t slot;
    const SSFFSEntry_t *ent;
    const uint16_t two[2] = { 1, 2 };
    const uint16_t dup[2] = { 2, 3 };
    uint32_t badCRC = 0x12345678ul;

    /* Newest complete wins; previous kept for fallback */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddFile(1, "f", 2, 20);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 20, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) && (ent->previous.sequence == 1));
    SSF_ASSERT(SSF_FS_VER_LENGTH(&ent->previous) == 10);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.reclaimableBytes == (SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU(10u) +
                                      _SSFFSUTDeadGaps(&vol)));
    SSFFSUnmount(&vol);

    /* Newest decayed: previous with OLDER_VERSION; next sequence counts the bad version */
    _SSFFSUTCorruptData(1, 0);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OLDER_VERSION);
    SSF_ASSERT((_SSFFSUTEntry(&vol, "f")->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0);
    SSF_ASSERT(vol.nextSequence == 3);
    SSFFSUnmount(&vol);

    /* One wrong bit in the newest slot: its name is still known, so OLDER_VERSION (A5-01) */
    _SSFFSUTCorruptData(1, 0);
    *_SSFFSUTSlotPtr(1, 0) ^= 0x80u;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OLDER_VERSION);
    SSFFSUnmount(&vol);

    /* Newest slot torn: its name is unknown, so no OLDER_VERSION */
    _SSFFSUTSlotPtr(1, 0)[1] ^= 0x80u;
    _SSFFSUTSlotPtr(1, 0)[30] ^= 0x41u;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Missing extent, bad whole-file CRC, inconsistent extent count: all incomplete */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddFileEx("f", 2, 60, 0, 2, two, NULL);
    *_SSFFSUTSlotPtr(2, 0) ^= 0x80u;
    _SSFFSUTAddFileEx("g", 3, 60, 0, 2, two, &badCRC);
    _SSFFSUTAddFile(0, "g", 1, 11);
    _SSFFSUTAddFileEx("h", 5, 60, 0, 2, two, NULL);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(2, 2), SSF_FS_SLOT_SIZE, &slot));
    slot.extCount = 3;
    memset(_SSFFSUTSlotPtr(2, 2), 0xff, SSF_FS_SLOT_PROG_SIZE);
    _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(2, 2), SSF_FS_SLOT_PROG_SIZE);
    _SSFFSUTAddFile(0, "h", 4, 12);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckSize(&vol, "g", 11, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckSize(&vol, "h", 12, SSF_FS_OUTCOME_OLDER_VERSION);
    SSFFSUnmount(&vol);

    /* No complete version: absent (D78), entry freed, not listed */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddFile(1, "f", 2, 20);
    _SSFFSUTAddFile(1, "k", 3, 5);
    _SSFFSUTCorruptData(0, 0);
    _SSFFSUTCorruptData(1, 0);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "f");
    SSF_ASSERT(_SSFFSUTEntry(&vol, "f") == NULL);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.fileCount == 1);
    SSFFSUnmount(&vol);

    /* Three versions, newest bad: current 2, previous 1 */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddFile(1, "f", 2, 20);
    _SSFFSUTAddFile(2, "f", 3, 30);
    _SSFFSUTCorruptData(2, 0);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 20, SSF_FS_OUTCOME_OLDER_VERSION);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) && (ent->previous.sequence == 1));
    SSFFSUnmount(&vol);

    /* Duplicate extent from a relocation: a bad copy seen first, a good copy later */
    _SSFFSUTFormatted();
    _SSFFSUTAddFileEx("d", 9, 500, 3, 2, dup, NULL);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(2, 0), SSF_FS_SLOT_SIZE, &slot));
    slot.offset = _SSFFSUTAddData(0, &_ssfFSUTMem[(2u * SSF_FS_SECTOR_SIZE) + slot.offset],
                                  slot.length);
    (void)_SSFFSUTAddSlot(0, &slot);
    _SSFFSUTCorruptData(0, 0);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "d", 500, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "d");
    SSF_ASSERT((ent->current.ext[0].sector == 2) && (ent->current.ext[1].sector == 3));
    SSFFSUnmount(&vol);

    /* A void slot never counts; one cleared status bit, which may be decay, voids nothing */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddFile(1, "f", 2, 20);
    _SSFFSUTSlotPtr(1, 0)[SSF_FS_SLOT_PROG_SIZE] = 0xfeu;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 20, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    _SSFFSUTSlotPtr(1, 0)[SSF_FS_SLOT_PROG_SIZE] = 0xfcu;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests tombstones: they end a name, never let an older version resurface, and are kept   */
/* only while older records exist (D25, D79).                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountTomb(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    const SSFFSEntry_t *ent;

    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddTomb(1, "f", 2);
    _SSFFSUTAddTomb(1, "lone", 5);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "f");
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED));
    SSF_ASSERT((ent->tombSequence == 2) && (ent->tomb.sector == 1) && (ent->tomb.slot == 0));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "lone") == NULL);
    SSFFSStat(&vol, &stat);
    /* A needed tombstone counts as a pair (D97), so sector 1 (one slot of it and lone) has */
    /* nothing reclaimable */
    SSF_ASSERT((stat.fileCount == 0) &&
               (stat.reclaimableBytes == (SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU(10u) +
                                       _SSFFSUTDeadGaps(&vol))));
    SSFFSUnmount(&vol);

    /* A version above the tombstone is the file */
    _SSFFSUTAddFile(2, "f", 3, 30);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 30, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0);
    SSF_ASSERT(ent->flags & SSF_FS_ENTRY_TOMB_NEEDED);
    SSFFSUnmount(&vol);

    /* ... and when it decays the removed version does not come back */
    _SSFFSUTCorruptData(2, 0);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "f");
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the two header copies and two obsolete units (D96): no single flipped bit of the   */
/* header region loses a sector; both copies bad or both units programmed retire it.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountHeaderCopies(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t bit;
    uint8_t c;

    /* Layout: copy 0, copy 1, obsolete unit 0, obsolete unit 1, then slot 0 */
    SSF_ASSERT(SSF_FS_HEADER_COPY_OFFSET(0) == 0);
    SSF_ASSERT(SSF_FS_HEADER_COPY_OFFSET(1) == SSF_FS_HEADER_PROG_SIZE);
    SSF_ASSERT(SSF_FS_OBSOLETE_OFFSET(0) == (2u * SSF_FS_HEADER_PROG_SIZE));
    SSF_ASSERT(SSF_FS_OBSOLETE_OFFSET(1) ==
               ((2u * SSF_FS_HEADER_PROG_SIZE) + SSF_FS_PROGRAM_UNIT));
    SSF_ASSERT(SSF_FS_HEADER_REGION == (2u * (SSF_FS_HEADER_PROG_SIZE + SSF_FS_PROGRAM_UNIT)));

    /* Every single flipped bit of the header region keeps the sector's file */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "a", 1, 10);
    for (bit = 0; bit < (SSF_FS_HEADER_REGION * 8u); bit++)
    {
        _ssfFSUTMem[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckSize(&vol, "a", 10, SSF_FS_OUTCOME_OK);
        SSF_ASSERT(vol.sector[0].state == SSF_FS_SECTOR_DATA);
        SSFFSUnmount(&vol);
        _ssfFSUTMem[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    }

    /* A bad bit in both copies loses the sector */
    _ssfFSUTMem[SSF_FS_HEADER_COPY_OFFSET(0) + 5u] ^= 0x10u;
    _ssfFSUTMem[SSF_FS_HEADER_COPY_OFFSET(1) + 9u] ^= 0x01u;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "a");
    SSF_ASSERT(vol.sector[0].state == SSF_FS_SECTOR_NEEDS_ERASE);
    SSFFSUnmount(&vol);

    /* One programmed obsolete unit keeps the sector; both retire it */
    for (c = 0; c < 2u; c++)
    {
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(0, "a", 1, 10);
        memset(&_ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(c)], 0, SSF_FS_PROGRAM_UNIT);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckSize(&vol, "a", 10, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    memset(&_ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(0)], 0, SSF_FS_PROGRAM_UNIT);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "a");
    SSF_ASSERT(vol.sector[0].state == SSF_FS_SECTOR_NEEDS_ERASE);
    SSFFSUnmount(&vol);

    /* An unreadable copy 0 or obsolete unit is ignored while the other reads (DR11) */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "a", 1, 10);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, SSF_FS_HEADER_COPY_OFFSET(0)));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, SSF_FS_OBSOLETE_OFFSET(1)));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "a", 10, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    memset(&_ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(0)], 0, SSF_FS_PROGRAM_UNIT);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "a");
    SSFFSUnmount(&vol);
}

#if SSF_FS_UT_SECTORS_12 && SSF_FS_UT_FILE_12K
/* --------------------------------------------------------------------------------------------- */
/* Unit tests sector classification, erase counts and the Mount failure outcomes (D80).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountSectors(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSHeader_t hdr;
    SSFFSHeader_t mod;
    uint8_t *sector3 = &_ssfFSUTMem[3u * SSF_FS_SECTOR_SIZE];
    uint8_t k;

    /* Needs erase: garbage, older generation, obsolete unit programmed, unreadable header */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "a", 1, 10);
    _SSFFSUTAddFile(1, "b", 2, 10);
    _SSFFSUTAddFile(3, "c", 3, 10);
    memset(&_ssfFSUTMem[1u * SSF_FS_SECTOR_SIZE + SSF_FS_OBSOLETE_OFFSET(0)], 0,
           2u * SSF_FS_PROGRAM_UNIT);
    memset(&_ssfFSUTMem[2u * SSF_FS_SECTOR_SIZE], 0, 8);
    memset(&_ssfFSUTMem[2u * SSF_FS_SECTOR_SIZE + SSF_FS_HEADER_COPY_OFFSET(1)], 0, 8);
    SSF_ASSERT(_SSFFSUTGetHeader(3, &hdr));
    hdr.generation = 0;
    hdr.eraseCount = 7;
    _SSFFSUTSetHeader(3, &hdr);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "a", 10, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "b");
    _SSFFSUTCheckAbsent(&vol, "c");
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.needsEraseSectors == 3) && (stat.fileCount == 1));
    SSF_ASSERT(stat.reclaimableBytes == (3u * (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION)));
    SSF_ASSERT((stat.minEraseCount == 0) && (stat.maxEraseCount == 7));
    SSF_ASSERT(vol.sector[2].eraseCount == 7);
    SSFFSUnmount(&vol);
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "a", 1, 10);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, 0));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, SSF_FS_HEADER_COPY_OFFSET(1)));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "a");
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.needsEraseSectors == 1);
    SSFFSUnmount(&vol);

    /* A blank sector without a header needs an erase: a cut one may have left a weak bit. Its */
    /* erase count is the highest (D21)                                                        */
    _SSFFSUTFormatted();
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr));
    hdr.eraseCount = 9;
    _SSFFSUTSetHeader(0, &hdr);
    memset(sector3, 0xff, SSF_FS_SECTOR_SIZE);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSF_ASSERT((vol.sector[3].state == SSF_FS_SECTOR_NEEDS_ERASE) &&
               (vol.sector[3].eraseCount == 9));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.needsEraseSectors == 1) && (stat.minEraseCount == 0) &&
               (stat.maxEraseCount == 9));
    SSF_ASSERT(stat.freeBytes == (((SSF_FS_UT_SECTORS - 2u) * SSF_FS_EXTENT_MAX_LEN) -
                                  (2u * SSF_FS_SLOT_REGION)));
    SSFFSUnmount(&vol);

    /* MISMATCH for each header field of the volume's generation, and for any version 2; a max */
    /* file size above the build's, or one that differs between headers (audit 2 S10)       */
    for (k = 0; k < 11u; k++)
    {
        _SSFFSUTFormatted();
        SSF_ASSERT(_SSFFSUTGetHeader(1, &hdr));
        mod = hdr;
        switch (k)
        {
        case 0: mod.version = 2; mod.generation = 0; break;
        case 1: mod.flags = 0x80u; break;
        case 2: mod.programUnit = (SSF_FS_PROGRAM_UNIT == 1u) ? 2u : 1u; break;
        case 3: mod.sectorSize = SSF_FS_SECTOR_SIZE * 2u; break;
        case 4: mod.nameMaxLen = SSF_FS_NAME_MAX_LEN - 1u; break;
        case 5: mod.sectorCount = SSF_FS_UT_SECTORS + 1u; break;
        case 6: mod.sectorIndex = 0; break;
        case 7: mod.flags = SSF_FS_HEADER_FLAG_ENCRYPTED; break;
        case 9: mod.maxFileSize = SSF_FS_MAX_FILE_SIZE + 1u; break;
        case 10: mod.maxFileSize = SSF_FS_MAX_FILE_SIZE - 1u; break;
        default: break;
        }
        _SSFFSUTSetHeader(1, &mod);
        SSF_ASSERT(_SSFFSUTMount(&vol, (k == 8u) ? (SSF_FS_UT_SECTORS - 1u) : SSF_FS_UT_SECTORS,
                                 &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);
    }

    /* The limit C11: Format over another format version is OK, but Mount still finds the old one */
    _SSFFSUTFormatted();
    for (k = 0; k < SSF_FS_UT_SECTORS; k++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(k, &hdr));
        hdr.version = 2;
        _SSFFSUTSetHeader(k, &hdr);
    }
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);

    /* KEY: encrypted volume and no key */
    _SSFFSUTFormatted();
    for (k = 0; k < SSF_FS_UT_SECTORS; k++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(k, &hdr));
        hdr.flags = SSF_FS_HEADER_FLAG_ENCRYPTED;
        _SSFFSUTSetHeader(k, &hdr);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_KEY);
}
#endif /* SSF_FS_UT_SECTORS_12 && SSF_FS_UT_FILE_12K */

/* --------------------------------------------------------------------------------------------- */
/* Names each unit test file "nNN" (NN = n), or with prefix p.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTName(char *name, char p, uint16_t n)
{
    uint8_t at = 3u;

    name[0] = p;
    name[1] = (char)('0' + ((n / 10u) % 10u));
    name[2] = (char)('0' + (n % 10u));
    /* The hundreds, if any, follow */
    for (n /= 100u; n != 0; n /= 10u) name[at++] = (char)('0' + (n % 10u));
    name[at] = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the index capacity rule (D79) and Mount rounds over many names (D81).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountCapacity(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint16_t n;
    uint16_t count;
    uint32_t seq = 1;

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 1u, 1u) == false) return;

    /* Exactly the limit mounts, one more is TOO_MANY_FILES */
    _SSFFSUTFormatted();
    for (n = 0; n < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTAddFile((uint16_t)(n % SSF_FS_UT_SECTORS), name, seq++, 1);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.fileCount == SSF_FS_MAX_FILES);
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    _SSFFSUTAddFile(0, "x", seq++, 1);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_TOO_MANY_FILES);

    /* Names with nothing to keep never count, even when they sort first */
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    for (n = 0; n < 3u; n++)
    {
        _SSFFSUTName(name, '0', n);
        _SSFFSUTAddFile(3, name, seq++, 4);
        _SSFFSUTCorruptData(3, (uint16_t)(_ssfFSUTSlotNext[3] - 1u));
        _SSFFSUTName(name, '1', n);
        _SSFFSUTAddTomb(3, name, seq++);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    name[0] = 0;
    count = 0;
    while (SSFFSListNext(&vol, name, sizeof(name), NULL, NULL)) count++;
    SSF_ASSERT(count == SSF_FS_MAX_FILES);
    SSFFSUnmount(&vol);

    /* Nor when they sort after a full index (FS-4); a name to keep there still fails */
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    _SSFFSUTAddTomb(3, "z0", seq++);
    _SSFFSUTAddFile(3, "z1", seq++, 4);
    _SSFFSUTCorruptData(3, (uint16_t)(_ssfFSUTSlotNext[3] - 1u));
    _SSFFSUTAddTomb(2, "z0", seq++);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.fileCount == SSF_FS_MAX_FILES);
    for (n = 0; n < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTCheckSize(&vol, name, 1, SSF_FS_OUTCOME_OK);
    }
    _SSFFSUTCheckAbsent(&vol, "z0");
    _SSFFSUTCheckAbsent(&vol, "z1");
    SSFFSUnmount(&vol);
    _SSFFSUTAddFile(1, "z2", seq++, 1);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_TOO_MANY_FILES);

    /* Limit - 1 files + 1 needed tombstone mount; + 2 too, without the removed names (N1-01) */
    _SSFFSUTFormatted();
    for (n = 0; (n + 1u) < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTAddFile((uint16_t)(n % SSF_FS_UT_SECTORS), name, seq++, 1);
    }
    _SSFFSUTAddFile(0, "t1", seq++, 1);
    _SSFFSUTAddTomb(1, "t1", seq++);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.fileCount == (SSF_FS_MAX_FILES - 1u));
    SSFFSUnmount(&vol);
    _SSFFSUTAddFile(0, "t2", seq++, 1);
    _SSFFSUTAddTomb(1, "t2", seq++);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.fileCount == (SSF_FS_MAX_FILES - 1u));
    _SSFFSUTCheckAbsent(&vol, "t1");
    _SSFFSUTCheckAbsent(&vol, "t2");
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Write/read test data                                                                          */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _ssfFSUTData[SSF_FS_MAX_FILE_SIZE + 1u];
static uint8_t _ssfFSUTRead[SSF_FS_MAX_FILE_SIZE + 1u];

/* --------------------------------------------------------------------------------------------- */
/* Fills _ssfFSUTData[0..len) with a pattern derived from seed; returns _ssfFSUTData.            */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t *_SSFFSUTPattern(size_t len, uint8_t seed)
{
    size_t j;

    for (j = 0; j < len; j++) _ssfFSUTData[j] = (uint8_t)((j * 7u) + seed + (j >> 8));
    return _ssfFSUTData;
}

/* --------------------------------------------------------------------------------------------- */
/* Formats sectorCount sectors of a fresh simulator and mounts them.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFresh(SSFFSVol_t *vol, uint16_t sectorCount)
{
    SSFFSOutcome_t outcome;

    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, sectorCount, _ssfFSUTKeyOpt,
                           SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt),
                           NULL));
    SSF_ASSERT(_SSFFSUTMount(vol, sectorCount, &outcome));
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts sectorCount sectors of the current simulator memory (must succeed, write nothing).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemountRaw(SSFFSVol_t *vol, uint16_t sectorCount)
{
    SSFFSOutcome_t outcome;

    SSF_ASSERT(_SSFFSUTMount(vol, sectorCount, &outcome));
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts and mounts vol again (Mount must succeed and write nothing).                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemount(SSFFSVol_t *vol)
{
    SSFFSOutcome_t outcome;
    uint16_t count = vol->sectorCount;

    SSFFSUnmount(vol);
    SSF_ASSERT(_SSFFSUTMount(vol, count, &outcome));
    SSF_ASSERT(_SSFFSCheckForTest(vol));
}

/* --------------------------------------------------------------------------------------------- */
/* Writes len pattern bytes (seed) to nameStr and asserts the outcome.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTWrite(SSFFSVol_t *vol, const char *nameStr, size_t len, uint8_t seed,
                          SSFFSOutcome_t expect)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    bool result;

    result = SSFFSWriteFile(vol, nameStr, _SSFFSUTPattern(len, seed), len, &outcome);
    SSF_ASSERT(outcome == expect);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts ReadFile of nameStr returns len pattern bytes (seed) with outcome.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckRead(SSFFSVol_t *vol, const char *nameStr, size_t len, uint8_t seed,
                              SSFFSOutcome_t expect)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    size_t readLen = 0x5a5au;

    memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
    SSF_ASSERT(SSFFSReadFile(vol, nameStr, _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &readLen,
                             &outcome));
    SSF_ASSERT((outcome == expect) && (readLen == len));
    SSF_ASSERT(memcmp(_ssfFSUTRead, _SSFFSUTPattern(len, seed), len) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the absolute simulator offset of the first data byte of nameStr's current version.    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTDataAt(const SSFFSVol_t *vol, const char *nameStr)
{
    const SSFFSEntry_t *ent = _SSFFSUTEntry(vol, nameStr);
    SSFFSSlot_t slot;

    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_HAS_CURRENT));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(ent->current.ext[0].sector,
                                                        ent->current.ext[0].slot),
                                        SSF_FS_SLOT_SIZE, &slot));
    return (uint32_t)(ent->current.ext[0].sector * SSF_FS_SECTOR_SIZE) + slot.offset;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the index of a fresh volume: names 'n' 0 to SSF_FS_MAX_FILES - 1, 8 bytes, seed n; the  */
/* last written, *lastOut, has one record. Unmounts it.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFullIndex(SSFFSVol_t *vol, char *lastOut, uint32_t *dataAtOut,
                              uint32_t *slotAtOut)
{
    const SSFFSEntry_t *ent;
    uint16_t n;

    _SSFFSUTFresh(vol, SSF_FS_UT_SECTORS);
    for (n = 0; n < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(lastOut, 'n', n);
        SSF_ASSERT(_SSFFSUTWrite(vol, lastOut, 8u, (uint8_t)n, SSF_FS_OUTCOME_OK));
    }
    ent = _SSFFSUTEntry(vol, lastOut);
    SSF_ASSERT(ent != NULL);
    *dataAtOut = _SSFFSUTDataAt(vol, lastOut);
    *slotAtOut = (uint32_t)(_SSFFSUTSlotPtr(ent->current.ext[0].sector,
                                            ent->current.ext[0].slot) - _ssfFSUTMem);
    SSFFSUnmount(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every name 'n' of _SSFFSUTFullIndex reads back, the last with seed lastSeed.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckFullIndex(SSFFSVol_t *vol, uint8_t lastSeed)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSStat_t stat;
    uint16_t n;

    for (n = 0; n < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTCheckRead(vol, name, 8u,
                          (n == (SSF_FS_MAX_FILES - 1u)) ? lastSeed : (uint8_t)n,
                          SSF_FS_OUTCOME_OK);
    }
    SSFFSStat(vol, &stat);
    SSF_ASSERT(stat.fileCount == SSF_FS_MAX_FILES);
}

/* --------------------------------------------------------------------------------------------- */
/* Flips bit 0 of the unit test memory at offset, without the simulator: a weak cell that reads */
/* wrong until flipped back.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWeakCell(uint32_t offset)
{
    _ssfFSUTMem[offset] ^= 0x01u;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one wrong read at Mount on a full index (audit FS-25): a slot read is read again;  */
/* so is data whose check failed; a file whose data still failed (a weak cell) is held as a      */
/* suspect and checked again before a new name takes its entry, so flash never holds more names */
/* than SSF_FS_MAX_FILES and a later Mount succeeds.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountSuspect(void)
{
    static const uint8_t *const keys[] =
    {
        NULL,
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKey,
#endif
    };
    SSFFSVol_t vol;
    SSFFSSimCounters_t counters;
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    char last[SSF_FS_NAME_MAX_LEN + 1];
    uint32_t dataAt;
    uint32_t slotAt;
    size_t k;
    uint32_t r;
    uint8_t kind;

    if (SSF_FS_UT_INDEX_FITS(5u, 8u) == false) return;

    for (k = 0; k < (sizeof(keys) / sizeof(keys[0])); k++)
    {
        _ssfFSUTKeyOpt = keys[k];
        for (kind = 0; kind < 2u; kind++)
        {
            /* A slot read that fails or returns a flipped bit once, at each of Mount's reads of */
            /* the slot, is read again                                                          */
            for (r = 0; ; r++)
            {
                _SSFFSUTFullIndex(&vol, last, &dataAt, &slotAt);
                SSFFSSimReadFaultAt(&_ssfFSUTSim, slotAt + 9u, r, (SSFFSSimReadFault_t)kind);
                _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
                SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                if (counters.readFaults == 0) break;
                _SSFFSUTCheckFullIndex(&vol, (uint8_t)(SSF_FS_MAX_FILES - 1u));
                SSFFSUnmount(&vol);
            }
            SSF_ASSERT(r >= 2u);
            SSFFSUnmount(&vol);

            /* A data read wrong once is read again: the file stays */
            _SSFFSUTFullIndex(&vol, last, &dataAt, &slotAt);
            SSFFSSimReadFaultAt(&_ssfFSUTSim, dataAt + 3u, 0, (SSFFSSimReadFault_t)kind);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSF_ASSERT(counters.readFaults == 1u);
            _SSFFSUTCheckFullIndex(&vol, (uint8_t)(SSF_FS_MAX_FILES - 1u));
            SSFFSUnmount(&vol);

            /* A weak cell in the data at Mount: the file reads absent this mount; a new name    */
            /* gets TOO_MANY_FILES once the check, itself read wrong once, finds it again        */
            _SSFFSUTFullIndex(&vol, last, &dataAt, &slotAt);
            _SSFFSUTWeakCell(dataAt + 3u);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _SSFFSUTWeakCell(dataAt + 3u);
            _SSFFSUTCheckAbsent(&vol, last);
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSFFSSimReadFaultAt(&_ssfFSUTSim, dataAt + 3u, 0, (SSFFSSimReadFault_t)kind);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_TOO_MANY_FILES) ==
                       false);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSF_ASSERT(counters.readFaults == 1u);
            _SSFFSUTCheckFullIndex(&vol, (uint8_t)(SSF_FS_MAX_FILES - 1u));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckFullIndex(&vol, (uint8_t)(SSF_FS_MAX_FILES - 1u));
            _SSFFSUTCheckAbsent(&vol, "new");
            SSFFSUnmount(&vol);

            /* Same, then the suspect's own name is written: the new version wins */
            _SSFFSUTFullIndex(&vol, last, &dataAt, &slotAt);
            _SSFFSUTWeakCell(dataAt + 3u);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _SSFFSUTWeakCell(dataAt + 3u);
            _SSFFSUTCheckAbsent(&vol, last);
            SSF_ASSERT(_SSFFSUTWrite(&vol, last, 8u, 77u, SSF_FS_OUTCOME_OK));
            _SSFFSUTCheckFullIndex(&vol, 77u);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_TOO_MANY_FILES) ==
                       false);
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckFullIndex(&vol, 77u);
            SSFFSUnmount(&vol);
        }

        /* t's entry held by a needed tombstone, its newer version's data weak at Mount: the */
        /* release that frees the entry for a new name leaves it a suspect, checked again    */
        /* (that check read wrong once)                                                      */
        for (kind = 0; kind < 2u; kind++)
        {
            _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
            for (r = 0; r < (SSF_FS_MAX_FILES - 2u); r++)
            {
                _SSFFSUTName(last, 'n', (uint16_t)r);
                SSF_ASSERT(_SSFFSUTWrite(&vol, last, 8u, (uint8_t)r, SSF_FS_OUTCOME_OK));
            }
            SSF_ASSERT(_SSFFSUTWrite(&vol, "t", 8u, 1u, SSF_FS_OUTCOME_OK));
            slotAt = _SSFFSUTEntry(&vol, "t")->current.ext[0].sector;
            SSF_ASSERT(SSFFSRemove(&vol, "t", NULL));
            for (r = 0; vol.activeSector == slotAt; r++)
            { SSF_ASSERT(_SSFFSUTWrite(&vol, "big", 3000u, (uint8_t)r, SSF_FS_OUTCOME_OK)); }
            SSF_ASSERT(_SSFFSUTWrite(&vol, "t", 8u, 2u, SSF_FS_OUTCOME_OK));
            dataAt = _SSFFSUTDataAt(&vol, "t");
            SSF_ASSERT((dataAt / SSF_FS_SECTOR_SIZE) != slotAt);
            SSF_ASSERT(_SSFFSUTEntry(&vol, "t")->flags & SSF_FS_ENTRY_TOMB_NEEDED);
            SSFFSUnmount(&vol);
            _SSFFSUTWeakCell(dataAt + 3u);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _SSFFSUTWeakCell(dataAt + 3u);
            _SSFFSUTCheckAbsent(&vol, "t");
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSFFSSimReadFaultAt(&_ssfFSUTSim, dataAt + 3u, 0, (SSFFSSimReadFault_t)kind);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_TOO_MANY_FILES) ==
                       false);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSF_ASSERT(counters.readFaults == 1u);
            _SSFFSUTCheckRead(&vol, "t", 8u, 2u, SSF_FS_OUTCOME_OK);
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckRead(&vol, "t", 8u, 2u, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckAbsent(&vol, "new");
            SSFFSUnmount(&vol);
        }

        /* Data that stays bad: the check finds it bad again and the new name takes the entry */
        _SSFFSUTFullIndex(&vol, last, &dataAt, &slotAt);
        SSFFSSimFlipBit(&_ssfFSUTSim, dataAt + 3u, 0);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, last);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, last);
        _SSFFSUTCheckRead(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a suspect (weak data at Mount) made in one round of Mount's index build (FS-25): a */
/* name of a later round takes a free entry, not the suspect's, so the suspect is still checked  */
/* before a new name.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountSuspectRounds(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint64_t seq = 1;
    uint16_t n;

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 1u, 4u) == false) return;

    /* Sector 0, scanned first: a, f03 (misread at Mount), f04 (a deletion record with nothing */
    /* to keep); then MAX_FILES - 2 names to keep, so the first round leaves one for a second  */
    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "a", seq++, 4);
    _SSFFSUTAddFile(0, "f03", seq++, 4);
    _SSFFSUTAddTomb(0, "f04", seq++);
    for (n = 0; (n + 2u) < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTAddFile((uint16_t)(1u + (n % (SSF_FS_UT_SECTORS - 1u))), name, seq++, 4);
    }
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(0, 1), SSF_FS_SLOT_SIZE, &slot));
    _SSFFSUTWeakCell((uint32_t)slot.offset + 1u);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTWeakCell((uint32_t)slot.offset + 1u);
    _SSFFSUTCheckAbsent(&vol, "f03");

    /* The new name finds f03 back and the index full */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_TOO_MANY_FILES) == false);
    _SSFFSUTCheckSize(&vol, "f03", 4, SSF_FS_OUTCOME_OK);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckSize(&vol, "f03", 4, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "new");
    SSFFSUnmount(&vol);

    /* f03 (misread) and MAX_FILES - 1 names to keep fill the first round; zz, a deletion record */
    /* with nothing to keep, comes in a second with only the suspect's entry left: it skips it  */
    _SSFFSUTFormatted();
    seq = 1;
    _SSFFSUTAddFile(0, "f03", seq++, 4);
    for (n = 0; (n + 1u) < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTAddFile((uint16_t)(1u + (n % (SSF_FS_UT_SECTORS - 1u))), name, seq++, 4);
    }
    _SSFFSUTAddTomb(0, "zz", seq++);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(0, 0), SSF_FS_SLOT_SIZE, &slot));
    _SSFFSUTWeakCell((uint32_t)slot.offset + 1u);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTWeakCell((uint32_t)slot.offset + 1u);
    _SSFFSUTCheckAbsent(&vol, "f03");
    SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8u, 99u, SSF_FS_OUTCOME_TOO_MANY_FILES) == false);
    _SSFFSUTCheckSize(&vol, "f03", 4, SSF_FS_OUTCOME_OK);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckSize(&vol, "f03", 4, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* The same with f03's data bad for good and zz a file to keep: zz takes the suspect's */
    /* entry and Mount succeeds                                                            */
    _SSFFSUTFormatted();
    seq = 1;
    _SSFFSUTAddFile(0, "f03", seq++, 4);
    _SSFFSUTCorruptData(0, 0);
    for (n = 0; (n + 1u) < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTAddFile((uint16_t)(1u + (n % (SSF_FS_UT_SECTORS - 1u))), name, seq++, 4);
    }
    _SSFFSUTAddFile(0, "zz", seq++, 4);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "f03");
    _SSFFSUTCheckSize(&vol, "zz", 4, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the simulator's program + erase op count.                                             */
/* --------------------------------------------------------------------------------------------- */
/* Unit tests the data bottom of a sector with a slot that does not decode (plan 27.2): Mount    */
/* lowers it to the lowest programmed or unreadable byte of the gap, so no later write programs  */
/* over the lost slot's data (DR01).                                                             */
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a CRC-valid slot whose data lies in the slot table, at its own slot (audit S06):   */
/* Mount treats it as lost (no file, data bottom unchanged); Stat, writes and reclaim work.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountSlotOverlap(void)
{
    static const uint8_t head[4] = { 0x5au, 0x00u, 0x00u, 0x01u };
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSStat_t stat;
    uint32_t bottom;
    uint16_t i;
    uint16_t k;
    uint8_t j;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    k = vol.sector[i].slotCount;
    bottom = vol.sector[i].dataBottom;
    SSFFSUnmount(&vol);

    /* "x": newest sequence, 4 data bytes at its own slot position (they read 5a 00 00 01) */
    memset(&slot, 0, sizeof(slot));
    slot.name[0] = 'x';
    slot.extCount = 1;
    slot.sequence = 1000;
    slot.length = sizeof(head);
    slot.offset = (uint16_t)(SSF_FS_HEADER_REGION + ((uint32_t)k * SSF_FS_SLOT_REGION));
    slot.extCRC = SSFCRC32(head, sizeof(head), SSF_CRC32_INITIAL);
    slot.fileCRC = slot.extCRC;
    _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_PROG_SIZE);
    SSF_ASSERT(memcmp(_SSFFSUTSlotPtr(i, k), head, sizeof(head)) == 0);

    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "x");
    SSF_ASSERT((vol.sector[i].slotCount == (k + 1u)) && (vol.sector[i].dataBottom <= bottom));
    SSFFSStat(&vol, &stat);
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    for (j = 0; j < 40u; j++)
    {
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 900, j, SSF_FS_OUTCOME_OK));
        SSFFSStat(&vol, &stat);
    }
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "x");
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "b", 900, 39, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests ReadFile with the index pointing at the wrong slot (audit I05): another file's    */
/* slot reads CORRUPT, not that file's data; the file's own older slot is not taken for the      */
/* current version (CORRUPT, then the fallback reports OLDER_VERSION).                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReadWrongSlot(void)
{
    SSFFSVol_t vol;
    SSFFSEntry_t *ent;
    SSFFSOutcome_t outcome;
    size_t readLen;

    /* Another file's slot, same length */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 100, 2, SSF_FS_OUTCOME_OK));
    ent = (SSFFSEntry_t *)_SSFFSUTEntry(&vol, "a");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0);
    ent->current.ext[0] = _SSFFSUTEntry(&vol, "b")->current.ext[0];
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSReadFile(&vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                             &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_CORRUPT);
    SSFFSUnmount(&vol);

    /* The file's own previous version's slot */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 3, SSF_FS_OUTCOME_OK));
    ent = (SSFFSEntry_t *)_SSFFSUTEntry(&vol, "a");
    SSF_ASSERT(ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS);
    ent->current.ext[0] = ent->previous.ext[0];
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OLDER_VERSION);
    SSFFSUnmount(&vol);
}

#define SSF_FS_UT_SAME_LEN (100u)
#define SSF_FS_UT_SAME_OVER (64u)

/* --------------------------------------------------------------------------------------------- */
/* Sets the length of nameStr's indexed slot (extent 0) to its length + delta, CRC valid.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSetSlotLength(const SSFFSVol_t *vol, const char *nameStr, int32_t delta)
{
    const SSFFSEntry_t *ent = _SSFFSUTEntry(vol, nameStr);
    SSFFSSlot_t slot;
    uint8_t *p;

    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_HAS_CURRENT));
    p = _SSFFSUTSlotPtr(ent->current.ext[0].sector, ent->current.ext[0].slot);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(p, SSF_FS_SLOT_SIZE, &slot));
    slot.length = (uint16_t)((int32_t)slot.length + delta);
    _SSFFSSlotEncodeForTest(&slot, p, SSF_FS_SLOT_PROG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a write of unchanged data after the indexed slot's length changed since Mount     */
/* (audit 5 S13): longer, the compare stays within the caller's data (ASan build: no report);    */
/* shorter, the bytes match but the version reads CORRUPT. Both write a new version, never      */
/* UNCHANGED, and the file then reads back OK.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSameSlotChanged(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint8_t data[SSF_FS_UT_SAME_LEN];   /* Exact size, so an over-read leaves the buffer */
    int32_t delta[2] = { (int32_t)SSF_FS_UT_SAME_OVER, -5 };
    uint8_t c;

    for (c = 0; c < 2u; c++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        /* "z" first, so "a"'s data lies below it and a longer slot stays in the sector */
        SSF_ASSERT(_SSFFSUTWrite(&vol, "z", 2u * SSF_FS_UT_SAME_OVER, 7, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_SAME_LEN, 1, SSF_FS_OUTCOME_OK));
        memcpy(data, _SSFFSUTPattern(SSF_FS_UT_SAME_LEN, 1), sizeof(data));
        _SSFFSUTSetSlotLength(&vol, "a", delta[c]);
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT(SSFFSWriteFile(&vol, "a", data, sizeof(data), &outcome));
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_SAME_LEN, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "z", 2u * SSF_FS_UT_SAME_OVER, 7, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

#define SSF_FS_UT_UNDER_SECTORS (4u)

/* --------------------------------------------------------------------------------------------- */
/* Writes b and c over vol until one is refused (DEVICE, only if isUnder), remounts, writes      */
/* again; a, if isKept, reads back throughout. Returns true if a write was refused.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTUnderstatedRun(SSFFSVol_t *vol, bool isUnder, bool isKept)
{
    SSFFSOutcome_t outcome;
    bool isRefused = false;
    uint16_t j;
    uint16_t len;

    /* Writes until one is refused (only after an understated count) */
    for (j = 0; j < 200u; j++)
    {
        len = (uint16_t)(500u + ((j * 37u) % 1000u));
        outcome = SSF_FS_OUTCOME_MAX;
        if (SSFFSWriteFile(vol, (j & 1u) ? "b" : "c", _SSFFSUTPattern(len, (uint8_t)j), len,
                           &outcome) == false)
        {
            SSF_ASSERT(isUnder && (outcome == SSF_FS_OUTCOME_DEVICE));
            isRefused = true;
            break;
        }
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        if (isKept) _SSFFSUTCheckRead(vol, "a", 3000, 1, SSF_FS_OUTCOME_OK);
    }

    /* A remount counts live bytes again */
    _SSFFSUTRemount(vol);
    SSF_ASSERT(_SSFFSCheckForTest(vol));
    if (isKept) _SSFFSUTCheckRead(vol, "a", 3000, 1, SSF_FS_OUTCOME_OK);
    for (j = 0; j < 20u; j++)
    {
        len = (uint16_t)(500u + ((j * 53u) % 1000u));
        SSF_ASSERT(_SSFFSUTWrite(vol, (j & 1u) ? "b" : "c", len, (uint8_t)j, SSF_FS_OUTCOME_OK));
    }
    if (isKept) _SSFFSUTCheckRead(vol, "a", 3000, 1, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(vol);
    return isRefused;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests understated live bytes (audit S04): a reclaim may size its destination too small;  */
/* the copy then fails DEVICE with nothing programmed instead of running into the slot table,    */
/* and a remount recovers. A slot read failing once during Mount, which understated them, is     */
/* now read again (FS-25): the count stays exact; the understated count is then made directly.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTUnderstatedLive(void)
{
    SSFFSVol_t vol;
    uint32_t at;
    uint32_t n;
    uint16_t sector;

    _SSFFSUTFresh(&vol, SSF_FS_UT_UNDER_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 3000, 1, SSF_FS_OUTCOME_OK));
    sector = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    at = (uint32_t)(_SSFFSUTSlotPtr(sector, _SSFFSUTEntry(&vol, "a")->current.ext[0].slot) -
                    _ssfFSUTMem);
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (n = 0; n < 12u; n++)
    {
        _SSFFSUTSimInit();
        memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
        SSFFSSimReadFaultAt(&_ssfFSUTSim, at, n, SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_UNDER_SECTORS);
        SSFFSSimReadFaultAt(&_ssfFSUTSim, at, SSF_FS_UT_NO_CUT, SSF_FS_SIM_READ_FAULT_FAIL);
        SSF_ASSERT(_SSFFSCheckForTest(&vol) && (_SSFFSUTEntry(&vol, "a") != NULL));
        SSF_ASSERT(_SSFFSUTUnderstatedRun(&vol, false, true) == false);
    }

    /* a's data left out of its sector's live count, as a slot missed by the count would; not */
    /* 0, which reclaim counts again (FS-16)                                                   */
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_UNDER_SECTORS);
    SSF_ASSERT(vol.sector[sector].liveBytes > SSF_FS_SLOT_REGION);
    vol.sector[sector].liveBytes = SSF_FS_SLOT_REGION;
    SSF_ASSERT(_SSFFSCheckForTest(&vol) == false);
    SSF_ASSERT(_SSFFSUTUnderstatedRun(&vol, true, true));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts vol's live bytes are those a Mount of the flash as it is now counts.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckLive(const SSFFSVol_t *vol)
{
    SSFFSVol_t other;
    uint16_t i;

    /* Mount only reads, so vol stays mounted */
    _SSFFSUTRemountRaw(&other, vol->sectorCount);
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state != SSF_FS_SECTOR_DATA) continue;
        SSF_ASSERT(vol->sector[i].liveBytes == other.sector[i].liveBytes);
    }
    SSFFSUnmount(&other);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a slot that decays while the volume is mounted (FS-1): once its version is         */
/* replaced, falls back or is removed, its bytes no longer count as live, so no later reclaim    */
/* of its sector finds live bytes left over.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDecayedLive(void)
{
    static const uint16_t sizes[] = { 1u, 500u, 3000u, 4500u };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    uint16_t len;
    uint16_t j;
    uint8_t how;
    uint8_t z;
    uint8_t x;
    uint8_t extents;

    for (how = 0; how < 3u; how++)
    {
        for (z = 0; z < (sizeof(sizes) / sizeof(sizes[0])); z++)
        {
            extents = 1u;
            for (x = 0; x < extents; x++)
            {
                _SSFFSUTFresh(&vol, SSF_FS_UT_UNDER_SECTORS);
                SSF_ASSERT(_SSFFSUTWrite(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK));
                SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
                SSF_ASSERT(_SSFFSUTWrite(&vol, "a", sizes[z], 2, SSF_FS_OUTCOME_OK));
                _SSFFSUTCheckLive(&vol);

                /* One bit of a slot of "a" decays */
                extents = SSF_FS_VER_EXT_COUNT(&_SSFFSUTEntry(&vol, "a")->current);
                loc = _SSFFSUTEntry(&vol, "a")->current.ext[x];
                SSFFSSimFlipBit(&_ssfFSUTSim, (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) -
                                                         _ssfFSUTMem) + 6u, 0);
                if (how == 0)
                { SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 600, 3, SSF_FS_OUTCOME_OK)); }
                else if (how == 1u)
                { _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OLDER_VERSION); }
                else SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome));
                _SSFFSUTCheckLive(&vol);

                /* Every sector is reclaimed, some more than once */
                for (j = 0; j < 60u; j++)
                {
                    len = (uint16_t)(300u + ((j * 37u) % 700u));
                    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", len, (uint8_t)j, SSF_FS_OUTCOME_OK));
                }
                _SSFFSUTCheckRead(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK);
                _SSFFSUTCheckLive(&vol);
                SSFFSUnmount(&vol);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts "a" reads the 100-byte version (seed 1) as OLDER_VERSION if isFallback, else absent.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckFallback(SSFFSVol_t *vol, bool isFallback)
{
    if (isFallback) _SSFFSUTCheckRead(vol, "a", 100, 1, SSF_FS_OUTCOME_OLDER_VERSION);
    else _SSFFSUTCheckAbsent(vol, "a");
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim of a live extent whose data decays after Mount (FS-5).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDecayedData(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    uint16_t len = 0;
    uint16_t j;
    uint8_t hasPrev;
    bool isFallback;
    char name[SSF_FS_NAME_MAX_LEN + 1];

    /* Two sectors: every write after the decay succeeds; "a" falls back to its previous      */
    /* version, in the reclaimed sector or not, as a read or a remount finds (FS-11)          */
    for (hasPrev = 0; hasPrev < 2u; hasPrev++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_MIN_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK));
        if (hasPrev != 0u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 1000, 2, SSF_FS_OUTCOME_OK));
        loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
        isFallback = (hasPrev != 0u);
        /* Both versions in one sector: the layout FS-11 is about */
        SSF_ASSERT((hasPrev == 0u) ||
                   (_SSFFSUTEntry(&vol, "a")->previous.ext[0].sector == loc.sector));
        _SSFFSUTCorruptData(loc.sector, loc.slot);
        for (j = 0; j < 60u; j++)
        {
            len = (uint16_t)(300u + ((j * 37u) % 700u));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", len, (uint8_t)j, SSF_FS_OUTCOME_OK));
        }
        _SSFFSUTCheckRead(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "b", len, (uint8_t)(j - 1u), SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckFallback(&vol, isFallback);
        _SSFFSUTCheckLive(&vol);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK);
        if (isFallback) _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        else _SSFFSUTCheckAbsent(&vol, "a");
        SSFFSUnmount(&vol);
    }

    /* The previous version in another sector: one reclaim of the decayed version's sector   */
    /* makes it current (OLDER_VERSION) without a remount                                    */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "keep", 1, 3000);
    _SSFFSUTAddFile(0, "a", 2, 100);
    _SSFFSUTAddFile(1, "a", 3, 1000);
    _SSFFSUTAddFile(1, "g", 4, 2000);
    _SSFFSUTAddFile(2, "g", 5, 2000);
    for (j = 3; j < (SSF_FS_UT_SECTORS - 1u); j++)
    {
        _SSFFSUTName(name, 'f', j);
        _SSFFSUTAddFile(j, name, 5u + j, 3800);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCorruptData(1, 0);
    /* Only reclaim of sector 1, which holds the most to reclaim, makes room */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.ext[0].sector == 0u);
    _SSFFSUTCheckSize(&vol, "a", 100, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckSize(&vol, "keep", 3000, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "g", 2000, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckLive(&vol);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckSize(&vol, "a", 100, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that reclaim keeps the previous version of a decayed file while its destination is */
/* still being erased (case 1), as it does once the erase is done (case 0) (F5-03). Sector 0 is  */
/* full of old records of "a", which makes "a" the first file moved: a copy ends the erase.      */
/* Sector 1 holds the last two versions of "a", and the others are full, so a write moves what   */
/* is live in sector 1 to sector 0.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTErasingFallback(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    /* As many 1 byte records as a sector holds */
    const uint32_t slots = (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION) /
                           (SSF_FS_SLOT_REGION + SSF_FS_PROGRAM_UNIT);
    uint32_t seq;
    uint16_t j;
    uint8_t busy;

    for (busy = 0; busy < 2u; busy++)
    {
        _SSFFSUTFormatted();
        for (seq = 1; seq <= slots; seq++) _SSFFSUTAddFile(0, "a", seq, 1);
        for (j = 2; j < SSF_FS_UT_SECTORS; j++)
        {
            _SSFFSUTName(name, 'f', j);
            _SSFFSUTAddFile(j, name, seq++, 3700);
        }
        _SSFFSUTAddFile(1, "g", seq++, 2400);
        _SSFFSUTAddFile(1, "g", seq++, 700);
        _SSFFSUTAddFile(1, "a", seq++, 40);
        _SSFFSUTAddFile(1, "a", seq++, 41);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        SSF_ASSERT((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_HAS_PREVIOUS) != 0);
        _SSFFSUTCorruptData(1, 3);

        SSFFSSimSetEraseBusy(&_ssfFSUTSim, (busy != 0u) ? 1000000ul : 0ul);
        SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        SSF_ASSERT((vol.sector[0].state == SSF_FS_SECTOR_ERASING) == (busy != 0u));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 2000, 3, SSF_FS_OUTCOME_OK));
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);

        SSF_ASSERT(_SSFFSUTEntry(&vol, "a") != NULL);
        SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.ext[0].sector == 0u);
        _SSFFSUTCheckSize(&vol, "a", 40, SSF_FS_OUTCOME_OLDER_VERSION);
        _SSFFSUTCheckLive(&vol);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckSize(&vol, "a", 40, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckSize(&vol, "g", 700, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "new", 2000, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts an image-built nameStr (byte j = fill + j) reads back len bytes with outcome expect.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckImageFileAs(SSFFSVol_t *vol, const char *nameStr, size_t len,
                                     uint8_t fill, SSFFSOutcome_t expect)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    size_t readLen = 0x5a5au;
    size_t j;

    SSF_ASSERT(SSFFSReadFile(vol, nameStr, _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &readLen,
                             &outcome));
    SSF_ASSERT((outcome == expect) && (readLen == len));
    for (j = 0; j < len; j++) SSF_ASSERT(_ssfFSUTRead[j] == (uint8_t)(fill + j));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts an image-built nameStr (byte j = fill + j) reads back len bytes OK.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckImageFile(SSFFSVol_t *vol, const char *nameStr, size_t len, uint8_t fill)
{
    _SSFFSUTCheckImageFileAs(vol, nameStr, len, fill, SSF_FS_OUTCOME_OK);
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the image of _SSFFSUTDecayedSource: "a" in sector 1 and its relocation copy (a cut    */
/* before sector 1 was marked obsolete) in sector 0; reclaim of sector 1 alone makes room for    */
/* 3900 bytes. Mounts it, with "a" indexed at its source.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDecayedSourceImage(SSFFSVol_t *vol)
{
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint16_t j;

    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "keep", 1, 3000);
    _SSFFSUTAddFile(1, "a", 3, 300);
    _SSFFSUTAddFile(0, "a", 3, 300);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(0, 1), SSF_FS_SLOT_SIZE, &slot));
    slot.flags = SSF_FS_SLOT_FLAG_GEN_ONE;
    memset(_SSFFSUTSlotPtr(0, 1), 0xff, SSF_FS_SLOT_REGION);
    _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(0, 1), SSF_FS_SLOT_PROG_SIZE);
    _SSFFSUTAddFile(1, "g", 4, 2000);
    _SSFFSUTAddFile(2, "g", 5, 2000);
    for (j = 3; j < (SSF_FS_UT_SECTORS - 1u); j++)
    {
        _SSFFSUTName(name, 'f', j);
        _SSFFSUTAddFile(j, name, 5u + j, 3800);
    }
    SSF_ASSERT(_SSFFSUTMount(vol, SSF_FS_UT_SECTORS, &outcome));
    SSF_ASSERT(_SSFFSUTEntry(vol, "a")->current.ext[0].sector == 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim of a live extent that decayed after Mount while an intact relocation copy  */
/* of it is in another sector (FS-26): the index takes the copy, so the file stays. With the     */
/* copy unreadable too, the file is dropped but its entry stays a suspect (FS-25), and Mount     */
/* finds the copy again once it reads.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDecayedSource(void)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    uint16_t e;
    uint8_t how;
    bool isSuspect = false;

    /* The source's data (how 0) or slot (how 1) decays: reclaim of sector 1 points "a" at */
    /* the copy                                                                            */
    for (how = 0; how < 2u; how++)
    {
        _SSFFSUTDecayedSourceImage(&vol);
        if (how == 0u) _SSFFSUTCorruptData(1, 0);
        else _SSFFSUTSlotPtr(1, 0)[SSF_FS_SLOT_SIZE / 2u] ^= 0x01u;
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTEntry(&vol, "a") != NULL);
        SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.ext[0].sector == 0u);
        _SSFFSUTCheckImageFile(&vol, "a", 300, 3);
        _SSFFSUTCheckSize(&vol, "keep", 3000, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckLive(&vol);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckImageFile(&vol, "a", 300, 3);
        _SSFFSUTCheckRead(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* The copy's data also reads wrong during the reclaim (a weak cell): "a" is dropped and */
    /* its entry is a suspect; once the copy reads, Mount finds "a" again                    */
    _SSFFSUTDecayedSourceImage(&vol);
    _SSFFSUTCorruptData(1, 0);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(0, 1), SSF_FS_SLOT_SIZE, &slot));
    _SSFFSUTWeakCell((uint32_t)slot.offset + 1u);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK));
    _SSFFSUTWeakCell((uint32_t)slot.offset + 1u);
    _SSFFSUTCheckAbsent(&vol, "a");
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        if ((vol.entry[e].flags == SSF_FS_ENTRY_SUSPECT) && (strcmp(vol.entry[e].name, "a") == 0))
        { isSuspect = true; }
    }
    SSF_ASSERT(isSuspect);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckImageFile(&vol, "a", 300, 3);
    _SSFFSUTCheckRead(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Nothing decays (G1-01 of wip/fs_audit_6.txt): the reclaim of sector 1 copies "a" again, */
    /* reads the copy back and voids the first one, which the cut may have left weak: at the   */
    /* next Mount the two cannot tie                                                           */
    _SSFFSUTDecayedSourceImage(&vol);
    SSF_ASSERT(_SSFFSUTIsVoided(0, 1) == false);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "a") != NULL);
    SSF_ASSERT((_SSFFSUTEntry(&vol, "a")->current.ext[0].sector != 1u) &&
               ((_SSFFSUTEntry(&vol, "a")->current.ext[0].sector != 0u) ||
                (_SSFFSUTEntry(&vol, "a")->current.ext[0].slot != 1u)));
    SSF_ASSERT(_SSFFSUTIsVoided(0, 1));
    _SSFFSUTCheckImageFile(&vol, "a", 300, 3);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckImageFile(&vol, "a", 300, 3);
    _SSFFSUTCheckSize(&vol, "keep", 3000, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

#define SSF_FS_UT_ZERO_B_LEN (1000u)   /* "b" of _SSFFSUTZeroLive */
#define SSF_FS_UT_ZERO_A_LEN (2000u)   /* "a" of _SSFFSUTZeroLive's first case */

/* --------------------------------------------------------------------------------------------- */
/* Mounts the image in _ssfFSUTSnap with "a" kept but only its slot counted in sector 0's live   */
/* bytes, as a slot read failing once at Mount did before such reads were read again (FS-25).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountWithoutAData(SSFFSVol_t *vol, size_t aLen)
{
    uint32_t full = (2u * SSF_FS_SLOT_REGION) + SSF_FS_ROUND_UP_PU((uint32_t)aLen) +
                    SSF_FS_ROUND_UP_PU(SSF_FS_UT_ZERO_B_LEN);

    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    _SSFFSUTRemountRaw(vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT((_SSFFSUTEntry(vol, "a") != NULL) && (vol->sector[0].liveBytes == full));
    vol->sector[0].liveBytes = full - SSF_FS_ROUND_UP_PU((uint32_t)aLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim of a sector whose live bytes a failed slot read brought to 0 while records */
/* of the index are still in it (FS-16): it must not plan the sector as empty and copy them to   */
/* no sector. Case 0: the read failed at Mount, so a reclaim sized its destination for less      */
/* than it held; the copies made took their full size off and the next one did not fit.          */
/* Case 1: the read failed at Mount and succeeded at a Remove, which took the full size off.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTZeroLive(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t cap = SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION;
    uint32_t bBytes = SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU(SSF_FS_UT_ZERO_B_LEN);
    uint32_t room;
    size_t aLen;
    size_t cLen = 0;
    size_t len = 0;
    uint16_t j;
    uint8_t how;
    bool more = false;
    char name[SSF_FS_NAME_MAX_LEN + 1];

    for (how = 0; how < 2u; how++)
    {
        /* Sector 0 holds "a" then "b". Case 0: sector 1 holds "c", leaving room for a copy of   */
        /* "a" but not of "b" after it. Case 1: "a" leaves sector 0 too little room for a        */
        /* tombstone pair. Further sectors have room for two pairs only, the last one is empty.  */
        if (how == 0u) aLen = SSF_FS_UT_ZERO_A_LEN;
        else aLen = cap - (2u * SSF_FS_SLOT_REGION) - bBytes;
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(0, "a", 1, aLen);
        _SSFFSUTAddFile(0, "b", 2, SSF_FS_UT_ZERO_B_LEN);
        if (how == 0u)
        {
            room = SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU((uint32_t)aLen) + (bBytes / 2u);
            cLen = cap - SSF_FS_SLOT_REGION - room;
            cLen -= cLen % SSF_FS_PROGRAM_UNIT;
            _SSFFSUTAddFile(1, "c", 3, cLen);
        }
        for (j = (how == 0u) ? 2u : 1u; j < (SSF_FS_UT_SECTORS - 1u); j++)
        {
            _SSFFSUTName(name, 'f', j);
            _SSFFSUTAddFile(j, name, 3u + j, cap - (5u * SSF_FS_SLOT_REGION));
        }
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
        _SSFFSUTMountWithoutAData(&vol, aLen);
        /* "a" is copied first */
        SSF_ASSERT(_SSFFSUTEntry(&vol, "a") < _SSFFSUTEntry(&vol, "b"));

        if (how == 0u)
        {
            /* The copy of "a" fits, then "b" does not: DEVICE, as in _SSFFSUTUnderstatedLive, */
            /* and the index goes back to "a" in sector 0 (F5-05), which then has no garbage   */
            outcome = SSF_FS_OUTCOME_MAX;
            SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.ext[0].sector == 0u);
            SSF_ASSERT(_SSFFSUTEntry(&vol, "b")->current.ext[0].sector == 0u);
        }
        else
        {
            /* The Remove reads the slot of "a" and takes all of it off: sector 0 counts nothing */
            outcome = SSF_FS_OUTCOME_MAX;
            SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
            SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->tomb.sector != 0u);
            SSF_ASSERT(vol.sector[0].liveBytes == 0u);
        }

        /* Reclaim moves "b" out of sector 0 and erases it, instead of copying "b" to no sector */
        for (j = 0; j < (2u * SSF_FS_UT_SECTORS); j++)
        {
            outcome = SSF_FS_OUTCOME_MAX;
            SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome));
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_UNCHANGED));
            if (more == false) break;
        }
        SSF_ASSERT(more == false);
        if (how == 1u)
        {
            SSF_ASSERT(_SSFFSUTEntry(&vol, "b")->current.ext[0].sector != 0u);
            SSF_ASSERT(vol.sector[0].eraseCount > 0u);
        }
        SSF_ASSERT(_SSFFSCheckForTest(&vol));
        _SSFFSUTCheckLive(&vol);

        /* Writes go on as normal */
        for (j = 0; j < 20u; j++)
        {
            len = 100u + ((j * 97u) % 300u);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "d", len, (uint8_t)j, SSF_FS_OUTCOME_OK));
        }
        SSF_ASSERT(_SSFFSCheckForTest(&vol));
        _SSFFSUTCheckLive(&vol);
        for (j = 0; j < 2u; j++)
        {
            if (how == 0u) _SSFFSUTCheckImageFile(&vol, "a", aLen, 1);
            else _SSFFSUTCheckAbsent(&vol, "a");
            _SSFFSUTCheckImageFile(&vol, "b", SSF_FS_UT_ZERO_B_LEN, 2);
            if (how == 0u) _SSFFSUTCheckImageFile(&vol, "c", cLen, 3);
            _SSFFSUTCheckRead(&vol, "d", len, 19, SSF_FS_OUTCOME_OK);
            if (j == 0u) _SSFFSUTRemount(&vol);
        }
        SSFFSUnmount(&vol);
    }
}

#define SSF_FS_UT_OUTAGE_LASTING (0xfffffffful)
#define SSF_FS_UT_OUTAGE_SHORT (40u)     /* Reads: one that ends within a call is shorter */
#define SSF_FS_UT_WEAK_BYTE (24u)      /* Slot byte the weak bit is in: the name's first */
/* Two 0 bits of 'a' (0x61): with one bit wrong Mount still learns the name (A5-01) */
#define SSF_FS_UT_WEAK_MASK (0x06u)

/* --------------------------------------------------------------------------------------------- */
/* Sets (isWeak) or clears the weak bit of slot k of sector i: a 0 bit of a slot cut in its      */
/* program that reads 1 at one Mount and 0 at a later one.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWeakBit(uint16_t i, uint16_t k, bool isWeak)
{
    uint8_t *at = &_SSFFSUTSlotPtr(i, k)[SSF_FS_UT_WEAK_BYTE];

    if (isWeak) *at |= SSF_FS_UT_WEAK_MASK;
    else *at &= (uint8_t)((~SSF_FS_UT_WEAK_MASK) & 0xFFu);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the sequence Mount gives out after a slot it cannot read (FS-9): a cut slot with a */
/* weak bit is lost at Mount, but may decode at a later one, so its sequence is never given to   */
/* another record. Case 0: the cut record is a new version of "a"; case 1: a tombstone of "a".   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSequenceAfterLost(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint8_t how;

    for (how = 0; how < 2u; how++)
    {
        /* "a" with sequence 1, then the cut record with sequence 2, which does not decode */
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(0, "a", 1, 100);
        if (how == 0u) _SSFFSUTAddFile(0, "a", 2, 200);
        else _SSFFSUTAddTomb(0, "a", 2);
        _SSFFSUTWeakBit(0, 1, true);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckImageFile(&vol, "a", 100, 1);
        /* The newest readable sequence is 1; one lost slot may hold 2 */
        SSF_ASSERT(vol.nextSequence == 3u);

        /* The next version is acknowledged, then the weak bit reads 0 */
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 7, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        _SSFFSUTWeakBit(0, 1, false);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckRead(&vol, "a", 300, 7, SSF_FS_OUTCOME_OK);
        SSF_ASSERT(vol.nextSequence == 4u);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a lost slot whose sequence is higher than Mount allows for (F4-02): a write or     */
/* remove that fails DEVICE before its record reaches flash still uses a sequence. Its retry,    */
/* cut one bit short (a weak bit), ties with the next acknowledged write, which must stay when   */
/* the bit later reads 0. Case 0: the retry is a write; case 1: a remove.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDeviceRetryCut(void)
{
    static uint8_t img[sizeof(_ssfFSUTMem)];
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint8_t how;

    for (how = 0; how < 2u; how++)
    {
        /* "a" with sequence 1; the next write or remove fails with nothing on flash */
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
        memcpy(img, _ssfFSUTMem, sizeof(img));
        SSFFSSimFailKindAt(&_ssfFSUTSim, 0, SSF_FS_SIM_FAIL_CLEAN);
        if (how == 0u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 2, SSF_FS_OUTCOME_DEVICE) == false);
        else SSF_ASSERT((SSFFSRemove(&vol, "a", &outcome) == false) &&
                        (outcome == SSF_FS_OUTCOME_DEVICE));
        SSF_ASSERT(memcmp(img, _ssfFSUTMem, sizeof(img)) == 0);

        /* The retry, sequence 3, in slot 1 of sector 0, cut one bit short there */
        if (how == 0u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 2, SSF_FS_OUTCOME_OK));
        else SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        SSF_ASSERT(_SSFFSUTSlotPtr(0, 1)[0] != 0xffu);
        if (how == 1u) memset(_SSFFSUTSlotPtr(0, 2), 0xff, SSF_FS_SLOT_REGION);
        _SSFFSUTWeakBit(0, 1, true);

        /* Lost at Mount: "a" is version 1, and the next write gets sequence 3 too */
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        SSF_ASSERT(vol.nextSequence == 3u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 7, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);

        /* The weak bit reads 0: the write voided the slot first, so it does not count */
        _SSFFSUTWeakBit(0, 1, false);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckRead(&vol, "a", 300, 7, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every byte of the status unit of slot k of sector i is val.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckStatus(uint16_t i, uint16_t k, uint8_t val)
{
    const uint8_t *status = _SSFFSUTSlotPtr(i, k) + SSF_FS_SLOT_PROG_SIZE;
    uint16_t b;

    for (b = 0; b < SSF_FS_PROGRAM_UNIT; b++) SSF_ASSERT(status[b] == val);
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves "a" with version 1 (100 bytes, seed 1) in slot 0 of sector 0 and a cut record of it in */
/* slot 1 with a weak bit, lost at the Mount done here: how 0 a write, 1 a remove. how 2: the    */
/* cut write in slot 0 is all there is of "a".                                                   */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTLostRecord(SSFFSVol_t *vol, uint8_t how)
{
    uint16_t k = (how == 2u) ? 0u : 1u;

    _SSFFSUTFresh(vol, SSF_FS_UT_SECTORS);
    if (how != 2u) SSF_ASSERT(_SSFFSUTWrite(vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    if (how != 1u) SSF_ASSERT(_SSFFSUTWrite(vol, "a", 200, 2, SSF_FS_OUTCOME_OK));
    else SSF_ASSERT(SSFFSRemove(vol, "a", NULL));
    SSFFSUnmount(vol);
    if (how == 1u) memset(_SSFFSUTSlotPtr(0, 2), 0xff, SSF_FS_SLOT_REGION);
    _SSFFSUTWeakBit(0, k, true);
    _SSFFSUTRemountRaw(vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckStatus(0, k, 0xffu);
    return k;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a WriteFile or Remove answered with nothing to write holds when a record lost */
/* at Mount reads whole later (F4-02): the first such call after a Mount voids it, once, and     */
/* answers DEVICE while the flash does not answer. An outage may end within the call: it is      */
/* acknowledged only if the record is void.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSettleLost(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint64_t writes;
    uint32_t reads;
    uint32_t refused;
    uint16_t k;
    uint8_t how;
    uint8_t n;
    bool isOk;

    for (how = 0; how < 3u; how++)
    {
        k = _SSFFSUTLostRecord(&vol, how);

        /* Flash that does not answer: nothing is acknowledged or written */
        for (n = 0; n < 2u; n++)
        {
            writes = _SSFFSUTWrites();
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, SSF_FS_UT_OUTAGE_LASTING);
            if (n == 0u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_DEVICE) ==
                                    false);
            else SSF_ASSERT((SSFFSRemove(&vol, "a", &outcome) == false) &&
                            (outcome == SSF_FS_OUTCOME_DEVICE));
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
            SSF_ASSERT(_SSFFSUTWrites() == writes);
            _SSFFSUTCheckStatus(0, k, 0xffu);
        }

        /* The call with nothing to write is made twice, the second after a Mount: only the */
        /* first writes, the void                                                           */
        for (n = 0; n < 2u; n++)
        {
            writes = _SSFFSUTWrites();
            if (how != 2u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_UNCHANGED));
            else SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) &&
                            (outcome == SSF_FS_OUTCOME_NOT_FOUND));
            SSF_ASSERT((_SSFFSUTWrites() != writes) == (n == 0u));
            _SSFFSUTCheckStatus(0, k, 0x00u);
            SSFFSUnmount(&vol);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        }
        SSFFSUnmount(&vol);

        /* The weak bit reads 0: the answer still holds */
        _SSFFSUTWeakBit(0, k, false);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        if (how != 2u) _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        else _SSFFSUTCheckAbsent(&vol, "a");
        SSFFSUnmount(&vol);
    }

    for (how = 0; how < 6u; how++)
    {
        for (reads = 1, refused = 0; reads < SSF_FS_UT_OUTAGE_SHORT; reads++)
        {
            k = _SSFFSUTLostRecord(&vol, (uint8_t)(how % 3u));
            writes = _SSFFSUTWrites();
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, reads);
            isOk = (how < 3u) ? SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(100, 1), 100, &outcome) :
                                SSFFSRemove(&vol, "a", &outcome);
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
            if (isOk) _SSFFSUTCheckStatus(0, k, 0x00u);
            else
            {
                SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) && (_SSFFSUTWrites() == writes));
                refused++;
            }
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT((refused > 0) && (refused < (SSF_FS_UT_OUTAGE_SHORT - 1u)));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that Mount ends the gap of a sector with a lost slot at its lowest byte that is    */
/* programmed or does not read, down to its program unit (C9-08).                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTGapBottom(void)
{
    /* The gap, scanned in chunks of the work buffer; its next two slots; a unit after them, and */
    /* the chunk that unit is in                                                                 */
    const uint32_t gap = SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION);
    const uint32_t unit = gap + (2u * SSF_FS_SLOT_REGION) + SSF_FS_PROGRAM_UNIT;
    const uint32_t chunk = unit - ((unit - gap) % SSF_FS_WORK_BUF_SIZE);
    SSFFSVol_t vol;
    uint32_t at;
    uint8_t c;
    uint8_t n;

    for (c = 0; c < 4u; c++)
    {
        _SSFFSUTFormattedN(3u);
        _SSFFSUTAddFile(1, "a", 1, 20);
        _SSFFSUTAddFile(1, "b", 2, 20);
        /* One bit of b's slot, not of its offset or length */
        _SSFFSUTSlotPtr(1, 1)[SSF_FS_UT_WEAK_BYTE] ^= 0x01u;
        at = SSF_FS_SECTOR_SIZE;
        /* Cases 0 and 2: a byte is programmed; 1: a unit does not read; 2 and 3: the read of    */
        /* the chunk fails, twice, and the reads of its units do not                             */
        if ((c == 0u) || (c == 2u)) _ssfFSUTMem[at + unit + (SSF_FS_PROGRAM_UNIT - 1u)] = 0x7fu;
        if (c == 1u) SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, at + unit));
        for (n = 0; (c >= 2u) && (n < 2u); n++)
        {
            SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at + unit, n,
                                            SSF_FS_SIM_READ_FAULT_FAIL, 0));
        }
        _SSFFSUTRemountRaw(&vol, 3u);
        SSFFSSimDisarm(&_ssfFSUTSim);
        SSF_ASSERT((vol.sector[1].slotCount == 2u) && (vol.lostCount == 1u));
        SSF_ASSERT(vol.sector[1].dataBottom == ((c == 3u) ? chunk : unit));
        _SSFFSUTCheckImageFile(&vol, "a", 20, 1);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a record lost at Mount is voided by the first change also if its weak bit     */
/* reads right by then (F5-02), so it does not count when it reads whole at a later Mount.       */
/* how: see _SSFFSUTLostRecord(); how 3: a removed file's record, whole when it was removed.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTLostStaysLost(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint16_t k;
    uint8_t how;

    for (how = 0; how < 4u; how++)
    {
        if (how < 3u) k = _SSFFSUTLostRecord(&vol, how);
        else
        {
            k = 0;
            _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 2, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
            SSFFSUnmount(&vol);
            _SSFFSUTWeakBit(0, 0, true);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        }
        SSF_ASSERT((vol.lostCount == 1u) && (vol.lost[0].sector == 0u) && (vol.lost[0].slot == k));

        /* The weak bit reads 0 from here on */
        _SSFFSUTWeakBit(0, k, false);
        if (how < 2u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_UNCHANGED));
        else SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) &&
                        (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        _SSFFSUTCheckStatus(0, k, 0x00u);
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        if (how < 2u) _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        else _SSFFSUTCheckAbsent(&vol, "a");
        SSFFSUnmount(&vol);
    }

    /* A sector's lost slots are forgotten once it is erased */
    (void)_SSFFSUTLostRecord(&vol, 0);
    for (k = 0; (k < 200u) && (vol.lost[0].sector == 0u); k++)
    { SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 900, (uint8_t)k, SSF_FS_OUTCOME_OK)); }
    SSF_ASSERT(vol.lost[0].sector != 0u);
    _SSFFSUTCheckRead(&vol, "a", 900, (uint8_t)(k - 1u), SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a Remove which voids a missing name's records in place leaves those its       */
/* deletion record covers, and keeps that record (N1-01): void marks can go, by a cut erase or   */
/* decay, and the file would be back. With every other entry in use a new name still fits.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveMissingHolds(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    const SSFFSEntry_t *ent;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSLoc_t old;
    uint16_t n;

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 1u, 8u) == false) return;

    /* Every entry but one in use; "a" written and removed: its deletion record is needed */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    for (n = 0; (n + 1u) < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        SSF_ASSERT(_SSFFSUTWrite(&vol, name, 8u, (uint8_t)n, SSF_FS_OUTCOME_OK));
    }
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 40, 2, SSF_FS_OUTCOME_OK));
    old = _SSFFSUTEntry(&vol, "a")->current.ext[0];
    SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));

    /* A write of "a" is cut after its slot, before its data */
    SSFFSSimCutAt(&_ssfFSUTSim, 1, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(40, 3), 40, &outcome) == false);
    SSFFSSimPowerOn(&_ssfFSUTSim);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    ent = _SSFFSUTEntry(&vol, "a");
    SSF_ASSERT((ent != NULL) && ((ent->flags & SSF_FS_ENTRY_OLDER_VERSION) != 0) &&
               ((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) != 0));

    /* Remove voids the cut record only; the deletion record stays for the old one */
    SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    _SSFFSUTCheckStatus(old.sector, old.slot, 0xffu);
    ent = _SSFFSUTEntry(&vol, "a");
    SSF_ASSERT((ent != NULL) && (ent->flags == (SSF_FS_ENTRY_IN_USE | SSF_FS_ENTRY_HAS_TOMB |
                                                SSF_FS_ENTRY_TOMB_NEEDED)));
    SSF_ASSERT(_SSFFSCheckForTest(&vol));

    /* A new name fits, and a Mount finds the same */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 10, 5, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "a");
    _SSFFSUTCheckRead(&vol, "b", 10, 5, SSF_FS_OUTCOME_OK);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.fileCount == SSF_FS_MAX_FILES);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the documented wear of removes (A5-03, T11): a removed file's index entry is held  */
/* until a sector erase releases it, so names written once and removed cost one erase for each   */
/* "spare" removes, spare being the entries no file uses; a name used again costs none.          */
/* A Reclaim after each remove frees the only spare entry, so the same name then costs one each  */
/* too (C5-03). how 0: fresh names, 1 spare entry; 1: fresh names, 4 spare; 2: one name, 1       */
/* spare; 3: as 2, reclaimed until done after each remove; 4: as 3, 2 spare.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveWear(void)
{
    static const uint16_t spares[] = { 1u, 4u, 1u, 1u, 2u };
    SSFFSVol_t vol;
    SSFFSSimCounters_t counters;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint16_t n;
    uint8_t how;
    const uint16_t pairs = 40u;

    if (SSF_FS_UT_INDEX_FITS(4u, 8u) == false) return;

    for (how = 0; how < 5u; how++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        for (n = 0; (n + spares[how]) < SSF_FS_MAX_FILES; n++)
        {
            _SSFFSUTName(name, 'n', n);
            SSF_ASSERT(_SSFFSUTWrite(&vol, name, 8u, (uint8_t)n, SSF_FS_OUTCOME_OK));
        }
        SSFFSSimResetCounters(&_ssfFSUTSim);
        for (n = 0; n < pairs; n++)
        {
            _SSFFSUTName(name, 't', (how >= 2u) ? 0u : n);
            SSF_ASSERT(_SSFFSUTWrite(&vol, name, 20u, (uint8_t)n, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(SSFFSRemove(&vol, name, NULL));
            if (how >= 3u) _SSFFSUTPump(&vol);
        }
        SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
        if ((how == 0u) || (how == 3u))
        { SSF_ASSERT((counters.erases >= (pairs - 2u)) && (counters.erases <= pairs)); }
        else if (how == 1u)
        { SSF_ASSERT((counters.erases >= ((pairs / 4u) - 2u)) && (counters.erases <= (pairs / 2u))); }
        else SSF_ASSERT(counters.erases == 0);
        SSF_ASSERT(_SSFFSCheckForTest(&vol));
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one decayed bit in the slot of a file's newest record, found by a Mount (A5-01):   */
/* the previous version reads with OLDER_VERSION, never OK, as when the bit is in its data, and  */
/* Size says so too. A bit in the previous version's slot leaves the newest with OK. Each slot   */
/* byte, plain and keyed.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSlotDecayAtMount(void)
{
    const uint8_t *saved = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    size_t len;
    uint32_t at;
    uint16_t byte;
    uint8_t keyed;
    uint8_t older;

    for (keyed = 0; keyed < 2u; keyed++)
    {
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKeyOpt = (keyed != 0u) ? _ssfFSUTKey : NULL;
#else
        if (keyed > 0) break;
        _ssfFSUTKeyOpt = NULL;
#endif
        for (older = 0; older < 2u; older++)
        {
            for (byte = 0; byte < SSF_FS_SLOT_SIZE; byte++)
            {
                _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
                SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 20, 1, SSF_FS_OUTCOME_OK));
                SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 10, 3, SSF_FS_OUTCOME_OK));
                SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 40, 2, SSF_FS_OUTCOME_OK));
                at = (uint32_t)(_SSFFSUTSlotPtr(0, (older != 0u) ? 0u : 2u) - _ssfFSUTMem);
                SSFFSUnmount(&vol);
                SSFFSSimFlipBit(&_ssfFSUTSim, at + byte, (uint8_t)(byte % 8u));
                _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
                outcome = SSF_FS_OUTCOME_MAX;
                len = 0;
                SSF_ASSERT(SSFFSSize(&vol, "a", &len, &outcome));
                if (older != 0u)
                {
                    SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) && (len == 40u));
                    _SSFFSUTCheckRead(&vol, "a", 40, 2, SSF_FS_OUTCOME_OK);
                }
                else
                {
                    SSF_ASSERT((outcome == SSF_FS_OUTCOME_OLDER_VERSION) && (len == 20u));
                    _SSFFSUTCheckRead(&vol, "a", 20, 1, SSF_FS_OUTCOME_OLDER_VERSION);
                }
                _SSFFSUTCheckRead(&vol, "b", 10, 3, SSF_FS_OUTCOME_OK);
                /* A write of the file ends it, over a Mount too */
                SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 50, 4, SSF_FS_OUTCOME_OK));
                SSFFSUnmount(&vol);
                _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
                _SSFFSUTCheckRead(&vol, "a", 50, 4, SSF_FS_OUTCOME_OK);
                SSFFSUnmount(&vol);
            }
        }
    }
    _ssfFSUTKeyOpt = saved;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a new name on a full index whose one free-able entry is held by a deletion record  */
/* that a cut left with one copy, in a sector too full to reclaim while both copies count        */
/* (A5-05): the write makes the pair again elsewhere first, then frees the entry. It is not      */
/* refused with TOO_MANY_FILES.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTClaimMendsTomb(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    const uint32_t cap = SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION;
    uint16_t n;

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 1u, 8u) == false) return;

    _SSFFSUTFormatted();
    /* Sector 0: the removed file's record, one copy of its deletion record, and a file that */
    /* fills the rest but for the missing copy's place                                        */
    _SSFFSUTAddFile(0, "t", 1, SSF_FS_PROGRAM_UNIT);
    _SSFFSUTAddTomb(0, "t", 2);
    _SSFFSUTAddFile(0, "b", 3, cap - (3u * SSF_FS_SLOT_REGION) - SSF_FS_PROGRAM_UNIT);
    for (n = 0; (n + 2u) < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'm', n);
        _SSFFSUTAddFile((uint16_t)(1u + (n % 2u)), name, 4u + n, 1);
    }
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    /* With both copies counted the sector cannot be reclaimed; with the pair elsewhere it can */
    SSF_ASSERT((vol.sector[0].liveBytes + SSF_FS_SLOT_REGION) > cap);
    SSF_ASSERT((vol.sector[0].liveBytes - SSF_FS_SLOT_REGION) <= cap);
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSWriteFile(&vol, "new", (const uint8_t *)"abc", 3, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "t");
    SSFFSUnmount(&vol);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "t");
    _SSFFSUTCheckSize(&vol, "new", 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Remove of a hidden name with a crafted record whose extent index is past the       */
/* index's extents (A4-03): nothing outside the volume object is read (a sanitizer build shows   */
/* it), and both records are voided.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVoidExtIndex(void)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSOutcome_t outcome;
    uint8_t data[16];
    uint16_t k;
    uint16_t x;

    for (x = SSF_FS_MAX_EXTENTS; x < 255u; x += (uint16_t)(254u - SSF_FS_MAX_EXTENTS))
    {
        _SSFFSUTFormatted();
        /* The newest version of "x" fails its data check: the name is kept as a suspect */
        k = _ssfFSUTSlotNext[0];
        _SSFFSUTAddFile(0, "x", 5, sizeof(data));
        _SSFFSUTCorruptData(0, k);
        /* A second record of it: sequence 0, as the suspect entry has, and a far extent index */
        memset(data, 0x33, sizeof(data));
        memset(&slot, 0, sizeof(slot));
        slot.name[0] = 'x';
        slot.extCount = 255u;
        slot.extIndex = (uint8_t)x;
        slot.length = sizeof(data);
        slot.offset = _SSFFSUTAddData(0, data, sizeof(data));
        slot.extCRC = SSFCRC32(data, sizeof(data), SSF_CRC32_INITIAL);
        (void)_SSFFSUTAddSlot(0, &slot);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckAbsent(&vol, "x");
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRemove(&vol, "x", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        _SSFFSUTCheckStatus(0, k, 0x00u);
        _SSFFSUTCheckStatus(0, (uint16_t)(k + 1u), 0x00u);
        SSFFSUnmount(&vol);
        if (SSF_FS_MAX_EXTENTS >= 254u) break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a new file hidden at Mount by a weak bit in its data, with the index full (A4-01): */
/* its record is voided before flash can hold one name more than the index, or Mount would fail  */
/* TOO_MANY_FILES once the bit reads right. Face 0: the hidden name keeps a suspect entry, which */
/* a new name then takes. Face 1: no entry is left for it at Mount; Remove answers NOT_FOUND and */
/* the file must not be back.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTHiddenVoided(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint32_t seq;
    uint16_t n;
    uint16_t k;
    uint8_t face;
    bool isSuspect;

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 1u, 1u) == false) return;

    for (face = 0; face < 2u; face++)
    {
        _SSFFSUTFormatted();
        seq = 1;
        for (n = 0; n < (SSF_FS_MAX_FILES - 1u + face); n++)
        {
            _SSFFSUTName(name, 'n', n);
            _SSFFSUTAddFile((uint16_t)(1u + (n % (SSF_FS_UT_SECTORS - 1u))), name, seq++, 1);
        }
        k = _ssfFSUTSlotNext[0];
        _SSFFSUTAddFile(0, "z", seq++, 20);
        _SSFFSUTCorruptData(0, k);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckAbsent(&vol, "z");
        isSuspect = false;
        for (n = 0; n < SSF_FS_MAX_FILES; n++)
        {
            if ((vol.entry[n].flags & SSF_FS_ENTRY_SUSPECT) &&
                (strcmp(vol.entry[n].name, "z") == 0)) isSuspect = true;
        }
        SSF_ASSERT(isSuspect == (face == 0u));

        if (face == 0u)
        {
            /* A new name takes the last entry, the suspect's */
            SSF_ASSERT(_SSFFSUTWrite(&vol, "p", 10, 5, SSF_FS_OUTCOME_OK));
        }
        else
        {
            outcome = SSF_FS_OUTCOME_MAX;
            SSF_ASSERT(SSFFSRemove(&vol, "z", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
            SSF_ASSERT(SSFFSRemove(&vol, "n00", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        }
        _SSFFSUTCheckStatus(0, k, 0x00u);
        SSFFSUnmount(&vol);

        /* The weak bit reads right from here on */
        _SSFFSUTCorruptData(0, k);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckAbsent(&vol, "z");
        if (face == 0u) _SSFFSUTCheckRead(&vol, "p", 10, 5, SSF_FS_OUTCOME_OK);
        _SSFFSUTName(name, 'n', 1);
        _SSFFSUTCheckSize(&vol, name, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);

        /* As if the void was cut and reads erased again: flash has one name too many (C10) */
        if (face == 0u)
        {
            memset(&_ssfFSUTMem[SSF_FS_HEADER_REGION + (((size_t)k + 1u) * SSF_FS_SLOT_REGION) -
                                SSF_FS_PROGRAM_UNIT], 0xff, SSF_FS_PROGRAM_UNIT);
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_TOO_MANY_FILES);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a new name with the index full, one entry held by a hidden file whose record       */
/* cannot be voided (a half programmed status unit, FS-44) and one by a deletion record whose    */
/* older record is in a sector with its erase in flight (A5-11): the check of the hidden file    */
/* waits for the erase, which frees the deletion record's entry, and the new name takes it. It   */
/* got TOO_MANY_FILES with that entry free.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTakeFreedEntry(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t *status;
    uint32_t seq = 1;
    uint16_t n;
    uint16_t k;
    uint8_t tries;
    bool isMore;

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 2u, 1u) == false) return;

    _SSFFSUTFormatted();
    /* "t": an older record alone in sector 1, its deletion records in sector 2 */
    _SSFFSUTAddFile(1, "t", seq++, 10);
    _SSFFSUTAddTomb(2, "t", seq);
    _SSFFSUTAddTomb(2, "t", seq);
    seq++;
    for (n = 0; (n + 2u) < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        _SSFFSUTAddFile((uint16_t)(3u + (n % (SSF_FS_UT_SECTORS - 3u))), name, seq++, 1);
    }
    /* "z": hidden by its data, one bit of its status unit programmed */
    k = _ssfFSUTSlotNext[0];
    _SSFFSUTAddFile(0, "z", seq++, 20);
    _SSFFSUTCorruptData(0, k);
    status = _SSFFSUTSlotPtr(0, k) + SSF_FS_SLOT_PROG_SIZE;
    status[0] = 0xfeu;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "z");
    _SSFFSUTCheckAbsent(&vol, "t");
    for (n = 0; n < SSF_FS_MAX_FILES; n++) SSF_ASSERT(vol.entry[n].flags != 0u);

    /* The erase of sector 1 is started and stays in flight */
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 50u);
    for (tries = 0; (tries < 4u) && (vol.sector[1].state != SSF_FS_SECTOR_ERASING); tries++)
    { SSF_ASSERT(SSFFSReclaim(&vol, &isMore, &outcome)); }
    SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_ERASING);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "p", 10, 5, SSF_FS_OUTCOME_OK));
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);
    SSF_ASSERT(status[0] == 0xfeu);
    _SSFFSUTCheckRead(&vol, "p", 10, 5, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "z");
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that slots lost to earlier cuts and already void do not use up the lost records a  */
/* Mount remembers: a cut record after them, lost at Mount, is still voided by the first change  */
/* when its weak bit reads right by then (A4-02).                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTLostAfterVoid(void)
{
    SSFFSVol_t vol;
    uint16_t i;
    uint16_t k;

    /* "a" in slot 0; two cut records in slots 1 and 2 that never decode; a change voids them */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "t", 30, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "u", 30, 4, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    for (k = 1; k <= SSF_FS_LOST_KEPT; k++) _SSFFSUTWeakBit(0, k, true);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(vol.lostCount == SSF_FS_LOST_KEPT);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 10, 5, SSF_FS_OUTCOME_OK));
    for (k = 1; k <= SSF_FS_LOST_KEPT; k++) _SSFFSUTCheckStatus(0, k, 0x00u);

    /* A cut write of "a" after them, lost at this Mount: the one lost record it remembers */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 2, SSF_FS_OUTCOME_OK));
    i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    k = _SSFFSUTEntry(&vol, "a")->current.ext[0].slot;
    SSF_ASSERT(i > 0u);   /* Scanned after the void slots */
    SSFFSUnmount(&vol);
    _SSFFSUTWeakBit(i, k, true);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckStatus(i, k, 0xffu);
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    SSF_ASSERT((vol.lostCount == 1u) && (vol.lost[0].sector == i) && (vol.lost[0].slot == k));

    /* Its weak bit reads 0 from here on: the answered write holds over a Mount */
    _SSFFSUTWeakBit(i, k, false);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_UNCHANGED));
    _SSFFSUTCheckStatus(i, k, 0x00u);
    SSFFSUnmount(&vol);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a good record that reads wrong at first in one Mount: a slot found lost but read   */
/* whole later in that Mount is in use, so it is not voided (F5-02). kind 0: a file; 1: the      */
/* first copy of a deletion record, in use through the second copy too. The limit: a file's      */
/* record bad for all of that Mount's reads is voided by the first change, though it reads whole */
/* again.                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTLostInUse(void)
{
    SSFFSVol_t vol;
    uint32_t at;
    uint16_t k;
    uint8_t kind;
    uint8_t bad;
    uint8_t n;
    bool isKept;
    uint8_t kept = 0;

    for (kind = 0; kind < 3u; kind++)
    {
        for (bad = 1; bad <= SSF_FS_SIM_MAX_READ_FAULTS; bad++)
        {
            _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
            k = 0;
            /* kind 2: version 1 is the file's previous version */
            if (kind == 2u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 2, SSF_FS_OUTCOME_OK));
            if (kind == 1u) { SSF_ASSERT(SSFFSRemove(&vol, "a", NULL)); k = 1; }
            SSFFSUnmount(&vol);
            at = (uint32_t)(&_SSFFSUTSlotPtr(0, k)[SSF_FS_UT_WEAK_BYTE] - _ssfFSUTMem);
            for (n = 0; n < bad; n++)
            {
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, n, SSF_FS_SIM_READ_FAULT_FLIP,
                                                1));
            }
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _ssfFSUTSim.isReadFaultArmed = false;
            /* Did a later pass of Mount read it whole? */
            isKept = (kind == 1u) || (_SSFFSUTEntry(&vol, "a") != NULL);
            if (kind == 2u)
            { isKept = ((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_HAS_PREVIOUS) != 0); }
            /* A slot lost and in use is the case tested */
            if (isKept && (vol.lostCount != 0u)) kept |= (uint8_t)(1u << kind);
            if (bad == 1u) SSF_ASSERT(isKept);
            if (bad == SSF_FS_SIM_MAX_READ_FAULTS) SSF_ASSERT(isKept == (kind != 0u));

            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 10, 5, SSF_FS_OUTCOME_OK));
            _SSFFSUTCheckStatus(0, k, isKept ? 0xffu : 0x00u);
            SSFFSUnmount(&vol);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            if ((kind == 0u) && isKept) _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
            else if (kind == 2u) _SSFFSUTCheckRead(&vol, "a", 100, 2, SSF_FS_OUTCOME_OK);
            else _SSFFSUTCheckAbsent(&vol, "a");
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(kept == 7u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Remove of a name whose only version was cut in its data (F4-02): NOT_FOUND voids */
/* its record, so the file is not there when the data reads whole later. Case 0: the name has no */
/* other record; case 1: it has a deletion record, still needed; case 2: the status unit cannot  */
/* be programmed, so the answer is FULL.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveCutData(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    uint64_t writes;
    uint32_t dataAt;
    uint8_t how;

    for (how = 0; how < 3u; how++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        if (how == 1u)
        {
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
        }
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 2, SSF_FS_OUTCOME_OK));
        loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
        dataAt = _SSFFSUTDataAt(&vol, "a");
        SSFFSUnmount(&vol);
        _SSFFSUTWeakCell(dataAt + 3u);
        if (how == 2u) (_SSFFSUTSlotPtr(loc.sector, loc.slot) + SSF_FS_SLOT_PROG_SIZE)[0] = 0xfeu;
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "a");

        if (how == 2u)
        {
            writes = _SSFFSUTWrites();
            SSF_ASSERT((SSFFSRemove(&vol, "a", &outcome) == false) &&
                       (outcome == SSF_FS_OUTCOME_FULL));
            SSF_ASSERT(_SSFFSUTWrites() == writes);
            SSFFSUnmount(&vol);
            continue;
        }

        /* The first Remove voids the record, the second has nothing to do */
        SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        _SSFFSUTCheckStatus(loc.sector, loc.slot, 0x00u);
        SSF_ASSERT(_SSFFSCheckForTest(&vol));
        writes = _SSFFSUTWrites();
        SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        SSF_ASSERT(_SSFFSUTWrites() == writes);

        /* The data reads whole: the file stays away, and its name can be used */
        SSFFSUnmount(&vol);
        _SSFFSUTWeakCell(dataAt + 3u);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "a");
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 50, 3, SSF_FS_OUTCOME_OK));
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "a", 50, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the limit AR12: Format of a volume with a file in every sector, cut at each op of  */
/* each kind. A Mount gives the old volume whole, the new empty one, or the old one without the  */
/* file in the sector Format erased first; a removed file whose deletion records were there is   */
/* back if both are gone.                                                                        */
/* Shape 0: one file in each sector; shape 1: also "x", removed, its records in sector 0.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatCutFull(void)
{
    static const char *const names[] = { "a", "b", "c", "d", "e", "f", "g", "h" };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSSlot_t slot;
    SSFFSOutcome_t outcome;
    SSFFSSimCut_t kind;
    uint32_t k;
    size_t readLen;
    uint8_t body[SSF_FS_SLOT_SIZE];
    uint32_t losses = 0;
    uint32_t backs = 0;
    uint16_t i;
    uint8_t shape;
    bool isDone;
    bool isHalf;
    bool hasTomb;

    SSF_REQUIRE((sizeof(names) / sizeof(names[0])) == SSF_FS_UT_SECTORS);
    for (shape = 0; shape < 2u; shape++)
    {
        _SSFFSUTFormattedN(SSF_FS_UT_SECTORS);
        for (i = 0; i < SSF_FS_UT_SECTORS; i++) _SSFFSUTAddFile(i, names[i], 1u + i, 100);
        if (shape == 1u)
        {
            _SSFFSUTAddFile(1, "x", 10, 50);
            _SSFFSUTAddTomb(0, "x", 11);
            _SSFFSUTAddTomb(0, "x", 11);
        }
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
        for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            for (k = 0, isDone = false; isDone == false; k++)
            {
                SSF_ASSERT(k < 20u);
                _SSFFSUTSimInit();
                memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
                SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
                isDone = SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, NULL);
                SSFFSSimPowerOn(&_ssfFSUTSim);
                SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
                SSFFSStat(&vol, &stat);

                /* Did the cut leave a deletion record of "x"? Looked at before a write moves it */
                hasTomb = false;
                for (i = 1; i < 3u; i++)
                {
                    if ((vol.sector[0].state == SSF_FS_SECTOR_DATA) &&
                        SSFFSSimRead(&_ssfFSUTSim,
                                     (uint32_t)(_SSFFSUTSlotPtr(0, i) - _ssfFSUTMem), body,
                                     sizeof(body)) &&
                        _SSFFSSlotDecodeForTest(body, sizeof(body), &slot)) hasTomb = true;
                }

                /* A cut erase of sector 0 may leave one header copy or data with no slot, which */
                /* the walker refuses though Mount takes it: a write in use is the check then    */
                isHalf = (stat.fileCount != 0) && (vol.sector[0].state == SSF_FS_SECTOR_DATA) &&
                         (memcmp(_ssfFSUTMem, _ssfFSUTSnap, SSF_FS_SECTOR_SIZE) != 0);
                if (isHalf) SSF_ASSERT(_SSFFSUTWrite(&vol, "w", 1000, 9, SSF_FS_OUTCOME_OK));
                else SSF_ASSERT(_SSFFSCheckForTest(&vol));
                if (stat.fileCount == 0)
                {
                    /* The new empty volume */
                }
                else if (SSFFSReadFile(&vol, "a", _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE,
                                       &readLen, &outcome))
                {
                    /* The old volume whole */
                    SSF_ASSERT(isDone == false);
                    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
                    { _SSFFSUTCheckImageFile(&vol, names[i], 100, (uint8_t)(1u + i)); }
                }
                else
                {
                    /* The old volume without "a" */
                    SSF_ASSERT((isDone == false) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
                    for (i = 1; i < SSF_FS_UT_SECTORS; i++)
                    { _SSFFSUTCheckImageFile(&vol, names[i], 100, (uint8_t)(1u + i)); }
                    losses++;
                }
                /* In the old volume "x" is back if the erase left none of its deletion records */
                if ((stat.fileCount != 0) && (shape == 1u) && (hasTomb == false))
                {
                    _SSFFSUTCheckImageFile(&vol, "x", 50, 10);
                    backs++;
                }
                else _SSFFSUTCheckAbsent(&vol, "x");
                SSFFSUnmount(&vol);
            }
        }
    }
    SSF_ASSERT((losses >= 2u) && (backs >= 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Sets (isProgrammed) or erases obsolete unit c of sector i in the unit test memory.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTObsoleteUnit(uint16_t i, uint8_t c, bool isProgrammed)
{
    memset(&_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + SSF_FS_OBSOLETE_OFFSET(c)],
           isProgrammed ? 0x00 : 0xff, SSF_FS_PROGRAM_UNIT);
}

#if SSF_FS_UT_SCALED
/* --------------------------------------------------------------------------------------------- */
/* Unit tests the sequence Mount gives out with a sector marked obsolete (FS-15): if one of its  */
/* obsolete units was cut and later reads erased, the sector and its records come back, so       */
/* their sequences, a lost slot's included, are never given to another record.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSequenceObsolete(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint8_t how;

    for (how = 0; how < 2u; how++)
    {
        /* "a" with sequence 1; sector 2, marked obsolete, holds a tombstone pair of "x" with    */
        /* sequence 9, then (case 1) a slot that does not decode                                 */
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(0, "a", 1, 100);
        _SSFFSUTAddTomb(2, "x", 9);
        _SSFFSUTAddTomb(2, "x", 9);
        if (how == 1u)
        {
            _SSFFSUTAddFile(2, "a", 10, 50);
            _SSFFSUTWeakBit(2, 2, true);
        }
        _SSFFSUTObsoleteUnit(2, 0, true);
        _SSFFSUTObsoleteUnit(2, 1, true);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_NEEDS_ERASE);
        _SSFFSUTCheckAbsent(&vol, "x");
        _SSFFSUTCheckImageFile(&vol, "a", 100, 1);
        SSF_ASSERT(vol.nextSequence == (10u + how));

        /* "x" is written and acknowledged, then an obsolete unit of sector 2 reads erased */
        SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 50, 8, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        _SSFFSUTObsoleteUnit(2, 1, false);
        if (how == 1u) _SSFFSUTWeakBit(2, 2, false);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_DATA);
        _SSFFSUTCheckRead(&vol, "x", 50, 8, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}
#endif /* SSF_FS_UT_SCALED */

#if SSF_FS_UT_STD
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a tombstone whose older record lies only in a sector marked obsolete (FS-21): it  */
/* stays needed until that sector is erased, so if an obsolete unit was cut and later reads     */
/* erased, the record never brings the removed file back or needs an entry the index lacks.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTombUntilErased(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    const SSFFSEntry_t *ent;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    static const uint16_t sectors[] = { 0, 3, 4, 5 };
    uint16_t f;
    uint8_t how;

    for (how = 0; how < 2u; how++)
    {
        if ((how == 1u) && (SSF_FS_UT_INDEX_FITS(3u, 8u) == false)) break;
        /* "n" was removed: its only record (sequence 1) is in sector 2, marked obsolete, and */
        /* its tombstone pair (sequence 2) in sector 1; case 1 adds files to fill the index   */
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(2, "n", 1, 40);
        _SSFFSUTAddTomb(1, "n", 2);
        _SSFFSUTAddTomb(1, "n", 2);
        _SSFFSUTObsoleteUnit(2, 0, true);
        _SSFFSUTObsoleteUnit(2, 1, true);
        if (how == 1u)
        {
            for (f = 0; (f + 1u) < SSF_FS_MAX_FILES; f++)
            {
                _SSFFSUTName(name, 'f', f);
                _SSFFSUTAddFile(sectors[f % (sizeof(sectors) / sizeof(sectors[0]))], name,
                                3u + f, 8);
            }
        }
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_NEEDS_ERASE);
        _SSFFSUTCheckAbsent(&vol, "n");
        if (how == 0u)
        {
            /* The tombstone stays needed while sector 2 is not erased */
            ent = _SSFFSUTEntry(&vol, "n");
            SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED));
        }
        else
        {
            /* One more name fills the index: the write erases sector 2 to release the tombstone */
            SSF_ASSERT(_SSFFSUTWrite(&vol, "z", 20, 9, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(vol.sector[2].state != SSF_FS_SECTOR_NEEDS_ERASE);
        }

        /* An obsolete unit of sector 2 reads erased again: every Mount still succeeds, "n"    */
        /* stays removed, and every acknowledged file reads                                    */
        SSFFSUnmount(&vol);
        _SSFFSUTObsoleteUnit(2, 1, false);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        _SSFFSUTCheckAbsent(&vol, "n");
        if (how == 1u)
        {
            _SSFFSUTCheckRead(&vol, "z", 20, 9, SSF_FS_OUTCOME_OK);
            for (f = 0; (f + 1u) < SSF_FS_MAX_FILES; f++)
            {
                _SSFFSUTName(name, 'f', f);
                _SSFFSUTCheckImageFile(&vol, name, 8, (uint8_t)(3u + f));
            }
        }
        SSFFSUnmount(&vol);
    }
}
#endif /* SSF_FS_UT_STD */

#define SSF_FS_UT_ROOM(sec) \
    ((sec)->dataBottom - (SSF_FS_HEADER_REGION + ((uint32_t)(sec)->slotCount * SSF_FS_SLOT_REGION)))

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Remove on a full 3-sector volume whose tombstone pair fits only in the reserve   */
/* (FS-14): a cut, clean or torn, at any op of the Remove or of the reclaims after it never      */
/* leaves the volume FULL for good: removes still succeed after it, then a small write.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveKeepsReserve(void)
{
    SSFFSVol_t vol;
    SSFFSSimCut_t kind;
    uint32_t k;
    uint8_t n;
    uint8_t sc;
    bool more;
    bool isRemoved;

    /* Sector 2: "z" (removed), "g" and "f", with no room left; sector 1: "e" and the          */
    /* tombstone pair of "z", with room for one program unit less than a pair; sector 0 is     */
    /* the empty reserve                                                                       */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(2, "z", 1, SSF_FS_PROGRAM_UNIT);
    _SSFFSUTAddFile(2, "g", 2, SSF_FS_PROGRAM_UNIT);
    _SSFFSUTAddFile(2, "f", 3, SSF_FS_UT_CAP - (3u * SSF_FS_SLOT_REGION) -
                               (2u * SSF_FS_PROGRAM_UNIT));
    _SSFFSUTAddFile(1, "e", 4, SSF_FS_UT_CAP - (5u * SSF_FS_SLOT_REGION) + SSF_FS_PROGRAM_UNIT);
    _SSFFSUTAddTomb(1, "z", 5);
    _SSFFSUTAddTomb(1, "z", 5);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    _SSFFSUTRestoreN(&vol, 3u);
    SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[1]) == ((2u * SSF_FS_SLOT_REGION) - SSF_FS_PROGRAM_UNIT));
    SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[2]) == 0);
    SSF_ASSERT(vol.sector[0].slotCount == 0);
    SSFFSUnmount(&vol);

    for (sc = 0; sc < 2u; sc++)
    {
        kind = (sc == 0u) ? SSF_FS_SIM_CUT_CLEAN : SSF_FS_SIM_CUT_TORN;
        for (k = 0; ; k++)
        {
            /* "g" is removed and reclaim runs dry, with a cut at op k */
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, 3u);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            isRemoved = SSFFSRemove(&vol, "g", NULL);
            for (n = 0, more = isRemoved; more && (n < 10u); n++)
            { if (SSFFSReclaim(&vol, &more, NULL) == false) break; }
            /* Was the cut not reached? */
            if (_ssfFSUTSim.isCutArmed)
            {
                SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, kind);
                SSFFSUnmount(&vol);
                break;
            }
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);

            /* After the cut the files are intact and removes succeed; then a small write does */
            _SSFFSUTRemountRaw(&vol, 3u);
            _SSFFSUTCheckImageFile(&vol, "f", SSF_FS_UT_CAP - (3u * SSF_FS_SLOT_REGION) -
                                              (2u * SSF_FS_PROGRAM_UNIT), 3);
            _SSFFSUTCheckImageFile(&vol, "e", SSF_FS_UT_CAP - (5u * SSF_FS_SLOT_REGION) +
                                              SSF_FS_PROGRAM_UNIT, 4);
            if (isRemoved) _SSFFSUTCheckAbsent(&vol, "g");
            SSF_ASSERT(SSFFSRemove(&vol, "g", NULL));
            /* FS-22: a small write fits before "f" goes, though a cut left one record of the  */
            /* pair: the reclaim that frees the needed pair is a release step                  */
            for (n = 0, more = true; more; n++)
            {
                SSF_ASSERT(n < 10u);
                SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
            }
            SSF_ASSERT(_SSFFSUTWrite(&vol, "h", SSF_FS_PROGRAM_UNIT, 6, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(SSFFSRemove(&vol, "f", NULL));
            for (n = 0, more = true; more; n++)
            {
                SSF_ASSERT(n < 10u);
                SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
            }
            SSF_ASSERT(_SSFFSUTWrite(&vol, "h", SSF_FS_PROGRAM_UNIT, 5, SSF_FS_OUTCOME_OK));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckAbsent(&vol, "f");
            _SSFFSUTCheckAbsent(&vol, "g");
            _SSFFSUTCheckRead(&vol, "h", SSF_FS_PROGRAM_UNIT, 5, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckImageFile(&vol, "e", SSF_FS_UT_CAP - (5u * SSF_FS_SLOT_REGION) +
                                              SSF_FS_PROGRAM_UNIT, 4);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k > 6u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that each tombstone vol's index holds as needed is needed for a fresh Mount too.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckTombsAsMount(const SSFFSVol_t *vol)
{
    static SSFFSVol_t mnt;
    SSFFSOutcome_t outcome;
    const SSFFSEntry_t *ent;
    uint16_t e;

    SSF_ASSERT(_SSFFSUTMount(&mnt, vol->sectorCount, &outcome));
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        if ((vol->entry[e].flags & SSF_FS_ENTRY_TOMB_NEEDED) == 0) continue;
        ent = _SSFFSUTEntry(&mnt, vol->entry[e].name);
        SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED));
    }
    SSFFSUnmount(&mnt);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests tombstone release around an erase left in flight (FS-17, C4-01). A Remove with no  */
/* room while the reserve erases finishes the erase first, releasing the tombstone of "x",      */
/* needed only by x's record in the erased sector, as a fresh Mount finds; its own deletion     */
/* records then fit, so no record is voided in place, and the file's sector put back as it was  */
/* before the call, as a cut of its erase could leave it, does not bring the file back. Before  */
/* the fix the Remove voided the file in place and freed its entry, and it then read again. A   */
/* release owed waits while a sector erases.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReleaseAfterOpen(void)
{
    SSFFSVol_t vol;
    const SSFFSEntry_t *ent;
    SSFFSOutcome_t outcome;
    size_t readLen;
    uint16_t k;
    bool more;

    /* Sector 1: x's record only (removed); sector 0: x's tombstone pair and "B", which leaves */
    /* room for less than a slot, so no step can move sector 0                                */
    _SSFFSUTFormattedN(2u);
    _SSFFSUTAddFile(1, "x", 1, SSF_FS_PROGRAM_UNIT);
    _SSFFSUTAddTomb(0, "x", 2);
    _SSFFSUTAddTomb(0, "x", 2);
    _SSFFSUTAddFile(0, "B", 3, SSF_FS_UT_CAP - (4u * SSF_FS_SLOT_REGION) + SSF_FS_PROGRAM_UNIT);
    _SSFFSUTRemountRaw(&vol, 2u);
    SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[0]) == (SSF_FS_SLOT_REGION - SSF_FS_PROGRAM_UNIT));
    ent = _SSFFSUTEntry(&vol, "x");
    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED));

    /* Reclaim starts sector 1's erase, left in flight */
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 50u);
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_ERASING);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, SSF_FS_SECTOR_SIZE);

    /* B's tombstone pair fits nowhere while sector 1 erases: the Remove finishes the erase, */
    /* which releases x's tombstone, as a fresh Mount has it, and so makes room for the pair */
    /* (C4-01)                                                                               */
    SSF_ASSERT(SSFFSRemove(&vol, "B", NULL));
    ent = _SSFFSUTEntry(&vol, "B");
    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_HAS_TOMB));
    SSF_ASSERT((vol.sector[1].state == SSF_FS_SECTOR_DATA) && (ent->tomb.sector == 1u));
    for (k = 0; k < 3u; k++) SSF_ASSERT(_SSFFSUTIsVoided(0, k) == false);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "x") == NULL);
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    _SSFFSUTRemount(&vol);
    SSF_ASSERT(SSFFSReadFile(&vol, "B", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                             &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "x") == NULL);
    SSFFSUnmount(&vol);

    /* A cut of sector 0's erase leaves it as it was before the Remove: B stays removed */
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, SSF_FS_SECTOR_SIZE);
    _SSFFSUTRemountRaw(&vol, 2u);
    _SSFFSUTCheckAbsent(&vol, "B");
    SSFFSUnmount(&vol);

    /* Sector 0: y's record only (removed); sector 1: y's tombstone pair. Reclaim starts      */
    /* sector 0's erase; a release owed waits for it, as the release's reads would finish it  */
    /* in the port behind the volume's back                                                   */
    _SSFFSUTFormattedN(2u);
    _SSFFSUTAddFile(0, "y", 1, SSF_FS_PROGRAM_UNIT);
    _SSFFSUTAddTomb(1, "y", 2);
    _SSFFSUTAddTomb(1, "y", 2);
    _SSFFSUTRemountRaw(&vol, 2u);
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 50u);
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT(vol.sector[0].state == SSF_FS_SECTOR_ERASING);
    vol.isReleaseOwed = true;
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", SSF_FS_PROGRAM_UNIT, 0x33u, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(vol.sector[0].state == SSF_FS_SECTOR_ERASING);
    ent = _SSFFSUTEntry(&vol, "y");
    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED));

    /* Once reclaim is dry, every tombstone held as needed is needed for Mount too */
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    do { SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL)); } while (more);
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT((vol.sector[0].state != SSF_FS_SECTOR_ERASING) &&
               (vol.sector[1].state != SSF_FS_SECTOR_ERASING));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "y") == NULL);
    _SSFFSUTCheckTombsAsMount(&vol);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a new name at a full index whose release erase is left in flight (FS-18): the      */
/* write finishes that erase and releases the tombstone rather than return TOO_MANY_FILES.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCreateAfterRelease(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t k;
    bool isFailArmed;
    bool ok;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint16_t f;

    if (SSF_FS_UT_INDEX_FITS(2u, 8u) == false) return;

    /* The index is full; the last file is removed, so its entry holds only its tombstone */
    _SSFFSUTFresh(&vol, 4u);
    for (f = 0; f < SSF_FS_MAX_FILES; f++)
    {
        _SSFFSUTName(name, 'f', f);
        SSF_ASSERT(_SSFFSUTWrite(&vol, name, 8, (uint8_t)f, SSF_FS_OUTCOME_OK));
    }
    SSF_ASSERT(SSFFSRemove(&vol, name, NULL));
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    /* With the erase busy for a poll, a new name still gets an entry */
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 1u);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, name);
    SSFFSUnmount(&vol);

    /* The step that frees the entry fails at each op: the write is refused with DEVICE, not     */
    /* TOO_MANY_FILES, or done, and every other file is there                                    */
    for (k = 0; ; k++)
    {
        SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
        _SSFFSUTRestoreN(&vol, 4u);
        SSFFSSimFailKindAt(&_ssfFSUTSim, k, SSF_FS_SIM_FAIL_CLEAN);
        ok = SSFFSWriteFile(&vol, "new", _SSFFSUTPattern(8, 0x77u), 8, &outcome);
        isFailArmed = _ssfFSUTSim.isFailArmed;
        SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
        SSF_ASSERT(outcome == (ok ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEVICE));
        if (k == 0u) SSF_ASSERT(ok == false);
        _SSFFSUTCheckAbsent(&vol, name);
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, 4u);
        if (ok) _SSFFSUTCheckRead(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckAbsent(&vol, name);
        _SSFFSUTCheckRead(&vol, "f00", 8, 0, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
        if (isFailArmed) break;
    }
}

#define SSF_FS_UT_BIG_LEN (3000u)

#if SSF_FS_UT_STD
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a new name at a full index whose tombstone release has nowhere to move its victim  */
/* until a needs-erase sector is erased (FS-24): the write erases it first, releases, and gets   */
/* an entry rather than return TOO_MANY_FILES.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCreateAfterErase(void)
{
    SSFFSVol_t vol;
    char name[4] = { 'f', '0', '0', 0 };
    uint16_t f;

    if (SSF_FS_UT_INDEX_FITS(1u, 1u) == false) return;

    /* Sector 0: small files; sector 1: "big", the old record of "z" and its tombstone pair,     */
    /* more live bytes than sector 0's room; sector 2 needs an erase; the index is full          */
    _SSFFSUTFormattedN(3u);
    for (f = 0; (f + 2u) < SSF_FS_MAX_FILES; f++)
    {
        name[1] = (char)('0' + (f / 10u));
        name[2] = (char)('0' + (f % 10u));
        _SSFFSUTAddFile(0, name, 2u + f, 1u);
    }
    _SSFFSUTAddFile(1, "z", 1u, 1u);
    _SSFFSUTAddFile(1, "big", 100u, SSF_FS_UT_BIG_LEN);
    _SSFFSUTAddTomb(1, "z", 101u);
    _SSFFSUTAddTomb(1, "z", 101u);
    _SSFFSUTObsoleteUnit(2, 0, true);
    _SSFFSUTObsoleteUnit(2, 1, true);
    _SSFFSUTRemountRaw(&vol, 3u);
    SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_NEEDS_ERASE);
    SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[0]) < vol.sector[1].liveBytes);

    SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckImageFile(&vol, "big", SSF_FS_UT_BIG_LEN, 100u);
    _SSFFSUTCheckImageFile(&vol, "f00", 1u, 2u);
    _SSFFSUTCheckAbsent(&vol, "z");
    SSFFSUnmount(&vol);
}
#endif /* SSF_FS_UT_STD */

#if SSF_FS_UT_STD
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a new name at a full index with no empty sector, as a cut in a reclaim leaves it   */
/* (F5-04). Case 0: a tombstone holds an entry, so the write makes an empty sector, releases the */
/* tombstone and gets the entry, without a call of SSFFSReclaim(). Case 1: every entry holds a   */
/* file, so the write is refused and changes nothing on flash, each time.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCreateNoEmpty(void)
{
    SSFFSVol_t vol;
    char name[4] = { 'f', '0', '0', 0 };
    uint64_t writes;
    uint16_t f;
    uint8_t full;

    if (SSF_FS_UT_INDEX_FITS(1u, 1u) == false) return;

    for (full = 0; full < 2u; full++)
    {
        /* Sector 0: small files; sector 1: "z" and "big", more live bytes than sector 0's room; */
        /* sector 2: only an old record                                                          */
        _SSFFSUTFormattedN(3u);
        _SSFFSUTAddFile(2, "f00", 2u, SSF_FS_UT_BIG_LEN);
        for (f = 0; (f + 2u) < SSF_FS_MAX_FILES; f++)
        {
            name[1] = (char)('0' + (f / 10u));
            name[2] = (char)('0' + (f % 10u));
            _SSFFSUTAddFile(0, name, 10u + f, 1u);
        }
        _SSFFSUTAddFile(1, "z", 1u, 1u);
        _SSFFSUTAddFile(1, "big", 100u, SSF_FS_UT_BIG_LEN);
        if (full == 0u)
        {
            _SSFFSUTAddTomb(1, "z", 101u);
            _SSFFSUTAddTomb(1, "z", 101u);
        }
        _SSFFSUTRemountRaw(&vol, 3u);
        SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_DATA);
        SSF_ASSERT((vol.sector[2].slotCount == 1u) && (vol.sector[2].liveBytes == 0u));
        SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[0]) < vol.sector[1].liveBytes);

        writes = _SSFFSUTWrites();
        if (full == 0u) SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_OK));
        else
        {
            for (f = 0; f < 2u; f++)
            {
                SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_TOO_MANY_FILES) ==
                           false);
            }
            SSF_ASSERT(_SSFFSUTWrites() == writes);
        }
        _SSFFSUTRemount(&vol);
        if (full == 0u) _SSFFSUTCheckRead(&vol, "new", 8, 0x77u, SSF_FS_OUTCOME_OK);
        else _SSFFSUTCheckAbsent(&vol, "new");
        if (full == 0u) _SSFFSUTCheckAbsent(&vol, "z");
        else _SSFFSUTCheckImageFile(&vol, "z", 1u, 1u);
        _SSFFSUTCheckImageFile(&vol, "big", SSF_FS_UT_BIG_LEN, 100u);
        _SSFFSUTCheckImageFile(&vol, "f00", 1u, 10u);
        SSFFSUnmount(&vol);
    }
}
#endif /* SSF_FS_UT_STD */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a deletion record stays needed when the flash stops answering, at each read,  */
/* while an erase is finished and older records are looked for (F5-12): "z" has one in sector 1. */
/* Released, its deletion record would be erased later and the file be back.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSilentRelease(void)
{
    SSFFSVol_t vol;
    uint16_t cases = 0;
    uint16_t n;
    SSFFSStat_t stat;
    SSFFSStat_t after;
    bool isOwed;

    /* Past the blank check, which reads the sector in work buffers */
    for (n = 0; n < ((SSF_FS_SECTOR_SIZE / SSF_FS_WORK_BUF_SIZE) + 40u); n++)
    {
        /* Sector 0 holds only an old record, so the first reclaim erases it */
        _SSFFSUTFormattedN(3u);
        _SSFFSUTAddFile(0, "g", 1u, 1000u);
        _SSFFSUTAddFile(1, "z", 2u, 10u);
        _SSFFSUTAddFile(1, "keep", 3u, SSF_FS_UT_BIG_LEN);
        _SSFFSUTAddFile(2, "g", 4u, 10u);
        _SSFFSUTAddTomb(2, "z", 5u);
        _SSFFSUTAddTomb(2, "z", 5u);
        _SSFFSUTRemountRaw(&vol, 3u);
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 3u);
        SSF_ASSERT(SSFFSReclaim(&vol, NULL, NULL));
        SSF_ASSERT(vol.sector[0].state == SSF_FS_SECTOR_ERASING);

        while (SSFFSSimIsBusy(&_ssfFSUTSim)) { }
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);

        /* Read n and all after it in the call that finishes the erase fail */
        SSFFSSimReadOutageAt(&_ssfFSUTSim, n, SSF_FS_UT_OUTAGE_LASTING);
        (void)SSFFSReclaim(&vol, NULL, NULL);
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
        SSF_ASSERT(_SSFFSUTEntry(&vol, "z") != NULL);
        SSF_ASSERT((_SSFFSUTEntry(&vol, "z")->flags & SSF_FS_ENTRY_TOMB_NEEDED) != 0);
        isOwed = vol.isReleaseOwed;
        if (isOwed) cases++;

        /* Stat makes up for it first: its figures are those after the release (C5-03) */
        SSFFSStat(&vol, &stat);
        SSF_ASSERT((isOwed == false) || (vol.isReleaseOwed == false));
        SSFFSStat(&vol, &after);
        SSF_ASSERT(memcmp(&stat, &after, sizeof(stat)) == 0);

        /* The next call makes up for it: "z" keeps its tombstone or its old record is erased */
        SSF_ASSERT(SSFFSReclaim(&vol, NULL, NULL));
        SSF_ASSERT(vol.isReleaseOwed == false);
        SSF_ASSERT((_SSFFSUTEntry(&vol, "z") != NULL) || (vol.sector[1].slotCount == 0u));
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, 3u);
        _SSFFSUTCheckAbsent(&vol, "z");
        _SSFFSUTCheckImageFile(&vol, "keep", SSF_FS_UT_BIG_LEN, 3u);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(cases > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that writes go on after a program fails, at each one, while reclaim copies the     */
/* live records of one of two sectors (F5-05): the index goes back to the originals, so the      */
/* half-filled copy is erased and the step done again. "z" is removed, its tombstone needed.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCopyFails(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSOutcome_t first;
    uint16_t undone = 0;
    uint16_t n;
    uint16_t v;
    uint8_t j;

    for (n = 0; n < 60u; n++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_MIN_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "z", 1, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSRemove(&vol, "z", NULL));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 1000, 2, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 1200, 3, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 600, 4, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 300, 5, SSF_FS_OUTCOME_OK));
        v = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
        SSF_ASSERT((_SSFFSUTEntry(&vol, "z")->flags & SSF_FS_ENTRY_TOMB_NEEDED) != 0);
        SSF_ASSERT((vol.sector[v].slotCount == 7u) && (vol.sector[v ^ 1u].slotCount == 0u));

        SSFFSSimFailAt(&_ssfFSUTSim, n);
        (void)SSFFSWriteFile(&vol, "d", _SSFFSUTPattern(500, 6), 500, &first);
        SSFFSSimPowerOn(&_ssfFSUTSim);
        /* Was a copy cut short after another, or after the tombstone's? */
        if ((first == SSF_FS_OUTCOME_DEVICE) && (vol.sector[v].state == SSF_FS_SECTOR_DATA) &&
            (vol.sector[v].slotCount == 7u) && (vol.sector[v ^ 1u].slotCount > 2u))
        {
            undone++;
            _SSFFSUTCheckLive(&vol);
            SSF_ASSERT(vol.sector[v ^ 1u].liveBytes == 0u);
            SSF_ASSERT(_SSFFSUTEntry(&vol, "z")->tomb.sector == v);
            SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.ext[0].sector == v);
        }

        /* Not once the sector could not be retired, which leaves it out until the next Mount */
        if ((vol.sector[0].state != SSF_FS_SECTOR_EXCLUDED) &&
            (vol.sector[1].state != SSF_FS_SECTOR_EXCLUDED))
        {
            outcome = SSF_FS_OUTCOME_MAX;
            for (j = 0; j < 4u; j++)
            {
                if (SSFFSWriteFile(&vol, "d", _SSFFSUTPattern(500, 6), 500, &outcome)) break;
            }
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_UNCHANGED));
            _SSFFSUTCheckRead(&vol, "d", 500, 6, SSF_FS_OUTCOME_OK);
        }
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, "z");
        _SSFFSUTCheckRead(&vol, "a", 1000, 2, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "b", 1200, 3, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "c", 300, 5, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(undone > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that live bytes counted while the flash does not answer, from each read of a       */
/* Remove on, are counted again by the next call, here SSFFSStat() (F5-05).                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCountAgain(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    uint16_t owed = 0;
    uint16_t n;
    bool isRemoved;

    /* A work buffer of a few bytes takes more reads to get there */
    for (n = 0; (n < 60u) || ((owed == 0u) && (n < 5000u)); n++)
    {
        _SSFFSUTFresh(&vol, 3u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 1000, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 1200, 2, SSF_FS_OUTCOME_OK));
        SSFFSSimReadOutageAt(&_ssfFSUTSim, n, SSF_FS_UT_OUTAGE_LASTING);
        isRemoved = SSFFSRemove(&vol, "a", NULL);
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
        /* A Remove that failed may still have left its tombstone for the next Mount */
        if (isRemoved && vol.isLiveOwed) owed++;
        SSFFSStat(&vol, &stat);
        SSF_ASSERT(vol.isLiveOwed == false);
        if (isRemoved) _SSFFSUTCheckLive(&vol);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(owed > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts no sector of vol is excluded.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckNoExcluded(const SSFFSVol_t *vol)
{
    uint16_t i;

    for (i = 0; i < vol->sectorCount; i++)
    { SSF_ASSERT(vol->sector[i].state != SSF_FS_SECTOR_EXCLUDED); }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim of a live file whose slot decays after Mount (FS-8): on two sectors every  */
/* later write succeeds and no sector is excluded; the file falls back to its previous version, */
/* or is gone, as a remount finds.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDecayedSlot(void)
{
    SSFFSVol_t vol;
    SSFFSLoc_t loc;
    uint16_t len = 0;
    uint16_t j;
    uint8_t hasPrev;

    for (hasPrev = 0; hasPrev < 2u; hasPrev++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_MIN_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK));
        if (hasPrev != 0u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 2, SSF_FS_OUTCOME_OK));

        /* One bit of the slot of "a" decays */
        loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
        SSFFSSimFlipBit(&_ssfFSUTSim, (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) -
                                                 _ssfFSUTMem) + 6u, 0);

        /* Every sector is reclaimed, some more than once */
        for (j = 0; j < 60u; j++)
        {
            len = (uint16_t)(300u + ((j * 37u) % 700u));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", len, (uint8_t)j, SSF_FS_OUTCOME_OK));
            _SSFFSUTCheckNoExcluded(&vol);
        }
        _SSFFSUTCheckRead(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "b", len, (uint8_t)(j - 1u), SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckFallback(&vol, hasPrev != 0u);
        _SSFFSUTCheckLive(&vol);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "keep", 700, 9, SSF_FS_OUTCOME_OK);
        if (hasPrev != 0u) _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        else _SSFFSUTCheckAbsent(&vol, "a");
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets to 1 the lowest 0 bit of the first byte of header copy c of sector i (its program cut    */
/* short, or a weak bit).                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTHeaderBit(uint16_t i, uint8_t c)
{
    uint32_t offset = ((uint32_t)i * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_COPY_OFFSET(c);
    uint8_t bit = 0;

    while ((_ssfFSUTMem[offset] & (1u << bit)) != 0u) bit++;
    SSFFSSimFlipBit(&_ssfFSUTSim, offset, bit);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a header program cut with one copy whole (FS-28): Mount does not use the empty     */
/* sector until it is erased, so a later weak bit in the whole copy loses no file. A sector that */
/* holds a file is kept. The limit AR09 when it is an empty volume's only header.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTHeaderCut(void)
{
    static const char *const names[] = { "a", "b", "c", "d" };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSOutcome_t outcome;
    uint16_t count;
    uint16_t i;
    uint8_t c;
    uint8_t n;

    for (count = SSF_FS_MIN_SECTORS; count <= SSF_FS_UT_SECTORS; count++)
    {
        for (c = 0; c < 2u; c++)
        {
            /* Copy c of every header but the last is one bit short; the sectors are empty */
            _SSFFSUTFresh(&vol, count);
            SSFFSUnmount(&vol);
            for (i = 0; i < (count - 1u); i++) _SSFFSUTHeaderBit(i, c);
            _SSFFSUTRemountRaw(&vol, count);

            /* Files written now survive one weak bit in the other copy of every header */
            for (n = 0; n < 4u; n++)
            { SSF_ASSERT(_SSFFSUTWrite(&vol, names[n], 300, n, SSF_FS_OUTCOME_OK)); }
            SSFFSUnmount(&vol);
            while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
            for (i = 0; i < count; i++)
            {
                if (_SSFFSUTSlotPtr(i, 0)[0] != 0xffu) _SSFFSUTHeaderBit(i, (uint8_t)(1u - c));
            }
            _SSFFSUTRemountRaw(&vol, count);
            for (n = 0; n < 4u; n++)
            { _SSFFSUTCheckRead(&vol, names[n], 300, n, SSF_FS_OUTCOME_OK); }

            /* Those sectors hold files: one bad copy does not retire them */
            SSFFSStat(&vol, &stat);
            SSF_ASSERT(stat.fileCount == 4u);
            for (i = 0; i < count; i++)
            {
                if (_SSFFSUTSlotPtr(i, 0)[0] != 0xffu)
                { SSF_ASSERT(vol.sector[i].state == SSF_FS_SECTOR_DATA); }
            }
            SSFFSUnmount(&vol);
        }
    }

    /* Limit (AR09): an empty 2-sector volume whose only header is cut with copy c whole mounts, */
    /* the sectors waiting for an erase; if copy c then fails before the next write or reclaim,  */
    /* Mount gives NOT_FORMATTED (no file was held)                                             */
    for (c = 0; c < 2u; c++)
    {
        _SSFFSUTFresh(&vol, 2);
        SSFFSUnmount(&vol);
        memset(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE], 0xff, SSF_FS_SECTOR_SIZE);
        _SSFFSUTHeaderBit(0, (uint8_t)(1u - c));
        _SSFFSUTRemountRaw(&vol, 2);
        SSFFSStat(&vol, &stat);
        SSF_ASSERT((stat.fileCount == 0) && (stat.needsEraseSectors == 2u));
        SSFFSUnmount(&vol);
        _SSFFSUTHeaderBit(0, c);
        SSF_ASSERT(_SSFFSUTMount(&vol, 2, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FORMATTED);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a decayed version whose previous version, in the same sector, does not fit the     */
/* step's destination (FS-11): the file is dropped and the volume stays consistent.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFallbackNoRoom(void)
{
    SSFFSVol_t vol;
    uint32_t erases;
    bool more;

    /* Sector 1: "a" 2000 bytes, then "a" 100 bytes; sector 2: "keep", leaving 600 bytes; the */
    /* reserve is sector 0. Reclaim moves sector 1 (most dead bytes) into sector 2            */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(1, "a", 1, 2000);
    _SSFFSUTAddFile(1, "a", 2, 100);
    _SSFFSUTAddFile(2, "keep", 3, SSF_FS_UT_CAP - SSF_FS_SLOT_REGION - 600u);
    _SSFFSUTRemountRaw(&vol, 3u);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->previous.ext[0].sector == 1u);

    /* The 100-byte version's data decays; its 2000-byte previous does not fit sector 2 */
    _SSFFSUTCorruptData(1, 1);
    erases = vol.sector[1].eraseCount;
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT(vol.sector[1].eraseCount == (erases + 1u));
    _SSFFSUTCheckNoExcluded(&vol);
    _SSFFSUTCheckAbsent(&vol, "a");
    _SSFFSUTCheckLive(&vol);
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    _SSFFSUTCheckSize(&vol, "keep", SSF_FS_UT_CAP - SSF_FS_SLOT_REGION - 600u,
                      SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
}

#define SSF_FS_UT_FB_NEW (1500u)
#define SSF_FS_UT_FB_KEEP (SSF_FS_UT_CAP - (2u * SSF_FS_SLOT_REGION) - SSF_FS_UT_FB_NEW - 600u)

/* --------------------------------------------------------------------------------------------- */
/* Asserts an image-built nameStr (byte j = fill + j) reads back len bytes with expect.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckFbRead(SSFFSVol_t *vol, const char *nameStr, size_t len, uint8_t fill,
                                SSFFSOutcome_t expect)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    size_t readLen = 0x5a5au;
    size_t j;

    SSF_ASSERT(SSFFSReadFile(vol, nameStr, _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &readLen,
                             &outcome));
    SSF_ASSERT((outcome == expect) && (readLen == len));
    for (j = 0; j < len; j++) SSF_ASSERT(_ssfFSUTRead[j] == (uint8_t)(fill + j));
}

/* --------------------------------------------------------------------------------------------- */
/* Places "a" 2000 bytes (seed 1) in sector 1, then "a" 1500 bytes (seed 2) and "keep" in       */
/* sector 2 leaving 600 bytes, mounts, and decays the newer "a"'s data (AR07 tests).             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFallbackImage(SSFFSVol_t *vol)
{
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(1, "a", 1, 2000);
    _SSFFSUTAddFile(2, "a", 2, SSF_FS_UT_FB_NEW);
    _SSFFSUTAddFile(2, "keep", 3, SSF_FS_UT_FB_KEEP);
    _SSFFSUTRemountRaw(vol, 3u);
    _SSFFSUTCorruptData(2, 0);
}

#if SSF_FS_UT_STD
/* --------------------------------------------------------------------------------------------- */
/* Unit tests what Size and a later Mount report around a decayed newest version (AR07 limits):  */
/* Size reads only the index, so it gives the newest version until a read finds the damage;     */
/* with the previous version still there, OLDER_VERSION from then on and after a remount, and   */
/* OK once reclaim has erased the lost version's records; with it dropped by reclaim, ReadFile  */
/* gives CORRUPT, Size the lost version, and the next Mount OK without the file.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFallbackGone(void)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    size_t readLen = 0x5a5au;
    size_t j;
    uint32_t erases;
    uint8_t n;
    bool more = true;

    /* The previous version kept: Size gives the newest until a read falls back */
    _SSFFSUTFallbackImage(&vol);
    _SSFFSUTCheckSize(&vol, "a", SSF_FS_UT_FB_NEW, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckFbRead(&vol, "a", 2000u, 1u, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckSize(&vol, "a", 2000u, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckSize(&vol, "a", 2000u, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckFbRead(&vol, "a", 2000u, 1u, SSF_FS_OUTCOME_OLDER_VERSION);
    /* Reclaim erases the lost version's records; the next Mount reports OK */
    erases = vol.sector[2].eraseCount;
    for (n = 0; more && (n < 8u); n++) SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT((more == false) && (vol.sector[2].eraseCount > erases));
    _SSFFSUTCheckFbRead(&vol, "a", 2000u, 1u, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckSize(&vol, "a", 2000u, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckFbRead(&vol, "a", 2000u, 1u, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckFbRead(&vol, "keep", SSF_FS_UT_FB_KEEP, 3u, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}

    /* The previous version dropped first: reclaim of sector 1, with no read before it */
    _SSFFSUTFallbackImage(&vol);
    erases = vol.sector[1].eraseCount;
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT(vol.sector[1].eraseCount == (erases + 1u));
    memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
    SSF_ASSERT(SSFFSReadFile(&vol, "a", _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &readLen,
                             &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_CORRUPT);
    for (j = 0; j < SSF_FS_UT_FB_NEW; j++) SSF_ASSERT(_ssfFSUTRead[j] == 0);
    _SSFFSUTCheckSize(&vol, "a", SSF_FS_UT_FB_NEW, SSF_FS_OUTCOME_OK);
    /* The next Mount reports OK without the file, its records still on flash */
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "a");
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(2, 0), SSF_FS_SLOT_SIZE, &slot));
    SSF_ASSERT((strcmp(slot.name, "a") == 0) && (slot.sequence == 2u));
    _SSFFSUTCheckFbRead(&vol, "keep", SSF_FS_UT_FB_KEEP, 3u, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
}
#endif /* SSF_FS_UT_STD */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim of a needed tombstone whose only copy decays after Mount (FS-8): the pair  */
/* is rebuilt from the index with its sequence, no sector is excluded, and the removed file     */
/* stays removed after a remount.                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTombRebuilt(void)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    const SSFFSEntry_t *ent;
    uint32_t erases;
    uint16_t k;
    uint8_t c;
    bool more;

    /* Sector 1: n's tombstone (one copy; the second was never written), "d" twice; sector 2: */
    /* n's older record and "keep"; the reserve is sector 0                                    */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(2, "n", 1, 16);
    _SSFFSUTAddTomb(1, "n", 2);
    _SSFFSUTAddFile(1, "d", 3, SSF_FS_UT_CAP / 2u);
    _SSFFSUTAddFile(1, "d", 4, 16);
    _SSFFSUTAddFile(2, "keep", 5, SSF_FS_UT_CAP / 2u);
    _SSFFSUTRemountRaw(&vol, 3u);
    ent = _SSFFSUTEntry(&vol, "n");
    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) &&
               (ent->tomb.sector == 1u));

    /* The tombstone's only copy decays; reclaim of sector 1 rebuilds the pair */
    SSFFSSimFlipBit(&_ssfFSUTSim, (uint32_t)(_SSFFSUTSlotPtr(1, ent->tomb.slot) -
                                             _ssfFSUTMem) + 6u, 0);
    erases = vol.sector[1].eraseCount;
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT(vol.sector[1].eraseCount == (erases + 1u));
    _SSFFSUTCheckNoExcluded(&vol);
    ent = _SSFFSUTEntry(&vol, "n");
    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) &&
               (ent->tomb.sector != 1u) && (ent->tombSequence == 2u));
    for (c = 0; c < 2u; c++)
    {
        k = (uint16_t)(ent->tomb.slot + c);
        SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(ent->tomb.sector, k),
                                            SSF_FS_SLOT_SIZE, &slot));
        SSF_ASSERT((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) && (slot.sequence == 2u) &&
                   (strcmp(slot.name, "n") == 0));
    }
    _SSFFSUTCheckLive(&vol);
    SSF_ASSERT(_SSFFSCheckForTest(&vol));

    /* After a remount n stays removed and its tombstone needed, as the index had it */
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    do { SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL)); } while (more);
    _SSFFSUTCheckTombsAsMount(&vol);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "n");
    _SSFFSUTCheckSize(&vol, "d", 16, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of the file that fills sector i of vol.                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTFill(const SSFFSVol_t *vol, uint16_t i)
{
    return vol->sector[i].dataBottom - SSF_FS_HEADER_REGION -
           ((uint32_t)(vol->sector[i].slotCount + 1u) * SSF_FS_SLOT_REGION);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Remove of a file whose record decays, the reclaim that makes room for its          */
/* tombstone dropping it from the index (F5-01): the entry keeps the name, so the tombstone can  */
/* be rebuilt from it once both its copies decay too.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveDropped(void)
{
    SSFFSVol_t vol;
    const SSFFSEntry_t *ent;
    SSFFSLoc_t loc;
    SSFFSOutcome_t outcome;
    uint32_t left;
    uint32_t len;
    uint64_t erases;
    uint16_t drops = 0;
    uint16_t e;
    uint16_t i;
    uint16_t j;
    uint8_t c;

    /* Sector A: "n" removed and written again, "x", then dead data. Sector B: "keep" and "d",   */
    /* then the tombstone of "x", which leaves too little for that of "n" until A, with less     */
    /* live, is reclaimed. A write that would leave no room for a tombstone is refused           */
    for (left = 0; left < (6u * SSF_FS_SLOT_REGION); left += 2u * SSF_FS_PROGRAM_UNIT)
    {
        _SSFFSUTFresh(&vol, 3u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "n", 20, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSRemove(&vol, "n", NULL));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "n", 20, 2, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 20, 7, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "d", SSF_FS_UT_CAP / 3u, 3, SSF_FS_OUTCOME_OK));
        i = _SSFFSUTEntry(&vol, "n")->current.ext[0].sector;
        SSF_ASSERT(_SSFFSUTWrite(&vol, "d", _SSFFSUTFill(&vol, i) - (4u * SSF_FS_SLOT_REGION), 4,
                                 SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTEntry(&vol, "d")->current.ext[0].sector == i);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "keep", SSF_FS_UT_CAP / 2u, 5, SSF_FS_OUTCOME_OK));
        i = _SSFFSUTEntry(&vol, "keep")->current.ext[0].sector;
        SSF_ASSERT(i != _SSFFSUTEntry(&vol, "n")->current.ext[0].sector);
        len = _SSFFSUTFill(&vol, i) - left;
        if ((SSFFSWriteFile(&vol, "d", _SSFFSUTPattern(len, 6), len, &outcome) == false) ||
            (_SSFFSUTEntry(&vol, "d")->current.ext[0].sector != i))
        {
            SSFFSUnmount(&vol);
            continue;
        }
        SSF_ASSERT(SSFFSRemove(&vol, "x", NULL));
        loc = _SSFFSUTEntry(&vol, "n")->current.ext[0];
        SSFFSSimFlipBit(&_ssfFSUTSim, (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) -
                                                 _ssfFSUTMem) + 6u, 0);
        erases = _ssfFSUTSim.counters.erases;
        SSF_ASSERT(SSFFSRemove(&vol, "n", NULL));
        if (_ssfFSUTSim.counters.erases != erases) drops++;
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            SSF_ASSERT(((vol.entry[e].flags & SSF_FS_ENTRY_IN_USE) == 0) ||
                       (vol.entry[e].name[0] != 0));
        }

        /* Both copies of its tombstone decay; every sector is reclaimed */
        ent = _SSFFSUTEntry(&vol, "n");
        for (c = 0; (ent != NULL) && (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) && (c < 2u); c++)
        {
            SSFFSSimFlipBit(&_ssfFSUTSim,
                            (uint32_t)(_SSFFSUTSlotPtr(ent->tomb.sector,
                                                       (uint16_t)(ent->tomb.slot + c)) -
                                       _ssfFSUTMem) + 6u, 0);
        }
        for (j = 0; j < 30u; j++)
        { SSF_ASSERT(_SSFFSUTWrite(&vol, "d", 200, (uint8_t)j, SSF_FS_OUTCOME_OK)); }
        _SSFFSUTCheckAbsent(&vol, "n");
        SSFFSUnmount(&vol);
        SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome));
        _SSFFSUTCheckAbsent(&vol, "n");
        _SSFFSUTCheckRead(&vol, "d", 200, 29, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "keep", SSF_FS_UT_CAP / 2u, 5, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(drops > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a slot past where Mount looks that is not blank, as decay or a forger leaves it    */
/* (F8-01, F8-02): the call that would use it fails once and the next goes elsewhere, so no call */
/* gives OK for a record that is void, and the slot is never counted.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSlotNotBlank(void)
{
    static const char *names[] = { "b", "c", "d", "e" };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    uint32_t at;
    uint8_t how;
    uint8_t past;
    uint8_t n;
    uint8_t fails;

    for (how = 0; how < 3u; how++)
    {
        for (past = 2u; past < 5u; past++)
        {
            _SSFFSUTFresh(&vol, SSF_FS_UT_UNDER_SECTORS);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 50, 1, SSF_FS_OUTCOME_OK));
            loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
            SSFFSUnmount(&vol);
            at = (uint32_t)(_SSFFSUTSlotPtr(loc.sector, (uint16_t)(loc.slot + 1u + past)) -
                            _ssfFSUTMem);
            /* Two bits of its status unit, one of its body, or a whole slot of another place */
            if (how == 0)
            {
                SSFFSSimFlipBit(&_ssfFSUTSim, at + SSF_FS_SLOT_PROG_SIZE, 0);
                SSFFSSimFlipBit(&_ssfFSUTSim, at + SSF_FS_SLOT_PROG_SIZE, 1);
            }
            else if (how == 1u) SSFFSSimFlipBit(&_ssfFSUTSim, at + 6u, 0);
            else memcpy(&_ssfFSUTMem[at], _SSFFSUTSlotPtr(loc.sector, loc.slot), SSF_FS_SLOT_SIZE);
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_UNDER_SECTORS, &outcome));

            /* The calls use the slots in turn; "c" is removed, its pair two slots */
            fails = 0;
            for (n = 0; n < 4u; n++)
            {
                if (SSFFSWriteFile(&vol, names[n], _SSFFSUTPattern(60, n), 60, &outcome) == false)
                {
                    SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
                    fails++;
                    SSF_ASSERT(_SSFFSUTWrite(&vol, names[n], 60, n, SSF_FS_OUTCOME_OK));
                }
                _SSFFSUTCheckRead(&vol, names[n], 60, n, SSF_FS_OUTCOME_OK);
                if (n != 1u) continue;
                if (SSFFSRemove(&vol, "c", &outcome) == false)
                {
                    SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
                    fails++;
                    SSF_ASSERT(SSFFSRemove(&vol, "c", NULL));
                }
            }
            /* None fails only when it is met by a tombstone's second copy, which may fail */
            SSF_ASSERT(fails == ((past == 3u) ? 0u : 1u));
            SSFFSUnmount(&vol);
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_UNDER_SECTORS, &outcome));
            _SSFFSUTCheckRead(&vol, "a", 50, 1, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "b", 60, 0, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckAbsent(&vol, "c");
            _SSFFSUTCheckRead(&vol, "d", 60, 2, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "e", 60, 3, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
    }

    /* The first slot of an empty sector: one call fails, reclaim erases the sector, and the */
    /* volume goes on. Each empty sector in turn, whichever a write takes next               */
    for (how = 0; how < 3u; how++)
    {
        for (past = 1u; past < SSF_FS_UT_UNDER_SECTORS; past++)
        {
            _SSFFSUTFresh(&vol, SSF_FS_UT_UNDER_SECTORS);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 50, 1, SSF_FS_OUTCOME_OK));
            loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
            SSF_ASSERT(vol.sector[(loc.sector + past) % SSF_FS_UT_UNDER_SECTORS].slotCount == 0);
            at = (uint32_t)(_SSFFSUTSlotPtr((uint16_t)((loc.sector + past) %
                                                       SSF_FS_UT_UNDER_SECTORS), 0) - _ssfFSUTMem);
            if (how == 2u) SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, at));
            else SSFFSSimFlipBit(&_ssfFSUTSim, at + ((how == 0) ? 6u : SSF_FS_SLOT_PROG_SIZE), 0);
            fails = 0;
            for (n = 0; n < 60u; n++)
            {
                if (SSFFSWriteFile(&vol, "b", _SSFFSUTPattern(900, n), 900, NULL) == false)
                {
                    fails++;
                    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 900, n, SSF_FS_OUTCOME_OK));
                }
                /* Nothing goes to the place that does not read before its sector is erased (C08) */
                SSF_ASSERT((how != 2u) || (_ssfFSUTMem[at] == 0xffu) ||
                           (vol.sector[at / SSF_FS_SECTOR_SIZE].eraseCount > 0u));
                _SSFFSUTCheckRead(&vol, "b", 900, n, SSF_FS_OUTCOME_OK);
            }
            SSF_ASSERT(fails <= 1u);
            SSF_ASSERT((past > 1u) || (fails == 1u));
            _SSFFSUTCheckRead(&vol, "a", 50, 1, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_UNDER_SECTORS, &outcome));
            _SSFFSUTCheckRead(&vol, "b", 900, 59, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts some sector of vol other than one erasing holds a header that decodes on flash, so a  */
/* cut now leaves the volume formatted (FS-10).                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckHeaderKept(const SSFFSVol_t *vol)
{
    SSFFSHeader_t hdr;
    uint16_t i;
    uint8_t c;
    bool isAny = false;

    for (i = 0; (i < vol->sectorCount) && (isAny == false); i++)
    {
        if (vol->sector[i].state == SSF_FS_SECTOR_ERASING) continue;
        for (c = 0; c < 2u; c++)
        {
            if (_SSFFSHeaderDecodeForTest(&_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) +
                                                       SSF_FS_HEADER_COPY_OFFSET(c)],
                                          SSF_FS_HEADER_SIZE, &hdr)) isAny = true;
        }
    }
    SSF_ASSERT(isAny);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the header test's script on vol, asserting a header is kept after each call: false if   */
/* the armed cut fired. Outcomes are not checked.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTKeepWrite(SSFFSVol_t *vol, const char *nameStr, size_t len, uint8_t seed)
{
    (void)SSFFSWriteFile(vol, nameStr, _SSFFSUTPattern(len, seed), len, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* (The script, continued.)                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTKeepScript(SSFFSVol_t *vol)
{
    uint8_t step;
    uint8_t n;
    bool more;
    bool isArmed;

    for (step = 0; step < 9u; step++)
    {
        isArmed = _ssfFSUTSim.isCutArmed;
        switch (step)
        {
        case 0: _SSFFSUTKeepWrite(vol, "a", 40, 1); break;
        case 1: (void)SSFFSRemove(vol, "a", NULL); break;
        case 3: _SSFFSUTKeepWrite(vol, "b", SSF_FS_UT_CAP - SSF_FS_SLOT_REGION, 2); break;
        case 4: _SSFFSUTKeepWrite(vol, "b", SSF_FS_UT_CAP - (5u * SSF_FS_SLOT_REGION), 3); break;
        case 6: _SSFFSUTKeepWrite(vol, "c", 40, 4); break;
        case 7: (void)SSFFSRemove(vol, "b", NULL); break;
        default:
            for (n = 0, more = true; more && (n < 4u); n++)
            { if (SSFFSReclaim(vol, &more, NULL) == false) break; }
            break;
        }
        /* Did the armed cut fire? */
        if (isArmed && (_ssfFSUTSim.isCutArmed == false)) return false;
        _SSFFSUTCheckHeaderKept(vol);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that an erase never takes the last header (FS-10): on 2 sectors with a busy erase, */
/* a clean or torn cut at each op of a script, then from that image a device failure at each op */
/* of the script again; then a sector of dead records beside an erased one whose header write   */
/* fails. After every call a sector not erasing holds a header, and Mount works.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTHeaderKept(void)
{
    static uint8_t afterCut[sizeof(_ssfFSUTMem)];
    SSFFSVol_t vol;
    SSFFSSimCut_t kind;
    uint32_t i;
    uint32_t j;
    uint8_t sc;
    bool isFailArmed;

    _SSFFSUTFresh(&vol, SSF_FS_MIN_SECTORS);
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (sc = 0; sc < 2u; sc++)
    {
        kind = (sc == 0u) ? SSF_FS_SIM_CUT_CLEAN : SSF_FS_SIM_CUT_TORN;
        for (i = 0; ; i++)
        {
            /* The script with a cut at op i */
            SSF_ASSERT(i < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, SSF_FS_MIN_SECTORS);
            SSFFSSimSetEraseBusy(&_ssfFSUTSim, 3u);
            SSFFSSimCutAt(&_ssfFSUTSim, i, kind);
            /* Was the cut not reached? */
            if (_SSFFSUTKeepScript(&vol))
            {
                SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, kind);
                SSFFSUnmount(&vol);
                while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
                break;
            }
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            memcpy(afterCut, _ssfFSUTMem, sizeof(afterCut));

            /* From that image, the script again with a device failure at op j */
            for (j = 0; ; j++)
            {
                SSF_ASSERT(j < SSF_FS_UT_MAX_OPS);
                _SSFFSUTSimInit();
                memcpy(_ssfFSUTMem, afterCut, sizeof(_ssfFSUTMem));
                _SSFFSUTRemountRaw(&vol, SSF_FS_MIN_SECTORS);
                SSFFSSimSetEraseBusy(&_ssfFSUTSim, 3u);
                SSFFSSimFailAt(&_ssfFSUTSim, j);
                (void)_SSFFSUTKeepScript(&vol);
                isFailArmed = _ssfFSUTSim.isFailArmed;
                SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
                /* A torn cut now: the volume still mounts */
                SSFFSUnmount(&vol);
                SSFFSSimCutNow(&_ssfFSUTSim, SSF_FS_SIM_CUT_TORN);
                SSFFSSimPowerOn(&_ssfFSUTSim);
                _SSFFSUTRemountRaw(&vol, SSF_FS_MIN_SECTORS);
                SSFFSUnmount(&vol);
                /* Was the failure not reached? */
                if (isFailArmed) break;
            }
        }
    }

    /* Sector 0 holds only a tombstone no record needs; sector 1 is blank with no header. A    */
    /* failure at op j: the header write of sector 1 fails, then reclaim must not erase 0      */
    _SSFFSUTFormattedN(SSF_FS_MIN_SECTORS);
    _SSFFSUTAddTomb(0, "z", 1);
    memset(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE], 0xff, SSF_FS_SECTOR_SIZE);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    for (j = 0; ; j++)
    {
        SSF_ASSERT(j < 100u);
        _SSFFSUTRestoreN(&vol, SSF_FS_MIN_SECTORS);
        SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_NEEDS_ERASE);
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 3u);
        SSFFSSimFailAt(&_ssfFSUTSim, j);
        for (i = 0; i < 4u; i++)
        {
            (void)SSFFSReclaim(&vol, NULL, NULL);
            _SSFFSUTCheckHeaderKept(&vol);
        }
        isFailArmed = _ssfFSUTSim.isFailArmed;
        SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
        SSFFSUnmount(&vol);
        SSFFSSimCutNow(&_ssfFSUTSim, SSF_FS_SIM_CUT_TORN);
        SSFFSSimPowerOn(&_ssfFSUTSim);
        _SSFFSUTRemountRaw(&vol, SSF_FS_MIN_SECTORS);
        SSFFSUnmount(&vol);
        if (isFailArmed) break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Stat on 2 sectors whose active gap is below a slot and a minimum extent but holds  */
/* a slot, a small file and a tombstone pair (FS-20): freeBytes and maxWriteBytes give that file,*/
/* which a write stores; one byte more is FULL.                                                  */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_SMALL_GAP (64u)
static void _SSFFSUTMaxWriteSmallGap(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    size_t m;

    /* "a" leaves its sector a slot, a pair and SSF_FS_UT_SMALL_GAP bytes; the other is empty */
    SSF_ASSERT((SSF_FS_UT_SMALL_GAP + (2u * SSF_FS_SLOT_REGION)) < SSF_FS_MIN_EXTENT);
    _SSFFSUTFresh(&vol, SSF_FS_MIN_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_CAP - (4u * SSF_FS_SLOT_REGION) -
                             SSF_FS_UT_SMALL_GAP - (vol.encrypted ? SSF_FS_TAG_SIZE : 0u), 1,
                             SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    _SSFFSUTRestoreN(&vol, SSF_FS_MIN_SECTORS);
    SSFFSStat(&vol, &stat);
    m = SSF_FS_UT_SMALL_GAP - (vol.encrypted ? SSF_FS_TAG_SIZE : 0u);
    SSF_ASSERT((stat.freeBytes == m) && (stat.maxWriteBytes == m));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", m, 2, SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "b", m, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    _SSFFSUTRestoreN(&vol, SSF_FS_MIN_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", m + 1u, 2, SSF_FS_OUTCOME_FULL) == false);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Stat's maxWriteBytes over a seeded workload of writes and removes on 4 sectors     */
/* (AR14): in every state a new file of maxWriteBytes is stored; with no deletion record in the  */
/* index one byte more is FULL. The limit: with one, a larger write can fit, the release of the  */
/* record in its reclaim making room Stat does not count.                                        */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_MW_OPS (60u)
static void _SSFFSUTMaxWriteTomb(void)
{
    static const char *const names[] = { "a", "b", "c", "d", "e", "f" };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    uint32_t rnd = 1u;
    uint32_t exact = 0;
    uint32_t over = 0;
    size_t len;
    size_t m;
    size_t maxFile;
    uint16_t e;
    uint8_t op;
    uint8_t n;
    bool isTomb;

    _SSFFSUTFresh(&vol, 4);
    for (op = 0; op < SSF_FS_UT_MW_OPS; op++)
    {
        rnd = (rnd * 1103515245u) + 12345u;
        n = (uint8_t)((rnd >> 8) % (sizeof(names) / sizeof(names[0])));
        len = (rnd >> 16) % 3000u;
        if (((rnd >> 12) % 4u) == 0u) (void)SSFFSRemove(&vol, names[n], NULL);
        else (void)SSFFSWriteFile(&vol, names[n], _SSFFSUTPattern(len, op), len, NULL);
        SSFFSUnmount(&vol);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

        /* A new file of maxWriteBytes is stored */
        _SSFFSUTRestoreN(&vol, 4);
        SSFFSStat(&vol, &stat);
        m = stat.maxWriteBytes;
        maxFile = vol.maxFileSize;
        isTomb = false;
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        { if (vol.entry[e].flags & SSF_FS_ENTRY_HAS_TOMB) isTomb = true; }
        SSF_ASSERT(_SSFFSUTWrite(&vol, "zz", m, 7, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);

        /* One byte more: FULL with no deletion record, and may fit with one */
        if (m < maxFile)
        {
            _SSFFSUTRestoreN(&vol, 4);
            if (isTomb == false)
            {
                SSF_ASSERT(_SSFFSUTWrite(&vol, "zz", m + 1u, 7, SSF_FS_OUTCOME_FULL) == false);
                exact++;
            }
            else if (SSFFSWriteFile(&vol, "zz", _SSFFSUTPattern(m + 1u, 7), m + 1u, NULL))
            { over++; }
            SSFFSUnmount(&vol);
        }
        _SSFFSUTRestoreN(&vol, 4);
    }
    SSFFSUnmount(&vol);
    SSF_ASSERT((exact >= 10u) && (over >= 1u));
}

#define SSF_FS_UT_LAST_NAME "zzzzzzzzzzzzzzz"
#define SSF_FS_UT_GUARD_SIZE (1100u)

static struct
{
    SSFFSVol_t vol;
    uint8_t guard[SSF_FS_UT_GUARD_SIZE];
} _ssfFSUTGuarded;

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a crafted slot of a version (same name and sequence, extent 254 of 255) that only */
/* Mount's extent pass reads (audit S03): it is ignored, nothing is written past ext[].          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountExtentBounds(void)
{
    SSFFSVol_t *vol = &_ssfFSUTGuarded.vol;
    SSFFSSlot_t slot;
    SSFFSVersion_t ver;
    const SSFFSEntry_t *ent;
    SSFFSSimCounters_t counters;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint32_t at;
    uint32_t bottom;
    uint32_t n;
    uint32_t r;
    uint32_t run;
    uint32_t fired = 0;
    uint32_t kept = 0;
    uint16_t i;
    uint16_t k;
    uint16_t f;

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 1u, 8u) == false) return;

    /* The crafted file is the last entry, so ext[254] lies past the entry array */
    _SSFFSUTFresh(vol, SSF_FS_UT_SECTORS);
    for (f = 0; (f + 1u) < SSF_FS_MAX_FILES; f++)
    {
        _SSFFSUTName(name, 'f', f);
        SSF_ASSERT(_SSFFSUTWrite(vol, name, 8, (uint8_t)f, SSF_FS_OUTCOME_OK));
    }
    SSF_ASSERT(_SSFFSUTWrite(vol, SSF_FS_UT_LAST_NAME, 100, 0xa0u, SSF_FS_OUTCOME_OK));
    ver = _SSFFSUTEntry(vol, SSF_FS_UT_LAST_NAME)->current;
    i = ver.ext[0].sector;
    k = vol->sector[i].slotCount;
    bottom = vol->sector[i].dataBottom;
    SSFFSUnmount(vol);

    /* CRC-valid slot, same name and sequence, zero-length extent 254 of 255 */
    memset(&slot, 0, sizeof(slot));
    memcpy(slot.name, SSF_FS_UT_LAST_NAME, strlen(SSF_FS_UT_LAST_NAME));
    slot.sequence = ver.sequence;
    slot.extIndex = 254u;
    slot.extCount = 255u;
    slot.offset = (uint16_t)bottom;
    slot.extCRC = SSF_CRC32_INITIAL;
    _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_PROG_SIZE);
    at = (uint32_t)(_SSFFSUTSlotPtr(i, k) - _ssfFSUTMem);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    /* Flip a bit in each read of the crafted slot in turn, the candidate pass's included; then */
    /* two to five reads in a row, so that one pass misses the slot and the next reads it       */
    /* (C4-04)                                                                                  */
    for (run = 1u; run <= 5u; run++)
    {
        for (n = 0; n < 8u; n++)
        {
            memset(_ssfFSUTGuarded.guard, 0xa5, sizeof(_ssfFSUTGuarded.guard));
            _SSFFSUTSimInit();
            memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
            for (r = 0; r < run; r++)
            {
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, n + r,
                                                SSF_FS_SIM_READ_FAULT_FLIP, 0));
            }
            _SSFFSUTRemountRaw(vol, SSF_FS_UT_SECTORS);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            fired += (uint32_t)counters.readFaults;
            SSF_ASSERT(_SSFFSCheckForTest(vol));
            for (f = 0; f < SSF_FS_UT_GUARD_SIZE; f++)
            { SSF_ASSERT(_ssfFSUTGuarded.guard[f] == 0xa5u); }
            if (_SSFFSUTEntry(vol, SSF_FS_UT_LAST_NAME) != NULL)
            {
                kept++;
                ent = _SSFFSUTEntry(vol, SSF_FS_UT_LAST_NAME);
                SSF_ASSERT(SSF_FS_VER_EXT_COUNT(&ent->current) == 1u);
                _SSFFSUTCheckRead(vol, SSF_FS_UT_LAST_NAME, 100, 0xa0u, SSF_FS_OUTCOME_OK);
            }
            for (f = 0; (f + 1u) < SSF_FS_MAX_FILES; f++)
            {
                _SSFFSUTName(name, 'f', f);
                _SSFFSUTCheckRead(vol, name, 8, (uint8_t)f, SSF_FS_OUTCOME_OK);
            }
            SSFFSUnmount(vol);
        }

        /* A slot read wrong is read again (FS-25), up to four times in all, so the crafted       */
        /* slot is seen and the version not kept; missed in one pass, it has no part in the next  */
        SSF_ASSERT((fired >= 3u) && ((run < 4u) ? (kept == 0) : (kept > 0)));
    }

    /* The same slot one sequence newer starts a candidate of its own, which its count makes */
    /* bad (C04): the genuine version reads OLDER_VERSION, nothing is written past ext[]      */
    memset(_ssfFSUTGuarded.guard, 0xa5, sizeof(_ssfFSUTGuarded.guard));
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    memset(_SSFFSUTSlotPtr(i, k), 0xff, SSF_FS_SLOT_PROG_SIZE);
    slot.sequence = ver.sequence + 1u;
    _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_PROG_SIZE);
    _SSFFSUTRemountRaw(vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSCheckForTest(vol));
    for (f = 0; f < SSF_FS_UT_GUARD_SIZE; f++) SSF_ASSERT(_ssfFSUTGuarded.guard[f] == 0xa5u);
    _SSFFSUTCheckRead(vol, SSF_FS_UT_LAST_NAME, 100, 0xa0u, SSF_FS_OUTCOME_OLDER_VERSION);
    SSFFSUnmount(vol);
}

/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountLostSlot(void)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    uint32_t bottom;
    uint32_t base;
    uint16_t i;
    uint16_t k;

    /* The last slot decays: its data, whose first byte is 0xFF, still bounds the gap; a new   */
    /* write goes below it                                                                     */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 100, 0xffu, SSF_FS_OUTCOME_OK));
    i = _SSFFSUTEntry(&vol, "b")->current.ext[0].sector;
    k = _SSFFSUTEntry(&vol, "b")->current.ext[0].slot;
    SSF_ASSERT((_SSFFSUTEntry(&vol, "a")->current.ext[0].sector == i) && (k == 1u));
    bottom = vol.sector[i].dataBottom;
    SSFFSUnmount(&vol);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_SIZE, &slot));
    SSF_ASSERT(slot.offset == bottom);
    _SSFFSUTSlotPtr(i, k)[3] ^= 0x04u;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "b");
    SSF_ASSERT(_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + bottom] == 0xffu);
    SSF_ASSERT((vol.sector[i].slotCount == 2u) &&
               (vol.sector[i].dataBottom == bottom));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 100, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "c")->current.ext[0].sector == i);
    SSF_ASSERT(vol.sector[i].dataBottom < bottom);
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", 100, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* An earlier slot decays: the later slot's data already bounds the gap */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 100, 2, SSF_FS_OUTCOME_OK));
    i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    bottom = vol.sector[i].dataBottom;
    SSFFSUnmount(&vol);
    _SSFFSUTSlotPtr(i, 0)[3] ^= 0x04u;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "a");
    SSF_ASSERT(vol.sector[i].dataBottom == bottom);
    SSFFSUnmount(&vol);

    /* A torn slot whose placement reads erased leaves no room: it may read whole later, and   */
    /* then claim the space (AR05); one that claims no data keeps the gap; an unreadable gap    */
    /* unit bounds it                                                                          */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    bottom = vol.sector[i].dataBottom;
    SSFFSUnmount(&vol);
    base = (uint32_t)i * SSF_FS_SECTOR_SIZE;
    _SSFFSUTSlotPtr(i, 1)[0] = 0x00u;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT((vol.sector[i].slotCount == 2u) &&
               (vol.sector[i].dataBottom == (SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION))));
    SSFFSUnmount(&vol);
    memset(&_SSFFSUTSlotPtr(i, 1)[12], 0, 4u);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT((vol.sector[i].slotCount == 2u) && (vol.sector[i].dataBottom == bottom));
    SSFFSUnmount(&vol);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, base + bottom - SSF_FS_PROGRAM_UNIT - 1u));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(vol.sector[i].dataBottom == (bottom - (2u * SSF_FS_PROGRAM_UNIT)));
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* A slot that reads erased with a written slot after it (a cut slot whose few cleared     */
    /* bits came back) does not end the slot area; nothing is programmed over the later ones   */
    /* (FS-6)                                                                                  */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 100, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 100, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "d", 100, 4, SSF_FS_OUTCOME_OK));
    i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    SSF_ASSERT((_SSFFSUTEntry(&vol, "b")->current.ext[0].sector == i) &&
               (_SSFFSUTEntry(&vol, "b")->current.ext[0].slot == 1u) &&
               (_SSFFSUTEntry(&vol, "d")->current.ext[0].sector == i) &&
               (_SSFFSUTEntry(&vol, "d")->current.ext[0].slot == 3u));
    bottom = vol.sector[i].dataBottom;
    SSFFSUnmount(&vol);
    /* A cut slot program comes before its data, so b's data was never written either */
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, 1), SSF_FS_SLOT_SIZE, &slot));
    memset(&_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + slot.offset], 0xff,
           SSF_FS_ROUND_UP_PU((uint32_t)slot.length));
    memset(_SSFFSUTSlotPtr(i, 1), 0xff, SSF_FS_SLOT_REGION);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "b");
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", 100, 3, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "d", 100, 4, SSF_FS_OUTCOME_OK);
    SSF_ASSERT((vol.sector[i].slotCount == 4u) && (vol.sector[i].dataBottom == bottom));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "e", 100, 5, SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", 100, 3, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "d", 100, 4, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "e", 100, 5, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSUTWrites(void)
{
    SSFFSSimCounters_t counters;

    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    return counters.programs + counters.erases;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests WriteFile and ReadFile round trips, replace and placement (D28, D83).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWriteRead(void)
{
    static const size_t sizes[] = { 0, 1, 255, 256, 4000, 4096, SSF_FS_MAX_FILE_SIZE };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    const SSFFSEntry_t *ent;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t k;
    uint16_t sec;
    uint32_t at;
    size_t len;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    for (k = 0; k < (sizeof(sizes) / sizeof(sizes[0])); k++)
    {
        _SSFFSUTName(name, 's', k);
        SSF_ASSERT(_SSFFSUTWrite(&vol, name, sizes[k], k, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, name, sizes[k], k, SSF_FS_OUTCOME_OK);
    }
    SSF_ASSERT(SSF_FS_VER_EXT_COUNT(&_SSFFSUTEntry(&vol, "s06")->current) >= 4u);

    /* The data tail is padded with 0x00 to the program unit */
    at = _SSFFSUTDataAt(&vol, "s01");
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTMem[at + 1u], SSF_FS_PROGRAM_UNIT - 1u, 0));
    _SSFFSUTRemount(&vol);
    for (k = 0; k < (sizeof(sizes) / sizeof(sizes[0])); k++)
    {
        _SSFFSUTName(name, 's', k);
        _SSFFSUTCheckRead(&vol, name, sizes[k], k, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckSize(&vol, name, sizes[k], SSF_FS_OUTCOME_OK);
    }
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.fileCount == 7u) && (stat.reclaimableBytes == _SSFFSUTDeadGaps(&vol)));

    /* Replace keeps the previous version as fallback, also after Mount */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 200, 2, SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckRead(&vol, "f", 200, 2, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) &&
               (SSF_FS_VER_LENGTH(&ent->previous) == 100));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.reclaimableBytes == (SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU(100u) +
                                      _SSFFSUTDeadGaps(&vol)));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "f", 200, 2, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) &&
               (SSF_FS_VER_LENGTH(&ent->previous) == 100));
    SSFFSUnmount(&vol);

    /* A final extent goes in a small active gap (D83); a larger file opens a new sector, unless */
    /* the gap takes a piece of SSF_FS_MIN_EXTENT or more (C9-05)                                */
    _SSFFSUTFresh(&vol, 3);
    len = SSF_FS_EXTENT_MAX_LEN - SSF_FS_SLOT_REGION - SSF_FS_ROUND_UP_PU(100u);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 1, SSF_FS_OUTCOME_OK));
    sec = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 10, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "b")->current.ext[0].sector == sec);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 200, 3, SSF_FS_OUTCOME_OK));
    ent = _SSFFSUTEntry(&vol, "c");
    if ((SSF_FS_ROUND_UP_PU(10u) + SSF_FS_SLOT_REGION + SSF_FS_MIN_EXTENT) >
        SSF_FS_ROUND_UP_PU(100u)) SSF_ASSERT(ent->current.ext[0].sector != sec);
    else SSF_ASSERT((ent->current.ext[0].sector == sec) &&
                    (SSF_FS_VER_EXT_COUNT(&ent->current) == 2u));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "b", 10, 2, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", 200, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

#if SSF_FS_UT_SCALED
/* --------------------------------------------------------------------------------------------- */
/* Unit tests R02 (identical writes are free) and ReadFile's checks and fallback (D46, D85).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWriteSame(void)
{
    /* Same length and CRC-32 (0xcbf0b66e), different data */
    static const uint8_t crcA[] = { 0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u };
    static const uint8_t crcB[] = { 0x11u, 0x20u, 0x30u, 0x40u, 0x35u, 0x07u, 0xccu, 0x38u };
    const size_t len = SSF_MIN(500u, SSF_FS_EXTENT_MAX_LEN / 2u);
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint64_t writes;
    size_t readLen;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, 1, SSF_FS_OUTCOME_OK));
    writes = _SSFFSUTWrites();
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, 1, SSF_FS_OUTCOME_UNCHANGED));
    SSF_ASSERT(_SSFFSUTWrites() == writes);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrites() > writes);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len - 1u, 2, SSF_FS_OUTCOME_OK));

    /* A read of the compare that fails is no proof of equal data: it is written again */
    SSFFSSimReadFaultAt(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "f"), 0, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len - 1u, 2, SSF_FS_OUTCOME_OK));
    SSFFSSimDisarm(&_ssfFSUTSim);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len - 1u, 2, SSF_FS_OUTCOME_OK));

    /* Equal CRC is not equal data */
    SSF_ASSERT(SSFCRC32(crcA, sizeof(crcA), SSF_CRC32_INITIAL) ==
               SSFCRC32(crcB, sizeof(crcB), SSF_CRC32_INITIAL));
    SSF_ASSERT(SSFFSWriteFile(&vol, "c", crcA, sizeof(crcA), &outcome));
    SSF_ASSERT(SSFFSWriteFile(&vol, "c", crcB, sizeof(crcB), &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSF_ASSERT(SSFFSReadFile(&vol, "c", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen, &outcome));
    SSF_ASSERT((readLen == sizeof(crcB)) && (memcmp(_ssfFSUTRead, crcB, sizeof(crcB)) == 0));

    /* Current decays: read falls back and demotes; the same data then is not "unchanged" */
    SSFFSSimFlipBit(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "f") + 3u, 5);
    _SSFFSUTCheckSize(&vol, "f", len - 1u, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "f", len, 2, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckSize(&vol, "f", len, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckLive(&vol);   /* The older version's bytes are live, the bad one's are not */
    writes = _SSFFSUTWrites();
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrites() > writes);
    _SSFFSUTCheckRead(&vol, "f", len, 2, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, 2, SSF_FS_OUTCOME_UNCHANGED));

    /* NOT_FOUND; BUF_TOO_SMALL copies nothing and reports the size */
    SSF_ASSERT(SSFFSReadFile(&vol, "nope", _ssfFSUTRead, 8, &readLen, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
    memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
    SSF_ASSERT(SSFFSReadFile(&vol, "f", _ssfFSUTRead, len - 1u, &readLen, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (readLen == len));
    SSF_ASSERT(_SSFFSUTAllEqual(_ssfFSUTRead, sizeof(_ssfFSUTRead), 0xa5u));

    /* Only version bad: CORRUPT with the buffer zeroed */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "g", len, 4, SSF_FS_OUTCOME_OK));
    SSFFSSimFlipBit(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "g") + (uint32_t)len - 1u, 0);
    memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
    SSF_ASSERT(SSFFSReadFile(&vol, "g", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                             &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_CORRUPT);
    SSF_ASSERT(_SSFFSUTAllEqual(_ssfFSUTRead, sizeof(_ssfFSUTRead), 0));

    /* Unreadable current data falls back; a larger previous reports BUF_TOO_SMALL first */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "h", 80, 5, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "h", 40, 6, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "h")));
    SSF_ASSERT(SSFFSReadFile(&vol, "h", _ssfFSUTRead, 60, &readLen, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (readLen == 80));
    _SSFFSUTCheckRead(&vol, "h", 80, 5, SSF_FS_OUTCOME_OLDER_VERSION);

    /* A longer current fails its check: the bytes it filled past the previous one are zeroed */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "i", 40, 7, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "i", 80, 8, SSF_FS_OUTCOME_OK));
    SSFFSSimFlipBit(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "i") + 60u, 2);
    _SSFFSUTCheckRead(&vol, "i", 40, 7, SSF_FS_OUTCOME_OLDER_VERSION);
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTRead[40], 40, 0));
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTRead[80], sizeof(_ssfFSUTRead) - 80u, 0xa5u));
    SSFFSUnmount(&vol);
}
#endif /* SSF_FS_UT_SCALED */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Remove (D25, D44) and the file count limit (D79).                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemove(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint64_t writes;
    uint16_t n;
    SSFFSSlot_t slot;
    SSFFSSlot_t slot2;
    uint32_t live;
    uint16_t i;
    uint16_t k;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 50, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "k", 60, 2, SSF_FS_OUTCOME_OK));
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "f", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckAbsent(&vol, "f");
    name[0] = 0;
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), NULL, NULL) && (strcmp(name, "k") == 0));
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), NULL, NULL) == false);
    writes = _SSFFSUTWrites();
    SSF_ASSERT(SSFFSRemove(&vol, "f", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    SSF_ASSERT(SSFFSRemove(&vol, "never", NULL));
    SSF_ASSERT(_SSFFSUTWrites() == writes);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "f");
    _SSFFSUTCheckRead(&vol, "k", 60, 2, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "f")->flags & SSF_FS_ENTRY_TOMB_NEEDED);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 70, 3, SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "f", 70, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Two tombstone slots per remove (D97): either copy keeps the file removed, and both count */
    /* as live while the tombstone is needed                                                  */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 50, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "k", 60, 2, SSF_FS_OUTCOME_OK));
    i = _SSFFSUTEntry(&vol, "f")->current.ext[0].sector;
    live = vol.sector[i].liveBytes;
    SSF_ASSERT(SSFFSRemove(&vol, "f", NULL));
    SSF_ASSERT((vol.sector[i].slotCount == 4u) && (_SSFFSUTEntry(&vol, "f")->tomb.slot == 2u));
    SSF_ASSERT(vol.sector[i].liveBytes ==
               (live - SSF_FS_SLOT_REGION - SSF_FS_ROUND_UP_PU(50u) + (2u * SSF_FS_SLOT_REGION)));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, 2), SSF_FS_SLOT_SIZE, &slot));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, 3), SSF_FS_SLOT_SIZE, &slot2));
    SSF_ASSERT((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) && (memcmp(&slot, &slot2,
                                                                     sizeof(slot)) == 0));
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTMem));
    for (k = 2; k < 4u; k++)
    {
        _SSFFSUTSimInit();
        memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
        _SSFFSUTSlotPtr(i, k)[5] ^= 0x20u;
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "f");
        SSF_ASSERT(_SSFFSUTEntry(&vol, "f")->tomb.slot == (5u - k));
        SSF_ASSERT(vol.sector[i].liveBytes == (live - SSF_FS_SLOT_REGION -
                                               SSF_FS_ROUND_UP_PU(50u) +
                                               (2u * SSF_FS_SLOT_REGION)));
        SSFFSUnmount(&vol);
    }

    if (SSF_FS_UT_INDEX_FITS(SSF_FS_UT_SECTORS - 1u, 1u) == false) return;

    /* TOO_MANY_FILES only when creating; a tombstone's name reuses its entry; at the limit */
    /* a new name is created by releasing a tombstone (D90) */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    for (n = 0; n < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        SSF_ASSERT(_SSFFSUTWrite(&vol, name, 1, (uint8_t)n, SSF_FS_OUTCOME_OK));
    }
    writes = _SSFFSUTWrites();
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 1, 0, SSF_FS_OUTCOME_TOO_MANY_FILES) == false);
    SSF_ASSERT(_SSFFSUTWrites() == writes);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "n05", 2, 9, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(SSFFSRemove(&vol, "n07", NULL));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "n07", 3, 8, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(SSFFSRemove(&vol, "n07", NULL));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "n07") != NULL);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 1, 0, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "n07") == NULL);
    _SSFFSUTCheckAbsent(&vol, "n07");
    writes = _SSFFSUTWrites();
    SSF_ASSERT(_SSFFSUTWrite(&vol, "n07", 1, 0, SSF_FS_OUTCOME_TOO_MANY_FILES) == false);
    SSF_ASSERT(_SSFFSUTWrites() == writes);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "n07");
    _SSFFSUTCheckRead(&vol, "x", 1, 0, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "n05", 2, 9, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of empty sectors of vol (erasing, or a header and no slots).               */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTEmpties(const SSFFSVol_t *vol)
{
    uint16_t n = 0;
    uint16_t i;

    for (i = 0; i < vol->sectorCount; i++)
    {
        if ((vol->sector[i].state == SSF_FS_SECTOR_ERASING) ||
            ((vol->sector[i].state == SSF_FS_SECTOR_DATA) && (vol->sector[i].slotCount == 0)))
        { n++; }
    }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Remove whose tombstone pair fits nowhere outside the reserve (FS-36): on 3       */
/* sectors, "q" leaves room for less than a pair, and "a" and "f" fill another. A cut of each    */
/* kind at each op of Remove("a") and the reclaim after it; after power on and a remount,        */
/* reclaim until dry leaves an empty sector, "f" can be removed, a new file written and "q"      */
/* read, and "a" reads whole or not at all; written again, it reads back. Before the fix the     */
/* pair took the reserve, and a torn cut of the next reclaim left no sector a step could free:   */
/* FULL for good.                                                                                */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_RR_SECTORS (3u)
#define SSF_FS_UT_RR_Q_LEN (SSF_FS_UT_CAP - SSF_FS_SLOT_REGION - 100u)
#define SSF_FS_UT_RR_A_LEN ((SSF_FS_UT_CAP * 21u) / 50u)
#define SSF_FS_UT_RR_F_LEN (SSF_FS_UT_CAP - (3u * SSF_FS_SLOT_REGION) - SSF_FS_UT_RR_A_LEN)
static void _SSFFSUTRemoveReserveCut(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCut_t kind;
    size_t readLen;
    uint32_t k;
    uint32_t n;
    bool more;
    bool isCut;

    _SSFFSUTFormattedN(SSF_FS_UT_RR_SECTORS);
    _SSFFSUTAddFile(1, "q", 1, SSF_FS_UT_RR_Q_LEN);
    _SSFFSUTAddFile(2, "a", 2, SSF_FS_UT_RR_A_LEN);
    _SSFFSUTAddFile(2, "f", 3, SSF_FS_UT_RR_F_LEN);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
    SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[1]) < (int32_t)(2u * SSF_FS_SLOT_REGION));
    SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[2]) < (int32_t)(2u * SSF_FS_SLOT_REGION));
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_RR_SECTORS);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            (void)SSFFSRemove(&vol, "a", NULL);
            if (_ssfFSUTSim.isPoweredOff == false) (void)SSFFSReclaim(&vol, &more, NULL);
            isCut = _ssfFSUTSim.isPoweredOff;
            SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, kind);
            SSFFSUnmount(&vol);
            if (isCut) SSFFSSimPowerOn(&_ssfFSUTSim);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);

            /* Reclaim until dry leaves an empty sector; f goes, a new file comes, q stays */
            for (n = 0, more = true; more; n++)
            {
                SSF_ASSERT(n < 20u);
                SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
            }
            SSF_ASSERT(_SSFFSUTEmpties(&vol) >= 1u);
            SSF_ASSERT(SSFFSRemove(&vol, "f", NULL));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "g", SSF_FS_UT_RR_A_LEN / 2u, 7u, SSF_FS_OUTCOME_OK));
            _SSFFSUTCheckImageFile(&vol, "q", SSF_FS_UT_RR_Q_LEN, 1u);
            if (SSFFSReadFile(&vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                              &outcome))
            {
                _SSFFSUTCheckImageFile(&vol, "a", SSF_FS_UT_RR_A_LEN, 2u);
                SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
            }
            else SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
            /* The name written again reads back, after a Mount too */
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 32u, 9u, SSF_FS_OUTCOME_OK));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckRead(&vol, "a", 32u, 9u, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
            /* Was the cut not reached? */
            if (isCut == false) break;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every byte of slot (i, k)'s status unit is 0 in the image: voided whole.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTIsVoided(uint16_t i, uint16_t k)
{
    const uint8_t *p = _SSFFSUTSlotPtr(i, k) + SSF_FS_SLOT_PROG_SIZE;
    uint32_t j;

    for (j = 0; j < SSF_FS_PROGRAM_UNIT; j++) { if (p[j] != 0) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks "a" after Remove("a") in _SSFFSUTRemoveVoid, mounted again (isRemount) or not: absent  */
/* if isGone, else version 5 whole, never version 3; the next sequence above both.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckVoidA(SSFFSVol_t *vol, bool isGone, bool isRemount)
{
    if (isRemount)
    {
        SSFFSUnmount(vol);
        _SSFFSUTRemountRaw(vol, SSF_FS_UT_RR_SECTORS);
    }
    if (isGone) _SSFFSUTCheckAbsent(vol, "a");
    else _SSFFSUTCheckImageFile(vol, "a", SSF_FS_UT_RR_A_LEN, 5u);
    SSF_ASSERT(vol->nextSequence > 5u);
}

#if SSF_FS_UT_SCALED
/* --------------------------------------------------------------------------------------------- */
/* Unit tests the void in place (FS-36) of a file with an older version on flash: 3 sectors with */
/* no empty one (as a cut can leave): "p" in sector 0; "a" versions 2 and 3 (8 bytes), the second */
/* extent of version 5 and "q" in sector 1; its first extent and "f" in sector 2; too little     */
/* room anywhere for a tombstone pair and no step to free any. Remove voids the four slots and   */
/* writes nothing else. A cut of each kind at each op of it leaves "a" whole or absent, never    */
/* its older version. A device failure of each kind at each op leaves "a" absent if Remove     */
/* returned OK, whole if DEVICE, now and after a Mount. Flash that stops answering at any read   */
/* never gives OK with "a" still there (D1-04). With no cut, a decayed bit in a void             */
/* keeps it void. One status bit of version 3 cleared (a cut void) makes Remove return FULL   */
/* until another file's removal frees room. A sector whose erase failed, holding version 3,      */
/* makes Remove return DEVICE.                                                                   */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_RV_OLD_LEN (8u)
#define SSF_FS_UT_RV_VOIDS (4u)
static void _SSFFSUTRemoveVoid(void)
{
    static const uint16_t aSectors[2] = { 2u, 1u };
    static const uint16_t voids[SSF_FS_UT_RV_VOIDS][2] =
        { { 1u, 0u }, { 1u, 1u }, { 1u, 2u }, { 2u, 0u } };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSSimCut_t kind;
    size_t readLen;
    size_t qLen;
    size_t fLen;
    uint32_t k;
    uint16_t v;
    uint8_t fk;
    bool isCut;
    bool isFailArmed;
    bool isOut;
    bool ok;

    _SSFFSUTFormattedN(SSF_FS_UT_RR_SECTORS);
    _SSFFSUTAddFile(0, "p", 1, SSF_FS_UT_RR_Q_LEN);
    _SSFFSUTAddFile(1, "a", 2, SSF_FS_UT_RV_OLD_LEN);
    _SSFFSUTAddFile(1, "a", 3, SSF_FS_UT_RV_OLD_LEN);
    _SSFFSUTAddFileEx("a", 5, SSF_FS_UT_RR_A_LEN, 5u, 2u, aSectors, NULL);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
    qLen = (size_t)SSF_FS_UT_ROOM(&vol.sector[1]) - SSF_FS_SLOT_REGION - SSF_FS_TAG_SIZE - 16u;
    fLen = (size_t)SSF_FS_UT_ROOM(&vol.sector[2]) - SSF_FS_SLOT_REGION - SSF_FS_TAG_SIZE - 16u;
    SSFFSUnmount(&vol);
    _SSFFSUTAddFile(1, "q", 2, qLen);
    _SSFFSUTAddFile(2, "f", 4, fLen);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
    SSF_ASSERT(_SSFFSUTEmpties(&vol) == 0u);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.sequence == 5u);
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_RR_SECTORS);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            ok = SSFFSRemove(&vol, "a", NULL);
            isCut = _ssfFSUTSim.isPoweredOff;
            SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, kind);
            SSFFSUnmount(&vol);
            if (isCut) SSFFSSimPowerOn(&_ssfFSUTSim);
            else
            {
                /* Every slot of a voided, and no slot written: no tombstone */
                SSF_ASSERT(ok);
                for (v = 0; v < SSF_FS_UT_RV_VOIDS; v++)
                { SSF_ASSERT(_SSFFSUTIsVoided(voids[v][0], voids[v][1])); }
                SSF_ASSERT((_SSFFSUTSlotPtr(0, 1)[0] == 0xffu) &&
                           (_SSFFSUTSlotPtr(1, 4)[0] == 0xffu) &&
                           (_SSFFSUTSlotPtr(2, 2)[0] == 0xffu));
            }
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
            /* a reads whole or not at all, never version 3 */
            ok = SSFFSReadFile(&vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen, &outcome);
            SSF_ASSERT((isCut || (ok == false)) &&
                       (outcome == (ok ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_NOT_FOUND)));
            _SSFFSUTCheckVoidA(&vol, ok == false, false);
            _SSFFSUTCheckImageFile(&vol, "p", SSF_FS_UT_RR_Q_LEN, 1u);
            _SSFFSUTCheckImageFile(&vol, "q", qLen, 2u);
            _SSFFSUTCheckImageFile(&vol, "f", fLen, 4u);
            SSFFSUnmount(&vol);
            /* Was the cut not reached? */
            if (isCut == false) break;
        }
    }

    /* A device failure of each kind at each op: OK means gone, DEVICE means whole */
    for (fk = 0; fk < (uint8_t)SSF_FS_SIM_FAIL_MAX; fk++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_RR_SECTORS);
            SSFFSSimFailKindAt(&_ssfFSUTSim, k, (SSFFSSimFail_t)fk);
            ok = SSFFSRemove(&vol, "a", &outcome);
            isFailArmed = _ssfFSUTSim.isFailArmed;
            SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
            SSF_ASSERT(outcome == (ok ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEVICE));
            /* A void that failed may leave its version whole, so before the current one is void  */
            /* it stops the call (C5-02); an older version, void or not, is offered no more       */
            if ((k < 2u) && ((fk == (uint8_t)SSF_FS_SIM_FAIL_CLEAN) ||
                             (fk == (uint8_t)SSF_FS_SIM_FAIL_SILENT))) SSF_ASSERT(ok == false);
            SSF_ASSERT(ok || (k == 0) ||
                       ((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0));
            _SSFFSUTCheckVoidA(&vol, ok, false);
            _SSFFSUTCheckVoidA(&vol, ok, true);
            SSFFSUnmount(&vol);
            /* Was the failure not reached? */
            if (isFailArmed) break;
        }
    }

    /* Flash that stops answering at each read, for good: OK means gone, after a Mount too */
    for (k = 0; ; k++)
    {
        SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_RR_SECTORS);
        SSFFSSimReadOutageAt(&_ssfFSUTSim, k, 0xfffffffful);
        ok = SSFFSRemove(&vol, "a", &outcome);
        isOut = (_ssfFSUTSim.readOutageCount != 0xfffffffful);
        SSFFSSimDisarm(&_ssfFSUTSim);
        SSF_ASSERT(outcome == (ok ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEVICE));
        /* With one extent of version 5 void the file is gone: silence from then on is no failure */
        SSF_ASSERT(ok || (_SSFFSUTIsVoided(2, 0) == false));
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
        SSF_ASSERT((ok == false) || (SSFFSSize(&vol, "a", &readLen, NULL) == false));
        SSFFSUnmount(&vol);
        /* Was the outage not reached? */
        if (isOut == false) break;
    }
    SSF_ASSERT(ok && (k > 0));

    /* With no cut, one bit of a void read as 1 (decay) leaves it void */
    for (v = 0; v < SSF_FS_UT_RV_VOIDS; v++)
    {
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_RR_SECTORS);
        SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
        SSFFSUnmount(&vol);
        _SSFFSUTSlotPtr(voids[v][0], voids[v][1])[SSF_FS_SLOT_PROG_SIZE] = 0x01u;
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "a");
        SSFFSUnmount(&vol);
    }

    /* The limits AR08 and AR11: once the void marks do not read (k 0), or read erased as a cut */
    /* erase can leave them (k 1), the removed file is back                                      */
    for (k = 0; k < 2u; k++)
    {
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_RR_SECTORS);
        SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
        SSFFSUnmount(&vol);
        for (v = 0; v < SSF_FS_UT_RV_VOIDS; v++)
        {
            uint8_t *mark = &_SSFFSUTSlotPtr(voids[v][0], voids[v][1])[SSF_FS_SLOT_PROG_SIZE];

            if (k != 0) memset(mark, 0xff, SSF_FS_PROGRAM_UNIT);
            else SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, (uint32_t)(mark - _ssfFSUTMem)));
        }
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
        _SSFFSUTCheckVoidA(&vol, false, false);
        SSFFSUnmount(&vol);
    }

    /* A cut in a void left one status bit of version 3 cleared: not void, not erased (FS-36 */
    /* limit); or left the unit unreadable (FS-44). Remove of a gives FULL and writes        */
    /* nothing, also after a Mount; another file is removed, which frees room, and then a is */
    /* removed too                                                                           */
    for (k = 0; k < 2u; k++)
    {
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_RR_SECTORS);
        SSFFSUnmount(&vol);
        if (k == 0) _SSFFSUTSlotPtr(1, 1)[SSF_FS_SLOT_PROG_SIZE] = 0xfeu;
        else
        {
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim,
                                             (uint32_t)(_SSFFSUTSlotPtr(1, 1) - _ssfFSUTMem) +
                                             SSF_FS_SLOT_PROG_SIZE));
        }
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_RR_SECTORS);
        for (v = 0; v < 2u; v++)
        {
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSF_ASSERT((SSFFSRemove(&vol, "a", &outcome) == false) &&
                       (outcome == SSF_FS_OUTCOME_FULL));
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSF_ASSERT((counters.programs == 0) && (counters.erases == 0));
            _SSFFSUTCheckVoidA(&vol, false, true);
        }
        SSF_ASSERT(SSFFSRemove(&vol, "p", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckVoidA(&vol, true, true);
        _SSFFSUTCheckAbsent(&vol, "p");
        SSFFSUnmount(&vol);
        while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    }

    /* On 4 sectors, version 3 alone in sector 3, whose erase failed (excluded until the next  */
    /* Mount, which reads it again): Remove refuses the void, and a stays version 5            */
    _SSFFSUTFormattedN(4u);
    _SSFFSUTAddFile(0, "p", 1, SSF_FS_UT_RR_Q_LEN);
    _SSFFSUTAddFile(1, "q", 2, SSF_FS_UT_RR_Q_LEN);
    _SSFFSUTAddFile(3, "a", 3, SSF_FS_UT_RV_OLD_LEN);
    _SSFFSUTAddFile(2, "a", 5, SSF_FS_UT_RR_A_LEN);
    _SSFFSUTAddFile(2, "f", 4, SSF_FS_UT_RR_F_LEN);
    _SSFFSUTRemountRaw(&vol, 4u);
    /* As after an erase of sector 3 that silently did nothing */
    vol.sector[3].state = SSF_FS_SECTOR_EXCLUDED;
    SSF_ASSERT((SSFFSRemove(&vol, "a", &outcome) == false) &&
               (outcome == SSF_FS_OUTCOME_DEVICE));
    SSFFSUnmount(&vol);
    _SSFFSUTRemountRaw(&vol, 4u);
    _SSFFSUTCheckImageFile(&vol, "a", SSF_FS_UT_RR_A_LEN, 5u);
    SSFFSUnmount(&vol);
}
#endif /* SSF_FS_UT_SCALED */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Remove that needs a reclaim step whose gain is only active room less than a      */
/* minimum extent, enough for the tombstone (D104).                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveSmallRoom(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    const size_t len = SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION - (4u * SSF_FS_SLOT_REGION);

    /* "a" fills the first sector but its slot and the allowance; "b" the second but 3 slots.  */
    /* Removing "z" uses the allowance there, so removing "a" needs a step: "a" moved to the   */
    /* empty sector leaves 3 slots of room, enough for the tombstone but not a minimum extent */
    _SSFFSUTFresh(&vol, 3);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "z", 0, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", len, 3, SSF_FS_OUTCOME_OK));
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "z", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEmpties(&vol) >= 1u);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "z");
    _SSFFSUTCheckAbsent(&vol, "a");
    _SSFFSUTCheckRead(&vol, "b", len, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests space: FULL with no flash activity, freeBytes is exact, the tombstone allowance,   */
/* and opening a blank sector.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSpace(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSHeader_t hdr;
    uint64_t writes;
    uint8_t k;

    for (k = 0; k < 2u; k++)
    {
        /* Without and with a partly used active sector */
        _SSFFSUTFresh(&vol, 3);
        if (k == 1u) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK));
        SSFFSStat(&vol, &stat);
        SSF_ASSERT((stat.freeBytes > 0) && (stat.freeBytes < SSF_FS_MAX_FILE_SIZE));
        writes = _SSFFSUTWrites();
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", stat.freeBytes + 1u, 2, SSF_FS_OUTCOME_FULL) ==
                   false);
        SSF_ASSERT(_SSFFSUTWrites() == writes);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", stat.freeBytes, 2, SSF_FS_OUTCOME_OK));

        /* The allowance lets Remove through on a full volume; reclaim then makes room */
        writes = _SSFFSUTWrites();
        SSF_ASSERT(SSFFSRemove(&vol, "b", NULL));
        SSF_ASSERT(_SSFFSUTWrites() == (writes + 2u));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 1, 3, SSF_FS_OUTCOME_OK));
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, "b");
        _SSFFSUTCheckRead(&vol, "c", 1, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* A blank sector is erased and gets its header when needed (D21 count, volume generation) */
    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3, NULL, 0, NULL, NULL));
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3, NULL, 0, NULL, NULL));
    memset(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE], 0xff, 2u * SSF_FS_SECTOR_SIZE);
    _SSFFSUTRemountRaw(&vol, 3);
    SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_NEEDS_ERASE);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "big", SSF_FS_EXTENT_MAX_LEN + 10u, 4, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTGetHeader(1, &hdr));
    SSF_ASSERT((hdr.generation == 2) && (hdr.eraseCount == 2) && (hdr.sectorIndex == 1));
    SSF_ASSERT(hdr.sectorCount == 3);
    /* The file takes two sectors, so the third is needed as the reserve */
    SSF_ASSERT(_SSFFSUTGetHeader(2, &hdr) && (hdr.eraseCount == 2));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "big", SSF_FS_EXTENT_MAX_LEN + 10u, 4, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Restores the snapshot into a fresh simulator and mounts it.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRestore(SSFFSVol_t *vol)
{
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    _SSFFSUTRemountRaw(vol, SSF_FS_UT_SECTORS);
}

#define SSF_FS_UT_NO_SECTOR (0xffffu)
static uint32_t _ssfFSUTEraseBefore[SSF_FS_UT_SECTORS];

/* --------------------------------------------------------------------------------------------- */
/* Restores the snapshot of a sectorCount volume into a fresh simulator and mounts it.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRestoreN(SSFFSVol_t *vol, uint16_t sectorCount)
{
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    _SSFFSUTRemountRaw(vol, sectorCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the simulator's program and erase counts.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTOps(uint64_t *programs, uint64_t *erases)
{
    SSFFSSimCounters_t counters;

    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    *programs = counters.programs;
    *erases = counters.erases;
}

/* --------------------------------------------------------------------------------------------- */
/* Calls SSFFSReclaim and asserts its result, outcome and moreWork.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaim(SSFFSVol_t *vol, bool expect, SSFFSOutcome_t expectOutcome,
                            bool expectMore)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    bool more = !expectMore;

    SSF_ASSERT(SSFFSReclaim(vol, &more, &outcome) == expect);
    SSF_ASSERT((outcome == expectOutcome) && (more == expectMore));
}

/* One write of a scripted test volume */
typedef struct
{
    const char *name;
    size_t len;
    uint8_t seed;
} SSFFSUTWrite_t;

/* Mixed victim A (4 sectors): a sector with stale and live data; its live records fit in a     */
/* data sector. Mixed victim B (3 sectors): the live records only fit in the reserve. No file of */
/* B needs a split, so it is built at any SSF_FS_MIN_EXTENT (C9-05). The last file of A fits, at */
/* any too, without a reclaim in its write, which would leave no mixed victim: beside it a slot  */
/* and a deletion record, of up to 80 bytes a slot, and the 272 bytes of "a" a split may leave.  */
#define SSF_FS_UT_MIX_SECTORS (4u)
static const SSFFSUTWrite_t _ssfFSUTMixA[] =
{
    { "a", 1500, 1 }, { "b", 1500, 3 }, { "c", 2500, 4 }, { "a", 1500, 2 }, { "d", 3300, 5 }
};
static const SSFFSUTWrite_t _ssfFSUTMixB[] = { { "a", 1800, 1 }, { "b", 1800, 3 },
                                               { "a", 2500, 2 } };
#define SSF_FS_UT_COUNT(a) ((uint8_t)(sizeof(a) / sizeof((a)[0])))

/* --------------------------------------------------------------------------------------------- */
/* Writes the script w[0..n) to a fresh sectorCount volume and saves it, unmounted, in the       */
/* snapshot.                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTScript(const SSFFSUTWrite_t *w, uint8_t n, uint16_t sectorCount)
{
    SSFFSVol_t vol;
    uint8_t k;

    _SSFFSUTFresh(&vol, sectorCount);
    for (k = 0; k < n; k++)
    { SSF_ASSERT(_SSFFSUTWrite(&vol, w[k].name, w[k].len, w[k].seed, SSF_FS_OUTCOME_OK)); }
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every file of the script w[0..n) reads back as last written.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTScriptCheck(SSFFSVol_t *vol, const SSFFSUTWrite_t *w, uint8_t n)
{
    uint8_t k;
    uint8_t j;
    bool isLast;

    for (k = 0; k < n; k++)
    {
        for (j = k + 1u, isLast = true; j < n; j++)
        { if (strcmp(w[j].name, w[k].name) == 0) isLast = false; }
        if (isLast) _SSFFSUTCheckRead(vol, w[k].name, w[k].len, w[k].seed, SSF_FS_OUTCOME_OK);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Builds mixed victim A in the snapshot.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMixed(void)
{
    _SSFFSUTScript(_ssfFSUTMixA, SSF_FS_UT_COUNT(_ssfFSUTMixA), SSF_FS_UT_MIX_SECTORS);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every file of mixed victim A reads back unchanged.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMixedCheck(SSFFSVol_t *vol)
{
    _SSFFSUTScriptCheck(vol, _ssfFSUTMixA, SSF_FS_UT_COUNT(_ssfFSUTMixA));
}

#if SSF_FS_UT_STD && SSF_FS_UT_MIN_EXT_256
/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSReclaim steps (D27, D30, D87): nothing useful, fully stale and mixed victims. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimStep(void)
{
    static const char *mixNames[] = { "a", "b", "c", "d" };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSStat_t stat2;
    SSFFSHeader_t hdr;
    const SSFFSEntry_t *ent;
    uint64_t seq[4];
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;
    uint16_t victim = SSF_FS_UT_NO_SECTOR;
    uint16_t prevSector;
    uint16_t i;
    uint8_t k;

    /* Nothing useful: no flash activity */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 100, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 100, 3, SSF_FS_OUTCOME_OK));
    _SSFFSUTOps(&programs, &erases);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_UNCHANGED, false);
    SSFFSReclaim(&vol, NULL, NULL);
    _SSFFSUTOps(&programs2, &erases2);
    SSF_ASSERT((programs2 == programs) && (erases2 == erases));
    SSFFSUnmount(&vol);

    /* Fully stale sector: obsolete unit, erase, header (count + 1, generation); no copies */
    _SSFFSUTFresh(&vol, 4);
    for (k = 1; k <= 3u; k++) SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 3600, k, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "f")->previous.ext[0].sector == 1);
    _SSFFSUTOps(&programs, &erases);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, false);
    _SSFFSUTOps(&programs2, &erases2);
    SSF_ASSERT((programs2 == (programs + 3u)) && (erases2 == (erases + 1u)));
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr));
    SSF_ASSERT((hdr.eraseCount == 1u) && (hdr.generation == 1u) && (hdr.sectorIndex == 0));
    SSF_ASSERT(memcmp(&_ssfFSUTMem[SSF_FS_HEADER_COPY_OFFSET(1)], _ssfFSUTMem,
                      SSF_FS_HEADER_PROG_SIZE) == 0);
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(0)],
                                SSF_FS_SECTOR_SIZE - SSF_FS_OBSOLETE_OFFSET(0), 0xffu));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "f")->flags & SSF_FS_ENTRY_HAS_PREVIOUS);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_UNCHANGED, false);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "f", 3600, 3, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(vol.sector[0].eraseCount == 1u);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.minEraseCount == 0u) && (stat.maxEraseCount == 1u));
    SSFFSUnmount(&vol);

    /* The same with obsolete unit 0 holding one 0 bit, as a cut left it, and one read that   */
    /* shows the unit erased (G4-03 of wip/fs_audit_6.txt): it is read again, not programmed  */
    /* a second time (C08; the simulator would trap), so one program less                     */
    _SSFFSUTFresh(&vol, 4);
    for (k = 1; k <= 3u; k++) SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 3600, k, SSF_FS_OUTCOME_OK));
    _ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(0)] = 0xfeu;
    SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, SSF_FS_OBSOLETE_OFFSET(0), 0,
                                    SSF_FS_SIM_READ_FAULT_FLIP, 0));
    _SSFFSUTOps(&programs, &erases);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, false);
    _SSFFSUTOps(&programs2, &erases2);
    SSF_ASSERT((programs2 == (programs + 2u)) && (erases2 == (erases + 1u)));
    SSF_ASSERT(_ssfFSUTSim.counters.readFaults == 1u);
    SSFFSUnmount(&vol);

    /* Mixed victim: live records copied with the same sequence, previous dropped (D87) */
    _SSFFSUTMixed();
    _SSFFSUTRestoreN(&vol, SSF_FS_UT_MIX_SECTORS);
    for (k = 0; k < 4u; k++) seq[k] = _SSFFSUTEntry(&vol, mixNames[k])->current.sequence;
    prevSector = _SSFFSUTEntry(&vol, "a")->previous.ext[0].sector;
    SSFFSStat(&vol, &stat);
    _SSFFSUTOps(&programs, &erases);
    for (i = 0; i < SSF_FS_UT_MIX_SECTORS; i++) _ssfFSUTEraseBefore[i] = vol.sector[i].eraseCount;
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, false);
    _SSFFSUTOps(&programs2, &erases2);
    for (i = 0; i < SSF_FS_UT_MIX_SECTORS; i++)
    { if (vol.sector[i].eraseCount != _ssfFSUTEraseBefore[i]) victim = i; }
    SSF_ASSERT((victim != SSF_FS_UT_NO_SECTOR) && (erases2 == (erases + 1u)));
    SSF_ASSERT(programs2 > (programs + 2u));
    SSFFSStat(&vol, &stat2);
    SSF_ASSERT(stat2.reclaimableBytes < stat.reclaimableBytes);
    SSF_ASSERT(stat2.freeBytes > stat.freeBytes);
    for (k = 0; k < 4u; k++)
    {
        ent = _SSFFSUTEntry(&vol, mixNames[k]);
        SSF_ASSERT(ent->current.sequence == seq[k]);
        for (i = 0; i < SSF_FS_VER_EXT_COUNT(&ent->current); i++)
        { SSF_ASSERT(ent->current.ext[i].sector != victim); }
    }
    if (prevSector == victim)
    { SSF_ASSERT((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0); }
    _SSFFSUTMixedCheck(&vol);
    _SSFFSUTRemount(&vol);
    _SSFFSUTMixedCheck(&vol);
    if (prevSector == victim)
    { SSF_ASSERT((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0); }
    for (k = 0; k < 4u; k++)
    { SSF_ASSERT(_SSFFSUTEntry(&vol, mixNames[k])->current.sequence == seq[k]); }
    SSFFSUnmount(&vol);

    /* Mixed victim B: the live record goes to the reserve, which becomes active (D88) */
    _SSFFSUTScript(_ssfFSUTMixB, SSF_FS_UT_COUNT(_ssfFSUTMixB), 3);
    _SSFFSUTRestoreN(&vol, 3);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "b")->current.ext[0].sector == 0);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, false);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "b")->current.ext[0].sector == 2u);
    SSF_ASSERT((vol.activeSector == 2u) && (vol.sector[0].slotCount == 0));
    _SSFFSUTScriptCheck(&vol, _ssfFSUTMixB, SSF_FS_UT_COUNT(_ssfFSUTMixB));
    _SSFFSUTRemount(&vol);
    _SSFFSUTScriptCheck(&vol, _ssfFSUTMixB, SSF_FS_UT_COUNT(_ssfFSUTMixB));
    SSFFSUnmount(&vol);

    /* Two needs-erase sectors: moreWork until both are erased, whatever the free space (D30) */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSFFSUnmount(&vol);
    memset(&_ssfFSUTMem[5u * SSF_FS_SECTOR_SIZE], 0, 2u * SSF_FS_HEADER_PROG_SIZE);
    memset(&_ssfFSUTMem[6u * SSF_FS_SECTOR_SIZE], 0, 2u * SSF_FS_HEADER_PROG_SIZE);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, true);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, false);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_UNCHANGED, false);
    SSF_ASSERT((vol.sector[5].eraseCount == 1u) && (vol.sector[6].eraseCount == 1u));
    SSFFSUnmount(&vol);
}
#endif /* SSF_FS_UT_STD && SSF_FS_UT_MIN_EXT_256 */

/* --------------------------------------------------------------------------------------------- */
/* Sets a model sector for the planner tests.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSec(SSFFSSector_t *sec, uint8_t state, uint16_t slotCount, uint32_t room,
                        uint32_t live, uint32_t eraseCount)
{
    memset(sec, 0, sizeof(SSFFSSector_t));
    sec->state = state;
    sec->slotCount = slotCount;
    sec->dataBottom = SSF_FS_HEADER_REGION + ((uint32_t)slotCount * SSF_FS_SLOT_REGION) + room;
    sec->liveBytes = live;
    sec->eraseCount = eraseCount;
}

/* n bytes of a 4 KB sector at program unit 1, scaled to this build's sectors */
#define SSF_FS_UT_SH(n) ((uint32_t)(((uint32_t)(n) * SSF_FS_UT_CAP) / 3950u))

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the reclaim planner on model sector tables (D88).                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimPlan(void)
{
    SSFFSSector_t sec[6];
    const uint32_t cap = SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION;
    uint16_t dest;
    uint16_t active;
    uint16_t victim;

    /* Best fit among data sectors */
    _SSFFSUTSec(&sec[0], SSF_FS_SECTOR_DATA, 1, SSF_FS_UT_SH(600), SSF_FS_UT_SH(500), 1);
    _SSFFSUTSec(&sec[1], SSF_FS_SECTOR_DATA, 1, SSF_FS_UT_SH(400), SSF_FS_UT_SH(500), 1);
    _SSFFSUTSec(&sec[2], SSF_FS_SECTOR_DATA, 3, 0, SSF_FS_UT_SH(300), 1);
    _SSFFSUTSec(&sec[3], SSF_FS_SECTOR_DATA, 2, SSF_FS_UT_SH(1000), SSF_FS_UT_SH(500), 1);
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 4, 3, 2, &dest, &active));
    SSF_ASSERT((dest == 1u) && (active == 3u));

    /* Nothing fits: the empty sector with the lowest erase count, made active if roomier */
    _SSFFSUTSec(&sec[4], SSF_FS_SECTOR_DATA, 0, cap, 0, 3);
    _SSFFSUTSec(&sec[5], SSF_FS_SECTOR_DATA, 0, cap, 0, 2);
    sec[2].liveBytes = SSF_FS_UT_SH(1500);
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 6, 3, 2, &dest, &active));
    SSF_ASSERT((dest == 5u) && (active == 5u));
    sec[2].liveBytes = cap - SSF_FS_UT_SH(900);
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 6, 3, 2, &dest, &active));
    SSF_ASSERT((dest == 5u) && (active == 3u));

    /* The active victim hands over to its destination, or to none if nothing is live */
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 6, 2, 2, &dest, &active));
    SSF_ASSERT((dest == 5u) && (active == 5u));
    sec[2].liveBytes = 0;
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 6, 2, 2, &dest, &active));
    SSF_ASSERT((dest == 0xffffu) && (active == 0xffffu));

    /* Room for one torn slot must remain (22.2) */
    sec[2].liveBytes = cap - SSF_FS_SLOT_REGION;
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 6, 3, 2, &dest, &active));
    sec[2].liveBytes = cap - SSF_FS_SLOT_REGION + 1u;
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 6, 3, 2, &dest, &active) == false);

    /* No destination at all */
    _SSFFSUTSec(&sec[4], SSF_FS_SECTOR_EXCLUDED, 0, cap, 0, 3);
    _SSFFSUTSec(&sec[5], SSF_FS_SECTOR_NEEDS_ERASE, 0, cap, 0, 2);
    sec[2].liveBytes = SSF_FS_UT_SH(1500);
    SSF_ASSERT(_SSFFSStepPlanForTest(sec, 6, 3, 2, &dest, &active) == false);

    /* Equal gains: lowest erase count */
    _SSFFSUTSec(&sec[0], SSF_FS_SECTOR_DATA, 4, 0, 0, 5);
    _SSFFSUTSec(&sec[1], SSF_FS_SECTOR_DATA, 4, 0, 0, 3);
    _SSFFSUTSec(&sec[2], SSF_FS_SECTOR_DATA, 2, SSF_FS_UT_SH(600), SSF_FS_UT_SH(900), 1);
    _SSFFSUTSec(&sec[3], SSF_FS_SECTOR_DATA, 0, cap, 0, 1);
    SSF_ASSERT(_SSFFSChooseStepForTest(sec, 4, 2, &victim) && (victim == 1u));

    /* Needs erase first, lowest erase count */
    _SSFFSUTSec(&sec[4], SSF_FS_SECTOR_NEEDS_ERASE, 0, 0, 0, 9);
    _SSFFSUTSec(&sec[5], SSF_FS_SECTOR_NEEDS_ERASE, 0, 0, 0, 4);
    SSF_ASSERT(_SSFFSChooseStepForTest(sec, 6, 2, &victim) && (victim == 5u));

    /* No empty sector left: restoring the reserve is useful with no free-space gain */
    _SSFFSUTSec(&sec[0], SSF_FS_SECTOR_DATA, 30, SSF_FS_UT_SH(200), 0, 1);
    _SSFFSUTSec(&sec[1], SSF_FS_SECTOR_DATA, 4, SSF_FS_UT_SH(100), SSF_FS_UT_SH(3000), 1);
    _SSFFSUTSec(&sec[2], SSF_FS_SECTOR_DATA, 4, SSF_FS_UT_SH(100), SSF_FS_UT_SH(3000), 1);
    SSF_ASSERT(_SSFFSChooseStepForTest(sec, 3, 1, &victim) && (victim == 0));

    /* Nothing useful: full of live data, one empty sector (moving would gain nothing) */
    _SSFFSUTSec(&sec[0], SSF_FS_SECTOR_DATA, 4, SSF_FS_UT_SH(100), cap - SSF_FS_UT_SH(100), 1);
    sec[1].liveBytes = cap - SSF_FS_UT_SH(100);
    _SSFFSUTSec(&sec[2], SSF_FS_SECTOR_DATA, 0, cap, 0, 1);
    SSF_ASSERT(_SSFFSChooseStepForTest(sec, 3, 1, &victim) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests D90: at the file limit, release reclaims the sector with the fewest live bytes     */
/* that holds an older record of a removed name.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimRelease(void)
{
    SSFFSVol_t vol;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint16_t n;

    if (SSF_FS_UT_INDEX_FITS(1u, 1u) == false) return;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "t1", 1, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "L1", 3700, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "u", 200, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "t2", 1, 4, SSF_FS_OUTCOME_OK));
    for (n = 4; n < SSF_FS_MAX_FILES; n++)
    {
        _SSFFSUTName(name, 'n', n);
        SSF_ASSERT(_SSFFSUTWrite(&vol, name, 1, (uint8_t)n, SSF_FS_OUTCOME_OK));
    }
    SSF_ASSERT((_SSFFSUTEntry(&vol, "t1")->current.ext[0].sector == 0) &&
               (_SSFFSUTEntry(&vol, "L1")->current.ext[0].sector == 0) &&
               (_SSFFSUTEntry(&vol, "t2")->current.ext[0].sector == 1u));
    SSF_ASSERT(SSFFSRemove(&vol, "t1", NULL) && SSFFSRemove(&vol, "t2", NULL));
    SSF_ASSERT(vol.sector[1].liveBytes < vol.sector[0].liveBytes);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 5, 5, SSF_FS_OUTCOME_OK));
    SSF_ASSERT((_SSFFSUTEntry(&vol, "t2") == NULL) && (_SSFFSUTEntry(&vol, "t1") != NULL));
    _SSFFSUTRemount(&vol);
    SSF_ASSERT((_SSFFSUTEntry(&vol, "t2") == NULL) && (_SSFFSUTEntry(&vol, "t1") != NULL));
    _SSFFSUTCheckAbsent(&vol, "t1");
    _SSFFSUTCheckRead(&vol, "x", 5, 5, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "L1", 3700, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the DEVICE case of the limit AR17, the shape tools/fsfuzz found: on 2 sectors, the */
/* only header is in a sector of deletion records no longer needed, with no room left, and the   */
/* other sector needs an erase and has no header. A write must reclaim the first, which needs    */
/* the other given a header first (FS-7, FS-10); that erase fails and excludes it, still with no */
/* header, so every write and reclaim returns DEVICE until a Mount retries it.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEraseFailNoHeader(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSOutcome_t outcome;
    char name[4] = "t00";
    uint16_t k;
    uint8_t n;

    /* Sector 0: a full slot table of deletion records of names with no older record */
    _SSFFSUTFormattedN(2);
    for (k = 0; (SSF_FS_HEADER_REGION + ((k + 1u) * SSF_FS_SLOT_REGION)) <= SSF_FS_SECTOR_SIZE;
         k++)
    {
        name[1] = (char)('0' + (k / 10u));
        name[2] = (char)('0' + (k % 10u));
        _SSFFSUTAddTomb(0, name, 1u + k);
    }
    /* Sector 1: no header, not blank */
    memset(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE], 0, SSF_FS_HEADER_REGION);
    SSF_ASSERT(_SSFFSUTMount(&vol, 2, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.fileCount == 0) && (stat.freeBytes == 0) && (stat.needsEraseSectors == 1u));
    SSF_ASSERT((vol.sector[0].state == SSF_FS_SECTOR_DATA) && (vol.sector[0].liveBytes == 0));

    /* The erase of sector 1 fails: DEVICE, and again for every write and reclaim */
    SSFFSSimFailAt(&_ssfFSUTSim, 0);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 300u, 1, SSF_FS_OUTCOME_DEVICE) == false);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.excludedSectors == 1u) &&
               (vol.sector[1].state == SSF_FS_SECTOR_EXCLUDED));
    for (n = 2; n < 5u; n++)
    {
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 300u, n, SSF_FS_OUTCOME_DEVICE) == false);
        SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
    }

    /* A Mount retries the sector: writes succeed again */
    _SSFFSUTRemount(&vol);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 300u, 9, SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckRead(&vol, "b", 300u, 9, SSF_FS_OUTCOME_OK);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.excludedSectors == 0);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the limit AR17: on 2 sectors, after a failure in a write that erases, writes may   */
/* be refused until the next Mount, after which they succeed. Each op of that write fails in     */
/* turn, of each kind, then writes go on; the erase's failure excludes its sector and leaves     */
/* them refused with FULL until a remount. (DEVICE: _SSFFSUTEraseFailNoHeader.)                  */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_AR17_LEN (SSF_FS_SECTOR_SIZE / 4u)
static void _SSFFSUTEraseFailTwo(void)
{
    static uint8_t snap[2u * SSF_FS_SECTOR_SIZE];
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;
    uint32_t ops;
    uint32_t k;
    SSFFSStat_t stat;
    SSFFSSimFail_t kind;
    uint8_t seed = 1;
    uint8_t n;
    uint8_t stuck = 0;

    /* Replace "a" until a write erases; keep the image from before that write */
    _SSFFSUTFormattedN(2);
    SSF_ASSERT(_SSFFSUTMount(&vol, 2, &outcome));
    for (;;)
    {
        memcpy(snap, _ssfFSUTMem, sizeof(snap));
        _SSFFSUTOps(&programs, &erases);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_AR17_LEN, seed, SSF_FS_OUTCOME_OK));
        _SSFFSUTOps(&programs2, &erases2);
        if (erases2 != erases) break;
        seed++;
        SSF_ASSERT(seed < 50u);
    }
    ops = (uint32_t)((programs2 - programs) + (erases2 - erases));

    /* That write failing at each of its ops (DEVICE, or OK if it landed); later writes */
    for (kind = SSF_FS_SIM_FAIL_CLEAN; kind <= SSF_FS_SIM_FAIL_SILENT;
         kind = (SSFFSSimFail_t)(kind + 1))
    {
        for (k = 0; k < ops; k++)
        {
            SSFFSUnmount(&vol);
            memcpy(_ssfFSUTMem, snap, sizeof(snap));
            _SSFFSUTRemountRaw(&vol, 2);
            SSFFSSimFailKindAt(&_ssfFSUTSim, k, kind);
            (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(SSF_FS_UT_AR17_LEN, seed),
                                 SSF_FS_UT_AR17_LEN, &outcome);
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) || (outcome == SSF_FS_OUTCOME_OK));
            for (n = 1; n <= 10u; n++)
            {
                if (SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(SSF_FS_UT_AR17_LEN, seed + n),
                                   SSF_FS_UT_AR17_LEN, &outcome) == false) break;
            }
            if (n <= 10u)
            {
                /* Refused with a sector excluded, and again, until the remount below */
                SSFFSStat(&vol, &stat);
                SSF_ASSERT((outcome == SSF_FS_OUTCOME_FULL) && (stat.excludedSectors == 1u));
                SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_AR17_LEN, seed + 20u,
                                         SSF_FS_OUTCOME_FULL) == false);
                stuck++;
            }
            _SSFFSUTRemount(&vol);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_AR17_LEN, seed + 21u, SSF_FS_OUTCOME_OK));
            _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_AR17_LEN, seed + 21u, SSF_FS_OUTCOME_OK);
        }
    }
    SSF_ASSERT(stuck == 3u);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim failures: erase failure (D31), unreadable source (D89), needs-erase first. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimFaults(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSSlot_t slot;
    const SSFFSEntry_t *ent;
    SSFFSOutcome_t outcome;
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;
    uint64_t ops;
    uint16_t victim = SSF_FS_UT_NO_SECTOR;
    uint16_t i;
    uint16_t e;
    uint8_t x;
    bool isMarked = false;

    /* Op count and victim of the mixed step */
    _SSFFSUTMixed();
    _SSFFSUTRestoreN(&vol, SSF_FS_UT_MIX_SECTORS);
    for (i = 0; i < SSF_FS_UT_MIX_SECTORS; i++) _ssfFSUTEraseBefore[i] = vol.sector[i].eraseCount;
    _SSFFSUTOps(&programs, &erases);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, false);
    _SSFFSUTOps(&programs2, &erases2);
    ops = (programs2 - programs) + (erases2 - erases);
    for (i = 0; i < SSF_FS_UT_MIX_SECTORS; i++)
    { if (vol.sector[i].eraseCount != _ssfFSUTEraseBefore[i]) victim = i; }
    SSF_ASSERT(victim != SSF_FS_UT_NO_SECTOR);
    SSFFSUnmount(&vol);

    /* Erase failure: DEVICE, sector excluded, files intact, writes go on, Mount clears it and */
    /* the next Reclaim erases it first (obsolete unit programmed -> needs erase) */
    _SSFFSUTRestoreN(&vol, SSF_FS_UT_MIX_SECTORS);
    SSFFSSimFailAt(&_ssfFSUTSim, (uint32_t)(ops - 2u));
    SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) &&
               (vol.sector[victim].state == SSF_FS_SECTOR_EXCLUDED));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.excludedSectors == 1u);
    _SSFFSUTMixedCheck(&vol);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "e", 10, 6, SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.excludedSectors == 0) && (stat.needsEraseSectors == 1u));
    SSF_ASSERT(vol.sector[victim].state == SSF_FS_SECTOR_NEEDS_ERASE);
    _SSFFSUTOps(&programs, &erases);
    SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _SSFFSUTOps(&programs2, &erases2);
    SSF_ASSERT((programs2 == (programs + 1u)) && (erases2 == (erases + 1u)));
    SSF_ASSERT((vol.sector[victim].state == SSF_FS_SECTOR_DATA) &&
               (vol.sector[victim].slotCount == 0));
    _SSFFSUTMixedCheck(&vol);
    _SSFFSUTCheckRead(&vol, "e", 10, 6, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Unreadable source (D89): DEVICE before anything is written, excluded until Mount */
    _SSFFSUTRestoreN(&vol, SSF_FS_UT_MIX_SECTORS);
    for (e = 0; (e < SSF_FS_MAX_FILES) && (isMarked == false); e++)
    {
        ent = &vol.entry[e];
        if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) continue;
        for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->current); x++)
        {
            if (ent->current.ext[x].sector != victim) continue;
            SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(victim, ent->current.ext[x].slot),
                                                SSF_FS_SLOT_SIZE, &slot));
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim,
                                             (uint32_t)(victim * SSF_FS_SECTOR_SIZE) +
                                             slot.offset));
            isMarked = true;
            break;
        }
    }
    SSF_ASSERT(isMarked);
    _SSFFSUTOps(&programs, &erases);
    SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) == false);
    _SSFFSUTOps(&programs2, &erases2);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) && (programs2 == programs) &&
               (erases2 == erases));
    SSF_ASSERT(vol.sector[victim].state == SSF_FS_SECTOR_EXCLUDED);
    _SSFFSUTRemount(&vol);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.excludedSectors == 0);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a power cut (clean and torn) at every op of a mixed reclaim step: after Mount all  */
/* files are intact, and the volume reclaims and takes a file of maxWriteBytes (22.2).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimCuts(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSSimCut_t kind;
    const SSFFSUTWrite_t *w;
    uint32_t k;
    uint32_t n;
    uint16_t count;
    uint8_t wn;
    uint8_t sc;
    bool more;
    bool result;

    for (sc = 0; sc < 4u; sc++)
    {
        kind = (sc & 1u) ? SSF_FS_SIM_CUT_TORN : SSF_FS_SIM_CUT_CLEAN;
        w = (sc < 2u) ? _ssfFSUTMixA : _ssfFSUTMixB;
        wn = (sc < 2u) ? SSF_FS_UT_COUNT(_ssfFSUTMixA) : SSF_FS_UT_COUNT(_ssfFSUTMixB);
        count = (sc < 2u) ? SSF_FS_UT_MIX_SECTORS : 3u;
        _SSFFSUTScript(w, wn, count);
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, count);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            result = SSFFSReclaim(&vol, NULL, NULL);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            if (result) break;
            _SSFFSUTRemountRaw(&vol, count);
            _SSFFSUTScriptCheck(&vol, w, wn);
            for (n = 0, more = true; more; n++)
            {
                SSF_ASSERT(n < 10u);
                SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
            }
            SSFFSStat(&vol, &stat);
            SSF_ASSERT(stat.maxWriteBytes > 0);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "m", stat.maxWriteBytes, 7, SSF_FS_OUTCOME_OK));
            _SSFFSUTRemount(&vol);
            _SSFFSUTScriptCheck(&vol, w, wn);
            _SSFFSUTCheckRead(&vol, "m", stat.maxWriteBytes, 7, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k > 6u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a 2-sector volume with no live file whose other sector lost its header to a cut    */
/* after its erase: a cut (clean and torn) at every op of the reclaim that erases the sector of  */
/* the last header, a dead tombstone, leaves a header, so Mount never finds the volume           */
/* NOT_FORMATTED, and it takes a file (FS-7).                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTLastHeader(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSSimCut_t kind;
    uint32_t k;
    uint16_t blank;
    uint8_t n;
    uint8_t sc;
    bool more;
    bool isMounted;

    /* A file written and removed; one reclaim moves its tombstone and erases the other sector, */
    /* whose header a cut then keeps from being written: the sector is blanked here           */
    _SSFFSUTFresh(&vol, 2u);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_SMALL, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL) && more);
    blank = (vol.activeSector == 0u) ? 1u : 0u;
    SSFFSUnmount(&vol);
    memset(&_ssfFSUTMem[(size_t)blank * SSF_FS_SECTOR_SIZE], 0xff, SSF_FS_SECTOR_SIZE);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (sc = 0; sc < 2u; sc++)
    {
        kind = (sc == 0u) ? SSF_FS_SIM_CUT_CLEAN : SSF_FS_SIM_CUT_TORN;
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, 2u);
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            for (n = 0, more = true; more && (n < 10u); n++)
            { if (SSFFSReclaim(&vol, &more, NULL) == false) break; }
            /* Was the cut not reached? */
            if (_ssfFSUTSim.isCutArmed)
            {
                /* Yes, the reclaims erased the sector of dead records */
                SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                SSF_ASSERT(counters.erases >= 1u);
                SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, kind);
                SSFFSUnmount(&vol);
                break;
            }
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            /* A header is left wherever the cut fell */
            isMounted = _SSFFSUTMount(&vol, 2u, &outcome);
            SSF_ASSERT(outcome != SSF_FS_OUTCOME_NOT_FORMATTED);
            SSF_ASSERT(isMounted);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", SSF_FS_UT_SMALL, 4, SSF_FS_OUTCOME_OK));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckRead(&vol, "b", SSF_FS_UT_SMALL, 4, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k > 2u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a cut or device failure after Format never brings the old volume back         */
/* (FS-42). Of 3 sectors one still holds the old header and file "old", and one that is erased   */
/* first holds the new volume's only header. Shape 0: it is marked obsolete, and the third is    */
/* erased with no header. Shape 1, a Format cut in its first header: one header copy is whole,   */
/* and the third holds an old header. A clean or torn cut at each op of the reclaims, or a       */
/* failure at each op and then a torn cut, leaves the new empty volume, which takes a file.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatStays(void)
{
    SSFFSVol_t vol;
    SSFFSHeader_t hdr;
    SSFFSOutcome_t outcome;
    uint32_t k;
    uint16_t old;
    uint16_t only;
    uint16_t third;
    uint8_t run;
    uint8_t sc;
    uint8_t n;
    bool more;
    bool isReached;

    for (run = 0; run < 6u; run++)
    {
        old = run / 2u;
        only = (uint16_t)((old + 1u) % 3u);
        third = (uint16_t)((old + 2u) % 3u);

        /* Format gives the two file-free sectors new headers and leaves the old one */
        _SSFFSUTFormattedN(3u);
        _SSFFSUTAddFile(old, "old", 1, 100);
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3u, NULL, 0, NULL, NULL));
        SSF_ASSERT(_SSFFSUTGetHeader(only, &hdr) && (hdr.generation == 2u));
        SSF_ASSERT(_SSFFSUTGetHeader(old, &hdr) && (hdr.generation == 1u));

        /* Reclaim erases the sector with the lowest erase count first */
        hdr.eraseCount = 9;
        _SSFFSUTSetHeader(old, &hdr);
        memset(&_ssfFSUTMem[(size_t)third * SSF_FS_SECTOR_SIZE], 0xff, SSF_FS_SECTOR_SIZE);
        if ((run & 1u) == 0u)
        {
            _SSFFSUTObsoleteUnit(only, 0, true);
            _SSFFSUTObsoleteUnit(only, 1, true);
        }
        else
        {
            _SSFFSUTHeaderBit(only, 1);
            hdr.sectorIndex = third;
            _SSFFSUTSetHeader(third, &hdr);
        }
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

        for (sc = 0; sc < 3u; sc++)
        {
            for (k = 0, isReached = true; isReached; k++)
            {
                SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
                _SSFFSUTRestoreN(&vol, 3u);
                SSFFSSimSetEraseBusy(&_ssfFSUTSim, 3u);
                /* A device failure, or a clean or torn cut, at op k */
                if (sc == 2u) SSFFSSimFailAt(&_ssfFSUTSim, k);
                else
                {
                    SSFFSSimCutAt(&_ssfFSUTSim, k,
                                  (sc == 0u) ? SSF_FS_SIM_CUT_CLEAN : SSF_FS_SIM_CUT_TORN);
                }
                for (n = 0, more = true; more && (n < 10u); n++)
                { if (SSFFSReclaim(&vol, &more, NULL) == false) break; }
                isReached = (sc == 2u) ? (_ssfFSUTSim.isFailArmed == false) :
                                         (_ssfFSUTSim.isCutArmed == false);
                SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
                SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, SSF_FS_SIM_CUT_CLEAN);
                SSFFSUnmount(&vol);
                SSFFSSimCutNow(&_ssfFSUTSim, SSF_FS_SIM_CUT_TORN);
                SSFFSSimPowerOn(&_ssfFSUTSim);

                SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome));
                SSF_ASSERT(vol.generation == 2u);
                _SSFFSUTCheckAbsent(&vol, "old");
                SSF_ASSERT(_SSFFSUTWrite(&vol, "b", SSF_FS_UT_SMALL, 4, SSF_FS_OUTCOME_OK));
                _SSFFSUTRemount(&vol);
                _SSFFSUTCheckRead(&vol, "b", SSF_FS_UT_SMALL, 4, SSF_FS_OUTCOME_OK);
                SSFFSUnmount(&vol);
            }
            SSF_ASSERT(k > 2u);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a wrong bit in read a of header copy 0 of sector i and in read b of copy 1, counted from */
/* now, each unless SSF_FS_UT_NO_FLIP.                                                           */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_NO_FLIP (99u)
static void _SSFFSUTFlipHeader(uint16_t i, uint32_t a, uint32_t b)
{
    const uint32_t at = ((uint32_t)i * SSF_FS_SECTOR_SIZE) + 9u;

    if (a != SSF_FS_UT_NO_FLIP)
    {
        SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at + SSF_FS_HEADER_COPY_OFFSET(0), a,
                                        SSF_FS_SIM_READ_FAULT_FLIP, 1));
    }
    if (b != SSF_FS_UT_NO_FLIP)
    {
        SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at + SSF_FS_HEADER_COPY_OFFSET(1), b,
                                        SSF_FS_SIM_READ_FAULT_FLIP, 2));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that wrong bits in reads of a sector's header lose no file (FS-43), plain and      */
/* encrypted, where the sector has the only header (2 sectors) and not (3): one in any read of   */
/* each copy, and one in any read of a copy whose other one decayed, leave Mount OK with the     */
/* file, also after reclaim. A header that Mount finds and then cannot read again gives DEVICE,  */
/* and the next Mount is OK. Format still outdates a newest header it misread.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTHeaderMisread(void)
{
    static const uint8_t *const keys[] =
    {
        NULL,
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKey,
#endif
    };
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSHeader_t hdr;
    SSFFSOutcome_t outcome;
    uint32_t a;
    uint32_t b;
    uint16_t count;
    uint16_t at;
    size_t k;
    uint8_t n;
    bool isDecayed;
    bool more;

    for (k = 0; k < (sizeof(keys) / sizeof(keys[0])); k++)
    {
        _ssfFSUTKeyOpt = keys[k];
        for (count = 2; count <= 3u; count++)
        {
            _SSFFSUTFresh(&vol, count);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_SMALL, 1, SSF_FS_OUTCOME_OK));
            at = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
            SSFFSUnmount(&vol);
            if (count == 2u)
            {
                /* As a cut after its erase leaves the other sector */
                memset(&_ssfFSUTMem[(size_t)(1u - at) * SSF_FS_SECTOR_SIZE], 0xff,
                       SSF_FS_SECTOR_SIZE);
            }
            memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

            for (a = 0; a < 10u; a++)
            {
                /* Copy 0 has a wrong bit in read a, or with a at 5 or more in every read */
                isDecayed = (a >= 5u);
                for (b = 0; b < 5u; b++)
                {
                    _SSFFSUTSimInit();
                    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
                    if (isDecayed) _SSFFSUTHeaderBit(at, (uint8_t)(a & 1u));
                    if (isDecayed == false) _SSFFSUTFlipHeader(at, a, b);
                    else if ((a & 1u) == 0u) _SSFFSUTFlipHeader(at, SSF_FS_UT_NO_FLIP, b);
                    else _SSFFSUTFlipHeader(at, b, SSF_FS_UT_NO_FLIP);

                    SSF_ASSERT(_SSFFSUTMount(&vol, count, &outcome));
                    _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_SMALL, 1, SSF_FS_OUTCOME_OK);
                    for (n = 0, more = true; more && (n < 10u); n++)
                    { SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL)); }
                    SSFFSUnmount(&vol);
                    _ssfFSUTSim.isReadFaultArmed = false;
                    SSF_ASSERT(_SSFFSUTMount(&vol, count, &outcome));
                    _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_SMALL, 1, SSF_FS_OUTCOME_OK);
                    SSFFSUnmount(&vol);
                }
            }
            if (count != 2u) continue;

            /* The only header reads well at first, then not in two passes */
            _SSFFSUTSimInit();
            memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
            _SSFFSUTFlipHeader(at, 1, 0);
            _SSFFSUTFlipHeader(at, 2, 1);
            SSF_ASSERT(_SSFFSUTMount(&vol, count, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            SSF_ASSERT(_SSFFSUTMount(&vol, count, &outcome));
            _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_SMALL, 1, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
    }
    _ssfFSUTKeyOpt = keyOpt;

    /* The newest generation is only in the sector Format does not erase */
    _SSFFSUTFormattedN(3u);
    SSF_ASSERT(_SSFFSUTGetHeader(2, &hdr));
    hdr.generation = 5;
    _SSFFSUTSetHeader(2, &hdr);
    _SSFFSUTAddFile(2, "old", 1, 100);
    _SSFFSUTFlipHeader(2, 0, 0);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3u, NULL, 0, NULL, NULL));
    SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome));
    SSF_ASSERT(vol.generation == 6u);
    _SSFFSUTCheckAbsent(&vol, "old");
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes small files until vol takes no more; returns true if its index is full, false if its   */
/* flash is: a large index does not fit the small volumes of some callers (C9-05).               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTFillIndex(SSFFSVol_t *vol)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSOutcome_t outcome;
    uint16_t n;

    for (n = 0; ; n++)
    {
        SSF_ASSERT(n <= SSF_FS_MAX_FILES);
        _SSFFSUTName(name, 'x', n);
        if (SSFFSWriteFile(vol, name, _SSFFSUTPattern(20, 9), 20, &outcome) == false) break;
    }
    if (outcome == SSF_FS_OUTCOME_TOO_MANY_FILES) return true;
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_FULL) && (SSF_FS_UT_INDEX_FITS(1u, 20u) == false));
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Rewrites "g" until "a" leaves sector from; returns the sector "a" is in then, or              */
/* SSF_FS_UT_SECTORS if it left the index.                                                       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTChurn(SSFFSVol_t *vol, uint16_t from)
{
    const SSFFSEntry_t *ent;
    SSFFSOutcome_t outcome;
    uint16_t n;
    uint8_t seed = 1;

    for (n = 0; ; n++)
    {
        SSF_ASSERT(n < 200u);
        ent = _SSFFSUTEntry(vol, "a");
        if (ent == NULL) return SSF_FS_UT_SECTORS;
        if (ent->current.ext[0].sector != from) return ent->current.ext[0].sector;
        /* DEVICE once, from the reclaim that cannot read "u" */
        (void)SSFFSWriteFile(vol, "g", _SSFFSUTPattern(1000, seed), 1000, &outcome);
        (void)SSFFSReclaim(vol, NULL, NULL);
        seed++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a live record that decays while its original is in a sector excluded because       */
/* reclaim could not read another file there (FS-45), plain and encrypted. The index takes the   */
/* original (how 0: its data decayed, 1: its slot); not from a sector whose erase failed (how 2: */
/* AR17). With the original reading wrong for a while (how 3) the name is dropped, but its entry */
/* is not given to a new name. No case fails a later Mount, which finds "a".                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTExcludedCopy(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSStat_t stat;
    SSFFSLoc_t loc;
    uint32_t dataAt;
    uint16_t from;
    uint16_t at;
    uint8_t how;
    uint8_t c;
    bool isFull;

    for (c = 0; c < 8u; c++)
    {
        how = (uint8_t)(c >> 1);
        _ssfFSUTKeyOpt = keyOpt;
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (c & 1u) _ssfFSUTKeyOpt = _ssfFSUTKey;
#endif
        _SSFFSUTFresh(&vol, 5u);
        _SSFFSUTWrite(&vol, "a", 100, 3, SSF_FS_OUTCOME_OK);
        _SSFFSUTWrite(&vol, "u", 100, 4, SSF_FS_OUTCOME_OK);
        loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
        dataAt = _SSFFSUTDataAt(&vol, "a");
        SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "u") + 10u));
        /* Dead data beside "a", and two sectors of live data, so reclaim takes its sector. "g" */
        /* fills it, and "k1" and "k2" leave room for a deletion record and its copy but not for */
        /* "a", at any SSF_FS_MIN_EXTENT (C9-05)                                                 */
        _SSFFSUTWrite(&vol, "g", SSF_FS_UT_CAP - (3u * SSF_FS_SLOT_REGION) -
                      (2u * SSF_FS_ROUND_UP_PU(100u + 16u)) - SSF_FS_ROUND_UP_PU(16u), 5,
                      SSF_FS_OUTCOME_OK);
        _SSFFSUTWrite(&vol, "k1", SSF_FS_UT_WHOLE_LEN, 5, SSF_FS_OUTCOME_OK);
        _SSFFSUTWrite(&vol, "k2", SSF_FS_UT_WHOLE_LEN, 6, SSF_FS_OUTCOME_OK);
        _SSFFSUTWrite(&vol, "g", 100, 5, SSF_FS_OUTCOME_OK);

        /* Reclaim moves "a", then cannot read "u": the sector is excluded with both in it */
        from = loc.sector;
        at = _SSFFSUTChurn(&vol, from);
        SSF_ASSERT((at < SSF_FS_UT_SECTORS) && (at != from));
        SSFFSStat(&vol, &stat);
        SSF_ASSERT(stat.excludedSectors == 1u);
        SSF_ASSERT(vol.sector[from].state == SSF_FS_SECTOR_EXCLUDED);

        /* The moved record decays */
        if (how == 1u)
        {
            _SSFFSUTSlotPtr(at, _SSFFSUTEntry(&vol, "a")->current.ext[0].slot)
                [SSF_FS_SLOT_SIZE / 2u] ^= 0x01u;
        }
        else _ssfFSUTMem[_SSFFSUTDataAt(&vol, "a") + 1u] ^= 0x01u;
        /* As if its erase had failed */
        if (how == 2u) vol.sector[from].marks &= (uint8_t)((~SSF_FS_MARK_SOURCE) & 0xFFu);
        if (how == 3u) _SSFFSUTWeakCell(dataAt + 1u);
        at = _SSFFSUTChurn(&vol, at);
        if (how == 3u) _SSFFSUTWeakCell(dataAt + 1u);
        SSF_ASSERT(SSFFSRemove(&vol, "k1", NULL) && SSFFSRemove(&vol, "k2", NULL));
        if (how < 2u)
        {
            /* The index has the original, and it reads */
            SSF_ASSERT((at == from) &&
                       (_SSFFSUTEntry(&vol, "a")->current.ext[0].slot == loc.slot));
            _SSFFSUTCheckRead(&vol, "a", 100, 3, SSF_FS_OUTCOME_OK);
            /* Nothing is written to the excluded sector */
            SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(from, vol.sector[from].slotCount),
                                               SSF_FS_SLOT_SIZE, &slot) == false);
            isFull = _SSFFSUTFillIndex(&vol);
            SSFFSStat(&vol, &stat);
            SSF_ASSERT((isFull == false) || (stat.fileCount == SSF_FS_MAX_FILES));
        }
        else
        {
            /* It is dropped, and its entry is the one not given to a new name */
            SSF_ASSERT(at == SSF_FS_UT_SECTORS);
            isFull = _SSFFSUTFillIndex(&vol);
            SSFFSStat(&vol, &stat);
            SSF_ASSERT((isFull == false) || (stat.fileCount == (SSF_FS_MAX_FILES - 1u)));
        }
        /* Mount finds every name but "u", whose data does not read */
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "a", 100, 3, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckAbsent(&vol, "u");
        SSFFSStat(&vol, &stat);
        SSF_ASSERT((isFull == false) || (stat.fileCount == (SSF_FS_MAX_FILES - 1u)));
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of slots, of the first 4 of each sector, that are programmed but do not    */
/* decode; with isOpen only those whose status unit is erased, else makes each read erased.      */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSUTCutSlots(bool isOpen)
{
    SSFFSSlot_t slot;
    uint8_t *ptr;
    uint32_t at;
    uint16_t i;
    uint16_t k;
    uint8_t count = 0;

    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        for (k = 0; k < 4u; k++)
        {
            ptr = _SSFFSUTSlotPtr(i, k);
            for (at = 0; (at < SSF_FS_SLOT_PROG_SIZE) && (ptr[at] == 0xffu); at++) ;
            if ((at == SSF_FS_SLOT_PROG_SIZE) ||
                _SSFFSSlotDecodeForTest(ptr, SSF_FS_SLOT_SIZE, &slot)) continue;
            if (isOpen && (ptr[SSF_FS_SLOT_PROG_SIZE] != 0xffu)) continue;
            if (isOpen == false) memset(ptr, 0xff, SSF_FS_SLOT_REGION);
            count++;
        }
    }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a write or remove made after 1 to 3 cuts in a row, each in its slot program,  */
/* holds when the cut slots later read erased (FS-48), plain and encrypted. That needs the voids */
/* of the cut slots (F4-02) to have failed.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutSlotRun(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t runs = 0;
    uint8_t c;
    uint8_t cuts;
    uint8_t n;
    uint8_t erased;
    bool isRemove;

    memset(entropy, 0, sizeof(entropy));
    for (c = 0; c < 192u; c++)
    {
        _ssfFSUTKeyOpt = keyOpt;
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (c & 1u) _ssfFSUTKeyOpt = _ssfFSUTKey;
#endif
        isRemove = ((c & 2u) != 0);
        cuts = (uint8_t)(1u + ((c >> 2) % 3u));
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        entropy[0] = c;
        SSFFSSimSetSeed(&_ssfFSUTSim, entropy, sizeof(entropy));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK));
        for (n = 0; n < cuts; n++)
        {
            /* A few bits of the slot are programmed, then the power fails; the void of a slot */
            /* cut before comes first                                                          */
            SSFFSSimCutAt(&_ssfFSUTSim, _SSFFSUTCutSlots(true), SSF_FS_SIM_CUT_SPARSE);
            if (isRemove) SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) == false);
            else SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(40, 2), 40,
                                           &outcome) == false);
            SSFFSUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _SSFFSUTCheckRead(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
        }
        if (isRemove) SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome));
        else SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 40, 2, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        /* The bits come back: every slot that was cut reads erased */
        erased = _SSFFSUTCutSlots(false);
        SSF_ASSERT(erased <= cuts);
        if (erased > 1u) runs++;
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        if (isRemove) _SSFFSUTCheckAbsent(&vol, "a");
        else _SSFFSUTCheckRead(&vol, "a", 40, 2, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(runs > 20u);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that flash blank but for one 0 bit is not taken as blank when any one read of the  */
/* bit is wrong (FS-47): a torn slot at Mount (what 0), a sector with no header at Mount (1) and */
/* in Format (2). Its units must not be programmed without an erase.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTBlankMisread(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSLoc_t loc;
    uint32_t at;
    uint32_t off;
    uint32_t end;
    uint32_t skip;
    uint32_t faults;
    uint8_t what;
    uint8_t c;
    bool isDone;

    for (c = 0; c < 6u; c++)
    {
        what = (uint8_t)(c >> 1);
        _ssfFSUTKeyOpt = keyOpt;
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (c & 1u) _ssfFSUTKeyOpt = _ssfFSUTKey;
#endif
        faults = 0;
        end = (what == 0u) ? SSF_FS_SLOT_REGION : SSF_FS_SECTOR_SIZE;
        for (off = 0; off < end; off += (what == 0u) ? 1u : ((SSF_FS_SECTOR_SIZE / 16u) + 1u))
        {
            for (skip = 0; ; skip++)
            {
                _SSFFSUTFresh(&vol, 3u);
                _SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
                loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
                loc.slot++;
                SSFFSUnmount(&vol);
                at = (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) - _ssfFSUTMem);
                /* Is it a sector with no header? */
                if (what != 0u)
                {
                    /* Yes, one without the file */
                    loc.sector = (uint16_t)((loc.sector + 1u) % 3u);
                    at = (uint32_t)loc.sector * SSF_FS_SECTOR_SIZE;
                    memset(&_ssfFSUTMem[at], 0xff, SSF_FS_SECTOR_SIZE);
                }
                at += off;
                _ssfFSUTMem[at] &= 0xf7u;
                SSFFSSimResetCounters(&_ssfFSUTSim);
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, skip,
                                                SSF_FS_SIM_READ_FAULT_FLIP, 3));
                if (what == 2u)
                {
                    isDone = SSFFSFormat(&_ssfFSUTSim, 3u, _ssfFSUTKeyOpt,
                                         SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt),
                                         SSF_FS_UT_SALT(_ssfFSUTKeyOpt), &outcome);
                    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                    _ssfFSUTSim.isReadFaultArmed = false;
                    /* Did it fail? The wrong read was in the check of an erase or a program */
                    if (isDone == false)
                    {
                        SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) && (counters.erases > 0u));
                        faults++;
                        continue;
                    }
                    SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome));
                }
                else
                {
                    memset(&vol, 0, sizeof(vol));
                    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTSim, 3u, _ssfFSUTKeyOpt,
                                          SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), &outcome));
                    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                    _ssfFSUTSim.isReadFaultArmed = false;
                }
                /* Is it the slot? */
                if (what == 0u)
                {
                    /* Yes, it is not used again */
                    SSF_ASSERT(vol.sector[loc.sector].slotCount > loc.slot);
                    _SSFFSUTCheckRead(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
                }
                /* No, is it Mount's sector? It must be erased before it is used */
                else if (what == 1u)
                { SSF_ASSERT(vol.sector[loc.sector].state == SSF_FS_SECTOR_NEEDS_ERASE); }
                /* No, no sector is blank, so Format erases the two it leaves empty, and one more */
                /* if the wrong read was in a check of its own                                    */
                else SSF_ASSERT((counters.erases == 2u) || (counters.erases == 3u));
                _SSFFSUTWrite(&vol, "b", 40, 2, SSF_FS_OUTCOME_OK);
                SSFFSUnmount(&vol);
                /* Were fewer reads made of the bit? */
                if (counters.readFaults == 0u) break;
                faults++;
            }
            /* Mount reads no more of a sector without a header than the header */
            SSF_ASSERT((skip > 0u) || ((what == 1u) && (off >= SSF_FS_HEADER_SIZE)));
        }
        SSF_ASSERT((faults > 10u) || (what == 1u));
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds and mounts the image of _SSFFSUTExcludeTwoReads on 3 sectors: sector 1 holds "a" and  */
/* an older "x" of half a sector, so reclaim copies "a" out of it and erases it; sector 0 holds  */
/* the newer "x".                                                                                */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_X2_A_LEN (4u * SSF_FS_PROGRAM_UNIT)
static void _SSFFSUTExcludeImage(SSFFSVol_t *vol)
{
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(1, "a", 1, SSF_FS_UT_X2_A_LEN);
    _SSFFSUTAddFile(1, "x", 2, SSF_FS_UT_CAP / 2u);
    _SSFFSUTAddFile(0, "x", 3, SSF_FS_PROGRAM_UNIT);
    _SSFFSUTRemountRaw(vol, 3u);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the files of _SSFFSUTExcludeImage read whole, now and after a Mount, which excludes   */
/* no sector; unmounts.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTExcludeCheck(SSFFSVol_t *vol)
{
    SSFFSStat_t stat;
    uint8_t c;

    for (c = 0; c < 2u; c++)
    {
        _SSFFSUTCheckImageFile(vol, "a", SSF_FS_UT_X2_A_LEN, 1u);
        _SSFFSUTCheckImageFile(vol, "x", SSF_FS_PROGRAM_UNIT, 3u);
        if (c == 0u) _SSFFSUTRemount(vol);
    }
    SSFFSStat(vol, &stat);
    SSF_ASSERT(stat.excludedSectors == 0);
    SSFFSUnmount(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that one bad read excludes no sector and a repeated one does (C5-01), for a read   */
/* that fails and one with a wrong bit. Blank check after an erase: one bad read of a chunk is   */
/* followed by two more, and the sector is blank only if both are; so a bit the erase left at 0  */
/* still excludes the sector when one read of it is wrong. Reclaim's source, a slot and its      */
/* data: one failed read at each read of the step in turn excludes nothing and loses nothing,    */
/* and reclaim then goes on; a second bad read after a failed one excludes the sector, and       */
/* never drops the file.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTExcludeTwoReads(void)
{
    static const SSFFSSimReadFault_t kinds[4][2] =
    {
        { SSF_FS_SIM_READ_FAULT_FAIL, SSF_FS_SIM_READ_FAULT_MAX },
        { SSF_FS_SIM_READ_FAULT_FAIL, SSF_FS_SIM_READ_FAULT_FAIL },
        { SSF_FS_SIM_READ_FAULT_FAIL, SSF_FS_SIM_READ_FAULT_FLIP },
        { SSF_FS_SIM_READ_FAULT_FLIP, SSF_FS_SIM_READ_FAULT_FAIL }
    };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSSlot_t slot;
    SSFFSSimCounters_t counters;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    uint32_t free1 = SSF_FS_SECTOR_SIZE + SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION);
    uint32_t at;
    uint32_t skip;
    uint32_t excluded;
    uint32_t n;
    uint8_t kind;
    uint8_t c;
    uint8_t what;
    bool more;
    bool isDone;

    /* Blank check: c 0 one bad read, 1 the next bad too, 2 the one after the next */
    for (kind = 0; kind < 2u; kind++)
    {
        for (c = 0; c < 3u; c++)
        {
            _SSFFSUTExcludeImage(&vol);
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, free1, 0, (SSFFSSimReadFault_t)kind, 3));
            if (c > 0u)
            {
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, free1, c,
                                                (SSFFSSimReadFault_t)kind, 3));
            }
            isDone = SSFFSReclaim(&vol, &more, &outcome);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSFFSSimDisarm(&_ssfFSUTSim);
            SSFFSStat(&vol, &stat);
            SSF_ASSERT((counters.erases == 1u) && (counters.readFaults == ((c == 0u) ? 1u : 2u)));
            /* Was it one bad read? The sector is erased and in use */
            if (c == 0u)
            {
                SSF_ASSERT(isDone && (outcome == SSF_FS_OUTCOME_OK));
                SSF_ASSERT((stat.excludedSectors == 0) &&
                           (vol.sector[1].state == SSF_FS_SECTOR_DATA));
            }
            /* No, two: excluded until the next Mount */
            else
            {
                SSF_ASSERT((isDone == false) && (outcome == SSF_FS_OUTCOME_DEVICE));
                SSF_ASSERT((stat.excludedSectors == 1u) &&
                           (vol.sector[1].state == SSF_FS_SECTOR_EXCLUDED));
            }
            _SSFFSUTExcludeCheck(&vol);
        }
    }

    /* An erase in flight leaves one bit at 0; the second read of it is wrong: not blank */
    _SSFFSUTExcludeImage(&vol);
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 50u);
    SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
    SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_ERASING);
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);
    _ssfFSUTMem[free1] &= 0xf7u;
    SSFFSSimResetCounters(&_ssfFSUTSim);
    SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, free1, 1, SSF_FS_SIM_READ_FAULT_FLIP, 3));
    (void)SSFFSReclaim(&vol, &more, NULL);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSFFSSimDisarm(&_ssfFSUTSim);
    SSF_ASSERT((counters.readFaults == 1u) && (vol.sector[1].state == SSF_FS_SECTOR_EXCLUDED));
    _SSFFSUTExcludeCheck(&vol);

    /* Reclaim's source: what 0 a's slot, 1 its data; kinds of the bad read and the next read */
    for (what = 0; what < 2u; what++)
    {
        for (kind = 0; kind < 4u; kind++)
        {
            excluded = 0;
            for (skip = 0; ; skip++)
            {
                SSF_ASSERT(skip < 100u);
                _SSFFSUTExcludeImage(&vol);
                loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
                SSF_ASSERT(loc.sector == 1u);
                at = (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) - _ssfFSUTMem);
                if (what == 1u)
                {
                    SSF_ASSERT(_SSFFSSlotDecodeForTest(&_ssfFSUTMem[at], SSF_FS_SLOT_SIZE, &slot));
                    at = SSF_FS_SECTOR_SIZE + slot.offset;
                }
                SSFFSSimResetCounters(&_ssfFSUTSim);
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, skip, kinds[kind][0], 3));
                if (kinds[kind][1] != SSF_FS_SIM_READ_FAULT_MAX)
                {
                    SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, skip + 1u, kinds[kind][1],
                                                    3));
                }
                isDone = SSFFSReclaim(&vol, &more, &outcome);
                SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                SSFFSSimDisarm(&_ssfFSUTSim);
                SSFFSStat(&vol, &stat);
                SSF_ASSERT(isDone || (outcome == SSF_FS_OUTCOME_DEVICE));
                /* Was it one bad read? Nothing is excluded */
                SSF_ASSERT((kind != 0u) || (stat.excludedSectors == 0));
                /* Is a sector excluded? */
                if (stat.excludedSectors != 0)
                {
                    SSF_ASSERT((isDone == false) &&
                               (vol.sector[1].state == SSF_FS_SECTOR_EXCLUDED));
                    excluded++;
                }
                /* No, reclaim goes on, also after a copy whose read failed (DEVICE once) */
                else
                {
                    for (n = 0, more = true; more; n++)
                    {
                        SSF_ASSERT(n < 20u);
                        SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL));
                    }
                    SSF_ASSERT(vol.sector[1].liveBytes == 0);
                }
                _SSFFSUTExcludeCheck(&vol);
                /* Did the step read it fewer times? */
                if (counters.readFaults == 0u) break;
            }
            SSF_ASSERT(skip > 0u);
            SSF_ASSERT((kind == 0u) || (excluded > 0u));
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one wrong or failed read of the newest record at Mount when reclaim has erased all */
/* older ones (F4-01): writes acknowledged after it are still the newest at the next Mount.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTNewestMisread(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSStat_t stat;
    SSFFSLoc_t loc;
    SSFFSSimReadFault_t kind;
    size_t room;
    uint32_t at;
    uint32_t off;
    uint32_t skip;
    uint32_t faults;
    uint16_t n;
    uint8_t c;
    uint8_t i;
    bool moreWork;

    for (c = 0; c < 2u; c++)
    {
        _ssfFSUTKeyOpt = keyOpt;
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (c & 1u) _ssfFSUTKeyOpt = _ssfFSUTKey;
#endif
        /* Rewrite and reclaim until the volume holds one slot, far from the first sequence */
        _SSFFSUTFresh(&vol, 2u);
        for (n = 0; (n < 50u) || ((vol.sector[0].slotCount + vol.sector[1].slotCount) != 1u); n++)
        {
            SSF_ASSERT(n < 5000u);
            _SSFFSUTWrite(&vol, "a", 40, (uint8_t)n, SSF_FS_OUTCOME_OK);
            do { SSF_ASSERT(SSFFSReclaim(&vol, &moreWork, &outcome)); } while (moreWork);
        }
        loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
        at = (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) - _ssfFSUTMem);
        _SSFFSUTRemount(&vol);
        SSFFSStat(&vol, &stat);
        room = stat.freeBytes;
        SSFFSUnmount(&vol);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

        for (kind = SSF_FS_SIM_READ_FAULT_FAIL; kind < SSF_FS_SIM_READ_FAULT_MAX;
             kind = (SSFFSSimReadFault_t)(kind + 1))
        {
            for (off = 0; off < SSF_FS_SLOT_SIZE; off += 7u)
            {
                /* Fault each of Mount's reads of the byte in turn */
                for (skip = 0, faults = 1u; faults != 0; skip++)
                {
                    _SSFFSUTSimInit();
                    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
                    SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at + off, skip, kind, 3));
                    memset(&vol, 0, sizeof(vol));
                    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTSim, 2u, _ssfFSUTKeyOpt,
                                          SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), &outcome));
                    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                    faults = (uint32_t)counters.readFaults;
                    _ssfFSUTSim.isReadFaultArmed = false;
                    /* The slot is not taken for a lost one, which would close its sector */
                    SSFFSStat(&vol, &stat);
                    SSF_ASSERT((stat.freeBytes == room) && (vol.isLostOwed == false));
                    _SSFFSUTCheckRead(&vol, "a", 40, (uint8_t)(n - 1u), SSF_FS_OUTCOME_OK);
                    for (i = 0; i < 3u; i++)
                    {
                        _SSFFSUTWrite(&vol, "a", 40, (uint8_t)(n + i), SSF_FS_OUTCOME_OK);
                    }
                    SSFFSUnmount(&vol);
                    _SSFFSUTRemountRaw(&vol, 2u);
                    _SSFFSUTCheckRead(&vol, "a", 40, (uint8_t)(n + 2u), SSF_FS_OUTCOME_OK);
                    SSFFSUnmount(&vol);
                }
                /* Did a fault reach the layout pass and the index build? */
                SSF_ASSERT(skip > 2u);
            }
        }
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a slot cut before its CRC, which has no data, hides no other file once any    */
/* bit of it changes (F4-03), even if the space it claims holds the slots and data of later      */
/* files, or only later slots (isEmpty: empty files), as when its placement read as no data      */
/* before; mid is the claiming file's size, 0 for all room.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutSlotClaim(size_t mid, bool isEmpty)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t placement[4];
    uint32_t end;
    uint32_t bit;
    size_t len = isEmpty ? 0u : 20u;
    uint8_t n;
    uint8_t f;
    bool moreWork;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
    loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
    /* Its data then starts where the slot after it would */
    end = SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION);
    if (mid == 0) mid = vol.sector[loc.sector].dataBottom - end;
    _SSFFSUTWrite(&vol, "mid", mid, 2, SSF_FS_OUTCOME_OK);
    SSF_ASSERT((_SSFFSUTEntry(&vol, "mid")->current.ext[0].sector == loc.sector) &&
               (_SSFFSUTEntry(&vol, "mid")->current.ext[0].slot == 1u));
    SSFFSUnmount(&vol);
    /* Cut its slot's program before the CRC, so no data was written */
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc.sector, 1u), SSF_FS_SLOT_SIZE, &slot));
    memset(&_ssfFSUTMem[((size_t)loc.sector * SSF_FS_SECTOR_SIZE) + slot.offset], 0xff,
           SSF_FS_ROUND_UP_PU((uint32_t)slot.length));
    memset(&_SSFFSUTSlotPtr(loc.sector, 1u)[SSF_FS_SLOT_SIZE - 4u], 0xff,
           SSF_FS_SLOT_REGION - (SSF_FS_SLOT_SIZE - 4u));
    /* While it claims no data, later files use the space */
    memcpy(placement, &_SSFFSUTSlotPtr(loc.sector, 1u)[12], sizeof(placement));
    memset(&_SSFFSUTSlotPtr(loc.sector, 1u)[12], 0, sizeof(placement));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    for (n = 0; n < 6u; n++)
    {
        snprintf(name, sizeof(name), "f%u", (unsigned int)n);
        _SSFFSUTWrite(&vol, name, len, (uint8_t)(10u + n), SSF_FS_OUTCOME_OK);
        SSF_ASSERT(_SSFFSUTEntry(&vol, name)->current.ext[0].sector == loc.sector);
    }
    SSFFSUnmount(&vol);
    memcpy(&_SSFFSUTSlotPtr(loc.sector, 1u)[12], placement, sizeof(placement));
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (bit = 0; bit < (SSF_FS_SLOT_SIZE * 8u); bit++)
    {
        /* Every bit of the CRC, some of the rest */
        if ((bit < ((SSF_FS_SLOT_SIZE - 4u) * 8u)) && ((bit % 11u) != 0u)) continue;
        _SSFFSUTSimInit();
        memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
        _SSFFSUTSlotPtr(loc.sector, 1u)[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        /* Read at Mount, after a write there and at the Mount after it, then reclaimed */
        for (n = 0; n < 4u; n++)
        {
            if (n != 1u) _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            if (n == 3u)
            {
                do { SSF_ASSERT(SSFFSReclaim(&vol, &moreWork, &outcome)); } while (moreWork);
            }
            /* Its slots end below its data */
            SSF_ASSERT((SSF_FS_HEADER_REGION +
                        ((uint32_t)vol.sector[loc.sector].slotCount * SSF_FS_SLOT_REGION)) <=
                       vol.sector[loc.sector].dataBottom);
            _SSFFSUTCheckRead(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckAbsent(&vol, "mid");
            for (f = 0; f < 6u; f++)
            {
                snprintf(name, sizeof(name), "f%u", (unsigned int)f);
                _SSFFSUTCheckRead(&vol, name, len, (uint8_t)(10u + f), SSF_FS_OUTCOME_OK);
            }
            if (n == 0u) _SSFFSUTWrite(&vol, "new", 60, 7, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "new", 60, 7, SSF_FS_OUTCOME_OK);
            if (n != 0u) SSFFSUnmount(&vol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut erase that left a sector blank with weak bits at byte at: it is erased again */
/* before its first use, so a file moved there by reclaim, or written there, stays (AR01, AR04). */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWeakErase(uint32_t at)
{
    SSFFSVol_t vol;
    uint32_t base;
    uint16_t i;
    uint8_t n;
    uint8_t seed = 0;
    bool moreWork;

    _SSFFSUTFresh(&vol, 3);
    _SSFFSUTWrite(&vol, "keep", 200, 1, SSF_FS_OUTCOME_OK);
    for (i = 0; (i < 3u) && (vol.sector[i].slotCount != 0u); i++) { }
    SSF_ASSERT(i < 3u);
    SSFFSUnmount(&vol);
    base = (uint32_t)i * SSF_FS_SECTOR_SIZE;
    SSF_ASSERT(SSFFSSimEraseStart(&_ssfFSUTSim, base));
    _ssfFSUTMem[base + at] = 0;
    SSFFSSimSetWeak(&_ssfFSUTSim, base + at, 1u);

    /* Used until the sector holds a record */
    _SSFFSUTRemountRaw(&vol, 3);
    for (n = 0; vol.sector[i].slotCount == 0u; n++)
    {
        SSF_ASSERT(n < 200u);
        seed++;
        _SSFFSUTWrite(&vol, "set", 300, seed, SSF_FS_OUTCOME_OK);
        do { SSF_ASSERT(SSFFSReclaim(&vol, &moreWork, NULL)); } while (moreWork);
    }
    SSF_ASSERT(SSFFSSimSetWeakErased(&_ssfFSUTSim, false) == false);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "keep", 200, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "set", 300, seed, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a volume whose every boot ends while the erase its one Reclaim started runs: the   */
/* sector is ready by the second boot at the latest, and no boot after it erases (AR17).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTShortBoots(void)
{
    SSFFSVol_t vol;
    SSFFSSimCounters_t counters;
    uint64_t erases = 0;
    uint8_t n;

    /* A second Format leaves a sector to erase */
    _SSFFSUTFresh(&vol, 3);
    SSFFSUnmount(&vol);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3, _ssfFSUTKeyOpt, SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt),
                           SSF_FS_UT_SALT(_ssfFSUTKeyOpt), NULL));
    _SSFFSUTRemountRaw(&vol, 3);
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 100u);
    _SSFFSUTWrite(&vol, "k", 200, 5, SSF_FS_OUTCOME_OK);
    for (n = 0; n < 6u; n++)
    {
        SSF_ASSERT(SSFFSReclaim(&vol, NULL, NULL));
        /* Counted since the Mount */
        SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
        erases += counters.erases;
        SSFFSUnmount(&vol);
        while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
        _SSFFSUTRemountRaw(&vol, 3);
    }
    SSF_ASSERT(erases == 2u);
    _SSFFSUTCheckRead(&vol, "k", 200, 5, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Formats over the volume of _ssfFSUTMem and copies a header it writes to hdrOut; the volume is */
/* then as before. Returns the sector of that header, one with no files.                         */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTNextHeader(uint8_t *hdrOut)
{
    SSFFSHeader_t hdr;
    uint32_t gen = 0;
    uint16_t i;

    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    { if (_SSFFSUTGetHeader(i, &hdr) && (hdr.generation > gen)) gen = hdr.generation; }
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    _ssfFSUTSalt[0] ^= 0xffu;
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, _ssfFSUTKeyOpt,
                           SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt),
                           NULL));
    _ssfFSUTSalt[0] ^= 0xffu;
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    { if (_SSFFSUTGetHeader(i, &hdr) && (hdr.generation > gen)) break; }
    SSF_ASSERT(i < SSF_FS_UT_SECTORS);
    memcpy(hdrOut, &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE], SSF_FS_HEADER_PROG_SIZE);
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    return i;
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves sector i as a cut in the program of header hdr does: bytes from on read erased, weak.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutHeader(uint16_t i, const uint8_t *hdr, uint32_t from)
{
    uint32_t base = (uint32_t)i * SSF_FS_SECTOR_SIZE;

    SSF_ASSERT(SSFFSSimEraseStart(&_ssfFSUTSim, base));
    memcpy(&_ssfFSUTMem[base], hdr, SSF_FS_HEADER_PROG_SIZE);
    SSFFSSimSetWeak(&_ssfFSUTSim, base + from, SSF_MIN((size_t)(SSF_FS_HEADER_SIZE - from),
                                                      (size_t)SSF_FS_SIM_MAX_WEAK));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Format cut in its first header, which reads bad at one Mount and good at a later */
/* one: the old volume went on and what it acknowledged stays (AR01, AR12). op: what is          */
/* acknowledged, 0 a write, 1 an unchanged write, 2 a remove; from as in _SSFFSUTCutHeader();    */
/* isUnreadable: it did not read at all at the first Mount.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutFormatOld(uint8_t op, uint32_t from, uint32_t busy, bool isUnreadable)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint8_t hdr[SSF_FS_HEADER_PROG_SIZE];
    uint16_t i;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTWrite(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTWrite(&vol, "old", 50, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    i = _SSFFSUTNextHeader(hdr);
    _SSFFSUTCutHeader(i, hdr, from);
    if (isUnreadable)
    {
        SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, (uint32_t)i * SSF_FS_SECTOR_SIZE));
    }
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, busy);

    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckRead(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_OK);
    if (op == 0u) _SSFFSUTWrite(&vol, "new", 50, 3, SSF_FS_OUTCOME_OK);
    else if (op == 1u) _SSFFSUTWrite(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_UNCHANGED);
    else SSF_ASSERT(SSFFSRemove(&vol, "old", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    SSF_ASSERT(SSFFSSimSetWeakErased(&_ssfFSUTSim, false) == false);

    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckRead(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_OK);
    if (op == 0u) _SSFFSUTCheckRead(&vol, "new", 50, 3, SSF_FS_OUTCOME_OK);
    if (op == 2u) _SSFFSUTCheckAbsent(&vol, "old");
    else _SSFFSUTCheckRead(&vol, "old", 50, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a first Format cut in its header and run again, with another salt if encrypted: the */
/* first header reads good later and does not count, whether it read bad or, if isUnreadable,    */
/* not at all at the second Format (AR12).                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutFormatAgain(bool isUnreadable)
{
    SSFFSVol_t vol;
    uint8_t hdr[SSF_FS_HEADER_PROG_SIZE];
    uint16_t i;

    _SSFFSUTSimInit();
    i = _SSFFSUTNextHeader(hdr);
    _SSFFSUTCutHeader(i, hdr, SSF_FS_HEADER_SIZE - 4u);
    if (isUnreadable)
    {
        SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, (uint32_t)i * SSF_FS_SECTOR_SIZE));
    }
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, _ssfFSUTKeyOpt,
                           SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt),
                           NULL));
    SSF_ASSERT(SSFFSSimSetWeakErased(&_ssfFSUTSim, false) == false);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTWrite(&vol, "new", 50, 3, SSF_FS_OUTCOME_OK);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "new", 50, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a first Format cut in its header, and the Format after it cut at each step: a      */
/* volume that mounts then keeps what it acknowledges, as the first header, of the same          */
/* generation, is gone (AR12).                                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutFormatTwice(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint8_t hdr[SSF_FS_HEADER_PROG_SIZE];
    uint32_t at;
    uint16_t i;
    uint8_t mounts = 0;

    /* One erase and one header for each sector */
    for (at = 0; at <= SSF_FS_UT_SECTORS; at++)
    {
        _SSFFSUTSimInit();
        i = _SSFFSUTNextHeader(hdr);
        _SSFFSUTCutHeader(i, hdr, SSF_FS_HEADER_SIZE - 4u);
        SSFFSSimCutAt(&_ssfFSUTSim, at, SSF_FS_SIM_CUT_CLEAN);
        (void)SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, _ssfFSUTKeyOpt,
                          SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt), NULL);
        SSFFSSimPowerOn(&_ssfFSUTSim);

        /* Did the cut come before the first new header? */
        if (_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false)
        {
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FORMATTED);
            continue;
        }
        mounts++;
        _SSFFSUTWrite(&vol, "new", 50, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
        SSF_ASSERT(SSFFSSimSetWeakErased(&_ssfFSUTSim, false) == false);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckRead(&vol, "new", 50, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(mounts > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a leftover header whose erase fails: the try that found it is not acknowledged, the */
/* next one of the call is (J1-06), and the sector is not used again. A cut header of the volume  */
/* itself is no danger: a write of what is stored costs nothing (AR15).                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTLeftoverCost(void)
{
    const uint8_t tries = _ssffsTriesForTest;
    SSFFSVol_t vol;
    SSFFSSimCounters_t counters;
    uint8_t hdr[SSF_FS_HEADER_PROG_SIZE];
    uint16_t i;
    uint8_t c;

    for (c = 0; c < 2u; c++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTWrite(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
        i = _SSFFSUTNextHeader(hdr);
        /* Is it the volume's own header? */
        if (c == 1u)
        {
            memcpy(hdr, &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE], sizeof(hdr));
        }
        _SSFFSUTCutHeader(i, hdr, SSF_FS_HEADER_SIZE - 4u);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        if (c == 0u)
        {
            _ssffsTriesForTest = 1u;
            SSFFSSimFailAt(&_ssfFSUTSim, 0);
            _SSFFSUTWrite(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_DEVICE);
            _ssffsTriesForTest = tries;
            SSF_ASSERT(vol.sector[i].state == SSF_FS_SECTOR_EXCLUDED);
            /* The same with all the tries */
            _SSFFSUTRemount(&vol);
            SSFFSSimFailAt(&_ssfFSUTSim, 0);
            _SSFFSUTWrite(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_UNCHANGED);
            SSF_ASSERT(vol.sector[i].state == SSF_FS_SECTOR_EXCLUDED);
            _SSFFSUTWrite(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_UNCHANGED);
            _SSFFSUTWrite(&vol, "new", 50, 2, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "new", 50, 2, SSF_FS_OUTCOME_OK);
        }
        else
        {
            _SSFFSUTWrite(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_UNCHANGED);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSF_ASSERT((counters.erases == 0u) && (counters.programs == 0u));
        }
        _SSFFSUTCheckRead(&vol, "cfg", 50, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut erase that left a sector's records and a header that reads bad at one Mount  */
/* and good later (AR05, AR11): the sector is erased before the first change is acknowledged, so */
/* nothing of it comes back. With op 1 that change is a Remove of a name the Mount did not see.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutEraseRecords(uint8_t op)
{
    SSFFSVol_t vol;
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    uint32_t base;
    uint16_t i;

    _SSFFSUTFresh(&vol, 3);
    _SSFFSUTWrite(&vol, "gone", 200, 1, SSF_FS_OUTCOME_OK);
    for (i = 0; (i < 3u) && (vol.sector[i].slotCount == 0u); i++) { }
    SSF_ASSERT(i < 3u);
    SSFFSUnmount(&vol);

    /* The second header copy is erased; one byte of the first, not of its generation, is weak */
    base = (uint32_t)i * SSF_FS_SECTOR_SIZE;
    memset(&_ssfFSUTMem[base + SSF_FS_HEADER_PROG_SIZE], 0xff, SSF_FS_HEADER_PROG_SIZE);
    SSFFSSimSetWeak(&_ssfFSUTSim, base + 20u, 1u);

    _SSFFSUTRemountRaw(&vol, 3);
    _SSFFSUTCheckAbsent(&vol, "gone");
    SSFFSSimGetCounters(&_ssfFSUTSim, &c0);
    if (op == 0u) _SSFFSUTWrite(&vol, "new", 50, 2, SSF_FS_OUTCOME_OK);
    else SSF_ASSERT(SSFFSRemove(&vol, "gone", NULL));
    SSFFSSimGetCounters(&_ssfFSUTSim, &c1);
    SSF_ASSERT(c1.erases > c0.erases);
    SSF_ASSERT(SSFFSSimSetWeakErased(&_ssfFSUTSim, false) == false);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "gone");
    if (op == 0u) _SSFFSUTCheckRead(&vol, "new", 50, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the sectors cut erases and cut Formats leave, with and without a key.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutLeftovers(void)
{
    uint32_t at;
    uint8_t op;
    uint8_t key;

    for (key = 0; key < (1u + SSF_FS_ENABLE_ENCRYPTION); key++)
    {
        _ssfFSUTKeyOpt = (key != 0u) ? _ssfFSUTKey : NULL;
        /* A header, the slot table, free space and the data of the first records */
        _SSFFSUTWeakErase(16u);
        _SSFFSUTWeakErase(SSF_FS_HEADER_COPY_OFFSET(1) + 16u);
        for (at = SSF_FS_HEADER_REGION + 12u; at < SSF_FS_SECTOR_SIZE; at += 397u)
        { _SSFFSUTWeakErase(at); }
        for (op = 0; op < 3u; op++)
        {
            _SSFFSUTCutFormatOld(op, SSF_FS_HEADER_SIZE - 4u, 0, false);
            _SSFFSUTCutFormatOld(op, SSF_FS_HEADER_SIZE - 4u, 0, true);
            _SSFFSUTCutFormatOld(op, SSF_FS_HEADER_SIZE - 4u, 3, false);
            /* The generation reads erased too */
            _SSFFSUTCutFormatOld(op, 16u, 0, false);
        }
        _SSFFSUTCutFormatAgain(false);
        _SSFFSUTCutFormatAgain(true);
        _SSFFSUTCutFormatTwice();
        _SSFFSUTShortBoots();
        _SSFFSUTLeftoverCost();
        _SSFFSUTCutEraseRecords(0);
        _SSFFSUTCutEraseRecords(1);
    }
    _ssfFSUTKeyOpt = NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the files of _SSFFSUTCutSlotWhole(): c0 to c5 hold their second or only version, and   */
/* the removed file and the one whose write was cut stay absent.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckSlotWhole(SSFFSVol_t *vol, uint8_t seed)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t f;

    for (f = 0; f < 6u; f++)
    {
        snprintf(name, sizeof(name), "c%u", (unsigned int)f);
        _SSFFSUTCheckRead(vol, name, 20, (uint8_t)(seed + f), SSF_FS_OUTCOME_OK);
    }
    _SSFFSUTCheckAbsent(vol, "gone");
    _SSFFSUTCheckAbsent(vol, "mid");
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a slot cut in its last bytes, from byte from on, that read erased at one Mount and */
/* programmed at a later one: later files stay clear of the space it claims, so it hides none    */
/* of them and brings no removed or older file back. mid is the size of its file.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutSlotWhole(size_t mid, uint32_t from)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t f;
    uint8_t n;
    bool moreWork;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTWrite(&vol, "c0", 20, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTWrite(&vol, "gone", 20, 2, SSF_FS_OUTCOME_OK);
    loc = _SSFFSUTEntry(&vol, "gone")->current.ext[0];
    if (mid == 0)
    {
        mid = vol.sector[loc.sector].dataBottom -
              (SSF_FS_HEADER_REGION + (3u * SSF_FS_SLOT_REGION));
    }
    _SSFFSUTWrite(&vol, "mid", mid, 3, SSF_FS_OUTCOME_OK);
    loc = _SSFFSUTEntry(&vol, "mid")->current.ext[0];
    SSF_ASSERT((loc.sector == _SSFFSUTEntry(&vol, "c0")->current.ext[0].sector) &&
               (loc.slot == 2u));
    SSFFSUnmount(&vol);
    /* The cut was in the slot's program, which comes before its data's */
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc.sector, loc.slot), SSF_FS_SLOT_SIZE,
                                       &slot));
    memset(&_ssfFSUTMem[((size_t)loc.sector * SSF_FS_SECTOR_SIZE) + slot.offset], 0xff,
           SSF_FS_ROUND_UP_PU((uint32_t)slot.length));
    SSFFSSimSetWeak(&_ssfFSUTSim, (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) - _ssfFSUTMem) +
                    from, SSF_FS_SLOT_PROG_SIZE - from);

    /* The first change voids the slot; none may use the space it claims */
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    for (f = 0; f < 6u; f++)
    {
        snprintf(name, sizeof(name), "c%u", (unsigned int)f);
        _SSFFSUTWrite(&vol, name, 20, (uint8_t)(10u + f), SSF_FS_OUTCOME_OK);
    }
    SSF_ASSERT(SSFFSRemove(&vol, "gone", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    SSF_ASSERT(vol.sector[loc.sector].dataBottom <= slot.offset);
    _SSFFSUTCheckSlotWhole(&vol, 10);

    /* It reads whole, then cut again, at each Mount from now on, with changes in between */
    for (n = 0; n < 4u; n++)
    {
        SSFFSUnmount(&vol);
        SSF_ASSERT(SSFFSSimSetWeakErased(&_ssfFSUTSim, ((n & 1u) != 0)));
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckSlotWhole(&vol, 10);
        if (n != 0) _SSFFSUTCheckRead(&vol, "new", 60, (uint8_t)(n - 1u), SSF_FS_OUTCOME_OK);
        _SSFFSUTWrite(&vol, "new", 60, n, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckSlotWhole(&vol, 10);
    }
    /* Whole again while mounted, then reclaimed */
    SSF_ASSERT(SSFFSSimSetWeakErased(&_ssfFSUTSim, false));
    do { SSF_ASSERT(SSFFSReclaim(&vol, &moreWork, &outcome)); } while (moreWork);
    _SSFFSUTCheckSlotWhole(&vol, 10);
    SSFFSUnmount(&vol);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckSlotWhole(&vol, 10);
    _SSFFSUTCheckRead(&vol, "new", 60, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a replaced version's slot that someone without the key wrote over, placed on the   */
/* slots after it with the right CRC of what lies there: it hides none of the files (AS10).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTForgedPlacement(void)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSLoc_t loc;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t *sector;
    uint8_t f;
    uint8_t n;

    _ssfFSUTKeyOpt = _ssfFSUTKey;
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTWrite(&vol, "c0", 20, 1, SSF_FS_OUTCOME_OK);
    loc = _SSFFSUTEntry(&vol, "c0")->current.ext[0];
    SSF_ASSERT(loc.slot == 0u);
    for (f = 0; f < 6u; f++)
    {
        snprintf(name, sizeof(name), "c%u", (unsigned int)f);
        _SSFFSUTWrite(&vol, name, 20, (uint8_t)(10u + f), SSF_FS_OUTCOME_OK);
        SSF_ASSERT(_SSFFSUTEntry(&vol, name)->current.ext[0].sector == loc.sector);
    }
    SSFFSUnmount(&vol);

    sector = &_ssfFSUTMem[(size_t)loc.sector * SSF_FS_SECTOR_SIZE];
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc.sector, 0), SSF_FS_SLOT_SIZE, &slot));
    /* Up to the end of the sector from where the third slot is, or the next unit */
    slot.offset = (uint16_t)(SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION));
    slot.length = (uint16_t)(SSF_FS_SECTOR_SIZE - slot.offset);
    slot.extCRC = SSFCRC32(&sector[slot.offset], slot.length, SSF_CRC32_INITIAL);
    _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(loc.sector, 0), SSF_FS_SLOT_PROG_SIZE);

    for (n = 0; n < 2u; n++)
    {
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        for (f = 0; f < 6u; f++)
        {
            snprintf(name, sizeof(name), "c%u", (unsigned int)f);
            _SSFFSUTCheckRead(&vol, name, 20, (uint8_t)(10u + f), SSF_FS_OUTCOME_OK);
        }
        if (n != 0) _SSFFSUTCheckRead(&vol, "new", 60, 7, SSF_FS_OUTCOME_OK);
        else _SSFFSUTWrite(&vol, "new", 60, 7, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = NULL;
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the data of a lost slot that matches its CRC still ends the slot area         */
/* (F4-03): file data that looks like a deletion record, where the next slot would be, does not  */
/* remove a file.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTLostSlotData(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    SSFFSLoc_t loc;
    static uint8_t data[SSF_FS_SECTOR_SIZE];
    size_t len;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
    loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
    len = vol.sector[loc.sector].dataBottom -
          (SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION));
    memset(&slot, 0, sizeof(slot));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1u;
    slot.sequence = 1000u;
    memcpy(slot.name, "a", 1);
    memset(data, 0xff, sizeof(data));
    _SSFFSSlotEncodeForTest(&slot, data, sizeof(data));
    SSF_ASSERT(SSFFSWriteFile(&vol, "mid", data, len, &outcome));
    SSF_ASSERT((_SSFFSUTEntry(&vol, "mid")->current.ext[0].sector == loc.sector) &&
               (vol.sector[loc.sector].dataBottom ==
                (SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION))));
    SSFFSUnmount(&vol);
    _SSFFSUTSlotPtr(loc.sector, 1u)[SSF_FS_SLOT_SIZE - 1u] ^= 1u;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "mid");
    _SSFFSUTCheckRead(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(vol.sector[loc.sector].slotCount == 2u);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a write whose record is whole on flash but read back wrong twice, so it gives      */
/* DEVICE (FS-46), for a new name (isRemoved false) or a removed one whose deletion record is    */
/* still needed. Its name keeps an entry: a new name does not take it, so that a later Mount     */
/* does not find more names than the index holds.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFailedWriteKept(bool isRemoved)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    uint32_t dataAt;
    uint32_t r;
    uint16_t n;
    uint8_t c;
    uint8_t hits;
    bool isFull;

    for (c = 0; c < 2u; c++)
    {
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKeyOpt = (c == 0u) ? NULL : _ssfFSUTKey;
#endif
        _SSFFSUTFresh(&vol, 5u);
        if (isRemoved)
        {
            /* The deletion record goes to another sector than the version it removes, so the    */
            /* reclaim of that one, for an index entry, releases it and keeps the failed record */
            _SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
            _SSFFSUTWrite(&vol, "g", 3500, 3, SSF_FS_OUTCOME_OK);
            _SSFFSUTWrite(&vol, "h", 1000, 4, SSF_FS_OUTCOME_OK);
            SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
            SSF_ASSERT(_SSFFSUTEntry(&vol, "a") != NULL);
        }
        SSFFSUnmount(&vol);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

        /* Where the data goes */
        _SSFFSUTRemountRaw(&vol, 5u);
        _SSFFSUTWrite(&vol, "a", 100, 2, SSF_FS_OUTCOME_OK);
        dataAt = _SSFFSUTDataAt(&vol, "a");
        SSFFSUnmount(&vol);

        hits = 0;
        for (r = 0; r < 6u; r++)
        {
            _SSFFSUTRestoreN(&vol, 5u);
            SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, dataAt + 1u, r,
                                            SSF_FS_SIM_READ_FAULT_FLIP, 0));
            SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, dataAt + 1u, r + 1u,
                                            SSF_FS_SIM_READ_FAULT_FLIP, 0));
            /* Did the wrong reads not fail the write? */
            if (SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(100, 2), 100, &outcome))
            {
                _ssfFSUTSim.isReadFaultArmed = false;
                SSFFSUnmount(&vol);
                continue;
            }
            _ssfFSUTSim.isReadFaultArmed = false;
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            _SSFFSUTCheckAbsent(&vol, "a");
            hits++;

            /* "a", checked again, is back in its entry and new names get the rest */
            isFull = _SSFFSUTFillIndex(&vol);
            /* Not looked for if the flash filled first: reclaim may then have erased its record */
            if (isFull) _SSFFSUTCheckRead(&vol, "a", 100, 2, SSF_FS_OUTCOME_OK);
            for (n = 0; isFull && (n < 2u); n++)
            {
                SSFFSStat(&vol, &stat);
                SSF_ASSERT(stat.fileCount == SSF_FS_MAX_FILES);
                _SSFFSUTRemount(&vol);
                _SSFFSUTCheckRead(&vol, "a", 100, 2, SSF_FS_OUTCOME_OK);
            }
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(hits > 0u);
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* A 2-sector volume whose app reclaim moves the live records into the reserve (D101) */
static const SSFFSUTWrite_t _ssfFSUTTwoSec[] =
{
    { "a", 600, 1 }, { "b", 600, 2 }, { "a", 600, 3 }, { "b", 600, 4 }, { "c", 400, 5 }
};


/* --------------------------------------------------------------------------------------------- */
/* Unit tests the reserve after an interrupted reclaim (D101): an app reclaim that moves the     */
/* live records into the reserve is cut (clean and torn) at every op; after remount, with no app */
/* reclaim, the first write restores an empty sector before using space and writes go on (a      */
/* 2-sector volume used to wedge here). The rewrites are a quarter size: MixB has no slack.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimCutReserve(void)
{
    SSFFSVol_t vol;
    SSFFSSimCut_t kind;
    const SSFFSUTWrite_t *w;
    uint32_t k;
    uint16_t count;
    uint8_t wn;
    uint8_t sc;
    uint8_t j;
    bool result;

    for (sc = 0; sc < 4u; sc++)
    {
        kind = (sc & 1u) ? SSF_FS_SIM_CUT_TORN : SSF_FS_SIM_CUT_CLEAN;
        w = (sc < 2u) ? _ssfFSUTTwoSec : _ssfFSUTMixB;
        wn = (sc < 2u) ? SSF_FS_UT_COUNT(_ssfFSUTTwoSec) : SSF_FS_UT_COUNT(_ssfFSUTMixB);
        count = (sc < 2u) ? 2u : 3u;
        _SSFFSUTScript(w, wn, count);
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, count);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            result = SSFFSReclaim(&vol, NULL, NULL);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            if (result) break;
            _SSFFSUTRemountRaw(&vol, count);
            _SSFFSUTScriptCheck(&vol, w, wn);

            SSF_ASSERT(_SSFFSUTWrite(&vol, "m", 100, 7, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(_SSFFSUTEmpties(&vol) >= 1u);
            for (j = 0; j < (uint8_t)(4u * wn); j++)
            {
                SSF_ASSERT(_SSFFSUTWrite(&vol, w[j % wn].name, w[j % wn].len / 4u,
                                         (uint8_t)(w[j % wn].seed + 10u + j), SSF_FS_OUTCOME_OK));
                SSF_ASSERT(_SSFFSUTEmpties(&vol) >= 1u);
            }
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckRead(&vol, "m", 100, 7, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k > 6u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs app reclaim until it has nothing more to do (bounded).                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimAll(SSFFSVol_t *vol)
{
    bool more = true;
    uint16_t n;

    for (n = 0; more && (n < 64u); n++) SSF_ASSERT(SSFFSReclaim(vol, &more, NULL));
    SSF_ASSERT(more == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut while relocating a file's two extents into the reserve (D105): Mount keeps   */
/* the source copies, so the reserve comes back and the volume keeps working.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutSplit(void)
{
    /* f0 leaves 1040 B in the first sector; rewritten, it puts a piece there and the rest in */
    /* the second, leaving that 1040 B + room; the next write's lazy reclaim gathers f0 into */
    /* the second (room left) and f2 fills the third but 32 B less. Writing f1 then relocates */
    /* f0's two extents into the reserve, since that leaves 32 B more active room. The room   */
    /* takes a 16 B file and a deletion record.                                               */
    const size_t cap = SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION;
    const size_t room = (3u * SSF_FS_SLOT_REGION) + 32u;
    const SSFFSUTWrite_t w[] =
    {
        { "f0", cap - SSF_FS_SLOT_REGION - 1040u, 1 },
        { "f0", cap - (2u * SSF_FS_SLOT_REGION) - room, 2 },
        { "f2", cap - SSF_FS_SLOT_REGION - (room - 32u), 3 }
    };
    SSFFSVol_t vol;
    SSFFSSimCut_t kind;
    uint32_t k;
    bool isDone;

    _SSFFSUTScript(w, SSF_FS_UT_COUNT(w), 3);
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, 3);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            (void)SSFFSWriteFile(&vol, "f1", _SSFFSUTPattern(1083, 4), 1083, NULL);
            isDone = _ssfFSUTSim.isCutArmed;  /* The write ended before op k */
            SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, SSF_FS_SIM_CUT_CLEAN);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            if (isDone) break;
            _SSFFSUTRemountRaw(&vol, 3);
            _SSFFSUTCheckRead(&vol, "f0", w[1].len, 2, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "f2", w[2].len, 3, SSF_FS_OUTCOME_OK);
            _SSFFSUTReclaimAll(&vol);
            SSF_ASSERT(_SSFFSUTEmpties(&vol) >= 1u);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "m", 16, 5, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(SSFFSRemove(&vol, "f0", NULL));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckAbsent(&vol, "f0");
            _SSFFSUTCheckRead(&vol, "f2", w[2].len, 3, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "m", 16, 5, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k > 6u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the bytes Mount reads on the current simulator memory (sectorCount sectors), without  */
/* the look at each empty sector that shows it is blank.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTMountBytes(uint16_t sectorCount)
{
    SSFFSSimCounters_t counters;
    SSFFSVol_t vol;
    uint32_t blank;

    SSFFSSimResetCounters(&_ssfFSUTSim);
    _SSFFSUTRemountRaw(&vol, sectorCount);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    blank = (uint32_t)_SSFFSUTEmpties(&vol) * (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION);
    SSFFSUnmount(&vol);
    SSF_ASSERT(counters.bytesRead > blank);
    return (uint32_t)counters.bytesRead - blank;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Mount's reads (D111): versions older than a file's previous one cost slot reads    */
/* only; their data is never read.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountReads(void)
{
    SSFFSVol_t vol;
    const size_t len = (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION) / 4u;
    uint32_t one;
    uint32_t many;
    uint8_t w;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, 0, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    one = _SSFFSUTMountBytes(SSF_FS_UT_SECTORS);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    for (w = 1; w < 8u; w++) SSF_ASSERT(_SSFFSUTWrite(&vol, "f", len, w, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    many = _SSFFSUTMountBytes(SSF_FS_UT_SECTORS);

    /* Seven more versions: the previous version's data once, slot scans for the rest */
    SSF_ASSERT(many > one);
    SSF_ASSERT((many - one) < ((3u * len) + (7u * 8u * SSF_FS_SLOT_REGION)));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckRead(&vol, "f", len, 7, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests direct programming (D110): an unencrypted extent's unit-aligned bulk is one        */
/* program from the caller's buffer, only the padded tail goes through the work buffer.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDirectProgram(void)
{
    SSFFSSimCounters_t counters;
    SSFFSVol_t vol;
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    size_t len;
    uint32_t want;

    _ssfFSUTKeyOpt = NULL;
    /* Lengths across several work buffers, each one extent (a 512 B sector holds 197 + slot) */
    for (len = 1; len <= SSF_MIN((3u * SSF_FS_WORK_BUF_SIZE) + 5u, 197u); len += 7u)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
        SSFFSSimResetCounters(&_ssfFSUTSim);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "d", len, (uint8_t)len, SSF_FS_OUTCOME_OK));
        SSFFSSimGetCounters(&_ssfFSUTSim, &counters);

        /* Slot, bulk if any, padded tail if any (Format wrote every header) */
        want = 1u + (((len / SSF_FS_PROGRAM_UNIT) > 0u) ? 1u : 0u) +
               (((len % SSF_FS_PROGRAM_UNIT) > 0u) ? 1u : 0u);
        SSF_ASSERT(counters.programs == want);
        SSF_ASSERT(counters.bytesProgrammed ==
                   (SSF_FS_SLOT_PROG_SIZE + SSF_FS_ROUND_UP_PU((uint32_t)len)));
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "d", len, (uint8_t)len, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a zero-length file at the top of an empty sector: its slot offset is               */
/* SSF_FS_SECTOR_SIZE, which a 65536-byte sector stores as 0 in the 16-bit field.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEmptyAtTop(void)
{
    SSFFSSlot_t slot;
    SSFFSSlot_t out;
    SSFFSVol_t vol;
    uint8_t buf[SSF_FS_SLOT_PROG_SIZE];
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;

    /* Codec: a zero-length data slot at the sector's top round-trips */
    _SSFFSUTKnownSlot(&slot);
    slot.offset = SSF_FS_SECTOR_SIZE;
    slot.length = 0;
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    memset(&out, 0x5a, sizeof(out));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&slot, &out, sizeof(slot)) == 0);

    /* A stored 0 with no data decodes as offset 65536: valid only in a 65536-byte sector */
    buf[12] = 0;
    buf[13] = 0;
    _SSFFSUTFixCRC(buf, SSF_FS_SLOT_SIZE);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out) == (SSF_FS_SECTOR_SIZE == 65536u));
    SSF_ASSERT((SSF_FS_SECTOR_SIZE != 65536u) || (out.offset == 65536ul));
    buf[14] = (uint8_t)SSF_FS_PROGRAM_UNIT;
    _SSFFSUTFixCRC(buf, SSF_FS_SLOT_SIZE);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out) == false);

    /* A tombstone still stores offset 0 */
    memset(&slot, 0, sizeof(slot));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1;
    memcpy(slot.name, "gone", 5);
    _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
    SSF_ASSERT((buf[12] == 0u) && (buf[13] == 0u));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &out) && (out.offset == 0u));

    /* Plain volume: the first file, empty, lands at the top of an empty sector; Mount keeps it */
    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "e", 0, 0, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTDataAt(&vol, "e") ==
               ((uint32_t)(_SSFFSUTEntry(&vol, "e")->current.ext[0].sector + 1u) *
                SSF_FS_SECTOR_SIZE));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "e", 0, 0, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "e", 0, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the packed RAM version: no larger than a 16-bit length layout, and the length and  */
/* extent count share one word.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVersionPack(void)
{
    SSFFSVersion_t ver;

    SSF_ASSERT(sizeof(SSFFSVersion_t) <= ((12u + (4u * SSF_FS_MAX_EXTENTS) + 7u) & ~7u));
    memset(&ver, 0, sizeof(ver));
    ver.lenCount = 0xfe123456ul;
    SSF_ASSERT((SSF_FS_VER_LENGTH(&ver) == 0x123456ul) && (SSF_FS_VER_EXT_COUNT(&ver) == 0xfeu));
    SSF_ASSERT(SSF_FS_VER_LENGTH_MAX >= (SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE));
}

/* --------------------------------------------------------------------------------------------- */
/* Writes, reads and remounts a file of SSF_FS_MAX_FILE_SIZE bytes, plain and encrypted; its     */
/* stored length may pass 65535 (64 KB sectors).                                                 */
/* --------------------------------------------------------------------------------------------- */
#if (SSF_FS_MAX_SECTORS >= SSF_FS_UT_SECTORS) && \
    ((SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE) <= \
     ((SSF_FS_UT_SECTORS - 2u) * SSF_FS_EXTENT_MAX_LEN))
#define SSF_FS_UT_MAX_FILE_FITS (1u)
static void _SSFFSUTMaxFile(void)
{
    static const uint8_t *const keys[] =
    {
        NULL,
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKey,
#endif
    };
    SSFFSVol_t vol;
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    size_t k;

    for (k = 0; k < (sizeof(keys) / sizeof(keys[0])); k++)
    {
        _ssfFSUTKeyOpt = keys[k];
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "max", SSF_FS_MAX_FILE_SIZE, 3, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, "max", SSF_FS_MAX_FILE_SIZE, 3, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckSize(&vol, "max", SSF_FS_MAX_FILE_SIZE, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "max", SSF_FS_MAX_FILE_SIZE, 3, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckSize(&vol, "max", SSF_FS_MAX_FILE_SIZE, SSF_FS_OUTCOME_OK);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "max", SSF_FS_MAX_FILE_SIZE, 3, SSF_FS_OUTCOME_UNCHANGED));
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = keyOpt;
}
#else
#define SSF_FS_UT_MAX_FILE_FITS (0u)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns the copy generation of the slot at loc (D105).                                        */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSUTGenAt(const SSFFSLoc_t *loc)
{
    uint8_t buf[SSF_FS_SLOT_PROG_SIZE];
    SSFFSSlot_t slot;

    SSF_ASSERT(SSFFSSimRead(&_ssfFSUTSim, ((uint32_t)loc->sector * SSF_FS_SECTOR_SIZE) +
                            SSF_FS_HEADER_REGION + ((uint32_t)loc->slot * SSF_FS_SLOT_REGION),
                            buf, sizeof(buf)));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &slot));
    return (uint8_t)((slot.flags & SSF_FS_SLOT_FLAG_GEN_MASK) / SSF_FS_SLOT_FLAG_GEN_ONE);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests copy generations (D105): a written record is generation 0 and each relocation adds */
/* 1 mod 4, surviving a remount.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCopyGen(void)
{
    SSFFSVol_t vol;
    SSFFSLoc_t at;
    uint8_t gen = 0;
    uint8_t moves = 0;
    uint16_t n;

    /* A cold file "g" moves whenever lazy reclaim takes its sector for the hot file's space */
    _SSFFSUTFresh(&vol, 3);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "g", 100, 1, SSF_FS_OUTCOME_OK));
    at = _SSFFSUTEntry(&vol, "g")->current.ext[0];
    SSF_ASSERT(_SSFFSUTGenAt(&at) == 0);
    for (n = 0; (moves < 6u) && (n < 2000u); n++)
    {
        SSF_ASSERT(_SSFFSUTWrite(&vol, "h", 1500, (uint8_t)n, SSF_FS_OUTCOME_OK));
        if (memcmp(&at, &_SSFFSUTEntry(&vol, "g")->current.ext[0], sizeof(at)) == 0) continue;
        at = _SSFFSUTEntry(&vol, "g")->current.ext[0];
        gen = (uint8_t)((gen + 1u) & 3u);
        SSF_ASSERT(_SSFFSUTGenAt(&at) == gen);
        moves++;
    }
    SSF_ASSERT(moves == 6u);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "g", 100, 1, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTGenAt(&_SSFFSUTEntry(&vol, "g")->current.ext[0]) == gen);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Removes in a row on a full volume (D106): when no reclaim step makes room, the     */
/* tombstone uses the reserve, and reclaim then restores it.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveRepeat(void)
{
    /* "z" (0 B) and "a" leave the first sector a slot and a minimum extent (+16) of room;  */
    /* "b" puts a minimum extent there and the rest in the second sector, leaving the       */
    /* allowance plus a slot. Removing "z" uses that allowance; then the only dead space is */
    /* z's slot, so removing "a" has room only in the reserve                               */
    const size_t cap = SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION;
    const size_t aLen = cap - (3u * SSF_FS_SLOT_REGION) - SSF_FS_MIN_EXTENT - 16u;
    const size_t bLen = SSF_FS_MIN_EXTENT + 16u + cap - (4u * SSF_FS_SLOT_REGION);
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;

    /* No room for "a" beside a minimum extent: the layout does not exist */
    if (((3u * SSF_FS_SLOT_REGION) + SSF_FS_MIN_EXTENT + 16u) >= cap) return;

    _SSFFSUTFresh(&vol, 3);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", aLen, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "z", 0, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", bLen, 3, SSF_FS_OUTCOME_OK));
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "z", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _SSFFSUTReclaimAll(&vol);
    SSF_ASSERT(_SSFFSUTEmpties(&vol) >= 1u);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "z");
    _SSFFSUTCheckAbsent(&vol, "a");
    _SSFFSUTCheckRead(&vol, "b", bLen, 3, SSF_FS_OUTCOME_OK);
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "b", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "b");
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Remove right after a cut while relocating into the reserve of a 2-sector volume  */
/* (D107): the zero-live destination is erased before the tombstone is placed.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveZeroLive(void)
{
    SSFFSVol_t vol;
    SSFFSSimCut_t kind;
    uint32_t k;
    bool result;

    _SSFFSUTScript(_ssfFSUTTwoSec, SSF_FS_UT_COUNT(_ssfFSUTTwoSec), 2);
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, 2);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            result = SSFFSReclaim(&vol, NULL, NULL);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            if (result) break;
            _SSFFSUTRemountRaw(&vol, 2);
            SSF_ASSERT(SSFFSRemove(&vol, "c", NULL));
            SSF_ASSERT(_SSFFSUTEmpties(&vol) >= 1u);
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckAbsent(&vol, "c");
            _SSFFSUTCheckRead(&vol, "a", 600, 3, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "b", 600, 4, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k > 6u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the next value of a test xorshift32 generator.                                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTRand(uint32_t *state)
{
    uint32_t x = *state;

    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every oracle file reads back and every other name is absent.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTOracleCheck(SSFFSVol_t *vol, const bool *exists, const size_t *len,
                                const uint8_t *seed)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t j;

    SSF_ASSERT(_SSFFSCheckForTest(vol));
    for (j = 0; j < 6u; j++)
    {
        _SSFFSUTName(name, 'w', j);
        if (exists[j]) _SSFFSUTCheckRead(vol, name, len[j], seed[j], SSF_FS_OUTCOME_OK);
        else _SSFFSUTCheckAbsent(vol, name);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Seeded random workload against a RAM oracle (writes, replaces, removes, Reclaim, remounts).   */
/* A write of at most maxWriteBytes must succeed; one that fails is FULL and larger than it; with*/
/* no removes (no tombstones) maxWriteBytes is exact: FULL exactly when larger (D88).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWorkload(uint16_t sectorCount, uint32_t seedValue, bool isRemove,
                             size_t maxLen, uint32_t opCount)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    bool exists[6];
    size_t len[6];
    uint8_t seed[6];
    uint32_t state = seedValue;
    uint32_t r;
    uint32_t op;
    size_t wlen;
    uint8_t wseed;
    uint8_t j;
    bool result;

    memset(exists, 0, sizeof(exists));
    memset(len, 0, sizeof(len));
    memset(seed, 0, sizeof(seed));
    _SSFFSUTFresh(&vol, sectorCount);
    for (op = 0; op < opCount; op++)
    {
        r = _SSFFSUTRand(&state);
        j = (uint8_t)(r % 6u);
        _SSFFSUTName(name, 'w', j);
        switch ((r >> 8) % 16u)
        {
        case 12:
        case 13:
            if (isRemove == false) break;
            SSF_ASSERT(SSFFSRemove(&vol, name, &outcome));
            SSF_ASSERT(outcome == (exists[j] ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_NOT_FOUND));
            exists[j] = false;
            break;
        case 14:
            SSF_ASSERT(SSFFSReclaim(&vol, NULL, NULL));
            break;
        case 15:
            _SSFFSUTRemount(&vol);
            _SSFFSUTOracleCheck(&vol, exists, len, seed);
            break;
        default:
            r = _SSFFSUTRand(&state);
            wlen = ((r & 3u) == 0) ? ((r >> 2) % (maxLen + 1u)) : ((r >> 2) % 700u);
            wseed = (uint8_t)(r >> 24);
            if ((r & 0x30u) == 0) { wlen = len[j]; wseed = seed[j]; }
            SSFFSStat(&vol, &stat);
            result = SSFFSWriteFile(&vol, name, _SSFFSUTPattern(wlen, wseed), wlen, &outcome);
            if (result)
            {
                SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) ||
                           ((outcome == SSF_FS_OUTCOME_UNCHANGED) && exists[j] &&
                            (len[j] == wlen) && (seed[j] == wseed)));
                if (isRemove == false)
                {
                    SSF_ASSERT((wlen <= stat.maxWriteBytes) ||
                               (outcome == SSF_FS_OUTCOME_UNCHANGED));
                }
                exists[j] = true;
                len[j] = wlen;
                seed[j] = wseed;
            }
            else
            {
                SSF_ASSERT((outcome == SSF_FS_OUTCOME_FULL) && (wlen > stat.maxWriteBytes));
            }
            break;
        }
        if ((op % 32u) == 0) _SSFFSUTOracleCheck(&vol, exists, len, seed);
    }
    _SSFFSUTRemount(&vol);
    _SSFFSUTOracleCheck(&vol, exists, len, seed);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps vol with SSFFSReclaim until it reports no more work (FS-M13).                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTPump(SSFFSVol_t *vol)
{
    uint32_t k;
    bool more = true;

    for (k = 0; more && (k < 1000u); k++) SSF_ASSERT(SSFFSReclaim(vol, &more, NULL));
    SSF_ASSERT(more == false);
}

#define SSF_FS_UT_READ_ONCE_SECTORS (5u)   /* Few, so the churn relocates the file */
#define SSF_FS_UT_READ_ONCE_CHURN (8u)

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one failed or wrong read in ReadFile (audit FS-31), at each read of a byte of each */
/* extent's slot, first, middle and last data in turn: the newest content with OK, then and      */
/* after its sector may have been reclaimed. Lasting damage still falls back.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReadOnce(void)
{
    static const uint8_t *const keys[] =
    {
        NULL,
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKey,
#endif
    };
    /* In one extent with and without a previous version, and in several extents */
    static const size_t lens[] = { 300u, 300u, SSF_FS_SECTOR_SIZE + 1000u };
    static const bool hasPrevious[] = { true, false, true };
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSLoc_t loc;
    SSFFSSimCounters_t counters;
    SSFFSStat_t stat;
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    uint32_t at;
    uint32_t moved = 0;
    uint32_t r;
    uint32_t i;
    size_t len;
    size_t k;
    uint8_t c;
    uint8_t x;
    uint8_t extCount;
    uint8_t point;
    uint8_t kind;

    for (k = 0; k < (sizeof(keys) / sizeof(keys[0])); k++)
    {
        _ssfFSUTKeyOpt = keys[k];
        for (c = 0; c < (sizeof(lens) / sizeof(lens[0])); c++)
        {
            extCount = 1;
            for (x = 0; x < extCount; x++)
            {
                for (point = 0; point < 4u; point++)
                {
                    for (kind = 0; kind < 2u; kind++)
                    {
                        for (r = 0; ; r++)
                        {
                            _SSFFSUTFresh(&vol, SSF_FS_UT_READ_ONCE_SECTORS);
                            if (hasPrevious[c])
                            { SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 1, SSF_FS_OUTCOME_OK)); }
                            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", lens[c], 2, SSF_FS_OUTCOME_OK));
                            extCount = SSF_FS_VER_EXT_COUNT(&_SSFFSUTEntry(&vol, "a")->current);
                            SSF_ASSERT((extCount > 1u) == (lens[c] > SSF_FS_SECTOR_SIZE));
                            loc = _SSFFSUTEntry(&vol, "a")->current.ext[x];
                            SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc.sector,
                                       loc.slot), SSF_FS_SLOT_SIZE, &slot));
                            at = (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) -
                                            _ssfFSUTMem) + 9u;
                            if (point > 0u)
                            {
                                at = ((uint32_t)loc.sector * SSF_FS_SECTOR_SIZE) + slot.offset +
                                     (((uint32_t)slot.length - 1u) * (point - 1u)) / 2u;
                            }
                            SSFFSSimResetCounters(&_ssfFSUTSim);
                            SSFFSSimReadFaultAt(&_ssfFSUTSim, at, r, (SSFFSSimReadFault_t)kind);
                            _SSFFSUTCheckRead(&vol, "a", lens[c], 2, SSF_FS_OUTCOME_OK);
                            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                            SSFFSSimReadFaultAt(&_ssfFSUTSim, at, SSF_FS_UT_NO_CUT,
                                                (SSFFSSimReadFault_t)kind);
                            if (counters.readFaults == 0) break;
                            _SSFFSUTCheckSize(&vol, "a", lens[c], SSF_FS_OUTCOME_OK);

                            for (i = 0; i < SSF_FS_UT_READ_ONCE_CHURN; i++)
                            {
                                /* The largest file that fits makes reclaim compact the volume */
                                SSFFSStat(&vol, &stat);
                                len = stat.maxWriteBytes;
                                if (i & 1u) len = SSF_MIN(len, 100u);
                                SSF_ASSERT(_SSFFSUTWrite(&vol, "z", len, (uint8_t)i,
                                                         SSF_FS_OUTCOME_OK));
                                _SSFFSUTPump(&vol);
                            }
                            if (_SSFFSUTEntry(&vol, "a")->current.ext[x].sector != loc.sector)
                            { moved++; }
                            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_READ_ONCE_SECTORS);
                            _SSFFSUTCheckRead(&vol, "a", lens[c], 2, SSF_FS_OUTCOME_OK);
                            SSFFSUnmount(&vol);
                        }
                        /* The slot or data was read at least once */
                        SSF_ASSERT(r > 0);
                        SSFFSUnmount(&vol);
                    }
                }
            }
        }

        /* Damage that stays: the previous version, with OLDER_VERSION */
        _SSFFSUTFresh(&vol, SSF_FS_UT_READ_ONCE_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 2, SSF_FS_OUTCOME_OK));
        _SSFFSUTWeakCell(_SSFFSUTDataAt(&vol, "a") + 3u);
        _SSFFSUTCheckRead(&vol, "a", 200, 1, SSF_FS_OUTCOME_OLDER_VERSION);

        /* One bad read of that previous version too is read again */
        SSFFSSimResetCounters(&_ssfFSUTSim);
        SSFFSSimReadFaultAt(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "a"), 0,
                            SSF_FS_SIM_READ_FAULT_FLIP);
        _SSFFSUTCheckRead(&vol, "a", 200, 1, SSF_FS_OUTCOME_OLDER_VERSION);
        SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
        SSF_ASSERT(counters.readFaults == 1u);
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = keyOpt;
    /* The churn did relocate the file in some cases */
    SSF_ASSERT(moved > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Formats the smallest volume with the tests' key; asserts the outcome and, unless OK, that     */
/* nothing was programmed or erased.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatMinAs(SSFFSOutcome_t expect)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    SSFFSSimCounters_t counters;

    SSFFSSimResetCounters(&_ssfFSUTSim);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_MIN_SECTORS, _ssfFSUTKeyOpt,
                           SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt),
                           &outcome) == (expect == SSF_FS_OUTCOME_OK));
    SSF_ASSERT(outcome == expect);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT((expect == SSF_FS_OUTCOME_OK) ||
               ((counters.programs == 0) && (counters.erases == 0)));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that does not answer (audit FS-29, AR20): no header read succeeding is     */
/* DEVICE at Mount and Format, with nothing written; any that does is NOT_FORMATTED if none      */
/* decodes, so a bad unit does not stop the first format.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTNoAnswer(void)
{
    static const uint8_t *const keys[] =
    {
        NULL,
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKey,
#endif
    };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    uint32_t base;
    uint16_t i;
    uint8_t c;
    size_t k;

    for (k = 0; k < (sizeof(keys) / sizeof(keys[0])); k++)
    {
        _ssfFSUTKeyOpt = keys[k];

        /* Every read fails (the device is off); once it answers, the file is there */
        _SSFFSUTFresh(&vol, SSF_FS_MIN_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        SSFFSSimCutNow(&_ssfFSUTSim, SSF_FS_SIM_CUT_CLEAN);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_MIN_SECTORS, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
        _SSFFSUTFormatMinAs(SSF_FS_OUTCOME_DEVICE);
        SSFFSSimPowerOn(&_ssfFSUTSim);
        _SSFFSUTRemountRaw(&vol, SSF_FS_MIN_SECTORS);
        _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);

        /* No header copy reads, the rest of the device does and would take an erase */
        for (i = 0; i < SSF_FS_MIN_SECTORS; i++)
        {
            for (c = 0; c < 2u; c++)
            {
                SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, ((uint32_t)i * SSF_FS_SECTOR_SIZE) +
                                                 SSF_FS_HEADER_COPY_OFFSET(c)));
            }
        }
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_MIN_SECTORS, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
        _SSFFSUTFormatMinAs(SSF_FS_OUTCOME_DEVICE);

        /* A blank device where one header copy at most reads: formatted as any blank one */
        for (c = 0; c < 2u; c++)
        {
            _SSFFSUTSimInit();
            for (i = 0; i < SSF_FS_MIN_SECTORS; i++)
            {
                base = (uint32_t)i * SSF_FS_SECTOR_SIZE;
                if ((i > 0u) || (c == 1u))
                { SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, base)); }
                if ((i > 0u) || (c == 0u))
                {
                    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim,
                                                     base + SSF_FS_HEADER_COPY_OFFSET(1)));
                }
            }
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_MIN_SECTORS, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FORMATTED);
            _SSFFSUTFormatMinAs(SSF_FS_OUTCOME_OK);
            _SSFFSUTRemountRaw(&vol, SSF_FS_MIN_SECTORS);
            SSFFSUnmount(&vol);
        }
    }
    _ssfFSUTKeyOpt = keyOpt;
}

#define SSF_FS_UT_OUTAGE_SECTORS (5u)
#define SSF_FS_UT_OUTAGE_PROBES (2u * SSF_FS_UT_OUTAGE_SECTORS)   /* Both header copies of each */
static const uint32_t _ssfFSUTOutages[] = { 1u, 2u, 4u, SSF_FS_UT_OUTAGE_PROBES,
                                            SSF_FS_UT_OUTAGE_PROBES + 1u, 40u,
                                            SSF_FS_UT_OUTAGE_LASTING };

/* --------------------------------------------------------------------------------------------- */
/* Returns true if vol's index and sector states are those of ref and its read guard is off.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTIsSameIndex(const SSFFSVol_t *vol, const SSFFSVol_t *ref)
{
    uint16_t i;

    for (i = 0; i < ref->sectorCount; i++)
    {
        if ((vol->sector[i].state != ref->sector[i].state) ||
            (vol->sector[i].dataBottom != ref->sector[i].dataBottom) ||
            (vol->sector[i].liveBytes != ref->sector[i].liveBytes) ||
            (vol->sector[i].slotCount != ref->sector[i].slotCount)) return false;
    }
    return (vol->readGuard == 0) && (vol->generation == ref->generation) &&
           (vol->nextSequence == ref->nextSequence) &&
           (vol->activeSector == ref->activeSector) &&
           (memcmp(vol->entry, ref->entry, sizeof(vol->entry)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that stops answering during Mount or ReadFile (audit FS-34), for a few     */
/* reads or for good, from each read in turn: DEVICE, or the same result as with no outage;      */
/* never a file missing or an older version, which a reclaim would make permanent. An outage no  */
/* longer than the reads that ask if the flash answers is ridden out.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTOutage(void)
{
    static const uint8_t *const keys[] =
    {
        NULL,
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKey,
#endif
    };
    static SSFFSVol_t ref;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    uint32_t count;
    uint32_t r;
    uint32_t refused;
    size_t readLen;
    size_t k;
    size_t w;
    bool isOK;

    for (k = 0; k < (sizeof(keys) / sizeof(keys[0])); k++)
    {
        _ssfFSUTKeyOpt = keys[k];

        /* Files with a previous version, over the headers and files of an older generation */
        _SSFFSUTFresh(&vol, SSF_FS_UT_OUTAGE_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 3000, 9, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 3000, 9, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 3000, 9, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_OUTAGE_SECTORS, _ssfFSUTKeyOpt,
                               SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt),
                               NULL));
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 200, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 2, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 100, 3, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "gone", 100, 4, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSRemove(&vol, "gone", NULL));
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&ref, SSF_FS_UT_OUTAGE_SECTORS);

        for (w = 0; w < (sizeof(_ssfFSUTOutages) / sizeof(_ssfFSUTOutages[0])); w++)
        {
            count = _ssfFSUTOutages[w];

            /* Mount */
            refused = 0;
            for (r = 0; ; r++)
            {
                SSFFSSimReadOutageAt(&_ssfFSUTSim, r, count);
                isOK = _SSFFSUTMount(&vol, SSF_FS_UT_OUTAGE_SECTORS, &outcome);
                SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
                SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                if (isOK)
                {
                    SSF_ASSERT(_SSFFSUTIsSameIndex(&vol, &ref));
                    SSFFSUnmount(&vol);
                    if (counters.readFaults == 0) break;
                    SSF_ASSERT(count != SSF_FS_UT_OUTAGE_LASTING);
                    continue;
                }
                SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
                refused++;
            }
            SSF_ASSERT((r > 20u) && ((refused > 0) == (count > SSF_FS_UT_OUTAGE_PROBES)));

            /* ReadFile: the index stays as it was, and the next read is good */
            refused = 0;
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
            for (r = 0; ; r++)
            {
                SSFFSSimResetCounters(&_ssfFSUTSim);
                SSFFSSimReadOutageAt(&_ssfFSUTSim, r, count);
                memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
                outcome = SSF_FS_OUTCOME_MAX;
                isOK = SSFFSReadFile(&vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                                     &outcome);
                SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
                SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                SSF_ASSERT(outcome == (isOK ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEVICE));
                if (isOK == false)
                {
                    refused++;
                    SSF_ASSERT(_SSFFSUTAllEqual(_ssfFSUTRead, 300, 0));
                }
                SSF_ASSERT(_SSFFSUTIsSameIndex(&vol, &ref));
                _SSFFSUTCheckRead(&vol, "a", 300, 2, SSF_FS_OUTCOME_OK);
                if (counters.readFaults == 0) break;
                SSF_ASSERT((count != SSF_FS_UT_OUTAGE_LASTING) || (isOK == false));
            }
            SSFFSUnmount(&vol);
            SSF_ASSERT((r > 1u) && ((refused > 0) == (count > SSF_FS_UT_OUTAGE_PROBES)));
        }
        SSFFSUnmount(&ref);
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns how many deletion records of nameStr are on flash.                                    */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTTombsOf(const char *nameStr)
{
    SSFFSSlot_t slot;
    uint16_t count = 0;
    uint16_t i;
    uint16_t k;

    for (i = 0; i < SSF_FS_UT_OUTAGE_SECTORS; i++)
    {
        for (k = 0; (SSF_FS_HEADER_REGION + ((k + 1u) * SSF_FS_SLOT_REGION)) <= SSF_FS_SECTOR_SIZE;
             k++)
        {
            if (_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_SIZE, &slot) &&
                (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) && (strcmp(slot.name, nameStr) == 0))
            { count++; }
        }
    }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes "z" until new records no longer go to sector i.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTNextSector(SSFFSVol_t *vol, uint16_t i)
{
    uint8_t g;

    for (g = 100u; vol->activeSector == i; g++)
    { SSF_ASSERT(_SSFFSUTWrite(vol, "z", SSF_FS_SECTOR_SIZE / 8u, g, SSF_FS_OUTCOME_OK)); }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a removed file stays removed (audit FS-32): the slot of a cut write reads bad */
/* until every deletion record is erased, with and without Mounts on the way, then reads whole.  */
/* The first change after the Mount failed to void it (F4-02), so reclaim has to.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVoidWeak(bool isRemount)
{
    SSFFSVol_t vol;
    SSFFSLoc_t loc;
    SSFFSSimCounters_t counters;
    uint8_t *p;
    uint32_t r;
    uint16_t g;

    /* Version 1, the weak version 2 and the deletion record lie in three sectors; the second is */
    /* kept by the two files beside the weak slot                                                */
    _SSFFSUTFresh(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 60, 1, SSF_FS_OUTCOME_OK));
    _SSFFSUTNextSector(&vol, _SSFFSUTEntry(&vol, "x")->current.ext[0].sector);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 0, 2, SSF_FS_OUTCOME_OK));
    loc = _SSFFSUTEntry(&vol, "x")->current.ext[0];
    SSF_ASSERT(_SSFFSUTWrite(&vol, "p1", SSF_FS_SECTOR_SIZE / 4u, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "p2", SSF_FS_SECTOR_SIZE / 4u, 4, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    p = _SSFFSUTSlotPtr(loc.sector, loc.slot) + 9u;
    *p ^= 0x04u;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    _SSFFSUTCheckSize(&vol, "x", 60, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTNextSector(&vol, loc.sector);
    SSF_ASSERT(SSFFSRemove(&vol, "x", NULL));
    SSF_ASSERT(_SSFFSUTTombsOf("x") > 0);
    _SSFFSUTCheckStatus(loc.sector, loc.slot, 0x00u);
    memset(_SSFFSUTSlotPtr(loc.sector, loc.slot) + SSF_FS_SLOT_PROG_SIZE, 0xff,
           SSF_FS_PROGRAM_UNIT);

    for (g = 0; _SSFFSUTTombsOf("x") > 0; g++)
    {
        SSF_ASSERT(g < 200u);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "z", SSF_FS_SECTOR_SIZE / 8u, (uint8_t)g,
                                 SSF_FS_OUTCOME_OK));
        _SSFFSUTReclaimAll(&vol);
        SSF_ASSERT(_SSFFSCheckForTest(&vol));
        if (isRemount == false) continue;
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    }
    SSFFSUnmount(&vol);

    /* The slot is still there, and now reads whole */
    SSF_ASSERT(_SSFFSUTSlotPtr(loc.sector, loc.slot)[0] != 0xffu);
    *p ^= 0x04u;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "x");
    _SSFFSUTCheckRead(&vol, "p1", SSF_FS_SECTOR_SIZE / 4u, 3, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "p2", SSF_FS_SECTOR_SIZE / 4u, 4, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* The step that erased the last deletion record, the slot not void yet, with flash that */
    /* stops answering in it                                                                 */
    for (r = 0; ; r++)
    {
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_OUTAGE_SECTORS);
        /* The first change's void comes before the outage, and fails */
        SSF_ASSERT(SSFFSRemove(&vol, "none", NULL));
        memset(_SSFFSUTSlotPtr(loc.sector, loc.slot) + SSF_FS_SLOT_PROG_SIZE, 0xff,
               SSF_FS_PROGRAM_UNIT);
        SSFFSSimResetCounters(&_ssfFSUTSim);
        SSFFSSimReadOutageAt(&_ssfFSUTSim, r, SSF_FS_UT_OUTAGE_LASTING);
        (void)SSFFSWriteFile(&vol, "z", _SSFFSUTPattern(SSF_FS_SECTOR_SIZE / 8u, (uint8_t)(g - 1u)),
                             SSF_FS_SECTOR_SIZE / 8u, NULL);
        (void)SSFFSReclaim(&vol, NULL, NULL);
        (void)SSFFSReclaim(&vol, NULL, NULL);
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
        SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
        SSFFSUnmount(&vol);
        *p ^= 0x04u;
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "x");
        SSFFSUnmount(&vol);
        if (counters.readFaults == 0) break;
    }
    SSF_ASSERT(r > 10u);

    /* A status unit with one bit cleared is not programmed again (the simulator would trap) */
    _SSFFSUTRestoreN(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    p = _SSFFSUTSlotPtr(loc.sector, loc.slot) + SSF_FS_SLOT_PROG_SIZE;
    memset(p, 0xff, SSF_FS_PROGRAM_UNIT);
    *p = 0xfeu;
    for (g = 0; g < 20u; g++)
    {
        SSF_ASSERT(_SSFFSUTWrite(&vol, "z", SSF_FS_SECTOR_SIZE / 8u, (uint8_t)(50u + g),
                                 SSF_FS_OUTCOME_OK));
        _SSFFSUTReclaimAll(&vol);
    }
    SSF_ASSERT(*p == 0xfeu);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the limit in AR05: a call cut while it voids a cut slot, leaving 2 bits of the     */
/* void, one marginal. Each later Mount reads the slot void, so no reclaim voids it again and    */
/* the deletion record is erased; the marginal bit then reads 1 and the removed file is back.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVoidCut(void)
{
    SSFFSVol_t vol;
    SSFFSLoc_t loc;
    uint8_t *p;
    uint8_t *status;
    uint16_t g;

    /* As _SSFFSUTVoidWeak: version 1, the weak version 2 and the deletion record of "x" */
    _SSFFSUTFresh(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 60, 1, SSF_FS_OUTCOME_OK));
    _SSFFSUTNextSector(&vol, _SSFFSUTEntry(&vol, "x")->current.ext[0].sector);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 0, 2, SSF_FS_OUTCOME_OK));
    loc = _SSFFSUTEntry(&vol, "x")->current.ext[0];
    SSF_ASSERT(_SSFFSUTWrite(&vol, "p1", SSF_FS_SECTOR_SIZE / 4u, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "p2", SSF_FS_SECTOR_SIZE / 4u, 4, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    p = _SSFFSUTSlotPtr(loc.sector, loc.slot) + 9u;
    *p ^= 0x04u;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    _SSFFSUTNextSector(&vol, loc.sector);
    SSF_ASSERT(SSFFSRemove(&vol, "x", NULL));
    SSFFSUnmount(&vol);

    /* The cut void: 2 bits of the slot's status unit cleared, not all as the Remove did */
    status = _SSFFSUTSlotPtr(loc.sector, loc.slot) + SSF_FS_SLOT_PROG_SIZE;
    _SSFFSUTCheckStatus(loc.sector, loc.slot, 0x00u);
    memset(status, 0xff, SSF_FS_PROGRAM_UNIT);
    status[0] = 0xfcu;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);

    /* Reclaims erase every deletion record and leave the status unit as it was */
    for (g = 0; _SSFFSUTTombsOf("x") > 0; g++)
    {
        SSF_ASSERT(g < 200u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "z", SSF_FS_SECTOR_SIZE / 8u, (uint8_t)g,
                                 SSF_FS_OUTCOME_OK));
        _SSFFSUTReclaimAll(&vol);
    }
    SSFFSUnmount(&vol);
    SSF_ASSERT(status[0] == 0xfcu);
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "x");
    SSFFSUnmount(&vol);

    /* The slot reads whole and the marginal void bit reads 1: "x" version 2 is back */
    *p ^= 0x04u;
    status[0] = 0xfeu;
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    _SSFFSUTCheckRead(&vol, "x", 0, 2, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "p1", SSF_FS_SECTOR_SIZE / 4u, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns how many slots after a deletion record of nameStr hold its second copy, whole.        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTTombPairs(const SSFFSVol_t *vol, const char *nameStr)
{
    SSFFSSlot_t a;
    SSFFSSlot_t b;
    uint16_t pairs = 0;
    uint16_t i;
    uint16_t k;

    for (i = 0; i < vol->sectorCount; i++)
    {
        for (k = 0; (k + 1u) < vol->sector[i].slotCount; k++)
        {
            if ((_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_SIZE, &a) == false) ||
                (_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, (uint16_t)(k + 1u)),
                                         SSF_FS_SLOT_SIZE, &b) == false) ||
                _SSFFSUTIsVoided(i, k) || _SSFFSUTIsVoided(i, (uint16_t)(k + 1u))) continue;
            if ((a.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) && (strcmp(a.name, nameStr) == 0) &&
                (b.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) && (strcmp(b.name, nameStr) == 0) &&
                (a.sequence == b.sequence)) pairs++;
        }
    }
    return pairs;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that reclaim writes a deletion record's missing copy again (F4-05), so one decayed */
/* bit does not bring the file back. Case 0: the copy's program is cut; 1: it fails, and the     */
/* Remove is OK; 2 and 3: the first or second copy has decayed at Mount. Flash that does not     */
/* answer stops it, and once done it reads and writes nothing more. Two good copies are not      */
/* written again, also if an outage ends within the call.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMendTomb(void)
{
    SSFFSVol_t vol;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t loc;
    uint64_t writes;
    uint32_t reads;
    uint32_t k;
    uint8_t how;
    uint8_t c;
    bool more;
    bool isOk;
    bool isFailArmed;

    for (how = 0; how < 4u; how++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 60, 1, SSF_FS_OUTCOME_OK));
        /* The look owed since the Mount is done, so case 1 needs its own */
        SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL) && (more == false));
        if (how == 0u) SSFFSSimCutAt(&_ssfFSUTSim, 1, SSF_FS_SIM_CUT_TORN);
        if (how == 1u) SSFFSSimFailKindAt(&_ssfFSUTSim, 1, SSF_FS_SIM_FAIL_CLEAN);
        SSF_ASSERT(SSFFSRemove(&vol, "x", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        loc = _SSFFSUTEntry(&vol, "x")->tomb;
        if (how != 1u)
        {
            SSFFSUnmount(&vol);
            if (how == 0u) SSFFSSimPowerOn(&_ssfFSUTSim);
            else _SSFFSUTSlotPtr(loc.sector, (uint16_t)(loc.slot + how - 2u))[9] ^= 0x01u;
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        }
        _SSFFSUTCheckAbsent(&vol, "x");

        /* Flash that does not answer: nothing is written */
        writes = _SSFFSUTWrites();
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, SSF_FS_UT_OUTAGE_LASTING);
        SSF_ASSERT((SSFFSReclaim(&vol, &more, &outcome) == false) &&
                   (outcome == SSF_FS_OUTCOME_DEVICE));
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
        SSF_ASSERT(_SSFFSUTWrites() == writes);

        /* One call writes the pair, the next has nothing to do and does not touch the flash */
        SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome));
        SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) && (more == false));
        SSF_ASSERT(_SSFFSUTWrites() != writes);
        SSFFSSimGetCounters(&_ssfFSUTSim, &before);
        SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome));
        SSF_ASSERT((outcome == SSF_FS_OUTCOME_UNCHANGED) && (more == false));
        SSFFSSimGetCounters(&_ssfFSUTSim, &after);
        SSF_ASSERT(memcmp(&before, &after, sizeof(before)) == 0);
        _SSFFSUTCheckLive(&vol);

        /* After a Mount it finds the pair whole and writes nothing */
        loc = _SSFFSUTEntry(&vol, "x")->tomb;
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT((_SSFFSUTEntry(&vol, "x")->tomb.sector == loc.sector) &&
                   (_SSFFSUTEntry(&vol, "x")->tomb.slot == loc.slot));
        writes = _SSFFSUTWrites();
        SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome));
        SSF_ASSERT((outcome == SSF_FS_OUTCOME_UNCHANGED) && (more == false));
        SSF_ASSERT(_SSFFSUTWrites() == writes);
        SSFFSUnmount(&vol);

        /* Either copy decays: "x" stays removed */
        for (c = 0; c < 2u; c++)
        {
            _SSFFSUTSlotPtr(loc.sector, (uint16_t)(loc.slot + c))[9] ^= 0x01u;
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _SSFFSUTCheckAbsent(&vol, "x");
            SSFFSUnmount(&vol);
            _SSFFSUTSlotPtr(loc.sector, (uint16_t)(loc.slot + c))[9] ^= 0x01u;
        }
    }

    /* A program of the new pair fails at each op, with one copy left (even k) or none, decayed  */
    /* while mounted (odd k): DEVICE, "x" stays removed, and later calls make the pair whole      */
    for (k = 0; ; k++)
    {
        SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 60, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSReclaim(&vol, &more, NULL) && (more == false));
        SSFFSSimFailKindAt(&_ssfFSUTSim, 1, SSF_FS_SIM_FAIL_CLEAN);
        SSF_ASSERT(SSFFSRemove(&vol, "x", NULL));
        loc = _SSFFSUTEntry(&vol, "x")->tomb;
        if ((k & 1u) != 0) _SSFFSUTSlotPtr(loc.sector, loc.slot)[9] ^= 0x01u;
        SSFFSSimFailKindAt(&_ssfFSUTSim, k / 2u, SSF_FS_SIM_FAIL_CLEAN);
        isOk = SSFFSReclaim(&vol, &more, &outcome);
        isFailArmed = _ssfFSUTSim.isFailArmed;
        SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
        /* The last op voids the copy that was left, which may fail */
        SSF_ASSERT((isOk && (outcome == SSF_FS_OUTCOME_OK) && (k >= 4u)) ||
                   ((isOk == false) && (outcome == SSF_FS_OUTCOME_DEVICE) && (k < 4u)));
        _SSFFSUTCheckAbsent(&vol, "x");
        for (c = 0; (c == 0u) || more; c++)
        { SSF_ASSERT((c < 8u) && SSFFSReclaim(&vol, &more, NULL)); }
        _SSFFSUTCheckLive(&vol);
        SSF_ASSERT(_SSFFSUTTombPairs(&vol, "x") >= 1u);
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "x");
        SSFFSUnmount(&vol);
        if (isFailArmed && ((k & 1u) == 0)) break;
    }

    for (reads = 1; reads < SSF_FS_UT_OUTAGE_SHORT; reads++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 60, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSRemove(&vol, "x", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        writes = _SSFFSUTWrites();
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, reads);
        if (SSFFSReclaim(&vol, &more, &outcome)) SSF_ASSERT(outcome == SSF_FS_OUTCOME_UNCHANGED);
        else SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
        SSF_ASSERT(_SSFFSUTWrites() == writes);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that wear levelling is dynamic only (N09): a sector filled by a file never         */
/* rewritten is never erased and the file never moves, while the other sectors' erase counts    */
/* grow with the writes of a hot file, without bound.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTNoStaticLevel(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    const SSFFSEntry_t *ent;
    SSFFSVol_t vol;
    SSFFSLoc_t cold;
    uint32_t coldErases;
    uint32_t most[2] = { 0, 0 };
    uint32_t n;
    uint16_t i;
    uint8_t half;

    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "cold", SSF_FS_UT_CAP - SSF_FS_SLOT_REGION, 1,
                             SSF_FS_OUTCOME_OK));
    ent = _SSFFSUTEntry(&vol, "cold");
    SSF_ASSERT((ent != NULL) && (SSF_FS_VER_EXT_COUNT(&ent->current) == 1u));
    cold = ent->current.ext[0];
    coldErases = vol.sector[cold.sector].eraseCount;
    for (half = 0; half < 2u; half++)
    {
        for (n = 0; n < 300u; n++)
        {
            SSF_ASSERT(_SSFFSUTWrite(&vol, "hot", 1000u, (uint8_t)(n + half), SSF_FS_OUTCOME_OK));
        }
        while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
        /* The cold sector is untouched; the others are worn */
        ent = _SSFFSUTEntry(&vol, "cold");
        SSF_ASSERT((ent->current.ext[0].sector == cold.sector) &&
                   (ent->current.ext[0].slot == cold.slot));
        SSF_ASSERT(vol.sector[cold.sector].eraseCount == coldErases);
        for (i = 0; i < SSF_FS_UT_FEW_SECTORS; i++)
        { if (vol.sector[i].eraseCount > most[half]) most[half] = vol.sector[i].eraseCount; }
    }
    /* The gap grows with the writes: no static levelling closes it */
    SSF_ASSERT(most[0] >= (coldErases + 20u));
    SSF_ASSERT(most[1] >= (most[0] + 20u));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "cold", SSF_FS_UT_CAP - SSF_FS_SLOT_REGION, 1, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests loss under several decay events (N08): one in each of two files' data loses both; */
/* one in each copy of a deletion pair brings the removed file back OK; one in each copy of    */
/* every sector header makes Mount fail with NOT_FORMATTED.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTManyDecays(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint16_t i;
    uint8_t c;

    _ssfFSUTKeyOpt = NULL;

    /* Two files' data decayed: both lost, the third file whole */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(1, "a", 1, 100);
    _SSFFSUTAddFile(1, "b", 2, 100);
    _SSFFSUTAddFile(2, "c", 3, 100);
    _SSFFSUTCorruptData(1, 0);
    _SSFFSUTCorruptData(1, 1);
    SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckAbsent(&vol, "a");
    _SSFFSUTCheckAbsent(&vol, "b");
    _SSFFSUTCheckImageFile(&vol, "c", 100u, 3u);
    SSFFSUnmount(&vol);

    /* "r" removed: both copies of its deletion pair decayed, it is back and reads OK */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(1, "r", 1, 100);
    _SSFFSUTAddFile(1, "keep", 2, 100);
    _SSFFSUTAddTomb(2, "r", 3);
    _SSFFSUTAddTomb(2, "r", 3);
    _SSFFSUTRemountRaw(&vol, 3u);
    _SSFFSUTCheckAbsent(&vol, "r");
    SSFFSUnmount(&vol);
    for (c = 0; c < 2u; c++)
    {
        SSFFSSimFlipBit(&_ssfFSUTSim, (uint32_t)(_SSFFSUTSlotPtr(2, c) - _ssfFSUTMem) + 6u, 0);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckImageFile(&vol, "r", 100u, 1u);
    _SSFFSUTCheckImageFile(&vol, "keep", 100u, 2u);
    SSFFSUnmount(&vol);

    /* Both header copies of every sector decayed: NOT_FORMATTED */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(1, "a", 1, 100);
    for (i = 0; i < 3u; i++)
    {
        for (c = 0; c < 2u; c++)
        {
            SSFFSSimFlipBit(&_ssfFSUTSim, ((uint32_t)i * SSF_FS_SECTOR_SIZE) +
                            ((uint32_t)c * SSF_FS_HEADER_PROG_SIZE) + 8u, 0);
        }
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FORMATTED);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a plain volume has no protection against forgery (N07): records an attacker   */
/* adds with valid CRCs count. A newer version replaces a file, a deletion pair removes one and */
/* a new name appears, all reading OK, with Mount OK.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCrafted(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;

    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(1, "a", 1, 100);
    _SSFFSUTAddFile(1, "b", 2, 50);
    _SSFFSUTRemountRaw(&vol, 3u);
    _SSFFSUTCheckImageFile(&vol, "a", 100u, 1u);
    _SSFFSUTCheckImageFile(&vol, "b", 50u, 2u);
    SSFFSUnmount(&vol);

    /* Forged records, each with valid CRCs, in another sector */
    _SSFFSUTAddFile(2, "a", 9, 80);
    _SSFFSUTAddTomb(2, "b", 10);
    _SSFFSUTAddTomb(2, "b", 10);
    _SSFFSUTAddFile(2, "evil", 11, 30);
    SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckImageFile(&vol, "a", 80u, 9u);
    _SSFFSUTCheckAbsent(&vol, "b");
    _SSFFSUTCheckImageFile(&vol, "evil", 30u, 11u);
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that there is no secure delete (N02), plain and encrypted: the stored bytes of a   */
/* replaced version, and of a removed file, stay on flash as stored, also after a remount.       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_WIPE_LEN (200u)
static void _SSFFSUTNoWipe(void)
{
    static uint8_t stored[2][SSF_FS_UT_WIPE_LEN + SSF_FS_TAG_SIZE];
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t at[2];
    size_t len;
    uint8_t v;
    uint8_t keyed;

    for (keyed = 0; keyed < 2u; keyed++)
    {
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKeyOpt = (keyed == 0) ? NULL : _ssfFSUTKey;
#else
        if (keyed > 0) break;
        _ssfFSUTKeyOpt = NULL;
#endif
        len = SSF_FS_UT_WIPE_LEN + ((keyed == 0) ? 0 : SSF_FS_TAG_SIZE);
        _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
        /* Version 1, then version 2; the stored bytes of each kept */
        for (v = 0; v < 2u; v++)
        {
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_WIPE_LEN, (uint8_t)(v + 1u),
                                     SSF_FS_OUTCOME_OK));
            at[v] = _SSFFSUTDataAt(&vol, "a");
            memcpy(stored[v], &_ssfFSUTMem[at[v]], len);
        }
        SSF_ASSERT(at[0] != at[1]);
        if (keyed == 0)
        { SSF_ASSERT(memcmp(stored[0], _SSFFSUTPattern(SSF_FS_UT_WIPE_LEN, 1), len) == 0); }
        /* Replaced: version 1 is still there; removed: version 2 is too */
        SSF_ASSERT(memcmp(&_ssfFSUTMem[at[0]], stored[0], len) == 0);
        SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, "a");
        for (v = 0; v < 2u; v++) SSF_ASSERT(memcmp(&_ssfFSUTMem[at[v]], stored[v], len) == 0);
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests voided slots (audit FS-32), and that flash that stops answering during a reclaim   */
/* voids no good one.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVoid(void)
{
    static const uint32_t counts[] = { 3u, 40u, SSF_FS_UT_OUTAGE_LASTING };
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSSimCounters_t counters;
    uint32_t r;
    uint32_t refused;
    size_t w;
    uint8_t g;

    /* Plain: an encrypted file always has data after its slot, so a cut slot cannot win */
    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTVoidWeak(false);
    _SSFFSUTVoidWeak(true);
    _SSFFSUTVoidCut();
    _SSFFSUTMendTomb();

    _SSFFSUTFresh(&vol, SSF_FS_UT_OUTAGE_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK));
    for (g = 0; _SSFFSUTEmpties(&vol) > 1u; g++)
    { SSF_ASSERT(_SSFFSUTWrite(&vol, "z", SSF_FS_SECTOR_SIZE / 2u, g, SSF_FS_OUTCOME_OK)); }
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    for (w = 0; w < (sizeof(counts) / sizeof(counts[0])); w++)
    {
        refused = 0;
        for (r = 0; ; r++)
        {
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_OUTAGE_SECTORS);
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSFFSSimReadOutageAt(&_ssfFSUTSim, r, counts[w]);
            if (SSFFSReclaim(&vol, NULL, NULL) == false) refused++;
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSFFSUnmount(&vol);
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_OUTAGE_SECTORS);
            _SSFFSUTCheckRead(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "z", SSF_FS_SECTOR_SIZE / 2u, (uint8_t)(g - 1u),
                              SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
            if (counters.readFaults == 0) break;
        }
        SSF_ASSERT((r > 10u) && ((counts[w] < 40u) || (refused > 0)));
    }
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts ReadFile of the FS-37 files: "a", "b" and those of c0 to c3 with a seed not 0.         */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_RC_FILES (4u)
#define SSF_FS_UT_RC_BIG (SSF_FS_SECTOR_SIZE + (SSF_FS_SECTOR_SIZE / 2u))
#define SSF_FS_UT_RC_LEN(seed) (200u + ((size_t)(seed) * 41u))
static void _SSFFSUTRetireCutCheck(SSFFSVol_t *vol, const uint8_t *seeds)
{
    char name[3] = "c0";
    uint8_t c;

    _SSFFSUTCheckRead(vol, "a", 300, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(vol, "b", 500, 2, SSF_FS_OUTCOME_OK);
    for (c = 0; c < SSF_FS_UT_RC_FILES; c++)
    {
        name[1] = (char)('0' + c);
        if (seeds[c] == 0) _SSFFSUTCheckAbsent(vol, name);
        else _SSFFSUTCheckRead(vol, name, SSF_FS_UT_RC_LEN(seeds[c]), seeds[c],
                               SSF_FS_OUTCOME_OK);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sector with obsolete unit c erased and the other one programmed,                  */
/* SSF_FS_UT_SECTORS if none.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTRetireCutSector(uint16_t sectorCount, uint8_t c)
{
    const uint8_t *base;
    uint16_t i;

    for (i = 0; i < sectorCount; i++)
    {
        base = &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE];
        if (_SSFFSUTAllEqual(&base[SSF_FS_OBSOLETE_OFFSET(1u - c)], SSF_FS_PROGRAM_UNIT, 0) &&
            _SSFFSUTAllEqual(&base[SSF_FS_OBSOLETE_OFFSET(c)], SSF_FS_PROGRAM_UNIT, 0xffu))
        { return i; }
    }
    return SSF_FS_UT_SECTORS;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a sector whose retirement was cut in obsolete unit 1 (FS-37): Mount reads the unit */
/* erased; after each later write or reclaim, a Mount that reads it programmed finds every file. */
/* The same for unit 0, cut first and still weak once unit 1 is programmed (F4-06).              */
/* Then a decayed bit in unit 0 of each sector of a 2-sector volume: nothing is lost, and the    */
/* volume takes writes without end.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRetireCut(void)
{
    SSFFSVol_t vol;
    SSFFSVol_t other;
    uint8_t seeds[SSF_FS_UT_RC_FILES];
    char name[3] = "c0";
    uint32_t r;
    uint32_t found;
    uint32_t flips;
    uint16_t v;
    uint8_t g;
    uint8_t n;
    uint8_t how;
    uint8_t weak;
    uint8_t isPumped;

    /* how 0: reclaim retires a full sector; 1: a large write's reclaim retires one with room */
    for (g = 0; g < 8u; g++)
    {
        weak = (uint8_t)(1u - (g / 4u));
        how = (uint8_t)((g / 2u) % 2u);
        isPumped = (uint8_t)(g % 2u);
        found = 0;
        flips = 0;
        _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 500, 2, SSF_FS_OUTCOME_OK));
        /* how 1: the records go to the last sector, so the sector that comes back is active */
        for (n = 0; (how == 0) ? (_SSFFSUTEmpties(&vol) > 1u) :
                                 ((vol.activeSector != (SSF_FS_UT_FEW_SECTORS - 1u)) ||
                                  (vol.sector[vol.activeSector].slotCount != 1u)); n++)
        { SSF_ASSERT(_SSFFSUTWrite(&vol, "z", SSF_FS_SECTOR_SIZE / 4u, n, SSF_FS_OUTCOME_OK)); }
        if (how == 1u)
        {
            /* Another length first, so neither rewrite is UNCHANGED */
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 301, 1, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 501, 2, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 500, 2, SSF_FS_OUTCOME_OK));
        }
        SSFFSUnmount(&vol);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

        for (r = 0; ; r++)
        {
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_FEW_SECTORS);
            SSFFSSimCutAt(&_ssfFSUTSim, r, SSF_FS_SIM_CUT_CLEAN);
            if (how == 1u)
            {
                (void)SSFFSWriteFile(&vol, "y", _SSFFSUTPattern(SSF_FS_UT_RC_BIG, 3),
                                     SSF_FS_UT_RC_BIG, NULL);
            }
            for (n = 0; (_ssfFSUTSim.isPoweredOff == false) && (n < 8u); n++)
            { (void)SSFFSReclaim(&vol, NULL, NULL); }
            SSFFSUnmount(&vol);
            if (_ssfFSUTSim.isPoweredOff == false) break;
            SSFFSSimPowerOn(&_ssfFSUTSim);
            /* Unit 0 weak: both are programmed, and unit 0 reads erased at the next Mount */
            for (v = 0; (weak == 0) && (v < SSF_FS_UT_FEW_SECTORS); v++)
            {
                if (_SSFFSUTAllEqual(&_ssfFSUTMem[((size_t)v * SSF_FS_SECTOR_SIZE) +
                                                  SSF_FS_OBSOLETE_OFFSET(0)],
                                     2u * SSF_FS_PROGRAM_UNIT, 0))
                { _SSFFSUTObsoleteUnit(v, 0, false); }
            }
            v = _SSFFSUTRetireCutSector(SSF_FS_UT_FEW_SECTORS, weak);
            if (v == SSF_FS_UT_SECTORS) continue;
            found++;
            memset(seeds, 0, sizeof(seeds));
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_FEW_SECTORS);
            SSF_ASSERT(_SSFFSCheckForTest(&vol));
            for (n = 1; n <= 40u; n++)
            {
                /* The unit reads programmed for one Mount, as a marginal bit can */
                if (_SSFFSUTRetireCutSector(SSF_FS_UT_FEW_SECTORS, weak) == v)
                {
                    _SSFFSUTObsoleteUnit(v, weak, true);
                    _SSFFSUTRemountRaw(&other, SSF_FS_UT_FEW_SECTORS);
                    _SSFFSUTRetireCutCheck(&other, seeds);
                    SSFFSUnmount(&other);
                    _SSFFSUTObsoleteUnit(v, weak, false);
                    flips++;
                }
                _SSFFSUTRetireCutCheck(&vol, seeds);
                name[1] = (char)('0' + (n % SSF_FS_UT_RC_FILES));
                SSF_ASSERT(_SSFFSUTWrite(&vol, name, SSF_FS_UT_RC_LEN(n % 9u + 1u),
                                         (uint8_t)(n % 9u + 1u), SSF_FS_OUTCOME_OK));
                seeds[n % SSF_FS_UT_RC_FILES] = (uint8_t)(n % 9u + 1u);
                if (isPumped != 0) (void)SSFFSReclaim(&vol, NULL, NULL);
            }
            _SSFFSUTRemount(&vol);
            _SSFFSUTRetireCutCheck(&vol, seeds);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT((found > 0) && (flips > (isPumped ? 0 : found)));
    }

    for (v = 0; v < 2u; v++)
    {
        _SSFFSUTFresh(&vol, 2);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        SSFFSSimFlipBit(&_ssfFSUTSim, ((uint32_t)v * SSF_FS_SECTOR_SIZE) +
                        SSF_FS_OBSOLETE_OFFSET(0), 1);
        _SSFFSUTRemountRaw(&vol, 2);
        for (n = 0; n < 40u; n++)
        {
            _SSFFSUTCheckRead(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 500, n, SSF_FS_OUTCOME_OK));
        }
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "b", 500, 39, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs SSFFSSimIsBusy on the unit test simulator until the erase in flight completes.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDeviceIdle(void)
{
    uint32_t k;

    for (k = 0; SSFFSSimIsBusy(&_ssfFSUTSim) && (k < 1000u); k++) { }
    SSF_ASSERT(SSFFSSimIsBusy(&_ssfFSUTSim) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the folded outcomes of a 4-sector workload with busy erases, pumped or not (FS-M13).  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTBusyWorkload(uint32_t busy, bool isPumped, SSFFSSimCounters_t *counters)
{
    static const char *names[3] = { "a", "bb", "ccc" };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    size_t lens[3] = { 0, 0, 0 };
    uint8_t seeds[3] = { 0, 0, 0 };
    bool exists[3] = { false, false, false };
    uint32_t fold = 0;
    uint32_t len;
    uint16_t n;
    uint8_t i;

    _SSFFSUTSimInit();
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, busy);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 4, _ssfFSUTKeyOpt, SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt),
                           SSF_FS_UT_SALT(_ssfFSUTKeyOpt), NULL));
    SSF_ASSERT(_SSFFSUTMount(&vol, 4, &outcome));
    SSFFSSimResetCounters(&_ssfFSUTSim);
    for (n = 0; n < 40u; n++)
    {
        i = (uint8_t)(n % 3u);
        len = 900u + (n * 37u);
        outcome = SSF_FS_OUTCOME_MAX;
        SSFFSSimGetCounters(&_ssfFSUTSim, &c0);
        if ((n % 7u) == 6u)
        {
            (void)SSFFSRemove(&vol, names[i], &outcome);
            if (outcome == SSF_FS_OUTCOME_OK) exists[i] = false;
        }
        else
        {
            (void)SSFFSWriteFile(&vol, names[i], _SSFFSUTPattern(len, (uint8_t)n), len, &outcome);
            if (outcome == SSF_FS_OUTCOME_OK)
            {
                exists[i] = true;
                lens[i] = len;
                seeds[i] = (uint8_t)n;
            }
        }
        SSFFSSimGetCounters(&_ssfFSUTSim, &c1);
        fold = (fold * 31u) + (uint32_t)outcome;

        /* Pumped: no wait for an erase, at most one started, programs within one sector plus */
        /* the call's own records (D114, D115)                                                 */
        if (isPumped)
        {
            SSF_ASSERT(c1.busyWaits == c0.busyWaits);
            SSF_ASSERT((c1.erases - c0.erases) <= 1u);
            SSF_ASSERT((c1.bytesProgrammed - c0.bytesProgrammed) <=
                       (SSF_FS_SECTOR_SIZE + len + SSF_FS_TAG_SIZE +
                        (SSF_FS_MAX_EXTENTS * (SSF_FS_SLOT_REGION + SSF_FS_PROGRAM_UNIT)) +
                        ((SSF_FS_MAX_EXTENTS + 1u) * SSF_FS_HEADER_REGION)));
            _SSFFSUTPump(&vol);
        }
        else if ((n % 5u) == 4u) (void)SSFFSReclaim(&vol, NULL, NULL);
        SSF_ASSERT(_SSFFSCheckForTest(&vol));
    }

    /* Every completed write and Remove holds, before and after a remount */
    SSFFSSimGetCounters(&_ssfFSUTSim, counters);
    for (n = 0; n < 2u; n++)
    {
        for (i = 0; i < 3u; i++)
        {
            if (exists[i]) _SSFFSUTCheckRead(&vol, names[i], lens[i], seeds[i], SSF_FS_OUTCOME_OK);
            else _SSFFSUTCheckAbsent(&vol, names[i]);
        }
        if (n == 0) _SSFFSUTRemount(&vol);
    }
    SSFFSUnmount(&vol);
    return fold;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests background erases (FS-M13): busy 0 and 3 agree; pumped writes never wait.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEraseBusy(void)
{
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c3;
    uint32_t fold0;
    uint32_t fold3;

    /* Not pumped: erases left running finish when a write needs the sector or finds it idle */
    fold0 = _SSFFSUTBusyWorkload(0, false, &c0);
    fold3 = _SSFFSUTBusyWorkload(3, false, &c3);
    SSF_ASSERT(fold0 == fold3);
    SSF_ASSERT((c0.erases > 4u) && (c0.busyWaits == 0) && (c0.busyPolls == 0));
    SSF_ASSERT(c3.busyPolls > 0);

    /* Pumped: no write or Remove ever waits for an erase */
    fold0 = _SSFFSUTBusyWorkload(0, true, &c0);
    fold3 = _SSFFSUTBusyWorkload(3, true, &c3);
    SSF_ASSERT(fold0 == fold3);
    SSF_ASSERT((c3.erases > 4u) && (c3.busyPolls > 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Formats a fresh simulator twice: sectors 0 and 1 empty, the rest of count need erase.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReformatted(SSFFSVol_t *vol, uint16_t count, uint32_t busy)
{
    SSFFSOutcome_t outcome;

    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, count, NULL, 0, NULL, NULL));
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, count, NULL, 0, NULL, NULL));
    SSF_ASSERT(_SSFFSUTMount(vol, count, &outcome));
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, busy);
    SSFFSSimResetCounters(&_ssfFSUTSim);
}

#if SSF_FS_UT_STD
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Reclaim whose plan rests on live bytes a decayed slot made wrong: it counts them */
/* again and does the step there is then, never UNCHANGED with moreWork true. The volume is what */
/* a cut at each op of a Remove leaves, with no empty sector.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimRecount(void)
{
    static const char *names[] = { "a", "b", "c", "d", "e", "f" };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t k;
    uint32_t recounts = 0;
    size_t size;
    uint16_t i;
    uint16_t len;
    uint8_t n;
    bool moreWork;
    bool isCut = true;

    for (len = 1; len < 8u; len++)
    {
        isCut = true;
        for (k = 0; isCut; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            for (i = 0; i < 3u; i++)
            {
                _SSFFSUTFresh(&vol, 3u);
                for (n = 0; n < 24u; n++)
                {
                    size = ((len + (n % 3u)) * SSF_FS_SECTOR_SIZE) / 32u;
                    (void)SSFFSWriteFile(&vol, names[(n * 5u) % 6u], _SSFFSUTPattern(size, n),
                                         size, NULL);
                }
                (void)SSFFSRemove(&vol, "c", NULL);
                SSFFSSimCutAt(&_ssfFSUTSim, k, SSF_FS_SIM_CUT_CLEAN);
                (void)SSFFSRemove(&vol, "d", NULL);
                isCut = _ssfFSUTSim.isPoweredOff;
                SSFFSSimDisarm(&_ssfFSUTSim);
                SSFFSUnmount(&vol);
                if (isCut) SSFFSSimPowerOn(&_ssfFSUTSim);
                _SSFFSUTRemountRaw(&vol, 3u);
                /* Is there nothing live in the sector anyway? */
                if (vol.sector[i].liveBytes != 0)
                {
                    vol.sector[i].liveBytes = 0;
                    SSF_ASSERT(SSFFSReclaim(&vol, &moreWork, &outcome));
                    SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (moreWork == false));
                    if (vol.sector[i].liveBytes != 0) recounts++;
                }
                SSFFSUnmount(&vol);
            }
        }
    }
    SSF_ASSERT(recounts > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the pump (D117), planning around a running erase (D124), idle finishing (D125).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTBackground(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t s1;
    SSFFSStat_t s2;
    SSFFSHeader_t hdr;
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    SSFFSOutcome_t outcome;
    uint8_t k;

    /* Pump: starts an erase and returns; while it runs no read or program; the poll after it */
    /* completes finishes it (header, count + 1) and starts the next one                      */
    _SSFFSUTReformatted(&vol, 4, 100);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, true);
    SSF_ASSERT((vol.sector[2].state == SSF_FS_SECTOR_ERASING) &&
               (vol.sector[3].state == SSF_FS_SECTOR_NEEDS_ERASE));
    SSF_ASSERT(_SSFFSUTGetHeader(2, &hdr) && (hdr.generation == 1u));
    SSFFSSimGetCounters(&_ssfFSUTSim, &c0);
    SSF_ASSERT((c0.erases == 1) && (c0.reads == 0) && (c0.programs == 0));
    for (k = 0; k < 3u; k++) _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, true);
    SSFFSSimGetCounters(&_ssfFSUTSim, &c1);
    SSF_ASSERT((c1.erases == 1) && (c1.reads == 0) && (c1.programs == 0) &&
               (c1.busyPolls == 4));
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    _SSFFSUTDeviceIdle();
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, true);
    SSF_ASSERT(_SSFFSUTGetHeader(2, &hdr) && (hdr.generation == 2u) && (hdr.eraseCount == 1u));
    SSF_ASSERT((vol.sector[2].state == SSF_FS_SECTOR_DATA) && (vol.sector[2].eraseCount == 1u));
    SSF_ASSERT(vol.sector[3].state == SSF_FS_SECTOR_ERASING);

    /* D124: a write that fits elsewhere does not plan into the erasing sector (its programs */
    /* still wait in the port: one device)                                                   */
    SSFFSSimGetCounters(&_ssfFSUTSim, &c0);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "s", 100, 1, SSF_FS_OUTCOME_OK));
    SSFFSSimGetCounters(&_ssfFSUTSim, &c1);
    SSF_ASSERT((c1.erases == c0.erases) && (c1.busyWaits == (c0.busyWaits + 1u)));
    SSF_ASSERT(vol.sector[3].state == SSF_FS_SECTOR_ERASING);
    SSF_ASSERT(_SSFFSUTGetHeader(3, &hdr) == false);

    /* D125: with the device idle the next write finishes it first */
    _SSFFSUTDeviceIdle();
    SSF_ASSERT(_SSFFSUTWrite(&vol, "t", 50, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(vol.sector[3].state == SSF_FS_SECTOR_DATA);
    SSF_ASSERT(_SSFFSUTGetHeader(3, &hdr) && (hdr.generation == 2u) && (hdr.eraseCount == 1u));
    _SSFFSUTPump(&vol);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "s", 100, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "t", 50, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* A write whose lazy reclaim starts an erase leaves it unfinished; only the port waits, */
    /* for the write's own programs (D115)                                                   */
    _SSFFSUTReformatted(&vol, 4, 100);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", (2u * SSF_FS_EXTENT_MAX_LEN) - 500u, 3,
                             SSF_FS_OUTCOME_OK));
    SSFFSSimGetCounters(&_ssfFSUTSim, &c1);
    SSF_ASSERT((c1.erases == 1) && (c1.busyWaits <= 1u) && (c1.busyPolls == 1u));
    SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_ERASING);

    /* ... and one that needs a sector still erasing waits for it in the port, then succeeds */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "y", SSF_FS_EXTENT_MAX_LEN - 500u, 4, SSF_FS_OUTCOME_OK));
    SSFFSSimGetCounters(&_ssfFSUTSim, &c1);
    SSF_ASSERT((c1.erases == 2) && (c1.busyWaits >= 1u));
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    _SSFFSUTPump(&vol);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "x", (2u * SSF_FS_EXTENT_MAX_LEN) - 500u, 3, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "y", SSF_FS_EXTENT_MAX_LEN - 500u, 4, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Stat counts a running erase as free space, the same as once it is finished */
    _SSFFSUTReformatted(&vol, 3, 100);
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, true);
    SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_ERASING);
    SSFFSStat(&vol, &s1);
    _SSFFSUTDeviceIdle();
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, false);
    SSFFSStat(&vol, &s2);
    SSF_ASSERT((s1.freeBytes == s2.freeBytes) && (s1.maxWriteBytes == s2.maxWriteBytes));
    SSF_ASSERT((s1.needsEraseSectors == 0) && (s2.needsEraseSectors == 0));
    SSFFSUnmount(&vol);

    /* A failed erase found at the finish: the sector is excluded, DEVICE, volume consistent */
    _SSFFSUTReformatted(&vol, 3, 100);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "k", 200, 5, SSF_FS_OUTCOME_OK));
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, true);
    _SSFFSUTDeviceIdle();
    SSFFSSimFlipBit(&_ssfFSUTSim, (2u * SSF_FS_SECTOR_SIZE) + 100u, 0);
    _SSFFSUTReclaim(&vol, false, SSF_FS_OUTCOME_DEVICE, false);
    SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_EXCLUDED);
    SSFFSStat(&vol, &s1);
    SSF_ASSERT(s1.excludedSectors == 1);
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    _SSFFSUTCheckRead(&vol, "k", 200, 5, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Unmount with an erase running: Mount waits for it in the port, and the sector, with no   */
    /* header, is erased once more                                                              */
    _SSFFSUTReformatted(&vol, 3, 100);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "k", 200, 6, SSF_FS_OUTCOME_OK));
    _SSFFSUTReclaim(&vol, true, SSF_FS_OUTCOME_OK, true);
    SSFFSUnmount(&vol);
    SSF_ASSERT(_SSFFSUTMount(&vol, 3, &outcome));
    SSF_ASSERT(vol.sector[2].state == SSF_FS_SECTOR_NEEDS_ERASE);
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    _SSFFSUTCheckRead(&vol, "k", 200, 6, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}
#endif /* SSF_FS_UT_STD */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a power cut between any two calls of a workload with erases in the background.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTBackgroundCuts(void)
{
    static const char *names[3] = { "a", "bb", "ccc" };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCut_t kind;
    size_t lens[3];
    uint8_t seeds[3];
    bool exists[3];
    uint32_t inFlight = 0;
    uint32_t cut;
    uint32_t c;
    uint32_t len;
    uint8_t i;

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (cut = 0; cut <= 40u; cut++)
        {
            memset(exists, 0, sizeof(exists));
            _SSFFSUTSimInit();
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 4, NULL, 0, NULL, NULL));
            SSF_ASSERT(_SSFFSUTMount(&vol, 4, &outcome));
            SSFFSSimSetEraseBusy(&_ssfFSUTSim, 2);

            /* Calls: a write, then one pump call, twenty times; cut before call number cut */
            for (c = 0; c < cut; c++)
            {
                i = (uint8_t)((c / 2u) % 3u);
                if ((c % 2u) == 0)
                {
                    len = 900u + (((c / 2u) % 4u) * 100u);
                    SSF_ASSERT(_SSFFSUTWrite(&vol, names[i], len, (uint8_t)c, SSF_FS_OUTCOME_OK));
                    exists[i] = true;
                    lens[i] = len;
                    seeds[i] = (uint8_t)c;
                }
                else (void)SSFFSReclaim(&vol, NULL, NULL);
            }
            if (_ssfFSUTSim.isErasing) inFlight++;
            SSFFSSimCutNow(&_ssfFSUTSim, kind);
            SSFFSUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);

            /* Every completed write holds exactly (R01) */
            SSF_ASSERT(_SSFFSUTMount(&vol, 4, &outcome));
            SSF_ASSERT(_SSFFSCheckForTest(&vol));
            for (i = 0; i < 3u; i++)
            {
                if (exists[i]) _SSFFSUTCheckRead(&vol, names[i], lens[i], seeds[i],
                                                 SSF_FS_OUTCOME_OK);
                else _SSFFSUTCheckAbsent(&vol, names[i]);
            }
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(inFlight > 6u);
}


/* --------------------------------------------------------------------------------------------- */
/* Unit tests maxWriteBytes exactness from fragmented states (D82, D88) and random workloads.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimSpace(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    uint32_t seedValue;
    uint32_t state;
    uint32_t op;
    uint32_t r;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    size_t m;
    uint16_t count;
    uint8_t checked;

    /* From fragmented states: exactly maxWriteBytes writes, one byte more is FULL; on 2 and 3  */
    /* sectors too, where the active gap is often below a minimum extent (FS-20)               */
    for (count = SSF_FS_MIN_SECTORS; count <= 4u; count++)
    {
        checked = 0;
        for (seedValue = 1; seedValue <= 40u; seedValue++)
        {
            state = seedValue * 2654435761ul;
            _SSFFSUTFresh(&vol, count);
            for (op = 0; op < (10u + (seedValue % 30u)); op++)
            {
                r = _SSFFSUTRand(&state);
                _SSFFSUTName(name, 'w', (uint8_t)(r % 5u));
                r = _SSFFSUTRand(&state);
                (void)SSFFSWriteFile(&vol, name, _SSFFSUTPattern(r % 2500u, (uint8_t)r),
                                     r % 2500u, NULL);
            }
            SSFFSUnmount(&vol);
            memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
            _SSFFSUTRestoreN(&vol, count);
            SSFFSStat(&vol, &stat);
            m = stat.maxWriteBytes;
            if (m >= SSF_FS_MAX_FILE_SIZE) { SSFFSUnmount(&vol); continue; }
            /* At 0 not even an empty file fits: only one byte is tried */
            if (m > 0) SSF_ASSERT(_SSFFSUTWrite(&vol, "m", m, 9, SSF_FS_OUTCOME_OK));
            _SSFFSUTRemount(&vol);
            if (m > 0) _SSFFSUTCheckRead(&vol, "m", m, 9, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
            _SSFFSUTRestoreN(&vol, count);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "m", m + 1u, 9, SSF_FS_OUTCOME_FULL) == false);
            SSFFSUnmount(&vol);
            checked++;
        }
        SSF_ASSERT(checked >= 20u);
    }

    _SSFFSUTWorkload(4, 0x1234567u, false, 5000, 1500);
    _SSFFSUTWorkload(4, 0x89abcdeu, true, 5000, 1500);
    _SSFFSUTWorkload(SSF_FS_UT_SECTORS, 0x5a5a5a5u, true, SSF_FS_MAX_FILE_SIZE, 1500);
    _SSFFSUTWorkload(3, 0x0f0f0f1u, true, 3000, 1500);
}

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
/* --------------------------------------------------------------------------------------------- */
/* Multi-thread test (D51, D52): two writers, a reader and a housekeeper on one volume.          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_THREADS (4u)
#define SSF_FS_UT_THREAD_ROUNDS (400u)
#define SSF_FS_UT_THREAD_FILES (3u)
#define SSF_FS_UT_THREAD_MAX_LEN (3000u)

typedef struct
{
    SSFFSVol_t *vol;
    uint32_t rand;
    uint8_t id;
    bool exists[SSF_FS_UT_THREAD_FILES];
    size_t len[SSF_FS_UT_THREAD_FILES];
    uint8_t seed[SSF_FS_UT_THREAD_FILES];
    uint8_t buf[SSF_FS_MAX_FILE_SIZE];
} SSFFSUTThread_t;

static SSFFSUTThread_t _ssfFSUTThread[SSF_FS_UT_THREADS];

/* --------------------------------------------------------------------------------------------- */
/* Sets nameStr to file j of writer id ("t" id j).                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTThreadName(char *nameStr, uint8_t id, uint8_t j)
{
    nameStr[0] = 't';
    nameStr[1] = (char)('0' + id);
    nameStr[2] = (char)('a' + j);
    nameStr[3] = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf[0..len) is the test pattern of the seed in its first byte.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTIsPattern(const uint8_t *buf, size_t len)
{
    size_t j;

    for (j = 0; j < len; j++)
    { if (buf[j] != (uint8_t)((j * 7u) + buf[0] + (j >> 8))) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writer: writes and removes its own files, keeping an oracle.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWriter(SSFFSUTThread_t *t)
{
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint32_t round;
    uint32_t r;
    size_t len;
    size_t j;
    uint8_t f;
    uint8_t seed;

    for (round = 0; round < SSF_FS_UT_THREAD_ROUNDS; round++)
    {
        r = _SSFFSUTRand(&t->rand);
        f = (uint8_t)(r % SSF_FS_UT_THREAD_FILES);
        _SSFFSUTThreadName(name, t->id, f);
        if ((r & 0x700u) == 0)
        {
            SSF_ASSERT(SSFFSRemove(t->vol, name, &outcome));
            t->exists[f] = false;
            continue;
        }
        r = _SSFFSUTRand(&t->rand);
        len = r % (SSF_FS_UT_THREAD_MAX_LEN + 1u);
        seed = (uint8_t)(r >> 24);
        for (j = 0; j < len; j++) t->buf[j] = (uint8_t)((j * 7u) + seed + (j >> 8));
        SSF_ASSERT(SSFFSWriteFile(t->vol, name, t->buf, len, &outcome));
        SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_UNCHANGED));
        t->exists[f] = true;
        t->len[f] = len;
        t->seed[f] = seed;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reader: every read of a writer's file is one whole version, or the file is absent.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReader(SSFFSUTThread_t *t)
{
    SSFFSOutcome_t outcome;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint32_t round;
    uint32_t r;
    size_t len;

    for (round = 0; round < (SSF_FS_UT_THREAD_ROUNDS * 2u); round++)
    {
        r = _SSFFSUTRand(&t->rand);
        _SSFFSUTThreadName(name, (uint8_t)(r & 1u), (uint8_t)((r >> 1) % SSF_FS_UT_THREAD_FILES));
        if (SSFFSReadFile(t->vol, name, t->buf, sizeof(t->buf), &len, &outcome))
        {
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) && (len <= SSF_FS_UT_THREAD_MAX_LEN));
            SSF_ASSERT(_SSFFSUTIsPattern(t->buf, len));
        }
        else SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
        if (SSFFSSize(t->vol, name, &len, &outcome))
        { SSF_ASSERT(len <= SSF_FS_UT_THREAD_MAX_LEN); }
        else SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Housekeeper: Reclaim, Stat and a full listing.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTHousekeeper(SSFFSUTThread_t *t)
{
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint32_t round;
    uint32_t count;

    for (round = 0; round < SSF_FS_UT_THREAD_ROUNDS; round++)
    {
        SSF_ASSERT(SSFFSReclaim(t->vol, NULL, NULL));
        SSFFSStat(t->vol, &stat);
        SSF_ASSERT(stat.fileCount <= (2u * SSF_FS_UT_THREAD_FILES));
        name[0] = 0;
        for (count = 0; SSFFSListNext(t->vol, name, sizeof(name), NULL, NULL); count++)
        { SSF_ASSERT((name[0] == 't') && (count < (2u * SSF_FS_UT_THREAD_FILES))); }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Thread entry point: runs the role of the thread record passed in arg.                         */
/* --------------------------------------------------------------------------------------------- */
#ifdef _WIN32
static DWORD WINAPI _SSFFSUTThreadMain(LPVOID arg)
#else /* _WIN32 */
static void *_SSFFSUTThreadMain(void *arg)
#endif /* _WIN32 */
{
    SSFFSUTThread_t *t = (SSFFSUTThread_t *)arg;

    SSF_REQUIRE(t != NULL);

    if (t->id < 2u) _SSFFSUTWriter(t);
    else if (t->id == 2u) _SSFFSUTReader(t);
    else _SSFFSUTHousekeeper(t);
#ifdef _WIN32
    return 0;
#else /* _WIN32 */
    return NULL;
#endif /* _WIN32 */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests concurrent calls on one volume; writers' oracles hold after join and remount.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTThreads(void)
{
    SSFFSVol_t vol;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint8_t i;
    uint8_t f;
    uint8_t pass;
#ifdef _WIN32
    HANDLE handle[SSF_FS_UT_THREADS];
#else /* _WIN32 */
    pthread_t handle[SSF_FS_UT_THREADS];
#endif /* _WIN32 */

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    for (i = 0; i < SSF_FS_UT_THREADS; i++)
    {
        memset(&_ssfFSUTThread[i], 0, sizeof(SSFFSUTThread_t));
        _ssfFSUTThread[i].vol = &vol;
        _ssfFSUTThread[i].id = i;
        _ssfFSUTThread[i].rand = 0x9e3779b9ul * (i + 1u);
#ifdef _WIN32
        handle[i] = CreateThread(NULL, 0, _SSFFSUTThreadMain, &_ssfFSUTThread[i], 0, NULL);
        SSF_ASSERT(handle[i] != NULL);
#else /* _WIN32 */
        SSF_ASSERT(pthread_create(&handle[i], NULL, _SSFFSUTThreadMain, &_ssfFSUTThread[i]) == 0);
#endif /* _WIN32 */
    }
    for (i = 0; i < SSF_FS_UT_THREADS; i++)
    {
#ifdef _WIN32
        SSF_ASSERT(WaitForSingleObject(handle[i], INFINITE) == WAIT_OBJECT_0);
        CloseHandle(handle[i]);
#else /* _WIN32 */
        SSF_ASSERT(pthread_join(handle[i], NULL) == 0);
#endif /* _WIN32 */
    }

    for (pass = 0; pass < 2u; pass++)
    {
        if (pass == 1u) _SSFFSUTRemount(&vol);
        for (i = 0; i < 2u; i++)
        {
            for (f = 0; f < SSF_FS_UT_THREAD_FILES; f++)
            {
                _SSFFSUTThreadName(name, i, f);
                if (_ssfFSUTThread[i].exists[f] == false) _SSFFSUTCheckAbsent(&vol, name);
                else
                {
                    _SSFFSUTCheckRead(&vol, name, _ssfFSUTThread[i].len[f],
                                      _ssfFSUTThread[i].seed[f], SSF_FS_OUTCOME_OK);
                }
            }
        }
    }
    SSFFSUnmount(&vol);
}
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

/* --------------------------------------------------------------------------------------------- */
/* Decay suite (D55, Q01, fs_plan section 27): a scripted volume, one flipped bit at a time; per */
/* flip Mount succeeds and writes nothing, at most one file deviates from its current contents   */
/* (to an older version, CORRUPT or not found), removed files stay removed, and the volume still */
/* takes a write (one DEVICE retry allowed, D86).                                                */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_DECAY_SECTORS (6u)
#define SSF_FS_UT_DECAY_FILES (7u)
#define SSF_FS_UT_DECAY_VERSIONS (3u)

/* Model of one file: its versions in write order (len, seed) and whether it was removed */
typedef struct
{
    const char *name;
    uint16_t len[SSF_FS_UT_DECAY_VERSIONS];
    uint8_t seed[SSF_FS_UT_DECAY_VERSIONS];
    uint8_t count;
    bool isRemoved;
} SSFFSUTDecayFile_t;

static SSFFSUTDecayFile_t _ssfFSUTDecay[SSF_FS_UT_DECAY_FILES];

static uint32_t _ssfFSUTDecayBusy;    /* Erase busy polls while the decay volume is built */

/* --------------------------------------------------------------------------------------------- */
/* Writes a new version of decay model file f and the volume; with erases busy, pumps after it.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDecayWrite(SSFFSVol_t *vol, uint8_t f, uint16_t len, uint8_t seed)
{
    SSFFSUTDecayFile_t *m = &_ssfFSUTDecay[f];

    SSF_ASSERT(m->count < SSF_FS_UT_DECAY_VERSIONS);
    SSF_ASSERT(_SSFFSUTWrite(vol, m->name, len, seed, SSF_FS_OUTCOME_OK));
    if (_ssfFSUTDecayBusy > 0) _SSFFSUTPump(vol);
    m->len[m->count] = len;
    m->seed[m->count] = seed;
    m->count++;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the decay volume (snapshot in _ssfFSUTSnap): replaced, multi-extent, empty and removed */
/* files, with a tombstone that still hides an older version.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDecayBuild(void)
{
    static const char *names[SSF_FS_UT_DECAY_FILES] = { "a", "b", "c", "d", "e", "f", "g" };
    SSFFSVol_t vol;
    uint8_t f;

    memset(_ssfFSUTDecay, 0, sizeof(_ssfFSUTDecay));
    for (f = 0; f < SSF_FS_UT_DECAY_FILES; f++) _ssfFSUTDecay[f].name = names[f];
    _SSFFSUTFresh(&vol, SSF_FS_UT_DECAY_SECTORS);
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, _ssfFSUTDecayBusy);
    _SSFFSUTDecayWrite(&vol, 0, 300, 1);
    _SSFFSUTDecayWrite(&vol, 1, 700, 2);
    _SSFFSUTDecayWrite(&vol, 2, 100, 3);
    _SSFFSUTDecayWrite(&vol, 3, 1500, 4);
    _SSFFSUTDecayWrite(&vol, 4, 40, 5);
    _SSFFSUTDecayWrite(&vol, 5, 5000, 6);
    _SSFFSUTDecayWrite(&vol, 0, 300, 11);
    _SSFFSUTDecayWrite(&vol, 1, 650, 12);
    _SSFFSUTDecayWrite(&vol, 3, 1500, 14);
    SSF_ASSERT(SSFFSRemove(&vol, "c", NULL));
    _ssfFSUTDecay[2].isRemoved = true;
    _SSFFSUTDecayWrite(&vol, 6, 0, 7);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "c")->flags & SSF_FS_ENTRY_TOMB_NEEDED);
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    SSFFSUnmount(&vol);
    _SSFFSUTDeviceIdle();
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTMem));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of model files whose read is not their current contents; asserts every    */
/* read is a version of that file, CORRUPT or not found, and a removed file is not found.        */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSUTDecayCheck(SSFFSVol_t *vol)
{
    SSFFSUTDecayFile_t *m;
    SSFFSOutcome_t outcome;
    size_t readLen;
    uint8_t deviations = 0;
    uint8_t f;
    uint8_t v;
    bool isRead;

    for (f = 0; f < SSF_FS_UT_DECAY_FILES; f++)
    {
        m = &_ssfFSUTDecay[f];
        outcome = SSF_FS_OUTCOME_MAX;
        isRead = SSFFSReadFile(vol, m->name, _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                               &outcome);
        if (m->isRemoved)
        {
            SSF_ASSERT((isRead == false) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
            continue;
        }
        v = (uint8_t)(m->count - 1u);
        if (isRead && (outcome == SSF_FS_OUTCOME_OK) && (readLen == m->len[v]) &&
            (memcmp(_ssfFSUTRead, _SSFFSUTPattern(readLen, m->seed[v]), readLen) == 0)) continue;
        deviations++;
        if (isRead == false)
        {
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_CORRUPT) ||
                       (outcome == SSF_FS_OUTCOME_NOT_FOUND));
            continue;
        }
        SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_OLDER_VERSION));
        for (v = 0; v < (uint8_t)(m->count - 1u); v++)
        {
            if ((readLen == m->len[v]) &&
                (memcmp(_ssfFSUTRead, _SSFFSUTPattern(readLen, m->seed[v]), readLen) == 0)) break;
        }
        SSF_ASSERT(v < (uint8_t)(m->count - 1u));
    }
    return deviations;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs one decay case: the snapshot with bit (bit % 8) of byte (bit / 8) inverted. Returns true */
/* if the write after it had to be made twice.                                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTDecayCase(uint32_t bit)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    bool isAgain = false;

    SSF_ASSERT((bit / 8u) < (SSF_FS_UT_DECAY_SECTORS * SSF_FS_SECTOR_SIZE));
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, SSF_FS_UT_DECAY_SECTORS * SSF_FS_SECTOR_SIZE);
    SSFFSSimFlipBit(&_ssfFSUTSim, bit / 8u, (uint8_t)(bit % 8u));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_DECAY_SECTORS);
    SSF_ASSERT(_SSFFSUTDecayCheck(&vol) <= 1u);

    /* The volume still takes a write; a program landing on the decayed bit fails verify once */
    if (SSFFSWriteFile(&vol, "zz", _SSFFSUTPattern(40, 0x77u), 40, &outcome) == false)
    {
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
        SSF_ASSERT(SSFFSWriteFile(&vol, "zz", _SSFFSUTPattern(40, 0x77u), 40, &outcome));
        isAgain = true;
    }
    _SSFFSUTCheckRead(&vol, "zz", 40, 0x77u, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTDecayCheck(&vol) <= 1u);
    SSFFSUnmount(&vol);
    return isAgain;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests decay (D55, Q01): if isRegion every bit of sector 0's header region and slot area, */
/* then randomFlips seeded flips anywhere and as many in programmed bytes; or with              */
/* SSF_FS_EXHAUSTIVE_UNIT_TEST every bit of the volume. Returns the number of cases.            */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTDecay(const uint8_t *keyOpt, bool isRegion, uint32_t randomFlips)
{
    const uint8_t tries = _ssffsTriesForTest;
    uint32_t state = 0x2545f491ul;
    uint32_t cases = 0;
    uint32_t again = 0;
    uint32_t end;
    uint32_t bit;
    uint32_t pos;
    SSFFSVol_t vol;

    _ssfFSUTKeyOpt = keyOpt;
    _SSFFSUTDecayBuild();

#if SSF_FS_EXHAUSTIVE_UNIT_TEST == 1
    (void)isRegion;
    (void)randomFlips;
    (void)state;
    (void)pos;
    (void)vol;
    (void)end;
    (void)again;
    (void)tries;
    for (bit = 0; bit < (SSF_FS_UT_DECAY_SECTORS * SSF_FS_SECTOR_SIZE * 8u); bit++)
    {
        (void)_SSFFSUTDecayCase(bit);
        cases++;
    }
#else
    /* Sector 0: header region and slot area, through the first erased slot (the same layout */
    /* with or without encryption, so isRegion is set for one of them) */
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_DECAY_SECTORS);
    SSF_ASSERT(vol.sector[0].slotCount >= 4u);
    end = SSF_FS_HEADER_REGION + (((uint32_t)vol.sector[0].slotCount + 1u) * SSF_FS_SLOT_REGION);
    SSFFSUnmount(&vol);
    for (bit = 0; isRegion && (bit < (end * 8u)); bit++)
    {
        (void)_SSFFSUTDecayCase(bit);
        cases++;
    }

    /* The data bytes the write after it programs, where a flip can make it fail once (C9-16) */
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_DECAY_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "zz", 40, 0x77u, SSF_FS_OUTCOME_OK));
    pos = _SSFFSUTDataAt(&vol, "zz");
    SSFFSUnmount(&vol);
    _ssffsTriesForTest = 1u;
    for (bit = 0; bit < (40u * 8u); bit++)
    {
        if (_SSFFSUTDecayCase((pos * 8u) + bit)) again++;
        cases++;
    }
    _ssffsTriesForTest = tries;
    SSF_ASSERT(again > 0);

    /* Seeded flips anywhere, then in programmed (not erased) bytes */
    for (bit = 0; bit < randomFlips; bit++)
    {
        (void)_SSFFSUTDecayCase(_SSFFSUTRand(&state) %
                                (SSF_FS_UT_DECAY_SECTORS * SSF_FS_SECTOR_SIZE * 8u));
        do { pos = _SSFFSUTRand(&state) % (SSF_FS_UT_DECAY_SECTORS * SSF_FS_SECTOR_SIZE); }
        while (_ssfFSUTSnap[pos] == 0xffu);
        (void)_SSFFSUTDecayCase((pos * 8u) + (_SSFFSUTRand(&state) % 8u));
        cases += 2u;
    }
#endif
    _ssfFSUTKeyOpt = NULL;
    return cases;
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Changes byte at of the len stored bytes at data, then 4 bytes at fix so that their CRC-32 is  */
/* what it was: each of those 32 bits changes the CRC by a fixed pattern, and the patterns that  */
/* add up to the change are found by elimination. Altered content then passes the record's CRC.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTChangeKeepCRC(uint8_t *data, uint32_t len, uint32_t at, uint32_t fix)
{
    const uint32_t before = SSFCRC32(data, len, SSF_CRC32_INITIAL);
    uint32_t pattern[32];
    uint32_t bits[32];
    uint32_t want;
    uint32_t swap;
    uint32_t chosen = 0;
    uint8_t b;
    uint8_t r;

    data[at] ^= 0x40u;
    want = SSFCRC32(data, len, SSF_CRC32_INITIAL);
    for (b = 0; b < 32u; b++)
    {
        data[fix + (b >> 3)] ^= (uint8_t)(1u << (b & 7u));
        pattern[b] = SSFCRC32(data, len, SSF_CRC32_INITIAL) ^ want;
        data[fix + (b >> 3)] ^= (uint8_t)(1u << (b & 7u));
        bits[b] = 1ul << b;
    }
    want ^= before;
    for (b = 0; b < 32u; b++)
    {
        for (r = b; (r < 32u) && ((pattern[r] >> b) & 1u) == 0; r++) {}
        SSF_ASSERT(r < 32u);
        swap = pattern[r]; pattern[r] = pattern[b]; pattern[b] = swap;
        swap = bits[r]; bits[r] = bits[b]; bits[b] = swap;
        for (r = 0; r < 32u; r++)
        {
            if ((r == b) || (((pattern[r] >> b) & 1u) == 0)) continue;
            pattern[r] ^= pattern[b];
            bits[r] ^= bits[b];
        }
    }
    for (b = 0; b < 32u; b++) { if ((want >> b) & 1u) chosen ^= bits[b]; }
    for (b = 0; b < 4u; b++) data[fix + b] ^= (uint8_t)(chosen >> (8u * b));
    SSF_ASSERT(SSFCRC32(data, len, SSF_CRC32_INITIAL) == before);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that reading nameStr fails with AUTH_FAIL and a zeroed buffer (D20).                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckAuthFail(SSFFSVol_t *vol, const char *nameStr, size_t len)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    size_t readLen = 0;

    memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
    SSF_ASSERT(SSFFSReadFile(vol, nameStr, _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &readLen,
                             &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_AUTH_FAIL);
    /* Past the file's length too (J5-01 of wip/fs_audit_9.txt), but not past bufSize */
    SSF_ASSERT(len <= SSF_FS_MAX_FILE_SIZE);
    SSF_ASSERT(_SSFFSUTAllEqual(_ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, 0));
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTRead[SSF_FS_MAX_FILE_SIZE],
                                sizeof(_ssfFSUTRead) - SSF_FS_MAX_FILE_SIZE, 0xa5u));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that the volume struct holds no key material (D17).                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckNoKey(const SSFFSVol_t *vol)
{
    SSF_ASSERT(_SSFFSUTAllEqual(vol->sivKey, sizeof(vol->sivKey), 0));
    SSF_ASSERT(_SSFFSUTAllEqual(vol->recKey, sizeof(vol->recKey), 0));
    SSF_ASSERT(_SSFFSUTAllEqual(vol->kcv, sizeof(vol->kcv), 0));
}


/* --------------------------------------------------------------------------------------------- */
/* Changes the salt the helpers format with; a second call restores it.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFlipSalt(void)
{
    _ssfFSUTSalt[0] ^= 0x80u;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that two volumes formatted with one key do not share keys (crypto audit USE-08):  */
/* their key check values differ, and a file's slot and data moved from one into the other     */
/* under the same name do not count there (FS-30), though they do between two volumes with the  */
/* same salt.                                                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVolumeSaltMove(bool isSameSalt);

static void _SSFFSUTVolumeSalt(void)
{
    _SSFFSUTVolumeSaltMove(true);
    _SSFFSUTVolumeSaltMove(false);
}

/* --------------------------------------------------------------------------------------------- */
/* Moves "a" from volume A into volume B (same key; the same salt if isSameSalt) and reads it.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVolumeSaltMove(bool isSameSalt)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    const size_t len = SSF_FS_UT_SMALL;
    const uint32_t hdrBytes = 2u * SSF_FS_HEADER_PROG_SIZE;   /* Both header copies */
    SSFFSVol_t vol;
    SSFFSHeader_t hdrA;
    SSFFSHeader_t hdrB;
    SSFFSOutcome_t outcome;
    uint32_t base;
    uint16_t i;

    _ssfFSUTKeyOpt = _ssfFSUTKey;

    /* Volume A: "a" with seed 1; its flash image kept */
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 1), len, &outcome));
    SSFFSUnmount(&vol);
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdrA));
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTMem));

    /* Volume B, same key, another Format: "a" with seed 2, at the same place as in A */
    if (isSameSalt == false) _SSFFSUTFlipSalt();
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 2), len, &outcome));
    SSFFSUnmount(&vol);
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdrB));
    SSF_ASSERT((memcmp(hdrA.kcv, hdrB.kcv, SSF_FS_KCV_SIZE) == 0) == isSameSalt);

    /* B's headers with A's slots and data: A's "a" counts on B only with A's salt */
    for (i = 0; i < SSF_FS_UT_FEW_SECTORS; i++)
    {
        base = (uint32_t)i * SSF_FS_SECTOR_SIZE;
        memcpy(&_ssfFSUTMem[base + hdrBytes], &_ssfFSUTSnap[base + hdrBytes],
               SSF_FS_SECTOR_SIZE - hdrBytes);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_FEW_SECTORS, &outcome));
    if (isSameSalt) _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
    else
    {
        _SSFFSUTCheckAbsent(&vol, "a");
        _SSFFSUTFlipSalt();
    }
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that whole images are genuine (AS02 limit, N04): an older image of this volume,    */
/* and an image of another volume under the same key (another salt), each mount with the key   */
/* and read OK as they were.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWholeImage(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    const size_t len = SSF_FS_UT_SMALL;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;

    _ssfFSUTKeyOpt = _ssfFSUTKey;

    /* This volume: "a" (seed 1) kept as an image; then "a" rewritten (seed 3) and "b" added */
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 1), len, &outcome));
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTMem));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 3), len, &outcome));
    SSF_ASSERT(SSFFSWriteFile(&vol, "b", _SSFFSUTPattern(len, 4), len, &outcome));
    SSFFSUnmount(&vol);
    /* The older image put back: it mounts and reads as it was */
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_FEW_SECTORS, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "b");
    SSFFSUnmount(&vol);

    /* Another volume, same key, another salt: "c" (seed 5), kept as an image */
    _SSFFSUTFlipSalt();
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "c", _SSFFSUTPattern(len, 5), len, &outcome));
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTMem));
    _SSFFSUTFlipSalt();
    /* This volume again with "a"; the other's image put in its place mounts and reads */
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 1), len, &outcome));
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_FEW_SECTORS, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", len, 5, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "a");
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases slot k of sector i and its data (an attacker's erase of one genuine record).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEraseRecord(uint16_t i, uint16_t k)
{
    SSFFSSlot_t slot;

    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_SIZE, &slot));
    if (slot.length > 0)
    {
        memset(&_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + slot.offset], 0xff,
               SSF_FS_ROUND_UP_PU((uint32_t)slot.length));
    }
    memset(_SSFFSUTSlotPtr(i, k), 0xff, SSF_FS_SLOT_REGION);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the AS10 limits on an encrypted volume: an erased genuine record is not missed (the */
/* file reads its older version OK; an erased deletion brings the file back OK), and a newer     */
/* genuine header of another volume under the same key, at its own sector index, is taken as a */
/* reformat: Mount gives OK and the files here are gone.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTForeignErase(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    const size_t len = SSF_FS_UT_SMALL;
    const SSFFSEntry_t *ent;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    SSFFSLoc_t cur;
    uint16_t i;
    uint16_t k;
    uint8_t tombs = 0;

    _ssfFSUTKeyOpt = _ssfFSUTKey;

    /* "a" twice and "b" removed; the newest "a" record and b's deletion records erased */
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 1), len, &outcome));
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 2), len, &outcome));
    SSF_ASSERT(SSFFSWriteFile(&vol, "b", _SSFFSUTPattern(len, 3), len, &outcome));
    SSF_ASSERT(SSFFSRemove(&vol, "b", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    ent = _SSFFSUTEntry(&vol, "a");
    SSF_ASSERT(ent != NULL);
    cur = ent->current.ext[0];
    _SSFFSUTCheckAbsent(&vol, "b");
    SSFFSUnmount(&vol);
    for (i = 0; i < SSF_FS_UT_FEW_SECTORS; i++)
    {
        for (k = 0; (SSF_FS_HEADER_REGION + (((uint32_t)k + 1u) * SSF_FS_SLOT_REGION)) <=
                    SSF_FS_SECTOR_SIZE; k++)
        {
            if (_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_SIZE, &slot) &&
                (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) && (strcmp(slot.name, "b") == 0))
            { _SSFFSUTEraseRecord(i, k); tombs++; }
        }
    }
    SSF_ASSERT(tombs == 2u);
    _SSFFSUTEraseRecord(cur.sector, cur.slot);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_FEW_SECTORS, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "b", len, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* This volume with "a" (generation 1), kept as an image */
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 1), len, &outcome));
    ent = _SSFFSUTEntry(&vol, "a");
    SSF_ASSERT((ent != NULL) && (vol.generation == 1u));
    i = (uint16_t)((ent->current.ext[0].sector + 1u) % SSF_FS_UT_FEW_SECTORS);
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTMem));
    /* Another volume, same key, another salt, formatted twice (generation 2) */
    _SSFFSUTFlipSalt();
    _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
    SSFFSUnmount(&vol);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_FEW_SECTORS, _ssfFSUTKeyOpt,
                           SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt),
                           NULL));
    while (SSFFSSimIsBusy(&_ssfFSUTSim)) {}
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_FEW_SECTORS);
    SSF_ASSERT(vol.generation == 2u);
    SSFFSUnmount(&vol);
    _SSFFSUTFlipSalt();
    /* Its sector i, which holds no record of "a" here, put at sector i of this volume */
    memcpy(&_ssfFSUTSnap[(size_t)i * SSF_FS_SECTOR_SIZE],
           &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE], SSF_FS_SECTOR_SIZE);
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_FEW_SECTORS, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "a");
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that an encrypted volume's figures count plaintext: Stat's free space is one tag   */
/* less than an unencrypted volume's, a file of maxWriteBytes fits, and Size and ListNext give   */
/* the length written.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEncryptSizes(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1] = "";
    size_t free0;
    size_t len;

    _ssfFSUTKeyOpt = _ssfFSUTKey;
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSFFSStat(&vol, &stat);
    /* A volume smaller than the largest file takes less */
    SSF_ASSERT(stat.encrypted && ((stat.maxWriteBytes == SSF_FS_MAX_FILE_SIZE) ||
                                  (stat.freeBytes < SSF_FS_MAX_FILE_SIZE)));
    free0 = stat.freeBytes;
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.encrypted == false) && (free0 == (stat.freeBytes - SSF_FS_TAG_SIZE)));
    SSFFSUnmount(&vol);

    /* A small volume stores a file of maxWriteBytes and not one byte more */
    _ssfFSUTKeyOpt = _ssfFSUTKey;
    _SSFFSUTFresh(&vol, SSF_FS_MIN_SECTORS);
    SSFFSStat(&vol, &stat);
    if (stat.maxWriteBytes < SSF_FS_MAX_FILE_SIZE)
    {
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", stat.maxWriteBytes + 1u, 1, SSF_FS_OUTCOME_FULL) ==
                   false);
    }
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", stat.maxWriteBytes, 1, SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckSize(&vol, "a", stat.maxWriteBytes, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, NULL) && (len == stat.maxWriteBytes));
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = NULL;
}

#if SSF_FS_UT_STD
/* --------------------------------------------------------------------------------------------- */
/* Unit tests encrypted volumes (FS-M08): round trips, sizes, R02 by tag, KEY outcomes, key     */
/* zeroization, tamper cases (D57) and the workloads and threads on an encrypted volume.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEncrypt(void)
{
    static const size_t lens[] = { 0, 1, 15, 16, 255, 256, 4000, SSF_FS_MAX_FILE_SIZE };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSHeader_t hdr;
    SSFFSHeader_t hdr0;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    SSFFSSlot_t slot2;
    uint8_t buf[SSF_FS_SLOT_PROG_SIZE];
    char name[SSF_FS_NAME_MAX_LEN + 1];
    size_t len;
    size_t readLen;
    uint64_t before;
    uint32_t at;
    uint8_t *p1;
    uint8_t *p2;
    uint16_t i;
    uint8_t k;

    _ssfFSUTKeyOpt = _ssfFSUTKey;

    /* Keyed Format: every header encrypted with the same key check value (D17, D18) */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(vol.encrypted);
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr0));
    SSF_ASSERT(hdr0.flags == SSF_FS_HEADER_FLAG_ENCRYPTED);
    SSF_ASSERT(_SSFFSUTAllEqual(hdr0.kcv, sizeof(hdr0.kcv), 0) == false);
    SSF_ASSERT(memcmp(hdr0.kcv, vol.kcv, SSF_FS_KCV_SIZE) == 0);
    SSF_ASSERT(memcmp(hdr0.kcv, _ssfFSUTKCVImage, SSF_FS_KCV_SIZE) == 0);
    for (i = 1; i < SSF_FS_UT_SECTORS; i++)
    {
        if (_SSFFSUTGetHeader(i, &hdr) == false) continue;
        SSF_ASSERT((hdr.flags == hdr0.flags) &&
                   (memcmp(hdr.kcv, hdr0.kcv, SSF_FS_KCV_SIZE) == 0));
    }

    /* Pinned record tags */
    if ((SSF_FS_PROGRAM_UNIT == 16u) && (SSF_FS_MAX_FILE_SIZE == 12288u))
    {
        SSF_ASSERT(memcmp(&_ssfFSUTMem[(2u * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_TAG_AT],
                          _ssfFSUTHeaderTag, SSF_FS_TAG_SIZE) == 0);
    }
    SSF_ASSERT(SSFFSWriteFile(&vol, "p", _SSFFSUTPattern(1, 0), 1, &outcome));
    SSF_ASSERT(SSFFSRemove(&vol, "p", &outcome));
    SSF_ASSERT(memcmp(&_SSFFSUTSlotPtr(0, 1)[SSF_FS_SLOT_TAG_AT], _ssfFSUTTombTag,
                      SSF_FS_TAG_SIZE) == 0);
    SSFFSUnmount(&vol);

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);

    /* Round trips, plaintext sizes and ciphertext on flash (D15, D19) */
    for (k = 0; k < (uint8_t)(sizeof(lens) / sizeof(lens[0])); k++)
    {
        _SSFFSUTName(name, 'e', k);
        SSF_ASSERT(SSFFSWriteFile(&vol, name, _SSFFSUTPattern(lens[k], k), lens[k], &outcome));
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, name, lens[k], k, SSF_FS_OUTCOME_OK);
        SSF_ASSERT(SSFFSSize(&vol, name, &len, &outcome) && (len == lens[k]));
        SSF_ASSERT(SSF_FS_VER_LENGTH(&_SSFFSUTEntry(&vol, name)->current) ==
                   (lens[k] + SSF_FS_TAG_SIZE));
        at = _SSFFSUTDataAt(&vol, name);
        if (k == 2u)
        {
            SSF_ASSERT(memcmp(&_ssfFSUTMem[at], _ssfFSUTE02Image, sizeof(_ssfFSUTE02Image)) == 0);
        }
        if (lens[k] >= 8u)
        {
            SSF_ASSERT(memcmp(&_ssfFSUTMem[at + SSF_FS_TAG_SIZE], _SSFFSUTPattern(lens[k], k),
                              8) != 0);
        }
    }
    name[0] = 0;
    for (k = 0; SSFFSListNext(&vol, name, sizeof(name), &len, &outcome); k++)
    { SSF_ASSERT(len == lens[name[2] - '0']); }
    SSF_ASSERT(k == (uint8_t)(sizeof(lens) / sizeof(lens[0])));
    _SSFFSUTRemount(&vol);
    for (k = 0; k < (uint8_t)(sizeof(lens) / sizeof(lens[0])); k++)
    {
        _SSFFSUTName(name, 'e', k);
        _SSFFSUTCheckRead(&vol, name, lens[k], k, SSF_FS_OUTCOME_OK);
    }

    /* Buffer one byte short: plaintext length reported, nothing read (D46) */
    readLen = 0;
    SSF_ASSERT(SSFFSReadFile(&vol, "e06", _ssfFSUTRead, 3999u, &readLen, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (readLen == 4000u));

    /* R02 by tag: same data, no flash ops; same length, other data, written */
    before = _SSFFSUTWrites();
    SSF_ASSERT(SSFFSWriteFile(&vol, "e06", _SSFFSUTPattern(4000u, 6), 4000u, &outcome));
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_UNCHANGED) && (_SSFFSUTWrites() == before));
    SSF_ASSERT(SSFFSWriteFile(&vol, "e00", _SSFFSUTPattern(0, 0), 0, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_UNCHANGED);
    SSF_ASSERT(SSFFSWriteFile(&vol, "e06", _SSFFSUTPattern(4000u, 7), 4000u, &outcome));
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) && (_SSFFSUTWrites() > before));
    _SSFFSUTCheckRead(&vol, "e06", 4000u, 7, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    _SSFFSUTCheckNoKey(&vol);

    /* KEY: no key, wrong key; key material gone after a failed Mount (D17, D39) */
    _ssfFSUTKeyOpt = NULL;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_KEY);
    _ssfFSUTKeyOpt = _ssfFSUTKey2;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_KEY);
    _SSFFSUTCheckNoKey(&vol);

    _ssfFSUTKeyOpt = _ssfFSUTKey;

    /* Plain Format over an encrypted volume, then a key on a plain volume -> KEY */
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_KEY);
    _ssfFSUTKeyOpt = NULL;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((vol.encrypted == false) && (stat.fileCount == 0));
    SSFFSUnmount(&vol);

    /* And a keyed Format over the plain volume */
    _ssfFSUTKeyOpt = _ssfFSUTKey2;
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, _ssfFSUTKey2, SSF_FS_KEY_SIZE,
                           _ssfFSUTSalt, &outcome));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) && vol.encrypted);
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = _ssfFSUTKey;

    /* Limit (AS04, N05): the encrypted flag is not authenticated without the key. Cleared in */
    /* every header with the CRCs made good, a Mount with the key gives KEY; one without it   */
    /* takes the volume as unencrypted and reads the tag and ciphertext as the file's data    */
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                           _ssfFSUTSalt, &outcome));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) && vol.encrypted);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300u, 1, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        if (_SSFFSUTGetHeader(i, &hdr) == false) continue;
        hdr.flags = 0;
        _SSFFSUTSetHeader(i, &hdr);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_KEY);
    _ssfFSUTKeyOpt = NULL;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) && (vol.encrypted == false));
    SSF_ASSERT(SSFFSReadFile(&vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen, &outcome));
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) && (readLen == (300u + SSF_FS_TAG_SIZE)));
    SSF_ASSERT(memcmp(&_ssfFSUTRead[SSF_FS_TAG_SIZE], _SSFFSUTPattern(300u, 1), 300u) != 0);
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = _ssfFSUTKey;

    /* Tamper (D57): ciphertext or its tag changed so that the CRC still fits -> AUTH_FAIL, no */
    /* fallback. Names swapped with CRCs fixed: neither record counts (FS-30)                  */
    for (k = 0; k < 3u; k++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(300u, 1), 300u, &outcome));
        SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(300u, 2), 300u, &outcome));
        SSF_ASSERT(SSFFSWriteFile(&vol, "b", _SSFFSUTPattern(300u, 3), 300u, &outcome));
        at = _SSFFSUTDataAt(&vol, "a");
        if (k < 2u)
        {
            _SSFFSUTChangeKeepCRC(&_ssfFSUTMem[at], 300u + SSF_FS_TAG_SIZE, (k == 0u) ? 100u : 3u,
                                  200u);
        }
        else
        {
            /* Swap the names of a's and b's current slots */
            p1 = _SSFFSUTSlotPtr(_SSFFSUTEntry(&vol, "a")->current.ext[0].sector,
                                 _SSFFSUTEntry(&vol, "a")->current.ext[0].slot);
            p2 = _SSFFSUTSlotPtr(_SSFFSUTEntry(&vol, "b")->current.ext[0].sector,
                                 _SSFFSUTEntry(&vol, "b")->current.ext[0].slot);
            SSF_ASSERT(_SSFFSSlotDecodeForTest(p1, SSF_FS_SLOT_SIZE, &slot));
            SSF_ASSERT(_SSFFSSlotDecodeForTest(p2, SSF_FS_SLOT_SIZE, &slot2));
            memcpy(slot.name, slot2.name, sizeof(slot.name));
            memset(slot2.name, 0, sizeof(slot2.name));
            slot2.name[0] = 'a';
            _SSFFSSlotEncodeForTest(&slot, buf, sizeof(buf));
            memcpy(p1, buf, SSF_FS_SLOT_SIZE);
            _SSFFSSlotEncodeForTest(&slot2, buf, sizeof(buf));
            memcpy(p2, buf, SSF_FS_SLOT_SIZE);
        }

        /* Seen at once by the next read, and again after Mount (D41: not at Mount) */
        if (k < 2u) _SSFFSUTCheckAuthFail(&vol, "a", 300u);
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        if (k < 2u)
        {
            _SSFFSUTCheckAuthFail(&vol, "a", 300u);
            _SSFFSUTCheckAuthFail(&vol, "a", 300u);
            _SSFFSUTCheckRead(&vol, "b", 300u, 3, SSF_FS_OUTCOME_OK);
        }
        else
        {
            _SSFFSUTCheckRead(&vol, "a", 300u, 1, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckAbsent(&vol, "b");
        }
        SSF_ASSERT((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_OLDER_VERSION) == 0);

        /* A new write replaces the forged version */
        SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(300u, 2), 300u, &outcome));
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "a", 300u, 2, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* A CRC failure (no restamp) still falls back to the previous version (D85) */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(300u, 1), 300u, &outcome));
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(300u, 2), 300u, &outcome));
    _ssfFSUTMem[_SSFFSUTDataAt(&vol, "a") + 100u] ^= 0x40u;
    _SSFFSUTCheckRead(&vol, "a", 300u, 1, SSF_FS_OUTCOME_OLDER_VERSION);
    SSFFSUnmount(&vol);

    /* Reclaim, lazy header writes and the random workloads on an encrypted volume */
    _SSFFSUTWorkload(4, 0x2468aceu, false, 5000, 800);
    _SSFFSUTWorkload(3, 0x13579bdu, true, 3000, 800);
    _SSFFSUTWorkload(SSF_FS_UT_SECTORS, 0x7777777u, true, SSF_FS_MAX_FILE_SIZE, 600);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    _SSFFSUTThreads();
#endif
    _ssfFSUTKeyOpt = NULL;
}
#endif /* SSF_FS_UT_STD */

/* --------------------------------------------------------------------------------------------- */
/* Authenticated records (FS-30): what someone who writes the flash without the key can forge    */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_AUTH_SECTORS (4u)
#define SSF_FS_UT_AUTH_NAMES (6u)
#define SSF_FS_UT_AUTH_LONG "c23456789012345"   /* Every name byte in use */

/* What every call that reports files gives for one volume; stat is compared separately */
typedef struct
{
    SSFFSOutcome_t mount;
    SSFFSOutcome_t read[SSF_FS_UT_AUTH_NAMES];
    size_t len[SSF_FS_UT_AUTH_NAMES];
    uint32_t crc[SSF_FS_UT_AUTH_NAMES];
    SSFFSOutcome_t sizeOutcome[SSF_FS_UT_AUTH_NAMES];
    size_t size[SSF_FS_UT_AUTH_NAMES];
    uint32_t list;                     /* CRC of every name and size ListNext gives */
} SSFFSUTAuthFiles_t;

/* A volume after Mount, and after a write, a remove, reclaim and a remount */
typedef struct
{
    SSFFSUTAuthFiles_t files[2];
    SSFFSStat_t stat[2];
} SSFFSUTAuthView_t;

/* --------------------------------------------------------------------------------------------- */
/* Fills filesOut and statOut, zeroed by the caller, with what the mounted volume reports.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthLook(SSFFSVol_t *vol, SSFFSUTAuthFiles_t *filesOut, SSFFSStat_t *statOut)
{
    static const char *const names[SSF_FS_UT_AUTH_NAMES] =
    { "a", "b", SSF_FS_UT_AUTH_LONG, "gone", "evil", "n" };
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    uint8_t lenBuf[4];
    size_t len;
    uint8_t f;

    filesOut->list = SSF_CRC32_INITIAL;
    memset(name, 0, sizeof(name));
    while (SSFFSListNext(vol, name, sizeof(name), &len, NULL))
    {
        SSF_PUTU32LE(lenBuf, (uint32_t)len);
        filesOut->list = SSFCRC32((const uint8_t *)name, (uint32_t)strlen(name) + 1u,
                                  filesOut->list);
        filesOut->list = SSFCRC32(lenBuf, sizeof(lenBuf), filesOut->list);
    }
    for (f = 0; f < SSF_FS_UT_AUTH_NAMES; f++)
    {
        (void)SSFFSSize(vol, names[f], &filesOut->size[f], &filesOut->sizeOutcome[f]);
        if (SSFFSReadFile(vol, names[f], _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &len,
                          &filesOut->read[f]) == false) continue;
        filesOut->len[f] = len;
        filesOut->crc[f] = SSFCRC32(_ssfFSUTRead, (uint32_t)len, SSF_CRC32_INITIAL);
    }
    SSFFSStat(vol, statOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the unit test memory, uses the volume and fills viewOut.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthRun(SSFFSUTAuthView_t *viewOut)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;

    memset(viewOut, 0, sizeof(SSFFSUTAuthView_t));
    if (_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &viewOut->files[0].mount) == false) return;
    _SSFFSUTAuthLook(&vol, &viewOut->files[0], &viewOut->stat[0]);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "n", 50, 9, SSF_FS_OUTCOME_OK));
    (void)SSFFSRemove(&vol, "a", &outcome);
    _SSFFSUTReclaimAll(&vol);
    SSFFSUnmount(&vol);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &viewOut->files[1].mount));
    _SSFFSUTAuthLook(&vol, &viewOut->files[1], &viewOut->stat[1]);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Puts the snapshot back in a fresh simulator.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthRestore(void)
{
    _SSFFSUTSimInit();
    memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the test volume, with file "b" removed last if isRemoved, in sector 0; saves it in the */
/* snapshot, returns its slot count and sets *bottomOut to its lowest data offset.               */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSUTAuthBuild(bool isRemoved, uint32_t *bottomOut)
{
    SSFFSVol_t vol;
    uint16_t slots;

    _SSFFSUTFresh(&vol, SSF_FS_UT_AUTH_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 300, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 280, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "gone", 100, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 200, 4, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(SSFFSRemove(&vol, "gone", NULL));
    SSF_ASSERT(_SSFFSUTWrite(&vol, SSF_FS_UT_AUTH_LONG, 60, 5, SSF_FS_OUTCOME_OK));
    if (isRemoved) SSF_ASSERT(SSFFSRemove(&vol, "b", NULL));
    SSF_ASSERT(vol.activeSector == 0);
    slots = vol.sector[0].slotCount;
    *bottomOut = vol.sector[0].dataBottom;
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    return slots;
}

/* --------------------------------------------------------------------------------------------- */
/* Changes byte at of the size byte record at rec with a good CRC, as a forger does, or with a   */
/* bad one if isTorn.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthChange(uint8_t *rec, size_t size, size_t at, uint8_t mask, bool isTorn)
{
    rec[at] ^= mask;
    _SSFFSUTFixCRC(rec, size);
    if (isTorn) rec[size - 1u] ^= 0x01u;
}

/* --------------------------------------------------------------------------------------------- */
/* Forges every field of every slot and header: each gives what the same record torn gives.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthFields(uint16_t slots, const SSFFSUTAuthView_t *genuine)
{
    SSFFSUTAuthView_t view[2];
    uint8_t mask;
    uint16_t i;
    uint16_t k;
    size_t at;
    uint8_t t;
    uint8_t c;

    for (k = 0; k < slots; k++)
    {
        for (at = 0; at < (SSF_FS_SLOT_SIZE - 4u); at++)
        {
            mask = (uint8_t)(1u << ((at * 3u) & 7u));
            for (t = 0; t < 2u; t++)
            {
                _SSFFSUTAuthRestore();
                _SSFFSUTAuthChange(_SSFFSUTSlotPtr(0, k), SSF_FS_SLOT_SIZE, at, mask, (t == 1u));
                _SSFFSUTAuthRun(&view[t]);
            }
            SSF_ASSERT(memcmp(&view[0], &view[1], sizeof(view[0])) == 0);
        }
    }
    /* Headers: sector 0 holds the files, sector 1 none */
    for (i = 0; i < 2u; i++)
    {
        for (at = 4u; at < (SSF_FS_HEADER_SIZE - 4u); at++)
        {
            mask = (uint8_t)(1u << ((at * 3u) & 7u));
            for (t = 0; t < 2u; t++)
            {
                _SSFFSUTAuthRestore();
                for (c = 0; c < 2u; c++)
                {
                    _SSFFSUTAuthChange(&_ssfFSUTMem[(i * SSF_FS_SECTOR_SIZE) +
                                                    SSF_FS_HEADER_COPY_OFFSET(c)],
                                       SSF_FS_HEADER_SIZE, at, mask, (t == 1u));
                }
                _SSFFSUTAuthRun(&view[t]);
            }
            /* Another format version cannot be judged: Mount fails, and nothing is erased */
            if (at == 4u) SSF_ASSERT(view[0].files[0].mount == SSF_FS_OUTCOME_MISMATCH);
            else SSF_ASSERT(memcmp(&view[0], &view[1], sizeof(view[0])) == 0);
        }
    }
    /* With one copy forged the other counts, whichever it is */
    for (c = 0; c < 2u; c++)
    {
        for (at = 4u; at < (SSF_FS_HEADER_SIZE - 4u); at++)
        {
            _SSFFSUTAuthRestore();
            _SSFFSUTAuthChange(&_ssfFSUTMem[SSF_FS_HEADER_COPY_OFFSET(c)], SSF_FS_HEADER_SIZE, at,
                               (uint8_t)(1u << ((at * 3u) & 7u)), false);
            _SSFFSUTAuthRun(&view[0]);
            SSF_ASSERT(memcmp(&view[0], genuine, sizeof(view[0])) == 0);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes slot, with no tag a key made, into slot k of sector i.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthPut(uint16_t i, uint16_t k, const SSFFSSlot_t *slot)
{
    _SSFFSSlotEncodeForTest(slot, _SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_PROG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Adds forged records after the genuine ones: no file changes, and none is added or lost.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthAdded(uint16_t slots, uint32_t bottom, const SSFFSUTAuthView_t *genuine)
{
    static const char *const names[] = { "b", "evil", "b", "evil" };
    SSFFSUTAuthView_t view;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSSlot_t slot;
    uint32_t r;
    uint8_t *data;
    uint8_t kind;
    uint8_t n;
    uint8_t fault;
    bool isTomb;

    /* Deletion records of "b" and "evil", then new versions of both, at two sequences */
    for (n = 0; n < 8u; n++)
    {
        kind = (uint8_t)(n & 3u);
        isTomb = (kind < 2u);
        _SSFFSUTAuthRestore();
        memset(&slot, 0, sizeof(slot));
        memcpy(slot.name, names[kind], strlen(names[kind]));
        slot.extCount = 1;
        slot.sequence = (n < 4u) ? 1000u : 0xfffffffffffffffeull;
        if (isTomb) slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
        else
        {
            slot.length = 64;
            slot.offset = bottom - 64u;
            data = &_ssfFSUTMem[slot.offset];
            memcpy(data, _SSFFSUTPattern(64, 77), 64);
            slot.extCRC = SSFCRC32(data, 64, SSF_CRC32_INITIAL);
            slot.fileCRC = slot.extCRC;
        }
        _SSFFSUTAuthPut(0, slots, &slot);
        if (isTomb) _SSFFSUTAuthPut(0, (uint16_t)(slots + 1u), &slot);
        _SSFFSUTAuthRun(&view);
        SSF_ASSERT(memcmp(view.files, genuine->files, sizeof(view.files)) == 0);
    }

    /* One wrong read of a forged deletion record, at each of Mount's reads, does not let it in */
    memset(&slot, 0, sizeof(slot));
    slot.name[0] = 'b';
    slot.extCount = 1;
    slot.sequence = 1000u;
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    for (fault = 0; fault < (uint8_t)SSF_FS_SIM_READ_FAULT_MAX; fault++)
    {
        for (r = 0; ; r++)
        {
            SSF_ASSERT(r < SSF_FS_UT_MAX_OPS);
            _SSFFSUTAuthRestore();
            _SSFFSUTAuthPut(0, slots, &slot);
            SSFFSSimReadFaultAt(&_ssfFSUTSim,
                                (uint32_t)(_SSFFSUTSlotPtr(0, slots) - _ssfFSUTMem) + 9u, r,
                                (SSFFSSimReadFault_t)fault);
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &outcome));
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            _SSFFSUTCheckRead(&vol, "b", 200, 4, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
            /* Did the fault come after Mount's last read? */
            if (counters.readFaults == 0) break;
        }
        SSF_ASSERT(r > 2u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Moves genuine deletion records of "b": only in their own place and volume do they count.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthMoved(const SSFFSUTAuthView_t *genuine)
{
    uint8_t tomb[2u * SSF_FS_SLOT_REGION];
    uint8_t foreign[2u * SSF_FS_SLOT_REGION];
    SSFFSUTAuthView_t view;
    SSFFSVol_t vol;
    uint32_t bottom;
    uint16_t slots;

    /* The same records made on a volume with another salt, then on this one */
    _ssfFSUTSalt[0] ^= 0xffu;
    slots = (uint16_t)(_SSFFSUTAuthBuild(true, &bottom) - 2u);
    memcpy(foreign, _SSFFSUTSlotPtr(0, slots), sizeof(foreign));
    _ssfFSUTSalt[0] ^= 0xffu;
    SSF_ASSERT((_SSFFSUTAuthBuild(true, &bottom) - 2u) == slots);
    memcpy(tomb, _SSFFSUTSlotPtr(0, slots), sizeof(tomb));
    SSF_ASSERT(_SSFFSUTAuthBuild(false, &bottom) == slots);

    /* Control: put back where they were they count (N04), so the moves below would show */
    memcpy(_SSFFSUTSlotPtr(0, slots), tomb, sizeof(tomb));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_AUTH_SECTORS);
    _SSFFSUTCheckAbsent(&vol, "b");
    SSFFSUnmount(&vol);

    /* Another volume's, in the same place */
    _SSFFSUTAuthRestore();
    memcpy(_SSFFSUTSlotPtr(0, slots), foreign, sizeof(foreign));
    _SSFFSUTAuthRun(&view);
    SSF_ASSERT(memcmp(view.files, genuine->files, sizeof(view.files)) == 0);
    /* One slot on */
    _SSFFSUTAuthRestore();
    memcpy(_SSFFSUTSlotPtr(0, (uint16_t)(slots + 1u)), tomb, sizeof(tomb));
    _SSFFSUTAuthRun(&view);
    SSF_ASSERT(memcmp(view.files, genuine->files, sizeof(view.files)) == 0);
    /* The same slots of another sector, after slots that are lost */
    _SSFFSUTAuthRestore();
    memset(_SSFFSUTSlotPtr(1, 0), 0, (size_t)slots * SSF_FS_SLOT_REGION);
    memcpy(_SSFFSUTSlotPtr(1, slots), tomb, sizeof(tomb));
    _SSFFSUTAuthRun(&view);
    SSF_ASSERT(memcmp(view.files, genuine->files, sizeof(view.files)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Headers of other keys, places and generations (plan rules H1 to H6).                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuthHeaders(const SSFFSUTAuthView_t *genuine)
{
    SSFFSUTAuthView_t view;
    SSFFSVol_t vol;
    SSFFSHeader_t hdr;
    SSFFSOutcome_t outcome;
    uint32_t op;
    uint16_t i;
    uint16_t k;
    bool isDiffer = false;
    bool isMore;

    /* A forged newer header with this key's check value is passed over */
    _SSFFSUTAuthRestore();
    SSF_ASSERT(_SSFFSUTGetHeader(3, &hdr));
    hdr.generation = 0xfffffffful;
    _SSFFSUTSetHeader(3, &hdr);
    _SSFFSUTAuthRun(&view);
    SSF_ASSERT(memcmp(view.files, genuine->files, sizeof(view.files)) == 0);

    /* A newer one of another key, or of an unencrypted volume, may be a newer volume: KEY */
    for (i = 0; i < 2u; i++)
    {
        _SSFFSUTAuthRestore();
        SSF_ASSERT(_SSFFSUTGetHeader(3, &hdr));
        hdr.generation++;
        if (i == 0) hdr.kcv[0] ^= 1u;
        else hdr.flags = 0;
        _SSFFSUTSetHeader(3, &hdr);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_KEY);
    }

    /* A genuine header copied to another sector is none there */
    _SSFFSUTAuthRestore();
    memcpy(&_ssfFSUTMem[3u * SSF_FS_SECTOR_SIZE], _ssfFSUTMem, 2u * SSF_FS_HEADER_PROG_SIZE);
    _SSFFSUTAuthRun(&view);
    SSF_ASSERT(memcmp(view.files, genuine->files, sizeof(view.files)) == 0);

    /* Every header in another sector's place: the port is off by a sector, not a lost volume */
    _SSFFSUTAuthRestore();
    for (i = 0; i < SSF_FS_UT_AUTH_SECTORS; i++)
    {
        memcpy(&_ssfFSUTMem[i * SSF_FS_SECTOR_SIZE],
               &_ssfFSUTSnap[((i + 1u) % SSF_FS_UT_AUTH_SECTORS) * SSF_FS_SECTOR_SIZE],
               SSF_FS_SECTOR_SIZE);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);

    /* After a Format with another salt, the old volume's headers still give their erase counts */
    _SSFFSUTAuthRestore();
    for (i = 0; i < 3u; i++)
    {
        _ssfFSUTSalt[0] ^= 0xffu;
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_AUTH_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                               _ssfFSUTSalt, NULL));
    }
    _ssfFSUTSalt[0] ^= 0xffu;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &outcome));
    for (i = 0; i < SSF_FS_UT_AUTH_SECTORS; i++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
        SSF_ASSERT(vol.sector[i].eraseCount == hdr.eraseCount);
        isDiffer = isDiffer || (hdr.eraseCount != vol.sector[0].eraseCount);
    }
    SSF_ASSERT(isDiffer);
    SSFFSUnmount(&vol);

    /* A volume of another sector count under the same key is newer than what is left of this one */
    _SSFFSUTAuthRestore();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_AUTH_SECTORS - 1u, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                           _ssfFSUTSalt, NULL));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);

    /* Only sector 0 has a header, one copy forged and the other not read once: it is read again */
    for (i = 0; i < 2u; i++)
    {
        _SSFFSUTAuthRestore();
        for (k = 1; k < SSF_FS_UT_AUTH_SECTORS; k++)
        { memset(&_ssfFSUTMem[k * SSF_FS_SECTOR_SIZE], 0, SSF_FS_HEADER_REGION); }
        _SSFFSUTAuthChange(&_ssfFSUTMem[SSF_FS_HEADER_COPY_OFFSET(i)], SSF_FS_HEADER_SIZE, 20u,
                           1u, false);
        SSFFSSimReadFaultAt(&_ssfFSUTSim, SSF_FS_HEADER_COPY_OFFSET(1u - i) + 8u, 0,
                            SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSUTAuthRun(&view);
        SSF_ASSERT(memcmp(view.files, genuine->files, sizeof(view.files)) == 0);
    }

    /* A forged header does not pass for the last one before the last is erased (FS-7): a cut */
    /* anywhere in reclaim leaves a volume that mounts                                       */
    for (op = 0; ; op++)
    {
        SSF_ASSERT(op < SSF_FS_UT_MAX_OPS);
        _SSFFSUTFresh(&vol, 2);
        SSFFSUnmount(&vol);
        memset(&_ssfFSUTMem[SSF_FS_OBSOLETE_OFFSET(0)], 0, 2u * SSF_FS_PROGRAM_UNIT);
        for (i = 0; i < 2u; i++)
        {
            _SSFFSUTAuthChange(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE + SSF_FS_HEADER_COPY_OFFSET(i)],
                               SSF_FS_HEADER_SIZE, 20u, 1u, false);
        }
        SSF_ASSERT(_SSFFSUTMount(&vol, 2, &outcome));
        SSFFSSimCutAt(&_ssfFSUTSim, op, SSF_FS_SIM_CUT_CLEAN);
        while (SSFFSReclaim(&vol, &isMore, NULL) && isMore) {}
        isDiffer = _ssfFSUTSim.isCutArmed;     /* Reclaim ended before op */
        SSFFSSimCutAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT, SSF_FS_SIM_CUT_CLEAN);
        SSFFSSimPowerOn(&_ssfFSUTSim);
        SSFFSUnmount(&vol);
        SSF_ASSERT(_SSFFSUTMount(&vol, 2, &outcome));
        SSFFSUnmount(&vol);
        if (isDiffer) break;
    }
    SSF_ASSERT(op > 2u);

    /* No header counts: KEY if some decode, NOT_FORMATTED if none does */
    _SSFFSUTAuthRestore();
    for (i = 0; i < SSF_FS_UT_AUTH_SECTORS; i++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
        _SSFFSUTSetHeader(i, &hdr);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_KEY);
    for (i = 0; i < SSF_FS_UT_AUTH_SECTORS; i++)
    { memset(&_ssfFSUTMem[i * SSF_FS_SECTOR_SIZE], 0, SSF_FS_HEADER_REGION); }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_AUTH_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FORMATTED);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that writing the stored content again takes the same flash reads wherever a stored */
/* byte differs, the SIV tag's bytes or the ciphertext's (FS-33), and stores it afresh.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSameTiming(void)
{
    /* Two extents, the second read only after all of the first */
    const size_t len = SSF_FS_EXTENT_MAX_LEN + 100u;
    const uint32_t spot[2][3] = { { 0u, 7u, SSF_FS_TAG_SIZE - 1u },
                                  { SSF_FS_TAG_SIZE, 1000u, SSF_FS_SECTOR_SIZE } };
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSSimCounters_t counters;
    SSFFSOutcome_t outcome;
    const SSFFSLoc_t *loc;
    uint64_t reads[3];
    uint32_t at;
    uint8_t set;
    uint8_t n;

    for (set = 0; set < 2u; set++)
    {
        for (n = 0; n < 3u; n++)
        {
            _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "s", len, 1, SSF_FS_OUTCOME_OK));
            loc = &_SSFFSUTEntry(&vol, "s")->current.ext[0];
            SSF_ASSERT(SSF_FS_VER_EXT_COUNT(&_SSFFSUTEntry(&vol, "s")->current) == 2u);
            SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc->sector, loc->slot),
                                               SSF_FS_SLOT_SIZE, &slot));
            at = spot[set][n];
            /* Is the spot in the second extent? */
            if (at >= slot.length)
            {
                /* Yes, its last byte */
                loc++;
                SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc->sector, loc->slot),
                                                   SSF_FS_SLOT_SIZE, &slot));
                at = slot.length - 1u;
            }
            _ssfFSUTMem[((size_t)loc->sector * SSF_FS_SECTOR_SIZE) + slot.offset + at] ^= 1u;
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSF_ASSERT(SSFFSWriteFile(&vol, "s", _SSFFSUTPattern(len, 1), len, &outcome));
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            reads[n] = counters.reads;
            _SSFFSUTCheckRead(&vol, "s", len, 1, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT((reads[0] == reads[1]) && (reads[1] == reads[2]));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests authenticated records on an encrypted volume (FS-30, AS10).                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAuth(void)
{
    SSFFSUTAuthView_t genuine;
    uint32_t bottom;
    uint16_t slots;

    _ssfFSUTKeyOpt = _ssfFSUTKey;
    slots = _SSFFSUTAuthBuild(false, &bottom);
    _SSFFSUTAuthRun(&genuine);
    SSF_ASSERT((genuine.files[0].mount == SSF_FS_OUTCOME_OK) &&
               (genuine.files[0].read[1] == SSF_FS_OUTCOME_OK) &&
               (genuine.files[0].read[4] == SSF_FS_OUTCOME_NOT_FOUND) &&
               (genuine.files[1].read[0] == SSF_FS_OUTCOME_NOT_FOUND) &&
               (genuine.files[1].read[5] == SSF_FS_OUTCOME_OK));
    _SSFFSUTAuthAdded(slots, bottom, &genuine);
    _SSFFSUTAuthMoved(&genuine);
    _SSFFSUTAuthHeaders(&genuine);
    _SSFFSUTAuthFields(slots, &genuine);
    _SSFFSUTSameTiming();
    _ssfFSUTKeyOpt = NULL;
}

#define SSF_FS_UT_SCAN_SECTORS (6u)
#define SSF_FS_UT_SCAN_LEN (3000u)
#define SSF_FS_UT_SCAN_NEEDLES ((3u * SSF_FS_UT_SCAN_LEN) + 256u)

/* A key whose 8-byte windows all have distinct bytes, so each can be searched for */
static const uint8_t _ssfFSUTScanKey[SSF_FS_KEY_SIZE] =
{
    0x3bu, 0xc4u, 0x17u, 0x82u, 0x5eu, 0xa9u, 0xf0u, 0x26u, 0x71u, 0xdbu, 0x08u, 0x9cu, 0x4fu,
    0xe5u, 0x33u, 0xbau, 0x60u, 0x1du, 0xc7u, 0x94u, 0x2au, 0x7fu, 0xe1u, 0x58u, 0xb3u, 0x0cu,
    0x86u, 0x49u, 0xd2u, 0x6du, 0x15u, 0xaeu
};
static uint64_t _ssfFSUTNeedle[SSF_FS_UT_SCAN_NEEDLES];
static size_t _ssfFSUTNeedles;

/* --------------------------------------------------------------------------------------------- */
/* Adds each 8-byte window of buf[0..len) with at least 6 distinct bytes as a needle: windows    */
/* with fewer (erased flash, zero padding) could match by chance.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAddNeedles(const uint8_t *buf, size_t len)
{
    size_t i;
    uint8_t a;
    uint8_t b;
    uint8_t distinct;

    for (i = 0; (i + 8u) <= len; i++)
    {
        for (a = 0, distinct = 0; a < 8u; a++)
        {
            for (b = 0; (b < a) && (buf[i + b] != buf[i + a]); b++) { }
            if (b == a) distinct++;
        }
        if (distinct < 6u) continue;
        SSF_ASSERT(_ssfFSUTNeedles < SSF_FS_UT_SCAN_NEEDLES);
        memcpy(&_ssfFSUTNeedle[_ssfFSUTNeedles], &buf[i], 8);
        _ssfFSUTNeedles++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Orders needles for bsearch.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static int _SSFFSUTCmpNeedle(const void *a, const void *b)
{
    uint64_t x;
    uint64_t y;

    memcpy(&x, a, sizeof(x));
    memcpy(&y, b, sizeof(y));
    return (x < y) ? -1 : ((x > y) ? 1 : 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that no 8-byte window of the volume's flash image is a needle.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckNoNeedle(void)
{
    size_t i;
    uint64_t w;

    for (i = 0; (i + 8u) <= ((size_t)SSF_FS_UT_SCAN_SECTORS * SSF_FS_SECTOR_SIZE); i++)
    {
        memcpy(&w, &_ssfFSUTMem[i], sizeof(w));
        SSF_ASSERT(bsearch(&w, _ssfFSUTNeedle, _ssfFSUTNeedles, sizeof(uint64_t),
                           _SSFFSUTCmpNeedle) == NULL);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The image-scan workload: two versions of a, b, a removed, reclaim run dry. Any call may fail. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTScanWork(SSFFSVol_t *vol)
{
    bool more = true;
    size_t len;
    uint8_t n;

    (void)SSFFSWriteFile(vol, "a", _SSFFSUTPattern(SSF_FS_UT_SCAN_LEN, 1), SSF_FS_UT_SCAN_LEN,
                         NULL);
    (void)SSFFSWriteFile(vol, "b", _SSFFSUTPattern(37, 3), 37, NULL);
    (void)SSFFSWriteFile(vol, "a", _SSFFSUTPattern(SSF_FS_UT_SCAN_LEN, 2), SSF_FS_UT_SCAN_LEN,
                         NULL);
    (void)SSFFSReadFile(vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &len, NULL);
    (void)SSFFSRemove(vol, "a", NULL);
    for (n = 0; more && (n < 20u); n++) { if (SSFFSReclaim(vol, &more, NULL) == false) break; }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that no plaintext, key or derived key reaches flash (AS01): the image is scanned   */
/* after the workload, after a cut at each of its ops (clean, torn, prefix) and after a failure  */
/* at each (clean, late, silent).                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTImageScan(void)
{
    SSFFSVol_t vol;
    uint32_t k;
    uint32_t runs = 0;
    uint8_t kind;

    _ssfFSUTKeyOpt = _ssfFSUTScanKey;
    _SSFFSUTFresh(&vol, SSF_FS_UT_SCAN_SECTORS);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    /* Needles: the key, the derived keys and every content the workload writes */
    _ssfFSUTNeedles = 0;
    _SSFFSUTAddNeedles(_ssfFSUTScanKey, sizeof(_ssfFSUTScanKey));
    _SSFFSUTAddNeedles(vol.sivKey, sizeof(vol.sivKey));
    _SSFFSUTAddNeedles(vol.recKey, sizeof(vol.recKey));
    _SSFFSUTAddNeedles(_SSFFSUTPattern(SSF_FS_UT_SCAN_LEN, 1), SSF_FS_UT_SCAN_LEN);
    _SSFFSUTAddNeedles(_SSFFSUTPattern(SSF_FS_UT_SCAN_LEN, 2), SSF_FS_UT_SCAN_LEN);
    _SSFFSUTAddNeedles(_SSFFSUTPattern(37, 3), 37);
    SSF_ASSERT(_ssfFSUTNeedles > (2u * SSF_FS_UT_SCAN_LEN));
    qsort(_ssfFSUTNeedle, _ssfFSUTNeedles, sizeof(uint64_t), _SSFFSUTCmpNeedle);
    SSFFSUnmount(&vol);
    _SSFFSUTCheckNoNeedle();

    /* The workload with no fault, then a cut at each op */
    for (kind = 0; kind < 4u; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_SCAN_SECTORS);
            if (kind > 0) SSFFSSimCutAt(&_ssfFSUTSim, k, (SSFFSSimCut_t)((kind == 1u) ?
                                        SSF_FS_SIM_CUT_CLEAN : ((kind == 2u) ?
                                        SSF_FS_SIM_CUT_TORN : SSF_FS_SIM_CUT_PREFIX)));
            _SSFFSUTScanWork(&vol);
            SSFFSUnmount(&vol);
            _SSFFSUTCheckNoNeedle();
            runs++;
            /* Was there no cut, or was it not reached? */
            if ((kind == 0) || _ssfFSUTSim.isCutArmed) break;
            SSFFSSimPowerOn(&_ssfFSUTSim);
        }
    }

    /* A failure at each op */
    for (kind = (uint8_t)SSF_FS_SIM_FAIL_CLEAN; kind <= (uint8_t)SSF_FS_SIM_FAIL_SILENT; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_SCAN_SECTORS);
            SSFFSSimFailKindAt(&_ssfFSUTSim, k, (SSFFSSimFail_t)kind);
            _SSFFSUTScanWork(&vol);
            SSFFSUnmount(&vol);
            _SSFFSUTCheckNoNeedle();
            runs++;
            if (_ssfFSUTSim.isFailArmed) break;
        }
    }
    /* The sweeps reached past the workload's first writes */
    SSF_ASSERT(runs > (SSF_FS_UT_WORK_64 ? 100u : 40u));
    _ssfFSUTKeyOpt = NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that metadata stays visible on an encrypted volume (N01): from the image alone,    */
/* without the key, the name shows in the clear, and each write's record gives its length and a  */
/* sequence above the last, so sizes and write frequency show too.                               */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_META_NAME "meta-seen.cfg"
static void _SSFFSUTMetaVisible(void)
{
    static const size_t lens[3] = { 60u, 17u, 90u };
    SSFFSVol_t vol;
    SSFFSSlot_t slot[4];
    SSFFSSlot_t tmp;
    SSFFSOutcome_t outcome;
    size_t nameLen = strlen(SSF_FS_UT_META_NAME);
    size_t j;
    uint16_t i;
    uint16_t k;
    uint8_t found = 0;
    bool isNameSeen = false;

    _ssfFSUTKeyOpt = _ssfFSUTScanKey;
    _SSFFSUTFresh(&vol, SSF_FS_UT_SCAN_SECTORS);
    for (j = 0; j < 3u; j++)
    {
        SSF_ASSERT(SSFFSWriteFile(&vol, SSF_FS_UT_META_NAME, _SSFFSUTPattern(lens[j], (uint8_t)j),
                                  lens[j], &outcome));
    }
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = NULL;

    /* The name's bytes are in the image */
    for (j = 0; (j + nameLen) <= sizeof(_ssfFSUTMem); j++)
    { if (memcmp(&_ssfFSUTMem[j], SSF_FS_UT_META_NAME, nameLen) == 0) isNameSeen = true; }
    SSF_ASSERT(isNameSeen);

    /* One record a write decodes without the key: its name, length and sequence */
    for (i = 0; i < SSF_FS_UT_SCAN_SECTORS; i++)
    {
        for (k = 0; (SSF_FS_HEADER_REGION + (((uint32_t)k + 1u) * SSF_FS_SLOT_REGION)) <=
                    SSF_FS_SECTOR_SIZE; k++)
        {
            if ((_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_SIZE, &tmp) ==
                 false) || (strcmp(tmp.name, SSF_FS_UT_META_NAME) != 0)) continue;
            SSF_ASSERT(found < 3u);
            slot[found++] = tmp;
        }
    }
    SSF_ASSERT(found == 3u);
    /* In sequence order they are the writes in turn, each its length plus the tag */
    for (i = 1; i < 3u; i++)
    {
        for (k = i; (k > 0) && (slot[k - 1u].sequence > slot[k].sequence); k--)
        { tmp = slot[k]; slot[k] = slot[k - 1u]; slot[k - 1u] = tmp; }
    }
    for (j = 0; j < 3u; j++)
    {
        SSF_ASSERT((slot[j].flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0);
        SSF_ASSERT((slot[j].extIndex == 0) && (slot[j].extCount == 1u));
        SSF_ASSERT(slot[j].length == (lens[j] + SSF_FS_TAG_SIZE));
        if (j > 0) SSF_ASSERT(slot[j].sequence > slot[j - 1u].sequence);
    }
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Power-cut suite (D54, fs_plan section 26): the D54 workload on its own 12-sector device, a    */
/* single cut (clean, torn, sparse) at every program/erase op of every step, a seeded double cut */
/* during the retry, and the section 14 oracle with the _SSFFSCheckForTest walker after each.    */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_CUT_SECTORS (12u)
#define SSF_FS_UT_CUT_NAMES (24u)            /* f0..f6, then x00.. for the fill */
#define SSF_FS_UT_CUT_FILES (7u)
#define SSF_FS_UT_CUT_FILL_LEN (2900u)  /* The last fill reclaims before FULL (PU 1, 16) */
#define SSF_FS_UT_CUT_OP_WRITE (0u)
#define SSF_FS_UT_CUT_OP_REMOVE (1u)
#define SSF_FS_UT_CUT_OP_RECLAIM (2u)
#define SSF_FS_UT_CUT_OP_FORMAT (3u)         /* In-flight cuts only; unmounts first */
#define SSF_FS_UT_CUT_POLLS (1000u)          /* Busy polls that outlast any call */
#define SSF_FS_UT_CUT_NO_CUT (0xfffffffful)  /* Arms a cut that never fires */

typedef struct
{
    uint8_t op;
    uint8_t name;
    uint16_t len;
    uint8_t seed;
} SSFFSUTStep_t;

typedef struct
{
    bool exists[SSF_FS_UT_CUT_NAMES];
    uint16_t len[SSF_FS_UT_CUT_NAMES];
    uint8_t seed[SSF_FS_UT_CUT_NAMES];
} SSFFSUTModel_t;

static SSFFSSim_t _ssfFSUTCutSim;
static uint8_t _ssfFSUTCutMem[SSF_FS_UT_CUT_SECTORS * SSF_FS_SECTOR_SIZE];
static uint8_t _ssfFSUTCutPre[SSF_FS_UT_CUT_SECTORS * SSF_FS_SECTOR_SIZE];
static uint8_t _ssfFSUTCutPost[SSF_FS_UT_CUT_SECTORS * SSF_FS_SECTOR_SIZE];
static const uint16_t _ssfFSUTCutLens[SSF_FS_UT_CUT_FILES] = { 0, 1, 255, 256, 4000, 4096, 12288 };

/* --------------------------------------------------------------------------------------------- */
/* Names cut-suite file n: "f0".."f6", then "x00".."x16".                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutName(char *nameStr, uint8_t n)
{
    if (n < SSF_FS_UT_CUT_FILES)
    {
        nameStr[0] = 'f';
        nameStr[1] = (char)('0' + n);
        nameStr[2] = 0;
    }
    else _SSFFSUTName(nameStr, 'x', (uint16_t)(n - SSF_FS_UT_CUT_FILES));
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts vol on the cut-suite device with the suite key; asserts that Mount succeeds.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutMount(SSFFSVol_t *vol)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;

    memset(vol, 0, sizeof(SSFFSVol_t));
    SSF_ASSERT(SSFFSMount(vol, &_ssfFSUTCutSim, SSF_FS_UT_CUT_SECTORS, _ssfFSUTKeyOpt,
                          SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the result of running step st on vol; *moreWork is reclaim's more-work flag.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTCutDo(SSFFSVol_t *vol, const SSFFSUTStep_t *st, bool *moreWork,
                          SSFFSOutcome_t *outcome)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];

    *moreWork = false;
    _SSFFSUTCutName(name, st->name);
    switch (st->op)
    {
    case SSF_FS_UT_CUT_OP_WRITE:
        return SSFFSWriteFile(vol, name, _SSFFSUTPattern(st->len, st->seed), st->len, outcome);
    case SSF_FS_UT_CUT_OP_REMOVE:
        return SSFFSRemove(vol, name, outcome);
    default:
        return SSFFSReclaim(vol, moreWork, outcome);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the file just read holds len bytes of pattern seed.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTCutIs(size_t readLen, uint16_t len, uint8_t seed)
{
    return (readLen == len) && (memcmp(_ssfFSUTRead, _SSFFSUTPattern(len, seed), len) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* The section 14 oracle on a freshly mounted vol. stOpt is the step that was cut (NULL if none):*/
/* its file may show the old or the new state, and m adopts what the volume shows. Every other   */
/* file must match m exactly.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutCheck(SSFFSVol_t *vol, SSFFSUTModel_t *m, const SSFFSUTStep_t *stOpt)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    size_t readLen;
    size_t len;
    uint16_t count = 0;
    uint16_t listed = 0;
    uint8_t n;
    bool isRead;
    bool isOld;

    SSF_ASSERT(_SSFFSCheckForTest(vol));
    for (n = 0; n < SSF_FS_UT_CUT_NAMES; n++)
    {
        _SSFFSUTCutName(name, n);
        readLen = 0;
        isRead = SSFFSReadFile(vol, name, _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &readLen,
                               &outcome);
        SSF_ASSERT(isRead || (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        isOld = (isRead == m->exists[n]) &&
                ((isRead == false) || _SSFFSUTCutIs(readLen, m->len[n], m->seed[n]));
        if ((stOpt != NULL) && (stOpt->op != SSF_FS_UT_CUT_OP_RECLAIM) && (stOpt->name == n))
        {
            /* The interrupted step's file: old state (fallback allowed) or the new state */
            if (isOld == false)
            {
                SSF_ASSERT(outcome == (isRead ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_NOT_FOUND));
                if (stOpt->op == SSF_FS_UT_CUT_OP_WRITE)
                {
                    SSF_ASSERT(isRead && _SSFFSUTCutIs(readLen, stOpt->len, stOpt->seed));
                    m->exists[n] = true;
                    m->len[n] = stOpt->len;
                    m->seed[n] = stOpt->seed;
                }
                else
                {
                    SSF_ASSERT(isRead == false);
                    m->exists[n] = false;
                }
            }
            else SSF_ASSERT((isRead == false) || (outcome == SSF_FS_OUTCOME_OK) ||
                            (outcome == SSF_FS_OUTCOME_OLDER_VERSION));
        }
        else
        {
            SSF_ASSERT(isOld);
            SSF_ASSERT((isRead == false) || (outcome == SSF_FS_OUTCOME_OK));
        }
        if (m->exists[n]) count++;
    }

    /* Listing and Stat agree with the model */
    name[0] = 0;
    while (SSFFSListNext(vol, name, sizeof(name), &len, NULL)) listed++;
    SSF_ASSERT(listed == count);
    SSFFSStat(vol, &stat);
    SSF_ASSERT((stat.fileCount == count) && (stat.freeBytes <= stat.totalBytes) &&
               (stat.maxWriteBytes <= SSF_FS_MAX_FILE_SIZE));
}

/* --------------------------------------------------------------------------------------------- */
/* Seeds the torn patterns from the cut's coordinates, so each case is reproducible.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutSeed(uint16_t s, uint32_t k, uint32_t extra)
{
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];

    memset(seed, 0, sizeof(seed));
    SSF_PUTU32LE(&seed[0], ((uint32_t)s << 16) ^ k);
    SSF_PUTU32LE(&seed[4], extra);
    SSFFSSimSetSeed(&_ssfFSUTCutSim, seed, sizeof(seed));
}

/* --------------------------------------------------------------------------------------------- */
/* The volume still takes a write and reads it back; when full, after a remove (DR08).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutUse(SSFFSVol_t *vol)
{
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;

    SSFFSStat(vol, &stat);
    if (stat.maxWriteBytes < 40u)
    {
        SSF_ASSERT(SSFFSWriteFile(vol, "zz", _SSFFSUTPattern(40, 0x77u), 40, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_FULL);
        SSF_ASSERT(SSFFSRemove(vol, "f6", &outcome));
    }
    SSF_ASSERT(SSFFSWriteFile(vol, "zz", _SSFFSUTPattern(40, 0x77u), 40, &outcome));
    _SSFFSUTCheckRead(vol, "zz", 40, 0x77u, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSCheckForTest(vol));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the use of a volume that is full: 40 bytes are FULL until a Remove (DR08, C9-16).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTUseFull(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint16_t n;

    _SSFFSUTFresh(&vol, 3u);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f6", 1000, 6, SSF_FS_OUTCOME_OK));
    for (n = 0; ; n++)
    {
        SSF_ASSERT(n < SSF_FS_MAX_FILES);
        SSFFSStat(&vol, &stat);
        if (stat.maxWriteBytes < 40u) break;
        _SSFFSUTName(name, 'x', n);
        SSF_ASSERT(_SSFFSUTWrite(&vol, name, SSF_MIN(stat.maxWriteBytes, 1000u), (uint8_t)n,
                                 SSF_FS_OUTCOME_OK));
    }
    _SSFFSUTCutUse(&vol);
    _SSFFSUTCheckAbsent(&vol, "f6");
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Cuts step st at op k (kind), remounts and checks; for a seeded sample the app's retry is cut  */
/* again. Starts from _ssfFSUTCutPre and model pre.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutCase(const SSFFSUTModel_t *pre, const SSFFSUTStep_t *st, uint16_t s,
                            uint32_t k, bool isLastOp, SSFFSSimCut_t kind, uint32_t *state)
{
    SSFFSUTModel_t m;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    uint64_t before;
    uint32_t j;
    bool moreWork;

    memcpy(&m, pre, sizeof(m));
    memcpy(_ssfFSUTCutMem, _ssfFSUTCutPre, sizeof(_ssfFSUTCutMem));
    _ssfFSUTCutSim.unreadableCount = 0;   /* Marks an earlier case left in the old image */
    _SSFFSUTCutMount(&vol);
    _SSFFSUTCutSeed(s, k, (uint32_t)kind);
    SSFFSSimCutAt(&_ssfFSUTCutSim, k, kind);
    if (_SSFFSUTCutDo(&vol, st, &moreWork, &outcome))
    {
        /* Only a remove cut at its tombstone's copy: the file is already removed (D97) */
        SSF_ASSERT(isLastOp && (st->op == SSF_FS_UT_CUT_OP_REMOVE) &&
                   (outcome == SSF_FS_OUTCOME_OK));
    }
    else SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
    SSFFSSimPowerOn(&_ssfFSUTCutSim);
    SSFFSUnmount(&vol);
    _SSFFSUTCutMount(&vol);
    _SSFFSUTCutCheck(&vol, &m, st);

    /* Double cut: the app retries the step and power fails again (D54) */
    if ((_SSFFSUTRand(state) & 7u) == 0)
    {
        SSFFSSimGetCounters(&_ssfFSUTCutSim, &counters);
        before = counters.programs + counters.erases;
        j = _SSFFSUTRand(state) % (k + 8u);
        _SSFFSUTCutSeed(s, k, 0x80000000ul | j);
        SSFFSSimCutAt(&_ssfFSUTCutSim, j, (SSFFSSimCut_t)(j % (uint32_t)SSF_FS_SIM_CUT_MAX));
        (void)_SSFFSUTCutDo(&vol, st, &moreWork, &outcome);
        SSFFSSimGetCounters(&_ssfFSUTCutSim, &counters);
        if ((counters.programs + counters.erases - before) <= j)
        { SSFFSSimCutAt(&_ssfFSUTCutSim, SSF_FS_UT_CUT_NO_CUT, SSF_FS_SIM_CUT_CLEAN); }
        SSFFSSimPowerOn(&_ssfFSUTCutSim);
        SSFFSUnmount(&vol);
        _SSFFSUTCutMount(&vol);
        _SSFFSUTCutCheck(&vol, &m, st);
    }

    _SSFFSUTCutUse(&vol);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Gives m what step st did.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCutApply(SSFFSUTModel_t *m, const SSFFSUTStep_t *st)
{
    if (st->op == SSF_FS_UT_CUT_OP_WRITE)
    {
        m->exists[st->name] = true;
        m->len[st->name] = st->len;
        m->seed[st->name] = st->seed;
    }
    else if (st->op == SSF_FS_UT_CUT_OP_REMOVE) m->exists[st->name] = false;
    else if (st->op == SSF_FS_UT_CUT_OP_FORMAT) memset(m, 0, sizeof(SSFFSUTModel_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Restores _ssfFSUTCutPre, mounts it and starts a background erase. Returns false if reclaim    */
/* has none to start (nothing mounted then).                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTCutStartErase(SSFFSVol_t *vol)
{
    uint32_t i;

    SSFFSSimCutNow(&_ssfFSUTCutSim, SSF_FS_SIM_CUT_CLEAN);   /* Ends an erase of the old image */
    SSFFSSimPowerOn(&_ssfFSUTCutSim);
    memcpy(_ssfFSUTCutMem, _ssfFSUTCutPre, sizeof(_ssfFSUTCutMem));
    _ssfFSUTCutSim.unreadableCount = 0;   /* Marks an earlier case left in the old image */
    SSFFSSimSetEraseBusy(&_ssfFSUTCutSim, SSF_FS_UT_CUT_POLLS);
    _SSFFSUTCutMount(vol);
    for (i = 0; (i < 4u) && (_ssfFSUTCutSim.isErasing == false); i++)
    { SSF_ASSERT(SSFFSReclaim(vol, NULL, NULL)); }
    if (_ssfFSUTCutSim.isErasing) return true;
    SSFFSUnmount(vol);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs st on vol, in which an erase is in flight.                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTCutDoInFlight(SSFFSVol_t *vol, const SSFFSUTStep_t *st,
                                  SSFFSOutcome_t *outcome)
{
    bool moreWork;

    if (st->op != SSF_FS_UT_CUT_OP_FORMAT) return _SSFFSUTCutDo(vol, st, &moreWork, outcome);
    SSFFSUnmount(vol);
    return SSFFSFormat(&_ssfFSUTCutSim, SSF_FS_UT_CUT_SECTORS, _ssfFSUTKeyOpt,
                       SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt), outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the op a sweep of n ops cuts after op k: the next, or SSF_FS_UT_CUT_STEP on, and the  */
/* last op always; n when done.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTCutNextOp(uint32_t k, uint32_t n)
{
    if ((k + 1u) >= n) return n;
    return SSF_MIN(k + SSF_FS_UT_CUT_STEP, n - 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Cuts a call entered with a background erase still in flight (T04): no remount between them,   */
/* so it runs on the RAM state reclaim left. The volume is _ssfFSUTCutPre with model pre, at     */
/* workload step s; the calls are that step st, a replace, a remove, a reclaim and a Format. The */
/* cut comes while the call waits for the erase (that sector is torn) or at each op the call     */
/* makes, each kind. Returns the cases run.                                                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTCutInFlight(const SSFFSUTModel_t *pre, const SSFFSUTStep_t *st, uint16_t s)
{
    SSFFSUTStep_t steps[5];
    SSFFSUTModel_t m;
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSOutcome_t outcome;
    SSFFSOutcome_t cleanOutcome;
    SSFFSSimCounters_t counters;
    SSFFSSimCut_t kind;
    uint64_t before;
    uint32_t cases = 0;
    uint32_t n;
    uint32_t k;
    uint8_t i;
    uint8_t name;
    bool result;

    memset(&stat, 0, sizeof(stat));
    if (_SSFFSUTCutStartErase(&vol) == false) return 0;
    SSFFSUnmount(&vol);
    for (name = 0; (name < SSF_FS_UT_CUT_NAMES) && (pre->exists[name] == false); name++) { }
    SSF_ASSERT(name < SSF_FS_UT_CUT_NAMES);
    memset(steps, 0, sizeof(steps));
    memcpy(&steps[0], st, sizeof(steps[0]));
    steps[1].op = SSF_FS_UT_CUT_OP_WRITE;
    steps[1].name = name;
    steps[1].len = 600u;
    steps[1].seed = 0x33u;
    steps[2].op = SSF_FS_UT_CUT_OP_REMOVE;
    steps[2].name = name;
    steps[3].op = SSF_FS_UT_CUT_OP_RECLAIM;
    steps[4].op = SSF_FS_UT_CUT_OP_FORMAT;

    for (i = 0; i < 5u; i++)
    {
        /* The clean run: its ops and outcome */
        SSF_ASSERT(_SSFFSUTCutStartErase(&vol));
        SSFFSSimGetCounters(&_ssfFSUTCutSim, &counters);
        before = counters.programs + counters.erases;
        (void)_SSFFSUTCutDoInFlight(&vol, &steps[i], &cleanOutcome);
        SSFFSSimGetCounters(&_ssfFSUTCutSim, &counters);
        n = (uint32_t)(counters.programs + counters.erases - before);
        if (steps[i].op != SSF_FS_UT_CUT_OP_FORMAT) SSFFSUnmount(&vol);

        /* k 0 cuts in the wait, k 1 on at the ops */
        for (k = 0; k <= n; k = _SSFFSUTCutNextOp(k, n + 1u))
        {
            for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
            {
                memcpy(&m, pre, sizeof(m));
                SSF_ASSERT(_SSFFSUTCutStartErase(&vol));
                _SSFFSUTCutSeed(s, k, 0x1000u + ((uint32_t)i << 8) + (uint32_t)kind);
                if (k == 0) SSFFSSimCutNow(&_ssfFSUTCutSim, kind);
                else SSFFSSimCutAt(&_ssfFSUTCutSim, k - 1u, kind);
                result = _SSFFSUTCutDoInFlight(&vol, &steps[i], &outcome);
                SSF_ASSERT(_ssfFSUTCutSim.isPoweredOff);
                if (steps[i].op != SSF_FS_UT_CUT_OP_FORMAT)
                {
                    SSFFSStat(&vol, &stat);
                    SSFFSUnmount(&vol);
                }
                /* FULL only with the sector of a failed erase out of use, as documented */
                SSF_ASSERT(result || (outcome == SSF_FS_OUTCOME_DEVICE) ||
                           (outcome == cleanOutcome) ||
                           ((outcome == SSF_FS_OUTCOME_FULL) && (stat.excludedSectors > 0)));
                SSFFSSimPowerOn(&_ssfFSUTCutSim);
                SSFFSSimSetEraseBusy(&_ssfFSUTCutSim, 0);
                _SSFFSUTCutMount(&vol);

                /* Acknowledged: done (AR01). Else the old state or the new one */
                if (steps[i].op == SSF_FS_UT_CUT_OP_FORMAT)
                {
                    SSFFSStat(&vol, &stat);
                    if (stat.fileCount == 0) _SSFFSUTCutApply(&m, &steps[i]);
                    else SSF_ASSERT(result == false);
                    _SSFFSUTCutCheck(&vol, &m, NULL);
                }
                else if (result)
                {
                    _SSFFSUTCutApply(&m, &steps[i]);
                    _SSFFSUTCutCheck(&vol, &m, NULL);
                }
                else _SSFFSUTCutCheck(&vol, &m, &steps[i]);
                _SSFFSUTCutUse(&vol);
                SSFFSUnmount(&vol);
                cases++;
            }
        }
    }
    return cases;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the workload's next step (D54), given the last clean step's result.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTCutNext(uint16_t s, bool lastResult, SSFFSOutcome_t lastOutcome,
                            bool lastMore, uint8_t *phase, uint8_t *index, SSFFSUTStep_t *st)
{
    memset(st, 0, sizeof(SSFFSUTStep_t));
    if (s > 0)
    {
        /* Advance past the step just done */
        switch (*phase)
        {
        case 0:
        case 1:
            (*index)++;
            if (*index == SSF_FS_UT_CUT_FILES) { (*phase)++; *index = 0; }
            break;
        case 3:
            SSF_ASSERT(lastResult || (lastOutcome == SSF_FS_OUTCOME_FULL));
            (*index)++;
            if (lastResult == false) (*phase)++;
            break;
        case 6:
            if (lastMore == false) (*phase)++;
            break;
        default:
            (*phase)++;
            break;
        }
    }
    switch (*phase)
    {
    case 0: /* Create each size, then replace each (D54) */
    case 1:
        st->op = SSF_FS_UT_CUT_OP_WRITE;
        st->name = *index;
        st->len = _ssfFSUTCutLens[*index];
        st->seed = (uint8_t)(*phase + 1u);
        return true;
    case 2: /* Remove */
        st->op = SSF_FS_UT_CUT_OP_REMOVE;
        st->name = 3;
        return true;
    case 3: /* Fill until FULL */
        SSF_ASSERT((SSF_FS_UT_CUT_FILES + *index) < SSF_FS_UT_CUT_NAMES);
        st->op = SSF_FS_UT_CUT_OP_WRITE;
        st->name = (uint8_t)(SSF_FS_UT_CUT_FILES + *index);
        st->len = SSF_FS_UT_CUT_FILL_LEN;
        st->seed = (uint8_t)(0x40u + *index);
        return true;
    case 4: /* Remove on the full volume */
        st->op = SSF_FS_UT_CUT_OP_REMOVE;
        st->name = 5;
        return true;
    case 5: /* A replace that has to reclaim: the caller sizes it to maxWriteBytes */
        st->op = SSF_FS_UT_CUT_OP_WRITE;
        st->name = 6;
        st->seed = 7;
        return true;
    case 6: /* App reclaim until no more work */
        st->op = SSF_FS_UT_CUT_OP_RECLAIM;
        return true;
    default:
        return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the power-cut suite on a volume formatted with keyOpt, erases busy for busy polls (an    */
/* erase a step leaves running finishes before the next image is taken); returns the cases run.  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTPowerCuts(const uint8_t *keyOpt, uint32_t busy, bool isInFlight)
{
    SSFFSUTModel_t m;
    SSFFSUTStep_t st;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_OK;
    SSFFSSimCounters_t counters;
    SSFFSStat_t stat;
    SSFFSSimCut_t kind;
    uint32_t state = 0x2545f491ul;
    uint32_t cases = 0;
    uint32_t n;
    uint32_t k;
    uint16_t s;
    uint8_t phase = 0;
    uint8_t index = 0;
    bool result = true;
    bool moreWork = false;
    bool hasFull = false;
    bool hasReclaimWrite = false;

    _ssfFSUTKeyOpt = keyOpt;
    memset(&m, 0, sizeof(m));
    memset(&_ssfFSUTCutSim, 0, sizeof(_ssfFSUTCutSim));
    SSFFSSimInit(&_ssfFSUTCutSim, _ssfFSUTCutMem, sizeof(_ssfFSUTCutMem), SSF_FS_UT_CUT_SECTORS,
                 SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT, NULL);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTCutSim, SSF_FS_UT_CUT_SECTORS, keyOpt,
                           SSF_FS_UT_KEY_LEN(keyOpt), SSF_FS_UT_SALT(keyOpt), NULL));
    SSFFSSimSetEraseBusy(&_ssfFSUTCutSim, busy);

    for (s = 0; _SSFFSUTCutNext(s, result, outcome, moreWork, &phase, &index, &st); s++)
    {
        /* Clean run of the step from a fresh Mount: its op count n, result and new state */
        memcpy(_ssfFSUTCutPre, _ssfFSUTCutMem, sizeof(_ssfFSUTCutPre));
        _SSFFSUTCutMount(&vol);
        if (phase == 5u)
        {
            SSFFSStat(&vol, &stat);
            SSF_ASSERT(stat.maxWriteBytes > stat.freeBytes);
            st.len = (uint16_t)stat.maxWriteBytes;
        }
        SSFFSSimResetCounters(&_ssfFSUTCutSim);
        result = _SSFFSUTCutDo(&vol, &st, &moreWork, &outcome);
        SSFFSSimGetCounters(&_ssfFSUTCutSim, &counters);
        n = (uint32_t)(counters.programs + counters.erases);
        SSFFSUnmount(&vol);
        while (SSFFSSimIsBusy(&_ssfFSUTCutSim)) { }
        memcpy(_ssfFSUTCutPost, _ssfFSUTCutMem, sizeof(_ssfFSUTCutPost));
        if ((st.op == SSF_FS_UT_CUT_OP_WRITE) && (result == false)) hasFull = true;
        if (phase == 5u) hasReclaimWrite = result && (counters.erases > 0);

        /* A cut at every op, each kind */
        for (kind = SSF_FS_SIM_CUT_CLEAN; (isInFlight == false) && (kind < SSF_FS_SIM_CUT_MAX);
             kind++)
        {
            for (k = 0; k < n; k = _SSFFSUTCutNextOp(k, n))
            {
                _SSFFSUTCutCase(&m, &st, s, k, (k + 1u) == n, kind, &state);
                cases++;
            }
        }

        /* Every other step's volume, with an erase in flight when a call is cut */
        if (isInFlight && ((s & 1u) == (uint16_t)(keyOpt != NULL)))
        {
            cases += _SSFFSUTCutInFlight(&m, &st, s);
            SSFFSSimCutNow(&_ssfFSUTCutSim, SSF_FS_SIM_CUT_CLEAN);
            SSFFSSimPowerOn(&_ssfFSUTCutSim);
            SSFFSSimSetEraseBusy(&_ssfFSUTCutSim, busy);
        }

        /* Continue from the clean run's state */
        memcpy(_ssfFSUTCutMem, _ssfFSUTCutPost, sizeof(_ssfFSUTCutMem));
        _ssfFSUTCutSim.unreadableCount = 0;
        _SSFFSUTCutMount(&vol);
        if (result) _SSFFSUTCutApply(&m, &st);
        _SSFFSUTCutCheck(&vol, &m, NULL);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(hasFull && hasReclaimWrite);
    SSFFSSimDeInit(&_ssfFSUTCutSim);
    _ssfFSUTKeyOpt = NULL;
    return cases;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the power-cut suite plain and encrypted at busy 0, 1 and 3 (D110, FS-V05 D130 b).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTPowerCutsBusy(void)
{
    uint32_t cases0;
    uint32_t cases;

    /* Plain data is one program per extent (D110); any busy count gives the same ops within */
    /* a call, so busy 1 and 3 run the same cases (36.2). Busy 0 may run more: its erases    */
    /* finish inside the calls, and a finish is a cut point too                              */
    cases0 = _SSFFSUTPowerCuts(NULL, 0, false);
    SSF_ASSERT(cases0 > 600u);
    cases = _SSFFSUTPowerCuts(NULL, 1u, false);
    SSF_ASSERT((cases > (cases0 / 2u)) && (cases == _SSFFSUTPowerCuts(NULL, 3u, false)));
    cases = _SSFFSUTPowerCuts(NULL, 1u, true);
    SSF_ASSERT(cases > 300u);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    cases0 = _SSFFSUTPowerCuts(_ssfFSUTKey, 0, false);
    SSF_ASSERT(cases0 > 1000u);
    cases = _SSFFSUTPowerCuts(_ssfFSUTKey, 1u, false);
    SSF_ASSERT((cases > (cases0 / 2u)) && (cases == _SSFFSUTPowerCuts(_ssfFSUTKey, 3u, false)));
    cases = _SSFFSUTPowerCuts(_ssfFSUTKey, 1u, true);
    SSF_ASSERT(cases > 300u);
#endif
}

#if SSF_FS_UT_STD && SSF_FS_UT_WORK_64
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a device failure (D86) and a power cut (R01) at every op of a replace and remove;  */
/* after a failure RAM reads as the next Mount does (audit 3 S11).                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWriteFaults(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSOutcome_t older;
    SSFFSSimCut_t kind;
    size_t readLen;
    uint32_t k;
    uint32_t olders = 0;
    bool result;
    const size_t big = 5000;

    /* Old volume: "o" and a two-extent "f" (seed 1) */
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "o", 50, 9, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", big, 1, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    /* Device failure at op k: DEVICE, old data intact, a retry succeeds, Mount agrees */
    for (k = 0; ; k++)
    {
        SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
        _SSFFSUTRestore(&vol);
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        result = SSFFSWriteFile(&vol, "f", _SSFFSUTPattern(big, 2), big, &outcome);
        if (result) { SSFFSUnmount(&vol); break; }
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);

        /* Old data; OLDER_VERSION once a slot of the new version is on flash, exactly as */
        /* Mount reads it (audit 3 S11)                                                     */
        SSF_ASSERT(SSFFSReadFile(&vol, "f", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                                 &older));
        SSF_ASSERT((older == SSF_FS_OUTCOME_OK) || (older == SSF_FS_OUTCOME_OLDER_VERSION));
        if (older == SSF_FS_OUTCOME_OLDER_VERSION) olders++;
        _SSFFSUTCheckRead(&vol, "f", big, 1, older);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "f", big, 1, older);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "f", big, 2, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, "f", big, 2, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "f", big, 2, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "o", 50, 9, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(k > 3u);                    /* Two extents: slot and data each (D110) */
    SSF_ASSERT(olders > 0u);

    /* Power cut at op k of a replace: after Mount "f" is old or new, "o" unchanged, and the */
    /* volume still takes writes */
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
            _SSFFSUTRestore(&vol);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            result = SSFFSWriteFile(&vol, "f", _SSFFSUTPattern(big, 2), big, &outcome);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            if (result) break;
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _SSFFSUTCheckRead(&vol, "o", 50, 9, SSF_FS_OUTCOME_OK);
            SSF_ASSERT(SSFFSReadFile(&vol, "f", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                                     &outcome));
            SSF_ASSERT(readLen == big);
            if (memcmp(_ssfFSUTRead, _SSFFSUTPattern(big, 1), big) != 0)
            {
                SSF_ASSERT(memcmp(_ssfFSUTRead, _SSFFSUTPattern(big, 2), big) == 0);
                SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
            }
            SSF_ASSERT(_SSFFSUTWrite(&vol, "f", big, 3, SSF_FS_OUTCOME_OK));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckRead(&vol, "f", big, 3, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k > 3u);

        /* Power cut at op k of a remove: "f" is old or absent */
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < 10u);
            _SSFFSUTRestore(&vol);
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            result = SSFFSRemove(&vol, "f", &outcome);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            if (result) break;
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
            _SSFFSUTCheckRead(&vol, "o", 50, 9, SSF_FS_OUTCOME_OK);
            if (SSFFSReadFile(&vol, "f", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen, &outcome))
            { _SSFFSUTCheckRead(&vol, "f", big, 1, SSF_FS_OUTCOME_OK); }
            else SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
            SSF_ASSERT(SSFFSRemove(&vol, "f", NULL));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckAbsent(&vol, "f");
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(k == 1u);
    }
}
#endif /* SSF_FS_UT_STD && SSF_FS_UT_WORK_64 */

#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Logs a step of _SSFFSUTNullRun(): its result, a value it gives, and a CRC of the flash.       */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FS_ENABLE_STORAGE_SIM == 1
#define SSF_FS_UT_NULL_DATA \
    (((SSF_FS_SECTOR_SIZE / 4u) < SSF_FS_MAX_FILE_SIZE) ? (SSF_FS_SECTOR_SIZE / 4u) : \
                                                           SSF_FS_MAX_FILE_SIZE)
/* Writes that fill seven sectors; a tiny file still takes a slot */
#define SSF_FS_UT_NULL_COUNT ((7u * (size_t)SSF_FS_SECTOR_SIZE) / \
                              SSF_MAX(SSF_FS_UT_NULL_DATA, SSF_FS_SLOT_REGION))
#define SSF_FS_UT_NULL_FILES ((SSF_FS_MAX_FILES < 5u) ? SSF_FS_MAX_FILES : 5u)
#define SSF_FS_UT_NULL_LAST ((SSF_FS_UT_NULL_FILES < 3u) ? "a" : "c")
#define SSF_FS_UT_NULL_SECTORS ((SSF_FS_MAX_SECTORS < SSF_FS_UT_SECTORS) ? \
                                SSF_FS_MAX_SECTORS : SSF_FS_UT_SECTORS)
#define SSF_FS_UT_NULL_LOG ((SSF_FS_UT_NULL_COUNT * 3u) + 300u)
static void _SSFFSUTNullStep(uint32_t *log, size_t *n, bool result, uint32_t value)
{
    SSF_ASSERT((*n + 3u) <= SSF_FS_UT_NULL_LOG);
    log[(*n)++] = result ? 1u : 0u;
    log[(*n)++] = value;
    log[(*n)++] = SSFCRC32(_ssfFSUTMem, (uint32_t)sizeof(_ssfFSUTMem), 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs one fixed script on fresh flash, with every optional output given or, when isNull, NULL; */
/* logs each step. Returns the number of entries logged.                                         */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_OPT(p) (isNull ? NULL : (p))
static size_t _SSFFSUTNullRun(bool isNull, uint32_t *log)
{
    static const uint8_t seed[SSF_PRNG_ENTROPY_SIZE] = { 0x4eu, 0x55u };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    static uint8_t data[SSF_FS_UT_NULL_DATA];
    static uint8_t buf[SSF_FS_UT_NULL_DATA];
    char name[SSF_FS_NAME_MAX_LEN + 1];
    const uint8_t *key = NULL;
    size_t keyLen = 0;
    size_t len;
    size_t n = 0;
    size_t i;
    bool more;

#if SSF_FS_ENABLE_ENCRYPTION == 1
    key = _ssfFSUTKey;
    keyLen = sizeof(_ssfFSUTKey);
#endif
    /* The same device both runs: same seed, blank memory */
    memset(&vol, 0, sizeof(vol));
    if (_ssfFSUTSimUp) SSFFSSimDeInit(&_ssfFSUTSim);
    memset(&_ssfFSUTSim, 0, sizeof(_ssfFSUTSim));
    SSFFSSimInit(&_ssfFSUTSim, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS,
                 SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT, NULL);
    SSFFSSimSetSeed(&_ssfFSUTSim, seed, sizeof(seed));
    _ssfFSUTSimUp = true;

    _SSFFSUTNullStep(log, &n, SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_NULL_SECTORS, key, keyLen,
                     (key == NULL) ? NULL : _ssfFSUTSalt, SSF_FS_UT_OPT(&outcome)), 0);
    _SSFFSUTNullStep(log, &n, SSFFSMount(&vol, &_ssfFSUTSim, SSF_FS_UT_NULL_SECTORS, key, keyLen,
                     SSF_FS_UT_OPT(&outcome)), 0);
    /* Versions of five files over seven sectors, leaving work for reclaim; the last one again,   */
    /* UNCHANGED                                                                                  */
    for (i = 0; i < SSF_FS_UT_NULL_COUNT; i++)
    {
        memset(data, (int)(0x30u + i), sizeof(data));
        name[0] = (char)('a' + (i % SSF_FS_UT_NULL_FILES));
        name[1] = 0;
        len = (sizeof(data) > 7u) ? (sizeof(data) - (i % 7u)) : sizeof(data);
        _SSFFSUTNullStep(log, &n, SSFFSWriteFile(&vol, name, data, len,
                         SSF_FS_UT_OPT(&outcome)), (uint32_t)i);
    }
    _SSFFSUTNullStep(log, &n, SSFFSWriteFile(&vol, name, data, len, SSF_FS_UT_OPT(&outcome)), 0);
    /* Reads: found, not found, buffer too small; sizes */
    len = 0;
    _SSFFSUTNullStep(log, &n, SSFFSReadFile(&vol, "a", buf, sizeof(buf), &len,
                     SSF_FS_UT_OPT(&outcome)), (uint32_t)len);
    _SSFFSUTNullStep(log, &n, SSFFSReadFile(&vol, "z", buf, sizeof(buf), &len,
                     SSF_FS_UT_OPT(&outcome)), 0);
    _SSFFSUTNullStep(log, &n, SSFFSReadFile(&vol, "b", buf, 1, &len, SSF_FS_UT_OPT(&outcome)), 0);
    len = 0;
    _SSFFSUTNullStep(log, &n, SSFFSSize(&vol, "c", &len, SSF_FS_UT_OPT(&outcome)), (uint32_t)len);
    _SSFFSUTNullStep(log, &n, SSFFSSize(&vol, "z", &len, SSF_FS_UT_OPT(&outcome)), 0);
    /* The list, to its end */
    name[0] = 0;
    for (i = 0; i < 8u; i++)
    {
        bool isNext = SSFFSListNext(&vol, name, sizeof(name), SSF_FS_UT_OPT(&len),
                                    SSF_FS_UT_OPT(&outcome));

        _SSFFSUTNullStep(log, &n, isNext, (uint32_t)(uint8_t)name[0]);
        if (isNext == false) break;
    }
    /* Removes, of a file and of none; reclaim steps; a new Mount */
    _SSFFSUTNullStep(log, &n, SSFFSRemove(&vol, "b", SSF_FS_UT_OPT(&outcome)), 0);
    _SSFFSUTNullStep(log, &n, SSFFSRemove(&vol, "z", SSF_FS_UT_OPT(&outcome)), 0);
    for (i = 0; i < 16u; i++)
    {
        _SSFFSUTNullStep(log, &n, SSFFSReclaim(&vol, SSF_FS_UT_OPT(&more),
                         SSF_FS_UT_OPT(&outcome)), 0);
    }
    SSFFSUnmount(&vol);
    _SSFFSUTNullStep(log, &n, SSFFSMount(&vol, &_ssfFSUTSim, SSF_FS_UT_NULL_SECTORS, key, keyLen,
                     SSF_FS_UT_OPT(&outcome)), 0);
    len = 0;
    _SSFFSUTNullStep(log, &n, SSFFSReadFile(&vol, SSF_FS_UT_NULL_LAST, buf, sizeof(buf), &len,
                     SSF_FS_UT_OPT(&outcome)), (uint32_t)len);
    SSFFSUnmount(&vol);
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that NULL for every optional output changes no result and no flash byte (C01).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTNullOutputs(void)
{
    static uint32_t given[SSF_FS_UT_NULL_LOG];
    static uint32_t none[SSF_FS_UT_NULL_LOG];
    size_t nGiven;
    size_t i;

    nGiven = _SSFFSUTNullRun(false, given);
    SSF_ASSERT(_SSFFSUTNullRun(true, none) == nGiven);
    for (i = 0; i < nGiven; i++) SSF_ASSERT(given[i] == none[i]);
    /* The script did its work: Format and Mount, and the last read, succeeded */
    SSF_ASSERT((given[0] == 1u) && (given[3] == 1u));
    SSF_ASSERT((given[nGiven - 3u] == 1u) || (SSF_FS_UT_ROOMY == 0));
}
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* A call that must trap with outcome, preset to MAX, unchanged (C02) */
#define SSF_FS_UT_TRAP(call) \
    do { SSF_ASSERT_TEST(call); SSF_ASSERT(outcome == SSF_FS_OUTCOME_MAX); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of the per-file and per-volume functions.                   */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FS_ENABLE_STORAGE_SIM == 1
static void _SSFFSUTFileDBC(void)
{
    SSFFSVol_t vol;
    SSFFSVol_t unmounted;
    SSFFSVol_t cleared;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    uint8_t buf[8];
    size_t len;
    size_t j;
    bool more;
    char name[SSF_FS_NAME_MAX_LEN + 1];

    memset(&unmounted, 0, sizeof(unmounted));
    memset(&vol, 0, sizeof(vol));
    _SSFFSUTFormatted();
    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));

    /* Traps change no flash and no output (C02): the outcome is checked after each trap,      */
    /* the other outputs and the flash counters after all of them                               */
    outcome = SSF_FS_OUTCOME_MAX;
    len = 0x5a5au;
    memset(buf, 0xa5, sizeof(buf));
    SSFFSSimGetCounters(&_ssfFSUTSim, &before);

    /* Volume must be mounted: NULL, zeroed, or a mounted volume's bytes with its mark cleared  */
    /* (its port ctx valid, so only the module's own check stops a write)                       */
    memcpy(&cleared, &vol, sizeof(cleared));
    cleared.magic = 0;
    SSF_FS_UT_TRAP(SSFFSWriteFile(&cleared, "a", buf, sizeof(buf), &outcome));
    SSF_FS_UT_TRAP(SSFFSRemove(&cleared, "a", &outcome));
    SSF_FS_UT_TRAP(SSFFSReclaim(&cleared, &more, &outcome));
    SSF_ASSERT_TEST(SSFFSStat(NULL, &stat));
    SSF_ASSERT_TEST(SSFFSStat(&unmounted, &stat));
    SSF_ASSERT_TEST(SSFFSStat(&vol, NULL));
    SSF_FS_UT_TRAP(SSFFSReadFile(&unmounted, "a", buf, sizeof(buf), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSWriteFile(&unmounted, "a", buf, sizeof(buf), &outcome));
    SSF_FS_UT_TRAP(SSFFSSize(&unmounted, "a", &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSRemove(&unmounted, "a", &outcome));
    name[0] = 0;
    SSF_FS_UT_TRAP(SSFFSListNext(&unmounted, name, sizeof(name), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSReclaim(&unmounted, &more, &outcome));
    SSF_FS_UT_TRAP(SSFFSReclaim(NULL, &more, &outcome));

    /* Names: 1..15 characters from A-Z a-z 0-9 . _ - */
    SSF_FS_UT_TRAP(SSFFSReadFile(&vol, NULL, buf, sizeof(buf), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSReadFile(&vol, "", buf, sizeof(buf), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSReadFile(&vol, "0123456789abcdef", buf, sizeof(buf), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSReadFile(&vol, "a/b", buf, sizeof(buf), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSReadFile(&vol, "a b", buf, sizeof(buf), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSWriteFile(&vol, "", buf, sizeof(buf), &outcome));
    SSF_FS_UT_TRAP(SSFFSWriteFile(&vol, "a*", buf, sizeof(buf), &outcome));
    SSF_FS_UT_TRAP(SSFFSSize(&vol, "", &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSSize(&vol, "\x7f", &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSRemove(&vol, NULL, &outcome));
    SSF_FS_UT_TRAP(SSFFSRemove(&vol, "0123456789abcdef", &outcome));

    /* Required pointers and sizes */
    SSF_FS_UT_TRAP(SSFFSReadFile(&vol, "a", NULL, sizeof(buf), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSReadFile(&vol, "a", buf, sizeof(buf), NULL, &outcome));
    SSF_FS_UT_TRAP(SSFFSWriteFile(&vol, "a", NULL, sizeof(buf), &outcome));
    SSF_FS_UT_TRAP(SSFFSWriteFile(&vol, "a", buf, SSF_FS_MAX_FILE_SIZE + 1u, &outcome));
    SSF_FS_UT_TRAP(SSFFSSize(&vol, "a", NULL, &outcome));
    SSF_FS_UT_TRAP(SSFFSListNext(&vol, NULL, sizeof(name), &len, &outcome));
    SSF_FS_UT_TRAP(SSFFSListNext(&vol, name, sizeof(name) - 1u, &len, &outcome));
    memcpy(name, "a*", 3);
    SSF_FS_UT_TRAP(SSFFSListNext(&vol, name, sizeof(name), &len, &outcome));
    SSFFSSimGetCounters(&_ssfFSUTSim, &after);
    SSF_ASSERT((after.programs == before.programs) && (after.erases == before.erases));
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_MAX) && (len == 0x5a5au));
    for (j = 0; j < sizeof(buf); j++) SSF_ASSERT(buf[j] == 0xa5u);

    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Endurance (FS-V03, D56, D98..D100): seeded hot-file workloads with cold files present. Checks */
/* the erase-count spread over the cycling sectors (D98), write amplification against the       */
/* expected bytes (D99), header erase counts against the simulator's, and contents at every     */
/* remount. With SSF_FS_ENDURANCE_TEST the long run prints a report (28.3).                     */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_END_SECTORS (8u)           /* Short run volume (in the cut-suite memory) */
#define SSF_FS_UT_END_HOT_MAX (8u)
#define SSF_FS_UT_END_REMOUNT (1000u)        /* Ops between remount checks */
/* D99: programmed <= 1.10 x expected. With a larger SSF_FS_MIN_EXTENT files leave gaps, and     */
/* reclaim copies more: 1.15 measured at most, from 1024 up (C9-05)                              */
#define SSF_FS_UT_END_WA_PCT ((SSF_FS_MIN_EXTENT <= 256u) ? 110u : 120u)
#if SSF_FS_ENDURANCE_TEST == 1
#define SSF_FS_UT_END_MAX_SECTORS (32u)
static uint8_t _ssfFSUTEndMem[SSF_FS_UT_END_MAX_SECTORS * SSF_FS_SECTOR_SIZE];
#else
#define SSF_FS_UT_END_MAX_SECTORS (SSF_FS_UT_END_SECTORS)
#endif

typedef struct
{
    uint32_t ops;                            /* Writes plus removes */
    uint16_t sectors;
    uint8_t coldFiles;
    uint16_t coldLen;
    uint8_t hotFiles;
    uint16_t hotMin;
    uint16_t hotMax;
    uint16_t removeEvery;                    /* 0: none, else every n-th op is a Remove */
    uint16_t spread;                         /* D98: most max - min over the cycling sectors */
} SSFFSUTEndWork_t;

typedef struct
{
    bool exists[SSF_FS_UT_END_HOT_MAX];
    uint16_t len[SSF_FS_UT_END_HOT_MAX];
    uint8_t seed[SSF_FS_UT_END_HOT_MAX];
    uint32_t hdrStart[SSF_FS_UT_END_MAX_SECTORS];  /* Header erase counts at the run start */
    uint32_t simStart[SSF_FS_UT_END_MAX_SECTORS];  /* Simulator erase counts at the run start */
    bool coldStart[SSF_FS_UT_END_MAX_SECTORS];     /* Held a cold extent at the run start */
    uint16_t coldStartCount;                       /* Sectors with coldStart set */
} SSFFSUTEndModel_t;

static SSFFSSim_t _ssfFSUTEndSim;
static uint32_t _ssfFSUTEndErase[SSF_FS_UT_END_MAX_SECTORS];

/* Short run (D100): 50,000 ops on a plain 8-sector volume */
static const SSFFSUTEndWork_t _ssfFSUTEndShort[] =
{
    { 25000ul, SSF_FS_UT_END_SECTORS, 3u, 4000u, 1u, 1024u, 1024u, 0u, 2u },
    { 20000ul, SSF_FS_UT_END_SECTORS, 2u, 4000u, 4u, 16u, 2500u, 50u, 16u },
    { 5000ul, SSF_FS_UT_END_SECTORS, 0u, 0u, 8u, 64u, 64u, 0u, 2u },
};

/* --------------------------------------------------------------------------------------------- */
/* Marks in sec[] the sectors holding an extent of a cold file ("c00".."c<n>").                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEndColdSectors(const SSFFSVol_t *vol, uint8_t coldFiles, bool *sec)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    const SSFFSEntry_t *ent;
    uint8_t f;
    uint8_t x;

    memset(sec, 0, SSF_FS_UT_END_MAX_SECTORS * sizeof(bool));
    for (f = 0; f < coldFiles; f++)
    {
        _SSFFSUTName(name, 'c', f);
        ent = _SSFFSUTEntry(vol, name);
        SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_HAS_CURRENT));
        for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->current); x++)
        { sec[ent->current.ext[x].sector] = true; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the bytes nameStr's current version programmed (D99): per extent, its slot and its    */
/* data padded to the program unit.                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTEndFileBytes(const SSFFSVol_t *vol, const char *nameStr)
{
    const SSFFSEntry_t *ent = _SSFFSUTEntry(vol, nameStr);
    uint8_t buf[SSF_FS_SLOT_SIZE];
    SSFFSSlot_t slot;
    uint32_t bytes = 0;
    uint8_t x;

    SSF_ASSERT((ent != NULL) && (ent->flags & SSF_FS_ENTRY_HAS_CURRENT));
    for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->current); x++)
    {
        SSF_ASSERT(SSFFSSimRead(&_ssfFSUTEndSim,
                                ((uint32_t)ent->current.ext[x].sector * SSF_FS_SECTOR_SIZE) +
                                SSF_FS_HEADER_REGION +
                                ((uint32_t)ent->current.ext[x].slot * SSF_FS_SLOT_REGION),
                                buf, sizeof(buf)));
        SSF_ASSERT(_SSFFSSlotDecodeForTest(buf, sizeof(buf), &slot));
        bytes += SSF_FS_SLOT_PROG_SIZE + SSF_FS_ROUND_UP_PU((uint32_t)slot.length);
    }
    return bytes;
}

/* --------------------------------------------------------------------------------------------- */
/* Remounts vol and checks it: Mount writes nothing; header erase counts and Stat min/max follow */
/* the simulator's counts; hot files match m; cold files are intact.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEndRemount(SSFFSVol_t *vol, const SSFFSUTEndWork_t *w,
                               const SSFFSUTEndModel_t *m)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    uint32_t mn = 0xfffffffful;
    uint32_t mx = 0;
    size_t len;
    uint16_t i;
    uint8_t f;

    SSFFSUnmount(vol);
    SSFFSSimGetCounters(&_ssfFSUTEndSim, &c0);
    memset(vol, 0, sizeof(SSFFSVol_t));
    SSF_ASSERT(SSFFSMount(vol, &_ssfFSUTEndSim, w->sectors, _ssfFSUTKeyOpt,
                          SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSFFSSimGetCounters(&_ssfFSUTEndSim, &c1);
    SSF_ASSERT((c1.programs == c0.programs) && (c1.erases == c0.erases));

    for (i = 0; i < w->sectors; i++)
    {
        SSF_ASSERT(vol->sector[i].eraseCount ==
                   (m->hdrStart[i] + (_ssfFSUTEndErase[i] - m->simStart[i])));
        mn = SSF_MIN(mn, vol->sector[i].eraseCount);
        mx = SSF_MAX(mx, vol->sector[i].eraseCount);
    }
    SSFFSStat(vol, &stat);
    SSF_ASSERT((stat.minEraseCount == mn) && (stat.maxEraseCount == mx));

    for (f = 0; f < w->hotFiles; f++)
    {
        _SSFFSUTName(name, 'h', f);
        if (m->exists[f])
        {
            SSF_ASSERT(SSFFSReadFile(vol, name, _ssfFSUTRead, sizeof(_ssfFSUTRead), &len,
                                     &outcome));
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) && (len == m->len[f]));
            SSF_ASSERT(memcmp(_ssfFSUTRead, _SSFFSUTPattern(len, m->seed[f]), len) == 0);
        }
        else
        {
            SSF_ASSERT(SSFFSSize(vol, name, &len, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
        }
    }
    for (f = 0; f < w->coldFiles; f++)
    {
        _SSFFSUTName(name, 'c', f);
        SSF_ASSERT(SSFFSReadFile(vol, name, _ssfFSUTRead, sizeof(_ssfFSUTRead), &len, &outcome));
        SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) && (len == w->coldLen));
        SSF_ASSERT(memcmp(_ssfFSUTRead, _SSFFSUTPattern(len, (uint8_t)(0xc0u + f)), len) == 0);
    }
}

static uint32_t _ssfFSUTEndBusy;      /* Erase busy polls of the endurance runs; pumped if > 0 */

/* --------------------------------------------------------------------------------------------- */
/* Runs workload w on a fresh volume of memory mem (with the helpers' key) and asserts D98, D99, */
/* the erase-count cross-checks and contents. If isReport, FULL is allowed when the write does   */
/* not fit (len > Stat maxWriteBytes) and the report is printed.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEndRun(const SSFFSUTEndWork_t *w, uint8_t *mem, size_t memSize,
                           bool isReport)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    static SSFFSUTEndModel_t m;
    bool coldEnd[SSF_FS_UT_END_MAX_SECTORS];
    bool coldNow[SSF_FS_UT_END_MAX_SECTORS];
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSVol_t vol;
    uint64_t expected = 0;
#if SSF_FS_ENDURANCE_TEST == 1
    uint64_t appBytes = 0;
    uint32_t full = 0;
#endif
    uint64_t programmed;
    uint64_t erases;
    uint32_t state = 0x6b8b4567ul;
    uint32_t mn = 0xfffffffful;
    uint32_t mx = 0;
    uint32_t never = 0;
    uint32_t n;
    uint32_t recBytes;
    uint32_t op;
    bool isColdMoved = false;
    uint16_t len;
    uint16_t i;
    uint8_t f;

    SSF_REQUIRE((w->sectors <= SSF_FS_UT_END_MAX_SECTORS) && (w->hotFiles > 0) &&
                (w->hotFiles <= SSF_FS_UT_END_HOT_MAX) && (w->hotMin <= w->hotMax));
    SSF_REQUIRE(memSize >= ((size_t)w->sectors * SSF_FS_SECTOR_SIZE));

    /* Fresh volume with the cold files */
    memset(&m, 0, sizeof(m));
    memset(_ssfFSUTEndErase, 0, sizeof(_ssfFSUTEndErase));
    memset(mem, 0xff, (size_t)w->sectors * SSF_FS_SECTOR_SIZE);
    memset(&_ssfFSUTEndSim, 0, sizeof(_ssfFSUTEndSim));
    SSFFSSimInit(&_ssfFSUTEndSim, mem, memSize, w->sectors, SSF_FS_SECTOR_SIZE,
                 SSF_FS_PROGRAM_UNIT, _ssfFSUTEndErase);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTEndSim, w->sectors, _ssfFSUTKeyOpt,
                           SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), SSF_FS_UT_SALT(_ssfFSUTKeyOpt),
                           NULL));
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTEndSim, w->sectors, _ssfFSUTKeyOpt,
                          SSF_FS_UT_KEY_LEN(_ssfFSUTKeyOpt), &outcome));
    SSFFSSimSetEraseBusy(&_ssfFSUTEndSim, _ssfFSUTEndBusy);
    for (f = 0; f < w->coldFiles; f++)
    {
        _SSFFSUTName(name, 'c', f);
        SSF_ASSERT(SSFFSWriteFile(&vol, name, _SSFFSUTPattern(w->coldLen, (uint8_t)(0xc0u + f)),
                                  w->coldLen, &outcome));
    }
    _SSFFSUTEndColdSectors(&vol, w->coldFiles, m.coldStart);
    for (i = 0; i < w->sectors; i++)
    {
        if (m.coldStart[i]) m.coldStartCount++;
        m.hdrStart[i] = vol.sector[i].eraseCount;
        m.simStart[i] = _ssfFSUTEndErase[i];
    }
    SSFFSSimGetCounters(&_ssfFSUTEndSim, &c0);

    /* Hot ops: a write of a seeded length and contents, or every removeEvery-th op a remove */
    for (op = 1; op <= w->ops; op++)
    {
        f = (uint8_t)(_SSFFSUTRand(&state) % w->hotFiles);
        _SSFFSUTName(name, 'h', f);
        if ((w->removeEvery != 0) && ((op % w->removeEvery) == 0))
        {
            SSF_ASSERT(SSFFSRemove(&vol, name, &outcome));
            SSF_ASSERT(outcome == (m.exists[f] ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_NOT_FOUND));
            if (m.exists[f]) expected += 2u * SSF_FS_SLOT_PROG_SIZE;   /* Tombstone pair (D97) */
            m.exists[f] = false;
        }
        else
        {
            len = (uint16_t)(w->hotMin + (_SSFFSUTRand(&state) % (w->hotMax - w->hotMin + 1u)));
            n = (uint8_t)op;
            if (SSFFSWriteFile(&vol, name, _SSFFSUTPattern(len, (uint8_t)n), len, &outcome))
            {
                if (outcome == SSF_FS_OUTCOME_OK)
                {
                    recBytes = _SSFFSUTEndFileBytes(&vol, name);
                    SSF_ASSERT(recBytes > len);   /* The data and at least one slot (C9-16) */
                    expected += recBytes;
                }
                else SSF_ASSERT(outcome == SSF_FS_OUTCOME_UNCHANGED);
#if SSF_FS_ENDURANCE_TEST == 1
                appBytes += len;
#endif
                m.exists[f] = true;
                m.len[f] = len;
                m.seed[f] = (uint8_t)n;
            }
            else
            {
                SSF_ASSERT(isReport && (outcome == SSF_FS_OUTCOME_FULL));
                SSFFSStat(&vol, &stat);
                SSF_ASSERT(stat.maxWriteBytes < len);
#if SSF_FS_ENDURANCE_TEST == 1
                full++;
#endif
            }
        }
        if (_ssfFSUTEndBusy > 0) _SSFFSUTPump(&vol);

        /* Cold data moved if its sectors ever differ from the start: it may move back later */
        if (isColdMoved == false)
        {
            _SSFFSUTEndColdSectors(&vol, w->coldFiles, coldNow);
            isColdMoved = (memcmp(coldNow, m.coldStart, sizeof(coldNow)) != 0);
        }
        if ((op % SSF_FS_UT_END_REMOUNT) == 0) _SSFFSUTEndRemount(&vol, w, &m);
    }
    _SSFFSUTEndRemount(&vol, w, &m);
    SSFFSSimGetCounters(&_ssfFSUTEndSim, &c1);

    /* D98: spread over the cycling sectors; a never-erased sector holds cold data (a cold     */
    /* extent may have moved there when its sector was reclaimed), and there are no more of     */
    /* them than sectors that started with cold data. The long run (isReport) only reports      */
    /* D98 and D99 (D56): with cold data moving, its spread has no fixed bound. So too a busy   */
    /* run whose cold data moved at any op (FS-V05): D124 keeps a write out of the erasing      */
    /* sector, a hot file may then span two sectors, and greedy reclaim may take a cold sector, */
    /* which starts behind and catches up while a hot sector waits; the cold data may move back */
    /* before the run ends. Cold files that leave gaps too small for a large SSF_FS_MIN_EXTENT  */
    /* are moved too (C9-05).                                                                   */
    _SSFFSUTEndColdSectors(&vol, w->coldFiles, coldEnd);
    for (i = 0; i < w->sectors; i++)
    {
        if (coldEnd[i] != m.coldStart[i]) isColdMoved = true;
        n = _ssfFSUTEndErase[i] - m.simStart[i];
        if (n == 0)
        {
            SSF_ASSERT(isReport || coldEnd[i]);
            never++;
            continue;
        }
        mn = SSF_MIN(mn, n);
        mx = SSF_MAX(mx, n);
    }
    SSF_ASSERT(never < w->sectors);
    SSF_ASSERT(isReport || (never <= m.coldStartCount));
    SSF_ASSERT(isReport || (((_ssfFSUTEndBusy > 0) || (SSF_FS_MIN_EXTENT > 256u)) &&
                            isColdMoved) || ((mx - mn) <= w->spread));

    /* D99: data programs within 1.10 x the expected bytes; each erase also programs the header */
    /* region (two header copies, two obsolete units)                                            */
    erases = c1.erases - c0.erases;
    SSF_ASSERT((c1.bytesProgrammed - c0.bytesProgrammed) >= (erases * SSF_FS_HEADER_REGION));
    programmed = (c1.bytesProgrammed - c0.bytesProgrammed) - (erases * SSF_FS_HEADER_REGION);
    SSF_ASSERT(programmed >= expected);
    SSF_ASSERT(isReport || ((programmed * 100u) <= (expected * SSF_FS_UT_END_WA_PCT)));

#if SSF_FS_ENDURANCE_TEST == 1
    if (isReport)
    {
        uint64_t sum = 0;

        for (i = 0; i < w->sectors; i++) sum += _ssfFSUTEndErase[i] - m.simStart[i];
        printf("ssffs endurance P=%u %s %2u sectors, %u cold x %u B, %u hot %u..%u B%s: "
               "%lu ops, FULL %lu\n",
               (unsigned int)SSF_FS_PROGRAM_UNIT, (_ssfFSUTKeyOpt != NULL) ? "enc  " : "plain",
               (unsigned int)w->sectors, (unsigned int)w->coldFiles, (unsigned int)w->coldLen,
               (unsigned int)w->hotFiles, (unsigned int)w->hotMin, (unsigned int)w->hotMax,
               (w->removeEvery != 0) ? " + removes" : "", (unsigned long)w->ops,
               (unsigned long)full);
        printf("  erases cycling min %lu max %lu, mean (all) %.1f, never erased %lu "
               "(cold at start %u); "
               "WA %.3f (data %.3f); reclaim copies %llu B; erases/op %.4f; "
               "life at 100k cycles, 1 op/min: %.1f years\n",
               (unsigned long)mn, (unsigned long)mx, (double)sum / w->sectors,
               (unsigned long)never, (unsigned int)m.coldStartCount,
               (double)(c1.bytesProgrammed - c0.bytesProgrammed) / (double)appBytes,
               (double)expected / (double)appBytes,
               (unsigned long long)(programmed - expected), (double)erases / w->ops,
               100000.0 / (((double)mx / w->ops) * 525600.0));
    }
#else
    (void)isReport;
#endif
    SSFFSUnmount(&vol);
    SSFFSSimDeInit(&_ssfFSUTEndSim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests endurance: the short run (D100); with SSF_FS_ENDURANCE_TEST the long run report.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEndurance(void)
{
    uint8_t i;

    _ssfFSUTKeyOpt = NULL;
    for (_ssfFSUTEndBusy = 0; _ssfFSUTEndBusy <= 2u; _ssfFSUTEndBusy += 2u)
    {
        /* Then with erases in flight, pumped after every op (FS-V05): the same bounds */
        for (i = 0; i < SSF_FS_UT_COUNT(_ssfFSUTEndShort); i++)
        {
            _SSFFSUTEndRun(&_ssfFSUTEndShort[i], _ssfFSUTCutMem, sizeof(_ssfFSUTCutMem), false);
        }
    }
    _ssfFSUTEndBusy = 0;

#if SSF_FS_ENDURANCE_TEST == 1
    {
        /* Long run (28.3): the short workloads, the section 7 worked example and a 12 KB hot */
        /* file; plain and encrypted                                                          */
        static const SSFFSUTEndWork_t longRun[] =
        {
            { 2000000ul, SSF_FS_UT_END_SECTORS, 3u, 4000u, 1u, 1024u, 1024u, 0u, 2u },
            { 2000000ul, SSF_FS_UT_END_SECTORS, 2u, 4000u, 4u, 16u, 2500u, 50u, 16u },
            { 2000000ul, SSF_FS_UT_END_SECTORS, 0u, 0u, 8u, 64u, 64u, 0u, 2u },
            { 2000000ul, 32u, 20u, 3800u, 1u, 1024u, 1024u, 0u, 2u },
            { 500000ul, 16u, 1u, 4000u, 1u, 12288u, 12288u, 0u, 2u },
        };
        uint8_t k;

        for (k = 0; k < 2u; k++)
        {
#if SSF_FS_ENABLE_ENCRYPTION == 1
            _ssfFSUTKeyOpt = (k == 0) ? NULL : _ssfFSUTKey;
#else
            if (k != 0) break;
#endif
            for (i = 0; i < SSF_FS_UT_COUNT(longRun); i++)
            {
                _SSFFSUTEndRun(&longRun[i], _ssfFSUTEndMem, sizeof(_ssfFSUTEndMem), true);
            }
        }
        _ssfFSUTKeyOpt = NULL;
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Model test (D102): seeded writes, removes and app reclaims at the build's options, sizes      */
/* scaled to the volume, one op in 8 cut (clean, torn or sparse) at a seeded op; after each cut  */
/* and every 500 ops a remount checks every file against a shadow model (the cut op's file old   */
/* or new) and the _SSFFSCheckForTest walker; FULL only when the file does not fit (Stat         */
/* maxWriteBytes); every write leaves an empty sector (DR08, D101, D105) and every Remove        */
/* succeeds (D106, D107), with files up to the whole volume too.                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_MODEL_SECTORS ((SSF_FS_MAX_SECTORS < 8u) ? SSF_FS_MAX_SECTORS : 8u)
#define SSF_FS_UT_MODEL_FILES ((SSF_FS_MAX_FILES < 6u) ? SSF_FS_MAX_FILES : 6u)

typedef struct
{
    bool exists[SSF_FS_UT_MODEL_FILES];
    uint32_t len[SSF_FS_UT_MODEL_FILES];
    uint8_t seed[SSF_FS_UT_MODEL_FILES];
} SSFFSUTModelFiles_t;

/* --------------------------------------------------------------------------------------------- */
/* Names model file f: "m" plus a letter.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTModelName(char *nameStr, uint8_t f)
{
    nameStr[0] = 'm';
    nameStr[1] = (char)('a' + f);
    nameStr[2] = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Disarms any cut, powers on, remounts vol and checks it against m. cutF is the file of the op  */
/* that was cut (or -1): it may read as before or as (isNew, len, seed), and m adopts it.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTModelRemount(SSFFSVol_t *vol, SSFFSUTModelFiles_t *m, int16_t cutF,
                                 bool isNew, uint32_t len, uint8_t seed)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSOutcome_t outcome;
    size_t readLen;
    uint8_t f;
    bool ok;

    SSFFSSimCutAt(&_ssfFSUTEndSim, SSF_FS_UT_NO_CUT, SSF_FS_SIM_CUT_CLEAN);
    SSFFSSimPowerOn(&_ssfFSUTEndSim);
    SSFFSUnmount(vol);
    memset(vol, 0, sizeof(SSFFSVol_t));
    SSF_ASSERT(SSFFSMount(vol, &_ssfFSUTEndSim, SSF_FS_UT_MODEL_SECTORS, NULL, 0, &outcome));
    for (f = 0; f < SSF_FS_UT_MODEL_FILES; f++)
    {
        _SSFFSUTModelName(name, f);
        readLen = 0;
        ok = SSFFSReadFile(vol, name, _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen, &outcome);
        SSF_ASSERT(ok == ((outcome == SSF_FS_OUTCOME_OK) ||
                          (outcome == SSF_FS_OUTCOME_OLDER_VERSION)));
        if ((f == cutF) && (isNew ? (ok && (readLen == len) &&
                                     (memcmp(_ssfFSUTRead, _SSFFSUTPattern(len, seed), len) ==
                                      0)) : (ok == false)))
        {
            m->exists[f] = isNew;
            m->len[f] = len;
            m->seed[f] = seed;
            continue;
        }
        if (m->exists[f] == false)
        {
            SSF_ASSERT((ok == false) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
            continue;
        }
        SSF_ASSERT(ok && (readLen == m->len[f]));
        SSF_ASSERT(memcmp(_ssfFSUTRead, _SSFFSUTPattern(readLen, m->seed[f]), readLen) == 0);
    }
    SSF_ASSERT(_SSFFSCheckForTest(vol));
}

/* --------------------------------------------------------------------------------------------- */
/* Runs ops seeded ops on a fresh volume with files of up to the volume / (files x div) bytes;   */
/* busy > 0 leaves erases in flight and mixes in pumping, device idling and cuts between calls;  */
/* isPumped pumps to done after every op and checks the per-call bounds (FS-V05).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTModelRun(uint32_t ops, uint32_t div, uint32_t seedState, uint32_t busy,
                             bool isPumped)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    static SSFFSUTModelFiles_t m;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSVol_t vol;
    uint32_t state = seedState;
    uint32_t maxLen;
    uint32_t len;
    uint32_t kind;
    uint32_t i;
    uint32_t extra;
    uint8_t seed;
    uint8_t f;
    bool isCut;
    bool more;
    bool ok = false;
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    SSFFSStat_t pre;
    uint32_t fits = 0;
    uint32_t roomMax = 0;     /* Most free bytes before an op */
    bool isFit;
    bool isSettled = false;   /* Pumped to done since the last cut (a cut leaves no reserve) */

    maxLen = (SSF_FS_UT_MODEL_SECTORS * SSF_FS_SECTOR_SIZE) / (SSF_FS_UT_MODEL_FILES * div);
    maxLen = SSF_MIN(maxLen, SSF_FS_MAX_FILE_SIZE);
    memset(&m, 0, sizeof(m));
    memset(_ssfFSUTCutMem, 0xff, sizeof(_ssfFSUTCutMem));
    memset(&_ssfFSUTEndSim, 0, sizeof(_ssfFSUTEndSim));
    SSFFSSimInit(&_ssfFSUTEndSim, _ssfFSUTCutMem, sizeof(_ssfFSUTCutMem), SSF_FS_UT_MODEL_SECTORS,
                 SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT, NULL);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTEndSim, SSF_FS_UT_MODEL_SECTORS, NULL, 0, NULL, NULL));
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTEndSim, SSF_FS_UT_MODEL_SECTORS, NULL, 0, &outcome));
    SSFFSSimSetEraseBusy(&_ssfFSUTEndSim, busy);

    for (i = 0; i < ops; i++)
    {
        /* Busy runs only (the busy 0 runs keep their seeded sequence): between calls, pump to */
        /* done, let the device finish without a call, or cut power with an erase maybe running */
        if (busy > 0)
        {
            extra = _SSFFSUTRand(&state) % 16u;
            if (extra < 2u) _SSFFSUTPump(&vol);
            else if (extra < 4u) { while (SSFFSSimIsBusy(&_ssfFSUTEndSim)) { } }
            else if (extra == 4u)
            {
                SSFFSSimCutNow(&_ssfFSUTEndSim, (SSFFSSimCut_t)(_SSFFSUTRand(&state) %
                                                          (uint32_t)SSF_FS_SIM_CUT_MAX));
                _SSFFSUTModelRemount(&vol, &m, -1, false, 0, 0);
                SSFFSSimSetEraseBusy(&_ssfFSUTEndSim, busy);
                isSettled = false;
            }
        }
        SSFFSSimGetCounters(&_ssfFSUTEndSim, &c0);
        SSFFSStat(&vol, &pre);
        roomMax = SSF_MAX(roomMax, pre.freeBytes);
        f = (uint8_t)(_SSFFSUTRand(&state) % SSF_FS_UT_MODEL_FILES);
        kind = _SSFFSUTRand(&state) % 16u;
        len = _SSFFSUTRand(&state) % (maxLen + 1u);
        seed = (uint8_t)_SSFFSUTRand(&state);
        isCut = (_SSFFSUTRand(&state) % 8u) == 0;
        if (isCut)
        {
            SSFFSSimCutAt(&_ssfFSUTEndSim, _SSFFSUTRand(&state) % 40u,
                          (SSFFSSimCut_t)(_SSFFSUTRand(&state) %
                                                          (uint32_t)SSF_FS_SIM_CUT_MAX));
        }
        _SSFFSUTModelName(name, f);
        if (kind < 12u)
        {
            ok = SSFFSWriteFile(&vol, name, _SSFFSUTPattern(len, seed), len, &outcome);
            if (ok)
            {
                m.exists[f] = true;
                m.len[f] = len;
                m.seed[f] = seed;
                /* UNCHANGED writes nothing, so it makes no empty sector either */
                SSF_ASSERT(isCut || (outcome == SSF_FS_OUTCOME_UNCHANGED) ||
                           (_SSFFSUTEmpties(&vol) >= 1u));
            }
            else if (outcome == SSF_FS_OUTCOME_FULL)
            {
                /* maxWriteBytes 0 also when no file fits at all (a 0-byte file needs a slot) */
                SSFFSStat(&vol, &stat);
                SSF_ASSERT((stat.maxWriteBytes < len) || (len == 0));
            }
            else SSF_ASSERT(isCut && (outcome == SSF_FS_OUTCOME_DEVICE));
            if (isCut) _SSFFSUTModelRemount(&vol, &m, ok ? -1 : (int16_t)f, true, len, seed);
        }
        else if (kind < 14u)
        {
            ok = SSFFSRemove(&vol, name, &outcome);
            if (ok) m.exists[f] = false;
            else SSF_ASSERT(isCut);
            if (isCut) _SSFFSUTModelRemount(&vol, &m, ok ? -1 : (int16_t)f, false, 0, 0);
        }
        else
        {
            SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome) || isCut);
            if (isCut) _SSFFSUTModelRemount(&vol, &m, -1, false, 0, 0);
        }

        /* Pumped (32.5), with no cut since the pump (a cut can leave no reserve, which the   */
        /* next write restores first, DR08): a write that fits the free space Stat gave      */
        /* before it erases nothing, so waits for nothing (D115). A write that needs more     */
        /* (stale data only a write may drop, D87) reclaims in the call as often as it needs  */
        /* (D29); a Remove, or a write that fits, starts at most one erase, waits at most for */
        /* that one and programs at most one sector plus its own records                     */
        if (isPumped && (isCut == false))
        {
            SSFFSSimGetCounters(&_ssfFSUTEndSim, &c1);
            isFit = (kind < 12u) && ((len + SSF_FS_TAG_SIZE +
                                      (SSF_FS_MAX_EXTENTS * SSF_FS_SLOT_REGION)) <= pre.freeBytes);
            if (isFit && ok && isSettled)
            {
                SSF_ASSERT((c1.erases == c0.erases) && (c1.busyWaits == c0.busyWaits));
                fits++;
            }
            /* Not the first after a cut, which may have two sectors to erase */
            if (isSettled && (isFit || ((kind >= 12u) && (kind < 14u))))
            {
                SSF_ASSERT((c1.erases - c0.erases) <= 1u);
                SSF_ASSERT((c1.busyWaits - c0.busyWaits) <= (c1.erases - c0.erases));
                SSF_ASSERT((c1.bytesProgrammed - c0.bytesProgrammed) <=
                           (SSF_FS_SECTOR_SIZE + len + SSF_FS_TAG_SIZE +
                            (SSF_FS_MAX_EXTENTS * (SSF_FS_SLOT_REGION + SSF_FS_PROGRAM_UNIT)) +
                            ((SSF_FS_MAX_EXTENTS + 1u) * SSF_FS_HEADER_REGION)));
            }
            _SSFFSUTPump(&vol);
            isSettled = true;
        }
        else isSettled = false;
        if ((i % 500u) == 499u) _SSFFSUTModelRemount(&vol, &m, -1, false, 0, 0);
    }
    _SSFFSUTModelRemount(&vol, &m, -1, false, 0, 0);
    /* How many fit depends on the config; two small sectors may have room for none, and so may a */
    /* volume whose free space the most extents a file can have would nearly fill                 */
    SSF_ASSERT((isPumped == false) || (fits > 0) || (SSF_FS_UT_ROOMY == 0) ||
               (roomMax < (2u * (SSF_FS_TAG_SIZE + (SSF_FS_MAX_EXTENTS * SSF_FS_SLOT_REGION)))));
    SSFFSUnmount(&vol);
    SSFFSSimDeInit(&_ssfFSUTEndSim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the model (D102): a lightly filled run and one filled up to the whole volume.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTModel(void)
{
    _SSFFSUTModelRun(3000u, 3u, 0x9e3779b9ul, 0, false);
    _SSFFSUTModelRun(2000u, 1u, 0x7f4a7c15ul, 0, false);

    /* Erases in flight (FS-V05, D132 a): busy 1, 2 and 5, one of them pumped to done */
    _SSFFSUTModelRun(1500u, 3u, 0x85ebca6bul, 1u, false);
    _SSFFSUTModelRun(1500u, 1u, 0xc2b2ae35ul, 5u, false);
    _SSFFSUTModelRun(1500u, 3u, 0x27d4eb2ful, 2u, true);
}

#define SSF_FS_UT_RELOC_SECTORS (4u)
/* "a"'s sector must hold as many "b" versions as a sector without "a" (4 KB sectors, PU 1 and */
/* 16: 526 to 562 bytes), or reclaim never picks it: its reclaimable bytes tie and the lower  */
/* index wins. The setup tries this length first, then others nearby (other program units and */
/* minimum extents move the window), each for up to SSF_FS_UT_RELOC_TRIES rewrites.           */
#define SSF_FS_UT_RELOC_B_LEN (544u)
#define SSF_FS_UT_RELOC_STEP (8u)
#define SSF_FS_UT_RELOC_SPAN (32u)            /* Lengths tried each side of the first one */
#define SSF_FS_UT_RELOC_TRIES (100u)          /* Keeps seeds j + 6 below 256 */
static size_t _ssfFSUTRelocLen;               /* "b"'s length: the one the setup found */

/* --------------------------------------------------------------------------------------------- */
/* Writes "a" (100 bytes, seed 1), then rewrites "b" (_ssfFSUTRelocLen bytes, seed j) until the  */
/* next rewrite relocates "a"; leaves the volume before that write in the snapshot, unmounted.   */
/* Returns that write's seed j, and its op count in *opsOut.                                     */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSUTRelocSetup(SSFFSVol_t *vol, uint32_t *opsOut)
{
    SSFFSLoc_t loc;
    const SSFFSEntry_t *ent;
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;
    uint32_t t;
    uint8_t j;

    /* Lengths in turn: the first, then one step above, one below, two above, ... */
    for (t = 0; ; t++)
    {
        SSF_ASSERT(t <= (2u * SSF_FS_UT_RELOC_SPAN));
        _ssfFSUTRelocLen = (size_t)((t + 1u) / 2u) * SSF_FS_UT_RELOC_STEP;
        if ((t % 2u) == 0u) _ssfFSUTRelocLen = SSF_FS_UT_RELOC_B_LEN - _ssfFSUTRelocLen;
        else _ssfFSUTRelocLen = SSF_FS_UT_RELOC_B_LEN + _ssfFSUTRelocLen;

        _SSFFSUTFresh(vol, SSF_FS_UT_RELOC_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
        for (j = 2; j < SSF_FS_UT_RELOC_TRIES; j++)
        {
            SSFFSUnmount(vol);
            memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
            _SSFFSUTRestoreN(vol, SSF_FS_UT_RELOC_SECTORS);
            loc = _SSFFSUTEntry(vol, "a")->current.ext[0];
            _SSFFSUTOps(&programs, &erases);
            SSF_ASSERT(_SSFFSUTWrite(vol, "b", _ssfFSUTRelocLen, j, SSF_FS_OUTCOME_OK));
            _SSFFSUTOps(&programs2, &erases2);
            ent = _SSFFSUTEntry(vol, "a");
            if ((j > 2u) && ((ent->current.ext[0].sector != loc.sector) ||
                             (ent->current.ext[0].slot != loc.slot)))
            {
                *opsOut = (uint32_t)((programs2 - programs) + (erases2 - erases));
                SSFFSUnmount(vol);
                return j;
            }
        }
        SSFFSUnmount(vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a device failure at each op of a write whose lazy reclaim relocates another file   */
/* (audit S01): DEVICE, the index still on the intact records, the moved file and the old        */
/* version of the written one readable, a retry and later writes succeed, Mount agrees.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRelocateFaults(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSOutcome_t older;
    uint32_t ops;
    uint32_t k;
    uint32_t failed = 0;
    uint8_t j;
    uint8_t x;

    j = _SSFFSUTRelocSetup(&vol, &ops);

    /* Device failure at each op of that write */
    for (k = 0; k < ops; k++)
    {
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_RELOC_SECTORS);
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        outcome = SSF_FS_OUTCOME_MAX;
        if (SSFFSWriteFile(&vol, "b", _SSFFSUTPattern(_ssfFSUTRelocLen, j),
                           _ssfFSUTRelocLen, &outcome) == false)
        {
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            failed++;
            SSF_ASSERT(_SSFFSCheckForTest(&vol));
            _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);

            /* The old "b"; OLDER_VERSION if a slot of the new one is on flash (audit 3 S11, */
            /* where _SSFFSUTFaultSweep checks the outcome against a remount)                 */
            older = (_SSFFSUTEntry(&vol, "b")->flags & SSF_FS_ENTRY_OLDER_VERSION) ?
                    SSF_FS_OUTCOME_OLDER_VERSION : SSF_FS_OUTCOME_OK;
            _SSFFSUTCheckRead(&vol, "b", _ssfFSUTRelocLen, (uint8_t)(j - 1u), older);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", _ssfFSUTRelocLen, j, SSF_FS_OUTCOME_OK));
        }
        else SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);

        /* Later writes reclaim the victim again */
        for (x = 0; x < 6u; x++)
        {
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", _ssfFSUTRelocLen, (uint8_t)(j + 1u + x),
                                     SSF_FS_OUTCOME_OK));
            _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        }
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "b", _ssfFSUTRelocLen, (uint8_t)(j + 6u), SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* The relocation's own programs were among the failed ops */
    SSF_ASSERT((ops > 4u) && (failed > 4u));
}

/* --------------------------------------------------------------------------------------------- */
/* Flips one bit read at at, at each read of it in turn, during the write that relocates file a: */
/* the write is OK or DEVICE, a is never lost, Mount agrees. Returns how many writes refused.    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTRelocateFlipAt(SSFFSVol_t *vol, uint32_t at, uint8_t j)
{
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    uint32_t n;
    uint32_t refused = 0;

    for (n = 0; n < 6u; n++)
    {
        _SSFFSUTRestoreN(vol, SSF_FS_UT_RELOC_SECTORS);
        SSFFSSimReadFaultAt(&_ssfFSUTSim, at, n, SSF_FS_SIM_READ_FAULT_FLIP);
        outcome = SSF_FS_OUTCOME_MAX;
        if (SSFFSWriteFile(vol, "b", _SSFFSUTPattern(_ssfFSUTRelocLen, j),
                           _ssfFSUTRelocLen, &outcome) == false)
        {
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            refused++;
        }
        else SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
        SSFFSSimReadFaultAt(&_ssfFSUTSim, at, SSF_FS_UT_NO_CUT, SSF_FS_SIM_READ_FAULT_FLIP);
        _SSFFSUTCheckRead(vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(vol);
        _SSFFSUTCheckRead(vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        SSF_ASSERT(_SSFFSUTWrite(vol, "b", _ssfFSUTRelocLen, (uint8_t)(j + 1u),
                                 SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(vol);
        if (n == 0) SSF_ASSERT(counters.readFaults == 1u);
    }
    return refused;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one bit read wrong from a record's data, and from its slot, during the write that  */
/* relocates it (audit S05): each is read again, so the record is never taken as decayed.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRelocateFlip(void)
{
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSLoc_t loc;
    uint32_t ops;
    uint32_t at;
    uint8_t j;

    j = _SSFFSUTRelocSetup(&vol, &ops);
    _SSFFSUTRestoreN(&vol, SSF_FS_UT_RELOC_SECTORS);
    loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
    SSFFSUnmount(&vol);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc.sector, loc.slot), SSF_FS_SLOT_SIZE,
                                       &slot));
    at = ((uint32_t)loc.sector * SSF_FS_SECTOR_SIZE) + slot.offset;
    SSF_ASSERT(_SSFFSUTRelocateFlipAt(&vol, at, j) >= 1u);
    /* Its slot's magic: a slot that decoded at Mount is read again before it counts as decay */
    at = (uint32_t)(_SSFFSUTSlotPtr(loc.sector, loc.slot) - _ssfFSUTMem);
    (void)_SSFFSUTRelocateFlipAt(&vol, at, j);
}

#define SSF_FS_UT_SWEEP_SECTORS (6u)
#define SSF_FS_UT_SWEEP_FILES (4u)
#define SSF_FS_UT_SWEEP_STEPS (40u)

typedef struct
{
    bool isPresent[SSF_FS_UT_SWEEP_FILES];
    uint16_t len[SSF_FS_UT_SWEEP_FILES];
    uint8_t seed[SSF_FS_UT_SWEEP_FILES];
} SSFFSUTSweepModel_t;

/* --------------------------------------------------------------------------------------------- */
/* Asserts every file of the sweep volume matches m.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSweepCheck(SSFFSVol_t *vol, const SSFFSUTSweepModel_t *m)
{
    char name[3] = { 's', '0', 0 };
    uint8_t f;

    SSF_ASSERT(_SSFFSCheckForTest(vol));
    for (f = 0; f < SSF_FS_UT_SWEEP_FILES; f++)
    {
        name[1] = (char)('0' + f);
        if (m->isPresent[f])
        { _SSFFSUTCheckRead(vol, name, m->len[f], m->seed[f], SSF_FS_OUTCOME_OK); }
        else _SSFFSUTCheckAbsent(vol, name);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs sweep step s on vol (a write or a remove of one file); returns its result and outcome,   */
/* and applies it to *mOut when it succeeds.                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSUTSweepStep(SSFFSVol_t *vol, uint8_t s, SSFFSUTSweepModel_t *mOut,
                              SSFFSOutcome_t *outcome)
{
    static const uint16_t lens[] = { 40, 700, 1500, 300, 2600, 90, 1100 };
    char name[3] = { 's', '0', 0 };
    uint8_t f = (uint8_t)(s % SSF_FS_UT_SWEEP_FILES);
    uint16_t len = lens[s % (sizeof(lens) / sizeof(lens[0]))];
    bool result;

    name[1] = (char)('0' + f);
    *outcome = SSF_FS_OUTCOME_MAX;
    if ((s % 7u) == 6u)
    {
        result = SSFFSRemove(vol, name, outcome);
        if (result) mOut->isPresent[f] = false;
    }
    else
    {
        result = SSFFSWriteFile(vol, name, _SSFFSUTPattern(len, s), len, outcome);
        if (result)
        {
            mOut->isPresent[f] = true;
            mOut->len[f] = len;
            mOut->seed[f] = s;
        }
    }
    return result;
}

/* What ReadFile gives for one sweep file: outcome, length and a CRC of the bytes read */
typedef struct
{
    SSFFSOutcome_t outcome[SSF_FS_UT_SWEEP_FILES];
    size_t len[SSF_FS_UT_SWEEP_FILES];
    uint32_t crc[SSF_FS_UT_SWEEP_FILES];
} SSFFSUTSweepView_t;

/* --------------------------------------------------------------------------------------------- */
/* Fills viewOut with what ReadFile gives for every sweep file now.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSweepView(SSFFSVol_t *vol, SSFFSUTSweepView_t *viewOut)
{
    char name[3] = { 's', '0', 0 };
    size_t readLen;
    uint8_t f;

    memset(viewOut, 0, sizeof(SSFFSUTSweepView_t));
    for (f = 0; f < SSF_FS_UT_SWEEP_FILES; f++)
    {
        name[1] = (char)('0' + f);
        readLen = 0;
        memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
        (void)SSFFSReadFile(vol, name, _ssfFSUTRead, SSF_FS_MAX_FILE_SIZE, &readLen,
                            &viewOut->outcome[f]);
        viewOut->len[f] = readLen;
        viewOut->crc[f] = SSFCRC32(_ssfFSUTRead, (uint32_t)readLen, SSF_CRC32_INITIAL);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* After a failed sweep step (audit 3 S11): every file reads its content in m, the file the step */
/* wrote possibly as OLDER_VERSION; and a remount gives exactly the same answers (RAM matches    */
/* flash).                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSweepFailed(SSFFSVol_t *vol, const SSFFSUTSweepModel_t *m)
{
    SSFFSUTSweepView_t before;
    SSFFSUTSweepView_t afterMount;
    uint8_t f;

    SSF_ASSERT(_SSFFSCheckForTest(vol));
    _SSFFSUTSweepView(vol, &before);
    for (f = 0; f < SSF_FS_UT_SWEEP_FILES; f++)
    {
        if (m->isPresent[f] == false)
        {
            SSF_ASSERT(before.outcome[f] == SSF_FS_OUTCOME_NOT_FOUND);
            continue;
        }
        SSF_ASSERT((before.outcome[f] == SSF_FS_OUTCOME_OK) ||
                   (before.outcome[f] == SSF_FS_OUTCOME_OLDER_VERSION));
        SSF_ASSERT(before.len[f] == m->len[f]);
        SSF_ASSERT(before.crc[f] == SSFCRC32(_SSFFSUTPattern(m->len[f], m->seed[f]),
                                             m->len[f], SSF_CRC32_INITIAL));
    }
    _SSFFSUTRemount(vol);
    _SSFFSUTSweepView(vol, &afterMount);
    SSF_ASSERT(memcmp(&before, &afterMount, sizeof(before)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a device failure of every kind (clean, late, silent) at every op of every step of */
/* a write/remove workload (AD04, audit 3 S11): on failure the volume is consistent, files keep */
/* their content and read as a remount reads them; the step retried succeeds, Mount agrees.     */
/* Covers relocation of current extents and tombstone pairs, release steps and erases.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFaultSweep(void)
{
    const uint8_t tries = _ssffsTriesForTest;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSUTSweepModel_t m;
    SSFFSUTSweepModel_t after;
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;
    uint32_t ops;
    uint32_t k;
    uint32_t failed = 0;
    uint8_t s;
    SSFFSSimFail_t kind;
    bool result;

    memset(&m, 0, sizeof(m));
    _SSFFSUTFresh(&vol, SSF_FS_UT_SWEEP_SECTORS);
    for (s = 0; s < SSF_FS_UT_SWEEP_STEPS; s++)
    {
        /* The step's op count, from a clean run */
        SSFFSUnmount(&vol);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_SWEEP_SECTORS);
        _SSFFSUTOps(&programs, &erases);
        after = m;
        SSF_ASSERT(_SSFFSUTSweepStep(&vol, s, &after, &outcome));
        _SSFFSUTOps(&programs2, &erases2);
        ops = (uint32_t)((programs2 - programs) + (erases2 - erases));
        SSFFSUnmount(&vol);

        /* A failure of each kind at each of them: a failed step leaves RAM as the next Mount */
        /* builds it (audit 3 S11); a LATE failure whose record is complete succeeds            */
        for (kind = SSF_FS_SIM_FAIL_CLEAN; kind < SSF_FS_SIM_FAIL_MAX;
             kind = (SSFFSSimFail_t)(kind + 1))
        {
            /* With one try in a call, then with all of them (J1-04) */
            for (k = 0; k < (2u * ops); k++)
            {
                _SSFFSUTRestoreN(&vol, SSF_FS_UT_SWEEP_SECTORS);
                SSFFSSimFailKindAt(&_ssfFSUTSim, k % ops, kind);
                after = m;
                _ssffsTriesForTest = (k < ops) ? 1u : tries;
                result = _SSFFSUTSweepStep(&vol, s, &after, &outcome);
                _ssffsTriesForTest = tries;
                SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
                /* With all its tries a call gets over any one failure */
                SSF_ASSERT(result || (k < ops));
                if (result == false)
                {
                    SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
                    failed++;
                    _SSFFSUTSweepFailed(&vol, &m);
                    SSF_ASSERT(_SSFFSUTSweepStep(&vol, s, &after, &outcome));
                }
                _SSFFSUTSweepCheck(&vol, &after);
                _SSFFSUTRemount(&vol);
                _SSFFSUTSweepCheck(&vol, &after);
                SSFFSUnmount(&vol);
            }
        }

        /* Then the step for real */
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_SWEEP_SECTORS);
        SSF_ASSERT(_SSFFSUTSweepStep(&vol, s, &m, &outcome));
        _SSFFSUTSweepCheck(&vol, &m);
    }
    SSFFSUnmount(&vol);
    SSF_ASSERT(failed > 100u);
}

#define SSF_FS_UT_LAND_SECTORS (6u)

/* --------------------------------------------------------------------------------------------- */
/* Returns the program + erase ops of WriteFile (isRemove false: len pattern bytes, seed) or     */
/* Remove of nameStr from the snapshot, which is left mounted in vol unchanged.                  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSUTLandOps(SSFFSVol_t *vol, const char *nameStr, bool isRemove, size_t len,
                                uint8_t seed)
{
    SSFFSOutcome_t outcome;
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;

    _SSFFSUTRestoreN(vol, SSF_FS_UT_LAND_SECTORS);
    _SSFFSUTOps(&programs, &erases);
    if (isRemove) SSF_ASSERT(SSFFSRemove(vol, nameStr, &outcome));
    else SSF_ASSERT(SSFFSWriteFile(vol, nameStr, _SSFFSUTPattern(len, seed), len, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTOps(&programs2, &erases2);
    SSFFSUnmount(vol);
    _SSFFSUTRestoreN(vol, SSF_FS_UT_LAND_SECTORS);
    return (uint32_t)((programs2 - programs) + (erases2 - erases));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests device failures where the record lands or does not (audit 3 S11, CD01 (b)): a      */
/* write or remove is OK exactly when Mount accepts what is on flash; after a failed write that */
/* left a newer incomplete version, the file reads OLDER_VERSION before and after a remount and */
/* rewriting the old content programs (never UNCHANGED).                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTDeviceLanded(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t ops;
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;
    SSFFSSimFail_t kind;
    uint8_t pass;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FS_ENABLE_ENCRYPTION == 1
        _ssfFSUTKeyOpt = (pass == 0u) ? NULL : _ssfFSUTKey;
#else
        if (pass > 0u) break;
#endif
        _SSFFSUTFresh(&vol, SSF_FS_UT_LAND_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "cfg", 100, 1, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
        memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

        /* The write's last op (the data tail) lands, then reports failure: OK, B everywhere */
        ops = _SSFFSUTLandOps(&vol, "cfg", false, 100, 2);
        SSF_ASSERT(ops >= 2u);
        SSFFSSimFailKindAt(&_ssfFSUTSim, ops - 1u, SSF_FS_SIM_FAIL_LATE);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);

        /* Its slot (first op) lands, then reports failure: the data still goes; OK */
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_LAND_SECTORS);
        SSFFSSimFailKindAt(&_ssfFSUTSim, 0, SSF_FS_SIM_FAIL_LATE);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);

        /* The data tail does not land (CLEAN, then SILENT): DEVICE; the old content reads   */
        /* OLDER_VERSION now and after a remount; rewriting it programs, then reads OK     */
        for (kind = SSF_FS_SIM_FAIL_CLEAN; kind <= SSF_FS_SIM_FAIL_SILENT;
             kind = (SSFFSSimFail_t)(kind + 2))
        {
            _SSFFSUTRestoreN(&vol, SSF_FS_UT_LAND_SECTORS);
            SSFFSSimFailKindAt(&_ssfFSUTSim, ops - 1u, kind);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_DEVICE) == false);
            SSF_ASSERT(_SSFFSCheckForTest(&vol));
            _SSFFSUTCheckRead(&vol, "cfg", 100, 1, SSF_FS_OUTCOME_OLDER_VERSION);
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckRead(&vol, "cfg", 100, 1, SSF_FS_OUTCOME_OLDER_VERSION);
            _SSFFSUTOps(&programs, &erases);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "cfg", 100, 1, SSF_FS_OUTCOME_OK));
            _SSFFSUTOps(&programs2, &erases2);
            SSF_ASSERT(programs2 > programs);
            _SSFFSUTCheckRead(&vol, "cfg", 100, 1, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }

        /* The same failed write, then a rewrite with no remount between: the failed write      */
        /* used up its sequence, so its slot on flash does not count against the rewrite (AR03) */
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_LAND_SECTORS);
        SSFFSSimFailKindAt(&_ssfFSUTSim, ops - 1u, SSF_FS_SIM_FAIL_CLEAN);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "cfg", 100, 2, SSF_FS_OUTCOME_DEVICE) == false);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "cfg", 100, 3, SSF_FS_OUTCOME_OK));
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "cfg", 100, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);

        /* Remove's tombstone lands, then reports failure: OK, removed everywhere */
        (void)_SSFFSUTLandOps(&vol, "cfg", true, 0, 0);
        SSFFSSimFailKindAt(&_ssfFSUTSim, 0, SSF_FS_SIM_FAIL_LATE);
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRemove(&vol, "cfg", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckAbsent(&vol, "cfg");
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, "cfg");
        SSFFSUnmount(&vol);

        /* A new name: lands -> OK and present after a remount; does not -> absent everywhere */
        ops = _SSFFSUTLandOps(&vol, "n", false, 50, 3);
        SSFFSSimFailKindAt(&_ssfFSUTSim, ops - 1u, SSF_FS_SIM_FAIL_LATE);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "n", 50, 3, SSF_FS_OUTCOME_OK));
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "n", 50, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
        _SSFFSUTRestoreN(&vol, SSF_FS_UT_LAND_SECTORS);
        SSFFSSimFailKindAt(&_ssfFSUTSim, ops - 1u, SSF_FS_SIM_FAIL_SILENT);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "n", 50, 3, SSF_FS_OUTCOME_DEVICE) == false);
        _SSFFSUTCheckAbsent(&vol, "n");
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, "n");
        SSFFSUnmount(&vol);
    }
    _ssfFSUTKeyOpt = NULL;
}

#define SSF_FS_UT_EXCL_SECTORS (6u)
#define SSF_FS_UT_EXCL_WRITES (300u)
#define SSF_FS_UT_EXCL_MAX_OPS (400u)

/* --------------------------------------------------------------------------------------------- */
/* Builds the audit 2 S08 volume: "r" and "x" (100 B) in sector *aOut, "p" (1500 B) rewritten    */
/* until the active sector leaves it, then "r" removed: its tombstone is in sector *bOut != a.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTExclSetup(SSFFSVol_t *vol, uint16_t *aOut, uint16_t *bOut)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_MAX;
    uint16_t j;

    _SSFFSUTFresh(vol, SSF_FS_UT_EXCL_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(vol, "r", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(vol, "x", 100, 2, SSF_FS_OUTCOME_OK));
    *aOut = _SSFFSUTEntry(vol, "x")->current.ext[0].sector;
    SSF_ASSERT(_SSFFSUTEntry(vol, "r")->current.ext[0].sector == *aOut);
    for (j = 0; (vol->activeSector == *aOut) && (j < 20u); j++)
    { SSF_ASSERT(_SSFFSUTWrite(vol, "p", 1500, (uint8_t)j, SSF_FS_OUTCOME_OK)); }
    SSF_ASSERT(vol->activeSector != *aOut);
    SSF_ASSERT(SSFFSRemove(vol, "r", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    *bOut = _SSFFSUTEntry(vol, "r")->tomb.sector;
    SSF_ASSERT(*bOut != *aOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Rewrites "p" until sector a is excluded (asserted) and sector b, which holds "r"'s tombstone, */
/* has since been erased, or a bounded count: "r"'s tombstone must stay needed while a holds its */
/* record, and "r" stay removed after a remount. A write may fail DEVICE only as it excludes a.  */
/* Whether b is erased depends on the geometry (reclaim may cycle other sectors); the old code   */
/* released the tombstone at the first erase after a was excluded.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTExclDrive(SSFFSVol_t *vol, uint16_t a, uint16_t b)
{
    SSFFSOutcome_t outcome;
    uint32_t bErase = 0;
    size_t len;
    uint16_t j;
    uint8_t seed = 0;
    bool isExcluded = (vol->sector[a].state == SSF_FS_SECTOR_EXCLUDED);
    bool isBErased = false;

    if (isExcluded) bErase = vol->sector[b].eraseCount;
    for (j = 0; (j < SSF_FS_UT_EXCL_WRITES) && (isBErased == false); j++)
    {
        seed = (uint8_t)(50u + j);
        outcome = SSF_FS_OUTCOME_MAX;
        if (SSFFSWriteFile(vol, "p", _SSFFSUTPattern(1500, seed), 1500, &outcome) == false)
        {
            SSF_ASSERT((isExcluded == false) && (outcome == SSF_FS_OUTCOME_DEVICE) &&
                       (vol->sector[a].state == SSF_FS_SECTOR_EXCLUDED));
            seed = 0;
        }
        else SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        if ((isExcluded == false) && (vol->sector[a].state == SSF_FS_SECTOR_EXCLUDED))
        {
            isExcluded = true;
            bErase = vol->sector[b].eraseCount;
        }
        if (isExcluded && (vol->sector[b].eraseCount > bErase)) isBErased = true;
    }
    SSF_ASSERT(isExcluded);
    SSF_ASSERT((_SSFFSUTEntry(vol, "r") != NULL) &&
               (_SSFFSUTEntry(vol, "r")->flags & SSF_FS_ENTRY_TOMB_NEEDED));
    SSF_ASSERT(SSFFSSize(vol, "r", &len, &outcome) == false);

    /* The excluded sector is a data sector again at Mount: its old "r" must stay removed */
    _SSFFSUTRemount(vol);
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT((SSFFSSize(vol, "r", &len, &outcome) == false) &&
               (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    if (seed != 0) _SSFFSUTCheckRead(vol, "p", 1500, seed, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests tombstone release with a sector excluded at runtime (audit 2 S08): a live record's */
/* data unreadable during relocation excludes its sector, which still holds removed "r"'s old   */
/* record; the tombstone must outlive it, so "r" stays removed after a remount.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTExcludedTomb(void)
{
    SSFFSVol_t vol;
    uint16_t a;
    uint16_t b;

    _SSFFSUTExclSetup(&vol, &a, &b);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "x") + 10u));
    _SSFFSUTExclDrive(&vol, a, b);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim of a tombstone pair whose indexed copy is unreadable (audit 3 I09): the    */
/* redundant copy next to it is read instead, so the sector is reclaimed, not excluded, no write */
/* fails over it, and "r" stays removed after a remount. With the redundant copy unreadable too the     */
/* sector is excluded as before.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTombCopyFallback(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSLoc_t tomb;
    SSFFSSlot_t slot;
    uint8_t aState;
    uint32_t bErase;
    size_t len;
    uint16_t a;
    uint16_t b;
    uint16_t j;
    uint8_t c;

    for (c = 0; c < 2u; c++)
    {
        /* Indexed copy unreadable; c == 1: its redundant copy too. "x"'s data unreadable    */
        /* too, so a is excluded when reclaimed and keeps "r"'s record: the tombstone stays  */
        /* needed whatever order the sectors are reclaimed in                                */
        _SSFFSUTExclSetup(&vol, &a, &b);
        SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "x") + 10u));
        tomb = _SSFFSUTEntry(&vol, "r")->tomb;
        SSF_ASSERT(tomb.slot + 1u < vol.sector[b].slotCount);
        SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, (uint32_t)(_SSFFSUTSlotPtr(b, tomb.slot) - _ssfFSUTMem)));
        if (c == 1u)
        {
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim,
                                             (uint32_t)(_SSFFSUTSlotPtr(b, (uint16_t)(tomb.slot + 1u)) -
                                                        _ssfFSUTMem)));
        }
        bErase = vol.sector[b].eraseCount;

        /* Rewrite "p" until b is reclaimed (c == 0) or excluded (c == 1) */
        for (j = 0; (j < SSF_FS_UT_EXCL_WRITES) && (vol.sector[b].eraseCount == bErase) &&
                    (vol.sector[b].state != SSF_FS_SECTOR_EXCLUDED); j++)
        {
            outcome = SSF_FS_OUTCOME_MAX;
            aState = vol.sector[a].state;
            if (SSFFSWriteFile(&vol, "p", _SSFFSUTPattern(1500, (uint8_t)(60u + j)), 1500,
                               &outcome) == false)
            {
                /* Only the write that excludes a, or (c == 1) b */
                SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
                SSF_ASSERT(((aState != SSF_FS_SECTOR_EXCLUDED) &&
                            (vol.sector[a].state == SSF_FS_SECTOR_EXCLUDED)) ||
                           ((c == 1u) && (vol.sector[b].state == SSF_FS_SECTOR_EXCLUDED)));
            }
            else SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        }
        SSF_ASSERT(j < SSF_FS_UT_EXCL_WRITES);
        if (c == 0u)
        {
            SSF_ASSERT((vol.sector[b].eraseCount > bErase) &&
                       (vol.sector[b].state != SSF_FS_SECTOR_EXCLUDED));
            /* The moved tombstone reads (the volume check would reject unreadable "x") */
            tomb = _SSFFSUTEntry(&vol, "r")->tomb;
            SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(tomb.sector, tomb.slot),
                                               SSF_FS_SLOT_PROG_SIZE, &slot) &&
                       (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) && (strcmp(slot.name, "r") == 0));
        }
        else SSF_ASSERT(vol.sector[b].state == SSF_FS_SECTOR_EXCLUDED);
        SSF_ASSERT((_SSFFSUTEntry(&vol, "r") != NULL) &&
                   (_SSFFSUTEntry(&vol, "r")->flags & SSF_FS_ENTRY_TOMB_NEEDED));
        if (c == 0u) SSF_ASSERT(_SSFFSUTEntry(&vol, "r")->tomb.sector != b);

        /* "r" stays removed (c == 1: both copies unreadable, so Mount may not see either) */
        if (c == 1u)
        {
            SSF_ASSERT(SSFFSSize(&vol, "r", &len, &outcome) == false);
            SSFFSUnmount(&vol);
            continue;
        }
        _SSFFSUTRemount(&vol);
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT((SSFFSSize(&vol, "r", &len, &outcome) == false) &&
                   (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the audit 2 I07 state: _SSFFSUTExclSetup's volume, then the write that first reclaims  */
/* sector *aOut with its obsolete-unit program failed, so a is NEEDS_ERASE, not obsolete, and    */
/* still holds its records (removed "r"'s among them).                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTObsoleteFailSetup(SSFFSVol_t *vol, uint16_t *aOut, uint16_t *bOut)
{
    SSFFSOutcome_t outcome;
    const uint8_t *unit;
    uint32_t aErase;
    uint32_t k;
    uint16_t w;
    uint16_t j;
    bool isFound = false;

    /* The write that first reclaims a, while "r"'s tombstone is still needed */
    _SSFFSUTExclSetup(vol, aOut, bOut);
    aErase = vol->sector[*aOut].eraseCount;
    for (w = 0; (w < SSF_FS_UT_EXCL_WRITES) && (vol->sector[*aOut].eraseCount == aErase) &&
                (vol->sector[*aOut].state == SSF_FS_SECTOR_DATA); w++)
    {
        SSF_ASSERT(_SSFFSUTEntry(vol, "r")->flags & SSF_FS_ENTRY_TOMB_NEEDED);
        SSF_ASSERT(_SSFFSUTWrite(vol, "p", 1500, (uint8_t)(100u + w), SSF_FS_OUTCOME_OK));
    }
    SSF_ASSERT((w > 0) && (w < SSF_FS_UT_EXCL_WRITES));
    w--;
    SSFFSUnmount(vol);

    /* Fail each op of that write until a's obsolete-unit program is the one */
    for (k = 0; (k < SSF_FS_UT_EXCL_MAX_OPS) && (isFound == false); k++)
    {
        _SSFFSUTExclSetup(vol, aOut, bOut);
        for (j = 0; j < w; j++)
        { SSF_ASSERT(_SSFFSUTWrite(vol, "p", 1500, (uint8_t)(100u + j), SSF_FS_OUTCOME_OK)); }
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        (void)SSFFSWriteFile(vol, "p", _SSFFSUTPattern(1500, (uint8_t)(100u + w)), 1500,
                             &outcome);
        SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
        unit = &_ssfFSUTMem[((uint32_t)*aOut * SSF_FS_SECTOR_SIZE) + SSF_FS_OBSOLETE_OFFSET(0)];
        if ((vol->sector[*aOut].state == SSF_FS_SECTOR_NEEDS_ERASE) &&
            (vol->sector[*aOut].slotCount > 0) && _SSFFSUTAllEqual(unit, SSF_FS_PROGRAM_UNIT, 0xffu))
        {
            isFound = true;
            break;
        }
        SSFFSUnmount(vol);
    }
    SSF_ASSERT(isFound);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests tombstone release after a failed obsolete-unit program and a failed erase start  */
/* (audit 2 I07): the victim stays not obsolete, is excluded with its records, and must keep  */
/* removed "r"'s tombstone needed.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTObsoleteFailTomb(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint16_t a;
    uint16_t b;

    _SSFFSUTObsoleteFailSetup(&vol, &a, &b);

    /* Its erase start fails next: a is excluded, not obsolete, records intact */
    SSFFSSimFailAt(&_ssfFSUTSim, 0);
    SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) == false);
    SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) &&
               (vol.sector[a].state == SSF_FS_SECTOR_EXCLUDED));
    _SSFFSUTExclDrive(&vol, a, b);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests tombstone release after a failed obsolete-unit program and an erase that starts   */
/* but erases nothing (audit 3 S12): the blank check fails and excludes the victim, which still */
/* holds removed "r"'s record, so "r"'s tombstone must stay needed. Then the same with that      */
/* erase in flight while other erases finish and release tombstones.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEraseVerifyFailTomb(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSSimCounters_t counters;
    uint64_t erases;
    uint16_t a;
    uint16_t b;

    /* Erase finished at once: blank check fails, a excluded */
    _SSFFSUTObsoleteFailSetup(&vol, &a, &b);
    SSFFSSimFailKindAt(&_ssfFSUTSim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) == false);
    SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) &&
               (vol.sector[a].state == SSF_FS_SECTOR_EXCLUDED));
    SSF_ASSERT((_SSFFSUTEntry(&vol, "r") != NULL) &&
               (_SSFFSUTEntry(&vol, "r")->flags & SSF_FS_ENTRY_TOMB_NEEDED));
    _SSFFSUTExclDrive(&vol, a, b);

    /* Erase in flight (many busy polls). One write larger than the free space then runs a */
    /* reclaim whose erase finishes at once and releases tombstones while a is still       */
    /* erasing in RAM (its write's idle finish saw the device busy)                        */
    _SSFFSUTObsoleteFailSetup(&vol, &a, &b);
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 1000000ul);
    SSFFSSimFailKindAt(&_ssfFSUTSim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
    SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);
    SSF_ASSERT(vol.sector[a].state == SSF_FS_SECTOR_ERASING);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.maxWriteBytes > stat.freeBytes);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    erases = counters.erases;
    (void)SSFFSWriteFile(&vol, "q", _SSFFSUTPattern(stat.freeBytes + 1u, 7),
                         stat.freeBytes + 1u, &outcome);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_DEVICE));
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT(counters.erases > erases);
    SSF_ASSERT((_SSFFSUTEntry(&vol, "r") != NULL) &&
               (_SSFFSUTEntry(&vol, "r")->flags & SSF_FS_ENTRY_TOMB_NEEDED));
    _SSFFSUTExclDrive(&vol, a, b);
}

#define SSF_FS_UT_VOL_MAX (100u)

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the volume's max file size (audit 2 S10, BD04): larger than the build's is         */
/* MISMATCH; smaller, Mount works, a larger file fails TOO_LARGE with no flash activity, Stat    */
/* reports the cap, and headers written later keep the volume's value.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVolumeMaxSize(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSHeader_t hdr;
    SSFFSStat_t stat;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    uint32_t erases = 0;
    uint16_t i;
    uint16_t j;

    /* Formatted by a build with a larger max file size, every header agreeing: MISMATCH */
    _SSFFSUTFormatted();
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
        hdr.maxFileSize = SSF_FS_MAX_FILE_SIZE + 1u;
        _SSFFSUTSetHeader(i, &hdr);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);

    /* Formatted by a build with a smaller one */
    _SSFFSUTFormatted();
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
        hdr.maxFileSize = SSF_FS_UT_VOL_MAX;
        _SSFFSUTSetHeader(i, &hdr);
    }
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.maxWriteBytes == SSF_FS_UT_VOL_MAX);

    /* Above the volume's size: TOO_LARGE, nothing programmed or erased */
    SSFFSSimGetCounters(&_ssfFSUTSim, &before);
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(SSF_FS_UT_VOL_MAX + 1u, 1),
                              SSF_FS_UT_VOL_MAX + 1u, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_TOO_LARGE);
    SSFFSSimGetCounters(&_ssfFSUTSim, &after);
    SSF_ASSERT((after.programs == before.programs) && (after.erases == before.erases));
    _SSFFSUTCheckAbsent(&vol, "a");
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", SSF_FS_UT_VOL_MAX, 1, SSF_FS_OUTCOME_OK));

    /* Reclaim writes new headers: they keep the volume's value */
    for (j = 0; j < 600u; j++)
    {
        SSF_ASSERT(_SSFFSUTWrite(&vol, (j & 1u) ? "b" : "c", SSF_FS_UT_VOL_MAX, (uint8_t)j,
                                 SSF_FS_OUTCOME_OK));
    }
    SSF_ASSERT(_SSFFSCheckForTest(&vol));
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        if (_SSFFSUTGetHeader(i, &hdr) == false) continue;
        SSF_ASSERT(hdr.maxFileSize == SSF_FS_UT_VOL_MAX);
        erases += hdr.eraseCount;
    }
    SSF_ASSERT(erases > 0);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_VOL_MAX, 1, SSF_FS_OUTCOME_OK);
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(SSF_FS_UT_VOL_MAX + 1u, 1),
                              SSF_FS_UT_VOL_MAX + 1u, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_TOO_LARGE);
    _SSFFSUTCheckRead(&vol, "a", SSF_FS_UT_VOL_MAX, 1, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

#define SSF_FS_UT_SEQ_MAX (0xffffffffffffffffull)

/* --------------------------------------------------------------------------------------------- */
/* Unit tests 64-bit sequences (S07, AD02): ordering past 2^32, and the ceiling: no record is     */
/* ever written with 2^64 - 1, so WriteFile and Remove fail DEVICE with no flash activity there. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSequence64(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    const SSFFSEntry_t *ent;
    uint64_t programs;
    uint64_t erases;
    uint64_t programs2;
    uint64_t erases2;

    /* Past 2^32: the newer version wins, the next write continues from it */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 5, 10);
    _SSFFSUTAddFile(1, "f", 0x100000005ull, 20);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 20, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->current.sequence == 0x100000005ull) && (ent->previous.sequence == 5u));
    SSF_ASSERT(vol.nextSequence == 0x100000006ull);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "g", 30, 3, SSF_FS_OUTCOME_OK));
    ent = _SSFFSUTEntry(&vol, "g");
    SSF_ASSERT(ent->current.sequence == 0x100000006ull);
    SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(ent->current.ext[0].sector,
                                                        ent->current.ext[0].slot),
                                        SSF_FS_SLOT_SIZE, &slot));
    SSF_ASSERT(slot.sequence == 0x100000006ull);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckSize(&vol, "f", 20, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "g", 30, 3, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(vol.nextSequence == 0x100000007ull);
    SSFFSUnmount(&vol);

    /* Ceiling: 2^64 - 2 is the last sequence written */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddTomb(1, "zz", SSF_FS_UT_SEQ_MAX - 2u);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSF_ASSERT(vol.nextSequence == (SSF_FS_UT_SEQ_MAX - 1u));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 20, 4, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "f")->current.sequence == (SSF_FS_UT_SEQ_MAX - 1u));
    SSF_ASSERT(vol.nextSequence == SSF_FS_UT_SEQ_MAX);

    /* At the ceiling: changes fail with no flash activity; everything else works */
    _SSFFSUTOps(&programs, &erases);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 20, 5, SSF_FS_OUTCOME_DEVICE) == false);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "n", 20, 5, SSF_FS_OUTCOME_DEVICE) == false);
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT((SSFFSRemove(&vol, "f", &outcome) == false) &&
               (outcome == SSF_FS_OUTCOME_DEVICE));
    _SSFFSUTOps(&programs2, &erases2);
    SSF_ASSERT((programs2 == programs) && (erases2 == erases));
    _SSFFSUTCheckRead(&vol, "f", 20, 4, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 20, 4, SSF_FS_OUTCOME_UNCHANGED));
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "none", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome));
    SSF_ASSERT(_SSFFSCheckForTest(&vol));

    /* The same after Mount */
    _SSFFSUTRemount(&vol);
    SSF_ASSERT(vol.nextSequence == SSF_FS_UT_SEQ_MAX);
    _SSFFSUTCheckRead(&vol, "f", 20, 4, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 20, 5, SSF_FS_OUTCOME_DEVICE) == false);
    SSFFSUnmount(&vol);

    /* A record already at 2^64 - 1 (crafted) also stops changes */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddTomb(1, "zz", SSF_FS_UT_SEQ_MAX);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSF_ASSERT(vol.nextSequence == SSF_FS_UT_SEQ_MAX);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 20, 5, SSF_FS_OUTCOME_DEVICE) == false);
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that file data never counts as a slot when a bit of the file's slot decays (F4-07) */
/* on a volume without encryption: "up" fills its sector to its slot, and its data begins with   */
/* the image of a slot of "v" with a newer sequence. The limit: with the slot unreadable, where  */
/* its data lies is unknown, and the image counts.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTSlotImageData(void)
{
    static uint8_t data[SSF_FS_SECTOR_SIZE];
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    SSFFSLoc_t loc;
    uint8_t *ptr;
    uint32_t at;
    uint32_t bit;
    size_t len;

    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "v", 40, 1, SSF_FS_OUTCOME_OK));
    loc = _SSFFSUTEntry(&vol, "v")->current.ext[0];
    /* The data starts where the slot after that of "up" would be */
    at = SSF_FS_HEADER_REGION + ((loc.slot + 2u) * SSF_FS_SLOT_REGION);
    len = vol.sector[loc.sector].dataBottom - at;
    memset(data, 0, sizeof(data));
    memset(&slot, 0, sizeof(slot));
    slot.extCount = 1;
    slot.sequence = 1000;
    slot.offset = at + (4u * SSF_FS_SLOT_REGION);
    slot.length = 40;
    memcpy(&data[slot.offset - at], _SSFFSUTPattern(40, 9), 40);
    slot.extCRC = SSFCRC32(&data[slot.offset - at], slot.length, SSF_CRC32_INITIAL);
    slot.fileCRC = slot.extCRC;
    slot.name[0] = 'v';
    _SSFFSSlotEncodeForTest(&slot, data, SSF_FS_SLOT_PROG_SIZE);
    memset(&data[SSF_FS_SLOT_PROG_SIZE], 0xff, SSF_FS_PROGRAM_UNIT);
    SSF_ASSERT(SSFFSWriteFile(&vol, "up", data, len, &outcome));
    SSF_ASSERT((_SSFFSUTEntry(&vol, "up")->current.ext[0].sector == loc.sector) &&
               (SSF_FS_VER_EXT_COUNT(&_SSFFSUTEntry(&vol, "up")->current) == 1u) &&
               (vol.sector[loc.sector].dataBottom == at));
    SSFFSUnmount(&vol);

    ptr = _SSFFSUTSlotPtr(loc.sector, (uint16_t)(loc.slot + 1u));
    for (bit = 0; bit < (SSF_FS_SLOT_SIZE * 8u); bit++)
    {
        ptr[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckRead(&vol, "v", 40, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckAbsent(&vol, "up");
        SSFFSUnmount(&vol);
        ptr[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    }

    /* The limit */
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, (uint32_t)(ptr - _ssfFSUTMem)));
    _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
    _SSFFSUTCheckRead(&vol, "v", 40, 9, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that Mount keeps clear of a lost slot's data even if it looks erased (repo audit   */
/* FS-2): its place is taken from the slot, one wrong bit corrected (F4-07), else the sector     */
/* takes no more writes.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountLostErasedLook(void)
{
    /* Byte of the slot to flip bits of; isPlaced: its data's place can be told: one bit, or the */
    /* offset and length fields stay right                                                        */
    static const struct { uint8_t at; uint8_t bit; bool isPlaced; } flips[] =
    {
        { 0, 0x02u, true }, { 3, 0x05u, true }, { 24, 0x01u, true }, { 39, 0x81u, true },
        { 42, 0x01u, true }, { 12, 0x10u, true }, { 13, 0x01u, true }, { 14, 0x20u, true },
        { 12, 0x30u, false }, { 13, 0x03u, false }, { 14, 0x60u, false }
    };
    static uint8_t data[100];
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSVol_t vol;
    uint8_t *place;
    uint32_t bottom;
    uint32_t end;
    uint16_t i;
    uint16_t k;
    uint8_t c;
    uint8_t n;

    /* c bit 0: all of the data reads as erased, else its first 48 bytes; the last pair of cases */
    /* makes the slot unreadable                                                                 */
    for (c = 0; c < (2u * ((sizeof(flips) / sizeof(flips[0])) + 1u)); c++)
    {
        bool isUnreadable = ((c >> 1) == (sizeof(flips) / sizeof(flips[0])));
        bool isPlaced = (isUnreadable == false) && flips[c >> 1].isPlaced;

        memset(data, 0xff, sizeof(data));
        if ((c & 1u) == 0) memset(&data[48], 0x5a, sizeof(data) - 48u);
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSWriteFile(&vol, "b", data, sizeof(data), &outcome));
        i = _SSFFSUTEntry(&vol, "b")->current.ext[0].sector;
        k = _SSFFSUTEntry(&vol, "b")->current.ext[0].slot;
        SSF_ASSERT(k == 1u);
        bottom = vol.sector[i].dataBottom;
        place = &_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + bottom];
        SSF_ASSERT(memcmp(place, data, sizeof(data)) == 0);
        SSFFSUnmount(&vol);
        if (isUnreadable)
        {
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim,
                                             (uint32_t)(_SSFFSUTSlotPtr(i, k) - _ssfFSUTMem)));
        }
        else _SSFFSUTSlotPtr(i, k)[flips[c >> 1].at] ^= flips[c >> 1].bit;

        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "b");
        end = SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION);
        SSF_ASSERT(vol.sector[i].slotCount == 2u);
        SSF_ASSERT(vol.sector[i].dataBottom == (isPlaced ? bottom : end));
        SSFFSStat(&vol, &stat);

        /* The next write leaves the lost data alone, and the volume works on */
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 100, 3, SSF_FS_OUTCOME_OK));
        SSF_ASSERT((_SSFFSUTEntry(&vol, "c")->current.ext[0].sector == i) == isPlaced);
        SSF_ASSERT(memcmp(place, data, sizeof(data)) == 0);
        for (n = 0; n < 30u; n++)
        {
            SSF_ASSERT(_SSFFSUTWrite(&vol, "d", 900, n, SSF_FS_OUTCOME_OK));
            SSFFSStat(&vol, &stat);
        }
        _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "c", 100, 3, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* A later slot's data bounds the gap whatever the lost slot says, its place known or not */
    for (c = 0; c < 2u; c++)
    {
        _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 100, 2, SSF_FS_OUTCOME_OK));
        i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
        bottom = vol.sector[i].dataBottom;
        SSFFSUnmount(&vol);
        _SSFFSUTSlotPtr(i, 0)[13] ^= (c == 0u) ? 0x01u : 0x03u;
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        SSF_ASSERT(vol.sector[i].dataBottom == bottom);
        _SSFFSUTCheckRead(&vol, "b", 100, 2, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

#define SSF_FS_UT_CHANGED_LEN (SSF_MIN(100u, SSF_FS_EXTENT_MAX_LEN / 2u))

/* --------------------------------------------------------------------------------------------- */
/* Unit tests ReadFile when the slot of the version it reads has other fields than Mount saw,    */
/* with good CRCs (C5-04): each field in turn reads CORRUPT with the buffer zeroed, nothing past */
/* it written, and never the bytes of another file, extent or version.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReadSlotChanged(void)
{
    enum { UT_NAME, UT_INDEX, UT_COUNT, UT_TOMB, UT_SEQUENCE, UT_EXTCRC, UT_FILECRC, UT_SHORTER,
           UT_LONGER, UT_FIELDS };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    SSFFSLoc_t loc;
    uint8_t *data;
    size_t readLen;
    size_t len;
    size_t bufSize;
    uint8_t field;
    uint8_t n;

    for (field = 0; field < (uint8_t)UT_FIELDS; field++)
    {
        /* Only an empty file's slot can also be a deletion record; an index needs two extents */
        len = SSF_FS_UT_CHANGED_LEN;
        if (field == (uint8_t)UT_TOMB) len = 0;
        if (field == (uint8_t)UT_INDEX) len = SSF_FS_EXTENT_MAX_LEN + 40u;
        if (len > SSF_FS_MAX_FILE_SIZE) continue;

        /* "z" first: a longer "a" then stays in the sector. Not before the two extents, which */
        /* need two sectors each to itself where SSF_FS_MIN_EXTENT is large (C9-05)            */
        _SSFFSUTFresh(&vol, SSF_FS_UT_FEW_SECTORS);
        if (field != (uint8_t)UT_INDEX)
        { SSF_ASSERT(_SSFFSUTWrite(&vol, "z", 2u * SSF_FS_PROGRAM_UNIT, 7, SSF_FS_OUTCOME_OK)); }
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 1, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
        loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
        SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc.sector, loc.slot),
                                           SSF_FS_SLOT_SIZE, &slot));
        data = &_ssfFSUTMem[((size_t)loc.sector * SSF_FS_SECTOR_SIZE) + slot.offset];
        if (field == (uint8_t)UT_NAME) slot.name[0] = 'b';
        else if (field == (uint8_t)UT_INDEX) slot.extIndex++;
        else if (field == (uint8_t)UT_COUNT) slot.extCount++;
        else if (field == (uint8_t)UT_SEQUENCE) slot.sequence++;
        else if (field == (uint8_t)UT_EXTCRC) slot.extCRC ^= 1u;
        else if (field == (uint8_t)UT_FILECRC) slot.fileCRC ^= 1u;
        else if (field == (uint8_t)UT_TOMB)
        {
            slot.flags |= SSF_FS_SLOT_FLAG_TOMBSTONE;
            slot.offset = 0;
        }
        else
        {
            if (field == (uint8_t)UT_SHORTER) slot.length--;
            else slot.length = (uint16_t)(slot.length + SSF_FS_PROGRAM_UNIT);
            slot.extCRC = SSFCRC32(data, slot.length, SSF_CRC32_INITIAL);
            slot.fileCRC = slot.extCRC;
        }
        _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(loc.sector, loc.slot),
                                SSF_FS_SLOT_PROG_SIZE);

        /* A buffer of just the file's length too: a longer extent must not run past it */
        for (n = 0; n < 2u; n++)
        {
            bufSize = (n == 0u) ? len : SSF_FS_MAX_FILE_SIZE;
            memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
            SSF_ASSERT(SSFFSReadFile(&vol, "a", _ssfFSUTRead, bufSize, &readLen,
                                     &outcome) == false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_CORRUPT);
            SSF_ASSERT(_SSFFSUTAllEqual(_ssfFSUTRead, bufSize, 0));
            SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTRead[bufSize], sizeof(_ssfFSUTRead) - bufSize,
                                        0xa5u));
        }
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one failed or wrong read of the data of a file in two extents, at each read Mount  */
/* makes of it (C4-02): Mount takes the newest version, not the one before it.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountDataMisread(void)
{
    const size_t len = SSF_FS_EXTENT_MAX_LEN + 40u;
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    SSFFSSimCounters_t counters;
    SSFFSLoc_t loc[2];
    SSFFSSimReadFault_t kind;
    uint32_t at;
    uint32_t r;
    uint32_t run;
    uint8_t x;

    if (len > SSF_FS_MAX_FILE_SIZE) return;
    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 20, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(SSF_FS_VER_EXT_COUNT(&_SSFFSUTEntry(&vol, "a")->current) >= 2u);
    memcpy(loc, _SSFFSUTEntry(&vol, "a")->current.ext, sizeof(loc));
    SSFFSUnmount(&vol);
    for (x = 0; x < 2u; x++)
    {
        SSF_ASSERT(_SSFFSSlotDecodeForTest(_SSFFSUTSlotPtr(loc[x].sector, loc[x].slot),
                                           SSF_FS_SLOT_SIZE, &slot));
        at = ((uint32_t)loc[x].sector * SSF_FS_SECTOR_SIZE) + slot.offset;
        for (kind = SSF_FS_SIM_READ_FAULT_FAIL; kind < SSF_FS_SIM_READ_FAULT_MAX;
             kind = (SSFFSSimReadFault_t)(kind + 1))
        {
            for (r = 0; ; r++)
            {
                /* A failed read is tried again at once: two fail */
                for (run = 0; run < ((kind == SSF_FS_SIM_READ_FAULT_FAIL) ? 2u : 1u); run++)
                { SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, r + run, kind, 0)); }
                _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
                SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
                SSFFSSimDisarm(&_ssfFSUTSim);
                _SSFFSUTCheckRead(&vol, "a", len, 2, SSF_FS_OUTCOME_OK);
                SSFFSUnmount(&vol);
                if (counters.readFaults == 0) break;
            }
            /* Was the data read for its extent and again for the whole file? */
            SSF_ASSERT(r >= 2u);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests which sectors Format erases (C4-05). Three with no files, one of them, each in     */
/* turn, not blank and with no header: that one and the lowest other get the new header, each    */
/* erased once, and the third keeps its old one.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatOrder(void)
{
    SSFFSSimCounters_t counters;
    SSFFSHeader_t hdr;
    uint16_t bare;
    uint16_t i;

    for (bare = 0; bare < 3u; bare++)
    {
        _SSFFSUTFormattedN(3u);
        memset(&_ssfFSUTMem[(size_t)bare * SSF_FS_SECTOR_SIZE], 0xff, SSF_FS_SECTOR_SIZE);
        _ssfFSUTMem[((size_t)(bare + 1u) * SSF_FS_SECTOR_SIZE) - 1u] = 0;
        SSFFSSimResetCounters(&_ssfFSUTSim);
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3u, NULL, 0, NULL, NULL));
        SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
        SSF_ASSERT(counters.erases == 2u);
        for (i = 0; i < 3u; i++)
        {
            SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
            SSF_ASSERT(hdr.generation ==
                       (((i == bare) || (i == ((bare == 0u) ? 1u : 0u))) ? 2u : 1u));
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Format, cut at each op, of a volume with files in every sector, one of them with a */
/* header that does not read (C4-03): that sector goes first, so what Mount showed of the old    */
/* volume before is there whole, or the volume is empty.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatLostHeader(void)
{
    static const char *const names[] = { "a", "b", "c" };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSSimCut_t kind;
    uint32_t base;
    uint32_t k;
    uint16_t lost;
    uint16_t i;
    bool isDone;

    for (lost = 0; lost < 3u; lost++)
    {
        for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            for (k = 0, isDone = false; isDone == false; k++)
            {
                SSF_ASSERT(k < 20u);
                _SSFFSUTFormattedN(3u);
                for (i = 0; i < 3u; i++) _SSFFSUTAddFile(i, names[i], 1u + i, 20);
                base = (uint32_t)lost * SSF_FS_SECTOR_SIZE;
                SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, base));
                SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim,
                                                 base + SSF_FS_HEADER_COPY_OFFSET(1)));
                SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
                isDone = SSFFSFormat(&_ssfFSUTSim, 3u, NULL, 0, NULL, NULL);
                SSFFSSimDisarm(&_ssfFSUTSim);
                SSFFSSimPowerOn(&_ssfFSUTSim);
                _SSFFSUTRemountRaw(&vol, 3u);
                SSFFSStat(&vol, &stat);
                SSF_ASSERT((stat.fileCount == 0) || (isDone == false));
                for (i = 0; (i < 3u) && (stat.fileCount != 0); i++)
                { if (i != lost) _SSFFSUTCheckImageFile(&vol, names[i], 20, (uint8_t)(1u + i)); }
                SSFFSUnmount(&vol);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Mount with crafted records whose CRCs are good and whose fields cannot be (C4-04): */
/* a file record with the sequence of the name's deletion record, a file longer than the build   */
/* allows and, encrypted, a file shorter than its tag. None is taken; the version before is.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountCraftedFields(void)
{
    const uint8_t *keyOpt = _ssfFSUTKeyOpt;
    static uint8_t data[SSF_FS_EXTENT_MAX_LEN];
    SSFFSVol_t vol;
    SSFFSSlot_t slot;
    uint32_t extCRC;
    uint8_t n;
    uint8_t x;

    _ssfFSUTKeyOpt = NULL;

    /* A record as new as the deletion record is older than it */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(0, "a", 5, 20);
    _SSFFSUTAddTomb(1, "a", 5);
    _SSFFSUTAddTomb(1, "a", 5);
    _SSFFSUTRemountRaw(&vol, 3u);
    _SSFFSUTCheckAbsent(&vol, "a");
    SSFFSUnmount(&vol);

    /* As many full extents as the index can hold, more bytes than the largest file */
    n = (uint8_t)SSF_FS_MAX_EXTENTS;
    if (n <= SSF_FS_UT_SECTORS)
    {
        _SSFFSUTFormattedN(SSF_FS_UT_SECTORS);
        memset(data, 0x3c, sizeof(data));
        memset(&slot, 0, sizeof(slot));
        slot.name[0] = 'a';
        slot.sequence = 5;
        slot.extCount = n;
        extCRC = SSFCRC32(data, sizeof(data), SSF_CRC32_INITIAL);
        slot.fileCRC = SSF_CRC32_INITIAL;
        for (x = 0; x < n; x++) slot.fileCRC = SSFCRC32(data, sizeof(data), slot.fileCRC);
        slot.extCRC = extCRC;
        slot.length = (uint16_t)sizeof(data);
        for (x = 0; x < n; x++)
        {
            slot.extIndex = x;
            slot.offset = _SSFFSUTAddData(x, data, sizeof(data));
            (void)_SSFFSUTAddSlot(x, &slot);
        }
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "a");
        SSFFSUnmount(&vol);
    }

#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* An encrypted file of 5 stored bytes, its record tag good */
    {
        uint8_t msg[SSF_FS_SLOT_TAG_AT + 4u];
        SSFFSLoc_t loc;
        uint8_t *p;

        _ssfFSUTKeyOpt = _ssfFSUTKey;
        _SSFFSUTFresh(&vol, 3u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 20, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 20, 2, SSF_FS_OUTCOME_OK));
        loc = _SSFFSUTEntry(&vol, "a")->current.ext[0];
        p = _SSFFSUTSlotPtr(loc.sector, loc.slot);
        SSF_ASSERT(_SSFFSSlotDecodeForTest(p, SSF_FS_SLOT_SIZE, &slot));
        slot.length = 5;
        slot.extCRC = SSFCRC32(&_ssfFSUTMem[((size_t)loc.sector * SSF_FS_SECTOR_SIZE) +
                                            slot.offset], 5, SSF_CRC32_INITIAL);
        slot.fileCRC = slot.extCRC;
        _SSFFSSlotEncodeForTest(&slot, p, SSF_FS_SLOT_PROG_SIZE);
        memcpy(msg, p, SSF_FS_SLOT_TAG_AT);
        memset(&msg[SSF_FS_SLOT_TAG_AT], 0, 4);
        msg[SSF_FS_SLOT_TAG_AT] = (uint8_t)loc.sector;
        msg[SSF_FS_SLOT_TAG_AT + 2u] = (uint8_t)loc.slot;
        SSFAESCMAC(vol.recKey, SSF_FS_REC_KEY_SIZE, msg, sizeof(msg), &p[SSF_FS_SLOT_TAG_AT],
                   SSF_FS_TAG_SIZE);
        _SSFFSUTFixCRC(p, SSF_FS_SLOT_SIZE);
        SSFFSUnmount(&vol);
        _SSFFSUTRemountRaw(&vol, 3u);
        _SSFFSUTCheckRead(&vol, "a", 20, 1, SSF_FS_OUTCOME_OLDER_VERSION);
        SSFFSUnmount(&vol);
    }
#endif
    _ssfFSUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Remove whose deletion records fit nowhere but in the reserve, with no step that  */
/* gains room for a file (C5-03): it reclaims into the reserve until they fit elsewhere, so the  */
/* file has deletion records and is not voided in place.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveTombRoom(void)
{
    SSFFSVol_t vol;
    SSFFSSimCounters_t counters;
    const size_t pLen = SSF_FS_UT_CAP - (4u * SSF_FS_SLOT_REGION);
    const size_t fLen = SSF_FS_UT_CAP - (4u * SSF_FS_SLOT_REGION) + SSF_FS_PROGRAM_UNIT;

    /* Sector 0 is full: a record of "x", its deletion records and "p". Sector 2: "a" and "f", */
    /* and a program unit less than room for a pair. Moving sector 0's live records to the     */
    /* reserve leaves room for one record; its erase makes the deletion records of "x" dead    */
    _SSFFSUTFormattedN(3u);
    _SSFFSUTAddFile(0, "x", 1, 0);
    _SSFFSUTAddTomb(0, "x", 2);
    _SSFFSUTAddTomb(0, "x", 2);
    _SSFFSUTAddFile(0, "p", 3, pLen);
    _SSFFSUTAddFile(2, "a", 4, 0);
    _SSFFSUTAddFile(2, "f", 5, fLen);
    _SSFFSUTRemountRaw(&vol, 3u);
    SSF_ASSERT((SSF_FS_UT_ROOM(&vol.sector[0]) == 0) && (vol.sector[1].slotCount == 0));
    SSF_ASSERT(SSF_FS_UT_ROOM(&vol.sector[2]) == ((2u * SSF_FS_SLOT_REGION) - SSF_FS_PROGRAM_UNIT));

    SSFFSSimResetCounters(&_ssfFSUTSim);
    SSF_ASSERT(SSFFSRemove(&vol, "a", NULL));
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT(counters.erases > 0);
    SSF_ASSERT((_SSFFSUTEntry(&vol, "a") != NULL) &&
               ((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_HAS_TOMB) != 0));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckAbsent(&vol, "a");
    _SSFFSUTCheckAbsent(&vol, "x");
    _SSFFSUTCheckImageFile(&vol, "p", pLen, 3);
    _SSFFSUTCheckImageFile(&vol, "f", fLen, 5);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a Remove (C5-03), a write and a Reclaim finish an erase the device has        */
/* completed: the sector has its new header when the call returns. For Reclaim that is work done */
/* (OK); the next has none (UNCHANGED).                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCallFinishes(void)
{
    SSFFSVol_t vol;
    SSFFSHeader_t hdr;
    SSFFSOutcome_t outcome;
    uint16_t i;
    uint8_t call;

    for (call = 0; call < 3u; call++)
    {
        /* Sector 0 holds only an old record: it is erased */
        _SSFFSUTFormattedN(3u);
        _SSFFSUTAddFile(0, "g", 1, 20);
        _SSFFSUTAddFile(1, "g", 2, SSF_FS_EXTENT_MAX_LEN / 4u);
        _SSFFSUTRemountRaw(&vol, 3u);
        vol.sector[0].state = SSF_FS_SECTOR_NEEDS_ERASE;
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 3u);
        SSF_ASSERT(SSFFSReclaim(&vol, NULL, NULL));
        SSF_ASSERT(vol.sector[0].state == SSF_FS_SECTOR_ERASING);
        while (SSFFSSimIsBusy(&_ssfFSUTSim)) { }
        if (call == 0u) SSF_ASSERT(SSFFSRemove(&vol, "g", NULL));
        else if (call == 1u) SSF_ASSERT(_SSFFSUTWrite(&vol, "h", 20, 3, SSF_FS_OUTCOME_OK));
        else
        {
            SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
            SSF_ASSERT(SSFFSReclaim(&vol, NULL, &outcome) &&
                       (outcome == SSF_FS_OUTCOME_UNCHANGED));
        }
        for (i = 0; i < 3u; i++) SSF_ASSERT(vol.sector[i].state == SSF_FS_SECTOR_DATA);
        SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr) && (hdr.eraseCount == 1u));
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests moreWork of a Reclaim that returns DEVICE (C5-05): false; and after a program that */
/* failed the file is there.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimDeviceMore(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t failed = 0;
    uint32_t k;
    bool more;
    bool isFailArmed;

    for (k = 0, isFailArmed = false; isFailArmed == false; k++)
    {
        SSF_ASSERT(k < SSF_FS_UT_MAX_OPS);
        /* Format leaves the third sector to erase */
        _SSFFSUTFormattedN(3u);
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3u, NULL, 0, NULL, NULL));
        _SSFFSUTRemountRaw(&vol, 3u);
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        more = true;
        outcome = SSF_FS_OUTCOME_MAX;
        if (SSFFSReclaim(&vol, &more, &outcome) == false)
        {
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) && (more == false));
            failed++;
        }
        isFailArmed = _ssfFSUTSim.isFailArmed;
        SSFFSSimDisarm(&_ssfFSUTSim);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(failed > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the erase count at its end (C5-05, AR18): the erases go on, the count stays.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEraseCountEnd(void)
{
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSHeader_t hdr;
    SSFFSSimCounters_t counters;
    uint16_t i;
    uint16_t n;

    _SSFFSUTFormattedN(SSF_FS_MIN_SECTORS);
    for (i = 0; i < SSF_FS_MIN_SECTORS; i++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
        hdr.eraseCount = 0xfffffffful;
        _SSFFSUTSetHeader(i, &hdr);
    }
    _SSFFSUTRemountRaw(&vol, SSF_FS_MIN_SECTORS);
    for (n = 0; n < 60u; n++)
    { SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 20, (uint8_t)n, SSF_FS_OUTCOME_OK)); }
    _SSFFSUTPump(&vol);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT(counters.erases >= SSF_FS_MIN_SECTORS);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.minEraseCount == 0xfffffffful) && (stat.maxEraseCount == 0xfffffffful));
    _SSFFSUTRemount(&vol);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.minEraseCount == 0xfffffffful) && (stat.maxEraseCount == 0xfffffffful));
    _SSFFSUTCheckRead(&vol, "a", 20, 59, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Places file "a" (one extent of 20 bytes, sequence 5) or its deletion record pair in sector i, */
/* as copy generation gen (D105).                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAddCopy(uint16_t i, bool isTomb, uint8_t gen)
{
    SSFFSSlot_t slot;
    uint8_t *p;

    if (isTomb) _SSFFSUTAddTomb(i, "a", 5);
    else _SSFFSUTAddFile(i, "a", 5, 20);
    p = _SSFFSUTSlotPtr(i, (uint16_t)(_ssfFSUTSlotNext[i] - 1u));
    SSF_ASSERT(_SSFFSSlotDecodeForTest(p, SSF_FS_SLOT_SIZE, &slot));
    slot.flags |= (uint8_t)(gen * SSF_FS_SLOT_FLAG_GEN_ONE);
    _SSFFSSlotEncodeForTest(&slot, p, SSF_FS_SLOT_PROG_SIZE);
    if (isTomb) (void)_SSFFSUTAddSlot(i, &slot);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a sector that a cut erase left with its header, no marks and no slots, but bytes   */
/* of its old data (H1-04 of wip/fs_audit_7.txt): Mount has it erased before anything is stored  */
/* in it, so no unit is programmed twice and no write fails. One wrong read of a blank sector    */
/* costs no erase.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEmptyNotBlank(void)
{
    static const uint32_t at[] = { SSF_FS_HEADER_REGION + (2u * SSF_FS_SLOT_REGION),
                                   SSF_FS_SECTOR_SIZE - 40u, SSF_FS_SECTOR_SIZE - 1u };
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    uint8_t a;
    uint8_t n;
    uint8_t w;

    for (a = 0; a < (sizeof(at) / sizeof(at[0])); a++)
    {
        for (n = 0; n < 2u; n++)
        {
            _SSFFSUTFormattedN(3u);
            _SSFFSUTAddFile(0, "a", 1, 20);
            if (n == 0u) _ssfFSUTMem[SSF_FS_SECTOR_SIZE + at[a]] = 0xf0u;
            else
            {
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, SSF_FS_SECTOR_SIZE + at[a], 0,
                                                SSF_FS_SIM_READ_FAULT_FLIP, 3));
            }
            _SSFFSUTRemountRaw(&vol, 3u);
            SSF_ASSERT(_ssfFSUTSim.isReadFaultArmed == false);
            SSFFSStat(&vol, &stat);
            SSF_ASSERT(stat.needsEraseSectors == ((n == 0u) ? 1u : 0u));
            SSF_ASSERT((vol.sector[1].state == SSF_FS_SECTOR_NEEDS_ERASE) == (n == 0u));
            /* The simulator traps a second program of a unit */
            for (w = 0; w < 6u; w++)
            {
                SSF_ASSERT(_SSFFSUTWrite(&vol, "b", SSF_FS_UT_CAP / 2u, w, SSF_FS_OUTCOME_OK));
            }
            _SSFFSUTCheckImageFile(&vol, "a", 20, 1);
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckImageFile(&vol, "a", 20, 1);
            SSFFSUnmount(&vol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reclaim with two copies of the record of "a", as a cut reclaim leaves them, when   */
/* the one in the index decays after Mount (H1-01 of wip/fs_audit_7.txt): neither the erase of   */
/* the other copy's sector nor the voiding of unused copies in a reclaim elsewhere may take the  */
/* last good one.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTakeCopies(void)
{
    SSFFSVol_t vol;
    SSFFSSimCounters_t counters;
    uint16_t used;
    uint8_t where;
    uint8_t how;
    uint8_t n;

    /* where: the sector with most to reclaim has the other copy, the one in use, or neither */
    for (where = 0; where < 3u; where++)
    {
        for (how = 0; how < 2u; how++)
        {
            _SSFFSUTFormattedN(4u);
            _SSFFSUTAddCopy(0, false, 0);
            _SSFFSUTAddCopy(1, false, 1);
            _SSFFSUTAddFile(where, "x", 6, SSF_FS_UT_CAP / 2u);
            _SSFFSUTAddFile((uint16_t)((where + 1u) % 3u), "x", 7, SSF_FS_PROGRAM_UNIT);
            _SSFFSUTRemountRaw(&vol, 4u);
            used = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
            SSF_ASSERT(used < 2u);
            if (how == 0u) _SSFFSUTCorruptData(used, 0);
            else _SSFFSUTSlotPtr(used, 0)[SSF_FS_SLOT_SIZE / 2u] ^= 0x01u;
            SSFFSSimResetCounters(&_ssfFSUTSim);
            /* Each write goes to a new place, so soon every sector is reclaimed */
            for (n = 0; n < 12u; n++)
            {
                SSF_ASSERT(_SSFFSUTWrite(&vol, "c", SSF_FS_UT_CAP / 2u, n, SSF_FS_OUTCOME_OK));
            }
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSF_ASSERT(counters.erases > 3u);
            _SSFFSUTCheckImageFile(&vol, "a", 20, 5);
            _SSFFSUTCheckImageFile(&vol, "x", SSF_FS_PROGRAM_UNIT, 7);
            _SSFFSUTCheckLive(&vol);
            SSFFSUnmount(&vol);
            _SSFFSUTRemountRaw(&vol, 4u);
            _SSFFSUTCheckImageFile(&vol, "a", 20, 5);
            SSFFSUnmount(&vol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests of a Remove that voids in place (see _SSFFSUTRemoveVoid) a file with, in case 0,   */
/* two copies of its record, or, in case 1, a deletion record older than it, which stays with    */
/* the record it covers, not void (N1-01; C9-08). A void that fails leaves the file whole and    */
/* gives DEVICE while a copy is left.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTRemoveVoidMore(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    size_t len;
    uint32_t op;
    uint16_t i;
    uint8_t c;
    bool ok;

    for (c = 0; c < 2u; c++)
    {
        for (op = 0; op < 3u; op++)
        {
            _SSFFSUTFormattedN(3u);
            _SSFFSUTAddFile(0, "p", 1, SSF_FS_UT_CAP - SSF_FS_SLOT_REGION - 100u);
            if (c == 0u) _SSFFSUTAddCopy(1, false, 0);
            else
            {
                _SSFFSUTAddFile(1, "a", 2, 20);
                _SSFFSUTAddTomb(1, "a", 3);
                _SSFFSUTAddTomb(1, "a", 3);
            }
            _SSFFSUTAddCopy(2, false, (c == 0u) ? 1u : 0u);
            /* The rest of sectors 1 and 2 is live */
            for (i = 1; i < 3u; i++)
            {
                _SSFFSUTRemountRaw(&vol, 3u);
                len = (size_t)SSF_FS_UT_ROOM(&vol.sector[i]) - SSF_FS_SLOT_REGION - 16u;
                SSFFSUnmount(&vol);
                _SSFFSUTAddFile(i, (i == 1u) ? "q" : "f", 5u + i, len);
            }
            _SSFFSUTRemountRaw(&vol, 3u);
            SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.sequence == 5u);
            SSF_ASSERT((c == 0u) || (_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_TOMB_NEEDED));

            /* From op 2 on no void fails; in case 1, which has one void, from op 1 on */
            SSFFSSimFailKindAt(&_ssfFSUTSim, op, SSF_FS_SIM_FAIL_CLEAN);
            ok = SSFFSRemove(&vol, "a", &outcome);
            SSFFSSimFailAt(&_ssfFSUTSim, SSF_FS_UT_NO_CUT);
            SSF_ASSERT(ok == (op >= (2u - c)));
            SSF_ASSERT(outcome == (ok ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEVICE));
            if (ok)
            {
                SSF_ASSERT((_SSFFSUTIsVoided(1, 0) == (c == 0u)) && _SSFFSUTIsVoided(2, 0));
                SSF_ASSERT((c == 0u) ? (_SSFFSUTEntry(&vol, "a") == NULL) :
                           (_SSFFSUTEntry(&vol, "a")->flags ==
                            (SSF_FS_ENTRY_IN_USE | SSF_FS_ENTRY_HAS_TOMB |
                             SSF_FS_ENTRY_TOMB_NEEDED)));
                _SSFFSUTCheckLive(&vol);
            }
            else SSF_ASSERT(SSFFSSize(&vol, "a", &len, NULL));
            SSFFSUnmount(&vol);
            _SSFFSUTRemountRaw(&vol, 3u);
            SSF_ASSERT(SSFFSSize(&vol, "a", &len, NULL) != ok);
            SSFFSUnmount(&vol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a write whose record goes whole to flash while reads fail, and whose next try in   */
/* the call finds no room or no entry (J1-04): DEVICE, as the change may show after the next     */
/* Mount. After any other refusal the file reads its old content there.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTryFull(void)
{
    static const uint16_t outs[] = { 6u, 40u, 400u };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t n;
    uint32_t shown = 0;
    size_t readLen;
    uint8_t o;

    /* Is it another device than the files below are sized for? */
    if ((SSF_FS_SECTOR_SIZE != 4096u) || (SSF_FS_MAX_FILE_SIZE < 3000u)) return;

    for (o = 0; o < (sizeof(outs) / sizeof(outs[0])); o++)
    {
        for (n = 0; n < 160u; n++)
        {
            _SSFFSUTFresh(&vol, 2u);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 1500, 1, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK));
            /* With the other sector left out, a try that fails takes the room of the next one */
            vol.sector[vol.activeSector ^ 1u].state = SSF_FS_SECTOR_EXCLUDED;
            SSFFSSimReadOutageAt(&_ssfFSUTSim, n, outs[o]);
            (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(1400, 2), 1400, &outcome);
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
            _SSFFSUTRemount(&vol);
            SSF_ASSERT(SSFFSReadFile(&vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                                     NULL));
            if (outcome == SSF_FS_OUTCOME_OK) SSF_ASSERT(readLen == 1400u);
            else if (outcome != SSF_FS_OUTCOME_DEVICE) SSF_ASSERT(readLen == 40u);
            else if (readLen == 1400u) shown++;
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(shown > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a change which failed is settled before the next one is answered (H1-02 of    */
/* wip/fs_audit_7.txt): Remove or WriteFile programs its record whole, but the checks after it   */
/* do not read; the old content written again is what every later Mount gives.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFailedSettled(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t n;
    uint32_t held = 0;
    uint8_t what;
    bool ok;

    for (what = 0; what < 2u; what++)
    {
        for (n = 0; n < 64u; n++)
        {
            _SSFFSUTFresh(&vol, 3u);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK));
            SSFFSSimReadOutageAt(&_ssfFSUTSim, n, 3u);
            /* Is the file removed, or replaced by an empty one, whose slot is the whole record? */
            ok = (what == 0u) ? SSFFSRemove(&vol, "a", &outcome) :
                                SSFFSWriteFile(&vol, "a", (const uint8_t *)"", 0, &outcome);
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
            if (ok == false)
            {
                SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
                if (vol.isLostOwed) held++;
                _SSFFSUTCheckRead(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
                ok = SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(40, 1), 40, &outcome);
                SSF_ASSERT(ok);
                _SSFFSUTRemount(&vol);
                _SSFFSUTCheckRead(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
            }
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(held >= 2u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut record with a bit that reads anew at each read (H4-01 of                     */
/* wip/fs_audit_7.txt): where one pass of Mount finds it good and a later one not, the next      */
/* change voids it, so what that change acknowledged stays.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountTurningBit(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSlot_t slot;
    uint32_t at;
    size_t len;
    uint32_t n;
    uint32_t shown = 0;
    uint16_t i;
    uint16_t k;
    uint8_t boots;
    uint8_t what;
    bool ok;

    /* what: a deletion record of "a", an empty "a" that replaces it, a new empty "b" */
    for (what = 0; what < 3u; what++)
    {
        for (n = 0; n < 150u; n++)
        {
            _SSFFSUTFresh(&vol, 3u);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK));
            i = vol.activeSector;
            k = vol.sector[i].slotCount;
            memset(&slot, 0, sizeof(slot));
            slot.name[0] = (what == 2u) ? 'b' : 'a';
            slot.flags = (what == 0u) ? SSF_FS_SLOT_FLAG_TOMBSTONE : 0;
            slot.extCount = 1;
            slot.sequence = vol.nextSequence;
            if (what != 0u) slot.offset = vol.sector[i].dataBottom;
            SSFFSUnmount(&vol);
            _SSFFSSlotEncodeForTest(&slot, _SSFFSUTSlotPtr(i, k), SSF_FS_SLOT_PROG_SIZE);
            at = (uint32_t)(_SSFFSUTSlotPtr(i, k) - _ssfFSUTMem);
            /* The name starts at byte 24 of the slot; its second byte is 0 */
            SSF_ASSERT(SSFFSSimSetMarginal(&_ssfFSUTSim, at + 25u, 3));
            _SSFFSUTRemountRaw(&vol, 3u);
            /* Did Mount take the cut change as made? */
            ok = SSFFSSize(&vol, (what == 2u) ? "b" : "a", &len, NULL);
            if ((what == 0u) ? (ok == false) : (ok && (len == 0u)))
            {
                SSFFSUnmount(&vol);
                continue;
            }
            shown++;
            ok = (what == 2u) ? SSFFSRemove(&vol, "b", &outcome) :
                                SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(40, 1), 40, &outcome);
            SSF_ASSERT(ok);
            for (boots = 0; boots < 6u; boots++)
            {
                _SSFFSUTRemount(&vol);
                _SSFFSUTCheckRead(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
                SSF_ASSERT(SSFFSSize(&vol, "b", &len, NULL) == false);
            }
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(shown > 20u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a slot whose body no longer reads, over file data with 0xFF bytes where the status */
/* units of further slots would be (I4-01, I1-06 of wip/fs_audit_8.txt): the next change voids   */
/* the slot and programs none of that data; the simulator traps a second program of a unit.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTLostNotData(void)
{
    static uint8_t map[((sizeof(_ssfFSUTMem) / SSF_FS_PROGRAM_UNIT) + 7u) / 8u];
    static uint8_t data[SSF_FS_UT_CAP];
    const size_t len = SSF_MIN((size_t)SSF_FS_MAX_FILE_SIZE,
                               (size_t)(SSF_FS_UT_CAP - SSF_FS_SLOT_REGION -
                                        (SSF_FS_UT_CAP % SSF_FS_PROGRAM_UNIT)));
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    size_t j;
    uint32_t at;
    uint16_t i;
    uint8_t what;

    /* what: the body does not read, or two wrong bits make its fields worth nothing */
    for (what = 0; what < 2u; what++)
    {
        _SSFFSUTFresh(&vol, 3u);
        SSFFSSimTrackUnits(&_ssfFSUTSim, map, sizeof(map));
        at = SSF_FS_SECTOR_SIZE - SSF_FS_ROUND_UP_PU((uint32_t)len);
        for (j = 0; j < len; j++)
        {
            data[j] = (((at + j - SSF_FS_HEADER_REGION) % SSF_FS_SLOT_REGION) >=
                       SSF_FS_SLOT_PROG_SIZE) ? 0xffu : 0x5au;
        }
        SSF_ASSERT(SSFFSWriteFile(&vol, "a", data, len, &outcome));
        /* Its data begins right after its slot, or a sector's free space ends the search */
        SSF_ASSERT((_SSFFSUTDataAt(&vol, "a") % SSF_FS_SECTOR_SIZE) == at);
        i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
        SSFFSUnmount(&vol);
        at = (uint32_t)(_SSFFSUTSlotPtr(i, 0) - _ssfFSUTMem);
        if (what == 0u) SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, at));
        else
        {
            _ssfFSUTMem[at + 12u] ^= 0x03u;
            _ssfFSUTMem[at + 14u] ^= 0x01u;
        }
        _SSFFSUTRemountRaw(&vol, 3u);
        SSF_ASSERT(vol.sector[i].slotCount == 1u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 20, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTIsVoided(i, 0));
        _SSFFSUTCheckAbsent(&vol, "a");
        _SSFFSUTPump(&vol);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "b", 20, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
        SSFFSSimTrackUnits(&_ssfFSUTSim, NULL, 0);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests bits a cut left weak that read erased for the first reads of a Mount or Format and */
/* programmed from then on (I1-02, I1-03, I1-04 of wip/fs_audit_8.txt), for each number of those */
/* reads: a record the next change must outrank, the header of a cut Format under Mount, and one */
/* under the next Format.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTurnsInCall(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSHeader_t hdr;
    SSFFSHeader_t other;
    size_t len;
    uint32_t at;
    uint32_t shown[3] = { 0, 0, 0 };
    uint8_t what;
    uint8_t reads;
    uint8_t n;
    uint8_t b;
    bool isLate;

    for (what = 0; what < 3u; what++)
    {
        for (reads = 0; reads <= SSF_FS_SIM_MAX_READ_FAULTS; reads++)
        {
            if (what == 2u) _SSFFSUTSimInit();
            else _SSFFSUTFormattedN(3u);
            if (what == 0u)
            {
                /* "a" replaced, by a record three sequences above the last whole one */
                _SSFFSUTAddFile(0, "a", 1, 20);
                _SSFFSUTAddFile(0, "a", 5, 20);
                at = (uint32_t)(_SSFFSUTSlotPtr(0, 1) - _ssfFSUTMem) + 24u;
            }
            else
            {
                /* The first header copy of a Format that was cut */
                if (what == 1u) _SSFFSUTAddFile(0, "a", 1, 20);
                memset(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE], 0xff, SSF_FS_SECTOR_SIZE);
                _SSFFSUTPutHeader(1, (what == 1u) ? 2u : 1u, 77u);
                SSF_ASSERT(_SSFFSUTGetHeader(1, &hdr));
                hdr.sectorCount = 3u;
                _SSFFSUTEncodeHeaders(1, &hdr);
                memset(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE + SSF_FS_HEADER_COPY_OFFSET(1)], 0xff,
                       SSF_FS_HEADER_PROG_SIZE);
                at = SSF_FS_SECTOR_SIZE + 16u;
            }
            /* The bit is a programmed one */
            for (b = 0; (_ssfFSUTMem[at] & (1u << b)) != 0; b++) { }
            for (n = 0; n < reads; n++)
            {
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, n, SSF_FS_SIM_READ_FAULT_FLIP,
                                                b));
            }
            if (what == 2u)
            {
                SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3u, NULL, 0, NULL, &outcome));
                isLate = _ssfFSUTSim.isReadFaultArmed;
                SSFFSSimDisarm(&_ssfFSUTSim);
                /* No header of before shares the generation of the new volume */
                SSF_ASSERT(_SSFFSUTGetHeader(0, &other));
                if (isLate == false)
                {
                    shown[what]++;
                    SSF_ASSERT((_SSFFSUTGetHeader(1, &hdr) == false) || (hdr.eraseCount != 77u) ||
                               (hdr.generation < other.generation));
                }
                continue;
            }
            SSF_ASSERT(_SSFFSUTMount(&vol, 3u, &outcome));
            isLate = _ssfFSUTSim.isReadFaultArmed;
            SSFFSSimDisarm(&_ssfFSUTSim);
            /* Did Mount take the cut Format as made? */
            if ((what == 1u) && (SSFFSSize(&vol, "a", &len, NULL) == false))
            {
                SSFFSUnmount(&vol);
                continue;
            }
            if (isLate == false) shown[what]++;
            if (what == 0u) SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome));
            else SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 20, 9, SSF_FS_OUTCOME_OK));
            _SSFFSUTRemount(&vol);
            if (what == 0u) _SSFFSUTCheckAbsent(&vol, "a");
            else
            {
                _SSFFSUTCheckRead(&vol, "b", 20, 9, SSF_FS_OUTCOME_OK);
                _SSFFSUTCheckImageFile(&vol, "a", 20, 1);
            }
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT((shown[0] > 2u) && (shown[1] > 0) && (shown[2] > 2u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a reclaim on two sectors whose erase is refused in a short outage of reads, from   */
/* each read in turn (I1-01 of wip/fs_audit_8.txt): a sector it leaves excluded has both obsolete */
/* units programmed, so that a later Mount does not take it for a data sector and stay FULL.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReclaimOutageMarks(void)
{
    const size_t len = SSF_MIN((size_t)SSF_FS_UT_SMALL, (size_t)40u);
    static const uint8_t reads[] = { 1u, 2u, 3u, 12u, 40u };
    SSFFSVol_t vol;
    uint32_t at;
    uint32_t r;
    uint32_t held = 0;
    uint16_t i;
    uint8_t c;
    uint8_t n;
    uint8_t w;
    bool more;

    for (w = 0; w < sizeof(reads); w++)
    {
        for (r = 0; r < 400u; r++)
        {
            _SSFFSUTFresh(&vol, 2u);
            for (n = 0; n < 2u; n++)
            { SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, n, SSF_FS_OUTCOME_OK)); }
            i = vol.activeSector;
            SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSUTSim, (uint32_t)i * SSF_FS_SECTOR_SIZE));
            SSFFSSimReadOutageAt(&_ssfFSUTSim, r, reads[w]);
            for (n = 0; n < 2u; n++) (void)SSFFSReclaim(&vol, &more, NULL);
            SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
            if (vol.sector[i].state == SSF_FS_SECTOR_EXCLUDED)
            {
                held++;
                for (c = 0; c < 2u; c++)
                {
                    at = ((uint32_t)i * SSF_FS_SECTOR_SIZE) + SSF_FS_OBSOLETE_OFFSET(c);
                    if ((vol.sector[i].marks & SSF_FS_MARK_SOURCE) == 0)
                    { SSF_ASSERT(_ssfFSUTMem[at] == 0); }
                }
            }
            memset(_ssfFSUTSim.badErase, 0, sizeof(_ssfFSUTSim.badErase));
            _SSFFSUTRemount(&vol);
            for (n = 0; n < 8u; n++) (void)SSFFSReclaim(&vol, &more, NULL);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 7, SSF_FS_OUTCOME_OK));
            _SSFFSUTCheckRead(&vol, "a", len, 7, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
    }
    SSF_ASSERT(held > 100u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one program unit that is bad for good (J1-01 and J1-02 of wip/fs_audit_9.txt).     */
/* In a header: the sector is excluded, not erased by every call, and writes go on, after a      */
/* Mount too. In data: the same, once it failed before and after an erase. At the start of a     */
/* slot, with nothing landing: after the second try the sector takes no more records, and the    */
/* next write goes to another one.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTBadUnit(void)
{
    const size_t len = SSF_MIN((size_t)SSF_FS_UT_SMALL, (size_t)40u);
    const uint16_t sectors = (uint16_t)SSF_MIN(SSF_FS_UT_SECTORS, SSF_FS_MAX_SECTORS);
    SSFFSVol_t vol;
    SSFFSStat_t stat;
    SSFFSOutcome_t outcome;
    size_t got;
    uint32_t at;
    uint32_t erases;
    uint16_t bad;
    uint16_t i;
    uint16_t k;
    uint16_t n;
    uint8_t c;
    uint8_t boot;
    uint8_t face;
    uint32_t fails;
    SSFFSSimFail_t kind;
    bool isRemove;
    bool more;

    /* Are there too few sectors to go on with one less? */
    if (sectors < 4u) return;

    /* A unit of each header copy of a sector in use never programs, torn or with no effect */
    for (face = 0; face < 4u; face++)
    {
        c = (uint8_t)(face & 1u);
        kind = (face < 2u) ? SSF_FS_SIM_FAIL_TORN : SSF_FS_SIM_FAIL_CLEAN;
        _SSFFSUTFresh(&vol, sectors);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 0, SSF_FS_OUTCOME_OK));
        bad = vol.activeSector;
        at = ((uint32_t)bad * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_COPY_OFFSET(c);
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim, at, kind));
        for (boot = 0; boot < 3u; boot++)
        {
            erases = vol.sector[bad].eraseCount;
            /* Enough to reclaim the sector: at most its own failure is seen */
            for (n = 0; (n < 2000u) && (vol.sector[bad].state != SSF_FS_SECTOR_EXCLUDED); n++)
            {
                (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len,
                                     &outcome);
                SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_DEVICE) ||
                           (outcome == SSF_FS_OUTCOME_UNCHANGED));
            }
            SSF_ASSERT(vol.sector[bad].state == SSF_FS_SECTOR_EXCLUDED);
            /* All go on without it, and none erases it again (other content first: see below) */
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len - 1u, 0, SSF_FS_OUTCOME_OK));
            for (n = 0; n < 200u; n++)
            {
                SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, (uint8_t)n, SSF_FS_OUTCOME_OK));
                SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome) ||
                           (outcome == SSF_FS_OUTCOME_UNCHANGED));
            }
            /* It was erased twice, as a header gets a second try */
            SSF_ASSERT(vol.sector[bad].eraseCount <= (erases + 2u));
            SSFFSStat(&vol, &stat);
            SSF_ASSERT((stat.excludedSectors == 1u) && (stat.needsEraseSectors == 0));
            _SSFFSUTRemount(&vol);
            _SSFFSUTCheckRead(&vol, "a", len, 199u, SSF_FS_OUTCOME_OK);
        }
        SSFFSUnmount(&vol);
    }

    /* The last unit of a sector, which holds data of its first record, never programs: after a */
    /* failure before and one after an erase the sector is not used until the next Mount        */
    for (face = 0; face < 2u; face++)
    {
        kind = (face == 0u) ? SSF_FS_SIM_FAIL_TORN : SSF_FS_SIM_FAIL_CLEAN;
        _SSFFSUTFresh(&vol, sectors);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 0, SSF_FS_OUTCOME_OK));
        bad = vol.activeSector;
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim,
                                             (((uint32_t)bad + 1u) * SSF_FS_SECTOR_SIZE) -
                                             SSF_FS_PROGRAM_UNIT, kind));
        for (n = 0; (n < 4000u) && (vol.sector[bad].state != SSF_FS_SECTOR_EXCLUDED); n++)
        {
            (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len, &outcome);
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_DEVICE) ||
                       (outcome == SSF_FS_OUTCOME_UNCHANGED));
            (void)SSFFSReclaim(&vol, &more, &outcome);
        }
        SSF_ASSERT((vol.sector[bad].state == SSF_FS_SECTOR_EXCLUDED) &&
                   (vol.sector[bad].slotCount == 0));
        /* Other content first, as the loop above may end with that of the next one's start */
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len - 1u, 0, SSF_FS_OUTCOME_OK));
        for (n = 0; n < 200u; n++)
        { SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, (uint8_t)n, SSF_FS_OUTCOME_OK)); }
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "a", len, 199u, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* No slot 0 takes a program: DEVICE after the tries of one call, and the file is as it was */
    _SSFFSUTFresh(&vol, sectors);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 1, SSF_FS_OUTCOME_OK));
    for (i = 0; i < sectors; i++)
    {
        k = (i == vol.activeSector) ? 1u : 0u;
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim,
                                             (uint32_t)(_SSFFSUTSlotPtr(i, k) - _ssfFSUTMem),
                                             SSF_FS_SIM_FAIL_CLEAN));
    }
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 2, SSF_FS_OUTCOME_DEVICE) == false);
    _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
    _ssfFSUTSim.badProgramCount = 0;
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 2, SSF_FS_OUTCOME_OK));
    SSFFSUnmount(&vol);

    /* No sector erases any more: the first call that fails leaves out the sector it tried and */
    /* the next one, whose refusal ends it, and not one sector after the other                 */
    _SSFFSUTFresh(&vol, sectors);
    for (i = 0; i < sectors; i++)
    { SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSUTSim, (uint32_t)i * SSF_FS_SECTOR_SIZE)); }
    for (n = 0; SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len, &outcome); n++)
    { SSF_ASSERT(n < 60000u); }
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.excludedSectors >= 1u) && (stat.excludedSectors <= 2u));
    SSF_ASSERT(n > 0u);
    _SSFFSUTCheckRead(&vol, "a", len, (uint8_t)(n - 1u), SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* A sector in use never erases again, with a Mount before each change (J1-06): none fails */
    for (face = 0; face < 2u; face++)
    {
        _SSFFSUTFresh(&vol, sectors);
        bad = (uint16_t)((vol.activeSector + face) % sectors);
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSUTSim, (uint32_t)bad * SSF_FS_SECTOR_SIZE));
        fails = 0;
        for (n = 0; n < 1200u; n++)
        {
            _SSFFSUTRemount(&vol);
            if ((n % 5u) == 4u) (void)SSFFSRemove(&vol, "a", &outcome);
            else (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len, &outcome);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
            if ((n % 5u) == 4u) _SSFFSUTCheckAbsent(&vol, "a");
            else _SSFFSUTCheckRead(&vol, "a", len, (uint8_t)n, SSF_FS_OUTCOME_OK);
            if (vol.sector[bad].state == SSF_FS_SECTOR_EXCLUDED) fails++;
        }
        /* The erase was tried, and failed */
        SSF_ASSERT(fails > 0u);
        SSFFSUnmount(&vol);
    }

    /* The start of slot k of a sector never programs, torn or with no effect (J1-03), in one */
    /* session, and with a Mount before each change, a write or a remove (J1-04). With no     */
    /* effect one call fails, in which the sector is left out, and with a Mount before each   */
    /* none; torn, two at most in a row                                                       */
    for (face = 0; face < 12u; face++)
    {
        kind = ((face % 6u) < 3u) ? SSF_FS_SIM_FAIL_TORN : SSF_FS_SIM_FAIL_CLEAN;
        k = (uint16_t)(face % 3u);
        _SSFFSUTFresh(&vol, sectors);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "k", len, 1, SSF_FS_OUTCOME_OK));
        bad = (uint16_t)((vol.activeSector + 1u) % sectors);
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim,
                                             (uint32_t)(_SSFFSUTSlotPtr(bad, k) - _ssfFSUTMem),
                                             kind));
        fails = 0;
        for (n = 0; n < ((face < 6u) ? 3000u : 600u); n++)
        {
            if (face >= 6u) _SSFFSUTRemount(&vol);
            if ((n % 5u) == 4u) (void)SSFFSRemove(&vol, "a", &outcome);
            else (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len, &outcome);
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_DEVICE));
            fails = (outcome == SSF_FS_OUTCOME_OK) ? 0 : (fails + 1u);
            SSF_ASSERT(fails <= ((kind == SSF_FS_SIM_FAIL_CLEAN) ?
                                 ((face < 6u) ? 1u : 0u) : 2u));
        }
        /* Left out for the session, or not yet erased twice since */
        SSF_ASSERT((face >= 6u) || (vol.sector[bad].state == SSF_FS_SECTOR_EXCLUDED) ||
                   (vol.sector[bad].eraseCount < 2u));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 7, SSF_FS_OUTCOME_OK));
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "k", len, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "a", len, 7, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* Four sectors, the volume so full that reclaim copies into the one kept empty, where a unit */
    /* of a header copy, the first slot or the data never programs: with a Mount before each      */
    /* write, which forgets the failures, every write goes through all the same (J1-04)           */
    for (face = 0; (SSF_FS_SECTOR_SIZE >= 1024u) && (face < 8u); face++)
    {
        static const uint32_t ats[] =
        {
            0, SSF_FS_HEADER_COPY_OFFSET(1), SSF_FS_HEADER_REGION,
            SSF_FS_SECTOR_SIZE - (2u * SSF_FS_PROGRAM_UNIT)
        };

        kind = (face < 4u) ? SSF_FS_SIM_FAIL_TORN : SSF_FS_SIM_FAIL_CLEAN;
        _SSFFSUTFresh(&vol, 4u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "k", len, 1, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "l", SSF_FS_SECTOR_SIZE / 2u, 2, SSF_FS_OUTCOME_OK));
        for (n = 0; vol.sector[3].slotCount == 0u; n++)
        {
            SSF_ASSERT(n < 2000u);
            SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, (uint8_t)n, SSF_FS_OUTCOME_OK));
            for (i = 0, k = 0; i < 4u; i++) if (vol.sector[i].slotCount == 0u) k++;
            if (k == 1u) break;
        }
        for (bad = 0; vol.sector[bad].slotCount != 0u; bad++) SSF_ASSERT(bad < 3u);
        at = ats[face % 4u];
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim, ((uint32_t)bad * SSF_FS_SECTOR_SIZE) +
                                             (at - (at % SSF_FS_PROGRAM_UNIT)), kind));
        fails = 0;
        for (n = 0; n < 400u; n++)
        {
            _SSFFSUTRemount(&vol);
            (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len, &outcome);
            fails = (outcome == SSF_FS_OUTCOME_OK) ? 0 : (fails + 1u);
            SSF_ASSERT(fails <= 2u);
        }
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "k", len, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "l", SSF_FS_SECTOR_SIZE / 2u, 2, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* On two sectors one is not left out for a slot that fails torn: writes go past it */
    if (SSF_FS_SECTOR_SIZE >= 1024u)
    {
        _SSFFSUTFresh(&vol, 2u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 0, SSF_FS_OUTCOME_OK));
        bad = vol.activeSector;
        SSF_ASSERT(SSFFSSimSetBadProgram(&_ssfFSUTSim,
                                         (uint32_t)(_SSFFSUTSlotPtr(bad, 1u) - _ssfFSUTMem)));
        for (n = 0; n < 1000u; n++)
        {
            (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len, &outcome);
            SSF_ASSERT(vol.sector[bad].state != SSF_FS_SECTOR_EXCLUDED);
        }
        SSF_ASSERT(vol.sector[bad].eraseCount > 2u);
        SSFFSUnmount(&vol);
    }

    /* Slot k of a sector takes no program, for a write and for a remove */
    for (c = 0; c < 4u; c++)
    {
        k = (uint16_t)(c & 1u);
        isRemove = (c >= 2u);
        if (isRemove && (k == 0)) continue;
        _SSFFSUTFresh(&vol, sectors);
        if (k > 0) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 1, SSF_FS_OUTCOME_OK));
        /* A new volume starts in sector 0. The call tries twice there, then elsewhere (J1-04) */
        bad = 0;
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim,
                                             (uint32_t)(_SSFFSUTSlotPtr(bad, k) - _ssfFSUTMem),
                                             SSF_FS_SIM_FAIL_CLEAN));
        if (isRemove) SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome) &&
                                 (outcome == SSF_FS_OUTCOME_OK));
        else SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 2, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(vol.activeSector != bad);
        SSF_ASSERT(vol.sector[bad].slotCount == (k + 1u));
        _ssfFSUTSim.badProgramCount = 0;
        SSF_ASSERT(vol.sector[bad].dataBottom ==
                   (SSF_FS_HEADER_REGION + ((k + 1u) * SSF_FS_SLOT_REGION)));

        /* The next change does not touch that slot */
        if (isRemove == false) SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 3, SSF_FS_OUTCOME_OK));
        SSF_ASSERT(_SSFFSUTSlotPtr(bad, k)[0] == 0xffu);
        if (isRemove) SSF_ASSERT(SSFFSSize(&vol, "a", &got, &outcome) == false);
        else _SSFFSUTCheckRead(&vol, "a", len, 3, SSF_FS_OUTCOME_OK);
        /* Once space is needed, reclaim erases the sector and it is used again: no failure since */
        for (n = 0; (n < 2000u) && ((vol.sector[bad].eraseCount == 0) ||
                                    (vol.sector[bad].state != SSF_FS_SECTOR_DATA)); n++)
        {
            (void)_SSFFSUTWrite(&vol, "a", len, (uint8_t)n, SSF_FS_OUTCOME_OK);
            (void)SSFFSReclaim(&vol, &more, &outcome);
        }
        SSF_ASSERT(vol.sector[bad].state == SSF_FS_SECTOR_DATA);
        SSF_ASSERT(vol.sector[bad].eraseCount > 0);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a Remove with no room for deletion records while a sector is left out (K1-01 of    */
/* wip/fs_audit_10.txt): the records are voided, unless that sector holds one of the file, or a  */
/* slot that does not read, whose name is not known; then DEVICE, and the file stays.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTExcludedVoid(void)
{
    static const char *names[] = { "f0", "f1", "f2", "f3", "f4" };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint16_t home[5];
    uint16_t i;
    uint16_t k;
    uint8_t what;
    uint8_t n;
    bool isOK;

    for (what = 0; what < 7u; what++)
    {
        /* Two files in one sector, two in the next, one in the third, no room, the fourth empty */
        _SSFFSUTFresh(&vol, 4u);
        for (n = 0; n < 5u; n++)
        {
            SSF_ASSERT(_SSFFSUTWrite(&vol, names[n], 20, n, SSF_FS_OUTCOME_OK));
            home[n] = _SSFFSUTEntry(&vol, names[n])->current.ext[0].sector;
            i = vol.activeSector;
            if (n != 0u && n != 2u)
            {
                vol.sector[i].dataBottom = SSF_FS_HEADER_REGION +
                                           ((uint32_t)vol.sector[i].slotCount * SSF_FS_SLOT_REGION);
            }
        }
        SSF_ASSERT((home[0] == home[1]) && (home[2] == home[3]) && (home[0] != home[2]) &&
                   (home[4] != home[0]) && (home[4] != home[2]));
        for (i = 0; i < 4u; i++)
        {
            if (vol.sector[i].slotCount != 0) continue;
            vol.sector[i].state = SSF_FS_SECTOR_EXCLUDED;
            /* What 5: a cut erase may have left its header, so its slots are not known */
            if (what == 5u) vol.sector[i].marks |= SSF_FS_MARK_LEFTOVER;
        }
        k = _SSFFSUTEntry(&vol, "f3")->current.ext[0].slot;
        SSF_ASSERT(home[0] == 0);
        if ((what >= 1u) && (what <= 4u)) vol.sector[home[2]].state = SSF_FS_SECTOR_EXCLUDED;
        if (what == 6u) vol.sector[0].state = SSF_FS_SECTOR_EXCLUDED;
        /* What 3 and 4: the slot of f3 does not read; what 4: and is void */
        if ((what == 3u) || (what == 4u)) _SSFFSUTSlotPtr(home[3], k)[4] ^= 0x01u;
        if (what == 4u)
        {
            memset(&_ssfFSUTMem[((size_t)home[3] * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_REGION +
                                (((size_t)k + 1u) * SSF_FS_SLOT_REGION) - SSF_FS_PROGRAM_UNIT],
                   0, SSF_FS_PROGRAM_UNIT);
        }

        /* What 2 and 6: a record of the file itself is in the sector left out */
        n = (what == 2u) ? 2u : 0u;
        isOK = (what < 2u) || (what == 4u);
        SSF_ASSERT(SSFFSRemove(&vol, names[n], &outcome) == isOK);
        SSF_ASSERT(outcome == (isOK ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEVICE));
        for (i = 0; i < 2u; i++)
        {
            if (isOK) _SSFFSUTCheckAbsent(&vol, names[n]);
            else _SSFFSUTCheckRead(&vol, names[n], 20, n, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "f1", 20, 1, SSF_FS_OUTCOME_OK);
            _SSFFSUTCheckRead(&vol, "f4", 20, 4, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
            _SSFFSUTRemountRaw(&vol, 4u);
        }
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests what a change leaves that failed in all the tries of its call (K5-02 of            */
/* wip/fs_audit_10.txt): the file, now and after a Mount, and a sequence number no try used.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAllTries(void)
{
    const size_t len = 40u;
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint64_t sequence;
    uint32_t n;
    uint16_t i;
    uint16_t k;
    uint8_t what;
    bool more;

    for (what = 0; what < 2u; what++)
    {
        /* The next slot of every sector takes no program: two tries in one, then one elsewhere */
        _SSFFSUTFresh(&vol, 4u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 1, SSF_FS_OUTCOME_OK));
        for (i = 0; i < 4u; i++)
        {
            SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim,
                                                 (uint32_t)(_SSFFSUTSlotPtr(i,
                                                 vol.sector[i].slotCount) - _ssfFSUTMem),
                                                 SSF_FS_SIM_FAIL_CLEAN));
        }
        sequence = vol.nextSequence;
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT(((what == 0u) ? SSFFSRemove(&vol, "a", &outcome) :
                    SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, 2), len, &outcome)) == false);
        SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) && (vol.nextSequence == (sequence + 3u)));
        _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }

    /* The last unit of three of four sectors, data of the first record, takes no program: the */
    /* rule for programs that fail before and after an erase leaves two sectors in use         */
    _SSFFSUTFresh(&vol, 4u);
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSUTSim,
                                             (((uint32_t)i + 1u) * SSF_FS_SECTOR_SIZE) -
                                             SSF_FS_PROGRAM_UNIT, SSF_FS_SIM_FAIL_CLEAN));
    }
    for (n = 0; n < 2000u; n++)
    {
        (void)SSFFSWriteFile(&vol, "a", _SSFFSUTPattern(len, (uint8_t)n), len, &outcome);
        (void)SSFFSReclaim(&vol, &more, &outcome);
        for (i = 0, k = 0; i < 4u; i++)
        { if (vol.sector[i].state != SSF_FS_SECTOR_EXCLUDED) k++; }
        SSF_ASSERT(k >= 2u);
    }
    SSF_ASSERT(k < 4u);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a new name with every entry in use, one by a removed name, while the sector that   */
/* holds it does not erase: TOO_MANY_FILES, not DEVICE, which at each boot would hide the reason. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTEntryHeld(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    char name[8];
    uint16_t f;
    uint16_t slot;

    /* Are the files below too many for the volume? */
    if ((SSF_FS_SECTOR_SIZE < 4096u) || (SSF_FS_MAX_FILES > 64u)) return;

    /* The removed file is in the first or the second slot of its sector (M5-03) */
    for (slot = 0; (slot < 2u) && (slot < SSF_FS_MAX_FILES); slot++)
    {
        _SSFFSUTFresh(&vol, 6u);
        for (f = 0; f < SSF_FS_MAX_FILES; f++)
        {
            snprintf(name, sizeof(name), "n%u", (unsigned)f);
            SSF_ASSERT(_SSFFSUTWrite(&vol, name, 8, (uint8_t)f, SSF_FS_OUTCOME_OK));
        }
        snprintf(name, sizeof(name), "n%u", (unsigned)slot);
        SSF_ASSERT(_SSFFSUTEntry(&vol, name)->current.ext[0].slot == slot);
        f = _SSFFSUTEntry(&vol, name)->current.ext[0].sector;
        SSF_ASSERT(SSFFSRemove(&vol, name, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSUTSim, (uint32_t)f * SSF_FS_SECTOR_SIZE));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8, 1, SSF_FS_OUTCOME_TOO_MANY_FILES) == false);
        SSF_ASSERT(vol.sector[f].state == SSF_FS_SECTOR_EXCLUDED);
        /* The entry is held until the sector erases */
        _SSFFSUTRemount(&vol);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8, 1, SSF_FS_OUTCOME_TOO_MANY_FILES) == false);
        memset(_ssfFSUTSim.badErase, 0, sizeof(_ssfFSUTSim.badErase));
        _SSFFSUTRemount(&vol);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "new", 8, 1, SSF_FS_OUTCOME_OK));
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a full index while a retired sector holds a removed file's record whose void mark  */
/* a cut erase lifted (M1-05 of wip/fs_audit_11.txt): the deletion record, released before, has  */
/* no entry. Mount succeeds, the file stays gone, and that sector is erased before any change.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVoidLifted(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    char name[8];
    uint16_t f;
    uint8_t what;

    /* Are the files below too many for one sector? */
    if ((SSF_FS_SECTOR_SIZE < 4096u) || (SSF_FS_MAX_FILES > 32u)) return;

    /* The removed name sorts before the files' (what 0, 2), or after them (what 1, 3) */
    for (what = 0; what < 4u; what++)
    {
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(1, (what & 1u) ? "z" : "a", 1, 8);
        _SSFFSUTObsoleteUnit(1, 0, true);
        _SSFFSUTObsoleteUnit(1, 1, true);
        /* One bit of the void mark is left: it marks nothing, and no program may touch it */
        _SSFFSUTSlotPtr(1, 0)[SSF_FS_SLOT_PROG_SIZE] = 0xfeu;
        _SSFFSUTAddTomb(0, (what & 1u) ? "z" : "a", 2);
        for (f = 0; f < SSF_FS_MAX_FILES; f++)
        {
            snprintf(name, sizeof(name), "n%u", (unsigned)f);
            _SSFFSUTAddFile(0, name, 3u + (uint64_t)f, 8);
        }
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_NEEDS_ERASE);
        _SSFFSUTCheckAbsent(&vol, (what & 1u) ? "z" : "a");
        for (f = 0; f < SSF_FS_MAX_FILES; f++)
        {
            snprintf(name, sizeof(name), "n%u", (unsigned)f);
            _SSFFSUTCheckSize(&vol, name, 8, SSF_FS_OUTCOME_OK);
        }
        /* What 2 and 3: the erase fails; the write goes on without the sector */
        if (what >= 2u)
        {
            SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSUTSim, SSF_FS_SECTOR_SIZE));
            SSF_ASSERT(_SSFFSUTWrite(&vol, "n0", 10, 1, SSF_FS_OUTCOME_OK));
            SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_EXCLUDED);
            memset(_ssfFSUTSim.badErase, 0, sizeof(_ssfFSUTSim.badErase));
            _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        }
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 100u);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "n0", 9, 1, SSF_FS_OUTCOME_OK));
        /* The erase is over, not only started */
        SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_DATA);
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, (what & 1u) ? "z" : "a");
        _SSFFSUTCheckSize(&vol, "n0", 9, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a full index when a cut erase lifted a removed file's void mark and the sector's   */
/* retirement marks (N1-01): its deletion record is still there but has no entry. Mount works,   */
/* the file stays gone, and the first change voids the record again.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTTombNoEntry(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    const char *goneStr;
    char name[8];
    uint16_t f;
    uint8_t what;
    bool more;

    /* Are the files below too many for one sector? */
    if ((SSF_FS_SECTOR_SIZE < 4096u) || (SSF_FS_MAX_FILES > 32u)) return;

    /* The removed name sorts before the files' (what 0), or after them (1); +2: reclaim is the */
    /* first call, and must void it too before an erase takes the deletion record              */
    for (what = 0; what < 4u; what++)
    {
        goneStr = ((what & 1u) == 0u) ? "a" : "z";
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(1, goneStr, 1, 8);
        _SSFFSUTAddTomb(0, goneStr, 2);
        for (f = 0; f < SSF_FS_MAX_FILES; f++)
        {
            snprintf(name, sizeof(name), "n%u", (unsigned)f);
            _SSFFSUTAddFile(0, name, 3u + (uint64_t)f, 8);
        }
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_DATA);
        _SSFFSUTCheckAbsent(&vol, goneStr);
        for (f = 0; f < SSF_FS_MAX_FILES; f++)
        {
            snprintf(name, sizeof(name), "n%u", (unsigned)f);
            _SSFFSUTCheckSize(&vol, name, 8, SSF_FS_OUTCOME_OK);
        }
        _SSFFSUTCheckStatus(1, 0, 0xffu);
        if (what & 2u)
        {
            SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome));
            _SSFFSUTCheckStatus(1, 0, 0x00u);
        }
        SSF_ASSERT(_SSFFSUTWrite(&vol, "n0", 9, 1, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckStatus(1, 0, 0x00u);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, goneStr);
        _SSFFSUTCheckSize(&vol, "n0", 9, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a deletion record is not let go before a slot that does not read then, and    */
/* may be an older record of its name, is void (N1-02): with a weak bit it could read right      */
/* later, and flash would hold a removed file. Reads fail from read out on in the call that      */
/* finishes the erase: the release then waits for the write, as Stat may look but not program.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTReleaseVoids(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSSimCounters_t counters;
    uint32_t out;
    uint16_t owed = 0;
    bool more;

    for (out = 0; out < 200u; out++)
    {
        /* "a": version 1 in retired sector 1; version 2, its data cut, and its removal in 0 */
        _SSFFSUTFormatted();
        _SSFFSUTAddFile(1, "a", 1, 8);
        _SSFFSUTObsoleteUnit(1, 0, true);
        _SSFFSUTObsoleteUnit(1, 1, true);
        _SSFFSUTAddFile(0, "a", 2, 8);
        _SSFFSUTCorruptData(0, 0);
        _SSFFSUTAddTomb(0, "a", 3);
        SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
        SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_NEEDS_ERASE);
        SSF_ASSERT((_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_TOMB_NEEDED) != 0);

        /* The erase of sector 1 is under way when version 2's slot stops reading good */
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 100u);
        SSF_ASSERT(SSFFSReclaim(&vol, &more, &outcome));
        SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_ERASING);
        _SSFFSUTCheckStatus(0, 0, 0xffu);
        _SSFFSUTWeakBit(0, 0, true);
        SSFFSSimSetEraseBusy(&_ssfFSUTSim, 0);
        while (SSFFSSimIsBusy(&_ssfFSUTSim)) { }
        SSFFSSimReadOutageAt(&_ssfFSUTSim, out, SSF_FS_UT_OUTAGE_LASTING);
        (void)SSFFSReclaim(&vol, &more, &outcome);
        SSFFSSimReadOutageAt(&_ssfFSUTSim, 0, 0);
        if (vol.isReleaseOwed)
        {
            SSFFSSimResetCounters(&_ssfFSUTSim);
            SSFFSStat(&vol, &stat);
            SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
            SSF_ASSERT((counters.programs == 0) && (counters.erases == 0));
            /* Released already? Then the void had landed before the outage */
            if (_SSFFSUTEntry(&vol, "a") == NULL) _SSFFSUTCheckStatus(0, 0, 0x00u);
            else owed++;
        }
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 8, 1, SSF_FS_OUTCOME_OK));
        if (_SSFFSUTEntry(&vol, "a") == NULL) _SSFFSUTCheckStatus(0, 0, 0x00u);
        else SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_EXCLUDED);

        /* It reads good again: no record */
        _SSFFSUTWeakBit(0, 0, false);
        _SSFFSUTRemountRaw(&vol, SSF_FS_UT_SECTORS);
        _SSFFSUTCheckAbsent(&vol, "a");
        _SSFFSUTCheckRead(&vol, "c", 8, 1, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(owed > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that no status unit is programmed twice (C08): a void mark a cut left with two     */
/* bits, one of which reads wrong once in any read of the next Remove (M1-01 of                  */
/* wip/fs_audit_11.txt); and the data of a lost slot below a deletion record, which is no lost   */
/* slot itself (M1-02). The simulator traps the second program of a unit.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTVoidOnce(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t at;
    uint32_t n;
    uint32_t len;
    uint16_t i;
    uint8_t bit;
    bool isFired;

    for (bit = 0; bit < 2u; bit++)
    {
        for (n = 0, isFired = true; isFired; n++)
        {
            _SSFFSUTFormatted();
            _SSFFSUTAddFile(0, "a", 1, 30);
            _SSFFSUTAddFile(0, "c", 2, 20);
            _SSFFSUTCorruptData(0, 1);
            _SSFFSUTAddFile(0, "c", 3, 20);
            _SSFFSUTCorruptData(0, 2);
            at = (uint32_t)(_SSFFSUTSlotPtr(0, 1) - _ssfFSUTMem) + SSF_FS_SLOT_PROG_SIZE;
            _ssfFSUTMem[at] = 0xfcu;
            SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
            SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, n, SSF_FS_SIM_READ_FAULT_FLIP, bit));
            (void)SSFFSRemove(&vol, "c", &outcome);
            isFired = (_ssfFSUTSim.isReadFaultArmed == false);
            SSFFSSimDisarm(&_ssfFSUTSim);
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_NOT_FOUND) || isFired);
            _SSFFSUTCheckSize(&vol, "a", 30, SSF_FS_OUTCOME_OK);
            SSFFSUnmount(&vol);
        }
        SSF_ASSERT(n > 3u);
    }

    /* The file fills its sector down to its deletion record's slots, then its slot is lost */
    len = SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION - (3u * SSF_FS_SLOT_REGION);
    if (len > SSF_FS_MAX_FILE_SIZE) return;
    _SSFFSUTFresh(&vol, 4u);
    memset(_ssfFSUTData, 0x41, len);
    memset(&_ssfFSUTData[SSF_FS_SLOT_PROG_SIZE], 0xff, SSF_FS_PROGRAM_UNIT);
    SSF_ASSERT(SSFFSWriteFile(&vol, "a", _ssfFSUTData, len, &outcome));
    i = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    SSF_ASSERT(SSFFSRemove(&vol, "a", &outcome));
    n = vol.sector[i].slotCount;
    SSFFSUnmount(&vol);
    if (n != 3u) return;
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, ((uint32_t)i * SSF_FS_SECTOR_SIZE) +
                                                   SSF_FS_HEADER_REGION));
    _SSFFSUTRemountRaw(&vol, 4u);
    SSF_ASSERT(vol.sector[i].slotCount == 3u);
    _SSFFSUTWrite(&vol, "b", 10, 1, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests what the documented limits of weak bits cost (K5-07 of wip/fs_audit_10.txt), each  */
/* an acknowledged change lost: a record over a weak bit in free space, or over a cut record     */
/* that read erased (AR01, AR05); a third record lost at one Mount; a sector used after two cuts */
/* in its retirement. No other content than one once written, and no other file changes.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWeakLimits(void)
{
    SSFFSVol_t vol;
    size_t readLen;
    uint32_t at;
    uint32_t j;
    uint16_t k;

    /* A cell that read erased when the record was written, where that needs a 1, reads 0 */
    _SSFFSUTFresh(&vol, 4u);
    _SSFFSUTWrite(&vol, "k", 30, 9, SSF_FS_OUTCOME_OK);
    _SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTWrite(&vol, "a", 100, 2, SSF_FS_OUTCOME_OK);
    at = _SSFFSUTDataAt(&vol, "a");
    for (j = 0; (_ssfFSUTMem[at + j] & 0x01u) == 0; j++) SSF_ASSERT(j < 99u);
    SSFFSUnmount(&vol);
    _ssfFSUTMem[at + j] &= 0xfeu;
    _SSFFSUTRemountRaw(&vol, 4u);
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckRead(&vol, "k", 30, 9, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* A write cut, every bit of which reads erased at one Mount and programmed at a later one */
    _SSFFSUTFresh(&vol, 4u);
    _SSFFSUTWrite(&vol, "k", 30, 9, SSF_FS_OUTCOME_OK);
    _SSFFSUTWrite(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    _SSFFSUTWrite(&vol, "a", 100, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    for (j = 0; j < sizeof(_ssfFSUTSnap); j++)
    {
        k = _ssfFSUTMem[j];
        _ssfFSUTMem[j] = _ssfFSUTSnap[j];
        _ssfFSUTSnap[j] = (uint8_t)k;
    }
    _SSFFSUTRemountRaw(&vol, 4u);
    _SSFFSUTCheckRead(&vol, "a", 100, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTWrite(&vol, "a", 100, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
    for (j = 0; j < sizeof(_ssfFSUTSnap); j++) _ssfFSUTMem[j] &= _ssfFSUTSnap[j];
    _SSFFSUTRemountRaw(&vol, 4u);
    SSF_ASSERT(SSFFSReadFile(&vol, "a", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen, NULL));
    SSF_ASSERT((readLen == 100u) && (memcmp(_ssfFSUTRead, _SSFFSUTPattern(100, 1), 100) == 0));
    _SSFFSUTCheckRead(&vol, "k", 30, 9, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* One lost record more than Mount remembers reads whole before the first change: not void */
    _SSFFSUTFresh(&vol, 4u);
    _SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
    for (k = 1; k <= SSF_FS_LOST_KEPT; k++)
    { _SSFFSUTWrite(&vol, (k == 1u) ? "t" : "u", 10, 3, SSF_FS_OUTCOME_OK); }
    _SSFFSUTWrite(&vol, "a", 40, 2, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.ext[0].slot == k);
    SSFFSUnmount(&vol);
    for (k = 1; k <= (SSF_FS_LOST_KEPT + 1u); k++) _SSFFSUTWeakBit(0, k, true);
    _SSFFSUTRemountRaw(&vol, 4u);
    SSF_ASSERT(vol.lostCount == SSF_FS_LOST_KEPT);
    _SSFFSUTWeakBit(0, SSF_FS_LOST_KEPT + 1u, false);
    _SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_UNCHANGED);
    _SSFFSUTCheckStatus(0, SSF_FS_LOST_KEPT, 0x00u);
    _SSFFSUTCheckStatus(0, SSF_FS_LOST_KEPT + 1u, 0xffu);
    SSFFSUnmount(&vol);
    _SSFFSUTRemountRaw(&vol, 4u);
    _SSFFSUTCheckRead(&vol, "a", 40, 2, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Both retirement marks read erased at a Mount, and programmed at the next */
    _SSFFSUTFresh(&vol, 4u);
    _SSFFSUTWrite(&vol, "a", 40, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTRemount(&vol);
    _SSFFSUTWrite(&vol, "b", 40, 2, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(vol.sector[0].slotCount == 2u);
    SSFFSUnmount(&vol);
    _SSFFSUTObsoleteUnit(0, 0, true);
    _SSFFSUTObsoleteUnit(0, 1u, true);
    _SSFFSUTRemountRaw(&vol, 4u);
    _SSFFSUTCheckAbsent(&vol, "a");
    _SSFFSUTCheckAbsent(&vol, "b");
    _SSFFSUTWrite(&vol, "b", 40, 3, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "b", 40, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Reclaim on two sectors, one blank and one retired that holds the only header, with */
/* reads that fail for a while: that header is not erased before the other sector has one.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTOutageLastHeader(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t start;
    uint32_t count;
    bool more;

    _SSFFSUTFormattedN(2u);
    memset(_ssfFSUTMem, 0xff, SSF_FS_SECTOR_SIZE);
    _SSFFSUTObsoleteUnit(1, 0, true);
    _SSFFSUTObsoleteUnit(1, 1, true);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));
    for (start = 0; start < 12u; start++)
    {
        for (count = 1u; count < 12u; count++)
        {
            _SSFFSUTRestoreN(&vol, 2u);
            SSFFSSimReadOutageAt(&_ssfFSUTSim, start, count);
            SSFFSSimCutAt(&_ssfFSUTSim, 0, SSF_FS_SIM_CUT_NEARLY_DONE);
            (void)SSFFSReclaim(&vol, &more, NULL);
            SSFFSSimDisarm(&_ssfFSUTSim);
            SSFFSUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSUTSim);
            SSF_ASSERT(_SSFFSUTMount(&vol, 2u, &outcome));
            SSFFSUnmount(&vol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Format over a sector whose first header copy was altered to a low generation, with */
/* the old one in the second copy (I5-01 of wip/fs_audit_8.txt): the new volume is above both.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatBothCopies(void)
{
    SSFFSOutcome_t outcome;
    SSFFSHeader_t hdr;
    uint8_t old[SSF_FS_HEADER_PROG_SIZE];
    uint32_t newest = 0;
    uint16_t i;

    _SSFFSUTSimInit();
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        _SSFFSUTPutHeader(i, 9, 1);
        memcpy(old, &_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_COPY_OFFSET(1)],
               sizeof(old));
        _SSFFSUTPutHeader(i, 1, 1);
        memcpy(&_ssfFSUTMem[((size_t)i * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_COPY_OFFSET(1)], old,
               sizeof(old));
    }
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL, &outcome));
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
        if (hdr.generation > newest) newest = hdr.generation;
    }
    SSF_ASSERT(newest == 10u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests which of two copies Mount uses, as a cut in a reclaim leaves them (C4-05): of a    */
/* deletion record, the source and not the copy, wherever each is, but not one in a sector with  */
/* one retirement mark (FS-37). Of a file, the copy if the source stops reading during Mount.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountCopies(void)
{
    SSFFSVol_t vol;
    const SSFFSEntry_t *ent;
    uint32_t at;
    uint32_t r;
    uint16_t source;
    uint16_t used = 0;
    uint8_t c;
    uint8_t n;
    bool isLost = false;

    for (c = 0; c < 3u; c++)
    {
        source = (c == 0u) ? 2u : 1u;
        _SSFFSUTFormattedN(3u);
        _SSFFSUTAddFile(0, "a", 1, 20);
        _SSFFSUTAddCopy(source, true, 0);
        _SSFFSUTAddCopy((uint16_t)(3u - source), true, 1);
        if (c == 2u) _SSFFSUTObsoleteUnit(1, 0, true);
        _SSFFSUTRemountRaw(&vol, 3u);
        _SSFFSUTCheckAbsent(&vol, "a");
        SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->flags & SSF_FS_ENTRY_TOMB_NEEDED);
        SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->tomb.sector == ((c == 1u) ? 1u : 2u));
        SSFFSUnmount(&vol);
    }

    /* Every read of the source from read r on is wrong */
    for (r = 0; isLost == false; r++)
    {
        SSF_ASSERT(r < 48u);
        _SSFFSUTFormattedN(3u);
        _SSFFSUTAddCopy(1, false, 0);
        _SSFFSUTAddCopy(2, false, 1);
        at = (uint32_t)(_SSFFSUTSlotPtr(1, 0) - _ssfFSUTMem);
        for (n = 0; n < SSF_FS_SIM_MAX_READ_FAULTS; n++)
        {
            SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSUTSim, at, r + n, SSF_FS_SIM_READ_FAULT_FLIP,
                                            0));
        }
        _SSFFSUTRemountRaw(&vol, 3u);
        SSFFSSimDisarm(&_ssfFSUTSim);
        ent = _SSFFSUTEntry(&vol, "a");
        /* Is the file lost: the source chosen, and then unreadable in the check of the file? */
        if (ent == NULL)
        {
            /* Yes, one read earlier it was not chosen */
            SSF_ASSERT(used == 2u);
            isLost = true;
        }
        else used = ent->current.ext[0].sector;
        SSFFSUnmount(&vol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the file system interface.                                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnitTest(void)
{
    /* Tests of what one failed try leaves on flash and in RAM set one try a call (J1-04) */
    const uint8_t tries = _ssffsTriesForTest;

    _SSFFSUTHeaderCodec();
#if SSF_FS_UT_SECTOR_4K
    _SSFFSUTSlotCodec();
#endif
    _SSFFSUTFormatDBC();
#if SSF_FS_ENABLE_STORAGE_SIM == 1
#if SSF_FS_UT_SECTORS_12
    _SSFFSUTFormat();
#if (SSF_FS_MAX_FILES >= SSF_FS_UT_SECTORS) && (SSF_FS_MAX_FILE_SIZE >= 100u)
    _SSFFSUTFormatBadSector();
    _SSFFSUTFormatOutage();
#endif
    _SSFFSUTFormatCut();
    _SSFFSUTFormatCutNoHeader();
    _SSFFSUTFormatCutTwice();
    _SSFFSUTFormatOnlyHeader();
    _SSFFSUTMountDBC();
#endif
#if SSF_FS_UT_SECTORS_12 && SSF_FS_UT_FILES_32 && SSF_FS_UT_FILE_12K
    _SSFFSUTMountTomb();
#endif
#if SSF_FS_UT_SECTORS_12 && SSF_FS_UT_FILE_12K
    _SSFFSUTMountSectors();
    _SSFFSUTMountHeaderCopies();
#endif
#if SSF_FS_UT_SCALED
    _SSFFSUTFormatOrder();
    _SSFFSUTFormatLostHeader();
    _SSFFSUTMountBasic();
    _SSFFSUTMountVersions();
    _SSFFSUTSequence64();
    _SSFFSUTLostAfterVoid();
    _SSFFSUTSlotDecayAtMount();
    _SSFFSUTTakeFreedEntry();
    _SSFFSUTVoidExtIndex();
    _SSFFSUTClaimMendsTomb();
    _SSFFSUTLostInUse();
    _SSFFSUTRemoveCutData();
    _SSFFSUTSequenceObsolete();
    _SSFFSUTRemoveKeepsReserve();
    _SSFFSUTReleaseAfterOpen();
    _SSFFSUTRemoveVoid();
    _SSFFSUTReadWrongSlot();
    _SSFFSUTSameSlotChanged();
    _SSFFSUTReadSlotChanged();
    _SSFFSUTMountDataMisread();
#if (SSF_FS_MAX_FILES >= 3u) && (SSF_FS_MAX_FILE_SIZE >= (SSF_FS_UT_CAP / 2u))
    _ssffsTriesForTest = 1u;
    _SSFFSUTFailedSettled();
    _ssffsTriesForTest = tries;
    _SSFFSUTTryFull();
    _SSFFSUTTakeCopies();
    _SSFFSUTEmptyNotBlank();
    _SSFFSUTMountTurningBit();
#endif
    _SSFFSUTLostNotData();
    _SSFFSUTTurnsInCall();
    _SSFFSUTReclaimOutageMarks();
    _SSFFSUTBadUnit();
    _SSFFSUTExcludedVoid();
    _SSFFSUTAllTries();
    _SSFFSUTEntryHeld();
    _SSFFSUTVoidLifted();
    _SSFFSUTTombNoEntry();
    _SSFFSUTReleaseVoids();
    _SSFFSUTVoidOnce();
    _SSFFSUTWeakLimits();
    _SSFFSUTFormatBothCopies();
    _SSFFSUTOutageLastHeader();
    _SSFFSUTMountCopies();
    _SSFFSUTGapBottom();
    _SSFFSUTRemoveVoidMore();
    _SSFFSUTMountCraftedFields();
    _SSFFSUTRemoveTombRoom();
    _SSFFSUTCallFinishes();
    _SSFFSUTReclaimDeviceMore();
    _SSFFSUTEraseCountEnd();
    _SSFFSUTMountSuspectRounds();
    _SSFFSUTWriteSame();
    _SSFFSUTNoAnswer();
    _SSFFSUTNoWipe();
    _SSFFSUTCrafted();
    _SSFFSUTManyDecays();
    _SSFFSUTRemove();
    _SSFFSUTRemoveSmallRoom();
    _SSFFSUTSpace();
    _SSFFSUTVolumeMaxSize();
    _SSFFSUTReclaimPlan();
    _ssffsTriesForTest = 1u;
    _SSFFSUTDeviceLanded();
    _ssffsTriesForTest = tries;
    _SSFFSUTFormatStays();
    _SSFFSUTHeaderMisread();
    _SSFFSUTBlankMisread();
    _SSFFSUTExcludeTwoReads();
    _SSFFSUTNewestMisread();
    _SSFFSUTLostSlotData();
    _SSFFSUTCutSlotRun();
    _SSFFSUTRemoveRepeat();
    _SSFFSUTDirectProgram();
#if SSF_FS_ENABLE_ENCRYPTION == 1
    _SSFFSUTEncryptSizes();
#endif
#endif
#if SSF_FS_UT_STD
    _SSFFSUTMountLostSlot();
    _SSFFSUTMountLostErasedLook();
    _SSFFSUTSlotImageData();
    _SSFFSUTMountExtentBounds();
    _ssffsTriesForTest = 1u;
    _SSFFSUTUnderstatedLive();
    _ssffsTriesForTest = tries;
    _SSFFSUTDecayedLive();
    _SSFFSUTDecayedData();
    _SSFFSUTErasingFallback();
    _SSFFSUTDecayedSource();
    _SSFFSUTZeroLive();
    _SSFFSUTSequenceAfterLost();
    _ssffsTriesForTest = 1u;
    _SSFFSUTDeviceRetryCut();
    _ssffsTriesForTest = tries;
    _SSFFSUTSettleLost();
    _SSFFSUTLostStaysLost();
    _SSFFSUTRemoveMissingHolds();
    _SSFFSUTRemoveWear();
    _SSFFSUTHiddenVoided();
    _SSFFSUTFormatCutFull();
    _SSFFSUTTombUntilErased();
    _ssffsTriesForTest = 1u;
    _SSFFSUTCreateAfterRelease();
    _ssffsTriesForTest = tries;
    _SSFFSUTDecayedSlot();
    _SSFFSUTHeaderCut();
    _SSFFSUTFallbackNoRoom();
    _SSFFSUTFallbackGone();
    _SSFFSUTTombRebuilt();
#if SSF_FS_UT_MIN_EXT_256
    _SSFFSUTRemoveDropped();
#endif
    _SSFFSUTSlotNotBlank();
    _SSFFSUTHeaderKept();
#if SSF_FS_UT_MIN_EXT_256
    _SSFFSUTMaxWriteSmallGap();
#endif
    _SSFFSUTMaxWriteTomb();
    _SSFFSUTRemoveReserveCut();
    _SSFFSUTCreateAfterErase();
    _SSFFSUTCreateNoEmpty();
    _SSFFSUTSilentRelease();
    _ssffsTriesForTest = 1u;
    _SSFFSUTCopyFails();
    _ssffsTriesForTest = tries;
    _SSFFSUTCountAgain();
    _SSFFSUTMountSlotOverlap();
#endif
#if (SSF_FS_SECTOR_SIZE >= 4096u) && SSF_FS_UT_SECTORS_12 && SSF_FS_UT_FILE_12K
    _SSFFSUTMountCapacity();
#endif
#if SSF_FS_UT_STD
    _SSFFSUTMountSuspect();
#endif
#if SSF_FS_UT_STD
    _SSFFSUTWriteRead();
    _SSFFSUTReadOnce();
    _SSFFSUTOutage();
    _SSFFSUTVoid();
    _SSFFSUTRetireCut();
    _SSFFSUTNoStaticLevel();
#endif
#if SSF_FS_UT_STD && SSF_FS_UT_WORK_64
    _ssffsTriesForTest = 1u;
    _SSFFSUTWriteFaults();
    _ssffsTriesForTest = tries;
#endif
#if SSF_FS_UT_STD && SSF_FS_UT_MIN_EXT_256
    _SSFFSUTReclaimStep();
#endif
#if SSF_FS_UT_STD
    _SSFFSUTReclaimRelease();
    _SSFFSUTReclaimFaults();
    _SSFFSUTEraseFailTwo();
    _SSFFSUTEraseFailNoHeader();
#endif
#if SSF_FS_UT_STD && SSF_FS_UT_MIN_EXT_256
    _ssffsTriesForTest = 1u;
    _SSFFSUTRelocateFaults();
    _SSFFSUTRelocateFlip();
    _ssffsTriesForTest = tries;
#endif
#if SSF_FS_UT_STD
    _SSFFSUTFaultSweep();
#endif
#if SSF_FS_UT_STD && SSF_FS_UT_MIN_EXT_256 && SSF_FS_UT_PU_CHECKED
    _SSFFSUTExcludedTomb();
    _ssffsTriesForTest = 1u;
    _SSFFSUTObsoleteFailTomb();
    _SSFFSUTEraseVerifyFailTomb();
    _ssffsTriesForTest = tries;
    _SSFFSUTTombCopyFallback();
#endif
#if SSF_FS_UT_STD && SSF_FS_UT_WORK_64
    _SSFFSUTReclaimCuts();
    _SSFFSUTReclaimCutReserve();
    _SSFFSUTLastHeader();
#endif
#if SSF_FS_UT_STD
    _SSFFSUTExcludedCopy();
    _SSFFSUTCutSlotClaim(3000u, false);
    _SSFFSUTCutSlotClaim(0, false);
    _SSFFSUTCutSlotClaim(0, true);
    _SSFFSUTCutLeftovers();
    _SSFFSUTCutSlotWhole(3500u, SSF_FS_SLOT_SIZE - 4u);
    _SSFFSUTCutSlotWhole(0, SSF_FS_SLOT_SIZE - 4u);
    _SSFFSUTCutSlotWhole(0, 12u);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    _ssfFSUTKeyOpt = _ssfFSUTKey;
    _SSFFSUTCutSlotClaim(3000u, false);
    _SSFFSUTCutSlotWhole(3500u, SSF_FS_SLOT_SIZE - 4u);
    _ssfFSUTKeyOpt = NULL;
    _SSFFSUTForgedPlacement();
#endif
    _ssffsTriesForTest = 1u;
    _SSFFSUTFailedWriteKept(false);
    _SSFFSUTFailedWriteKept(true);
    _ssffsTriesForTest = tries;
    _SSFFSUTCopyGen();
    _SSFFSUTRemoveZeroLive();
    _SSFFSUTMountReads();
#endif
#if SSF_FS_UT_STD && SSF_FS_UT_MIN_EXT_256
    _SSFFSUTCutSplit();
#endif
#if SSF_FS_UT_STD
    _SSFFSUTUseFull();
    _SSFFSUTReclaimSpace();
    _SSFFSUTEraseBusy();
    _SSFFSUTReclaimRecount();
    _SSFFSUTBackground();
    _SSFFSUTBackgroundCuts();
#endif
#if SSF_FS_UT_STD && SSF_FS_UT_WORK_64
    _SSFFSUTPowerCutsBusy();
#endif
#if SSF_FS_UT_STD
    /* The decay volume built as before, then with erases in flight and pumping (D131 c) */
    for (_ssfFSUTDecayBusy = 0; _ssfFSUTDecayBusy <= 2u; _ssfFSUTDecayBusy += 2u)
    {
        SSF_ASSERT(_SSFFSUTDecay(NULL, true, 500u) > 3000u);
#if SSF_FS_ENABLE_ENCRYPTION == 1
#if SSF_FS_EXHAUSTIVE_UNIT_TEST == 1
        SSF_ASSERT(_SSFFSUTDecay(_ssfFSUTKey, false, 400u) ==
                   (SSF_FS_UT_DECAY_SECTORS * SSF_FS_SECTOR_SIZE * 8u));
#else
        SSF_ASSERT(_SSFFSUTDecay(_ssfFSUTKey, false, 400u) == (320u + 800u));
#endif
#endif
    }
    _ssfFSUTDecayBusy = 0;
    _SSFFSUTEndurance();
#if SSF_FS_ENABLE_ENCRYPTION == 1
    _SSFFSUTEncrypt();
    _SSFFSUTAuth();
    _SSFFSUTImageScan();
    _SSFFSUTMetaVisible();
#endif
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    _SSFFSUTThreads();
#endif
#endif /* SSF_FS_UT_STD */
    _SSFFSUTVersionPack();
    _SSFFSUTEmptyAtTop();
#if SSF_FS_ENABLE_ENCRYPTION == 1
    _SSFFSUTVolumeSalt();
#if SSF_FS_MAX_FILES >= 2u
#if SSF_FS_UT_ROOMY
    _SSFFSUTWholeImage();
#endif
#endif
#if (SSF_FS_MAX_FILES >= 2u) && ((SSF_FS_SECTOR_SIZE >= 1024u) || (SSF_FS_PROGRAM_UNIT == 1u))
    /* In small sectors with large units the older version it restores is already gone */
#if SSF_FS_UT_ROOMY
    _SSFFSUTForeignErase();
#endif
#endif
#endif
#if SSF_FS_UT_MAX_FILE_FITS == 1
    _SSFFSUTMaxFile();
#endif
    _SSFFSUTModel();
    _SSFFSUTNullOutputs();
#if SSF_FS_UT_SECTORS_12
    _SSFFSUTFileDBC();
#endif
    if (_ssfFSUTSimUp) SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
}
#endif /* SSF_CONFIG_FS_UNIT_TEST */
