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
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfcrc32.h"
#include "ssffs.h"
#if SSF_FS_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#endif

#if SSF_CONFIG_FS_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_UT_SECTORS (4u)

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _ssfFSUTCtx;
static const uint8_t _ssfFSUTKey[SSF_FS_KEY_SIZE] = { 0x01u };

/* Pinned encodings (D73, D74) of the records built by _SSFFSUTKnownHeader/_SSFFSUTKnownSlot */
static const uint8_t _ssfFSUTHeaderImage[SSF_FS_HEADER_SIZE] =
{
    0x53u, 0x46u, 0x53u, 0x53u, 0x01u, 0x00u, 0x10u, 0x0fu, 0x00u, 0x10u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x02u, 0x00u, 0x04u, 0x03u, 0x02u, 0x01u, 0x0du, 0x0cu, 0x0bu, 0x0au,
    0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u, 0x18u, 0x66u, 0x7au, 0x55u, 0xd2u
};
static const uint8_t _ssfFSUTSlotImage[SSF_FS_SLOT_SIZE] =
{
    0x5au, 0x00u, 0x01u, 0x03u, 0x44u, 0x33u, 0x22u, 0x11u, 0x00u, 0x0fu, 0x00u, 0x01u,
    0xddu, 0xccu, 0xbbu, 0xaau, 0x04u, 0x03u, 0x02u, 0x01u, 0x63u, 0x66u, 0x67u, 0x2eu,
    0x62u, 0x69u, 0x6eu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4au,
    0x08u, 0xbau, 0x3bu
};

#if SSF_FS_ENABLE_STORAGE_SIM == 1
static SSFFSSim_t _ssfFSUTSim;
static bool _ssfFSUTSimUp;
static uint8_t _ssfFSUTMem[SSF_FS_UT_SECTORS * SSF_FS_SECTOR_SIZE];
static uint8_t _ssfFSUTSnap[SSF_FS_UT_SECTORS * SSF_FS_SECTOR_SIZE];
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
}

/* --------------------------------------------------------------------------------------------- */
/* Sets slot to the record pinned by _ssfFSUTSlotImage.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTKnownSlot(SSFFSSlot_t *slot)
{
    memset(slot, 0, sizeof(SSFFSSlot_t));
    slot->extIndex = 1;
    slot->extCount = 3;
    slot->sequence = 0x11223344ul;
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
    if (flags != 0) { mod[2] = 0; mod[3] = 1; memset(&mod[12], 0, 8); }
    mod[8] = (uint8_t)offset; mod[9] = (uint8_t)(offset >> 8);
    mod[10] = (uint8_t)length; mod[11] = (uint8_t)(length >> 8);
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

    /* Exact image, zero padding, round trip */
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
    slot.sequence = 0xfffffffful;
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
    SSF_ASSERT(_SSFFSUTSlotModDecodes(1, 0x02u) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(1, 0x80u) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(2, 3) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(3, 0) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(3, 1) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(20, 0) == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(20, '/') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(23, ' ') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(28, 'x') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(34, 'x') == false);
    SSF_ASSERT(_SSFFSUTSlotModDecodes(27, 'x'));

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
    buf[12] = 1;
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
    slot.flags = 0x02u;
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
    if (_ssfFSUTSimUp) SSFFSSimDeInit(&_ssfFSUTSim);
    memset(&_ssfFSUTSim, 0, sizeof(_ssfFSUTSim));
    SSFFSSimInit(&_ssfFSUTSim, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS,
                 SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT, NULL);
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
    _SSFFSHeaderEncodeForTest(&hdr, &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE],
                              SSF_FS_HEADER_PROG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Places a one-extent file (slot 0 and 64 data bytes) directly in sector i.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTPutFile(uint16_t i, const char *nameStr, uint32_t sequence)
{
    SSFFSSlot_t slot;
    uint8_t *sector = &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE];

    memset(&slot, 0, sizeof(slot));
    slot.extCount = 1;
    slot.sequence = sequence;
    slot.offset = (uint16_t)(SSF_FS_SECTOR_SIZE - 64u);
    slot.length = 64;
    memset(&sector[slot.offset], (int)sequence, slot.length);
    slot.extCRC = SSFCRC32(&sector[slot.offset], slot.length, SSF_CRC32_INITIAL);
    slot.fileCRC = slot.extCRC;
    strncpy(slot.name, nameStr, SSF_FS_NAME_MAX_LEN);
    _SSFFSSlotEncodeForTest(&slot, &sector[SSF_FS_HEADER_REGION], SSF_FS_SLOT_PROG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts sectors 0..count-1 hold headers of this build with the given generation and that the  */
/* rest of each such sector is erased.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTCheckFormatted(uint16_t count, uint32_t generation)
{
    SSFFSHeader_t hdr;
    uint16_t i;
    uint8_t *sector;

    for (i = 0; i < count; i++)
    {
        sector = &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE];
        SSF_ASSERT(_SSFFSUTGetHeader(i, &hdr));
        SSF_ASSERT((hdr.version == SSF_FS_FORMAT_VERSION) && (hdr.flags == 0));
        SSF_ASSERT((hdr.programUnit == SSF_FS_PROGRAM_UNIT) &&
                   (hdr.nameMaxLen == SSF_FS_NAME_MAX_LEN));
        SSF_ASSERT((hdr.sectorSize == SSF_FS_SECTOR_SIZE) && (hdr.sectorCount == count));
        SSF_ASSERT((hdr.sectorIndex == i) && (hdr.generation == generation));
        SSF_ASSERT(_SSFFSUTAllEqual(hdr.kcv, sizeof(hdr.kcv), 0));
        SSF_ASSERT(_SSFFSUTAllEqual(&sector[SSF_FS_HEADER_PROG_SIZE],
                                    SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_PROG_SIZE, 0xffu));
    }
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
    SSF_ASSERT_TEST(SSFFSFormat(ctx, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_MIN_SECTORS - 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_MAX_SECTORS + 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, NULL, SSF_FS_KEY_SIZE, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE - 1u,
                                &outcome));
    /* Keyed Format is not available until FS-M08; without encryption it is a contract error */
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                                &outcome));

    /* The simulator instance must match the build's geometry and hold the volume (D71) */
    SSF_ASSERT_TEST(SSFFSFormat(NULL, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(ctx, SSF_FS_UT_SECTORS + 1u, NULL, 0, &outcome));
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
    memset(&sim2, 0, sizeof(sim2));
    SSFFSSimInit(&sim2, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS,
                 SSF_FS_SECTOR_SIZE, (SSF_FS_PROGRAM_UNIT == 1u) ? 2u : 1u, NULL);
    SSF_ASSERT_TEST(SSFFSFormat(&sim2, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSFFSSimDeInit(&sim2);
    SSFFSSimInit(&sim2, _ssfFSUTMem, sizeof(_ssfFSUTMem), SSF_FS_UT_SECTORS * 2u,
                 SSF_FS_SECTOR_SIZE / 2u, SSF_FS_PROGRAM_UNIT, NULL);
    SSF_ASSERT_TEST(SSFFSFormat(&sim2, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSFFSSimDeInit(&sim2);
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
}

#if SSF_FS_ENABLE_STORAGE_SIM == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSFormat() results, erase counts, generations and failures.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormat(void)
{
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t counters;
    uint32_t k;

    /* Blank device: generation 1, erase counts 1, one erase and one program per sector */
    _SSFFSUTSimInit();
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckFormatted(SSF_FS_UT_SECTORS, 1);
    for (k = 0; k < SSF_FS_UT_SECTORS; k++) SSF_ASSERT(_SSFFSUTEraseCount((uint16_t)k) == 1);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT((counters.erases == SSF_FS_UT_SECTORS) &&
               (counters.programs == SSF_FS_UT_SECTORS));
    SSF_ASSERT(counters.bytesProgrammed == (SSF_FS_UT_SECTORS * SSF_FS_HEADER_PROG_SIZE));

    /* Formatted device: generation + 1, erase counts + 1, outcome optional */
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL));
    _SSFFSUTCheckFormatted(SSF_FS_UT_SECTORS, 2);
    for (k = 0; k < SSF_FS_UT_SECTORS; k++) SSF_ASSERT(_SSFFSUTEraseCount((uint16_t)k) == 2);

    /* Erase counts kept per sector; sectors without a valid header take the highest (D37) */
    _SSFFSUTSimInit();
    _SSFFSUTPutHeader(0, 5, 10);
    _SSFFSUTPutHeader(1, 5, 5);
    memset(&_ssfFSUTMem[2u * SSF_FS_SECTOR_SIZE], 0, 100);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSUTCheckFormatted(SSF_FS_UT_SECTORS, 6);
    SSF_ASSERT((_SSFFSUTEraseCount(0) == 11) && (_SSFFSUTEraseCount(1) == 6));
    SSF_ASSERT((_SSFFSUTEraseCount(2) == 11) && (_SSFFSUTEraseCount(3) == 11));

    /* Erase count saturates */
    _SSFFSUTSimInit();
    _SSFFSUTPutHeader(1, 1, 0xfffffffful);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT((_SSFFSUTEraseCount(0) == 0xfffffffful) &&
               (_SSFFSUTEraseCount(1) == 0xfffffffful));

    /* A smaller volume touches only its own sectors */
    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_MIN_SECTORS, NULL, 0, &outcome));
    _SSFFSUTCheckFormatted(SSF_FS_MIN_SECTORS, 1);
    SSF_ASSERT(_SSFFSUTAllEqual(&_ssfFSUTMem[SSF_FS_MIN_SECTORS * SSF_FS_SECTOR_SIZE],
                                (SSF_FS_UT_SECTORS - SSF_FS_MIN_SECTORS) * SSF_FS_SECTOR_SIZE,
                                0xffu));

    /* Generation exhausted: MISMATCH with no flash activity */
    _SSFFSUTSimInit();
    _SSFFSUTPutHeader(2, 0xfffffffful, 1);
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);
    SSFFSSimGetCounters(&_ssfFSUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));

    /* Device failure at every program/erase op */
    for (k = 0; k < (2u * SSF_FS_UT_SECTORS); k++)
    {
        _SSFFSUTSimInit();
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        outcome = SSF_FS_OUTCOME_MAX;
        SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
    }

    /* A sector that cannot be read is treated as holding no valid header and is reformatted */
    _SSFFSUTSimInit();
    _SSFFSUTPutHeader(0, 3, 4);
    _SSFFSUTPutHeader(1, 3, 9);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, SSF_FS_SECTOR_SIZE));
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSUTCheckFormatted(SSF_FS_UT_SECTORS, 4);
    SSF_ASSERT((_SSFFSUTEraseCount(0) == 5) && (_SSFFSUTEraseCount(1) == 5));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a power cut at every program/erase op of Format over a volume with files (D75).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatCut(void)
{
    SSFFSOutcome_t outcome;
    SSFFSHeader_t hdr;
    uint32_t k;
    uint16_t i;
    uint16_t newCount;
    SSFFSSimCut_t kind;
    const size_t ss = SSF_FS_SECTOR_SIZE;

    /* Old volume, generation 1, files in sectors 1 and 3, sector 0 and 2 file-free */
    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSUTPutFile(1, "a.cfg", 1);
    _SSFFSUTPutFile(3, "b.cfg", 2);
    memcpy(_ssfFSUTSnap, _ssfFSUTMem, sizeof(_ssfFSUTSnap));

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < (2u * SSF_FS_UT_SECTORS); k++)
        {
            _SSFFSUTSimInit();
            memcpy(_ssfFSUTMem, _ssfFSUTSnap, sizeof(_ssfFSUTMem));
            SSFFSSimCutAt(&_ssfFSUTSim, k, kind);
            outcome = SSF_FS_OUTCOME_MAX;
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
            SSFFSSimPowerOn(&_ssfFSUTSim);

            newCount = 0;
            for (i = 0; i < SSF_FS_UT_SECTORS; i++)
            {
                if (_SSFFSUTGetHeader(i, &hdr) && (hdr.generation == 2)) newCount++;
            }

            /* File-free sectors go first: until both are done, sectors with files are intact */
            if ((k < 4u) || (newCount == 0))
            {
                SSF_ASSERT(memcmp(&_ssfFSUTMem[ss], &_ssfFSUTSnap[ss], ss) == 0);
                SSF_ASSERT(memcmp(&_ssfFSUTMem[3u * ss], &_ssfFSUTSnap[3u * ss], ss) == 0);
            }

            /* A new Format after the cut always completes */
            SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
            _SSFFSUTCheckFormatted(SSF_FS_UT_SECTORS, (newCount > 0) ? 3u : 2u);
        }
    }
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
}
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSMount() and SSFFSUnmount().                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTMountDBC(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;

    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT_TEST(SSFFSMount(NULL, &_ssfFSUTCtx, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, &_ssfFSUTCtx, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_MIN_SECTORS - 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_MAX_SECTORS + 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_UT_SECTORS, NULL, SSF_FS_KEY_SIZE,
                               &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_UT_SECTORS, _ssfFSUTKey, 0, &outcome));
#if SSF_FS_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_UT_SECTORS, _ssfFSUTKey,
                               SSF_FS_KEY_SIZE, &outcome));
#endif /* SSF_FS_ENABLE_ENCRYPTION */

    SSF_ASSERT_TEST(SSFFSUnmount(NULL));
    SSF_ASSERT_TEST(SSFFSUnmount(&vol));

    /* Mount with and without the optional arguments, then unmount */
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSF_ASSERT_TEST(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSFFSUnmount(&vol);
    SSF_ASSERT_TEST(SSFFSUnmount(&vol));
    SSF_ASSERT(SSFFSMount(&vol, NULL, SSF_FS_MAX_SECTORS, NULL, 0, NULL));
    SSFFSUnmount(&vol);
    SSF_ASSERT(SSFFSMount(&vol, NULL, SSF_FS_MIN_SECTORS, NULL, 0, NULL));
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of the per-file and per-volume functions.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFileDBC(void)
{
    SSFFSVol_t vol;
    SSFFSVol_t unmounted;
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    uint8_t buf[8];
    size_t len;
    bool more;
    char name[SSF_FS_NAME_MAX_LEN + 1];

    memset(&unmounted, 0, sizeof(unmounted));
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTCtx, SSF_FS_UT_SECTORS, NULL, 0, &outcome));

    /* Volume must be mounted */
    SSF_ASSERT_TEST(SSFFSStat(NULL, &stat));
    SSF_ASSERT_TEST(SSFFSStat(&unmounted, &stat));
    SSF_ASSERT_TEST(SSFFSStat(&vol, NULL));
    SSF_ASSERT_TEST(SSFFSReadFile(&unmounted, "a", buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&unmounted, "a", buf, sizeof(buf), &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&unmounted, "a", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(&unmounted, "a", &outcome));
    name[0] = 0;
    SSF_ASSERT_TEST(SSFFSListNext(&unmounted, name, sizeof(name), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReclaim(&unmounted, &more, &outcome));
    SSF_ASSERT_TEST(SSFFSReclaim(NULL, &more, &outcome));

    /* Names: 1..15 characters from A-Z a-z 0-9 . _ - */
    SSF_ASSERT_TEST(SSFFSReadFile(&vol, NULL, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&vol, "", buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&vol, "0123456789abcdef", buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&vol, "a/b", buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&vol, "a b", buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&vol, "", buf, sizeof(buf), &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&vol, "a*", buf, sizeof(buf), &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&vol, "", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&vol, "\x7f", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(&vol, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(&vol, "0123456789abcdef", &outcome));

    /* Required pointers and sizes */
    SSF_ASSERT_TEST(SSFFSReadFile(&vol, "a", NULL, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&vol, "a", buf, sizeof(buf), NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&vol, "a", NULL, sizeof(buf), &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&vol, "a", buf, SSF_FS_MAX_FILE_SIZE + 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&vol, "a", NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&vol, NULL, sizeof(name), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&vol, name, sizeof(name) - 1u, &len, &outcome));
    memcpy(name, "a*", 3);
    SSF_ASSERT_TEST(SSFFSListNext(&vol, name, sizeof(name), &len, &outcome));

    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the file system interface.                                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnitTest(void)
{
    _SSFFSUTHeaderCodec();
    _SSFFSUTSlotCodec();
    _SSFFSUTFormatDBC();
#if SSF_FS_ENABLE_STORAGE_SIM == 1
    _SSFFSUTFormat();
    _SSFFSUTFormatCut();
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
    _SSFFSUTMountDBC();
    _SSFFSUTFileDBC();
}
#endif /* SSF_CONFIG_FS_UNIT_TEST */
