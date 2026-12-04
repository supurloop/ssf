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
#define SSF_FS_UT_SECTORS (8u)

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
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
    memcpy(slot.name, nameStr, strlen(nameStr));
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

#if SSF_FS_ENABLE_STORAGE_SIM == 1
/* --------------------------------------------------------------------------------------------- */
/* Formats the unit test simulator and resets the image builder.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatted(void)
{
    uint16_t i;

    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, NULL));
    for (i = 0; i < SSF_FS_UT_SECTORS; i++)
    {
        _ssfFSUTSlotNext[i] = 0;
        _ssfFSUTBottom[i] = SSF_FS_SECTOR_SIZE;
    }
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
static void _SSFFSUTAddFileEx(const char *nameStr, uint32_t sequence, size_t len, uint8_t fill,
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
static void _SSFFSUTAddFile(uint16_t i, const char *nameStr, uint32_t sequence, size_t len)
{
    _SSFFSUTAddFileEx(nameStr, sequence, len, (uint8_t)sequence, 1, &i, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Places a tombstone in sector i.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTAddTomb(uint16_t i, const char *nameStr, uint32_t sequence)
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
    uint8_t *sector = &_ssfFSUTMem[(size_t)i * SSF_FS_SECTOR_SIZE];

    memset(sector, 0xff, SSF_FS_HEADER_PROG_SIZE);
    _SSFFSHeaderEncodeForTest(hdr, sector, SSF_FS_HEADER_PROG_SIZE);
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
    result = SSFFSMount(vol, &_ssfFSUTSim, sectorCount, NULL, 0, outcome);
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
    /* Keyed Mount is not available until FS-M08; without encryption it is a contract error */
    SSF_ASSERT_TEST(SSFFSMount(&vol, ctx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                               &outcome));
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
                 SSF_FS_SECTOR_SIZE, (SSF_FS_PROGRAM_UNIT == 1u) ? 2u : 1u, NULL);
    SSF_ASSERT_TEST(SSFFSMount(&vol, &sim2, SSF_FS_UT_SECTORS, NULL, 0, &outcome));
    SSFFSSimDeInit(&sim2);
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
                                  SSF_FS_SLOT_REGION));
    SSF_ASSERT((stat.reclaimableBytes == 0) && (stat.needsEraseSectors == 0));
    SSF_ASSERT((stat.excludedSectors == 0) && (stat.encrypted == false));
    SSF_ASSERT((stat.minEraseCount == 1) && (stat.maxEraseCount == 1));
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
    _SSFFSUTAddFileEx("a", 2, 3000, 7, 3, three, NULL);
    _SSFFSUTAddFile(2, "z", 3, 0);
    _SSFFSUTAddFile(1, "Az09._-Az09._-z", 4, 5);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "b", 100, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "a", 3000, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "z", 0, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckSize(&vol, "Az09._-Az09._-z", 5, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckAbsent(&vol, "c");
    SSF_ASSERT(_SSFFSUTEntry(&vol, "a")->current.extCount == 3);
    SSF_ASSERT((vol.nextSequence == 5) && (vol.activeSector == 1));

    /* ListNext: byte order, cursor need not exist, length optional, end NOT_FOUND */
    name[0] = 0;
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, &outcome));
    SSF_ASSERT((strcmp(name, "Az09._-Az09._-z") == 0) && (len == 5));
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, NULL));
    SSF_ASSERT((strcmp(name, "a") == 0) && (len == 3000));
    memcpy(name, "aa", 3);
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), NULL, NULL));
    SSF_ASSERT(strcmp(name, "b") == 0);
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, NULL));
    SSF_ASSERT((strcmp(name, "z") == 0) && (len == 0));
    SSF_ASSERT(SSFFSListNext(&vol, name, sizeof(name), &len, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_NOT_FOUND) && (strcmp(name, "z") == 0));

    /* Everything is live */
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.fileCount == 4) && (stat.reclaimableBytes == 0));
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
    SSF_ASSERT(ent->previous.length == 10);
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.reclaimableBytes == (SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU(10u)));
    SSFFSUnmount(&vol);

    /* Newest decayed: previous with OLDER_VERSION; next sequence counts the bad version */
    _SSFFSUTCorruptData(1, 0);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OLDER_VERSION);
    SSF_ASSERT((_SSFFSUTEntry(&vol, "f")->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0);
    SSF_ASSERT(vol.nextSequence == 3);
    SSFFSUnmount(&vol);

    /* Newest slot torn: its name is unknown, so no OLDER_VERSION */
    _SSFFSUTCorruptData(1, 0);
    *_SSFFSUTSlotPtr(1, 0) ^= 0x80u;
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);

    /* Missing extent, bad whole-file CRC, inconsistent extent count: all incomplete */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddFileEx("f", 2, 300, 0, 2, two, NULL);
    *_SSFFSUTSlotPtr(2, 0) ^= 0x80u;
    _SSFFSUTAddFileEx("g", 3, 300, 0, 2, two, &badCRC);
    _SSFFSUTAddFile(0, "g", 1, 11);
    _SSFFSUTAddFileEx("h", 5, 300, 0, 2, two, NULL);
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

    /* Stale-marked previous version is still the fallback (stale bits are hints) */
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "f", 1, 10);
    _SSFFSUTAddFile(1, "f", 2, 20);
    memset(_SSFFSUTSlotPtr(0, 0) + SSF_FS_SLOT_PROG_SIZE, 0, SSF_FS_PROGRAM_UNIT);
    _SSFFSUTCorruptData(1, 0);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckSize(&vol, "f", 10, SSF_FS_OUTCOME_OLDER_VERSION);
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
    SSF_ASSERT((stat.fileCount == 0) &&
               (stat.reclaimableBytes == ((2u * SSF_FS_SLOT_REGION) + SSF_FS_ROUND_UP_PU(10u))));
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
    memset(&_ssfFSUTMem[1u * SSF_FS_SECTOR_SIZE + SSF_FS_HEADER_PROG_SIZE], 0,
           SSF_FS_PROGRAM_UNIT);
    memset(&_ssfFSUTMem[2u * SSF_FS_SECTOR_SIZE], 0, 8);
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
    SSF_ASSERT((stat.minEraseCount == 1) && (stat.maxEraseCount == 7));
    SSF_ASSERT(vol.sector[2].eraseCount == 7);
    SSFFSUnmount(&vol);
    _SSFFSUTFormatted();
    _SSFFSUTAddFile(0, "a", 1, 10);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, 0));
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    _SSFFSUTCheckAbsent(&vol, "a");
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.needsEraseSectors == 1);
    SSFFSUnmount(&vol);

    /* Blank sector without a header is free space; its erase count is the highest (D21) */
    _SSFFSUTFormatted();
    SSF_ASSERT(_SSFFSUTGetHeader(0, &hdr));
    hdr.eraseCount = 9;
    _SSFFSUTSetHeader(0, &hdr);
    memset(sector3, 0xff, SSF_FS_SECTOR_SIZE);
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome));
    SSF_ASSERT((vol.sector[3].state == SSF_FS_SECTOR_ERASED) && (vol.sector[3].eraseCount == 9));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT((stat.needsEraseSectors == 0) && (stat.minEraseCount == 1) &&
               (stat.maxEraseCount == 9));
    SSF_ASSERT(stat.freeBytes == (((SSF_FS_UT_SECTORS - 1u) * SSF_FS_EXTENT_MAX_LEN) -
                                  SSF_FS_SLOT_REGION));
    SSFFSUnmount(&vol);

    /* MISMATCH for each header field of the volume's generation, and for any version 2 */
    for (k = 0; k < 9u; k++)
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
        default: break;
        }
        _SSFFSUTSetHeader(1, &mod);
        SSF_ASSERT(_SSFFSUTMount(&vol, (k == 8u) ? (SSF_FS_UT_SECTORS - 1u) : SSF_FS_UT_SECTORS,
                                 &outcome) == false);
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_MISMATCH);
    }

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

/* --------------------------------------------------------------------------------------------- */
/* Names each unit test file "nNN" (NN = n), or with prefix p.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTName(char *name, char p, uint16_t n)
{
    name[0] = p;
    name[1] = (char)('0' + ((n / 10u) % 10u));
    name[2] = (char)('0' + (n % 10u));
    name[3] = 0;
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

    /* Needed tombstones count: limit - 1 files + 1 tombstone mounts, + 2 tombstones does not */
    _SSFFSUTFormatted();
    for (n = 0; n < (SSF_FS_MAX_FILES - 1u); n++)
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
    SSF_ASSERT(_SSFFSUTMount(&vol, SSF_FS_UT_SECTORS, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_TOO_MANY_FILES);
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
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, sectorCount, NULL, 0, NULL));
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
/* Returns the simulator's program + erase op count.                                             */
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
    SSF_ASSERT(_SSFFSUTEntry(&vol, "s06")->current.extCount >= 4u);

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
    SSF_ASSERT((stat.fileCount == 7u) && (stat.reclaimableBytes == 0));

    /* Replace keeps the previous version as fallback, also after Mount */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 100, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 200, 2, SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckRead(&vol, "f", 200, 2, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) && (ent->previous.length == 100));
    SSFFSStat(&vol, &stat);
    SSF_ASSERT(stat.reclaimableBytes == (SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU(100u)));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "f", 200, 2, SSF_FS_OUTCOME_OK);
    ent = _SSFFSUTEntry(&vol, "f");
    SSF_ASSERT((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) && (ent->previous.length == 100));
    SSFFSUnmount(&vol);

    /* A final extent goes in a small active gap (D83); a larger one opens a new sector */
    _SSFFSUTFresh(&vol, 3);
    len = SSF_FS_EXTENT_MAX_LEN - SSF_FS_SLOT_REGION - SSF_FS_ROUND_UP_PU(100u);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "a", len, 1, SSF_FS_OUTCOME_OK));
    sec = _SSFFSUTEntry(&vol, "a")->current.ext[0].sector;
    SSF_ASSERT(_SSFFSUTWrite(&vol, "b", 10, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "b")->current.ext[0].sector == sec);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 200, 3, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTEntry(&vol, "c")->current.ext[0].sector != sec);
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "a", len, 1, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "b", 10, 2, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "c", 200, 3, SSF_FS_OUTCOME_OK);
    SSFFSUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests R02 (identical writes are free) and ReadFile's checks and fallback (D46, D85).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWriteSame(void)
{
    /* Same length and CRC-32 (0xcbf0b66e), different data */
    static const uint8_t crcA[] = { 0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u };
    static const uint8_t crcB[] = { 0x11u, 0x20u, 0x30u, 0x40u, 0x35u, 0x07u, 0xccu, 0x38u };
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint64_t writes;
    size_t readLen;

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 500, 1, SSF_FS_OUTCOME_OK));
    writes = _SSFFSUTWrites();
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 500, 1, SSF_FS_OUTCOME_UNCHANGED));
    SSF_ASSERT(_SSFFSUTWrites() == writes);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 500, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrites() > writes);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 499, 2, SSF_FS_OUTCOME_OK));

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
    _SSFFSUTCheckSize(&vol, "f", 499, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "f", 500, 2, SSF_FS_OUTCOME_OLDER_VERSION);
    _SSFFSUTCheckSize(&vol, "f", 500, SSF_FS_OUTCOME_OLDER_VERSION);
    writes = _SSFFSUTWrites();
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 500, 2, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrites() > writes);
    _SSFFSUTCheckRead(&vol, "f", 500, 2, SSF_FS_OUTCOME_OK);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 500, 2, SSF_FS_OUTCOME_UNCHANGED));

    /* NOT_FOUND; BUF_TOO_SMALL copies nothing and reports the size */
    SSF_ASSERT(SSFFSReadFile(&vol, "nope", _ssfFSUTRead, 8, &readLen, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FOUND);
    memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
    SSF_ASSERT(SSFFSReadFile(&vol, "f", _ssfFSUTRead, 499, &readLen, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (readLen == 500));
    SSF_ASSERT(_SSFFSUTAllEqual(_ssfFSUTRead, sizeof(_ssfFSUTRead), 0xa5u));

    /* Only version bad: CORRUPT with the buffer zeroed */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "g", 300, 4, SSF_FS_OUTCOME_OK));
    SSFFSSimFlipBit(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "g") + 299u, 0);
    memset(_ssfFSUTRead, 0xa5, sizeof(_ssfFSUTRead));
    SSF_ASSERT(SSFFSReadFile(&vol, "g", _ssfFSUTRead, sizeof(_ssfFSUTRead), &readLen,
                             &outcome) == false);
    SSF_ASSERT(outcome == SSF_FS_OUTCOME_CORRUPT);
    SSF_ASSERT(_SSFFSUTAllEqual(_ssfFSUTRead, 300, 0));

    /* Unreadable current data falls back; a larger previous reports BUF_TOO_SMALL first */
    SSF_ASSERT(_SSFFSUTWrite(&vol, "h", 200, 5, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "h", 100, 6, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSUTSim, _SSFFSUTDataAt(&vol, "h")));
    SSF_ASSERT(SSFFSReadFile(&vol, "h", _ssfFSUTRead, 150, &readLen, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (readLen == 200));
    _SSFFSUTCheckRead(&vol, "h", 200, 5, SSF_FS_OUTCOME_OLDER_VERSION);
    SSFFSUnmount(&vol);
}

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

    _SSFFSUTFresh(&vol, SSF_FS_UT_SECTORS);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "f", 50, 1, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTWrite(&vol, "k", 60, 2, SSF_FS_OUTCOME_OK));
    outcome = SSF_FS_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRemove(&vol, "f", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _SSFFSUTCheckAbsent(&vol, "f");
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

    /* TOO_MANY_FILES only when creating; a tombstone keeps its entry; its name reuses it */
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
    SSF_ASSERT(_SSFFSUTWrite(&vol, "x", 1, 0, SSF_FS_OUTCOME_TOO_MANY_FILES) == false);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "n07", 3, 8, SSF_FS_OUTCOME_OK));
    _SSFFSUTRemount(&vol);
    _SSFFSUTCheckRead(&vol, "n07", 3, 8, SSF_FS_OUTCOME_OK);
    _SSFFSUTCheckRead(&vol, "n05", 2, 9, SSF_FS_OUTCOME_OK);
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

        /* The allowance lets one Remove through on a full volume */
        SSF_ASSERT(SSFFSRemove(&vol, "b", NULL));
        SSF_ASSERT(_SSFFSUTWrite(&vol, "c", 1, 3, SSF_FS_OUTCOME_FULL) == false);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckAbsent(&vol, "b");
        SSFFSUnmount(&vol);
    }

    /* A blank sector gets its header when first used (D21 count, volume generation) */
    _SSFFSUTSimInit();
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3, NULL, 0, NULL));
    SSF_ASSERT(SSFFSFormat(&_ssfFSUTSim, 3, NULL, 0, NULL));
    memset(&_ssfFSUTMem[SSF_FS_SECTOR_SIZE], 0xff, 2u * SSF_FS_SECTOR_SIZE);
    _SSFFSUTRemountRaw(&vol, 3);
    SSF_ASSERT(vol.sector[1].state == SSF_FS_SECTOR_ERASED);
    SSF_ASSERT(_SSFFSUTWrite(&vol, "big", SSF_FS_EXTENT_MAX_LEN + 10u, 4, SSF_FS_OUTCOME_OK));
    SSF_ASSERT(_SSFFSUTGetHeader(1, &hdr));
    SSF_ASSERT((hdr.generation == 2) && (hdr.eraseCount == 2) && (hdr.sectorIndex == 1));
    SSF_ASSERT(hdr.sectorCount == 3);
    SSF_ASSERT(_SSFFSUTGetHeader(2, &hdr) == false);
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

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a device failure (D86) and a power cut (R01) at every op of a replace and remove.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTWriteFaults(void)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    SSFFSSimCut_t kind;
    size_t readLen;
    uint32_t k;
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
        SSF_ASSERT(k < 1000u);
        _SSFFSUTRestore(&vol);
        SSFFSSimFailAt(&_ssfFSUTSim, k);
        result = SSFFSWriteFile(&vol, "f", _SSFFSUTPattern(big, 2), big, &outcome);
        if (result) { SSFFSUnmount(&vol); break; }
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_DEVICE);
        _SSFFSUTCheckRead(&vol, "f", big, 1, SSF_FS_OUTCOME_OK);
        SSF_ASSERT(_SSFFSUTWrite(&vol, "f", big, 2, SSF_FS_OUTCOME_OK));
        _SSFFSUTCheckRead(&vol, "f", big, 2, SSF_FS_OUTCOME_OK);
        _SSFFSUTRemount(&vol);
        _SSFFSUTCheckRead(&vol, "f", big, 2, SSF_FS_OUTCOME_OK);
        _SSFFSUTCheckRead(&vol, "o", 50, 9, SSF_FS_OUTCOME_OK);
        SSFFSUnmount(&vol);
    }
    SSF_ASSERT(k > 4u);

    /* Power cut at op k of a replace: after Mount "f" is old or new, "o" unchanged, and the */
    /* volume still takes writes */
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < 1000u);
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
        SSF_ASSERT(k > 4u);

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

#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of the per-file and per-volume functions.                   */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FS_ENABLE_STORAGE_SIM == 1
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
    _SSFFSUTFormatted();
    SSF_ASSERT(SSFFSMount(&vol, &_ssfFSUTSim, SSF_FS_UT_SECTORS, NULL, 0, &outcome));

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
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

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
    _SSFFSUTMountDBC();
    _SSFFSUTMountBasic();
    _SSFFSUTMountVersions();
    _SSFFSUTMountTomb();
    _SSFFSUTMountSectors();
    _SSFFSUTMountCapacity();
    _SSFFSUTWriteRead();
    _SSFFSUTWriteSame();
    _SSFFSUTRemove();
    _SSFFSUTSpace();
    _SSFFSUTWriteFaults();
    _SSFFSUTFileDBC();
    SSFFSSimDeInit(&_ssfFSUTSim);
    _ssfFSUTSimUp = false;
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
}
#endif /* SSF_CONFIG_FS_UNIT_TEST */
