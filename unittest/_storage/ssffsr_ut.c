/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffsr_ut.c                                                                                   */
/* Provides unit tests for the ssffsr record log.                                                */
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
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssffsr.h"
#include "ssffssim.h"
#include "ssfcrc32.h"

#if SSF_CONFIG_FSR_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_UT_SECTORS (4u)

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _ssfFSRUTCtx;
static const uint8_t _ssfFSRUTKey[SSF_FSR_KEY_SIZE] = { 0x01u };
#if SSF_FSR_ENABLE_STORAGE_SIM == 1
static SSFFSSim_t _ssfFSRUTSim;
static bool _ssfFSRUTSimUp;
static uint8_t _ssfFSRUTMem[SSF_FSR_UT_SECTORS * SSF_FSR_SECTOR_SIZE];
static uint8_t _ssfFSRUTSnap[SSF_FSR_UT_SECTORS * SSF_FSR_SECTOR_SIZE];
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the sector header encoder and decoder (S23).                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTHeaderCodec(void)
{
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t out;
    uint8_t buf[SSF_FSR_RECORD_AREA];
    uint8_t exp[SSF_FSR_HEADER_SIZE];
    uint32_t i;
    uint8_t c;

    /* Round trip with every field at an extreme or distinct value */
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = 0xffu;
    hdr.flags = 0x81u;
    hdr.programUnit = 16u;
    hdr.sectorSize = 0xfedcba98ul;
    hdr.sectorCount = 0xffffu;
    hdr.sectorIndex = 0xfffeu;
    hdr.sequence = 0xfffffffful;
    hdr.sectorStart = 0xffffffffffffffffull;
    hdr.streamStart = 0x0123456789abcdefull;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) hdr.cursor[c] = 0x1111111111111111ull * (c + 1u);
    for (c = 0; c < SSF_FSR_KCV_SIZE; c++) hdr.kcv[c] = (uint8_t)(0xa0u + c);
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&hdr, &out, sizeof(hdr)) == 0);
    memset(&hdr, 0, sizeof(hdr));
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&hdr, &out, sizeof(hdr)) == 0);

    /* Exact bytes of a known header pin the layout */
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = 1;
    hdr.flags = 1;
    hdr.programUnit = 2;
    hdr.sectorSize = 0x00010000ul;
    hdr.sectorCount = 0x0102u;
    hdr.sectorIndex = 0x0304u;
    hdr.sequence = 0x05060708ul;
    hdr.sectorStart = 0x1112131415161718ull;
    hdr.streamStart = 0x2122232425262728ull;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) hdr.cursor[c] = 0x3100000000000000ull + c;
    for (c = 0; c < SSF_FSR_KCV_SIZE; c++) hdr.kcv[c] = (uint8_t)(0x41u + c);
    memset(exp, 0, sizeof(exp));
    memcpy(&exp[0], "SFSR", 4);
    exp[4] = 1; exp[5] = 1; exp[6] = 2; exp[7] = 0;
    exp[8] = 0x00; exp[9] = 0x00; exp[10] = 0x01; exp[11] = 0x00;
    exp[12] = 0x02; exp[13] = 0x01; exp[14] = 0x04; exp[15] = 0x03;
    exp[16] = 0x08; exp[17] = 0x07; exp[18] = 0x06; exp[19] = 0x05;
    for (i = 0; i < 8u; i++)
    {
        exp[20u + i] = (uint8_t)(0x18u - i);
        exp[28u + i] = (uint8_t)(0x28u - i);
    }
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        exp[36u + (8u * c)] = c;
        exp[43u + (8u * c)] = 0x31u;
    }
    for (c = 0; c < SSF_FSR_KCV_SIZE; c++) exp[68u + c] = (uint8_t)(0x41u + c);
    SSF_PUTU32LE(&exp[76], SSFCRC32(exp, 76u, SSF_CRC32_INITIAL));
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(memcmp(buf, exp, sizeof(exp)) == 0);
    for (i = SSF_FSR_HEADER_SIZE; i < sizeof(buf); i++) SSF_ASSERT(buf[i] == 0);

    /* Every single-bit flip of the encoded header fails decode */
    for (i = 0; i < (8u * SSF_FSR_HEADER_SIZE); i++)
    {
        buf[i / 8u] ^= (uint8_t)(1u << (i % 8u));
        SSF_ASSERT(_SSFFSRHeaderDecodeForTest(buf, sizeof(buf), &out) == false);
        buf[i / 8u] ^= (uint8_t)(1u << (i % 8u));
    }
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(buf, sizeof(buf), &out));

    /* Erased and zeroed bytes are not headers */
    memset(buf, 0xff, sizeof(buf));
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(buf, sizeof(buf), &out) == false);
    memset(buf, 0, sizeof(buf));
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(buf, sizeof(buf), &out) == false);

    /* DBC */
    SSF_ASSERT_TEST(_SSFFSRHeaderEncodeForTest(NULL, buf, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSRHeaderEncodeForTest(&hdr, NULL, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSRHeaderEncodeForTest(&hdr, buf, SSF_FSR_RECORD_AREA - 1u));
    SSF_ASSERT_TEST(_SSFFSRHeaderDecodeForTest(NULL, sizeof(buf), &out));
    SSF_ASSERT_TEST(_SSFFSRHeaderDecodeForTest(buf, SSF_FSR_HEADER_SIZE - 1u, &out));
    SSF_ASSERT_TEST(_SSFFSRHeaderDecodeForTest(buf, sizeof(buf), NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if raw record header bytes (length, type, consumer, CRC computed) decode.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTRawRecHdr(uint16_t length, uint8_t type, uint8_t consumer)
{
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    SSFFSRRecHdr_t rec;

    buf[0] = (uint8_t)length;
    buf[1] = (uint8_t)(length >> 8);
    buf[2] = type;
    buf[3] = consumer;
    SSF_PUTU32LE(&buf[4], SSFCRC32(buf, 4u, SSF_CRC32_INITIAL));
    return _SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), &rec);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the record header encoder and decoder (S25).                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRecHdrCodec(void)
{
    SSFFSRRecHdr_t rec;
    SSFFSRRecHdr_t out;
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    uint8_t exp[SSF_FSR_REC_HDR_SIZE];
    uint32_t i;
    uint8_t c;

    /* Round trips: data at both length limits, service records of every consumer slot */
    memset(&rec, 0, sizeof(rec));
    rec.type = SSF_FSR_REC_TYPE_DATA;
    rec.length = 1;
    _SSFFSRRecHdrEncodeForTest(&rec, buf, sizeof(buf));
    SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&rec, &out, sizeof(rec)) == 0);
    rec.length = SSF_FSR_MAX_RECORD;
    _SSFFSRRecHdrEncodeForTest(&rec, buf, sizeof(buf));
    SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), &out));
    SSF_ASSERT(memcmp(&rec, &out, sizeof(rec)) == 0);
    rec.type = SSF_FSR_REC_TYPE_SERVICE;
    rec.length = SSF_FSR_SERVICE_LEN;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        rec.consumer = c;
        _SSFFSRRecHdrEncodeForTest(&rec, buf, sizeof(buf));
        SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), &out));
        SSF_ASSERT(memcmp(&rec, &out, sizeof(rec)) == 0);
    }

    /* Exact bytes pin the layout */
    rec.type = SSF_FSR_REC_TYPE_DATA;
    rec.consumer = 0;
    rec.length = 0x0201u;
    if (rec.length > SSF_FSR_MAX_RECORD) rec.length = 0x0001u;
    exp[0] = (uint8_t)rec.length;
    exp[1] = (uint8_t)(rec.length >> 8);
    exp[2] = 0xa5u;
    exp[3] = 0;
    SSF_PUTU32LE(&exp[4], SSFCRC32(exp, 4u, SSF_CRC32_INITIAL));
    _SSFFSRRecHdrEncodeForTest(&rec, buf, sizeof(buf));
    SSF_ASSERT(memcmp(buf, exp, sizeof(exp)) == 0);

    /* Every single-bit flip fails decode */
    for (i = 0; i < (8u * SSF_FSR_REC_HDR_SIZE); i++)
    {
        buf[i / 8u] ^= (uint8_t)(1u << (i % 8u));
        SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), &out) == false);
        buf[i / 8u] ^= (uint8_t)(1u << (i % 8u));
    }

    /* CRC-correct but invalid fields are rejected */
    SSF_ASSERT(_SSFFSRUTRawRecHdr(1, SSF_FSR_REC_TYPE_DATA, 0));
    SSF_ASSERT(_SSFFSRUTRawRecHdr(0, SSF_FSR_REC_TYPE_DATA, 0) == false);
    SSF_ASSERT(_SSFFSRUTRawRecHdr(SSF_FSR_MAX_RECORD + 1u, SSF_FSR_REC_TYPE_DATA, 0) == false);
    SSF_ASSERT(_SSFFSRUTRawRecHdr(1, SSF_FSR_REC_TYPE_DATA, 1) == false);
    SSF_ASSERT(_SSFFSRUTRawRecHdr(1, 0x00u, 0) == false);
    SSF_ASSERT(_SSFFSRUTRawRecHdr(1, 0xffu, 0) == false);
    SSF_ASSERT(_SSFFSRUTRawRecHdr(SSF_FSR_SERVICE_LEN, SSF_FSR_REC_TYPE_SERVICE, 0));
    SSF_ASSERT(_SSFFSRUTRawRecHdr(SSF_FSR_SERVICE_LEN - 1u, SSF_FSR_REC_TYPE_SERVICE, 0) == false);
    SSF_ASSERT(_SSFFSRUTRawRecHdr(SSF_FSR_SERVICE_LEN, SSF_FSR_REC_TYPE_SERVICE,
                                  SSF_FSR_CURSOR_SLOTS) == false);

    /* Erased and zeroed bytes are not record headers */
    memset(buf, 0xff, sizeof(buf));
    SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), &out) == false);
    memset(buf, 0, sizeof(buf));
    SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), &out) == false);

    /* DBC: the encoder refuses what the decoder would reject */
    rec.type = SSF_FSR_REC_TYPE_DATA;
    rec.consumer = 0;
    rec.length = 0;
    SSF_ASSERT_TEST(_SSFFSRRecHdrEncodeForTest(&rec, buf, sizeof(buf)));
    rec.length = 1;
    rec.type = 0;
    SSF_ASSERT_TEST(_SSFFSRRecHdrEncodeForTest(&rec, buf, sizeof(buf)));
    rec.type = SSF_FSR_REC_TYPE_DATA;
    SSF_ASSERT_TEST(_SSFFSRRecHdrEncodeForTest(NULL, buf, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSRRecHdrEncodeForTest(&rec, NULL, sizeof(buf)));
    SSF_ASSERT_TEST(_SSFFSRRecHdrEncodeForTest(&rec, buf, SSF_FSR_REC_HDR_SIZE - 1u));
    SSF_ASSERT_TEST(_SSFFSRRecHdrDecodeForTest(NULL, sizeof(buf), &out));
    SSF_ASSERT_TEST(_SSFFSRRecHdrDecodeForTest(buf, SSF_FSR_REC_HDR_SIZE - 1u, &out));
    SSF_ASSERT_TEST(_SSFFSRRecHdrDecodeForTest(buf, sizeof(buf), NULL));
}

#if SSF_FSR_ENABLE_STORAGE_SIM == 1
/* --------------------------------------------------------------------------------------------- */
/* (Re)initializes the unit test simulator: all sectors erased.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSimInit(void)
{
    if (_ssfFSRUTSimUp) SSFFSSimDeInit(&_ssfFSRUTSim);
    SSFFSSimInit(&_ssfFSRUTSim, _ssfFSRUTMem, sizeof(_ssfFSRUTMem), SSF_FSR_UT_SECTORS,
                 SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, NULL);
    _ssfFSRUTSimUp = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Shuts the unit test simulator down.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSimDeInit(void)
{
    if (_ssfFSRUTSimUp) SSFFSSimDeInit(&_ssfFSRUTSim);
    _ssfFSRUTSimUp = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs an unencrypted version-1 header into sector i of the simulator.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPutHeader(uint16_t i, uint32_t sequence, uint64_t sectorStart)
{
    SSFFSRHeader_t hdr;
    uint8_t buf[SSF_FSR_RECORD_AREA];

    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FSR_FORMAT_VERSION;
    hdr.programUnit = SSF_FSR_PROGRAM_UNIT;
    hdr.sectorSize = SSF_FSR_SECTOR_SIZE;
    hdr.sectorCount = SSF_FSR_UT_SECTORS;
    hdr.sectorIndex = i;
    hdr.sequence = sequence;
    hdr.sectorStart = sectorStart;
    hdr.streamStart = 0;
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, (uint32_t)i * SSF_FSR_SECTOR_SIZE, buf,
                               sizeof(buf)));
}

/* --------------------------------------------------------------------------------------------- */
/* Programs len bytes of non-blank data after sector i's header (stands in for records).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPutData(uint16_t i, size_t len, uint8_t fill)
{
    static uint8_t data[SSF_FSR_SECTOR_SIZE];

    SSF_REQUIRE((len % SSF_FSR_PROGRAM_UNIT) == 0);
    memset(data, fill, len);
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim,
                               ((uint32_t)i * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA, data,
                               len));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i's header decodes into hdr.                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTGetHeader(uint16_t i, SSFFSRHeader_t *hdr)
{
    return _SSFFSRHeaderDecodeForTest(&_ssfFSRUTMem[(size_t)i * SSF_FSR_SECTOR_SIZE],
                                      SSF_FSR_HEADER_SIZE, hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at p are all erased.                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTIsBlank(const uint8_t *p, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) { if (p[i] != 0xffu) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts Format wrote a fresh head in sector head (sequence, start) with its spare erased.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckFormatted(uint16_t head, uint32_t sequence, uint64_t start)
{
    SSFFSRHeader_t hdr;
    uint16_t spare = (uint16_t)((head + 1u) % SSF_FSR_UT_SECTORS);
    uint8_t c;

    SSF_ASSERT(_SSFFSRUTGetHeader(head, &hdr));
    SSF_ASSERT(hdr.version == SSF_FSR_FORMAT_VERSION);
    SSF_ASSERT(hdr.flags == 0);
    SSF_ASSERT(hdr.programUnit == SSF_FSR_PROGRAM_UNIT);
    SSF_ASSERT(hdr.sectorSize == SSF_FSR_SECTOR_SIZE);
    SSF_ASSERT(hdr.sectorCount == SSF_FSR_UT_SECTORS);
    SSF_ASSERT(hdr.sectorIndex == head);
    SSF_ASSERT(hdr.sequence == sequence);
    SSF_ASSERT((hdr.sectorStart == start) && (hdr.streamStart == start));
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) SSF_ASSERT(hdr.cursor[c] == start);
    for (c = 0; c < SSF_FSR_KCV_SIZE; c++) SSF_ASSERT(hdr.kcv[c] == 0);
    SSF_ASSERT(_SSFFSRUTIsBlank(&_ssfFSRUTMem[((size_t)head * SSF_FSR_SECTOR_SIZE) +
                                              SSF_FSR_RECORD_AREA],
                                SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA));
    SSF_ASSERT(_SSFFSRUTIsBlank(&_ssfFSRUTMem[(size_t)spare * SSF_FSR_SECTOR_SIZE],
                                SSF_FSR_SECTOR_SIZE));
}

/* --------------------------------------------------------------------------------------------- */
/* Builds an old volume: sectors 0..2 hold sequences 5..7 with data, sector 3 is the spare.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOldVolume(void)
{
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutData(0, SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA, 0x11u);
    _SSFFSRUTPutHeader(1, 6, 3000u);
    _SSFFSRUTPutData(1, SSF_FSR_ROUND_UP_PU(300u), 0x22u);
    _SSFFSRUTPutHeader(2, 7, 6000u);
    _SSFFSRUTPutData(2, SSF_FSR_ROUND_UP_PU(100u), 0x33u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSRFormat() (S24).                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormat(void)
{
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSRHeader_t hdr;
    uint8_t buf[SSF_FSR_RECORD_AREA];
    const size_t ss = SSF_FSR_SECTOR_SIZE;
    uint32_t k;
    uint32_t i;

    /* Blank device: head in sector 0, sequence 1, offsets 0; 2 erases and 1 program */
    _SSFFSRUTSimInit();
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    _SSFFSRUTCheckFormatted(0, 1, 0);
    SSF_ASSERT(_SSFFSRUTIsBlank(&_ssfFSRUTMem[2u * ss], 2u * ss));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 2u) && (counters.programs == 1u));

    /* Formatting again moves on one sector and raises the sequence */
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    _SSFFSRUTCheckFormatted(1, 2, ss);

    /* Over an old volume: the head is the old spare, beyond every old record; the old sectors */
    /* other than the new spare are left as they were                                          */
    _SSFFSRUTOldVolume();
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSRUTCheckFormatted(3, 8, 6000u + ss);
    SSF_ASSERT(memcmp(&_ssfFSRUTMem[ss], &_ssfFSRUTSnap[ss], 2u * ss) == 0);

    /* The old head in the last sector wraps the new head to sector 0 */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 9, 100u);
    _SSFFSRUTPutHeader(3, 10, 50u);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSRUTCheckFormatted(0, 11, 100u + ss);

    /* Foreign data decodes as no header: as a blank device */
    _SSFFSRUTSimInit();
    for (i = 0; i < sizeof(_ssfFSRUTSnap); i++) _ssfFSRUTSnap[i] = (uint8_t)((i * 7u) + (i >> 9));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, 0, _ssfFSRUTSnap, sizeof(_ssfFSRUTSnap)));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSRUTCheckFormatted(0, 1, 0);

    /* Version-1 headers of another geometry still raise the sequence and the start offset */
    _SSFFSRUTSimInit();
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FSR_FORMAT_VERSION;
    hdr.programUnit = 4u;
    hdr.sectorSize = 3u * ss;
    hdr.sectorCount = 9u;
    hdr.sequence = 20u;
    hdr.sectorStart = 1000u;
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, (uint32_t)(2u * ss), buf, sizeof(buf)));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSRUTCheckFormatted(3, 21, 1000u + (3u * ss));

    /* Other format versions are not trusted */
    _SSFFSRUTSimInit();
    hdr.version = SSF_FSR_FORMAT_VERSION + 1u;
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, (uint32_t)(2u * ss), buf, sizeof(buf)));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSRUTCheckFormatted(0, 1, 0);

    /* A sequence or start offset that cannot rise: MISMATCH with no flash activity */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 0xfffffffful, 0);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 3, 0xffffffffffffffffull - ss + 1u);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 3, 0xffffffffffffffffull - ss);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSRUTCheckFormatted(2, 4, 0xffffffffffffffffull);

    /* An unreadable header is treated as no header */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 4, 0);
    _SSFFSRUTPutHeader(1, 5, 200u);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)ss));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    _SSFFSRUTCheckFormatted(1, 5, ss);

    /* Device failure at each erase/program op */
    for (k = 0; k < 3u; k++)
    {
        _SSFFSRUTOldVolume();
        SSFFSSimFailAt(&_ssfFSRUTSim, k);
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
    }
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a power cut at every erase/program op of Format over an old volume (S24): the old  */
/* volume is intact until the new head header exists, and Format after the cut completes.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatCut(void)
{
    SSFFSROutcome_t outcome;
    SSFFSRHeader_t hdr;
    SSFFSSimCut_t kind;
    uint32_t k;
    bool isNew;
    const size_t ss = SSF_FSR_SECTOR_SIZE;

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < 3u; k++)
        {
            _SSFFSRUTOldVolume();
            memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
            SSFFSSimCutAt(&_ssfFSRUTSim, k, kind);
            outcome = SSF_FSR_OUTCOME_MAX;
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome) ==
                       false);
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
            SSFFSSimPowerOn(&_ssfFSRUTSim);

            /* Until the new head header exists, every old sector is unchanged */
            isNew = _SSFFSRUTGetHeader(3, &hdr) && (hdr.sequence == 8u);
            SSF_ASSERT(isNew == (k >= 2u));
            if (isNew) SSF_ASSERT(memcmp(&_ssfFSRUTMem[ss], &_ssfFSRUTSnap[ss], 2u * ss) == 0);
            else SSF_ASSERT(memcmp(_ssfFSRUTMem, _ssfFSRUTSnap, 3u * ss) == 0);

            /* Format after the cut completes, one sector further on if the new head was written */
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
            if (isNew) _SSFFSRUTCheckFormatted(0, 9, 6000u + (2u * ss));
            else _SSFFSRUTCheckFormatted(3, 8, 6000u + ss);
        }
    }
    _SSFFSRUTSimDeInit();
}
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSRFormat().                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatDBC(void)
{
    SSFFSROutcome_t outcome;
#if SSF_FSR_ENABLE_STORAGE_SIM == 1
    SSFFSSim_t other;
    static uint8_t otherMem[SSF_FSR_UT_SECTORS * 2u * SSF_FSR_SECTOR_SIZE];

    /* The simulator instance must match the build's geometry and hold the volume */
    _SSFFSRUTSimInit();
    SSF_ASSERT_TEST(SSFFSRFormat(NULL, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS + 1u, NULL, 0, &outcome));
    SSFFSSimInit(&other, otherMem, sizeof(otherMem), SSF_FSR_UT_SECTORS, 2u * SSF_FSR_SECTOR_SIZE,
                 SSF_FSR_PROGRAM_UNIT, NULL);
    SSF_ASSERT_TEST(SSFFSRFormat(&other, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSFFSSimDeInit(&other);
    SSFFSSimInit(&other, otherMem, sizeof(otherMem), SSF_FSR_UT_SECTORS, SSF_FSR_SECTOR_SIZE,
                 (SSF_FSR_PROGRAM_UNIT == 1u) ? 2u : 1u, NULL);
    SSF_ASSERT_TEST(SSFFSRFormat(&other, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSFFSSimDeInit(&other);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Keyed Format arrives with encryption (SS-M07) */
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE, &outcome));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _SSFFSRUTSimDeInit();
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */

    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTCtx, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTCtx, SSF_FSR_MIN_SECTORS - 1u, NULL, 0, &outcome));
#if SSF_FSR_SECTOR_SIZE > 65536ul
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTCtx, 65535u, NULL, 0, &outcome));
#endif /* SSF_FSR_SECTOR_SIZE */
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, SSF_FSR_KEY_SIZE,
                                 &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE - 1u, &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE, &outcome));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSRMount() and SSFFSRUnmount().                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountDBC(void)
{
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;

    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT_TEST(SSFFSRMount(NULL, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTCtx, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_MIN_SECTORS - 1u, NULL, 0,
                                &outcome));
#if SSF_FSR_SECTOR_SIZE > 65536ul
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTCtx, 65535u, NULL, 0, &outcome));
#endif /* SSF_FSR_SECTOR_SIZE */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, SSF_FSR_KEY_SIZE,
                                &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, 0,
                                &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                SSF_FSR_KEY_SIZE, &outcome));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    SSF_ASSERT_TEST(SSFFSRUnmount(NULL));
    SSF_ASSERT_TEST(SSFFSRUnmount(&vol));

    /* Mount with and without the optional arguments, then unmount */
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSFFSRUnmount(&vol);
    SSF_ASSERT_TEST(SSFFSRUnmount(&vol));
    SSF_ASSERT(SSFFSRMount(&vol, NULL, SSF_FSR_MIN_SECTORS, NULL, 0, NULL));
    SSFFSRUnmount(&vol);
#if SSF_FSR_SECTOR_SIZE <= 65536ul
    SSF_ASSERT(SSFFSRMount(&vol, NULL, 65535u, NULL, 0, NULL));
    SSFFSRUnmount(&vol);
#endif /* SSF_FSR_SECTOR_SIZE */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSF_ASSERT(SSFFSRMount(&vol, NULL, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, SSF_FSR_KEY_SIZE, NULL));
    SSFFSRUnmount(&vol);
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of the record, reader and service functions.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRecordDBC(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t other;
    SSFFSRVol_t unmounted;
    SSFFSRReader_t reader;
    SSFFSRReader_t stale;
    SSFFSRReader_t blank;
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    uint8_t buf[8];
    size_t len;
    uint8_t c;

    memset(&unmounted, 0, sizeof(unmounted));
    memset(&vol, 0, sizeof(vol));
    memset(&other, 0, sizeof(other));
    memset(&blank, 0, sizeof(blank));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(SSFFSRMount(&other, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));

    /* Volume must be mounted */
    SSF_ASSERT_TEST(SSFFSRAppend(NULL, buf, 1, &outcome));
    SSF_ASSERT_TEST(SSFFSRAppend(&unmounted, buf, 1, &outcome));
    SSF_ASSERT_TEST(SSFFSRReset(NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRReset(&unmounted, &outcome));
    SSF_ASSERT_TEST(SSFFSRStat(NULL, &stat));
    SSF_ASSERT_TEST(SSFFSRStat(&unmounted, &stat));
    SSF_ASSERT_TEST(SSFFSRStat(&vol, NULL));
    SSF_ASSERT_TEST(SSFFSRReaderInit(NULL, &reader, SSF_FSR_FROM_OLDEST, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&unmounted, &reader, SSF_FSR_FROM_OLDEST, 0));
    SSF_ASSERT_TEST(SSFFSRService(NULL, 0, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRService(&unmounted, 0, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRServiceTell(NULL, 0));
    SSF_ASSERT_TEST(SSFFSRServiceTell(&unmounted, 0));

    /* Append: data required, 1..SSF_FSR_MAX_RECORD bytes */
    SSF_ASSERT_TEST(SSFFSRAppend(&vol, NULL, 1, &outcome));
    SSF_ASSERT_TEST(SSFFSRAppend(&vol, buf, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRAppend(&vol, buf, SSF_FSR_MAX_RECORD + 1u, &outcome));

    /* ReaderInit: reader required, valid from, consumer in range for FROM_SERVICE */
    SSF_ASSERT_TEST(SSFFSRReaderInit(&vol, NULL, SSF_FSR_FROM_OLDEST, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_MIN, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_MAX, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE,
                                     SSF_FSR_MAX_CONSUMERS));

    /* A fresh mount is empty: every start is offset 0, and so is every service cursor */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, SSF_FSR_MAX_CONSUMERS);
    SSF_ASSERT(SSFFSRTell(&reader) == 0);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_END, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == 0);
    for (c = 0; c < SSF_FSR_MAX_CONSUMERS; c++)
    {
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, c);
        SSF_ASSERT(SSFFSRTell(&reader) == 0);
        SSF_ASSERT(SSFFSRServiceTell(&vol, c) == 0);
    }

    /* Tell: an initialized reader */
    SSF_ASSERT_TEST(SSFFSRTell(NULL));
    SSF_ASSERT_TEST(SSFFSRTell(&blank));

    /* ReadRecord: a reader of this volume and mount; buf unless bufSize is 0; recordLen */
    SSF_ASSERT_TEST(SSFFSRReadRecord(NULL, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&unmounted, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, NULL, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, &blank, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&other, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, &reader, NULL, sizeof(buf), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), NULL, &outcome));

    /* A reader of an earlier mount of the same volume is rejected */
    stale = reader;
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTCtx, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, &stale, buf, sizeof(buf), &len, &outcome));

    /* Service: consumer in range, offset not beyond the end */
    SSF_ASSERT_TEST(SSFFSRService(&vol, SSF_FSR_MAX_CONSUMERS, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRService(&vol, 0, 1, &outcome));
    SSF_ASSERT_TEST(SSFFSRServiceTell(&vol, SSF_FSR_MAX_CONSUMERS));

    SSFFSRUnmount(&other);
    SSFFSRUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the record log interface.                                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnitTest(void)
{
    _SSFFSRUTHeaderCodec();
    _SSFFSRUTRecHdrCodec();
#if SSF_FSR_ENABLE_STORAGE_SIM == 1
    _SSFFSRUTFormat();
    _SSFFSRUTFormatCut();
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */
    _SSFFSRUTFormatDBC();
    _SSFFSRUTMountDBC();
    _SSFFSRUTRecordDBC();
}
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
