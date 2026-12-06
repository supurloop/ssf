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
#if SSF_FSR_ENABLE_STORAGE_SIM == 0
#error The ssffsr unit test runs on the simulator (SSF_FSR_ENABLE_STORAGE_SIM 1).
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */

static const uint8_t _ssfFSRUTKey[SSF_FSR_KEY_SIZE] = { 0x01u };
static SSFFSSim_t _ssfFSRUTSim;
static bool _ssfFSRUTSimUp;
static uint8_t _ssfFSRUTMem[SSF_FSR_UT_SECTORS * SSF_FSR_SECTOR_SIZE];
static uint8_t _ssfFSRUTSnap[SSF_FSR_UT_SECTORS * SSF_FSR_SECTOR_SIZE];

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
/* Fills hdr as an unencrypted version-1 header of this build's geometry for sector i.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMakeHeader(SSFFSRHeader_t *hdr, uint16_t i, uint32_t sequence,
                                uint64_t sectorStart, uint64_t streamStart)
{
    memset(hdr, 0, sizeof(SSFFSRHeader_t));
    hdr->version = SSF_FSR_FORMAT_VERSION;
    hdr->programUnit = SSF_FSR_PROGRAM_UNIT;
    hdr->sectorSize = SSF_FSR_SECTOR_SIZE;
    hdr->sectorCount = SSF_FSR_UT_SECTORS;
    hdr->sectorIndex = i;
    hdr->sequence = sequence;
    hdr->sectorStart = sectorStart;
    hdr->streamStart = streamStart;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs hdr into sector i of the simulator.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTProgramHeader(uint16_t i, const SSFFSRHeader_t *hdr)
{
    uint8_t buf[SSF_FSR_RECORD_AREA];

    _SSFFSRHeaderEncodeForTest(hdr, buf, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, (uint32_t)i * SSF_FSR_SECTOR_SIZE, buf,
                               sizeof(buf)));
}

/* --------------------------------------------------------------------------------------------- */
/* Programs an unencrypted version-1 header into sector i of the simulator.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPutHeader(uint16_t i, uint32_t sequence, uint64_t sectorStart)
{
    SSFFSRHeader_t hdr;

    _SSFFSRUTMakeHeader(&hdr, i, sequence, sectorStart, 0);
    _SSFFSRUTProgramHeader(i, &hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Programs a record (header, payload, CRC-32, padding) at pos in sector i; returns the position */
/* after it. badCheck stores a wrong check; hdrOnly programs only the header (a torn program).   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTPutRecord(uint16_t i, uint32_t pos, uint8_t type, uint8_t consumer,
                                   const uint8_t *payload, uint16_t len, bool badCheck,
                                   bool hdrOnly)
{
    static uint8_t rec[SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE)];
    SSFFSRRecHdr_t hdr;
    uint32_t size = SSF_FSR_RECORD_SIZE((uint32_t)len, SSF_FSR_REC_CRC_SIZE);
    uint32_t crc;

    hdr.length = len;
    hdr.type = type;
    hdr.consumer = consumer;
    memset(rec, 0xff, sizeof(rec));
    _SSFFSRRecHdrEncodeForTest(&hdr, rec, SSF_FSR_REC_HDR_SIZE);
    memcpy(&rec[SSF_FSR_REC_HDR_SIZE], payload, len);
    crc = SSFCRC32(rec, SSF_FSR_REC_HDR_SIZE + (size_t)len, SSF_CRC32_INITIAL);
    if (badCheck) crc ^= 1u;
    SSF_PUTU32LE(&rec[SSF_FSR_REC_HDR_SIZE + len], crc);
    memset(&rec[SSF_FSR_REC_HDR_SIZE + len + SSF_FSR_REC_CRC_SIZE], 0,
           size - (SSF_FSR_REC_HDR_SIZE + len + SSF_FSR_REC_CRC_SIZE));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, ((uint32_t)i * SSF_FSR_SECTOR_SIZE) + pos, rec,
                               hdrOnly ? SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE) : size));
    return pos + size;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs a data record of len bytes of fill at pos in sector i; returns the position after.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTPutDataRec(uint16_t i, uint32_t pos, uint16_t len, uint8_t fill)
{
    static uint8_t data[SSF_FSR_MAX_RECORD];

    memset(data, fill, len);
    return _SSFFSRUTPutRecord(i, pos, SSF_FSR_REC_TYPE_DATA, 0, data, len, false, false);
}

/* --------------------------------------------------------------------------------------------- */
/* Programs a service record (consumer, through) at pos in sector i; returns the position after. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTPutServiceRec(uint16_t i, uint32_t pos, uint8_t consumer,
                                       uint64_t through, bool badCheck)
{
    uint8_t payload[SSF_FSR_SERVICE_LEN];
    uint8_t j;

    for (j = 0; j < SSF_FSR_SERVICE_LEN; j++) payload[j] = (uint8_t)(through >> (8u * j));
    return _SSFFSRUTPutRecord(i, pos, SSF_FSR_REC_TYPE_SERVICE, consumer, payload,
                              SSF_FSR_SERVICE_LEN, badCheck, false);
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

/* --------------------------------------------------------------------------------------------- */
/* Mounts the unit test simulator, asserting outcome; checks Mount did no program or erase.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTMountAs(SSFFSRVol_t *vol, SSFFSROutcome_t expect)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    SSFFSSimCounters_t counters;
    bool isMounted;

    memset(vol, 0, sizeof(SSFFSRVol_t));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    isMounted = SSFFSRMount(vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome);
    SSF_ASSERT(outcome == expect);
    SSF_ASSERT(isMounted == (expect == SSF_FSR_OUTCOME_OK));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));
    return isMounted;
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts, asserts the stream's offsets and free length, and unmounts.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckMount(uint64_t start, uint64_t end, uint64_t freeLen)
{
    SSFFSRVol_t vol;
    SSFFSRStat_t stat;
    SSFFSRReader_t reader;

    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSRStat(&vol, &stat);
    SSF_ASSERT(stat.startOffset == start);
    SSF_ASSERT(stat.endOffset == end);
    SSF_ASSERT(stat.freeLen == freeLen);
    SSF_ASSERT(stat.sectorCount == SSF_FSR_UT_SECTORS);
    SSF_ASSERT(stat.encrypted == false);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == start);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_END, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == end);
    SSFFSRUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSRMount() outcomes, the window and SSFFSRStat() (section 15.2).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMount(void)
{
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    uint32_t pos;
    uint32_t i;

    /* Blank or foreign: NOT_FORMATTED */
    _SSFFSRUTSimInit();
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_NOT_FORMATTED);
    for (i = 0; i < sizeof(_ssfFSRUTSnap); i++) _ssfFSRUTSnap[i] = (uint8_t)((i * 7u) + (i >> 9));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, 0, _ssfFSRUTSnap, sizeof(_ssfFSRUTSnap)));
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_NOT_FORMATTED);

    /* Format then Mount: empty at Format's start; head room plus two more sectors are free */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    _SSFFSRUTCheckMount(0, 0, 3u * ra);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    _SSFFSRUTCheckMount(ss, ss, 3u * ra);

    /* Records in the head: the end follows the last one */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 1, 0x11u);
    pos = _SSFFSRUTPutDataRec(0, pos, 100u, 0x22u);
    pos = _SSFFSRUTPutDataRec(0, pos, SSF_FSR_MAX_RECORD, 0x33u);
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, (ss - pos) + (2u * ra));

    /* A head filled with records: not torn, the remainder is free */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    pos = SSF_FSR_RECORD_AREA;
    while ((ss - pos) >= SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE))
    { pos = _SSFFSRUTPutDataRec(0, pos, SSF_FSR_MAX_RECORD, (uint8_t)pos); }
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, (ss - pos) + (2u * ra));

    /* A full window: three sectors back from the head, the fourth (stale, older) is not in it */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(3, 4, 0);
    _SSFFSRUTPutHeader(0, 5, 1000u);
    _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 5, 0x44u);
    _SSFFSRUTPutHeader(1, 6, 1000u + ss);
    _SSFFSRUTPutHeader(2, 7, 1000u + (2u * ss));
    pos = _SSFFSRUTPutDataRec(2, SSF_FSR_RECORD_AREA, 7, 0x55u);
    _SSFFSRUTCheckMount(1000u, 1000u + (2u * ss) + (pos - SSF_FSR_RECORD_AREA), ss - pos);

    /* The window wraps: head 0, then 3 and 2 */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(2, 10, 0);
    _SSFFSRUTPutHeader(3, 11, ss);
    _SSFFSRUTPutHeader(0, 12, 2u * ss);
    _SSFFSRUTCheckMount(0, 2u * ss, ra);

    /* Two sectors in the window: one more can open before a roll-over */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 2, 0);
    _SSFFSRUTPutHeader(2, 3, 500u);
    _SSFFSRUTCheckMount(0, 500u, 2u * ra);

    /* Sectors before the stream start (Format or Reset) are not in the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 6, ss);
    _SSFFSRUTMakeHeader(&hdr, 2, 7, 2u * ss, ss);
    _SSFFSRUTProgramHeader(2, &hdr);
    _SSFFSRUTCheckMount(ss, 2u * ss, 2u * ra);

    /* A sequence that does not continue the ring stops the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 5, ss);
    _SSFFSRUTPutHeader(2, 7, 2u * ss);
    _SSFFSRUTCheckMount(2u * ss, 2u * ss, 3u * ra);

    /* A start offset beyond the next sector's stops the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 6, (2u * ss) + 1u);
    _SSFFSRUTPutHeader(2, 7, 2u * ss);
    _SSFFSRUTCheckMount(2u * ss, 2u * ss, 3u * ra);

    /* An empty sector (closed before its first record) has its successor's start: kept */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 6, ss);
    _SSFFSRUTPutHeader(2, 7, ss);
    _SSFFSRUTCheckMount(0, ss, ra);

    /* Another geometry, index or encryption flag stops the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTMakeHeader(&hdr, 0, 6, ss, 0);   /* Index 0 stored in sector 1 */
    _SSFFSRUTProgramHeader(1, &hdr);
    _SSFFSRUTPutHeader(2, 7, 2u * ss);
    _SSFFSRUTCheckMount(2u * ss, 2u * ss, 3u * ra);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTMakeHeader(&hdr, 1, 6, ss, 0);
    hdr.programUnit = (SSF_FSR_PROGRAM_UNIT == 1u) ? 2u : 1u;
    _SSFFSRUTProgramHeader(1, &hdr);
    _SSFFSRUTPutHeader(2, 7, 2u * ss);
    _SSFFSRUTCheckMount(2u * ss, 2u * ss, 3u * ra);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTMakeHeader(&hdr, 1, 6, ss, 0);
    hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
    _SSFFSRUTProgramHeader(1, &hdr);
    _SSFFSRUTPutHeader(2, 7, 2u * ss);
    _SSFFSRUTCheckMount(2u * ss, 2u * ss, 3u * ra);

    /* A sector with no readable header stops the window (S30 b) */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(2, 7, 2u * ss);
    _SSFFSRUTCheckMount(2u * ss, 2u * ss, 3u * ra);
    _SSFFSRUTPutHeader(1, 6, ss);
    _SSFFSRUTCheckMount(0, 2u * ss, ra);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, ss));
    _SSFFSRUTCheckMount(2u * ss, 2u * ss, 3u * ra);

    /* The newest header decides: another version, geometry, index or flags is MISMATCH */
    for (i = 0; i < 7u; i++)
    {
        _SSFFSRUTSimInit();
        _SSFFSRUTPutHeader(0, 5, 0);
        _SSFFSRUTMakeHeader(&hdr, 1, 6, ss, 0);
        if (i == 0) hdr.version = SSF_FSR_FORMAT_VERSION + 1u;
        else if (i == 1) hdr.sectorSize = 2u * ss;
        else if (i == 2) hdr.programUnit = (SSF_FSR_PROGRAM_UNIT == 1u) ? 2u : 1u;
        else if (i == 3) hdr.sectorCount = SSF_FSR_UT_SECTORS + 1u;
        else if (i == 4) hdr.sectorIndex = 2;
        else if (i == 5) hdr.flags = 0x02u;
        else hdr.flags = 0x80u;
        _SSFFSRUTProgramHeader(1, &hdr);
        _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_MISMATCH);
    }

    /* An encrypted volume mounted without a key: KEY */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 1, 6, ss, 0);
    hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
    _SSFFSRUTProgramHeader(1, &hdr);
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_KEY);

    /* A failed Mount leaves the volume unmounted; Unmount clears it */
    SSF_ASSERT_TEST(SSFFSRUnmount(&vol));
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSRUnmount(&vol);
    for (i = 0; i < sizeof(vol); i++) SSF_ASSERT(((uint8_t *)&vol)[i] == 0);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Mount's head walk: torn tails close the head (S28, S29, S06 amended).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountTorn(void)
{
    SSFFSRVol_t vol;
    uint8_t junk[SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE)];
    static uint8_t payload[SSF_FSR_MAX_RECORD];
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    uint32_t p1;
    uint32_t p2;
    uint32_t pos;
    uint32_t kind;

    for (kind = 0; kind < 7u; kind++)
    {
        /* Two good records, then the damage */
        _SSFFSRUTSimInit();
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
        p1 = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 10u, 0x61u);
        p2 = _SSFFSRUTPutDataRec(0, p1, 20u, 0x62u);
        pos = p2;
        if (kind == 0)
        {
            /* Undecodable record header */
            memset(junk, 0x5a, sizeof(junk));
            SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, p2, junk, sizeof(junk)));
        }
        else if (kind == 1)
        {
            /* Bad check on the last record (a cut during its program) */
            _SSFFSRUTPutRecord(0, p2, SSF_FSR_REC_TYPE_DATA, 0, payload, 3, true, false);
        }
        else if (kind == 2)
        {
            /* Only the last record's header was programmed */
            _SSFFSRUTPutRecord(0, p2, SSF_FSR_REC_TYPE_DATA, 0, payload, 30, false, true);
        }
        else if (kind == 3)
        {
            /* Programmed bytes after the last record */
            memset(junk, 0, sizeof(junk));
            SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, ss - sizeof(junk), junk, sizeof(junk)));
        }
        else if (kind == 4)
        {
            /* Unreadable record header: the end is before it */
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, p1));
            pos = p1;
        }
        else if (kind == 5)
        {
            /* Unreadable last record: its check cannot be verified */
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, p1 + SSF_FSR_REC_HDR_SIZE));
            pos = p1;
        }
        else
        {
            /* A record header that runs past the sector end */
            pos = p2;
            while ((ss - pos) >= SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE))
            { pos = _SSFFSRUTPutDataRec(0, pos, SSF_FSR_MAX_RECORD, 0x63u); }
            _SSFFSRUTPutRecord(0, pos, SSF_FSR_REC_TYPE_DATA, 0, payload, SSF_FSR_MAX_RECORD,
                               false, true);
        }
        _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, 2u * ra);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadClosed);
        SSFFSRUnmount(&vol);
    }

    /* A record running past the end of the last sector is torn, not read beyond the device */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(3, 1, 0);
    pos = SSF_FSR_RECORD_AREA;
    while ((ss - pos) >= SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE))
    { pos = _SSFFSRUTPutDataRec(3, pos, SSF_FSR_MAX_RECORD, 0x65u); }
    _SSFFSRUTPutRecord(3, pos, SSF_FSR_REC_TYPE_DATA, 0, payload, SSF_FSR_MAX_RECORD, false,
                       true);
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, 2u * ra);

    /* A bad check before the last record is not a torn tail (readers report it, SS-M05) */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    pos = _SSFFSRUTPutRecord(0, SSF_FSR_RECORD_AREA, SSF_FSR_REC_TYPE_DATA, 0, payload, 4, true,
                             false);
    pos = _SSFFSRUTPutDataRec(0, pos, 20u, 0x64u);
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, (ss - pos) + (2u * ra));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.isHeadClosed == false);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the service cursors Mount rebuilds from the head header and service records.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountService(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    uint32_t pos;
    uint8_t c;

    /* The head header's cursors, raised (never lowered) by good service records */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, 1000u, 1000u);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) hdr.cursor[c] = 1000u + (30u * c);
    _SSFFSRUTProgramHeader(0, &hdr);
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x71u);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    { pos = _SSFFSRUTPutServiceRec(0, pos, c, 1040u + c, false); }
    pos = _SSFFSRUTPutServiceRec(0, pos, 0, 1020u, false);            /* Lower: ignored */
    pos = _SSFFSRUTPutServiceRec(0, pos, 0, 1090u, true);             /* Bad check: ignored */
    pos = _SSFFSRUTPutDataRec(0, pos, 50u, 0x72u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.endOffset == (1000u + pos - SSF_FSR_RECORD_AREA));
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        SSF_ASSERT(vol.serviceCursor[c] == SSF_MAX(1000u + (30u * c), 1040u + c));
        if (c < SSF_FSR_MAX_CONSUMERS)
        {
            SSF_ASSERT(SSFFSRServiceTell(&vol, c) == vol.serviceCursor[c]);
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, c);
            SSF_ASSERT(SSFFSRTell(&reader) == vol.serviceCursor[c]);
        }
    }
    SSFFSRUnmount(&vol);

    /* A torn last service record is torn: its cursor is not raised, the head is closed */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 1, 0);
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x73u);
    _SSFFSRUTPutServiceRec(0, pos, 0, 30u, true);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.serviceCursor[0] == 0);
    SSF_ASSERT(vol.isHeadClosed);
    SSFFSRUnmount(&vol);
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, 2u * ra);

    /* Service records outside the head are not read: the head header carries the cursors */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 1, 0);
    _SSFFSRUTPutServiceRec(0, SSF_FSR_RECORD_AREA, 0, 7u, false);
    _SSFFSRUTPutHeader(1, 2, ss);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == 0);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* Programs of a 10-byte record: one at P = 16 (header and payload share a unit), else header,   */
/* payload, CRC                                                                                  */
#define SSF_FSR_UT_REC10_PROGRAMS ((SSF_FSR_PROGRAM_UNIT == 16u) ? 1u : 3u)

/* --------------------------------------------------------------------------------------------- */
/* Returns the payload byte i of a record of len bytes at logical offset (test pattern).         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSRUTPattern(uint64_t offset, size_t len, size_t i)
{
    return (uint8_t)((offset * 7u) + (i * 13u) + len + (offset >> 11));
}

/* --------------------------------------------------------------------------------------------- */
/* Appends a pattern record of len bytes, asserting the result; returns the outcome.             */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRUTAppendRec(SSFFSRVol_t *vol, size_t len, bool expect)
{
    static uint8_t data[SSF_FSR_MAX_RECORD + 1u];
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    uint64_t offset = vol->endOffset;
    size_t i;

    /* The record lands at the end, in this sector or a new one; the payload sits one byte */
    /* into the buffer, so the direct programs need no alignment                            */
    for (i = 0; i < len; i++) data[1u + i] = _SSFFSRUTPattern(offset, len, i);
    SSF_ASSERT(SSFFSRAppend(vol, &data[1], len, &outcome) == expect);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) == expect);
    return outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the record image (header, payload, CRC-32, zero padding) of a pattern record of len   */
/* bytes at logical offset, at pos in sector i, built independently of the module.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckRecordImage(uint16_t i, uint32_t pos, uint64_t offset, size_t len)
{
    const uint8_t *p = &_ssfFSRUTMem[((size_t)i * SSF_FSR_SECTOR_SIZE) + pos];
    size_t size = SSF_FSR_ROUND_UP_PU(8u + len + 4u);
    uint32_t crc;
    size_t j;

    SSF_ASSERT(p[0] == (uint8_t)len);
    SSF_ASSERT(p[1] == (uint8_t)(len >> 8));
    SSF_ASSERT(p[2] == 0xa5u);
    SSF_ASSERT(p[3] == 0);
    SSF_ASSERT(SSF_GETU32LE(&p[4]) == SSFCRC32(p, 4u, SSF_CRC32_INITIAL));
    for (j = 0; j < len; j++) SSF_ASSERT(p[8u + j] == _SSFFSRUTPattern(offset, len, j));
    crc = SSFCRC32(p, 8u + len, SSF_CRC32_INITIAL);
    SSF_ASSERT(SSF_GETU32LE(&p[8u + len]) == crc);
    for (j = 12u + len; j < size; j++) SSF_ASSERT(p[j] == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts vol in RAM equals what a fresh Mount rebuilds from flash (section 16, SS-V01).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckSameAsMount(const SSFFSRVol_t *vol)
{
    static SSFFSSimCounters_t before;
    SSFFSRVol_t m;

    SSFFSSimGetCounters(&_ssfFSRUTSim, &before);
    memset(&m, 0, sizeof(m));
    SSF_ASSERT(SSFFSRMount(&m, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    SSF_ASSERT(m.startOffset == vol->startOffset);
    SSF_ASSERT(m.endOffset == vol->endOffset);
    SSF_ASSERT(m.streamStart == vol->streamStart);
    SSF_ASSERT(m.headStart == vol->headStart);
    SSF_ASSERT(memcmp(m.serviceCursor, vol->serviceCursor, sizeof(m.serviceCursor)) == 0);
    SSF_ASSERT(m.headSequence == vol->headSequence);
    SSF_ASSERT(m.headPos == vol->headPos);
    SSF_ASSERT(m.head == vol->head);
    SSF_ASSERT(m.oldest == vol->oldest);
    SSF_ASSERT(m.windowCount == vol->windowCount);
    SSF_ASSERT(m.encrypted == vol->encrypted);
    SSF_ASSERT(m.isHeadClosed == vol->isHeadClosed);
    SSFFSRUnmount(&m);
}

/* --------------------------------------------------------------------------------------------- */
/* Walks every window sector's records on flash from the oldest: each is a good pattern record,  */
/* offsets are contiguous from start to end. A sector's records end at the next sector's start   */
/* (the head's at end); a torn record after them is not counted. Returns the number of records.  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTWalk(const SSFFSRVol_t *vol)
{
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t next;
    SSFFSRRecHdr_t rec;
    uint64_t offset = vol->startOffset;
    uint64_t bound;
    uint32_t count = 0;
    uint32_t pos;
    uint16_t i;
    uint16_t k;

    for (k = 0; k < vol->windowCount; k++)
    {
        i = (uint16_t)((vol->oldest + k) % SSF_FSR_UT_SECTORS);
        SSF_ASSERT(_SSFFSRUTGetHeader(i, &hdr));
        SSF_ASSERT(hdr.sectorStart == offset);
        bound = vol->endOffset;
        if ((k + 1u) < vol->windowCount)
        {
            SSF_ASSERT(_SSFFSRUTGetHeader((uint16_t)((i + 1u) % SSF_FSR_UT_SECTORS), &next));
            bound = next.sectorStart;
        }
        pos = SSF_FSR_RECORD_AREA;
        while ((offset < bound) &&
               _SSFFSRRecHdrDecodeForTest(&_ssfFSRUTMem[((size_t)i * SSF_FSR_SECTOR_SIZE) + pos],
                                          SSF_FSR_REC_HDR_SIZE, &rec))
        {
            if (rec.type == SSF_FSR_REC_TYPE_DATA)
            {
                _SSFFSRUTCheckRecordImage(i, pos, offset, rec.length);
                count++;
            }
            pos += SSF_FSR_RECORD_SIZE((uint32_t)rec.length, SSF_FSR_REC_CRC_SIZE);
            offset = hdr.sectorStart + (pos - SSF_FSR_RECORD_AREA);
        }
        SSF_ASSERT(offset == bound);
        if (i == vol->head) SSF_ASSERT(pos == vol->headPos);
    }
    SSF_ASSERT(offset == vol->endOffset);
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Formats the unit test simulator and mounts it into vol.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFreshVolume(SSFFSRVol_t *vol)
{
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    memset(vol, 0, sizeof(SSFFSRVol_t));
    SSF_ASSERT(SSFFSRMount(vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Appends records until the head has room only for a record of at most left bytes of size.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFillHead(SSFFSRVol_t *vol, uint32_t left)
{
    uint32_t room;
    uint32_t len;

    for (;;)
    {
        room = SSF_FSR_SECTOR_SIZE - vol->headPos;
        if (room <= left) break;
        len = room - left;
        if (len > (SSF_FSR_REC_HDR_SIZE + SSF_FSR_MAX_RECORD + SSF_FSR_REC_CRC_SIZE))
        { len = SSF_FSR_MAX_RECORD / 2u; }
        else if (len <= (SSF_FSR_REC_HDR_SIZE + SSF_FSR_REC_CRC_SIZE)) break;
        else len -= SSF_FSR_REC_HDR_SIZE + SSF_FSR_REC_CRC_SIZE;
        _SSFFSRUTAppendRec(vol, len, true);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSRAppend(): record images, sector opens, the ring (section 16.2).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTAppend(void)
{
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    SSFFSRStat_t stat;
    SSFFSSimCounters_t counters;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    uint64_t offset;
    uint32_t len;
    uint32_t pos;
    uint32_t count = 0;
    uint32_t seed = 1;
    uint32_t recPrograms;
    uint16_t head;

    /* Every length up to 3 work buffers (all program-piece splits), then the largest; each */
    /* record image checked as written and RAM checked against Mount after every Append     */
    _SSFFSRUTFreshVolume(&vol);
    for (len = 1; len <= SSF_FSR_MAX_RECORD; len++)
    {
        if (len == ((3u * SSF_FSR_WORK_BUF_SIZE) + 2u)) len = SSF_FSR_MAX_RECORD - 2u;
        offset = vol.endOffset;
        _SSFFSRUTAppendRec(&vol, len, true);
        pos = vol.headPos - SSF_FSR_RECORD_SIZE(len, SSF_FSR_REC_CRC_SIZE);
        _SSFFSRUTCheckRecordImage(vol.head, pos, offset, len);
        SSF_ASSERT((vol.headStart + (pos - SSF_FSR_RECORD_AREA)) ==
                   (vol.endOffset - SSF_FSR_RECORD_SIZE(len, SSF_FSR_REC_CRC_SIZE)));
        _SSFFSRUTCheckSameAsMount(&vol);
    }
    _SSFFSRUTWalk(&vol);
    SSFFSRUnmount(&vol);

    /* Op counts: an Append in the head programs only; the first open after Mount erases the */
    /* spare (unknown state) and the erase-ahead; later opens erase once                      */
    recPrograms = SSF_FSR_UT_REC10_PROGRAMS;
    _SSFFSRUTFreshVolume(&vol);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTAppendRec(&vol, 10u, true);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == recPrograms));
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(10u, SSF_FSR_REC_CRC_SIZE) - 1u);
    head = vol.head;
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTAppendRec(&vol, 10u, true);
    SSF_ASSERT(vol.head == ((head + 1u) % SSF_FSR_UT_SECTORS));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 2u) && (counters.programs == (1u + recPrograms)));
    SSF_ASSERT(vol.isSpareBlank);
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(10u, SSF_FSR_REC_CRC_SIZE) - 1u);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTAppendRec(&vol, 10u, true);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 1u) && (counters.programs == (1u + recPrograms)));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* A record that fills the head exactly stays in it; the next one opens a sector */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillHead(&vol, SSF_FSR_MAX_RECORD);
    len = (SSF_FSR_SECTOR_SIZE - vol.headPos) - (SSF_FSR_REC_HDR_SIZE + SSF_FSR_REC_CRC_SIZE);
    head = vol.head;
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((vol.head == head) && (vol.headPos == SSF_FSR_SECTOR_SIZE));
    SSFFSRStat(&vol, &stat);
    SSF_ASSERT(stat.freeLen == (2u * ra));
    _SSFFSRUTCheckSameAsMount(&vol);
    _SSFFSRUTAppendRec(&vol, 1, true);
    SSF_ASSERT(vol.head != head);
    SSF_ASSERT(vol.headStart == (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* Wrap the ring several times with varied lengths: the window keeps N - 1 sectors, */
    /* start moves by whole sectors, every window record reads back                      */
    _SSFFSRUTFreshVolume(&vol);
    while (vol.headSequence < (4u * SSF_FSR_UT_SECTORS))
    {
        seed = (seed * 1103515245u) + 12345u;
        len = 1u + ((seed >> 8) % SSF_FSR_MAX_RECORD);
        offset = vol.startOffset;
        _SSFFSRUTAppendRec(&vol, len, true);
        SSF_ASSERT(vol.windowCount <= (SSF_FSR_UT_SECTORS - 1u));
        SSF_ASSERT(vol.startOffset >= offset);
        SSFFSRStat(&vol, &stat);
        SSF_ASSERT(stat.freeLen == ((SSF_FSR_SECTOR_SIZE - vol.headPos) +
                                    ((SSF_FSR_UT_SECTORS - 1u - vol.windowCount) * ra)));
        _SSFFSRUTCheckSameAsMount(&vol);
        count++;
    }
    SSF_ASSERT(vol.windowCount == (SSF_FSR_UT_SECTORS - 1u));
    SSF_ASSERT(_SSFFSRUTWalk(&vol) > 0);
    SSF_ASSERT(count > _SSFFSRUTWalk(&vol));
    SSFFSRUnmount(&vol);

    /* After Mount finds a torn tail (S28) the first Append opens a sector */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 10u, 0x61u);
    _SSFFSRUTPutRecord(0, pos, SSF_FSR_REC_TYPE_DATA, 0, _ssfFSRUTSnap, 30, false, true);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.isHeadClosed);
    offset = vol.endOffset;
    _SSFFSRUTAppendRec(&vol, 5, true);
    SSF_ASSERT((vol.head == 1u) && (vol.headStart == offset));
    SSF_ASSERT((vol.oldest == 0) && (vol.startOffset == 0));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* A sequence or start offset that cannot rise: MISMATCH with no flash activity */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 0xfffffffful, 0, 0);
    hdr.cursor[0] = 7u;                               /* So Reset has something to do */
    _SSFFSRUTProgramHeader(0, &hdr);
    _SSFFSRUTPutData(0, SSF_FSR_ROUND_UP_PU(16u), 0x5au);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, 1, false) == SSF_FSR_OUTCOME_MISMATCH);
    SSF_ASSERT(SSFFSRReset(&vol, NULL) == false);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE + 1u);
    _SSFFSRUTPutData(0, SSF_FSR_ROUND_UP_PU(16u), 0x5au);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, 1, false) == SSF_FSR_OUTCOME_MISMATCH);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Prepares an opening Append: a fresh volume, after Mount, whose head has no room for 10 bytes. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTBeforeOpen(SSFFSRVol_t *vol)
{
    _SSFFSRUTFreshVolume(vol);
    _SSFFSRUTFillHead(vol, SSF_FSR_RECORD_SIZE(10u, SSF_FSR_REC_CRC_SIZE) - 1u);
    SSFFSRUnmount(vol);
    SSF_ASSERT(SSFFSRMount(vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests device failures and power cuts at each op of an Append (section 16.2).             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTAppendFail(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t before;
    SSFFSRVol_t m;
    SSFFSSimCut_t kind;
    uint64_t end;
    uint32_t count;
    uint32_t k;
    bool isOk;

    /* Opening Append after Mount: erase spare (0), header (1), record (2..), erase-ahead (last) */
    for (k = 0; k < (3u + SSF_FSR_UT_REC10_PROGRAMS); k++)
    {
        _SSFFSRUTBeforeOpen(&vol);
        count = _SSFFSRUTWalk(&vol);
        memcpy(&before, &vol, sizeof(vol));
        SSFFSSimFailAt(&_ssfFSRUTSim, k);
        if (k < (2u + SSF_FSR_UT_REC10_PROGRAMS))
        {
            SSF_ASSERT(_SSFFSRUTAppendRec(&vol, 10u, false) == SSF_FSR_OUTCOME_DEVICE);
            SSF_ASSERT(vol.endOffset == before.endOffset);
            SSF_ASSERT(vol.isSpareBlank == false);
            if (k < 2u) SSF_ASSERT(memcmp(&vol, &before, sizeof(vol)) == 0);
            else
            {
                /* A failed first program writes nothing here, so Mount finds the head open; */
                /* after a later one Mount finds a torn tail. RAM closes the head either way  */
                SSF_ASSERT((vol.head != before.head) && vol.isHeadClosed);
                vol.isHeadClosed = (k > 2u);
                _SSFFSRUTCheckSameAsMount(&vol);
                vol.isHeadClosed = true;
            }
        }
        else
        {
            /* The record is safe; the spare stays to be erased by the next open (S31) */
            SSF_ASSERT(_SSFFSRUTAppendRec(&vol, 10u, true) == SSF_FSR_OUTCOME_OK);
            SSF_ASSERT(vol.isSpareBlank == false);
            count++;
        }
        if (vol.isHeadClosed == false) _SSFFSRUTCheckSameAsMount(&vol);
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == count);

        /* The next Append succeeds and everything reads back */
        _SSFFSRUTAppendRec(&vol, 20u, true);
        _SSFFSRUTCheckSameAsMount(&vol);
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == (count + 1u));
        SSFFSRUnmount(&vol);
    }

    /* An Append in the head: a failed record program closes the head */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, 10u, true);
    end = vol.endOffset;
    SSFFSSimFailAt(&_ssfFSRUTSim, 0);
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, 10u, false) == SSF_FSR_OUTCOME_DEVICE);
    SSF_ASSERT(vol.isHeadClosed && (vol.endOffset == end));
    vol.isHeadClosed = false;
    _SSFFSRUTCheckSameAsMount(&vol);
    vol.isHeadClosed = true;
    _SSFFSRUTAppendRec(&vol, 10u, true);
    SSF_ASSERT(vol.head == 1u);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 2u);
    SSFFSRUnmount(&vol);

    /* The largest record: a failure at each of its programs (work buffer flushes and the */
    /* direct run) closes the head and leaves the end                                     */
    for (k = 0; k < 3u; k++)
    {
        _SSFFSRUTFreshVolume(&vol);
        SSFFSSimFailAt(&_ssfFSRUTSim, k);
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, false) ==
                   SSF_FSR_OUTCOME_DEVICE);
        SSF_ASSERT(vol.isHeadClosed && (vol.endOffset == 0));
        _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == 1u);
        SSFFSRUnmount(&vol);
    }

    /* Power cut at each op of an opening Append: Mount's end is the old end or includes the */
    /* record (always, if Append returned true); every earlier record reads back             */
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < (3u + SSF_FSR_UT_REC10_PROGRAMS); k++)
        {
            _SSFFSRUTBeforeOpen(&vol);
            count = _SSFFSRUTWalk(&vol);
            end = vol.endOffset;
            SSFFSSimCutAt(&_ssfFSRUTSim, k, kind);
            isOk = (_SSFFSRUTAppendRec(&vol, 10u, k == (2u + SSF_FSR_UT_REC10_PROGRAMS)) ==
                    SSF_FSR_OUTCOME_OK);
            SSFFSRUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSF_ASSERT(_SSFFSRUTMountAs(&m, SSF_FSR_OUTCOME_OK));
            if (isOk) SSF_ASSERT(m.endOffset > end);
            if (m.endOffset > end) count++;
            else SSF_ASSERT(m.endOffset == end);
            SSF_ASSERT(_SSFFSRUTWalk(&m) == count);
            _SSFFSRUTAppendRec(&m, 20u, true);
            _SSFFSRUTCheckSameAsMount(&m);
            SSF_ASSERT(_SSFFSRUTWalk(&m) == (count + 1u));
            SSFFSRUnmount(&m);
        }
    }
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSRReset() (S04 amended, S32).                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReset(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t before;
    SSFFSRHeader_t hdr;
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    uint64_t end;
    uint8_t c;
    uint8_t j;

    /* Empty stream, cursors at the end: UNCHANGED, nothing written (S32) */
    _SSFFSRUTFreshVolume(&vol);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRReset(&vol, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_UNCHANGED);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));

    /* Records across sectors: Reset empties the window and moves every cursor to the end */
    _SSFFSRUTFillHead(&vol, 0);
    _SSFFSRUTAppendRec(&vol, 30u, true);
    _SSFFSRUTAppendRec(&vol, 40u, true);
    SSF_ASSERT(vol.windowCount == 2u);
    end = vol.endOffset;
    SSF_ASSERT(SSFFSRReset(&vol, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT((vol.startOffset == end) && (vol.endOffset == end));
    SSF_ASSERT((vol.windowCount == 1u) && (vol.streamStart == end) && vol.isSpareBlank);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) SSF_ASSERT(vol.serviceCursor[c] == end);
    for (c = 0; c < SSF_FSR_MAX_CONSUMERS; c++) SSF_ASSERT(SSFFSRServiceTell(&vol, c) == end);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 0);

    /* Again: UNCHANGED; then Append continues the stream after the Reset */
    SSF_ASSERT(SSFFSRReset(&vol, NULL));
    _SSFFSRUTAppendRec(&vol, 50u, true);
    SSF_ASSERT(vol.startOffset == end);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 1u);
    SSFFSRUnmount(&vol);

    /* Records present but every cursor already at the end: Reset still empties the stream */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, 0, 0);
    for (j = 0; j < SSF_FSR_CURSOR_SLOTS; j++)
    { hdr.cursor[j] = SSF_FSR_RECORD_SIZE(10u, SSF_FSR_REC_CRC_SIZE); }
    _SSFFSRUTProgramHeader(0, &hdr);
    _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 10u, 0x77u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.startOffset < vol.endOffset);
    SSF_ASSERT(SSFFSRReset(&vol, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (vol.startOffset == vol.endOffset));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* Empty stream with a cursor behind the end (any slot): Reset writes */
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        _SSFFSRUTSimInit();
        _SSFFSRUTMakeHeader(&hdr, 2, 9, 500u, 500u);
        for (j = 0; j < SSF_FSR_CURSOR_SLOTS; j++) hdr.cursor[j] = (j == c) ? 0 : 500u;
        _SSFFSRUTProgramHeader(2, &hdr);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(SSFFSRReset(&vol, &outcome));
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (vol.head == 3u));
        SSF_ASSERT(vol.serviceCursor[c] == 500u);
        _SSFFSRUTCheckSameAsMount(&vol);
        SSFFSRUnmount(&vol);
    }

    /* Failures: erase or header program leave the stream as it was; erase-ahead does not */
    /* fail the Reset                                                                     */
    for (c = 0; c < 3u; c++)
    {
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, 30u, true);
        memcpy(&before, &vol, sizeof(vol));
        SSFFSSimFailAt(&_ssfFSRUTSim, c);
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRReset(&vol, &outcome) == (c == 2u));
        if (c < 2u)
        {
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
            SSF_ASSERT(memcmp(&vol, &before, sizeof(vol)) == 0);
        }
        else SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (vol.isSpareBlank == false));
        _SSFFSRUTCheckSameAsMount(&vol);
        SSF_ASSERT(SSFFSRReset(&vol, &outcome));
        SSF_ASSERT(vol.startOffset == vol.endOffset);
        _SSFFSRUTCheckSameAsMount(&vol);
        SSFFSRUnmount(&vol);
    }
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSRFormat().                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatDBC(void)
{
    SSFFSROutcome_t outcome;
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

    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_MIN_SECTORS - 1u, NULL, 0, &outcome));
#if SSF_FSR_SECTOR_SIZE > 65536ul
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, 65535u, NULL, 0, &outcome));
#endif /* SSF_FSR_SECTOR_SIZE */
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, SSF_FSR_KEY_SIZE,
                                 &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE - 1u, &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE, &outcome));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSRMount() and SSFFSRUnmount().                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountDBC(void)
{
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;

    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT_TEST(SSFFSRMount(NULL, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_MIN_SECTORS - 1u, NULL, 0,
                                &outcome));
#if SSF_FSR_SECTOR_SIZE > 65536ul
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, 65535u, NULL, 0, &outcome));
#endif /* SSF_FSR_SECTOR_SIZE */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, SSF_FSR_KEY_SIZE,
                                &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, 0,
                                &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                SSF_FSR_KEY_SIZE, &outcome));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    SSF_ASSERT_TEST(SSFFSRUnmount(NULL));
    SSF_ASSERT_TEST(SSFFSRUnmount(&vol));

    /* The simulator instance must exist, match the geometry and hold the volume */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, NULL, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS + 1u, NULL, 0,
                                &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Keyed Mount arrives with encryption (SS-M07) */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                SSF_FSR_KEY_SIZE, &outcome));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* Mount with and without the optional outcome, then unmount; no double mount */
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSFFSRUnmount(&vol);
    SSF_ASSERT_TEST(SSFFSRUnmount(&vol));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    SSFFSRUnmount(&vol);

    /* A volume of another sector count than the one formatted: MISMATCH */
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_MIN_SECTORS, NULL, 0, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_MIN_SECTORS, NULL, 0, NULL) == false);
    _SSFFSRUTSimDeInit();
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
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT(SSFFSRMount(&other, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));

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
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, &stale, buf, sizeof(buf), &len, &outcome));

    /* Service: consumer in range, offset not beyond the end */
    SSF_ASSERT_TEST(SSFFSRService(&vol, SSF_FSR_MAX_CONSUMERS, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRService(&vol, 0, 1, &outcome));
    SSF_ASSERT_TEST(SSFFSRServiceTell(&vol, SSF_FSR_MAX_CONSUMERS));

    SSFFSRUnmount(&other);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the record log interface.                                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnitTest(void)
{
    _SSFFSRUTHeaderCodec();
    _SSFFSRUTRecHdrCodec();
    _SSFFSRUTFormat();
    _SSFFSRUTFormatCut();
    _SSFFSRUTMount();
    _SSFFSRUTMountTorn();
    _SSFFSRUTMountService();
    _SSFFSRUTAppend();
    _SSFFSRUTAppendFail();
    _SSFFSRUTReset();
    _SSFFSRUTFormatDBC();
    _SSFFSRUTMountDBC();
    _SSFFSRUTRecordDBC();
}
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
