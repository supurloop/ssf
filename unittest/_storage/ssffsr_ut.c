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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssffsr.h"
#include "ssffssim.h"
#include "ssfcrc32.h"
#if SSF_FSR_ENABLE_ENCRYPTION == 1
#include "ssfaesctr.h"
#include "ssfaescmac.h"
#include "ssfhkdf.h"
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

#if SSF_CONFIG_FSR_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Outcome contract (C01): every call with an outcome is checked against its doc Returns row     */
/* --------------------------------------------------------------------------------------------- */
#define FSC_WRAP_FSR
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
#define SSF_FSR_UT_SECTORS (4u)

/* A record of len bytes, or the maximum when that is smaller (S39) */
#define SSF_FSR_UT_LEN(len) (((len) < SSF_FSR_MAX_RECORD) ? (len) : SSF_FSR_MAX_RECORD)
/* Programs that hold a record header: more than one with a work buffer under 8 bytes (A6-08) */
#define SSF_FSR_UT_HDR_PROGRAMS \
    ((SSF_FSR_REC_HDR_SIZE + SSF_FSR_WORK_BUF_SIZE - 1u) / SSF_FSR_WORK_BUF_SIZE)

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FSR_ENABLE_STORAGE_SIM == 0
#error The ssffsr unit test runs on the simulator (SSF_FSR_ENABLE_STORAGE_SIM 1).
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */

static const uint8_t _ssfFSRUTKey[SSF_FSR_KEY_SIZE] = { 0x01u };
static const uint8_t _ssfFSRUTSalt[SSF_FSR_SALT_SIZE] = { 0x5au, 0x17u };
static uint8_t _ssfFSRUTSeed[SSF_FSR_SEED_SIZE];   /* Changed before each keyed Mount */
static uint32_t _ssfFSRUTSeedCount;    /* Seeds so far; reset where images must repeat */
static SSFFSSim_t _ssfFSRUTSim;
static uint32_t _ssfFSRUTEraseCounts[SSF_FSR_UT_SECTORS];
static const uint8_t *_ssfFSRUTKeyOpt;  /* Key the volume helpers format and mount with, or NULL */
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
    for (c = 0; c < SSF_FSR_SALT_SIZE; c++) hdr.salt[c] = (uint8_t)(0xc0u + c);
    hdr.nonce = 0xfedcba9876543210ull;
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
    for (c = 0; c < SSF_FSR_SALT_SIZE; c++) hdr.salt[c] = (uint8_t)(0x51u + c);
    hdr.nonce = 0x6162636465666768ull;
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
    for (c = 0; c < SSF_FSR_SALT_SIZE; c++) exp[76u + c] = (uint8_t)(0x51u + c);
    for (i = 0; i < 8u; i++) exp[92u + i] = (uint8_t)(0x68u - i);   /* Nonce (audit R01) */
    /* The CRC covers the bytes before it, then the tag (FSR-7) */
    SSF_PUTU32LE(&exp[100], SSFCRC32(&exp[104], 16u, SSFCRC32(exp, 100u, SSF_CRC32_INITIAL)));
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(memcmp(buf, exp, sizeof(exp)) == 0);
    for (i = SSF_FSR_HEADER_SIZE; i < sizeof(buf); i++) SSF_ASSERT(buf[i] == 0);

    /* Every single-bit flip of the encoded header, its tag included, fails decode */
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
#if SSF_FSR_MAX_RECORD < 0x0201u
    rec.length = 0x0001u;
#endif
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

    /* CRC-correct but invalid fields are rejected; a length over the maximum is not (F6-01) */
    SSF_ASSERT(_SSFFSRUTRawRecHdr(1, SSF_FSR_REC_TYPE_DATA, 0));
    SSF_ASSERT(_SSFFSRUTRawRecHdr(0, SSF_FSR_REC_TYPE_DATA, 0) == false);
#if SSF_FSR_MAX_RECORD < 65535ul   /* At 65535 there is no longer one */
    SSF_ASSERT(_SSFFSRUTRawRecHdr(SSF_FSR_MAX_RECORD + 1u, SSF_FSR_REC_TYPE_DATA, 0));
#endif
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
static uint32_t _ssfFSRUTBusy;         /* Erase busy polls of every simulator init (FS-V05) */

/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSimInit(void)
{
    static uint32_t inits;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];

    if (_ssfFSRUTSimUp)
    {
        /* An erase still running finishes first, as the device would on its own */
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        SSF_ASSERT(_ssfFSRUTSim.counters.unreadableDropped == 0);
        SSFFSSimDeInit(&_ssfFSRUTSim);
    }
    memset(_ssfFSRUTEraseCounts, 0, sizeof(_ssfFSRUTEraseCounts));
    SSFFSSimInit(&_ssfFSRUTSim, _ssfFSRUTMem, sizeof(_ssfFSRUTMem), SSF_FSR_UT_SECTORS,
                 SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, _ssfFSRUTEraseCounts);
    SSFFSSimSetEraseBusy(&_ssfFSRUTSim, _ssfFSRUTBusy);
    /* A seed of its own for each device, the same every run: cuts land at different places */
    memset(seed, 0, sizeof(seed));
    SSF_PUTU32LE(seed, inits);
    inits++;
    SSFFSSimSetSeed(&_ssfFSRUTSim, seed, sizeof(seed));
    _ssfFSRUTSimUp = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Shuts the unit test simulator down.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSimDeInit(void)
{
    if (_ssfFSRUTSimUp)
    {
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        /* No cut was weaker than asked: each marked every unreadable unit it drew (C1-02) */
        SSF_ASSERT(_ssfFSRUTSim.counters.unreadableDropped == 0);
        SSFFSSimDeInit(&_ssfFSRUTSim);
    }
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
/* Programs _ssfFSRUTSnap over the whole erased simulator, a sector at a time.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTProgramSnap(void)
{
    uint32_t at;

    for (at = 0; at < sizeof(_ssfFSRUTSnap); at += SSF_FSR_SECTOR_SIZE)
    {
        SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, at, &_ssfFSRUTSnap[at], SSF_FSR_SECTOR_SIZE));
    }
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
    static uint8_t rec[SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN,
                                           SSF_FSR_REC_CRC_SIZE)];   /* Service too */
    SSFFSRRecHdr_t hdr;
    uint32_t size;
    uint32_t crc;

    if (type == SSF_FSR_REC_TYPE_DATA) len = (uint16_t)SSF_FSR_UT_LEN(len);   /* S39 */
    size = SSF_FSR_RECORD_SIZE((uint32_t)len, SSF_FSR_REC_CRC_SIZE);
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

    len = (uint16_t)SSF_FSR_UT_LEN(len);   /* Callers use the returned position (S39) */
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
    SSFFSRVol_t vol;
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
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    _SSFFSRUTCheckFormatted(0, 1, 0);
    SSF_ASSERT(_SSFFSRUTIsBlank(&_ssfFSRUTMem[2u * ss], 2u * ss));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 2u) && (counters.programs == 1u));

    /* Formatting again moves on one sector and raises the sequence */
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    _SSFFSRUTCheckFormatted(1, 2, ss);

    /* Over an old volume: the head is the old spare, beyond every old record; the old sectors */
    /* other than the new spare are left as they were                                          */
    _SSFFSRUTOldVolume();
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(3, 8, 6000u + ss);
    SSF_ASSERT(memcmp(&_ssfFSRUTMem[ss], &_ssfFSRUTSnap[ss], 2u * ss) == 0);

    /* One failed read of each sector's header is no flash that does not answer (LR14) */
    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    {
        SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim, i * SSF_FSR_SECTOR_SIZE, 0,
                                        SSF_FS_SIM_READ_FAULT_FAIL, 0));
    }
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(0, 9, 6000u + (2u * ss));

    /* The old head in the last sector wraps the new head to sector 0 */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 9, 100u);
    _SSFFSRUTPutHeader(3, 10, 50u);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(0, 11, 100u + ss);

    /* Foreign data decodes as no header: as a blank device */
    _SSFFSRUTSimInit();
    for (i = 0; i < sizeof(_ssfFSRUTSnap); i++) _ssfFSRUTSnap[i] = (uint8_t)((i * 7u) + (i >> 9));
    _SSFFSRUTProgramSnap();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(0, 1, 0);

    /* Version-1 headers of another geometry still raise the sequence and the start offset */
    _SSFFSRUTSimInit();
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FSR_FORMAT_VERSION;
    hdr.programUnit = 4u;
    hdr.sectorSize = (uint32_t)(3u * ss);
    hdr.sectorCount = 9u;
    hdr.sequence = 20u;
    hdr.sectorStart = 1000u;
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, (uint32_t)(2u * ss), buf, sizeof(buf)));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(3, 21, 1000u + (3u * ss));

    /* Other format versions are not trusted */
    _SSFFSRUTSimInit();
    hdr.version = SSF_FSR_FORMAT_VERSION + 1u;
    _SSFFSRHeaderEncodeForTest(&hdr, buf, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, (uint32_t)(2u * ss), buf, sizeof(buf)));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(0, 1, 0);

    /* The highest start that can still rise (exhausted counters: _SSFFSRUTFormatRestart) */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 3, 0xffffffffffffffffull - (2u * (uint64_t)ss));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(2, 4, 0xffffffffffffffffull - ss);
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSFFSRUnmount(&vol);

    /* A header that does not decode is treated as no header, but the sequence it may hold is */
    /* skipped (S37): sector 1 did use 5                                                       */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 4, 0);
    _SSFFSRUTPutHeader(1, 5, 200u);
    SSFFSSimFlipBit(&_ssfFSRUTSim, (uint32_t)ss + 40u, 2u);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(1, 6, ss);

    /* One that never reads back (ECC after a cut) counts as one that does not decode; one */
    /* that fails once is read again (audit R01; audit 3 R03, HD02)                         */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 4, 0);
    _SSFFSRUTPutHeader(1, 5, 200u);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)ss));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(1, 6, ss);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 4, 0);
    _SSFFSRUTPutHeader(1, 5, 200u);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)ss, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    _SSFFSRUTCheckFormatted(2, 6, ss + 200u);

    /* Device failure at each erase/program op: sector 3 is tried again, so a power cut then   */
    /* leaves the old volume whole; a spare that failed to erase is left to the first open. If */
    /* sector 3 never erases (k 3), it is passed over (F7-03)                                   */
    for (k = 0; k < 4u; k++)
    {
        for (i = 0; (k < 2u) && (i < 2u); i++)
        {
            _SSFFSRUTOldVolume();
            memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
            SSFFSSimFailAt(&_ssfFSRUTSim, k);
            SSFFSSimCutAt(&_ssfFSRUTSim, k + 1u + i, SSF_FS_SIM_CUT_CLEAN);
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL) ==
                       false);
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSF_ASSERT(memcmp(_ssfFSRUTMem, _ssfFSRUTSnap, 3u * ss) == 0);
        }
        _SSFFSRUTOldVolume();
        if (k < 3u) SSFFSSimFailAt(&_ssfFSRUTSim, k);
        else SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, (uint32_t)(3u * ss)));
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
        if (k == 3u) _SSFFSRUTCheckFormatted(0, 9, 6000u + ss);
        else if (k < 2u) _SSFFSRUTCheckFormatted(3, 8, 6000u + ss);
        else SSF_ASSERT(_SSFFSRUTGetHeader(3, &hdr) && (hdr.sequence == 8u));
        memset(&vol, 0, sizeof(vol));
        SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
        SSF_ASSERT((vol.head == ((k == 3u) ? 0u : 3u)) && (vol.startOffset == vol.endOffset));
        SSFFSRUnmount(&vol);
    }
    /* Only the old head would erase: DEVICE, and it still holds the old volume */
    _SSFFSRUTOldVolume();
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    { if (i != 2u) SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, (uint32_t)(i * ss))); }
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
    SSF_ASSERT(memcmp(_ssfFSRUTMem, _ssfFSRUTSnap, sizeof(_ssfFSRUTSnap)) == 0);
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
    uint8_t raw[SSF_FSR_HEADER_SIZE];
    bool isNew;
    bool isTorn;
    const size_t ss = SSF_FSR_SECTOR_SIZE;

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < 3u; k++)
        {
            _SSFFSRUTOldVolume();
            memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
            SSFFSSimCutAt(&_ssfFSRUTSim, k, kind);
            outcome = SSF_FSR_OUTCOME_MAX;
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome) ==
                       false);
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
            SSFFSSimPowerOn(&_ssfFSRUTSim);

            /* Until the new head header exists, every old sector is unchanged */
            isNew = _SSFFSRUTGetHeader(3, &hdr) && (hdr.sequence == 8u);
            /* A torn header program or erase after the newest header: written, no header */
            isTorn = (_SSFFSRUTGetHeader(isNew ? 0 : 3u, &hdr) == false) &&
                     (_SSFFSRUTIsBlank(&_ssfFSRUTMem[(isNew ? 0 : 3u) * ss],
                                       SSF_FSR_HEADER_SIZE) == false);
            /* So does one that a cut erase left with a unit that does not read */
            if (SSFFSSimRead(&_ssfFSRUTSim, (uint32_t)((isNew ? 0 : 3u) * ss), raw,
                             sizeof(raw)) == false) isTorn = true;
            /* A header program cut in its padding leaves a whole header */
            SSF_ASSERT((isNew == (k >= 2u)) ||
                       ((k == 1u) && ((kind == SSF_FS_SIM_CUT_PREFIX) ||
                                      (kind == SSF_FS_SIM_CUT_NEARLY_DONE))));
            if (isNew) SSF_ASSERT(memcmp(&_ssfFSRUTMem[ss], &_ssfFSRUTSnap[ss], 2u * ss) == 0);
            else SSF_ASSERT(memcmp(_ssfFSRUTMem, _ssfFSRUTSnap, 3u * ss) == 0);

            /* Format after the cut completes, one sector further on if the new head was written */
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
            /* The sequence that sector may have used is skipped (S37) */
            if (isNew) _SSFFSRUTCheckFormatted(0, isTorn ? 10u : 9u, 6000u + (2u * ss));
            else _SSFFSRUTCheckFormatted(3, isTorn ? 9u : 8u, 6000u + ss);
        }
    }
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Builds an old volume (_SSFFSRUTOldVolume) whose counters cannot rise. how: 0 sequence         */
/* 0xFFFFFFFF; 1, 2 a start past the sum's range / one Mount would refuse (audit R06); 3 sequence */
/* 0xFFFFFFFE with the next sector's header decayed (S37 skips the last sequence).               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTExhausted(uint32_t how)
{
    const uint64_t ss = SSF_FSR_SECTOR_SIZE;

    _SSFFSRUTOldVolume();
    if (how == 0) _SSFFSRUTPutHeader(3, 0xfffffffful, 0);
    else if (how == 1) _SSFFSRUTPutHeader(3, 8, 0xffffffffffffffffull - ss + 1u);
    else if (how == 2) _SSFFSRUTPutHeader(3, 8, 0xffffffffffffffffull - (2u * ss) + 1u);
    else
    {
        _SSFFSRUTPutHeader(3, 0xfffffffeul, 0);
        SSFFSSimFlipBit(&_ssfFSRUTSim, 40u, 2u);   /* Sector 0, after the head */
    }
}

static bool _SSFFSRUTMountKeyed(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOpt);

/* --------------------------------------------------------------------------------------------- */
/* Asserts the volume was restarted: head 0 with sequence 1 at offset 0, every other sector      */
/* erased; Mount takes it empty.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckRestarted(void)
{
    SSFFSRVol_t vol;
    size_t i;

    if (_ssfFSRUTKeyOpt == NULL) _SSFFSRUTCheckFormatted(0, 1, 0);
    for (i = 1; i < SSF_FSR_UT_SECTORS; i++)
    {
        SSF_ASSERT(_SSFFSRUTIsBlank(&_ssfFSRUTMem[i * SSF_FSR_SECTOR_SIZE],
                                    SSF_FSR_SECTOR_SIZE));
    }
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT((vol.head == 0) && (vol.headSequence == 1u));
    SSF_ASSERT((vol.startOffset == 0) && (vol.endOffset == 0));
    SSFFSRUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts no exhausted header is left and Mount takes the volume, empty.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckEmpty(void)
{
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    uint16_t i;

    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    {
        if (_SSFFSRUTGetHeader(i, &hdr)) SSF_ASSERT(hdr.sequence != 0xfffffffful);
    }
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(vol.startOffset == vol.endOffset);
    SSFFSRUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Format on a volume whose sequence or start offset cannot rise (audit R07, FD05):   */
/* it erases every sector and restarts at sequence 1, offset 0, unless a keyed Format's salt is  */
/* on flash (the same keys would reuse counter blocks): MISMATCH with no flash activity.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatRestart(void)
{
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSSimCut_t kind;
    uint32_t how;
    uint32_t k;
    bool isOk;

    for (how = 0; how < 4u; how++)
    {
        _SSFFSRUTExhausted(how);
        SSFFSSimResetCounters(&_ssfFSRUTSim);
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
        SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
        SSF_ASSERT(counters.erases == SSF_FSR_UT_SECTORS);
        _SSFFSRUTCheckRestarted();

        /* A header that never reads back, as a cut may leave it, does not stop the restart */
        /* (FS-39)                                                                          */
        _SSFFSRUTExhausted(how);
        SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)SSF_FSR_SECTOR_SIZE));
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
        _SSFFSRUTCheckRestarted();
    }

    /* A power cut anywhere in the restart: Format again leaves an empty volume */
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k <= SSF_FSR_UT_SECTORS; k++)
        {
            _SSFFSRUTExhausted(0);
            SSFFSSimCutAt(&_ssfFSRUTSim, k, kind);
            isOk = SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome);
            SSF_ASSERT((isOk == false) && (outcome == SSF_FSR_OUTCOME_DEVICE));
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
            _SSFFSRUTCheckEmpty();
        }
    }

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    {
        SSFFSRHeader_t hdr;
        uint8_t other[SSF_FSR_SALT_SIZE];
        uint8_t fresh[SSF_FSR_SALT_SIZE];
        const uint64_t ss = SSF_FSR_SECTOR_SIZE;

        /* Encrypted headers on flash with the app's salt, one exhausted, one not */
        memset(other, 0x3cu, sizeof(other));
        memset(fresh, 0x77u, sizeof(fresh));
        for (k = 0; k < 2u; k++)
        {
            _SSFFSRUTSimInit();
            _SSFFSRUTMakeHeader(&hdr, 0, 6, 0, 0);
            hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
            memcpy(hdr.salt, (k == 0) ? _ssfFSRUTSalt : other, SSF_FSR_SALT_SIZE);
            _SSFFSRUTProgramHeader(0, &hdr);
            _SSFFSRUTMakeHeader(&hdr, 1, 0xfffffffful, ss, ss);
            hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
            memcpy(hdr.salt, (k == 0) ? other : _ssfFSRUTSalt, SSF_FSR_SALT_SIZE);
            _SSFFSRUTProgramHeader(1, &hdr);
            SSFFSSimResetCounters(&_ssfFSRUTSim);
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                    SSF_FSR_KEY_SIZE, _ssfFSRUTSalt, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
            SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
            SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));

            /* With another header unreadable the salt is still refused (FS-39) */
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, 2u * (uint32_t)ss));
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                    SSF_FSR_KEY_SIZE, _ssfFSRUTSalt, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
        }

        /* A new salt: new keys, so the volume restarts encrypted, the bad header no obstacle */
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, SSF_FSR_KEY_SIZE,
                                fresh, &outcome));
        SSF_ASSERT(_SSFFSRUTGetHeader(0, &hdr) && (hdr.flags == SSF_FSR_HEADER_FLAG_ENCRYPTED));
        SSF_ASSERT(memcmp(hdr.salt, fresh, SSF_FSR_SALT_SIZE) == 0);
        _ssfFSRUTKeyOpt = _ssfFSRUTKey;
        _SSFFSRUTCheckRestarted();
        _ssfFSRUTKeyOpt = NULL;

        /* A plain Format has no keys: it restarts over encrypted headers */
        _SSFFSRUTSimInit();
        _SSFFSRUTMakeHeader(&hdr, 1, 4, 0, 0);
        hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
        memcpy(hdr.salt, _ssfFSRUTSalt, SSF_FSR_SALT_SIZE);
        _SSFFSRUTProgramHeader(1, &hdr);
        _SSFFSRUTMakeHeader(&hdr, 2, 0xfffffffful, ss, ss);
        hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
        memcpy(hdr.salt, _ssfFSRUTSalt, SSF_FSR_SALT_SIZE);
        _SSFFSRUTProgramHeader(2, &hdr);
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
        _SSFFSRUTCheckRestarted();
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Changes the Mount seed (a counter in its first bytes): each keyed Mount gets a new one.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTNextSeed(void)
{
    _ssfFSRUTSeedCount++;
    SSF_PUTU32LE(_ssfFSRUTSeed, _ssfFSRUTSeedCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every byte of vol but its mount count is zero.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTIsVolZero(const SSFFSRVol_t *vol)
{
    const uint8_t *p = (const uint8_t *)vol;
    size_t j;

    for (j = 0; j < sizeof(SSFFSRVol_t); j++)
    {
        if ((j >= offsetof(SSFFSRVol_t, mountId)) &&
            (j < (offsetof(SSFFSRVol_t, mountId) + sizeof(vol->mountId)))) continue;
        if (p[j] != 0) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts vol on the unit test simulator with the helpers' key; returns Mount's result.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTMountKeyed(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOpt)
{
    bool isMounted;

    /* Mount requires an unmounted volume: a stack volume may hold a mounted one's bytes */
    memset(vol, 0, sizeof(SSFFSRVol_t));

    /* A fresh seed per keyed Mount, as from a hardware RNG at each boot */
    if (_ssfFSRUTKeyOpt != NULL) _SSFFSRUTNextSeed();
    isMounted = SSFFSRMount(vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                            (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                            (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSeed, outcomeOpt);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* The seed itself is not kept in the nonce generator (LS08) */
    if (isMounted && (_ssfFSRUTKeyOpt != NULL))
    {
        SSF_ASSERT(memcmp(vol->prng.entropy, _ssfFSRUTSeed,
                          SSF_MIN(sizeof(vol->prng.entropy), sizeof(_ssfFSRUTSeed))) != 0);
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    return isMounted;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the record check size of the volumes the helpers make.                                */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTCheckSize(void)
{
    return (_ssfFSRUTKeyOpt == NULL) ? SSF_FSR_REC_CRC_SIZE : SSF_FSR_ENC_CHECK_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the size of the first programs of a record of len bytes: those that hold its header,  */
/* as _SSFFSRFirstProgram() counts them (A6-08).                                                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTFirstProgram(size_t len)
{
    if ((_ssfFSRUTKeyOpt == NULL) && (SSF_FSR_PROGRAM_UNIT <= SSF_FSR_REC_HDR_SIZE) &&
        (len >= SSF_FSR_PROGRAM_UNIT)) return SSF_FSR_REC_HDR_SIZE;
    return ((SSF_FSR_REC_HDR_SIZE + SSF_FSR_WORK_BUF_SIZE - 1u) / SSF_FSR_WORK_BUF_SIZE) *
           SSF_FSR_WORK_BUF_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a last record of len bytes with a bad check, all of it programmed, leaves the */
/* head open: it is longer than its first program, so its header landed whole (F9-03).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTIsTornOpen(size_t len)
{
    return SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize()) > _SSFFSRUTFirstProgram(len);
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts vol (with the helpers' key) and asserts the outcome and that nothing was written.      */
/* Returns true if mounted.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTMountAs(SSFFSRVol_t *vol, SSFFSROutcome_t expect)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    SSFFSSimCounters_t counters;
    bool isMounted;

    memset(vol, 0, sizeof(SSFFSRVol_t));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    isMounted = _SSFFSRUTMountKeyed(vol, &outcome);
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
    _SSFFSRUTProgramSnap();
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_NOT_FORMATTED);

    /* Format then Mount: empty at Format's start; head room plus two more sectors are free */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    _SSFFSRUTCheckMount(0, 0, 3u * ra);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    _SSFFSRUTCheckMount(ss, ss, 3u * ra);

    /* Records in the head: the end follows the last one */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 1, 0x11u);
    pos = _SSFFSRUTPutDataRec(0, pos, 100u, 0x22u);
    pos = _SSFFSRUTPutDataRec(0, pos,
                              (uint16_t)SSF_MIN(SSF_FSR_MAX_RECORD, (ss - pos) -
                                                (SSF_FSR_REC_HDR_SIZE + SSF_FSR_REC_CRC_SIZE)),
                              0x33u);   /* The largest that fits (small sectors, S39) */
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, (ss - pos) + (2u * ra));

    /* A head filled with records: not torn, the remainder is free */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    pos = SSF_FSR_RECORD_AREA;
    while ((ss - pos) >= SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE))
    { pos = _SSFFSRUTPutDataRec(0, pos, SSF_FSR_MAX_RECORD, (uint8_t)pos); }
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, (ss - pos) + (2u * ra));

    /* A full window: three sectors back from the head, the fourth (stale, older) is not in it */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(3, 4, 0);
    _SSFFSRUTPutHeader(0, 5, 1000u);
    _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 5, 0x44u);
    _SSFFSRUTPutHeader(1, 6, 1000u + ra);
    _SSFFSRUTPutHeader(2, 7, 1000u + (2u * ra));
    pos = _SSFFSRUTPutDataRec(2, SSF_FSR_RECORD_AREA, 7, 0x55u);
    _SSFFSRUTCheckMount(1000u, 1000u + (2u * ra) + (pos - SSF_FSR_RECORD_AREA), ss - pos);

    /* The window wraps: head 0, then 3 and 2 */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(2, 10, 0);
    _SSFFSRUTPutHeader(3, 11, ra);
    _SSFFSRUTPutHeader(0, 12, 2u * ra);
    _SSFFSRUTCheckMount(0, 2u * ra, ra);

    /* Two sectors in the window: one more can open before a roll-over */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(1, 2, 0);
    _SSFFSRUTPutHeader(2, 3, ra / 2u);   /* A short sector: within its record area (R05) */
    _SSFFSRUTCheckMount(0, ra / 2u, 2u * ra);

    /* Sectors before the stream start (Format or Reset) are not in the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 6, ra);
    _SSFFSRUTMakeHeader(&hdr, 2, 7, 2u * ra, ra);
    _SSFFSRUTProgramHeader(2, &hdr);
    _SSFFSRUTCheckMount(ra, 2u * ra, 2u * ra);

    /* A sequence that does not continue the ring stops the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 5, ra);
    _SSFFSRUTPutHeader(2, 7, 2u * ra);
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);

    /* A start offset beyond the next sector's stops the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 6, (2u * ra) + 1u);
    _SSFFSRUTPutHeader(2, 7, 2u * ra);
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);

    /* An empty sector (closed before its first record) has its successor's start: kept */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 6, ra);
    _SSFFSRUTPutHeader(2, 7, ra);
    _SSFFSRUTCheckMount(0, ra, ra);

    /* Another geometry, index or encryption flag stops the window */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTMakeHeader(&hdr, 0, 6, ra, 0);   /* Index 0 stored in sector 1 */
    _SSFFSRUTProgramHeader(1, &hdr);
    _SSFFSRUTPutHeader(2, 7, 2u * ra);
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTMakeHeader(&hdr, 1, 6, ra, 0);
    hdr.programUnit = (SSF_FSR_PROGRAM_UNIT == 1u) ? 2u : 1u;
    _SSFFSRUTProgramHeader(1, &hdr);
    _SSFFSRUTPutHeader(2, 7, 2u * ra);
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTMakeHeader(&hdr, 1, 6, ra, 0);
    hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
    _SSFFSRUTProgramHeader(1, &hdr);
    _SSFFSRUTPutHeader(2, 7, 2u * ra);
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);

    /* A sector with no readable header stops the window (S30 b) */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(2, 7, 2u * ra);
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);
    _SSFFSRUTPutHeader(1, 6, ra);
    _SSFFSRUTCheckMount(0, 2u * ra, ra);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ss + 40u, 2u);                /* Decayed: does not decode */
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);

    /* A header that never reads back stops the window as decay does; one that fails once */
    /* is read again (audit R01; audit 3 R03, HD02)                                        */
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, ss));
    _SSFFSRUTCheckMount(2u * ra, 2u * ra, 3u * ra);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 5, 0);
    _SSFFSRUTPutHeader(1, 6, ra);
    _SSFFSRUTPutHeader(2, 7, 2u * ra);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, ss, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    _SSFFSRUTCheckMount(0, 2u * ra, ra);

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
        else if (i == 5) hdr.flags = 0x04u;   /* Bits 0 (encrypted) and 1 (skip, S37) are used */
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
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTIsVolZero(&vol) && (vol.mountId == 1u));
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that a FROM_LAST reader starts at offset and reads a record of len bytes, then END.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRead(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSROutcome_t expect,
                          size_t expectLen);
static void _SSFFSRUTCheckLast(SSFFSRVol_t *vol, uint64_t offset, size_t len)
{
    SSFFSRReader_t reader;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == offset);
    _SSFFSRUTRead(vol, &reader, SSF_FSR_OUTCOME_OK, len);
    _SSFFSRUTRead(vol, &reader, SSF_FSR_OUTCOME_END, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Mount's head walk: torn tails end the head (S28, S29, S06 amended).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountTorn(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    uint8_t junk[SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE)];
    static uint8_t payload[SSF_FSR_MAX_RECORD];
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    uint32_t p1;
    uint32_t p2;
    uint32_t pos;
    uint32_t kind;
    uint32_t lastPos;
    uint32_t lastLen;
    bool isOpen;

    for (kind = 0; kind < 7u; kind++)
    {
        isOpen = false;
        /* Two good records, then the damage */
        _SSFFSRUTSimInit();
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
        p1 = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 10u, 0x61u);
        p2 = _SSFFSRUTPutDataRec(0, p1, 20u, 0x62u);
        pos = p2;
        lastPos = p1;                  /* The newest good data record: the second, else first */
        lastLen = SSF_FSR_UT_LEN(20u);
        if (kind == 0)
        {
            /* Undecodable record header */
            memset(junk, 0x5a, sizeof(junk));
            SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, p2, junk, sizeof(junk)));
        }
        else if (kind == 1)
        {
            /* Bad check on the last record (a cut after its header's program): the end is after */
            /* it, unless it is so short that its header can be torn too (F9-03)                  */
            isOpen = _SSFFSRUTIsTornOpen(SSF_FSR_UT_LEN(3u));
            p2 = _SSFFSRUTPutRecord(0, p2, SSF_FSR_REC_TYPE_DATA, 0, payload, 3, true, false);
            if (isOpen) pos = p2;
        }
        else if (kind == 2)
        {
            /* Only the last record's header was programmed (impossible where the whole */
            /* record fits the header's program unit, S39)                              */
            if (SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(30u), SSF_FSR_REC_CRC_SIZE) <=
                SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE)) continue;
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
            lastPos = SSF_FSR_RECORD_AREA;
            lastLen = SSF_FSR_UT_LEN(10u);
        }
        else if (kind == 5)
        {
            /* Unreadable last record: its check cannot be verified. The end is before it too */
            /* where the unreadable unit also holds its header                               */
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, p1 + SSF_FSR_REC_HDR_SIZE));
            isOpen = (SSF_FSR_PROGRAM_UNIT <= SSF_FSR_REC_HDR_SIZE) &&
                     _SSFFSRUTIsTornOpen(SSF_FSR_UT_LEN(20u));
            pos = isOpen ? p2 : p1;
            lastPos = SSF_FSR_RECORD_AREA;
            lastLen = SSF_FSR_UT_LEN(10u);
        }
        else
        {
            /* A record header that runs past the sector end */
            pos = p2;
            while ((ss - pos) >= SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE))
            {
                lastPos = pos;
                lastLen = SSF_FSR_MAX_RECORD;
                pos = _SSFFSRUTPutDataRec(0, pos, SSF_FSR_MAX_RECORD, 0x63u);
            }

            /* Not possible where maximum records fill the sector exactly (S39) */
            if ((ss - pos) < SSF_FSR_REC_HDR_SIZE) continue;
            _SSFFSRUTPutRecord(0, pos, SSF_FSR_REC_TYPE_DATA, 0, payload, SSF_FSR_MAX_RECORD,
                               false, true);
        }
        _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA,
                            (isOpen ? (ss - pos) : 0u) + (2u * ra));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadClosed == (isOpen == false));
        /* fsr_from_last L03: the newest good record; a torn one the head goes on after, once */
        if (isOpen)
        {
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
            SSF_ASSERT(SSFFSRTell(&reader) == (lastPos - SSF_FSR_RECORD_AREA));
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, payload, sizeof(payload), &len, &outcome));
            SSF_ASSERT(len == lastLen);
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, payload, sizeof(payload), &len,
                                        &outcome) == false);
            if (outcome == SSF_FSR_OUTCOME_DEVICE)   /* Kind 5: its unit fails reads */
            {
                SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, payload, sizeof(payload), &len,
                                            &outcome) == false);
            }
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_CORRUPT);
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, payload, sizeof(payload), &len,
                                        &outcome) == false);
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
            memset(payload, 0, sizeof(payload));
        }
        else _SSFFSRUTCheckLast(&vol, lastPos - SSF_FSR_RECORD_AREA, lastLen);
        SSFFSRUnmount(&vol);
    }

    /* A record running past the end of the last sector is torn, not read beyond the device */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(3, 1, 0);
    pos = SSF_FSR_RECORD_AREA;
    while ((ss - pos) >= SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE))
    { pos = _SSFFSRUTPutDataRec(3, pos, SSF_FSR_MAX_RECORD, 0x65u); }
    if ((ss - pos) >= SSF_FSR_REC_HDR_SIZE)   /* Else maximum records fill it exactly (S39) */
    {
        _SSFFSRUTPutRecord(3, pos, SSF_FSR_REC_TYPE_DATA, 0, payload, SSF_FSR_MAX_RECORD, false,
                           true);
        _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA, 2u * ra);
    }

    /* A bad check before the last record is not a torn tail (readers report it, SS-M05) */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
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
/* Unit tests a record header with a good CRC and a length that does not fit its sector, after a */
/* good record in the volume's last sector (A6-03): Mount checks the good record with its own    */
/* length, reads nothing past the volume, and keeps the record.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountLongHeader(void)
{
    SSFFSRVol_t vol;
    SSFFSRRecHdr_t hdr;
    uint8_t raw[SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE)];
    uint32_t p1;
    uint8_t n;

    for (n = 0; n < 2u; n++)
    {
        _SSFFSRUTSimInit();
        _SSFFSRUTPutHeader(SSF_FSR_UT_SECTORS - 1u, 1, 0);
        p1 = _SSFFSRUTPutDataRec(SSF_FSR_UT_SECTORS - 1u, SSF_FSR_RECORD_AREA, 10u, 0x61u);
        hdr.length = (n == 0) ? 0xffffu : (uint16_t)(SSF_FSR_SECTOR_SIZE - p1 - 1u);
        hdr.type = SSF_FSR_REC_TYPE_DATA;
        hdr.consumer = 0;
        memset(raw, 0xff, sizeof(raw));
        _SSFFSRRecHdrEncodeForTest(&hdr, raw, SSF_FSR_REC_HDR_SIZE);
        SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(raw, SSF_FSR_REC_HDR_SIZE, &hdr));
        SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim,
                                   ((SSF_FSR_UT_SECTORS - 1u) * SSF_FSR_SECTOR_SIZE) + p1, raw,
                                   sizeof(raw)));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        _SSFFSRUTCheckLast(&vol, 0, SSF_FSR_UT_LEN(10u));
        SSFFSRUnmount(&vol);
    }
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a log with a record longer than SSF_FSR_MAX_RECORD, from a build with a larger one */
/* (F6-01): what follows it in its sector stays, and only a buffer of the maximum passes it.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTLongerRecord(void)
{
#if SSF_FSR_MAX_RECORD < 65535ul
    static uint8_t rec[SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD + 1u, SSF_FSR_REC_CRC_SIZE)];
    static uint8_t buf[SSF_FSR_MAX_RECORD + 1u];
    const uint32_t longLen = SSF_FSR_MAX_RECORD + 1u;
    const uint32_t need = (3u * SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_REC_CRC_SIZE)) +
                          (uint32_t)sizeof(rec);
    const uint32_t shortLen = SSF_FSR_UT_LEN(4u);
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    SSFFSRRecHdr_t hdr;
    uint64_t at;
    uint32_t p1;
    uint32_t p2;
    uint32_t pos;
    size_t sizes[3];
    size_t len;
    uint8_t i;

    /* Is there no room for it with two short records and a service record? */
    if (need > (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)) return;

    /* A short record, the longer one, a service record and a short one, all in the head */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    p1 = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 4u, 0x71u);
    memset(rec, 0x72, sizeof(rec));
    memset(&hdr, 0, sizeof(hdr));
    hdr.length = (uint16_t)longLen;
    hdr.type = SSF_FSR_REC_TYPE_DATA;
    _SSFFSRRecHdrEncodeForTest(&hdr, rec, SSF_FSR_REC_HDR_SIZE);
    SSF_PUTU32LE(&rec[SSF_FSR_REC_HDR_SIZE + longLen],
                 SSFCRC32(rec, SSF_FSR_REC_HDR_SIZE + longLen, SSF_CRC32_INITIAL));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, p1, rec, sizeof(rec)));
    p2 = p1 + (uint32_t)sizeof(rec);
    pos = _SSFFSRUTPutServiceRec(0, p2, 0, p1 - SSF_FSR_RECORD_AREA, false);
    pos = _SSFFSRUTPutDataRec(0, pos, 4u, 0x73u);

    /* Mount walks past it: the cursor after it counts and the head stays open */
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.isHeadClosed == false) && (vol.headPos == pos));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == (p1 - SSF_FSR_RECORD_AREA));

    /* A length query or a buffer under the maximum gives its length and stays before it */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    at = SSFFSRTell(&reader);
    sizes[0] = 0;
    sizes[1] = SSF_FSR_MAX_RECORD - 1u;
    sizes[2] = 0;
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizes[i], &len, &outcome) == false);
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL) && (len == longLen));
        SSF_ASSERT(SSFFSRTell(&reader) == at);
    }

    /* A buffer for any record of this build passes it, and only it */
    memset(buf, 0x5a, sizeof(buf));
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, SSF_FSR_MAX_RECORD, &len, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_CORRUPT) && (len == 0));
    for (len = 0; len < SSF_FSR_MAX_RECORD; len++) SSF_ASSERT(buf[len] == 0);
    SSF_ASSERT(buf[SSF_FSR_MAX_RECORD] == 0x5au);
    SSF_ASSERT(SSFFSRTell(&reader) == (at + sizeof(rec)));
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, SSF_FSR_MAX_RECORD, &len, &outcome));
    SSF_ASSERT((len == shortLen) && (buf[0] == 0x73u));
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, SSF_FSR_MAX_RECORD, &len, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);

    /* A larger buffer gets it */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (len == longLen));
    for (len = 0; len < longLen; len++) SSF_ASSERT(buf[len] == 0x72u);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the service cursors Mount rebuilds from the head header and service records.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountService(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    const uint32_t d = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(50u), SSF_FSR_REC_CRC_SIZE);
    const uint32_t sv = SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_REC_CRC_SIZE);
    uint32_t pos;
    uint8_t c;

    /* The head header's cursors, raised (never lowered) by good service records. Every     */
    /* cursor is a record boundary (one inside a record is moved down, USE-02): b(k) is the */
    /* end of the first data record and k service records after it                          */
#define SSF_FSR_UT_B(k) (1000u + d + ((uint32_t)(k) * sv))
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, 1000u, 1000u);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) hdr.cursor[c] = SSF_FSR_UT_B(2u * c);
    _SSFFSRUTProgramHeader(0, &hdr);
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x71u);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    { pos = _SSFFSRUTPutServiceRec(0, pos, c, SSF_FSR_UT_B(c + 1u), false); }
    pos = _SSFFSRUTPutServiceRec(0, pos, 0, SSF_FSR_UT_B(0), false);   /* Lower: ignored */
    pos = _SSFFSRUTPutServiceRec(0, pos, 0, SSF_FSR_UT_B(5), true);    /* Bad check: ignored */
    pos = _SSFFSRUTPutDataRec(0, pos, 50u, 0x72u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.endOffset == (1000u + pos - SSF_FSR_RECORD_AREA));
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        SSF_ASSERT(vol.serviceCursor[c] == SSF_MAX(SSF_FSR_UT_B(2u * c), SSF_FSR_UT_B(c + 1u)));
        if (c < SSF_FSR_MAX_CONSUMERS)
        {
            SSF_ASSERT(SSFFSRServiceTell(&vol, c) == vol.serviceCursor[c]);
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, c);
            SSF_ASSERT(SSFFSRTell(&reader) == vol.serviceCursor[c]);
        }
    }
    SSFFSRUnmount(&vol);

    /* A torn last service record: its cursor is not raised, the head goes on after it or closes */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 1, 0);
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x73u);
    _SSFFSRUTPutServiceRec(0, pos, 0, 30u, true);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.serviceCursor[0] == 0);
    SSF_ASSERT(vol.isHeadClosed == (_SSFFSRUTIsTornOpen(SSF_FSR_SERVICE_LEN) == false));
    if (vol.isHeadClosed == false) pos += sv;
    SSFFSRUnmount(&vol);
    _SSFFSRUTCheckMount(0, pos - SSF_FSR_RECORD_AREA,
                        (_SSFFSRUTIsTornOpen(SSF_FSR_SERVICE_LEN) ?
                         (SSF_FSR_SECTOR_SIZE - pos) : 0u) + (2u * ra));

    /* Service records outside the head are not read: the head header carries the cursors */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 1, 0);
    _SSFFSRUTPutServiceRec(0, SSF_FSR_RECORD_AREA, 0, 7u, false);
    _SSFFSRUTPutHeader(1, 2, ra);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == 0);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
#undef SSF_FSR_UT_B
}

static void _SSFFSRUTFreshVolume(SSFFSRVol_t *vol);
static void _SSFFSRUTFullRing(SSFFSRVol_t *vol, size_t len);
static SSFFSROutcome_t _SSFFSRUTAppendRec(SSFFSRVol_t *vol, size_t len, bool expect);

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that Mount's service cursors come only from checked bytes and never pass the end   */
/* (ssffsr audit R03).                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountServiceRead(void)
{
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint64_t through;
    uint32_t pos;
    uint8_t pass;
    uint8_t b;

    /* A read that flips a bit after the record's check passed is not taken as the cursor */
    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        through = vol.endOffset;
        pos = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
        SSF_ASSERT(SSFFSRService(&vol, 0, through, NULL));
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        SSFFSRUnmount(&vol);

        /* Byte 7 is the cursor's top byte: a flip moves it by 2^56 */
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, pos + SSF_FSR_REC_HDR_SIZE + 7u, 1u,
                            SSF_FS_SIM_READ_FAULT_FLIP);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == through);
        /* Mount read the byte once: the fault is still armed, and the next read of it fires */
        SSF_ASSERT(_ssfFSRUTSim.isReadFaultArmed);
        SSF_ASSERT(SSFFSSimRead(&_ssfFSRUTSim, pos + SSF_FSR_REC_HDR_SIZE + 7u, &b, sizeof(b)));
        SSF_ASSERT(_ssfFSRUTSim.isReadFaultArmed == false);
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
    _ssfFSRUTKeyOpt = keyOpt;

    /* Cursors past the end, from the head header or a good service record, stop at the end */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, 0, 0);
    hdr.cursor[0] = 50000u;
    _SSFFSRUTProgramHeader(0, &hdr);
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x74u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == vol.endOffset);
    SSFFSRUnmount(&vol);
    pos = _SSFFSRUTPutServiceRec(0, pos, 0, 0x0100000000000000ull, false);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.endOffset == (pos - SSF_FSR_RECORD_AREA));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == vol.endOffset);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* Programs of a 10-byte record (or of the maximum, if smaller: C9-05) at the default 64-byte    */
/* work buffer: one where no whole unit is payload (P = 16: header and payload share a unit),    */
/* else header, payload, CRC. Other work buffers: measured (S39).                                */
#define SSF_FSR_UT_REC10_PROGRAMS_WB64 ((SSF_FSR_UT_LEN(10u) < SSF_FSR_PROGRAM_UNIT) ? 1u : 3u)
static uint32_t _SSFFSRUTRecPrograms(size_t len);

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
    static uint8_t data[SSF_FSR_MAX_RECORD + 2u];   /* Up to one past the maximum */
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    uint64_t offset = vol->isHeadTorn ?   /* A torn head opens at its full end (audit R04) */
                      (vol->headStart + SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) :
                      vol->endOffset;
    size_t i;

    /* The record lands at the end, in this sector or a new one; the payload sits one byte */
    /* into the buffer, so the direct programs need no alignment                            */
    for (i = 0; i < len; i++) data[1u + i] = _SSFFSRUTPattern(offset, len, i);
    SSF_ASSERT(SSFFSRAppend(vol, &data[1], len, &outcome) == expect);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) == expect);
    return outcome;
}

/* A cut left a record whose padding may not have landed: it reads, only its padding is not zero */
static bool _ssfFSRUTIsPadCut;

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
    crc = SSFCRC32(p, (uint32_t)(8u + len), SSF_CRC32_INITIAL);
    SSF_ASSERT(SSF_GETU32LE(&p[8u + len]) == crc);
    for (j = 12u + len; j < size; j++) SSF_ASSERT((p[j] == 0) || _ssfFSRUTIsPadCut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns where FROM_LAST starts on vol: the newest data record, else the end (L06).            */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRUTLastStart(const SSFFSRVol_t *vol)
{
    if ((vol->lastOffset == 0xffffffffffffffffull) || (vol->lastOffset < vol->startOffset))
    { return vol->endOffset; }
    return vol->lastOffset;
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
    SSF_ASSERT(_SSFFSRUTMountKeyed(&m, NULL));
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
    SSF_ASSERT(m.oldestSequence == vol->oldestSequence);
    SSF_ASSERT(m.isHeadSkip == vol->isHeadSkip);
    SSF_ASSERT(m.isSkipNext == vol->isSkipNext);
    SSF_ASSERT(memcmp(m.kcv, vol->kcv, sizeof(m.kcv)) == 0);
    SSF_ASSERT(memcmp(m.salt, vol->salt, sizeof(m.salt)) == 0);

    /* Where FROM_LAST starts: the newest data record, else the end (fsr_from_last L06) */
    SSF_ASSERT(_SSFFSRUTLastStart(&m) == _SSFFSRUTLastStart(vol));
    SSFFSRUnmount(&m);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts a fresh Mount finds vol's log and closes the head: the header two sectors on does not */
/* read, which could be a newer one that a cut left so (I2-03 of wip/fs_audit_8.txt).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckMountCloses(const SSFFSRVol_t *vol)
{
    SSFFSRVol_t m;

    memset(&m, 0, sizeof(m));
    SSF_ASSERT(_SSFFSRUTMountKeyed(&m, NULL));
    SSF_ASSERT((m.startOffset == vol->startOffset) && (m.endOffset == vol->endOffset));
    SSF_ASSERT((m.head == vol->head) && (m.headSequence == vol->headSequence));
    SSF_ASSERT((m.oldest == vol->oldest) && (m.windowCount == vol->windowCount));
    SSF_ASSERT(m.isHeadClosed && m.isSkipNext && m.isNewerAfter);
    SSFFSRUnmount(&m);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the plain record of length len at pos in sector i fits the sector and its     */
/* CRC-32 is good.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTIsRecordIntact(uint16_t i, uint32_t pos, uint16_t len)
{
    const uint8_t *p = &_ssfFSRUTMem[((size_t)i * SSF_FSR_SECTOR_SIZE) + pos];

    if (SSF_FSR_RECORD_SIZE((uint32_t)len, SSF_FSR_REC_CRC_SIZE) > (SSF_FSR_SECTOR_SIZE - pos))
    { return false; }
    return SSF_GETU32LE(&p[SSF_FSR_REC_HDR_SIZE + len]) ==
           SSFCRC32(p, SSF_FSR_REC_HDR_SIZE + (size_t)len, SSF_CRC32_INITIAL);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the window sector after i, with bad ones passed over by the header after them, and    */
/* its header (F7-03).                                                                           */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSRUTNextSector(uint16_t i, SSFFSRHeader_t *hdr)
{
    SSFFSRHeader_t h;
    uint16_t k;
    uint16_t j = i;

    SSF_ASSERT(_SSFFSRUTGetHeader(i, &h));
    for (k = 1; k < SSF_FSR_UT_SECTORS; k++)
    {
        j = (uint16_t)((i + k) % SSF_FSR_UT_SECTORS);
        if (_SSFFSRUTGetHeader(j, hdr) && (hdr->sequence > h.sequence)) break;
    }
    SSF_ASSERT((k < SSF_FSR_UT_SECTORS) && (hdr->passed == (k - 1u)));
    return j;
}

static uint32_t _ssfFSRUTWalkTears;   /* Torn records among good ones the next walks must find */

/* --------------------------------------------------------------------------------------------- */
/* Walks every window sector's records on flash from the oldest: each is a good pattern record,  */
/* offsets are contiguous from start to end. A sector's records end at the next sector's start   */
/* (the head's at end); a torn record after them is not counted. A sector torn at Mount may end  */
/* at a bad record when the next sector starts at its full end (audit R04). A torn record the     */
/* head goes on after is one of _ssfFSRUTWalkTears (F9-03). Returns the number of good records.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTWalk(const SSFFSRVol_t *vol)
{
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t next;
    SSFFSRRecHdr_t rec;
    uint64_t offset = vol->startOffset;
    uint64_t bound;
    uint32_t count = 0;
    uint32_t tears = 0;
    uint32_t pos;
    uint32_t size;
    uint16_t i = vol->oldest;
    uint16_t k;

    for (k = 0; k < vol->windowCount; k++)
    {
        i = (k == 0) ? vol->oldest : _SSFFSRUTNextSector(i, &hdr);
        SSF_ASSERT(_SSFFSRUTGetHeader(i, &hdr));
        SSF_ASSERT(hdr.sectorStart == offset);
        bound = vol->endOffset;
        if ((k + 1u) < vol->windowCount)
        {
            (void)_SSFFSRUTNextSector(i, &next);
            bound = next.sectorStart;
        }
        pos = SSF_FSR_RECORD_AREA;
        while ((offset < bound) &&
               _SSFFSRRecHdrDecodeForTest(&_ssfFSRUTMem[((size_t)i * SSF_FSR_SECTOR_SIZE) + pos],
                                          SSF_FSR_REC_HDR_SIZE, &rec))
        {
            size = SSF_FSR_RECORD_SIZE((uint32_t)rec.length, SSF_FSR_REC_CRC_SIZE);
            if (_SSFFSRUTIsRecordIntact(i, pos, rec.length) == false)
            {
                /* The end of a sector torn at Mount, else a tear the head went on after */
                if ((tears == _ssfFSRUTWalkTears) || (size > (bound - offset))) break;
                tears++;
            }
            else if (rec.type == SSF_FSR_REC_TYPE_DATA)
            {
                _SSFFSRUTCheckRecordImage(i, pos, offset, rec.length);
                count++;
            }
            pos += size;
            offset = hdr.sectorStart + (pos - SSF_FSR_RECORD_AREA);
        }
        if ((offset != bound) && (i != vol->head))
        {
            /* Torn at Mount: the next sector starts at this one's full end (audit R04) */
            SSF_ASSERT((offset < bound) &&
                       (bound == (hdr.sectorStart + SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)));
            offset = bound;
        }
        SSF_ASSERT(offset == bound);
        if (i == vol->head) SSF_ASSERT(pos == vol->headPos);
    }
    SSF_ASSERT((offset == vol->endOffset) && (tears == _ssfFSRUTWalkTears));
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that there is no secure delete (N02): after a Reset a record's payload is still on */
/* flash as stored, while no reader gets it back, also after a remount.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTNoWipe(void)
{
    static uint8_t data[100];
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len = sizeof(data);
    size_t j;
    uint8_t pass;
    bool isFound = false;

    _ssfFSRUTKeyOpt = NULL;
    for (j = 0; j < len; j++) data[j] = (uint8_t)(0x3cu ^ (j * 13u));
    _SSFFSRUTFreshVolume(&vol);
    SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
    SSF_ASSERT(SSFFSRReset(&vol, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    for (pass = 0; pass < 2u; pass++)
    {
        /* No reader gets the record */
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
        SSFFSRUnmount(&vol);
        if (pass == 0) SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    }
    /* Its payload is in the image */
    for (j = 0; (j + sizeof(data)) <= sizeof(_ssfFSRUTMem); j++)
    { if (memcmp(&_ssfFSRUTMem[j], data, sizeof(data)) == 0) isFound = true; }
    SSF_ASSERT(isFound);
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Formats the unit test simulator and mounts it into vol.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFreshVolume(SSFFSRVol_t *vol)
{
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                            (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                            (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSalt, NULL));
    memset(vol, 0, sizeof(SSFFSRVol_t));
    SSF_ASSERT(_SSFFSRUTMountKeyed(vol, NULL));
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
        if (len > (SSF_FSR_REC_HDR_SIZE + SSF_FSR_MAX_RECORD + _SSFFSRUTCheckSize()))
        { len = (SSF_FSR_MAX_RECORD / 2u) + 1u; }   /* Not 0 at a 1-byte maximum */
        else if (len <= (SSF_FSR_REC_HDR_SIZE + _SSFFSRUTCheckSize()))
        {
            /* A 1-byte record closes the gap if it fits (small maximums, S39) */
            if (room < SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize())) break;
            len = 1;
        }
        else len -= SSF_FSR_REC_HDR_SIZE + _SSFFSRUTCheckSize();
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
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    uint8_t junk[SSF_FSR_ROUND_UP_PU(16u)];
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
    recPrograms = _SSFFSRUTRecPrograms(SSF_FSR_UT_LEN(10u));
#if SSF_FSR_WORK_BUF_SIZE == 64u
    SSF_ASSERT(recPrograms == SSF_FSR_UT_REC10_PROGRAMS_WB64);
#endif
    _SSFFSRUTFreshVolume(&vol);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == recPrograms));
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE) - 1u);
    head = vol.head;
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    SSF_ASSERT(vol.head == ((head + 1u) % SSF_FSR_UT_SECTORS));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 2u) && (counters.programs == (1u + recPrograms)));
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE) - 1u);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 1u) && (counters.programs == (1u + recPrograms)));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* A record that fills the head exactly stays in it; the next one opens a sector (where */
    /* the room left can be one record: not with 1-byte records at P = 1, S39)            */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillHead(&vol, SSF_FSR_MAX_RECORD);
    len = SSF_FSR_SECTOR_SIZE - vol.headPos;
    if ((len > (SSF_FSR_REC_HDR_SIZE + SSF_FSR_REC_CRC_SIZE)) &&
        ((len - (SSF_FSR_REC_HDR_SIZE + SSF_FSR_REC_CRC_SIZE)) <= SSF_FSR_MAX_RECORD))
    {
        len -= SSF_FSR_REC_HDR_SIZE + SSF_FSR_REC_CRC_SIZE;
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
    }
#if SSF_FSR_MAX_RECORD >= 64u
    else SSF_ERROR();   /* Always possible with ordinary maximums */
#endif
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

    /* After Mount finds a torn tail (S28) the first Append opens a sector at the torn head's */
    /* full end (audit R04)                                                                    */
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 10u, 0x61u);
    memset(junk, 0x5au, sizeof(junk));
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, pos, junk, sizeof(junk)));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));   /* A bad last header: torn (S28) */
    SSF_ASSERT(vol.isHeadClosed);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(5u), true);
    SSF_ASSERT((vol.head == 1u) && (vol.headStart == ra));
    SSF_ASSERT((vol.oldest == 0) && (vol.startOffset == 0));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* The last sequence is used: the open before it works, also one that skips a sequence as */
    /* the header of a newer head decayed; the open after it, or one whose skip goes past the  */
    /* last, is MISMATCH with no flash activity, and the records still read (LR21, C6-08)      */
    for (count = 0; count < 3u; count++)
    {
        _SSFFSRUTSimInit();
        _SSFFSRUTMakeHeader(&hdr, 0, 0xfffffffful - ((count == 1u) ? 2u : 1u), 0, 0);
        _SSFFSRUTProgramHeader(0, &hdr);
        pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 5u, 0x5bu);
        memset(junk, 0x5au, sizeof(junk));   /* The head is closed, or the next one decayed */
        SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, (count == 0) ? pos : SSF_FSR_SECTOR_SIZE, junk,
                                   sizeof(junk)));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadClosed && (vol.isSkipNext == (count != 0)));
        if (count < 2u)
        {
            _SSFFSRUTAppendRec(&vol, 1u, true);
            SSF_ASSERT((vol.head == 1u) && (vol.headSequence == 0xfffffffful));
            _SSFFSRUTCheckSameAsMount(&vol);
        }
        head = vol.head;
        offset = vol.endOffset;
        SSFFSSimResetCounters(&_ssfFSRUTSim);
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRReset(&vol, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
        SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
        SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));
        SSF_ASSERT((vol.head == head) && (vol.startOffset == 0) && (vol.endOffset == offset));
        SSFFSRUnmount(&vol);
    }

    /* A sequence or start offset that cannot rise: MISMATCH with no flash activity */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 0xfffffffful, 0, 0);
    _SSFFSRUTProgramHeader(0, &hdr);
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 5u, 0x5bu);   /* So Reset has work */
    memset(junk, 0x5au, sizeof(junk));                              /* Not blank: closed */
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, pos, junk, sizeof(junk)));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.isHeadClosed && (vol.endOffset > 0));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, 1, false) == SSF_FSR_OUTCOME_MISMATCH);
    SSF_ASSERT(SSFFSRReset(&vol, NULL) == false);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 5, 0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE,
                        0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE);   /* Highest Mount takes */
    _SSFFSRUTProgramHeader(0, &hdr);
    pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 5u, 0x5bu);
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, pos, junk, sizeof(junk)));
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
    _SSFFSRUTFillHead(vol, SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE) - 1u);
    SSFFSRUnmount(vol);
    SSF_ASSERT(SSFFSRMount(vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the programs an Append of len bytes into the head of a fresh plain volume makes (they */
/* depend on the work buffer size and the program unit, S39).                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTRecPrograms(size_t len)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t counters;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;

    _ssfFSRUTKeyOpt = NULL;
    _SSFFSRUTFreshVolume(&vol);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs > 0));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = keyOpt;
    return (uint32_t)counters.programs;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that one failed or wrong read at any read of an Append, its read-back verify       */
/* included, costs nothing: the record is written and no sector is dropped (LR14, A6-02).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTAppendReadAgain(void)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t counters;
    uint64_t start;
    uint32_t count;
    uint32_t k;
    uint32_t hits;
    uint16_t head;
    uint8_t mode;   /* 0, 1: a failed read, into the open sector and into a new one; 2: a wrong */
                    /* read of the record's first byte                                         */

    for (mode = 0; mode < 3u; mode++)
    {
        hits = 0;
        for (k = 0;; k++)
        {
            _SSFFSRUTFreshVolume(&vol);
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
            if (mode == 1u) _SSFFSRUTFillHead(&vol, 0);
            head = vol.head;
            start = vol.startOffset;
            count = _SSFFSRUTWalk(&vol);
            SSFFSSimResetCounters(&_ssfFSRUTSim);
            if (mode < 2u) SSFFSSimReadOutageAt(&_ssfFSRUTSim, k, 1u);
            else
            {
                SSFFSSimReadFaultAt(&_ssfFSRUTSim,
                                    ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos, k,
                                    SSF_FS_SIM_READ_FAULT_FLIP);
            }

            /* The Append is true, in the sector a fault free Append uses */
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
            SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
            SSF_ASSERT(vol.head == ((mode == 1u) ? ((head + 1u) % SSF_FSR_UT_SECTORS) : head));
            SSF_ASSERT(vol.startOffset == start);
            SSF_ASSERT(_SSFFSRUTWalk(&vol) == (count + 1u));
            SSFFSRUnmount(&vol);
            _SSFFSRUTSimDeInit();
            if (counters.readFaults == 0) break;   /* Past the Append's last read */
            hits++;
        }
        SSF_ASSERT(hits > 0);
    }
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
    uint32_t size;
    uint32_t k;
    uint16_t s;
    bool isOk;
    bool isOpen;
    bool isOn;
    /* Before any volume: the measurement uses the simulator */
    const uint32_t rec10 = _SSFFSRUTRecPrograms(SSF_FSR_UT_LEN(10u));
    const uint32_t recMax = _SSFFSRUTRecPrograms(SSF_FSR_MAX_RECORD);

    /* Opening Append after Mount: erase spare (0), header (1), record (2..), erase-ahead (last) */
    for (k = 0; k < (3u + rec10); k++)
    {
        _SSFFSRUTBeforeOpen(&vol);
        count = _SSFFSRUTWalk(&vol);
        memcpy(&before, &vol, sizeof(vol));
        SSFFSSimFailAt(&_ssfFSRUTSim, k);
        if (k < 2u)
        {
            /* One failed erase or header program: the same sector is tried again (F7-03) */
            SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true) == SSF_FSR_OUTCOME_OK);
            SSF_ASSERT((vol.head == ((before.head + 1u) % SSF_FSR_UT_SECTORS)) &&
                       (vol.headPassed == 0) && (vol.spareFails == 0) && (vol.spareBase == 0));
            count++;
        }
        else if (k < (2u + rec10))
        {
            SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), false) ==
                       SSF_FSR_OUTCOME_DEVICE);
            /* The spare is erased ahead all the same (LR18) */
            SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
            SSF_ASSERT(vol.head != before.head);
            size = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE);
            /* Did a program after the header's fail? RAM goes on after the record (C6-01) */
            isOn = (k >= (2u + SSF_FSR_UT_HDR_PROGRAMS));
            SSF_ASSERT(vol.isHeadClosed == (isOn == false));
            SSF_ASSERT(vol.endOffset == (before.endOffset + (isOn ? size : 0u)));
            SSF_ASSERT(vol.isLastTorn == isOn);
            /* A failed first program writes nothing here, so Mount finds the head open. With */
            /* bytes past the first program, Mount goes on after the record too (F9-03); with */
            /* none, as after the failure of the program right after the header, it ends the  */
            /* head before the record: Mount cannot know that the header was verified         */
            isOpen = (k > (2u + SSF_FSR_UT_HDR_PROGRAMS)) &&
                     _SSFFSRUTIsTornOpen(SSF_FSR_UT_LEN(10u));
            SSF_ASSERT((isOpen == false) || isOn);
            memcpy(&m, &vol, sizeof(vol));
            m.isHeadClosed = (k > 2u) && (isOpen == false);
            if (isOn && (isOpen == false))
            {
                m.headPos -= size;
                m.endOffset -= size;
            }
            _SSFFSRUTCheckSameAsMount(&m);
            _ssfFSRUTWalkTears = isOn ? 1u : 0;
        }
        else
        {
            /* The record is safe; the spare stays to be erased by the next open (S31) */
            SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true) == SSF_FSR_OUTCOME_OK);
            SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_NOT_BLANK);
            count++;
        }
        if ((vol.isHeadClosed == false) && (_ssfFSRUTWalkTears == 0))
        { _SSFFSRUTCheckSameAsMount(&vol); }
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == count);

        /* The next Append succeeds and everything reads back; after a failure past the */
        /* header's programs it lands in the same sector, and nothing is dropped        */
        s = vol.head;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
        SSF_ASSERT((_ssfFSRUTWalkTears == 0) ||
                   ((vol.head == s) && (vol.startOffset == before.startOffset)));
        _SSFFSRUTCheckSameAsMount(&vol);
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == (count + 1u));
        _ssfFSRUTWalkTears = 0;
        SSFFSRUnmount(&vol);
    }

    /* An Append in the head whose first program lands nothing: in the next sector (J1-05) */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    end = vol.endOffset;
    SSFFSSimFailAt(&_ssfFSRUTSim, 0);
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true) == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT((vol.head == 1u) && (vol.headStart == end));
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 2u);
    SSFFSRUnmount(&vol);

    /* The same when the record program reports success but writes nothing: the read back */
    /* finds it (C09)                                                                     */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    end = vol.endOffset;
    SSFFSSimFailKindAt(&_ssfFSRUTSim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true) == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT((vol.head == 1u) && (vol.headStart == end));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 2u);
    SSFFSRUnmount(&vol);

    /* The largest record: a failure at each of its programs (work buffer flushes and the */
    /* direct run) closes the head and leaves the end if the program holds the header;    */
    /* else the head goes on after the record, and the next one lands in the same sector  */
#if (SSF_FSR_WORK_BUF_SIZE == 64u) && (SSF_FSR_MAX_RECORD >= 256u)
    SSF_ASSERT(recMax == 3u);   /* Header flush, direct run, check (default options) */
#endif
    for (k = 0; k < recMax; k++)
    {
        _SSFFSRUTFreshVolume(&vol);
        SSFFSSimFailAt(&_ssfFSRUTSim, k);
        /* With nothing landed the call goes on in the next sector (J1-05) */
        if (k == 0)
        {
            _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
            SSF_ASSERT((vol.head == 1u) && (_SSFFSRUTWalk(&vol) == 1u));
            _SSFFSRUTCheckSameAsMount(&vol);
            SSFFSRUnmount(&vol);
            continue;
        }
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, false) ==
                   SSF_FSR_OUTCOME_DEVICE);
        isOn = (k >= SSF_FSR_UT_HDR_PROGRAMS);
        size = isOn ? SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE) : 0;
        SSF_ASSERT((vol.isHeadClosed == (isOn == false)) && (vol.endOffset == size));
        _ssfFSRUTWalkTears = isOn ? 1u : 0;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
        /* The head has room for both unless the sector is too small for two (S39) */
        SSF_ASSERT((isOn == false) || (vol.head == 0) ||
                   ((2u * size) > (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)));
        _SSFFSRUTCheckSameAsMount(&vol);
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == 1u);
        _ssfFSRUTWalkTears = 0;
        SSFFSRUnmount(&vol);
    }

    /* Power cut at each op of an opening Append: Mount's end is the old end or includes the */
    /* record (always, if Append returned true); every earlier record reads back             */
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < (3u + rec10); k++)
        {
            _SSFFSRUTBeforeOpen(&vol);
            count = _SSFFSRUTWalk(&vol);
            end = vol.endOffset;
            SSFFSSimCutAt(&_ssfFSRUTSim, k, kind);
            isOk = (_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), k == (2u + rec10)) ==
                    SSF_FSR_OUTCOME_OK);
            SSFFSRUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSF_ASSERT(_SSFFSRUTMountAs(&m, SSF_FSR_OUTCOME_OK));
            if (isOk) SSF_ASSERT(m.endOffset > end);
            if ((m.endOffset > end) && (m.lastOffset == end)) count++;
            else
            {
                /* Not there, or torn past its first program: the head goes on after it (F9-03) */
                SSF_ASSERT(isOk == false);
                _ssfFSRUTWalkTears = (m.endOffset > end) ? 1u : 0;
                SSF_ASSERT((_ssfFSRUTWalkTears == 0) ||
                           _SSFFSRUTIsTornOpen(SSF_FSR_UT_LEN(10u)));
            }
            _ssfFSRUTIsPadCut = (kind == SSF_FS_SIM_CUT_PREFIX) ||
                                (kind == SSF_FS_SIM_CUT_NEARLY_DONE);
            SSF_ASSERT(_SSFFSRUTWalk(&m) == count);
            _SSFFSRUTAppendRec(&m, SSF_FSR_UT_LEN(20u), true);
            _SSFFSRUTCheckSameAsMount(&m);
            SSF_ASSERT(_SSFFSRUTWalk(&m) == (count + 1u));
            _ssfFSRUTIsPadCut = false;
            _ssfFSRUTWalkTears = 0;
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
    SSFFSRHeader_t hdr;
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    uint64_t start;
    uint64_t end;
    uint32_t n;
    uint32_t at;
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
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    SSF_ASSERT(vol.windowCount == 2u);
    end = vol.endOffset;
    SSF_ASSERT(SSFFSRReset(&vol, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT((vol.startOffset == end) && (vol.endOffset == end));
    SSF_ASSERT((vol.windowCount == 1u) && (vol.streamStart == end) &&
               (vol.spareState == SSF_FSR_SPARE_BLANK));
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) SSF_ASSERT(vol.serviceCursor[c] == end);
    for (c = 0; c < SSF_FSR_MAX_CONSUMERS; c++) SSF_ASSERT(SSFFSRServiceTell(&vol, c) == end);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 0);

    /* Again: UNCHANGED; then Append continues the stream after the Reset */
    SSF_ASSERT(SSFFSRReset(&vol, NULL));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(50u), true);
    SSF_ASSERT(vol.startOffset == end);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 1u);
    SSFFSRUnmount(&vol);

    /* Records present but every cursor already at the end: Reset still empties the stream */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, 0, 0);
    for (j = 0; j < SSF_FSR_CURSOR_SLOTS; j++)
    { hdr.cursor[j] = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE); }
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

    /* One failed erase or header program is tried again; a failed erase-ahead is left to the */
    /* next open (F7-03)                                                                      */
    for (c = 0; c < 3u; c++)
    {
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
        SSFFSSimFailAt(&_ssfFSRUTSim, c);
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRReset(&vol, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
        SSF_ASSERT((vol.head == 1u) && (vol.startOffset == vol.endOffset));
        SSF_ASSERT((vol.spareState == SSF_FSR_SPARE_NOT_BLANK) == (c == 2u));
        _SSFFSRUTCheckSameAsMount(&vol);
        SSF_ASSERT(SSFFSRReset(&vol, &outcome));
        SSF_ASSERT(vol.startOffset == vol.endOffset);
        _SSFFSRUTCheckSameAsMount(&vol);
        SSFFSRUnmount(&vol);
    }

    /* Limit (LR12): a flip in the header the Reset wrote undoes the Reset; the records come back */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillHead(&vol, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    start = vol.startOffset;
    end = vol.endOffset;
    n = _SSFFSRUTWalk(&vol);
    SSF_ASSERT((n > 2u) && (vol.windowCount == 2u));
    SSF_ASSERT(SSFFSRReset(&vol, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (vol.startOffset == end));
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == 0);
    at = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + 40u;
    SSFFSRUnmount(&vol);
    SSFFSSimFlipBit(&_ssfFSRUTSim, at, 2u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.startOffset == start) && (vol.endOffset == end));
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == n);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a Reset of a log that looks empty after a failed Append leaves nothing of     */
/* that Append, which may have landed whole or in part, for a reader or the next Mount (F7-01).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTResetFailedAppend(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint8_t buf[1];
    size_t len;
    uint32_t op;
    uint32_t landed = 0;
    uint32_t torn = 0;
    uint8_t pass;
    uint8_t late;
    /* Before any volume: the measurement uses the simulator. An encrypted record has under */
    /* twice the programs of a plain one, also with a work buffer of a few bytes (A6-08)     */
    const uint32_t opLimit = 8u + (2u * _SSFFSRUTRecPrograms(SSF_FSR_UT_LEN(10u)));

    /* pass bit 0: the log was emptied by a Reset, not new; bit 1: a Mount after the failure */
    for (pass = 0; pass < 4u; pass++)
    {
        for (late = 0; late < 2u; late++)
        {
            /* Fail each program of the Append in turn, with and without effect */
            for (op = 0; op < opLimit; op++)
            {
                _SSFFSRUTFreshVolume(&vol);
                if ((pass & 1u) != 0)
                {
                    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
                    SSF_ASSERT(SSFFSRReset(&vol, NULL));
                }
                SSFFSSimFailKindAt(&_ssfFSRUTSim, op, (late != 0) ? SSF_FS_SIM_FAIL_LATE :
                                                                    SSF_FS_SIM_FAIL_CLEAN);
                if (SSFFSRAppend(&vol, (const uint8_t *)"secret-old", SSF_FSR_UT_LEN(10u),
                                 &outcome))
                {
                    /* Fewer programs than op: all were failed in turn. Else the record went to */
                    /* the next sector (J1-05)                                                  */
                    SSFFSRUnmount(&vol);
                    if (_ssfFSRUTSim.isFailArmed) break;
                    SSF_ASSERT((op == 0) && (late == 0));
                    continue;
                }
                SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
                /* The head is closed, or goes on after the failed record, the log not empty */
                /* (C6-01)                                                                    */
                SSF_ASSERT((vol.startOffset == vol.endOffset) == vol.isHeadClosed);
                SSF_ASSERT(vol.isHeadClosed || vol.isLastTorn);
                if ((pass & 2u) != 0)
                {
                    SSFFSRUnmount(&vol);
                    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
                    if (vol.startOffset != vol.endOffset) landed++;
                    else if (vol.isHeadClosed) torn++;
                }

                /* The log is empty to a reader and to the next Mount */
                SSF_ASSERT(SSFFSRReset(&vol, &outcome));
                SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) ||
                           (((pass & 2u) != 0) && (outcome == SSF_FSR_OUTCOME_UNCHANGED)));
                SSF_ASSERT((vol.startOffset == vol.endOffset) && (vol.isHeadClosed == false));
                SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
                SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len,
                                            &outcome) == false);
                SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
                _SSFFSRUTCheckSameAsMount(&vol);

                /* Again: UNCHANGED, and the log goes on */
                SSF_ASSERT(SSFFSRReset(&vol, &outcome));
                SSF_ASSERT(outcome == SSF_FSR_OUTCOME_UNCHANGED);
                _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
                _SSFFSRUTCheckSameAsMount(&vol);
                SSF_ASSERT(_SSFFSRUTWalk(&vol) == 1u);
                SSFFSRUnmount(&vol);
            }
            SSF_ASSERT((op > 0) && (op < opLimit));
        }
    }

    /* Some Appends landed, and some left a torn record if one takes several programs */
    SSF_ASSERT(landed > 0);
#if SSF_FSR_PROGRAM_UNIT == 1
    SSF_ASSERT(torn > 0);
#else
    (void)torn;
#endif
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a reader passes any set of bad places in a row, each DEVICE at most once, and */
/* that a flash that stops answering for a while makes it pass nothing (F7-02).                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadBadPlaces(void)
{
#define SSF_FSR_UT_BAD_SECTORS (6u)
    static uint8_t mem[SSF_FSR_UT_BAD_SECTORS * SSF_FSR_SECTOR_SIZE];
    static uint8_t data[SSF_FSR_MAX_RECORD];
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    static const uint32_t counts[] = { 1u, 2u, 3u, 5u, 6u, 7u, 8u, 12u, 13u, 30u };
    const uint16_t head = SSF_FSR_UT_BAD_SECTORS - 2u;
    const uint32_t size = SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE);
    const uint32_t perSector = (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) / size;
    uint32_t got[SSF_FSR_UT_BAD_SECTORS];
    SSFFSSim_t sim;
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t start[SSF_FSR_UT_BAD_SECTORS];
    uint64_t at;
    uint64_t next;
    size_t len;
    uint32_t bad;
    uint32_t bads;
    uint32_t calls;
    uint32_t devices;
    uint32_t r;
    uint32_t w;
    uint16_t s;
    bool isRead;

    /* The second record of the first sector is one of the bad places: is there one? */
    if (perSector < 2u) return;

    /* Bit 0 of bad: that record's header; bits 1 to 3: the headers of the next three sectors; */
    /* bit 4: the reader starts at the oldest record, not after it                             */
    for (bad = 0; bad < 32u; bad++)
    {
        memset(&vol, 0, sizeof(vol));
        SSFFSSimInit(&sim, mem, sizeof(mem), SSF_FSR_UT_BAD_SECTORS, SSF_FSR_SECTOR_SIZE,
                     SSF_FSR_PROGRAM_UNIT, NULL);
        SSF_ASSERT(SSFFSRFormat(&sim, SSF_FSR_UT_BAD_SECTORS, NULL, 0, NULL, NULL));
        SSF_ASSERT(SSFFSRMount(&vol, &sim, SSF_FSR_UT_BAD_SECTORS, NULL, 0, NULL, NULL));
        start[0] = vol.headStart;
        while ((vol.head != head) || (vol.headPos == (SSF_FSR_RECORD_AREA + size)))
        {
            at = vol.endOffset;
            for (r = 0; r < sizeof(data); r++) data[r] = _SSFFSRUTPattern(at, sizeof(data), r);
            SSF_ASSERT(SSFFSRAppend(&vol, data, sizeof(data), NULL));
            SSF_ASSERT((vol.endOffset - size) == at);
            start[vol.head] = vol.headStart;
        }
        SSF_ASSERT((vol.oldest == 0) && (vol.windowCount == (SSF_FSR_UT_BAD_SECTORS - 1u)));

        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        memset(got, 0, sizeof(got));
        if ((bad & 16u) == 0)
        {
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome));
            got[0]++;
        }
        bads = 0;
        if ((bad & 1u) != 0)
        {
            SSF_ASSERT(SSFFSSimSetUnreadable(&sim, SSF_FSR_RECORD_AREA + size));
            bads++;
        }
        for (s = 1; s < head; s++)
        {
            if ((bad & (1u << s)) == 0) continue;
            SSF_ASSERT(SSFFSSimSetUnreadable(&sim, (uint32_t)s * SSF_FSR_SECTOR_SIZE));
            bads++;
        }

        /* Read to the end */
        devices = 0;
        next = SSFFSRTell(&reader);
        for (calls = 0; ; calls++)
        {
            SSF_ASSERT(calls < ((SSF_FSR_UT_BAD_SECTORS * perSector) + 32u));
            isRead = SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome);
            at = SSFFSRTell(&reader);
            SSF_ASSERT(at >= next);
            next = at;
            if (isRead)
            {
                SSF_ASSERT(len == sizeof(buf));
                at -= size;
                for (r = 0; r < len; r++) SSF_ASSERT(buf[r] == _SSFFSRUTPattern(at, len, r));
                for (s = head; start[s] > at; s--) { }
                got[s]++;
            }
            else if (outcome == SSF_FSR_OUTCOME_END) break;
            else if (outcome == SSF_FSR_OUTCOME_DEVICE) devices++;
            else SSF_ASSERT(outcome == SSF_FSR_OUTCOME_CORRUPT);
        }
        SSF_ASSERT(next == vol.endOffset);
        SSF_ASSERT(devices <= bads);
        SSF_ASSERT((bads > 0) || (calls == ((uint32_t)head * perSector) +
                                           ((vol.headPos - SSF_FSR_RECORD_AREA) / size) -
                                           (((bad & 16u) == 0) ? 1u : 0)));

        SSF_ASSERT(got[head] == ((vol.headPos - SSF_FSR_RECORD_AREA) / size));
        if (((bad & 16u) != 0) && ((bad & 14u) != 0))
        {
            /* A reader with no place yet finds it from the head back: only the sectors after */
            /* the newest bad header are left (LR10)                                          */
            for (s = head - 1u; (bad & (1u << s)) == 0; s--) SSF_ASSERT(got[s] == perSector);
            for (r = 0; r <= s; r++) SSF_ASSERT(got[r] == 0);
        }
        else
        {
            /* No sector whose own header and the next one are good loses a record */
            for (s = 1; s < head; s++)
            {
                if ((bad & (1u << s)) != 0) SSF_ASSERT(got[s] == 0);
                else if ((bad & (2u << s) & 0x0fu) == 0) SSF_ASSERT(got[s] == perSector);
            }
            if ((bad & 3u) == 0) SSF_ASSERT(got[0] == perSector);
            if ((bad & 1u) != 0) SSF_ASSERT(got[0] == 1u);
        }
        SSFFSRUnmount(&vol);
        if (bad < 31u) SSFFSSimDeInit(&sim);
    }

    /* The same log with no bad place: an outage from any read on, for any time, passes nothing */
    SSFFSSimDeInit(&sim);
    memset(&vol, 0, sizeof(vol));
    SSFFSSimInit(&sim, mem, sizeof(mem), SSF_FSR_UT_BAD_SECTORS, SSF_FSR_SECTOR_SIZE,
                 SSF_FSR_PROGRAM_UNIT, NULL);
    SSF_ASSERT(SSFFSRFormat(&sim, SSF_FSR_UT_BAD_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(SSFFSRMount(&vol, &sim, SSF_FSR_UT_BAD_SECTORS, NULL, 0, NULL, NULL));
    memset(data, 0x3c, sizeof(data));
    while (vol.head != head) SSF_ASSERT(SSFFSRAppend(&vol, data, sizeof(data), NULL));
    for (w = 0; w < (sizeof(counts) / sizeof(counts[0])); w++)
    {
        for (r = 0; r < 10u; r++)
        {
            /* The outage starts in the last records of the first sector, or at its end */
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
            next = vol.startOffset;
            for (calls = 0; calls < (perSector - 1u); calls++)
            {
                SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, NULL));
                next += size;
            }
            SSFFSSimReadOutageAt(&sim, r, counts[w]);
            devices = 0;
            for (calls = 0; calls < (perSector + 2u); )
            {
                if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome))
                {
                    next += size;
                    SSF_ASSERT(SSFFSRTell(&reader) == next);
                    calls++;
                    continue;
                }
                SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (devices < counts[w]));
                SSF_ASSERT(SSFFSRTell(&reader) == next);
                devices++;
            }
            SSF_ASSERT((devices > 0) || (r >= (3u * (perSector + 2u))));
            SSFFSSimReadOutageAt(&sim, 0, 0);
        }
    }

    /* One that lasts gives DEVICE each time and moves nothing; a length query is no way past it */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, NULL));
    at = SSFFSRTell(&reader);
    SSFFSSimReadOutageAt(&sim, 0, 0xfffffffful);
    for (calls = 0; calls < 50u; calls++)
    {
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, ((calls % 3u) == 1u) ? 0 : sizeof(buf),
                                    &len, &outcome) == false);
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (SSFFSRTell(&reader) == at));
    }
    SSFFSSimReadOutageAt(&sim, 0, 0);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT(SSFFSRTell(&reader) == (at + size));
    SSFFSRUnmount(&vol);
    SSFFSSimDeInit(&sim);
}

/* The reader model: every data record appended, in order (section 17.3)                         */
/* Records the model test appends at once: more than one only where a sector holds so many of    */
/* the largest record that the ring would not wrap (S39, C9-05)                                  */
#define SSF_FSR_UT_MODEL_BATCH \
    (1u + (SSF_FSR_SECTOR_SIZE / (256u * SSF_FSR_RECORD_SIZE((uint32_t)SSF_FSR_MAX_RECORD, \
                                                             SSF_FSR_REC_CRC_SIZE))))
#define SSF_FSR_UT_MODEL_MAX (4096u * SSF_FSR_UT_MODEL_BATCH)
typedef struct
{
    uint64_t offset[SSF_FSR_UT_MODEL_MAX];
    uint16_t len[SSF_FSR_UT_MODEL_MAX];
    uint32_t count;
    uint64_t cursor[SSF_FSR_CURSOR_SLOTS];
} SSFFSRUTModel_t;
static SSFFSRUTModel_t _ssfFSRUTModel;

/* --------------------------------------------------------------------------------------------- */
/* Appends a pattern record and adds it to the model.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTModelAppend(SSFFSRVol_t *vol, size_t len)
{
    SSF_ASSERT(_ssfFSRUTModel.count < SSF_FSR_UT_MODEL_MAX);
    _ssfFSRUTModel.offset[_ssfFSRUTModel.count] = vol->endOffset;
    _ssfFSRUTModel.len[_ssfFSRUTModel.count] = (uint16_t)len;
    _ssfFSRUTModel.count++;
    _SSFFSRUTAppendRec(vol, len, true);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of the model's first record at offset or after, its count if there is none. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTModelAt(uint64_t offset)
{
    uint32_t lo = 0;
    uint32_t hi = _ssfFSRUTModel.count;
    uint32_t mid;

    while (lo < hi)
    {
        mid = (lo + hi) / 2u;
        if (_ssfFSRUTModel.offset[mid] < offset) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads one record with reader and checks it against the model: LOST below the start, END at    */
/* the end, else the model's next data record at or after Tell, read whole and exact.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTModelRead(SSFFSRVol_t *vol, SSFFSRReader_t *reader)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    uint64_t tell = SSFFSRTell(reader);
    size_t len = 12345u;
    uint32_t r;
    uint32_t j;

    if (tell < vol->startOffset)
    {
        SSF_ASSERT(SSFFSRReadRecord(vol, reader, buf, sizeof(buf), &len, &outcome) == false);
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_LOST) && (len == 0));
        SSF_ASSERT(SSFFSRTell(reader) == vol->startOffset);
        return;
    }
    r = _SSFFSRUTModelAt(tell);
    if ((r == _ssfFSRUTModel.count) || (_ssfFSRUTModel.offset[r] >= vol->endOffset))
    {
        SSF_ASSERT(SSFFSRReadRecord(vol, reader, buf, sizeof(buf), &len, &outcome) == false);
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) && (len == 0));
        SSF_ASSERT(SSFFSRTell(reader) == vol->endOffset);   /* Past trailing service records */
        return;
    }
    SSF_ASSERT(SSFFSRReadRecord(vol, reader, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (len == _ssfFSRUTModel.len[r]));
    for (j = 0; j < len; j++)
    { SSF_ASSERT(buf[j] == _SSFFSRUTPattern(_ssfFSRUTModel.offset[r], len, j)); }
    SSF_ASSERT(SSFFSRTell(reader) ==
               (_ssfFSRUTModel.offset[r] + SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize())));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every consumer's service cursor equals the model's.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTModelCursors(SSFFSRVol_t *vol)
{
    uint8_t c;

    for (c = 0; c < SSF_FSR_MAX_CONSUMERS; c++)
    { SSF_ASSERT(SSFFSRServiceTell(vol, c) == _ssfFSRUTModel.cursor[c]); }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that reader, just started FROM_LAST, is at the model's newest data record still in    */
/* the window, else at the end (fsr_from_last L06).                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTModelLast(const SSFFSRVol_t *vol, const SSFFSRReader_t *reader)
{
    uint32_t n = _ssfFSRUTModel.count;

    if ((n > 0) && (_ssfFSRUTModel.offset[n - 1u] >= vol->startOffset))
    { SSF_ASSERT(SSFFSRTell(reader) == _ssfFSRUTModel.offset[n - 1u]); }
    else SSF_ASSERT(SSFFSRTell(reader) == vol->endOffset);
}

/* --------------------------------------------------------------------------------------------- */
/* Appends model records of len bytes until the head has no room for one more.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTModelFill(SSFFSRVol_t *vol, size_t len)
{
    while (SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize()) <=
           (SSF_FSR_SECTOR_SIZE - vol->headPos))
    { _SSFFSRUTModelAppend(vol, len); }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads with reader to the end: every model record from its place on, whole, exact and in       */
/* order. CORRUPT and AUTH_FAIL may pass only records at lostFrom or after and before lostTo;    */
/* their number goes to *tearsOut. Returns the number of DEVICE outcomes; none moved the reader. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTModelReadAll(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint64_t lostFrom,
                                      uint64_t lostTo, uint32_t *tearsOut)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSROutcome_t outcome;
    uint64_t tell = SSFFSRTell(reader);
    size_t len;
    uint32_t devices = 0;
    uint32_t r;
    uint32_t j;
    bool isRead;

    *tearsOut = 0;
    r = _SSFFSRUTModelAt(tell);
    for (;;)
    {
        outcome = SSF_FSR_OUTCOME_MAX;
        isRead = SSFFSRReadRecord(vol, reader, buf, sizeof(buf), &len, &outcome);
        if (outcome == SSF_FSR_OUTCOME_DEVICE)
        {
            SSF_ASSERT((isRead == false) && (SSFFSRTell(reader) == tell));
            devices++;
            SSF_ASSERT(devices < 16u);
            continue;
        }
        if ((outcome == SSF_FSR_OUTCOME_CORRUPT) || (outcome == SSF_FSR_OUTCOME_AUTH_FAIL))
        {
            SSF_ASSERT((isRead == false) && (SSFFSRTell(reader) >= tell));
            (*tearsOut)++;
            SSF_ASSERT(*tearsOut < 16u);
            tell = SSFFSRTell(reader);
            for (; (r < _ssfFSRUTModel.count) && (_ssfFSRUTModel.offset[r] < tell); r++)
            {
                SSF_ASSERT((_ssfFSRUTModel.offset[r] >= lostFrom) &&
                           (_ssfFSRUTModel.offset[r] < lostTo));
            }
            continue;
        }
        if (r == _ssfFSRUTModel.count) break;
        SSF_ASSERT(isRead && (outcome == SSF_FSR_OUTCOME_OK) && (len == _ssfFSRUTModel.len[r]));
        for (j = 0; j < len; j++)
        { SSF_ASSERT(buf[j] == _SSFFSRUTPattern(_ssfFSRUTModel.offset[r], len, j)); }
        tell = _ssfFSRUTModel.offset[r] + SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize());
        SSF_ASSERT(SSFFSRTell(reader) == tell);
        r++;
    }
    SSF_ASSERT((isRead == false) && (outcome == SSF_FSR_OUTCOME_END));
    SSF_ASSERT(SSFFSRTell(reader) == vol->endOffset);
    return devices;
}

/* --------------------------------------------------------------------------------------------- */
/* Moves consumer 0's cursor to the second model record of vol's oldest sector, a boundary found */
/* from the head back; one byte on is inside a record.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTServiceSecond(SSFFSRVol_t *vol)
{
    uint64_t through;
    uint32_t r;

    for (r = 0; _ssfFSRUTModel.offset[r] <= vol->startOffset; r++) { }
    through = _ssfFSRUTModel.offset[r];
    SSF_ASSERT(SSFFSRService(vol, 0, through, NULL));
    SSF_ASSERT(SSFFSRServiceTell(vol, 0) == through);
    SSF_ASSERT_TEST(SSFFSRService(vol, 0, through + 1u, NULL));
}

/* Sectors of the simulator of the tests of passed-over sectors, and its flash */
#define SSF_FSR_UT_PASSED_SECTORS (6u)
static uint8_t _ssfFSRUTPassedMem[SSF_FSR_UT_PASSED_SECTORS * SSF_FSR_SECTOR_SIZE];

/* --------------------------------------------------------------------------------------------- */
/* Mounts vol on sim, a simulator of the passed-over tests, with the helpers' key; returns       */
/* Mount's result.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTPassedMount(SSFFSRVol_t *vol, SSFFSSim_t *sim)
{
    memset(vol, 0, sizeof(SSFFSRVol_t));
    if (_ssfFSRUTKeyOpt != NULL) _SSFFSRUTNextSeed();
    return SSFFSRMount(vol, sim, SSF_FSR_UT_PASSED_SECTORS, _ssfFSRUTKeyOpt,
                       (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                       (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSeed, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts sim with a fresh mounted volume of 6 sectors and an empty model, and appends model     */
/* records of len bytes until sector head is the head.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPassedStart(SSFFSRVol_t *vol, SSFFSSim_t *sim, size_t len, uint16_t head)
{
    memset(&_ssfFSRUTModel, 0, sizeof(_ssfFSRUTModel));
    SSFFSSimInit(sim, _ssfFSRUTPassedMem, sizeof(_ssfFSRUTPassedMem), SSF_FSR_UT_PASSED_SECTORS,
                 SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, NULL);
    SSF_ASSERT(SSFFSRFormat(sim, SSF_FSR_UT_PASSED_SECTORS, _ssfFSRUTKeyOpt,
                            (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                            (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSalt, NULL));
    SSF_ASSERT(_SSFFSRUTPassedMount(vol, sim));
    while (vol->head != head) _SSFFSRUTModelAppend(vol, len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i of the passed-over tests' flash has a header that decodes into hdr.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTPassedHeader(uint16_t i, SSFFSRHeader_t *hdr)
{
    return _SSFFSRHeaderDecodeForTest(&_ssfFSRUTPassedMem[(size_t)i * SSF_FSR_SECTOR_SIZE],
                                      SSF_FSR_HEADER_SIZE, hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests readers on a window with sectors passed over (LR03, LR14; C6-13, C6-14). Sector 4  */
/* of 6 never erases, and sector 5 follows sector 3. Log 0: no more. Log 1: the header of sector */
/* 5 lands though reported failed, and the same open goes on to sector 0: the headers of sectors */
/* 5 and 0 both follow sector 3. Log 2 (plain): sector 4 holds a header that follows sector 2,   */
/* as sector 3 does. Only the sector Mount reaches from the head back is in the window. A reader */
/* gets every record in order with no CORRUPT, also when one read of the header of sector 4, 5   */
/* or 0 fails; FROM_LAST, Service and Mount agree.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadPassed(void)
{
    SSFFSSim_t sim;
    SSFFSRVol_t vol;
    SSFFSRVol_t m;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t other;
    SSFFSRHeader_t bad;
    SSFFSSimCounters_t counters;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const size_t len = (SSF_FSR_MAX_RECORD / 2u) + 1u;
    uint8_t raw[SSF_FSR_RECORD_AREA];
    SSFFSROutcome_t outcome;
    uint64_t start;
    size_t readLen;
    uint32_t devices;
    uint32_t tears;
    uint32_t fired = 0;
    uint32_t given = 0;
    uint32_t at;
    uint16_t next;
    uint8_t pass;
    uint8_t log;
    uint8_t place;
    uint8_t how;
    uint8_t span;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        for (log = 0; log < 3u; log++)
        {
            if ((log == 2u) && (_ssfFSRUTKeyOpt != NULL)) continue;   /* No tag without the key */
            /* place 0: no bad read; else one read of the header of sector 4, 5 or 0 fails, */
            /* the first to the fourth the reader makes of it                               */
            for (place = 0; place < 4u; place++)
            {
                for (at = 0; at < 4u; at++)
                {
                    /* Sector 4 goes bad before it is the spare; sector 3 is filled */
                    _SSFFSRUTPassedStart(&vol, &sim, len, 2u);
                    SSF_ASSERT(SSFFSSimSetBadErase(&sim, 4u * ss));
                    while (vol.head != 3u) _SSFFSRUTModelAppend(&vol, len);
                    _SSFFSRUTModelFill(&vol, len);
                    if (log == 1u)
                    {
                        /* An open fails at the erases of sectors 4, 4 and 5; the next one */
                        /* erases 4 and 5, its header of 5 lands but is reported failed,   */
                        /* and it goes on to sector 0                                      */
                        SSFFSSimFailKindAt(&sim, 2u, SSF_FS_SIM_FAIL_CLEAN);
                        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, len, false) ==
                                   SSF_FSR_OUTCOME_DEVICE);
                        SSF_ASSERT((vol.head == 3u) && (sim.isFailArmed == false));
                        SSFFSSimFailKindAt(&sim, 2u, SSF_FS_SIM_FAIL_LATE);
                        _SSFFSRUTModelAppend(&vol, len);
                        SSF_ASSERT((vol.head == 0) && (vol.headPassed == 2u) &&
                                   (sim.isFailArmed == false));
                        SSF_ASSERT(_SSFFSRUTPassedHeader(5u, &hdr));
                        SSF_ASSERT((hdr.passed == 1u) && (hdr.sequence == (vol.headSequence - 1u)));
                    }
                    else
                    {
                        _SSFFSRUTModelAppend(&vol, len);
                        SSF_ASSERT((vol.head == 5u) && (vol.headPassed == 1u));
                    }
                    if (log == 2u)
                    {
                        /* Sector 3's header, as if written past sector 3 to sector 4 */
                        SSF_ASSERT(_SSFFSRUTPassedHeader(3u, &hdr));
                        hdr.sectorIndex = 4u;
                        hdr.passed = 1u;
                        hdr.sequence++;
                        _SSFFSRHeaderEncodeForTest(&hdr, raw, sizeof(raw));
                        SSF_ASSERT(SSFFSSimProgram(&sim, 4u * ss, raw, sizeof(raw)));
                    }
                    next = vol.head;
                    _SSFFSRUTModelFill(&vol, len);
                    _SSFFSRUTModelAppend(&vol, len);
                    SSF_ASSERT((vol.head == ((next + 1u) % SSF_FSR_UT_PASSED_SECTORS)) &&
                               (vol.headPassed == 0));
                    /* The head and 4 sectors back: 3 window sectors from sector 3, or 4 from 2 */
                    SSF_ASSERT((vol.oldest == ((log == 1u) ? 3u : 2u)) &&
                               (vol.windowCount == ((log == 1u) ? 3u : 4u)));

                    /* Every record of the window, in order; one bad read gives DEVICE at most */
                    /* once and loses nothing                                                  */
                    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
                    SSFFSSimResetCounters(&sim);
                    if (place != 0)
                    {
                        SSFFSSimReadFaultAt(&sim, ((3u + place) % SSF_FSR_UT_PASSED_SECTORS) * ss,
                                            at, SSF_FS_SIM_READ_FAULT_FAIL);
                    }
                    devices = _SSFFSRUTModelReadAll(&vol, &reader, 0, 0, &tears);
                    SSFFSSimGetCounters(&sim, &counters);
                    SSF_ASSERT(tears == 0);
                    /* DEVICE only for the first read of the header, which is not this search's */
                    SSF_ASSERT((devices <= counters.readFaults) && (counters.readFaults <= 1u));
                    SSF_ASSERT((at == 0) || (devices == 0));
                    SSF_ASSERT((place != 0) || (counters.readFaults == 0));
                    fired += (uint32_t)counters.readFaults;
                    given += devices;
                    SSFFSSimDisarm(&sim);
                    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
                    SSF_ASSERT(_SSFFSRUTModelReadAll(&vol, &reader, 0, 0, &tears) == 0);
                    SSF_ASSERT(tears == 0);
                    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
                    _SSFFSRUTModelLast(&vol, &reader);

                    /* Mount finds the same window, and its reader the same records */
                    SSF_ASSERT(_SSFFSRUTPassedMount(&m, &sim));
                    SSF_ASSERT((m.head == vol.head) && (m.oldest == vol.oldest) &&
                               (m.windowCount == vol.windowCount) &&
                               (m.startOffset == vol.startOffset) &&
                               (m.endOffset == vol.endOffset));
                    SSFFSRReaderInit(&m, &reader, SSF_FSR_FROM_OLDEST, 0);
                    SSF_ASSERT(_SSFFSRUTModelReadAll(&m, &reader, 0, 0, &tears) == 0);
                    SSF_ASSERT(tears == 0);
                    SSFFSRUnmount(&m);
                    _SSFFSRUTServiceSecond(&vol);
                    SSFFSRUnmount(&vol);
                    SSFFSSimDeInit(&sim);
                    if (place == 0) break;
                }
            }
        }

        /* A read outage of 2 to 8 reads from each read of the pass on (G2-01 of              */
        /* wip/fs_audit_6.txt): DEVICE while it lasts, and no record of the window is skipped */
        for (span = 2u; span <= 8u; span += 3u)
        {
            for (at = 0; at < 48u; at++)
            {
                _SSFFSRUTPassedStart(&vol, &sim, len, 2u);
                SSF_ASSERT(SSFFSSimSetBadErase(&sim, 4u * ss));
                while (vol.head != 3u) _SSFFSRUTModelAppend(&vol, len);
                _SSFFSRUTModelFill(&vol, len);
                _SSFFSRUTModelAppend(&vol, len);
                SSF_ASSERT((vol.head == 5u) && (vol.headPassed == 1u));
                _SSFFSRUTModelFill(&vol, len);
                _SSFFSRUTModelAppend(&vol, len);
                SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
                SSFFSSimReadOutageAt(&sim, at, span);
                (void)_SSFFSRUTModelReadAll(&vol, &reader, 0, 0, &tears);
                SSF_ASSERT(tears == 0);
                SSFFSSimDisarm(&sim);
                SSFFSRUnmount(&vol);
                SSFFSSimDeInit(&sim);
            }
        }

        /* After a loss the reader looks at the sector next to its own too. Sector 4 takes a */
        /* header that is reported failed, then does not erase: sector 5 follows sector 3    */
        /* past it. Then the header of sector 3 decays under a reader in sector 2: it loses  */
        /* sector 3, goes to sector 4, which has no record, and from there to sector 5       */
        _SSFFSRUTPassedStart(&vol, &sim, len, 3u);
        SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
        _SSFFSRUTModelFill(&vol, len);
        SSF_ASSERT(SSFFSSimSetBadErase(&sim, 4u * ss));
        SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_LATE);
        _SSFFSRUTModelAppend(&vol, len);
        SSF_ASSERT((vol.head == 5u) && (vol.headPassed == 1u) && (sim.isFailArmed == false));
        SSF_ASSERT(_SSFFSRUTPassedHeader(4u, &hdr));
        SSF_ASSERT((hdr.passed == 0) && (hdr.sequence == (vol.headSequence - 1u)));
        _SSFFSRUTModelFill(&vol, len);
        _SSFFSRUTModelAppend(&vol, len);
        SSF_ASSERT((vol.head == 0) && (vol.oldest == 2u) && (vol.windowCount == 4u));
        /* The headers of sectors 4 and 5 both follow sector 3: sector 5 is in the window */
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        SSF_ASSERT((_SSFFSRUTModelReadAll(&vol, &reader, 0, 0, &tears) == 0) && (tears == 0));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        _SSFFSRUTModelRead(&vol, &reader);
        SSF_ASSERT(_SSFFSRUTPassedHeader(3u, &hdr) && _SSFFSRUTPassedHeader(5u, &other));
        SSFFSSimFlipBit(&sim, (3u * ss) + 40u, 2u);
        SSF_ASSERT(_SSFFSRUTPassedHeader(3u, &bad) == false);
        /* Only the records of sector 3 are lost: CORRUPT on the way to sector 4 and to 5 */
        SSF_ASSERT(_SSFFSRUTModelReadAll(&vol, &reader, hdr.sectorStart, other.sectorStart,
                                         &tears) == 0);
        SSF_ASSERT(tears == 2u);
        SSFFSRUnmount(&vol);
        SSFFSSimDeInit(&sim);
        if (_ssfFSRUTKeyOpt != NULL) continue;   /* No tag without the key */

        /* As log 2, and the header of sector 5 decays (how 0), or is another good one out of    */
        /* sequence (how 1, crafted), once the reader is in sector 2 but failed reads hid the    */
        /* sector's end. The headers of sectors 3 and 4 follow sector 2, and the walk back from  */
        /* the head stops at sector 5: no next sector is found, sector 2 is lost with CORRUPT,   */
        /* and the reader goes to sector 3 (LR10, C9-08)                                         */
        for (how = 0; how < 2u; how++)
        {
            _SSFFSRUTPassedStart(&vol, &sim, len, 2u);
            SSF_ASSERT(SSFFSSimSetBadErase(&sim, 4u * ss));
            while (vol.head != 0) _SSFFSRUTModelAppend(&vol, len);
            SSF_ASSERT((vol.oldest == 2u) && (vol.windowCount == 4u));
            SSF_ASSERT(_SSFFSRUTPassedHeader(3u, &hdr) && _SSFFSRUTPassedHeader(5u, &other));
            SSF_ASSERT(other.passed == 1u);
            hdr.sectorIndex = 4u;
            hdr.passed = 1u;
            hdr.sequence++;
            _SSFFSRHeaderEncodeForTest(&hdr, raw, sizeof(raw));
            SSF_ASSERT(SSFFSSimProgram(&sim, 4u * ss, raw, sizeof(raw)));
            start = hdr.sectorStart;
            for (at = 0; ; at++)
            {
                SSF_ASSERT(at < 64u);
                SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
                SSFFSSimReadOutageAt(&sim, at, 0xfffffffful);
                if ((SSFFSRReadRecord(&vol, &reader, _ssfFSRUTSnap, SSF_FSR_MAX_RECORD, &readLen,
                                      &outcome) == false) &&
                    reader.isPosValid && (reader.sectorEnd == 0)) break;
            }
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (reader.sector == 2u));
            SSFFSSimReadOutageAt(&sim, 0, 0);
            if (how == 0) SSFFSSimFlipBit(&sim, (5u * ss) + 40u, 2u);
            else
            {
                other.sequence += 7u;
                _SSFFSRHeaderEncodeForTest(&other, &_ssfFSRUTPassedMem[5u * ss], sizeof(raw));
            }
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, _ssfFSRUTSnap, SSF_FSR_MAX_RECORD,
                                        &readLen, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_CORRUPT);
            SSF_ASSERT((SSFFSRTell(&reader) == start) && (reader.sector == 3u));
            SSF_ASSERT(_SSFFSRUTModelReadAll(&vol, &reader, start, vol.headStart, &tears) == 0);
            SSF_ASSERT(tears > 0);
            SSFFSRUnmount(&vol);
            SSFFSSimDeInit(&sim);
        }
    }
    /* Bad reads were made, and some were given as DEVICE */
    SSF_ASSERT((fired >= 16u) && (given > 0));
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads vol with reader to END, with a length query before each read, and asserts it gets       */
/* there: the reader never moves back, and moves on at every outcome but DEVICE. Returns the     */
/* number of CORRUPT.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTReadCrafted(SSFFSRVol_t *vol, SSFFSRReader_t *reader)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSROutcome_t outcome;
    uint64_t tell;
    size_t len;
    uint32_t corrupts = 0;
    uint32_t i;

    for (i = 0; ; i++)
    {
        /* More calls than the volume has records? Then the reader goes round for ever */
        SSF_ASSERT(i < (SSF_FSR_UT_PASSED_SECTORS * (SSF_FSR_SECTOR_SIZE / SSF_FSR_REC_HDR_SIZE)));
        tell = SSFFSRTell(reader);
        (void)SSFFSRReadRecord(vol, reader, NULL, 0, &len, &outcome);
        SSF_ASSERT(SSFFSRTell(reader) >= tell);
        if (outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL)
        {
            tell = SSFFSRTell(reader);
            (void)SSFFSRReadRecord(vol, reader, buf, sizeof(buf), &len, &outcome);
        }
        if (outcome == SSF_FSR_OUTCOME_END) break;
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) ? (SSFFSRTell(reader) == tell) :
                                                         (SSFFSRTell(reader) > tell));
        if (outcome == SSF_FSR_OUTCOME_CORRUPT) corrupts++;
    }
    SSF_ASSERT(SSFFSRTell(reader) == vol->endOffset);
    return corrupts;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests crafted sector headers with overlapping starts (C6-05): a sector outside the       */
/* window starts below the sector before it, or past the head. A reader is never sent there,     */
/* back to records it has read or past the end, also when the header of the window sector after  */
/* it no longer reads.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadOverlap(void)
{
    static const SSFFSRFrom_t froms[] = { SSF_FSR_FROM_OLDEST, SSF_FSR_FROM_SERVICE,
                                          SSF_FSR_FROM_LAST, SSF_FSR_FROM_END };
    SSFFSSim_t sim;
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr[4];
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const uint64_t base = 2u * (uint64_t)SSF_FSR_SECTOR_SIZE;
    uint32_t corrupts;
    uint16_t i;
    uint8_t log;
    uint8_t from;

    _ssfFSRUTKeyOpt = NULL;   /* No tag without the key */
    for (log = 0; log < 8u; log++)
    {
        for (from = 0; from < 4u; from++)
        {
            /* Sectors 0 to 3 hold records. Sector 1 is made to start below sector 0 (log 0 to  */
            /* 3) or past the end (log 4 to 7) and is not in the window: it follows sector 0,   */
            /* or skips a sequence and follows none (log 2, 3, 6, 7). Sector 2 follows sector 0 */
            /* past it, and sector 3 is the head                                                */
            _SSFFSRUTPassedStart(&vol, &sim, SSF_FSR_MAX_RECORD, 3u);
            SSFFSRUnmount(&vol);
            for (i = 0; i < 4u; i++) SSF_ASSERT(_SSFFSRUTPassedHeader(i, &hdr[i]));
            hdr[3].sectorStart = base + hdr[2].sectorStart;
            hdr[3].cursor[0] = base;
            hdr[2].sectorStart = base + hdr[1].sectorStart;
            hdr[2].passed = 1u;
            hdr[1].sectorStart = (log < 4u) ? (base - SSF_FSR_SECTOR_SIZE) : (4u * base);
            if ((log & 2u) != 0) hdr[1].flags |= SSF_FSR_HEADER_FLAG_SKIP;
            hdr[0].sectorStart = base;
            for (i = 0; i < 4u; i++)
            {
                _SSFFSRHeaderEncodeForTest(&hdr[i],
                                           &_ssfFSRUTPassedMem[(size_t)i * SSF_FSR_SECTOR_SIZE],
                                           SSF_FSR_RECORD_AREA);
            }
            SSF_ASSERT(_SSFFSRUTPassedMount(&vol, &sim));
            SSF_ASSERT((vol.head == 3u) && (vol.oldest == 0) && (vol.windowCount == 3u) &&
                       (vol.startOffset == base));

            /* In the odd logs the header of sector 2 decays once the reader is in sector 0: the */
            /* records of sector 2 are lost                                                      */
            SSFFSRReaderInit(&vol, &reader, froms[from], 0);
            if (from < 2u) _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_MAX_RECORD);
            if ((log & 1u) != 0) SSFFSSimFlipBit(&sim, (2u * SSF_FSR_SECTOR_SIZE) + 20u, 1u);
            corrupts = _SSFFSRUTReadCrafted(&vol, &reader);
            SSF_ASSERT(corrupts == ((((log & 1u) != 0) && (from < 2u)) ? 1u : 0u));
            SSFFSRUnmount(&vol);
            SSFFSSimDeInit(&sim);
        }
    }
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests readers and servicing against a model: random Appends, reads by several readers,   */
/* Services, Resets, reader restarts and remounts (section 17.3).                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadModel(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t readers[4];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    SSFFSRFrom_t from;
    uint64_t through;
    uint32_t seed = 7;
    uint32_t pump = 11;
    uint32_t op;
    uint32_t pick;
    uint32_t i;
    uint32_t n;
    uint8_t c;

    _SSFFSRUTFreshVolume(&vol);
    memset(&_ssfFSRUTModel, 0, sizeof(_ssfFSRUTModel));
    for (i = 0; i < 4u; i++)
    {
        SSFFSRReaderInit(&vol, &readers[i], (SSFFSRFrom_t)(SSF_FSR_FROM_OLDEST + (i % 4u)),
                         (uint8_t)(i % SSF_FSR_MAX_CONSUMERS));
    }
    for (op = 0; op < 6000u; op++)
    {
        /* With erases busy: a pump call or the device left to finish, on their own seed */
        if (_ssfFSRUTBusy > 0)
        {
            pump = (pump * 1103515245u) + 12345u;
            if (((pump >> 16) % 4u) == 0) SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));
            else if (((pump >> 16) % 4u) == 1u) { while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { } }
        }
        seed = (seed * 1103515245u) + 12345u;
        pick = (seed >> 8) % 100u;
        if (pick < 40u)
        {
            /* Mostly small records, some at the maximum */
            i = (seed >> 16) % 8u;
            for (n = 0; n < SSF_FSR_UT_MODEL_BATCH; n++)
            {
                _SSFFSRUTModelAppend(&vol, (i == 0) ? SSF_FSR_MAX_RECORD :
                                           (1u + ((seed >> 4) % ((SSF_FSR_MAX_RECORD / 8u) +
                                                                 1u))));
            }
        }
        else if (pick < 85u)
        {
            /* A reader reads one or more records */
            i = (seed >> 16) % 4u;
            _SSFFSRUTModelRead(&vol, &readers[i]);
            if (((seed >> 20) & 1u) != 0) _SSFFSRUTModelRead(&vol, &readers[i]);
        }
        else if (pick < 93u)
        {
            /* A consumer services through a reader's position, or a lower one (UNCHANGED) */
            c = (uint8_t)((seed >> 12) % SSF_FSR_MAX_CONSUMERS);
            through = SSFFSRTell(&readers[(seed >> 16) % 4u]);
            if (through < vol.startOffset) through = vol.startOffset;
            outcome = SSF_FSR_OUTCOME_MAX;
            SSF_ASSERT(SSFFSRService(&vol, c, through, &outcome));
            SSF_ASSERT(outcome == ((through > _ssfFSRUTModel.cursor[c]) ?
                                   SSF_FSR_OUTCOME_OK : SSF_FSR_OUTCOME_UNCHANGED));
            if (through > _ssfFSRUTModel.cursor[c]) _ssfFSRUTModel.cursor[c] = through;
            _SSFFSRUTModelCursors(&vol);
        }
        else if (pick < 94u)
        {
            /* Reset: every reader before the end is LOST next; cursors move to the end */
            SSF_ASSERT(SSFFSRReset(&vol, NULL));
            for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) _ssfFSRUTModel.cursor[c] = vol.endOffset;
            _SSFFSRUTModelCursors(&vol);
        }
        else if (pick < 97u)
        {
            /* A reader restarts from the oldest record, the end, a service cursor or the */
            /* newest data record                                                      */
            i = (seed >> 16) % 4u;
            from = (SSFFSRFrom_t)(SSF_FSR_FROM_OLDEST + ((seed >> 12) % 4u));
            SSFFSRReaderInit(&vol, &readers[i], from,
                             (uint8_t)((seed >> 4) % SSF_FSR_MAX_CONSUMERS));
            if (from == SSF_FSR_FROM_LAST) _SSFFSRUTModelLast(&vol, &readers[i]);
        }
        else
        {
            /* Remount: RAM matches Mount, cursors survive, readers resume from the cursors */
            _SSFFSRUTCheckSameAsMount(&vol);
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
            _SSFFSRUTModelCursors(&vol);
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
            _SSFFSRUTModelLast(&vol, &reader);
            for (i = 0; i < 4u; i++)
            {
                SSFFSRReaderInit(&vol, &readers[i], SSF_FSR_FROM_SERVICE,
                                 (uint8_t)(i % SSF_FSR_MAX_CONSUMERS));
            }
        }
    }
    SSF_ASSERT(vol.headSequence > (2u * SSF_FSR_UT_SECTORS));   /* The ring wrapped */
    _SSFFSRUTCheckSameAsMount(&vol);

    /* Every reader drains to the end without error */
    for (i = 0; i < 4u; i++)
    {
        while (SSFFSRTell(&readers[i]) < vol.endOffset) _SSFFSRUTModelRead(&vol, &readers[i]);
        _SSFFSRUTModelRead(&vol, &readers[i]);
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Reads with reader and asserts the outcome (and the length when not 0).                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRead(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSROutcome_t expect,
                          size_t expectLen)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    size_t len = 12345u;

    SSF_ASSERT(SSFFSRReadRecord(vol, reader, buf, sizeof(buf), &len, &outcome) ==
               (expect == SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(outcome == expect);
    if (expectLen != 0) SSF_ASSERT(len == expectLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests ReadRecord's buffer handling and CORRUPT paths (section 17.2).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadEdges(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint8_t buf[16];
    uint64_t tell;
    uint64_t start1;
    size_t len;
    uint32_t pos;
    uint16_t first;

    /* BUF_TOO_SMALL reports the length and does not move; bufSize 0 asks the length */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(5u), true);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    len = 0;
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, NULL, 0, &len, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL) && (len == SSF_FSR_UT_LEN(40u)));
    /* A non-zero buffer one byte short (a 1-byte maximum has none, S39) */
    if (SSF_FSR_UT_LEN(40u) > 1u)
    {
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf,
                                    SSF_MIN(sizeof(buf), SSF_FSR_UT_LEN(40u) - 1u), &len,
                                    NULL) == false);
        SSF_ASSERT((len == SSF_FSR_UT_LEN(40u)) && (SSFFSRTell(&reader) == 0));
    }
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(40u));
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, SSF_FSR_UT_LEN(5u) - 1u, &len,
                                &outcome) == false);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL) && (len == SSF_FSR_UT_LEN(5u)));
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, SSF_FSR_UT_LEN(5u), &len, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (len == SSF_FSR_UT_LEN(5u)));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

    /* A flipped payload bit: CORRUPT, the reader moves past it, the next record is good */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    SSFFSSimFlipBit(&_ssfFSRUTSim, SSF_FSR_RECORD_AREA + SSF_FSR_REC_HDR_SIZE + 3u, 2);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
    SSF_ASSERT(SSFFSRTell(&reader) ==
               SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_REC_CRC_SIZE));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(5u));

    /* A broken record header in the head: CORRUPT, the reader moves to the end */
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(6u), true);
    tell = SSFFSRTell(&reader);
    SSFFSSimFlipBit(&_ssfFSRUTSim, SSF_FSR_RECORD_AREA + (uint32_t)tell + 1u, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    SSFFSRUnmount(&vol);

    /* A broken record header in a closed sector: CORRUPT, the reader moves to the next sector */
    _SSFFSRUTFreshVolume(&vol);
    first = vol.head;
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(11u), true);
    _SSFFSRUTFillHead(&vol, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(12u), true);
    start1 = vol.headStart;
    SSF_ASSERT(vol.head != first);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(10u));
    pos = SSF_FSR_RECORD_AREA + (uint32_t)SSFFSRTell(&reader);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)first * SSF_FSR_SECTOR_SIZE) + pos + 2u, 5);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == start1);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(12u));
    SSFFSRUnmount(&vol);

    /* An unreadable sector header while a new reader locates its sector: DEVICE, not moved, */
    /* then CORRUPT, moved to the start of the sector after it; while moving on: the same    */
    /* (audit 2 GD04)                                                                        */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    _SSFFSRUTFillHead(&vol, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
    first = vol.head;
    _SSFFSRUTFillHead(&vol, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
    SSF_ASSERT(vol.windowCount == 3u);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(10u));
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)first * SSF_FSR_SECTOR_SIZE));
    while (SSFFSRReadRecord(&vol, &reader, NULL, 0, &len, &outcome) == false)
    {
        if (outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL)
        { _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, len); }
        else break;
    }
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (SSFFSRTell(&reader) < vol.headStart));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.headStart);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(30u));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.startOffset);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.headStart);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(30u));
    SSFFSRUnmount(&vol);

    /* A record running past its sector's logical end (the next sector starts inside it): */
    /* CORRUPT, the reader moves to the next sector (needs a record longer than the       */
    /* offset: not with tiny maximums, S39)                                               */
    if (SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(100u), SSF_FSR_REC_CRC_SIZE) >
        SSF_FSR_ROUND_UP_PU(20u))
    {
        _SSFFSRUTSimInit();
        _SSFFSRUTPutHeader(0, 1, 0);
        pos = _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 10u, 0x11u);
        _SSFFSRUTPutDataRec(0, pos, 100u, 0x22u);
        start1 = (pos - SSF_FSR_RECORD_AREA) + SSF_FSR_ROUND_UP_PU(20u);
        _SSFFSRUTPutHeader(1, 2, start1);
        pos = _SSFFSRUTPutDataRec(1, SSF_FSR_RECORD_AREA, 7u, 0x33u);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK) && (vol.windowCount == 2u));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(10u));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == start1);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(7u));
        SSFFSRUnmount(&vol);
    }
#if SSF_FSR_MAX_RECORD >= 64u
    else SSF_ERROR();   /* Always possible with ordinary maximums */
#endif

    /* An empty sector (its first record program failed) is crossed by readers */
    _SSFFSRUTBeforeOpen(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE) - 1u);
    SSFFSSimFailAt(&_ssfFSRUTSim, 1);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), false);
    SSF_ASSERT(vol.isHeadClosed && (vol.headPos == SSF_FSR_RECORD_AREA));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(21u), true);
    SSF_ASSERT(vol.windowCount == 3u);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    do { _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, 0); }
    while (SSFFSRTell(&reader) < vol.headStart);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.headStart);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(21u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSF_FSR_FROM_LAST: the reader starts at the newest data record (fsr_from_last L01). */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFromLast(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    uint64_t last;
    uint64_t through;
    uint32_t size;
    uint16_t first;
    /* Before any volume: the measurement uses the simulator */
    const uint32_t rec9 = _SSFFSRUTRecPrograms(SSF_FSR_UT_LEN(9u));

    /* No data record: as FROM_END; consumer is ignored */
    _SSFFSRUTFreshVolume(&vol);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, SSF_FSR_MAX_CONSUMERS);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

    /* Each Append makes its record the newest: read it, then END */
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(10u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    last = vol.endOffset;
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(7u), true);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == last);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(7u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

    /* The reader then follows later Appends */
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(3u), true);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(3u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

    /* Mount finds the newest data record in the head (L03) */
    last = vol.endOffset - SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(3u), _SSFFSRUTCheckSize());
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    _SSFFSRUTCheckLast(&vol, last, SSF_FSR_UT_LEN(3u));

    /* Service records after the newest data record are not data (L02) */
    last = vol.endOffset - SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(3u), _SSFFSRUTCheckSize());
    through = vol.endOffset;
    SSF_ASSERT(SSFFSRService(&vol, 0, through, NULL));
    SSF_ASSERT(vol.endOffset > through);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == last);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(3u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

    /* Mount: the head's last record is a service record, the newest data is before it (L03) */
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    _SSFFSRUTCheckLast(&vol, last, SSF_FSR_UT_LEN(3u));

    /* A failed Append leaves the newest; the next one opens a sector and is the newest */
    SSFFSSimFailKindAt(&_ssfFSRUTSim, rec9 - 1u, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(9u), false) == SSF_FSR_OUTCOME_DEVICE);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == last);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(3u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    first = vol.head;
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(11u), true);
    SSF_ASSERT(vol.head != first);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.headStart);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(11u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

    /* After Reset: no data, END (not LOST) */
    SSF_ASSERT(SSFFSRReset(&vol, NULL));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    SSFFSRUnmount(&vol);

    /* Data in two sectors, then one service record per record boundary until the ring drops */
    /* the newest data record: no data left, END (not LOST)                                  */
    _SSFFSRUTFreshVolume(&vol);
    size = SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize());
    first = vol.head;
    while ((vol.head == first) || ((SSF_FSR_SECTOR_SIZE - vol.headPos) >= size))
    { _SSFFSRUTAppendRec(&vol, 1u, true); }
    SSF_ASSERT(vol.head == ((first + 1u) % SSF_FSR_UT_SECTORS));
    last = vol.endOffset - size;
    for (through = size; (through <= (last + size)) && (vol.startOffset <= last); through += size)
    { SSF_ASSERT(SSFFSRService(&vol, 0, through, NULL)); }
    SSF_ASSERT(vol.startOffset > last);
    SSF_ASSERT(vol.startOffset < vol.endOffset);   /* Service records remain: not the end */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
    SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);   /* As FROM_END (L06) */
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Fresh volume with 1-byte data records filling sectors A (the first head) and B; *lastBOut is  */
/* the newest record, *startBOut B's start, *throughOut the first record boundary to service.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTLastSetup(SSFFSRVol_t *vol, uint64_t *lastBOut, uint64_t *startBOut,
                               uint64_t *throughOut)
{
    const uint32_t size = SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize());
    uint16_t first;

    _SSFFSRUTFreshVolume(vol);
    first = vol->head;
    while ((vol->head == first) || ((SSF_FSR_SECTOR_SIZE - vol->headPos) >= size))
    {
        /* Fills the first sector and stops in the next: a size that is not the library's */
        /* fails here rather than turning the ring forever (audit 7 R02)                   */
        SSF_ASSERT((vol->head == first) || (vol->head == ((first + 1u) % SSF_FSR_UT_SECTORS)));
        _SSFFSRUTAppendRec(vol, 1u, true);
    }
    SSF_ASSERT(vol->head == ((first + 1u) % SSF_FSR_UT_SECTORS));
    *lastBOut = vol->endOffset - size;
    *startBOut = vol->headStart;
    *throughOut = size;
}

/* --------------------------------------------------------------------------------------------- */
/* Services one record boundary at a time (from *through) until head is sector i, then extra     */
/* more; every boundary is at or before dataEnd.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTServiceUntil(SSFFSRVol_t *vol, uint64_t *through, uint64_t dataEnd,
                                  uint16_t i, uint32_t extra)
{
    const uint32_t size = SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize());

    while (vol->head != i)
    {
        SSF_ASSERT(*through <= dataEnd);
        SSF_ASSERT(SSFFSRService(vol, 0, *through, NULL));
        *through += size;
    }
    for (; extra > 0; extra--)
    {
        SSF_ASSERT(*through <= dataEnd);
        SSF_ASSERT(SSFFSRService(vol, 0, *through, NULL));
        *through += size;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Breaks the record header at logical offset in sector i (logical start start).                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTBreakRecHdr(uint16_t i, uint64_t start, uint64_t offset)
{
    /* Bit 0 of the type byte (0xa5): the header no longer decodes */
    SSFFSSimFlipBit(&_ssfFSRUTSim, (uint32_t)(i * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA +
                    (uint32_t)(offset - start) + 2u, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an older sector whose records from the third on read erased, as a cut erase can    */
/* leave it (LR03, LR07): a reader gets CORRUPT there, once, then the next sector's records.     */
/* With every record of the sector erased, a reader at a service cursor in it gets it too (G2-02 */
/* of wip/fs_audit_6.txt).                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTErasedRest(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    uint64_t start;
    uint64_t cut = 0;
    uint32_t pos;
    uint16_t b;
    uint16_t n = 0;
    uint8_t key;

    for (key = 0; key < (1u + SSF_FSR_ENABLE_ENCRYPTION); key++)
    {
        _ssfFSRUTKeyOpt = (key != 0u) ? _ssfFSRUTKey : NULL;
        _SSFFSRUTFreshVolume(&vol);
        b = vol.head;
        start = vol.headStart;
        for (n = 0; vol.head == b; n++)
        {
            if (n == 2u) cut = vol.endOffset;
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(12u), true);
        }
        SSF_ASSERT(n > 3u);
        pos = SSF_FSR_RECORD_AREA + (uint32_t)(cut - start);
        memset(&_ssfFSRUTMem[((size_t)b * SSF_FSR_SECTOR_SIZE) + pos], 0xff,
               SSF_FSR_SECTOR_SIZE - pos);
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(12u));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(12u));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(12u));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

        /* The erase took the first two records too; consumer 0 had serviced them */
        SSF_ASSERT(SSFFSRService(&vol, 0, cut, NULL));
        memset(&_ssfFSRUTMem[((size_t)b * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA], 0xff,
               SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == cut);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(12u));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
    _ssfFSRUTKeyOpt = NULL;
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit tests record headers forged without the key in a service cursor's sector (LS03): the     */
/* first shorter than the record there, a second at its end that reaches past the cursor. Mount  */
/* lowers the cursor to the sector's start, which its header gives, not to the forged boundary.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTForgedCursor(void)
{
    SSFFSRVol_t vol;
    SSFFSRRecHdr_t hdr;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const uint16_t len = (uint16_t)SSF_FSR_UT_LEN(40u);
    uint64_t start;
    uint64_t through = 0;
    uint32_t base;
    uint32_t shortSize;
    uint16_t b;
    uint16_t n;

    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    shortSize = SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize());
    /* Is a record of one byte as long as the test's? Then no boundary can be forged */
    if (shortSize != SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize()))
    {
        _SSFFSRUTFreshVolume(&vol);
        b = vol.head;
        start = vol.headStart;
        for (n = 0; vol.head == b; n++)
        {
            _SSFFSRUTAppendRec(&vol, len, true);
            if (n == 0u) through = vol.endOffset;
        }
        SSF_ASSERT(n > 2u);
        SSF_ASSERT(SSFFSRService(&vol, 0, through, NULL));
        SSFFSRUnmount(&vol);

        base = ((uint32_t)b * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA;
        hdr.type = SSF_FSR_REC_TYPE_DATA;
        hdr.consumer = 0;
        hdr.length = 1u;
        _SSFFSRRecHdrEncodeForTest(&hdr, &_ssfFSRUTMem[base], SSF_FSR_REC_HDR_SIZE);
        hdr.length = len;
        _SSFFSRRecHdrEncodeForTest(&hdr, &_ssfFSRUTMem[base + shortSize], SSF_FSR_REC_HDR_SIZE);

        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == start);
        SSF_ASSERT(SSFFSRService(&vol, 0, SSFFSRServiceTell(&vol, 0), NULL));
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
    _ssfFSRUTKeyOpt = keyOpt;
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests FROM_LAST after Mount: a newest data record that fails its check (fsr_from_last    */
/* L05, LD04 a); with no data record in the head, the walk back through older window sectors     */
/* (L04, LD01 a, LD02 a).                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFromLastWalk(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint64_t lastB;
    uint64_t startB;
    uint64_t through;
    uint32_t size;
    uint32_t pos;
    uint16_t b;
    uint16_t h;
    uint32_t k;
    uint8_t pass;
    uint8_t bit;
    bool isMoved;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        size = SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize());

        /* LD04: the newest data record fails its check (a service record follows, so Mount */
        /* does not check it): FROM_LAST still starts there, CORRUPT or AUTH_FAIL, then END  */
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(12u), true);
        lastB = vol.endOffset;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(12u), true);
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        pos = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA +
              (uint32_t)(lastB - vol.headStart) + SSF_FSR_REC_HDR_SIZE;
        while (_ssfFSRUTMem[pos] == 0) pos++;     /* A payload or check byte with a 1 bit */
        bit = 0;
        while ((_ssfFSRUTMem[pos] & (1u << bit)) == 0) bit++;
        SSFFSSimFlipBit(&_ssfFSRUTSim, pos, bit);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == lastB);
        _SSFFSRUTRead(&vol, &reader, (_ssfFSRUTKeyOpt == NULL) ? SSF_FSR_OUTCOME_CORRUPT :
                      SSF_FSR_OUTCOME_AUTH_FAIL, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
        SSFFSRUnmount(&vol);

        /* Audit 2 R03: the last data record torn (S29), then only a Service (an empty head, */
        /* S33): Mount's walk must drop the torn record as the head scan did              */
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        lastB = vol.endOffset;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        pos = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA +
              (uint32_t)(vol.endOffset - vol.headStart) + SSF_FSR_REC_HDR_SIZE;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        while (_ssfFSRUTMem[pos] == 0) pos++;     /* A payload or check byte with a 1 bit */
        bit = 0;
        while ((_ssfFSRUTMem[pos] & (1u << bit)) == 0) bit++;
        SSFFSSimFlipBit(&_ssfFSRUTSim, pos, bit);
        /* Only its first program landed, so the head closes there (F9-03) */
        pos = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
        k = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), _SSFFSRUTCheckSize());
        memset(&_ssfFSRUTMem[pos - k + SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE)], 0xff,
               k - SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE));
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadTorn);
        _SSFFSRUTCheckLast(&vol, lastB, SSF_FSR_UT_LEN(10u));
        b = vol.head;
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        SSF_ASSERT((vol.head != b) && (vol.headPos == SSF_FSR_RECORD_AREA));
        _SSFFSRUTCheckSameAsMount(&vol);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == lastB);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(10u));
        _SSFFSRUTRead(&vol, &reader, (_ssfFSRUTKeyOpt == NULL) ? SSF_FSR_OUTCOME_CORRUPT :
                      SSF_FSR_OUTCOME_AUTH_FAIL, 0);   /* The torn record, once */
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
        SSFFSRUnmount(&vol);

        /* Head C empty (header only, S33), then holding a service record: newest in B */
        _SSFFSRUTLastSetup(&vol, &lastB, &startB, &through);
        b = vol.head;
        _SSFFSRUTServiceUntil(&vol, &through, lastB + size, (uint16_t)((b + 1u) %
                              SSF_FSR_UT_SECTORS), 0);
        SSF_ASSERT(vol.headPos == SSF_FSR_RECORD_AREA);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        _SSFFSRUTCheckLast(&vol, lastB, 1u);
        _SSFFSRUTServiceUntil(&vol, &through, lastB + size, vol.head, 1u);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        _SSFFSRUTCheckLast(&vol, lastB, 1u);

        /* Two sectors back: head D, C holds only service records, A has left the window */
        _SSFFSRUTServiceUntil(&vol, &through, lastB + size, (uint16_t)((b + 2u) %
                              SSF_FSR_UT_SECTORS), 1u);
        SSF_ASSERT((vol.windowCount == 3u) && (vol.startOffset == startB));
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        _SSFFSRUTCheckLast(&vol, lastB, 1u);

        /* LD02: a broken header after the newest record before it: that record, CORRUPT */
        _SSFFSRUTBreakRecHdr(b, startB, lastB);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == (lastB - size));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, 1u);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

        /* No data record before the break in B and none older in the window: END */
        _SSFFSRUTBreakRecHdr(b, startB, startB);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

        /* After Reset and Mount: no data, END */
        SSF_ASSERT(SSFFSRReset(&vol, NULL));
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
        SSFFSRUnmount(&vol);

        /* Audit FS FSR-3: an empty head torn (no data record anywhere), then an Append opens */
        /* the next sector past the torn rest and fails: FROM_LAST starts at the new end, END */
        isMoved = false;
        /* Ops 0 and 1, the erase and the header program, are tried again (F7-03) */
        for (k = 2; (k < 8u) && (isMoved == false); k++)
        {
            _SSFFSRUTFreshVolume(&vol);
            h = vol.head;
            SSFFSSimFlipBit(&_ssfFSRUTSim, (uint32_t)(h * SSF_FSR_SECTOR_SIZE) +
                            SSF_FSR_RECORD_AREA + (uint32_t)(vol.endOffset - vol.headStart) +
                            2u, 0);
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSF_ASSERT(vol.isHeadTorn);
            startB = vol.endOffset;
            SSFFSSimFailAt(&_ssfFSRUTSim, k);
            SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), false) ==
                       SSF_FSR_OUTCOME_DEVICE);
            isMoved = (vol.head != h) && (vol.endOffset > startB);
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
            SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);
            _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
            SSFFSRUnmount(&vol);
        }
        SSF_ASSERT(isMoved);

        /* B's first record header broken, head C: the walk goes on to A's newest record */
        _SSFFSRUTLastSetup(&vol, &lastB, &startB, &through);
        _SSFFSRUTServiceUntil(&vol, &through, lastB + size, (uint16_t)((b + 1u) %
                              SSF_FSR_UT_SECTORS), 1u);
        _SSFFSRUTBreakRecHdr(b, startB, startB);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == (startB - size));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, 1u);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
        SSFFSRUnmount(&vol);

        /* B's sector header fails once on the walk's read (Mount read it twice before: the */
        /* head search and the window walk): read again, the newest in B (audit 3 HD01 a)   */
        _SSFFSRUTLastSetup(&vol, &lastB, &startB, &through);
        _SSFFSRUTServiceUntil(&vol, &through, lastB + size, (uint16_t)((b + 2u) %
                              SSF_FSR_UT_SECTORS), 1u);
        SSFFSRUnmount(&vol);
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)(b * SSF_FSR_SECTOR_SIZE), 2u,
                            SSF_FS_SIM_READ_FAULT_FAIL);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.windowCount == 3u);
        _SSFFSRUTCheckLast(&vol, lastB, 1u);
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
    _ssfFSRUTKeyOpt = keyOpt;
}

static void _SSFFSRUTRewriteHeader(uint16_t i, const SSFFSRHeader_t *hdr);

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a Service that changes nothing never traps, even on a crafted cursor inside a */
/* record (ssffsr audit 2 R04, plan G00).                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTServiceCrafted(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    SSFFSROutcome_t outcome;
    uint8_t *p;

    /* A CRC-valid head header whose cursor 0 is inside the first record */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    p = &_ssfFSRUTMem[(size_t)vol.head * SSF_FSR_SECTOR_SIZE];
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(p, SSF_FSR_HEADER_SIZE, &hdr));
    hdr.cursor[0] = 5u;
    _SSFFSRHeaderEncodeForTest(&hdr, p, SSF_FSR_RECORD_AREA);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == 0);       /* Moved down to a boundary (USE-02) */

    /* The consumer services its own cursor, or an unread reader's position: UNCHANGED */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRService(&vol, 0, SSFFSRTell(&reader), &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_UNCHANGED);
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRService(&vol, 0, SSFFSRServiceTell(&vol, 0), &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_UNCHANGED);
    SSFFSRUnmount(&vol);

    /* The header of an old sector decays while mounted: an offset in it cannot be checked, and */
    /* a Service through a reader's position there is taken, it does not trap (C03, C9-08)      */
    _SSFFSRUTFreshVolume(&vol);
    while (vol.windowCount < 2u) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_MAX_RECORD);
    SSF_ASSERT(SSFFSRTell(&reader) <= vol.headStart);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)vol.oldest * SSF_FSR_SECTOR_SIZE) + 20u, 0);
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRService(&vol, 0, SSFFSRTell(&reader), &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == SSFFSRTell(&reader));
    SSFFSRUnmount(&vol);

#if SSF_FSR_PROGRAM_UNIT == 1
    {
        uint8_t junk[4] = { 0 };
        uint64_t cur;
        uint32_t rem;
        uint32_t len;
        uint16_t old;

        /* I04: records end 4 bytes before the sector end, then junk (a tear: the next sector */
        /* starts at the full end). An offset inside those 4 bytes is no boundary, and the   */
        /* check must not read across the sector end (a fault armed there would hide it)     */
        _SSFFSRUTFreshVolume(&vol);
        for (;;)
        {
            rem = (SSF_FSR_SECTOR_SIZE - 4u) - vol.headPos;
            if (rem == 0) break;
            len = rem - 12u;
            /* With a tiny maximum (S39) 1-byte records fill it, 13 bytes each, once Service */
            /* records of 20 bytes have made the rest a multiple                             */
            if (SSF_FSR_MAX_RECORD < 14u)
            {
                if ((rem % 13u) != 0)
                {
                    _SSFFSRUTAppendRec(&vol, 1u, true);
                    SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
                    continue;
                }
                len = 1u;
            }
            else if (len > SSF_FSR_MAX_RECORD)
            { len = ((rem - 12u - SSF_FSR_MAX_RECORD) >= 13u) ? SSF_FSR_MAX_RECORD :
                    (SSF_FSR_MAX_RECORD - 13u); }
            _SSFFSRUTAppendRec(&vol, len, true);
        }
        old = vol.head;
        cur = vol.endOffset;
        SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, ((uint32_t)old * SSF_FSR_SECTOR_SIZE) +
                                   SSF_FSR_SECTOR_SIZE - sizeof(junk), junk, sizeof(junk)));
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadTorn);
        _SSFFSRUTAppendRec(&vol, 1u, true);
        SSF_ASSERT((vol.head != old) && (vol.headStart == (cur + 4u)));
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE, 0,
                            SSF_FS_SIM_READ_FAULT_FAIL);
        SSF_ASSERT_TEST(SSFFSRService(&vol, 0, cur + 2u, NULL));
        SSF_ASSERT(_ssfFSRUTSim.isReadFaultArmed);
        SSFFSSimDisarm(&_ssfFSRUTSim);
        SSFFSRUnmount(&vol);

        /* A cursor of the head's header inside those 4 bytes: Mount moves it down to the last */
        /* boundary before them (LR08, C6-08)                                                  */
        SSF_ASSERT(_SSFFSRUTGetHeader((uint16_t)((old + 1u) % SSF_FSR_UT_SECTORS), &hdr));
        hdr.cursor[0] = cur + 2u;
        _SSFFSRUTRewriteHeader((uint16_t)((old + 1u) % SSF_FSR_UT_SECTORS), &hdr);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT((vol.head != old) && (SSFFSRServiceTell(&vol, 0) == cur));
        SSFFSRUnmount(&vol);
    }
#endif /* SSF_FSR_PROGRAM_UNIT */
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a header cursor crafted to point inside a record, at bytes of the app's own   */
/* payload that decode as a record header, is moved down to a record boundary at Mount: a       */
/* consumer that reads from its cursor and services each Tell() never asserts (crypto audit     */
/* USE-02). Unencrypted volumes only: an encrypted volume's header is authenticated (USE-06).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCraftedCursor(void)
{
    static uint8_t data[SSF_FSR_MAX_RECORD];
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const size_t len = SSF_FSR_UT_LEN(40u);
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    SSFFSRRecHdr_t rec;
    SSFFSROutcome_t outcome;
    uint64_t start;
    uint64_t tell;
    size_t n;
    uint8_t *p;
    uint32_t k;

    /* The planted record (1 byte of payload) must fit inside the real one's payload */
    if (SSF_FSR_RECORD_SIZE(1u, SSF_FSR_REC_CRC_SIZE) > len) return;
    _ssfFSRUTKeyOpt = NULL;

    /* Two records; the first one's payload starts with a CRC-valid record header */
    _SSFFSRUTFreshVolume(&vol);
    memset(data, 0x5au, sizeof(data));
    rec.length = 1u;
    rec.type = SSF_FSR_REC_TYPE_DATA;
    rec.consumer = 0;
    _SSFFSRRecHdrEncodeForTest(&rec, data, SSF_FSR_REC_HDR_SIZE);
    start = vol.endOffset;
    SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
    SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
    p = &_ssfFSRUTMem[(size_t)vol.head * SSF_FSR_SECTOR_SIZE];
    SSFFSRUnmount(&vol);

    /* The head header's cursor 0 rewritten to the planted header, CRC fixed */
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(p, SSF_FSR_HEADER_SIZE, &hdr));
    hdr.cursor[0] = start + SSF_FSR_REC_HDR_SIZE;
    _SSFFSRHeaderEncodeForTest(&hdr, p, SSF_FSR_RECORD_AREA);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == start);

    /* The consumer reads from its cursor and services through each Tell(): no assert */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    for (k = 0; k < 2u; k++)
    {
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &n, &outcome));
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (n == len) &&
                   (memcmp(buf, data, len) == 0));
        tell = SSFFSRTell(&reader);
        SSF_ASSERT(SSFFSRService(&vol, 0, tell, NULL));
        SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == tell);
    }
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &n, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
    SSFFSRUnmount(&vol);

    /* A cursor inside the second record's check moves to the second record's start */
    _SSFFSRUTFreshVolume(&vol);
    SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
    tell = vol.endOffset;
    SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
    p = &_ssfFSRUTMem[(size_t)vol.head * SSF_FSR_SECTOR_SIZE];
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRHeaderDecodeForTest(p, SSF_FSR_HEADER_SIZE, &hdr));
    hdr.cursor[0] = tell + SSF_FSR_REC_HDR_SIZE + len + 1u;
    _SSFFSRHeaderEncodeForTest(&hdr, p, SSF_FSR_RECORD_AREA);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == tell);
    SSFFSRUnmount(&vol);

    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Appends 100-byte records (smaller at small maximums) until the next one opens a sector.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFillToOpen(SSFFSRVol_t *vol)
{
    const uint32_t size = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(100u), _SSFFSRUTCheckSize());

    while ((vol->isHeadClosed == false) && ((SSF_FSR_SECTOR_SIZE - vol->headPos) >= size))
    { _SSFFSRUTAppendRec(vol, SSF_FSR_UT_LEN(100u), true); }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the window a sector open keeps, and read failures while working it out or while    */
/* Mount walks it (ssffsr audit 2 R01, plan G02).                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOpenWindow(void)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t counters;
    uint8_t buf[SSF_FSR_HEADER_SIZE];
    uint16_t next;

    /* A window with room grows by the new sector and reads no header */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillToOpen(&vol);
    SSF_ASSERT(vol.windowCount == 1u);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE, 0,
                        SSF_FS_SIM_READ_FAULT_FAIL);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    SSF_ASSERT((vol.windowCount == 2u) && (vol.startOffset == 0));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT(counters.readFaults == 0);
    SSF_ASSERT(SSFFSSimRead(&_ssfFSRUTSim, (uint32_t)vol.oldest * SSF_FSR_SECTOR_SIZE, buf,
                            sizeof(buf)) == false);   /* The fault was still armed */
    _SSFFSRUTCheckSameAsMount(&vol);

    /* A full window: the open reads the next-oldest header first; a read that fails once */
    /* is read again                                                                       */
    while (vol.windowCount < (SSF_FSR_UT_SECTORS - 1u))
    {
        _SSFFSRUTFillToOpen(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    }
    _SSFFSRUTFillToOpen(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    if (vol.spareState == SSF_FSR_SPARE_ERASING) SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));
    next = (uint16_t)((vol.oldest + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)next * SSF_FSR_SECTOR_SIZE, 0,
                        SSF_FS_SIM_READ_FAULT_FAIL);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);   /* Read again (audit 3 HD02) */
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT(counters.readFaults == 1u);
    SSF_ASSERT((vol.windowCount == (SSF_FSR_UT_SECTORS - 1u)) && (vol.oldest == next));
    _SSFFSRUTCheckSameAsMount(&vol);

    /* The next-oldest header never reads back: as one that decayed (below) */
    _SSFFSRUTFillToOpen(&vol);
    next = (uint16_t)((vol.oldest + 1u) % SSF_FSR_UT_SECTORS);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)next * SSF_FSR_SECTOR_SIZE));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    SSF_ASSERT(vol.windowCount == (SSF_FSR_UT_SECTORS - 2u));
    _SSFFSRUTCheckMountCloses(&vol);
    while (vol.windowCount < (SSF_FSR_UT_SECTORS - 1u))
    {
        _SSFFSRUTFillToOpen(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    }

    /* The next-oldest header decayed: the window ends after it, as Mount finds it */
    _SSFFSRUTFillToOpen(&vol);
    next = (uint16_t)((vol.oldest + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)next * SSF_FSR_SECTOR_SIZE) + 4u, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    SSF_ASSERT(vol.windowCount == (SSF_FSR_UT_SECTORS - 2u));
    _SSFFSRUTCheckSameAsMount(&vol);

    /* A Reset at an empty head (S33) keeps it: the window comes from a walk, before any flash */
    /* activity; a header read that fails once there is read again (audit 3 HD02)              */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillToOpen(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    _SSFFSRUTFillToOpen(&vol);
    while ((SSF_FSR_SECTOR_SIZE - vol.headPos) >= SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize()))
    { _SSFFSRUTAppendRec(&vol, 1u, true); }
    next = vol.head;
    SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
    SSF_ASSERT((vol.head != next) && (vol.headPos == SSF_FSR_RECORD_AREA) &&
               (vol.windowCount == 3u));
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    if (vol.spareState == SSF_FSR_SPARE_ERASING) SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)next * SSF_FSR_SECTOR_SIZE, 0,
                        SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSRReset(&vol, NULL));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT(counters.readFaults == 1u);
    SSF_ASSERT((vol.windowCount == 2u) && (vol.startOffset == vol.endOffset));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* Mount: a window header read that fails once is read again (audit 3 HD02) */
    _SSFFSRUTFreshVolume(&vol);
    while (vol.windowCount < (SSF_FSR_UT_SECTORS - 1u))
    {
        _SSFFSRUTFillToOpen(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    }
    next = vol.oldest;
    SSFFSRUnmount(&vol);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)next * SSF_FSR_SECTOR_SIZE, 1u,
                        SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.windowCount == (SSF_FSR_UT_SECTORS - 1u));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Reads every record from the oldest with a new reader; a DEVICE leaves the reader where it was */
/* and the read is tried again. Returns the records read; *devicesOut counts the DEVICEs.        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTReadAllRetry(SSFFSRVol_t *vol, uint32_t *devicesOut)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t at;
    uint32_t count = 0;
    size_t len;

    *devicesOut = 0;
    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        at = SSFFSRTell(&reader);
        outcome = SSF_FSR_OUTCOME_MAX;
        if (SSFFSRReadRecord(vol, &reader, buf, sizeof(buf), &len, &outcome))
        {
            SSF_ASSERT(len == SSF_FSR_UT_LEN(100u));
            count++;
            continue;
        }
        if (outcome == SSF_FSR_OUTCOME_END) break;
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
        SSF_ASSERT(SSFFSRTell(&reader) == at);
        (*devicesOut)++;
    }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the flash address of record j of a stream that fills sector a, then sector b, with    */
/* per records of size bytes each.                                                               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTRecAt(uint16_t a, uint16_t b, uint32_t per, uint32_t size, uint32_t j)
{
    SSF_ASSERT(j < (2u * per));
    if (j < per) return ((uint32_t)a * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA + (j * size);
    return ((uint32_t)b * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA + ((j - per) * size);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a port read that fails in ReadRecord gives DEVICE with the reader not moved,  */
/* wherever it fails (ssffsr audit 2 R02, plan G03).                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadDevice(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint32_t size;
    uint32_t at[8];
    uint32_t skip[8];
    uint32_t total;
    uint32_t devices;
    uint32_t per;
    uint32_t idx;
    uint16_t a;
    uint16_t b;
    uint8_t pass;
    uint8_t k;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

        /* Window A, B full, head C with three records (two if only two fit) */
        size = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(100u), _SSFFSRUTCheckSize());
        per = (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) / size;   /* Records in a sector */
        SSF_ASSERT(per >= 2u);
        _SSFFSRUTFreshVolume(&vol);
        a = vol.head;
        _SSFFSRUTFillToOpen(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
        b = vol.head;
        _SSFFSRUTFillToOpen(&vol);
        for (k = 0; k < SSF_MIN(3u, per); k++)
        { _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true); }
        SSF_ASSERT(vol.windowCount == 3u);
        total = _SSFFSRUTReadAllRetry(&vol, &devices);
        SSF_ASSERT((total == (uint32_t)((vol.endOffset - vol.startOffset) / size)) &&
                   (devices == 0));

        /* A's header (the sector search), B's header (A's end, then the move to B), a record */
        /* header, payload and check in A, a record header and payload in the head           */
        at[0] = (uint32_t)a * SSF_FSR_SECTOR_SIZE; skip[0] = 0;
        at[1] = (uint32_t)b * SSF_FSR_SECTOR_SIZE; skip[1] = 1u;
        at[2] = (uint32_t)b * SSF_FSR_SECTOR_SIZE; skip[2] = 2u;
        idx = SSF_MIN(2u, per - 1u);                     /* A's third record, or its last */
        at[3] = _SSFFSRUTRecAt(a, b, per, size, idx); skip[3] = 0;
        at[4] = at[3] + SSF_FSR_REC_HDR_SIZE + 1u; skip[4] = 0;
        at[5] = at[3] + SSF_FSR_REC_HDR_SIZE + SSF_FSR_UT_LEN(100u); skip[5] = 0;
        at[6] = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA + size;
        skip[6] = 0;
        at[7] = at[6] + SSF_FSR_REC_HDR_SIZE + 3u; skip[7] = 0;
        for (k = 0; k < 8u; k++)
        {
            SSFFSSimReadFaultAt(&_ssfFSRUTSim, at[k], skip[k], SSF_FS_SIM_READ_FAULT_FAIL);
            SSF_ASSERT(_SSFFSRUTReadAllRetry(&vol, &devices) == total);
            SSF_ASSERT(devices == 1u);
        }

        /* A second failure in the retry at another read is DEVICE again, not damage: a  */
        /* sector search then a record header; a head record header then its payload      */
        /* (audit 3 R02)                                                                  */
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, at[0], 0, SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, at[0] + SSF_FSR_RECORD_AREA, 0,
                            SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == vol.startOffset);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(100u));
        while (SSFFSRTell(&reader) < (vol.headStart + size))
        { _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(100u)); }
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, at[6], 0, SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, at[7], 0, SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == (vol.headStart + size));
        for (k = 1; k < SSF_MIN(3u, per); k++)
        { _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(100u)); }
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);

        /* A read that succeeds clears the retry: the next failure is DEVICE again (GD04) */
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        for (k = 0; k < idx; k++)
        { _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(100u)); }
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, at[3], 0, SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(100u));
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, _SSFFSRUTRecAt(a, b, per, size, idx + 1u), 0,
                            SSF_FS_SIM_READ_FAULT_FAIL);
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == (vol.startOffset + ((idx + 1u) * size)));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(100u));

        /* A record header that never reads back: DEVICE, then CORRUPT and its sector's rest */
        /* skipped                                                                           */
        SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim,
                                         _SSFFSRUTRecAt(a, b, per, size, idx + 2u)));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE, 0);
        SSF_ASSERT(SSFFSRTell(&reader) == (vol.startOffset + ((idx + 2u) * size)));
        _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT, 0);
        SSF_ASSERT(SSFFSRTell(&reader) > (vol.startOffset + ((idx + 2u) * size)));
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a torn record reads as damage once, however many bytes it leaves at the       */
/* sector's end: where no record header fits there is nothing to lose (ssffsr audit FSR-10).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTTornOnce(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint32_t over;
    uint32_t room;
    uint32_t gap;
    uint32_t gaps;
    uint32_t pos;
    uint32_t bit;
    uint32_t at;
    uint8_t pass;
    uint8_t part;
    size_t len;
    bool isOpen;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        over = SSF_FSR_REC_HDR_SIZE + _SSFFSRUTCheckSize();
        gaps = 0;
        for (at = 0; at < (4u * SSF_FSR_REC_HDR_SIZE); at += SSF_FSR_PROGRAM_UNIT)
        {
            part = (uint8_t)(at / (2u * SSF_FSR_REC_HDR_SIZE));
            gap = at % (2u * SSF_FSR_REC_HDR_SIZE);
            /* The head's last record ends gap bytes before the sector's end */
            _SSFFSRUTFreshVolume(&vol);
            _SSFFSRUTFillHead(&vol, over + 40u);
            room = SSF_FSR_SECTOR_SIZE - vol.headPos;
            if (room < (over + gap + 1u)) continue;
            len = room - over - gap;
            if (len > SSF_FSR_MAX_RECORD) continue;
            pos = vol.headPos;
            _SSFFSRUTAppendRec(&vol, len, true);
            SSF_ASSERT(vol.headPos == (SSF_FSR_SECTOR_SIZE - gap));
            gaps++;

            /* As after a cut, its payload is bad (part 0) or only its first program landed (1) */
            SSFFSRUnmount(&vol);
            for (bit = 0; bit < 8u; bit++)
            { SSFFSSimFlipBit(&_ssfFSRUTSim, pos + SSF_FSR_REC_HDR_SIZE, (uint8_t)bit); }
            isOpen = (part == 0) && _SSFFSRUTIsTornOpen(len);
            if (part == 1u)
            {
                bit = SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE);
                memset(&_ssfFSRUTMem[pos + bit], 0xff,
                       SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize()) - bit);
            }
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSF_ASSERT((vol.isHeadTorn == (isOpen == false)) && (vol.isHeadClosed != isOpen));
            SSF_ASSERT(vol.headPos == (isOpen ? (SSF_FSR_SECTOR_SIZE - gap) : pos));

            /* A reader meets the damage once, then the record after it */
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
            _SSFFSRUTAppendRec(&vol, 1u, true);
            SSF_ASSERT(vol.head == (uint16_t)((isOpen && (gap >=
                       SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize()))) ? 0 : 1u));
            while (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome)) { }
            SSF_ASSERT(outcome == (vol.encrypted ? SSF_FSR_OUTCOME_AUTH_FAIL :
                                   SSF_FSR_OUTCOME_CORRUPT));
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome));
            SSF_ASSERT((len == 1u) && (SSFFSRTell(&reader) == vol.endOffset));
            SSFFSRUnmount(&vol);
        }
        /* Records of 40 bytes can end anywhere; the shortest maximums may reach no gap */
        SSF_ASSERT((gaps > 0) || (SSF_FSR_MAX_RECORD < 40u));
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that cuts in the body of a record cost that record only: boot after boot, each cut */
/* in its Append's second program, the head goes on and no old record is dropped (F9-03). A cut  */
/* in the first program, which holds the header, closes the head: a header that reads good may   */
/* have weak bits, and would hide the records after it once they read otherwise.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTTornGoesOn(void)
{
    static const SSFFSSimCut_t kinds[] = { SSF_FS_SIM_CUT_TORN, SSF_FS_SIM_CUT_PREFIX,
                                           SSF_FS_SIM_CUT_NEARLY_DONE,
                                           SSF_FS_SIM_CUT_UNREADABLE };
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    static uint8_t img[sizeof(_ssfFSRUTMem)];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const size_t cut = SSF_FSR_UT_LEN(100u);
    uint64_t start;
    uint32_t seq;
    uint32_t good;
    uint32_t bad;
    uint32_t boot;
    uint32_t size;
    uint32_t pos;
    uint16_t marks;
    uint8_t pass;
    size_t len;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        size = (uint32_t)SSF_FSR_RECORD_SIZE(cut, _SSFFSRUTCheckSize());
        if (_SSFFSRUTIsTornOpen(cut) == false) continue;

        /* A full window, then more boots than it has sectors, all in the head */
        _SSFFSRUTFreshVolume(&vol);
        while (vol.headSequence < (SSF_FSR_UT_SECTORS + 2u))
        { _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true); }
        start = vol.startOffset;
        seq = vol.headSequence;
        good = 0;
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        while (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome)) good++;
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
        bad = 0;
        for (boot = 0; (boot < (3u * SSF_FSR_UT_SECTORS)) &&
             ((SSF_FSR_SECTOR_SIZE - vol.headPos) >=
              (size + SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize()))); boot++)
        {
            pos = vol.headPos;
            memcpy(img, _ssfFSRUTMem, sizeof(img));
            marks = _ssfFSRUTSim.unreadableCount;
            SSFFSSimCutAt(&_ssfFSRUTSim, SSF_FSR_UT_HDR_PROGRAMS,
                          kinds[boot % (sizeof(kinds) / sizeof(kinds[0]))]);
            _SSFFSRUTAppendRec(&vol, cut, false);
            SSFFSRUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            /* Did the cut leave nothing past the first program? */
            if (vol.isHeadClosed)
            {
                /* Yes, as a tiny body can (S39): from before it, with the next cut (C9-05) */
                SSFFSRUnmount(&vol);
                memcpy(_ssfFSRUTMem, img, sizeof(img));
                _ssfFSRUTSim.unreadableCount = marks;
                SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                continue;
            }
            SSF_ASSERT((vol.headPos == (pos + size)) && (vol.isHeadTorn == false));
            /* Is the record not whole (only its padding can have been cut)? */
            if (vol.lastOffset != (vol.endOffset - size)) bad++;
            else good++;
            _SSFFSRUTAppendRec(&vol, 1u, true);
            good++;
            SSF_ASSERT((vol.startOffset == start) && (vol.headSequence == seq));
            _SSFFSRUTCheckSameAsMount(&vol);
        }
        /* A record that fills a sector leaves no room for a torn one */
        SSF_ASSERT((bad > 0) || (boot == 0));

        /* Every acknowledged record reads, each torn one as damage once */
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        for (;;)
        {
            if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome)) good--;
            else if (outcome == SSF_FSR_OUTCOME_END) break;
            else if (outcome != SSF_FSR_OUTCOME_DEVICE) bad--;
        }
        SSF_ASSERT((good == 0) && (bad == 0));
        SSFFSRUnmount(&vol);

        /* Three torn in a row: FROM_LAST passes over all of them, also after a Service, which */
        /* opens a sector rather than follow a torn record, and a Mount                        */
        _SSFFSRUTFreshVolume(&vol);
        start = vol.endOffset;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        seq = vol.headSequence;
        bad = (SSF_FSR_SECTOR_SIZE - vol.headPos) / size;
        if (bad > 3u) bad = 3u;
        for (boot = 0; boot < bad; boot++)
        {
            pos = vol.headPos;
            _SSFFSRUTAppendRec(&vol, cut, true);
            SSFFSRUnmount(&vol);
            SSFFSSimFlipBit(&_ssfFSRUTSim, (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + pos +
                            SSF_FSR_REC_HDR_SIZE, 0);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSF_ASSERT((vol.isHeadClosed == false) && (vol.headSequence == seq));
            SSF_ASSERT(vol.lastOffset == start);
        }
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        SSF_ASSERT(vol.headSequence == (seq + 1u));
        _SSFFSRUTCheckSameAsMount(&vol);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT((bad > 0) && (vol.lastOffset == start));
        SSFFSRUnmount(&vol);

        /* After a torn record that Mount found, a good Append ends it: a Service then writes */
        /* its record in the same sector and opens none (C6-08)                                */
        _SSFFSRUTFreshVolume(&vol);
        seq = vol.headSequence;
        pos = vol.headPos;
        _SSFFSRUTAppendRec(&vol, cut, true);
        SSFFSSimFlipBit(&_ssfFSRUTSim, (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + pos +
                        SSF_FSR_REC_HDR_SIZE, 0);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isLastTorn && (vol.isHeadClosed == false));
        _SSFFSRUTAppendRec(&vol, 1u, true);
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        SSF_ASSERT((vol.headSequence == seq) && (vol.windowCount == 1u));
        _SSFFSRUTCheckSameAsMount(&vol);
        SSFFSRUnmount(&vol);

        /* A torn record, then one whose header is torn too: passed over as well */
        _SSFFSRUTFreshVolume(&vol);
        start = vol.endOffset;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        pos = vol.headPos;
        _SSFFSRUTAppendRec(&vol, cut, true);
        SSFFSSimFlipBit(&_ssfFSRUTSim, (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + pos +
                        SSF_FSR_REC_HDR_SIZE, 0);
        SSFFSSimFlipBit(&_ssfFSRUTSim, (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos,
                        0);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadTorn && (vol.headPos == (pos + size)) && (vol.lastOffset == start));
        SSFFSRUnmount(&vol);

        /* The whole first program landed and nothing after it: the header reads good, and the */
        /* head still closes                                                                    */
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        pos = vol.headPos;
        SSFFSSimCutAt(&_ssfFSRUTSim, 1u, SSF_FS_SIM_CUT_CLEAN);
        _SSFFSRUTAppendRec(&vol, cut, false);
        SSFFSRUnmount(&vol);
        SSFFSSimPowerOn(&_ssfFSRUTSim);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadClosed && vol.isHeadTorn && (vol.headPos == pos));
        SSFFSRUnmount(&vol);
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a read of the head's header that returns a flipped bit once, unreported, does */
/* not make Mount take the sector before as the head, whose next open would erase the true head  */
/* and its records, also with a decayed header between them (ssffsr audit FSR-6).               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountHeadMisread(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t ref;
    SSFFSSimCounters_t counters;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint32_t size;
    uint32_t at;
    uint8_t pass;
    uint8_t isLost;
    uint8_t flips;

    for (pass = 0; pass < 8u; pass++)
    {
        /* One wrong read, or both of the scan's: then the check after the scan finds the true */
        /* head, next to the one taken or past a decayed header (C9-08)                        */
        flips = (uint8_t)(1u + ((pass >> 1) & 1u));
        isLost = pass & 1u;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass < 4u) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 3u) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        size = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(100u), _SSFFSRUTCheckSize());
        for (at = 0; at < SSF_FSR_HEADER_SIZE; at += ((at < 96u) ? 13u : 4u))
        {
            /* The head (the second sector, or the third after one whose header then decays) */
            /* holds two records; the sectors before are full                                */
            _SSFFSRUTFreshVolume(&vol);
            _SSFFSRUTFillToOpen(&vol);
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
            if (isLost)
            {
                _SSFFSRUTFillToOpen(&vol);
                _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
                SSFFSSimFlipBit(&_ssfFSRUTSim, SSF_FSR_SECTOR_SIZE + 4u, 0);
            }
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
            SSF_ASSERT(vol.head == (1u + isLost));
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            memcpy(&ref, &vol, sizeof(ref));       /* Unmount zeroes vol */
            SSFFSRUnmount(&vol);

            /* One or two reads of header byte at return it with a bit flipped: read again */
            SSFFSSimReadFaultAt(&_ssfFSRUTSim, ((uint32_t)ref.head * SSF_FSR_SECTOR_SIZE) + at,
                                0, SSF_FS_SIM_READ_FAULT_FLIP);
            if (flips > 1u)
            {
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim,
                                                ((uint32_t)ref.head * SSF_FSR_SECTOR_SIZE) + at,
                                                1u, SSF_FS_SIM_READ_FAULT_FLIP, 0));
            }
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
            SSF_ASSERT(counters.readFaults == flips);
            SSF_ASSERT((vol.head == ref.head) && (vol.headSequence == ref.headSequence) &&
                       (vol.startOffset == ref.startOffset) &&
                       (vol.endOffset == ref.endOffset) && (vol.headPos == ref.headPos) &&
                       (vol.lastOffset == ref.lastOffset) &&
                       (vol.windowCount == ref.windowCount) &&
                       (vol.isHeadClosed == ref.isHeadClosed) &&
                       (vol.isSkipNext == ref.isSkipNext));

            /* The next Append keeps every record */
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
            SSF_ASSERT((vol.startOffset == ref.startOffset) &&
                       (vol.endOffset == (ref.endOffset + size)));
            _SSFFSRUTCheckSameAsMount(&vol);
            SSFFSRUnmount(&vol);
        }
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts with a bit flipped, unreported, in read skip of the byte at flash offset at; Mount     */
/* must match ref. Returns false if it makes no such read.                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTMountFlipOnce(const SSFFSRVol_t *ref, uint32_t at, uint32_t skip)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t counters;
    SSFFSROutcome_t outcome;
    uint8_t b;

    memset(&vol, 0, sizeof(vol));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, at, skip, SSF_FS_SIM_READ_FAULT_FLIP);
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, &outcome));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.programs == 0) && (counters.erases == 0));

    /* One wrong read of the blank tail does not close the head: in a full ring that would cost */
    /* the oldest sector at the next Append (A6-05)                                              */
    SSF_ASSERT((vol.head == ref->head) && (vol.headSequence == ref->headSequence) &&
               (vol.windowCount == ref->windowCount) && (vol.startOffset == ref->startOffset) &&
               (vol.endOffset == ref->endOffset) && (vol.headPos == ref->headPos) &&
               (vol.lastOffset == ref->lastOffset) && (vol.isHeadClosed == ref->isHeadClosed));
    SSF_ASSERT(memcmp(vol.serviceCursor, ref->serviceCursor, sizeof(vol.serviceCursor)) == 0);
    SSFFSRUnmount(&vol);

    /* Was the fault not used? Disarm it with reads of its byte */
    if (counters.readFaults != 0) return true;
    while (counters.readFaults == 0)
    {
        SSF_ASSERT(SSFFSSimRead(&_ssfFSRUTSim, at, &b, sizeof(b)));
        SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one wrong, unreported read anywhere in Mount: a window header, a record header, a  */
/* service record, the newest data record in the head or before it (ssffsr audit FSR-9).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountMisread(void)
{
    SSFFSRVol_t vol;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint32_t at;
    uint32_t end;
    uint32_t skip;
    uint32_t faults;
    uint16_t i;
    uint8_t pass;

    for (pass = 0; pass < 4u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass < 2u) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 1u) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        /* Three sectors of records; the head has service records, then data unless pass is odd */
        _SSFFSRUTFreshVolume(&vol);
        for (i = 0; i < 2u; i++)
        {
            _SSFFSRUTFillToOpen(&vol);
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
        }
        /* Service then opens the next sector: the newest data is before the head */
        if (pass & 1u) _SSFFSRUTFillHead(&vol, 0);
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.lastOffset, NULL));
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        if ((pass & 1u) == 0)
        {
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        }
        SSF_ASSERT((vol.windowCount >= 3u) && (vol.isHeadClosed == false));
        SSF_ASSERT(((pass & 1u) != 0u) == (vol.lastOffset < vol.headStart));

        /* Headers and the first records of every sector, the last records, the end of the head */
        faults = 0;
        for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
        {
            end = (i == vol.head) ? SSF_MIN(vol.headPos + 32u, SSF_FSR_SECTOR_SIZE) :
                                    SSF_FSR_SECTOR_SIZE;
            for (at = 0; at < end; at += 3u)
            {
                if ((at > 512u) && ((at + 512u) < end)) { at = end - 512u; }
                for (skip = 0; _SSFFSRUTMountFlipOnce(&vol, ((uint32_t)i * SSF_FSR_SECTOR_SIZE) +
                                                      at, skip); skip++) faults++;
            }
        }
        SSF_ASSERT(faults > 100u);
        SSFFSRUnmount(&vol);
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a head whose last record was cut after its first program stays closed when    */
/* any one read Mount makes there is wrong (C6-02): the header may be torn too (F9-03).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountCutMisread(void)
{
    SSFFSRVol_t vol;
    SSFFSRRecHdr_t rec;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint8_t buf[SSF_FSR_REC_HDR_SIZE + SSF_FSR_WORK_BUF_SIZE];
    uint32_t base;
    uint32_t size;
    uint32_t off;
    uint32_t skip;
    uint32_t faults;
    uint32_t pos;
    uint8_t pass;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        pos = vol.headPos;
        base = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + pos;
        SSFFSRUnmount(&vol);

        /* The record's first programs land: its header and payload up to there; then the cut */
        size = SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize());
        rec.length = (uint16_t)len;
        rec.type = SSF_FSR_REC_TYPE_DATA;
        rec.consumer = 0;
        memset(buf, 0x5au, sizeof(buf));
        _SSFFSRRecHdrEncodeForTest(&rec, buf, SSF_FSR_REC_HDR_SIZE);
        SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, base, buf,
                                   SSF_MIN(_SSFFSRUTFirstProgram(len), size)));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadClosed && (vol.headPos == pos));

        faults = 0;
        for (off = 0; off < size; off++)
        { for (skip = 0; _SSFFSRUTMountFlipOnce(&vol, base + off, skip); skip++) faults++; }
        SSF_ASSERT(faults >= size);
        SSFFSRUnmount(&vol);
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests limits. LR02: cuts in a record's first program, one after each record of a boot,   */
/* empty a full log of its older records. LR14: a wrong read of just the bit a cut left out of a */
/* service record makes its cursor count in that mount; the same Service then writes nothing,    */
/* and the next Mount has the cursor before it (C6-09).                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutLimits(void)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    uint8_t junk[SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE)];
    const size_t len = SSF_FSR_UT_LEN(10u);
    uint64_t end;
    uint64_t old;
    uint32_t at;
    uint32_t skip;
    uint32_t found = 0;
    uint16_t b;
    bool isFired = true;

    memset(junk, 0x5a, sizeof(junk));
    _SSFFSRUTFullRing(&vol, len);
    end = vol.endOffset;
    for (b = 0; b < SSF_FSR_UT_SECTORS; b++)
    {
        SSF_ASSERT((b > 1u) || (vol.startOffset < end));
        _SSFFSRUTAppendRec(&vol, len, true);
        SSF_ASSERT((vol.headPos + sizeof(junk)) <= SSF_FSR_SECTOR_SIZE);
        at = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
        SSFFSRUnmount(&vol);
        SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, at, junk, sizeof(junk)));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.isHeadClosed);
    }
    SSF_ASSERT(vol.startOffset >= end);
    SSFFSRUnmount(&vol);

    /* The last bit of a service record's check is wrong, and one read of Mount gives it right */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    old = vol.endOffset;
    SSF_ASSERT(SSFFSRService(&vol, 0, old, NULL));
    _SSFFSRUTAppendRec(&vol, len, true);
    end = vol.endOffset;
    at = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos + SSF_FSR_REC_HDR_SIZE +
         SSF_FSR_SERVICE_LEN + _SSFFSRUTCheckSize() - 1u;
    SSF_ASSERT(SSFFSRService(&vol, 0, end, NULL));
    SSFFSRUnmount(&vol);
    SSFFSSimFlipBit(&_ssfFSRUTSim, at, 0);
    for (skip = 0; isFired; skip++)
    {
        SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim, at, skip, SSF_FS_SIM_READ_FAULT_FLIP, 0));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSFFSSimGetCounters(&_ssfFSRUTSim, &before);
        isFired = (before.readFaults > skip);
        SSFFSSimDisarm(&_ssfFSRUTSim);
        /* Did the torn record count? */
        if (SSFFSRServiceTell(&vol, 0) == end)
        {
            found++;
            SSF_ASSERT(SSFFSRService(&vol, 0, end, NULL));
            SSFFSSimGetCounters(&_ssfFSRUTSim, &after);
            SSF_ASSERT((after.programs == before.programs) && (after.erases == before.erases));
        }
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == old);
        SSFFSRUnmount(&vol);
    }
    SSF_ASSERT(found > 0);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a sector header a cut left one 0 bit short of is not taken as the head's when */
/* one read of that bit is wrong, and so reads whole (C6-15): records appended after it would be */
/* gone at the next Mount.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountHeaderMisread(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t ref;
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t got;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint64_t start;
    uint32_t base;
    uint32_t off;
    uint32_t skip;
    uint32_t faults;
    uint8_t *p;
    uint8_t good;
    uint8_t b;
    uint8_t k;
    uint8_t pass;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        faults = 0;
        for (off = 0; off < SSF_FSR_HEADER_SIZE; off += 5u)
        {
            for (skip = 0; skip < 8u; skip++)
            {
                /* The cut comes in the header program of the second sector's open */
                _SSFFSRUTFreshVolume(&vol);
                _SSFFSRUTFillToOpen(&vol);
                _SSFFSRUTAppendRec(&vol, len, true);
                SSF_ASSERT(vol.head == 1u);
                base = SSF_FSR_SECTOR_SIZE;
                SSFFSRUnmount(&vol);
                memset(&_ssfFSRUTMem[base + SSF_FSR_RECORD_AREA], 0xff,
                       SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
                p = &_ssfFSRUTMem[base + off];
                good = *p;
                if (good == 0xffu) break;
                for (b = 0; (good & (1u << b)) != 0; b++) { }
                *p |= (uint8_t)(1u << b);
                SSF_ASSERT(_SSFFSRUTMountAs(&ref, SSF_FSR_OUTCOME_OK));
                SSF_ASSERT((ref.head == 0) && ref.isHeadClosed && ref.isSkipNext);

                /* One read gives the byte as it was to be, whichever of Mount's reads it is */
                memset(&vol, 0, sizeof(vol));
                SSFFSSimReadFaultAdd(&_ssfFSRUTSim, base + off, skip,
                                     SSF_FS_SIM_READ_FAULT_FLIP, b);
                SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
                SSFFSSimDisarm(&_ssfFSRUTSim);
                faults++;

                /* Every record acknowledged from here on is there after the next Mount */
                start = 0;
                for (k = 0; k < 3u; k++)
                {
                    _SSFFSRUTAppendRec(&vol, len, true);
                    if (k == 0)
                    { start = vol.endOffset - SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize()); }
                }
                SSFFSRUnmount(&vol);
                SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                SSF_ASSERT(vol.startOffset == ref.startOffset);
                SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
                while (SSFFSRTell(&reader) < start)
                {
                    (void)SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &got, &outcome);
                    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) ||
                               (outcome == SSF_FSR_OUTCOME_CORRUPT));
                }
                SSF_ASSERT(SSFFSRTell(&reader) == start);
                for (k = 0; k < 3u; k++) _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, len);
                _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
                SSFFSRUnmount(&vol);
                SSFFSRUnmount(&ref);
            }
        }
        SSF_ASSERT(faults >= 64u);
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that one 0 bit left of a torn record in the head keeps it closed when any one read */
/* Mount makes of it is wrong (FS-41): its units must not be programmed again.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountTearMisread(void)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t counters;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint32_t at;
    uint32_t off;
    uint32_t size;
    uint32_t skip;
    uint32_t faults = 0;
    uint16_t head;
    uint8_t pass;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0u) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0u) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        size = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(100u), _SSFFSRUTCheckSize());
        for (off = 0; off < size; off += 3u)
        {
            for (skip = 0; ; skip++)
            {
                _SSFFSRUTFreshVolume(&vol);
                _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
                head = vol.head;
                at = ((uint32_t)head * SSF_FSR_SECTOR_SIZE) + vol.headPos + off;
                SSFFSRUnmount(&vol);
                SSFFSSimFlipBit(&_ssfFSRUTSim, at, (uint8_t)(off & 7u));
                SSFFSSimResetCounters(&_ssfFSRUTSim);
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim, at, skip,
                                                SSF_FS_SIM_READ_FAULT_FLIP,
                                                (uint8_t)(off & 7u)));
                SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
                _ssfFSRUTSim.isReadFaultArmed = false;
                SSF_ASSERT(vol.isHeadClosed && (vol.head == head));
                _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
                SSF_ASSERT(vol.head != head);
                SSFFSRUnmount(&vol);
                /* Did Mount make fewer reads of the bit? */
                if (counters.readFaults == 0u) break;
                faults++;
            }
            SSF_ASSERT(skip > 0u);
        }

        /* A weak bit that reads 0 on the first and third reads of it only: a header that reads */
        /* erased once in between is not the end of the log (LR14)                              */
        for (off = 0; off < size; off += 3u)
        {
            _SSFFSRUTFreshVolume(&vol);
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
            head = vol.head;
            at = ((uint32_t)head * SSF_FSR_SECTOR_SIZE) + vol.headPos + off;
            SSFFSRUnmount(&vol);
            SSFFSSimFlipBit(&_ssfFSRUTSim, at, (uint8_t)(off & 7u));
            SSFFSSimResetCounters(&_ssfFSRUTSim);
            for (skip = 1u; skip <= SSF_FS_SIM_MAX_READ_FAULTS + 1u; skip++)
            {
                if (skip == 2u) continue;
                SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim, at, skip,
                                                SSF_FS_SIM_READ_FAULT_FLIP,
                                                (uint8_t)(off & 7u)));
            }
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            _ssfFSRUTSim.isReadFaultArmed = false;
            _ssfFSRUTSim.readFaultCount = 0;
            SSF_ASSERT(vol.isHeadClosed && (vol.head == head));
            _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
            SSF_ASSERT(vol.head != head);
            SSFFSRUnmount(&vol);
        }
    }
    SSF_ASSERT(faults > 20u);
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts with a one-shot read fault at flash offset at (readIndex skip): the read is tried      */
/* again, so Mount must match ref (end, tear, cursor 0, FROM_LAST, window), nothing written.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountFailOnce(const SSFFSRVol_t *ref, uint32_t at, uint32_t skip)
{
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    SSFFSSimCounters_t counters;

    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, at, skip, SSF_FS_SIM_READ_FAULT_FAIL);
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.readFaults == 1u) && (counters.programs == 0) && (counters.erases == 0));
    SSF_ASSERT((vol.endOffset == ref->endOffset) && (vol.headPos == ref->headPos) &&
               (vol.isHeadTorn == ref->isHeadTorn) && (vol.lastOffset == ref->lastOffset) &&
               (vol.serviceCursor[0] == ref->serviceCursor[0]) &&
               (vol.windowCount == ref->windowCount));
    SSFFSRUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a read that fails once while Mount scans the head or walks back for the       */
/* newest data record is read again, not taken as a tear (ssffsr audit 3 R01, HD01 a, plan H01). */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountReadFail(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t ref;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint32_t size;
    uint32_t svcSize;
    uint32_t h;
    uint32_t a;
    uint32_t last;
    uint32_t m;
    uint32_t i;
    uint64_t newest;
    uint8_t pass;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        size = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(100u), _SSFFSRUTCheckSize());
        svcSize = SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, _SSFFSRUTCheckSize());

        /* Head: m records (three, fewer in a small sector), a service record through them, */
        /* one more record, then at least 17 blank bytes                                    */
        m = SSF_MIN(3u, (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA - svcSize - size - 17u) /
                        size);
        SSF_ASSERT(m >= 1u);
        _SSFFSRUTFreshVolume(&vol);
        h = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA;
        for (i = 0; i < m; i++) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        memcpy(&ref, &vol, sizeof(ref));       /* Unmount zeroes vol */
        SSFFSRUnmount(&vol);
        SSF_ASSERT((ref.serviceCursor[0] == (ref.startOffset + (m * size))) &&
                   (ref.isHeadTorn == false));
        last = h + (m * size) + svcSize;

        /* The last record header before the service record, the service record's payload, */
        /* the last record's payload and check, the blank tail                              */
        _SSFFSRUTMountFailOnce(&ref, h + ((m - 1u) * size), 0);
        _SSFFSRUTMountFailOnce(&ref, h + (m * size) + SSF_FSR_REC_HDR_SIZE + 1u, 0);
        _SSFFSRUTMountFailOnce(&ref, last + SSF_FSR_REC_HDR_SIZE + 1u, 0);
        _SSFFSRUTMountFailOnce(&ref, last + SSF_FSR_REC_HDR_SIZE + SSF_FSR_UT_LEN(100u), 0);
        _SSFFSRUTMountFailOnce(&ref, last + size + 16u, 0);

        /* A head with no data record (S33): Mount walks back to A for the newest one */
        _SSFFSRUTFreshVolume(&vol);
        a = (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE;
        _SSFFSRUTFillToOpen(&vol);
        while ((SSF_FSR_SECTOR_SIZE - vol.headPos) >=
               SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize()))
        { _SSFFSRUTAppendRec(&vol, 1u, true); }
        newest = vol.lastOffset;   /* A 1-byte record, or a fill record if none fit */
        last = a + SSF_FSR_RECORD_AREA + (uint32_t)(newest - vol.headStart);
        SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        SSF_ASSERT(vol.headPos == SSF_FSR_RECORD_AREA);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        memcpy(&ref, &vol, sizeof(ref));       /* Unmount zeroes vol */
        SSFFSRUnmount(&vol);
        SSF_ASSERT(ref.lastOffset == newest);

        /* A's header (third read: head search, window walk, the walk back), a record header */
        /* in A, the newest record's payload and check                                       */
        _SSFFSRUTMountFailOnce(&ref, a, 2u);
        _SSFFSRUTMountFailOnce(&ref, a + SSF_FSR_RECORD_AREA, 0);
        _SSFFSRUTMountFailOnce(&ref, last + SSF_FSR_REC_HDR_SIZE, 0);
        _SSFFSRUTMountFailOnce(&ref, last + SSF_FSR_REC_HDR_SIZE + 1u, 0);
        _SSFFSRUTSimDeInit();
    }
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets up window A, B full and head C with records, then unmounts; sector indexes out.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTThreeSectors(uint16_t *aOut, uint16_t *bOut, uint16_t *cOut)
{
    SSFFSRVol_t vol;

    _SSFFSRUTFreshVolume(&vol);
    *aOut = vol.head;
    _SSFFSRUTFillToOpen(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    *bOut = vol.head;
    _SSFFSRUTFillToOpen(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    *cOut = vol.head;
    SSF_ASSERT(vol.windowCount == 3u);
    SSFFSRUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a sector header that never reads back (ECC after a cut): taken as one that does    */
/* not decode, never DEVICE for good; one that fails once is read again (audit 3 R03, HD02 a).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTHeaderNeverReads(void)
{
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    uint8_t salt[SSF_FSR_SALT_SIZE];
    uint16_t a;
    uint16_t b;
    uint16_t c;
    uint16_t d;

    /* The spare's header: Mount as usual; the next open erases it */
    _SSFFSRUTThreeSectors(&a, &b, &c);
    d = (uint16_t)((c + 1u) % SSF_FSR_UT_SECTORS);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)d * SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == c) && (vol.windowCount == 3u));
    _SSFFSRUTFillToOpen(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    SSF_ASSERT(vol.head == d);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* An older window sector's header: the window ends after it, as for decay */
    _SSFFSRUTThreeSectors(&a, &b, &c);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)b * SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == c) && (vol.windowCount == 1u) && (vol.startOffset == vol.headStart));
    _SSFFSRUTFillToOpen(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    _SSFFSRUTCheckMountCloses(&vol);
    SSFFSRUnmount(&vol);

    /* The newest header: the sector before it is the head, its sequence skipped (S37); the */
    /* next open erases it                                                                  */
    _SSFFSRUTThreeSectors(&a, &b, &c);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)c * SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == b) && vol.isSkipNext);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    SSF_ASSERT(vol.head == c);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* Format: numbers above every readable header and erases the new head and spare */
    _SSFFSRUTThreeSectors(&a, &b, &c);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)a * SSF_FSR_SECTOR_SIZE));
    memcpy(salt, _ssfFSRUTSalt, sizeof(salt));
    salt[5] ^= 0x33u;                                   /* A fresh salt */
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                            (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                            (_ssfFSRUTKeyOpt == NULL) ? NULL : salt, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.endOffset == vol.startOffset) && (vol.windowCount == 1u));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a record that fails its check leaves nothing in bufOut: a flipped payload bit */
/* and a payload read failing twice, plain and encrypted (ssffsr audit 5 R02). Nor does the      */
/* DEVICE of the first of those reads (C6-11).                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFailWipes(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const size_t len = SSF_FSR_UT_LEN(40u);
    uint32_t payload;
    size_t got;
    size_t j;
    uint8_t pass;
    uint8_t k;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        for (k = 0; k < 2u; k++)
        {
            /* The payload's last byte: unreadable only where its program unit holds no header */
            /* byte (8 + len > PU), as the simulator marks whole units unreadable (audit 8    */
            /* R01; not possible with tiny records, S39)                                       */
            if ((k == 1u) && ((SSF_FSR_REC_HDR_SIZE + len) <= SSF_FSR_PROGRAM_UNIT)) continue;
            _SSFFSRUTFreshVolume(&vol);
            payload = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA +
                      SSF_FSR_REC_HDR_SIZE + (uint32_t)len - 1u;
            _SSFFSRUTAppendRec(&vol, len, true);
            if (k == 0) SSFFSSimFlipBit(&_ssfFSRUTSim, payload, 3u);
            else SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, payload));
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
            if (k == 1u)
            {
                /* The first failure is DEVICE, the same read failing again is damage */
                memset(buf, 0xa5, sizeof(buf));
                outcome = SSF_FSR_OUTCOME_MAX;
                SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &got,
                                            &outcome) == false);
                SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (got == 0));
                /* Nothing the failed read may have put there is left (C6-11) */
                for (j = 0; j < len; j++) SSF_ASSERT(buf[j] == 0);
            }
            memset(buf, 0xa5, sizeof(buf));
            outcome = SSF_FSR_OUTCOME_MAX;
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &got, &outcome) ==
                       false);
            SSF_ASSERT(outcome == (((k == 0) && (_ssfFSRUTKeyOpt != NULL)) ?
                                   SSF_FSR_OUTCOME_AUTH_FAIL : SSF_FSR_OUTCOME_CORRUPT));
            SSF_ASSERT(got == 0);
            for (j = 0; j < len; j++) SSF_ASSERT(buf[j] == 0);
            _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
            SSFFSRUnmount(&vol);
            _SSFFSRUTSimDeInit();
        }
    }
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Formats with the helpers' key and a fresh salt and asserts the outcome.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatAs(SSFFSROutcome_t expect)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    uint8_t salt[SSF_FSR_SALT_SIZE];

    memcpy(salt, _ssfFSRUTSalt, sizeof(salt));
    salt[7] ^= 0x5au;                                   /* A fresh salt */
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                            (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                            (_ssfFSRUTKeyOpt == NULL) ? NULL : salt, &outcome) ==
               (expect == SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(outcome == expect);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that Format gives each sector two tries (LR11; G2-03 of wip/fs_audit_6.txt): the   */
/* first never erases and is passed over, the next fails one erase and still becomes the head.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatTwoTries(void)
{
    SSFFSRVol_t vol;
    uint16_t first;

    _SSFFSRUTFreshVolume(&vol);
    first = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, (uint32_t)first * SSF_FSR_SECTOR_SIZE));
    /* The two erases of the first sector fail by themselves; the third erase is the next one's */
    SSFFSSimFailAt(&_ssfFSRUTSim, 2u);
    _SSFFSRUTFormatAs(SSF_FSR_OUTCOME_OK);
    SSF_ASSERT(_ssfFSRUTSim.isFailArmed == false);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.head == ((first + 1u) % SSF_FSR_UT_SECTORS));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that does not answer: every header read failing is DEVICE at Mount and     */
/* Format, never NOT_FORMATTED, and Format erases nothing (ssffsr audit 5 R01, KD01 a), with the */
/* helpers' key.                                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTNoAnswerOnce(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSSimCounters_t counters;
    const size_t len = SSF_FSR_UT_LEN(40u);
    uint16_t i;
    uint8_t k;

    /* Every read fails (the device is off): DEVICE; once it answers, every record is there */
    _SSFFSRUTFreshVolume(&vol);
    for (k = 0; k < 5u; k++) _SSFFSRUTAppendRec(&vol, len, true);
    SSFFSRUnmount(&vol);
    SSFFSSimCutNow(&_ssfFSRUTSim, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_DEVICE) == false);
    _SSFFSRUTFormatAs(SSF_FSR_OUTCOME_DEVICE);
    SSFFSSimPowerOn(&_ssfFSRUTSim);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (k = 0; k < 5u; k++) _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, len);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    SSFFSRUnmount(&vol);

    /* Every header never reads back, the rest of the device does: Format erases nothing */
    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    { SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)i * SSF_FSR_SECTOR_SIZE)); }
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_DEVICE) == false);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _SSFFSRUTFormatAs(SSF_FSR_OUTCOME_DEVICE);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.erases == 0) && (counters.programs == 0));
    _SSFFSRUTSimDeInit();

    /* Only some headers never read back and the rest are erased: NOT_FORMATTED, and Format */
    /* goes ahead (audit 3 R03: a fresh volume whose header was cut must not brick)         */
    _SSFFSRUTFreshVolume(&vol);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE));
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_NOT_FORMATTED) == false);
    _SSFFSRUTFormatAs(SSF_FSR_OUTCOME_OK);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that stops answering for a few reads of a Format over a log (LR13), from   */
/* each read in turn, with the helpers' key: DEVICE, or a new empty volume beyond the old log;   */
/* never OK with the old log back at the next Mount.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatOutage(void)
{
    static const uint32_t counts[] = { 2u, 4u, 8u, 2u * SSF_FSR_UT_SECTORS };
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    uint64_t oldEnd;
    uint8_t salt[SSF_FSR_SALT_SIZE];
    uint32_t r;
    uint32_t oks = 0;
    uint32_t refused = 0;
    uint16_t b;
    uint8_t w;
    uint8_t moves;

    memcpy(salt, _ssfFSRUTSalt, sizeof(salt));
    salt[7] ^= 0x5au;
    for (w = 0; w < (sizeof(counts) / sizeof(counts[0])); w++)
    {
        for (r = 0; r < (6u * SSF_FSR_UT_SECTORS); r++)
        {
            _SSFFSRUTFreshVolume(&vol);
            for (moves = 0; moves < 2u; moves++)
            {
                b = vol.head;
                while (vol.head == b) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
            }
            oldEnd = vol.endOffset;
            SSFFSRUnmount(&vol);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, r, counts[w]);
            outcome = SSF_FSR_OUTCOME_MAX;
            if (SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                             (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                             (_ssfFSRUTKeyOpt == NULL) ? NULL : salt, &outcome))
            {
                SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
                SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
                SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                SSF_ASSERT((vol.startOffset == vol.endOffset) && (vol.startOffset >= oldEnd));
                SSFFSRUnmount(&vol);
                oks++;
            }
            else
            {
                SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
                refused++;
            }
            _SSFFSRUTSimDeInit();
        }
    }
    SSF_ASSERT((oks > 0u) && (refused > 0u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that does not answer, plain and encrypted.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTNoAnswer(void)
{
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;

    _ssfFSRUTKeyOpt = NULL;
    _SSFFSRUTNoAnswerOnce();
    _SSFFSRUTFormatTwoTries();
    _SSFFSRUTFormatOutage();
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTNoAnswerOnce();
    _SSFFSRUTFormatOutage();
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that stops answering during Mount (audit FS-34), for a few reads or for    */
/* good, from each read in turn, with the helpers' key: DEVICE, or the same log as with no       */
/* outage; never fewer records or a lower cursor. One no longer than the header reads that ask   */
/* if the flash answers is ridden out.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOutageOnce(void)
{
    static const uint32_t counts[] = { 1u, 2u, SSF_FSR_UT_SECTORS, SSF_FSR_UT_SECTORS + 1u, 40u,
                                       0xfffffffful };
    SSFFSRVol_t ref;
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    uint32_t r;
    uint32_t refused;
    size_t w;
    uint8_t k;

    /* A full ring with a cursor in it */
    _SSFFSRUTFreshVolume(&vol);
    for (k = 0; (vol.windowCount < (SSF_FSR_UT_SECTORS - 1u)) || (k < 5u); )
    {
        _SSFFSRUTAppendRec(&vol, (SSF_FSR_MAX_RECORD + 1ul) / 2u, true);
        if (vol.windowCount == (SSF_FSR_UT_SECTORS - 1u)) k++;
        if (k == 1u) SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
    }
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&ref, SSF_FSR_OUTCOME_OK));

    for (w = 0; w < (sizeof(counts) / sizeof(counts[0])); w++)
    {
        refused = 0;
        for (r = 0; ; r++)
        {
            memset(&vol, 0, sizeof(vol));
            SSFFSSimResetCounters(&_ssfFSRUTSim);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, r, counts[w]);
            outcome = SSF_FSR_OUTCOME_MAX;
            if (_SSFFSRUTMountKeyed(&vol, &outcome) == false)
            {
                SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
                SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
                refused++;
                continue;
            }
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
            SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
            SSF_ASSERT(vol.readGuard == SSF_FSR_GUARD_OFF);
            SSF_ASSERT((vol.startOffset == ref.startOffset) && (vol.endOffset == ref.endOffset));
            SSF_ASSERT((vol.lastOffset == ref.lastOffset) && (vol.headPos == ref.headPos));
            SSF_ASSERT((vol.head == ref.head) && (vol.windowCount == ref.windowCount));
            SSF_ASSERT((vol.isHeadClosed == ref.isHeadClosed) &&
                       (vol.isSkipNext == ref.isSkipNext));
            SSF_ASSERT(memcmp(vol.serviceCursor, ref.serviceCursor,
                              sizeof(vol.serviceCursor)) == 0);
            SSFFSRUnmount(&vol);
            if (counters.readFaults == 0) break;
            SSF_ASSERT(counts[w] != 0xfffffffful);
        }
        SSF_ASSERT((r > SSF_FSR_UT_SECTORS) &&
                   ((refused > 0) == (counts[w] > SSF_FSR_UT_SECTORS)));
    }
    SSFFSRUnmount(&ref);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that stops answering during Mount, plain and encrypted.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOutage(void)
{
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;

    _ssfFSRUTKeyOpt = NULL;
    _SSFFSRUTOutageOnce();
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTOutageOnce();
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a newer header with a bit a cut left weak, which reads good or bad from one read   */
/* of Mount to the next: a record appended then is there when the header reads good for good     */
/* (LR01). mode 0: in the sector after the head. Else one past it, the one between a bad sector  */
/* that reads blank (1, 3) or not (2, 4), which works again in modes 3 and 4.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountFlicker(uint8_t mode)
{
    static uint8_t snap[sizeof(_ssfFSRUTMem)];
    SSFFSRVol_t vol;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint64_t at;
    uint32_t base;
    uint32_t olds = 0;
    uint16_t i;
    uint8_t *p;
    uint8_t b;

    /* The open of the newer header, with room left in the head for a shorter record; its */
    /* sector then holds no more than that                                                */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    vol.isHeadClosed = true;
    if (mode != 0) SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, SSF_FSR_SECTOR_SIZE));
    if (mode != 0) memset(&_ssfFSRUTMem[SSF_FSR_SECTOR_SIZE], 0x5a, SSF_FSR_SECTOR_SIZE);
    SSF_ASSERT(vol.head == 0);
    if (mode != 0) vol.spareState = SSF_FSR_SPARE_NOT_BLANK;
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT(vol.head == ((mode == 0) ? 1u : 2u));
    base = (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE;
    SSFFSRUnmount(&vol);
    memset(&_ssfFSRUTMem[base + SSF_FSR_RECORD_AREA], 0xff,
           SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
    if (mode & 1u) memset(&_ssfFSRUTMem[SSF_FSR_SECTOR_SIZE], 0xff, SSF_FSR_SECTOR_SIZE);
    if (mode > 2u) memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
    memcpy(snap, _ssfFSRUTMem, sizeof(snap));

    for (i = 0; i < 200u; i++)
    {
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        memcpy(_ssfFSRUTMem, snap, sizeof(snap));
        for (p = &_ssfFSRUTMem[base + 24u]; *p == 0xffu; p++) { }
        for (b = 0; (*p & (1u << b)) != 0; b++) { }
        SSF_ASSERT(SSFFSSimSetMarginal(&_ssfFSRUTSim, (uint32_t)(p - _ssfFSRUTMem), b));

        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        if (vol.head == 0) olds++;
        _SSFFSRUTAppendRec(&vol, len, true);
        at = vol.lastOffset;
        SSFFSRUnmount(&vol);

        /* The bit reads programmed from now on, unless its sector was erased */
        _ssfFSRUTSim.marginalCount = 0;
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        _SSFFSRUTCheckLast(&vol, at, len);
        SSFFSRUnmount(&vol);
    }
    SSF_ASSERT((olds > 0u) && (olds < 200u));
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a newer header that a cut left one bit short, past bad bad sectors whose erase has */
/* no effect, so that they keep good old headers (H2-01 of wip/fs_audit_7.txt): Mount closes the */
/* head and the next Append erases that header, also if the bad sectors work again by then       */
/* (isBack), so a record acknowledged then is there once the bit reads programmed. shape, from   */
/* wip/fs_audit_8.txt: BLANK, the first bad sector reads erased (I2-02); UNREAD, the newer       */
/* header does not read at all (I2-03); FLAPS, its bit reads anew each time (I2-04 a); FORMAT,   */
/* a Format comes before that Append (I2-04 c). From wip/fs_audit_9.txt: APPEND_FAIL, program or */
/* erase op of that Append fails once (J2-01); FORMAT_FAIL, op of the Format does (J2-02);       */
/* FORMAT_CUT, power fails in op of the Format (J2-03); FORMAT_BOTH, its first op fails and a    */
/* later one is cut; FORMAT_UNREAD, op fails and the newer header does not read in that call.    */
/* Returns true if there was such an op.                                                         */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FSR_UT_PAST_BIT,
    SSF_FSR_UT_PAST_BLANK,
    SSF_FSR_UT_PAST_UNREAD,
    SSF_FSR_UT_PAST_FLAPS,
    SSF_FSR_UT_PAST_FORMAT,
    SSF_FSR_UT_PAST_APPEND_FAIL,
    SSF_FSR_UT_PAST_FORMAT_FAIL,
    SSF_FSR_UT_PAST_FORMAT_CUT,
    SSF_FSR_UT_PAST_FORMAT_BOTH,
    SSF_FSR_UT_PAST_FORMAT_UNREAD
} SSFFSRUTPast_t;

static bool _SSFFSRUTMountPastBad(uint16_t bad, bool isBack, SSFFSRUTPast_t shape, uint32_t op)
{
    static uint8_t snap[SSF_FSR_SECTOR_SIZE];
    SSFFSRVol_t vol;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint8_t weak[SSF_FSR_HEADER_SIZE];
    uint8_t salt[SSF_FSR_SALT_SIZE] = { 0 };
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint64_t at;
    uint32_t base;
    uint16_t head;
    uint16_t i;
    uint8_t *p;
    uint8_t b;
    bool isFormat = (shape == SSF_FSR_UT_PAST_FORMAT) || (shape >= SSF_FSR_UT_PAST_FORMAT_FAIL);
    bool isCut = (shape == SSF_FSR_UT_PAST_FORMAT_CUT) || (shape == SSF_FSR_UT_PAST_FORMAT_BOTH);
    bool isFormatted;
    bool isFired = true;

    /* Every sector has been the head once; the bad ones follow the next head */
    _SSFFSRUTFreshVolume(&vol);
    while (vol.headSequence < (2u * SSF_FSR_UT_SECTORS)) _SSFFSRUTAppendRec(&vol, len, true);
    head = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    for (i = 1; i <= bad; i++)
    {
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, (uint32_t)((head + i) %
                                       SSF_FSR_UT_SECTORS) * SSF_FSR_SECTOR_SIZE));
    }
    _SSFFSRUTFillToOpen(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT(vol.head == head);

    /* The next open passes them over; the cut comes at the end of its header program */
    _SSFFSRUTFillToOpen(&vol);
    vol.spareFails = (uint8_t)bad;
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memcpy(snap, &_ssfFSRUTMem[(size_t)head * SSF_FSR_SECTOR_SIZE], sizeof(snap));
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((vol.head == ((head + bad + 1u) % SSF_FSR_UT_SECTORS)) && (vol.headPassed == bad));
    base = (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE;
    SSFFSRUnmount(&vol);
    /* It comes before the record, and before the erase-ahead, which may be of the old head */
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memcpy(&_ssfFSRUTMem[(size_t)head * SSF_FSR_SECTOR_SIZE], snap, sizeof(snap));
    memset(&_ssfFSRUTMem[base + SSF_FSR_RECORD_AREA], 0xff,
           SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
    for (p = &_ssfFSRUTMem[base + SSF_FSR_HEADER_SIZE - 1u]; *p == 0xffu; p--) { }
    for (b = 0; (*p & (1u << b)) != 0; b++) { }
    if (shape == SSF_FSR_UT_PAST_UNREAD) SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, base));
    else if (shape == SSF_FSR_UT_PAST_FLAPS)
    {
        SSF_ASSERT(SSFFSSimSetMarginal(&_ssfFSRUTSim, (uint32_t)(p - _ssfFSRUTMem), b));
    }
    else *p |= (uint8_t)(1u << b);
    if (shape == SSF_FSR_UT_PAST_BLANK)
    {
        memset(&_ssfFSRUTMem[(size_t)((head + 1u) % SSF_FSR_UT_SECTORS) * SSF_FSR_SECTOR_SIZE],
               0xff, SSF_FSR_SECTOR_SIZE);
    }
    memcpy(weak, &_ssfFSRUTMem[base], sizeof(weak));

    if (isBack) memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
    if (isFormat)
    {
        memcpy(salt, _ssfFSRUTSalt, sizeof(salt));
        salt[7] ^= 0x33u;                               /* A fresh salt */
        if ((shape == SSF_FSR_UT_PAST_FORMAT_FAIL) || (shape == SSF_FSR_UT_PAST_FORMAT_UNREAD))
        { SSFFSSimFailAt(&_ssfFSRUTSim, op); }
        if (shape == SSF_FSR_UT_PAST_FORMAT_BOTH) SSFFSSimFailAt(&_ssfFSRUTSim, 0);
        if (shape == SSF_FSR_UT_PAST_FORMAT_UNREAD)
        { SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, base)); }
        if (isCut) SSFFSSimCutAt(&_ssfFSRUTSim, op, SSF_FS_SIM_CUT_CLEAN);
        isFormatted = SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, keyOpt,
                                   (keyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                                   (keyOpt == NULL) ? NULL : salt, NULL);
        isFired = (_ssfFSRUTSim.isFailArmed == false) && (_ssfFSRUTSim.isCutArmed == false);
        SSF_ASSERT(isFormatted == ((isCut == false) || (isFired == false)));
        _ssfFSRUTSim.unreadableCount = 0;
        SSFFSSimDisarm(&_ssfFSRUTSim);
        SSFFSSimPowerOn(&_ssfFSRUTSim);
    }
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    /* A bit that flaps may have let Mount take the newer header as the head: it is one then */
    if ((isFormat == false) && ((shape != SSF_FSR_UT_PAST_FLAPS) || (vol.head == head)))
    {
        SSF_ASSERT((vol.head == head) && vol.isHeadClosed && vol.isSkipNext && vol.isNewerAfter);
    }
    /* Each call passes one more bad sector over */
    for (i = 1; (isBack == false) && (i < bad); i++) _SSFFSRUTAppendRec(&vol, 1u, false);
    if (shape == SSF_FSR_UT_PAST_APPEND_FAIL)
    {
        /* A failure in the record itself is the call's: the next one succeeds */
        SSFFSSimFailAt(&_ssfFSRUTSim, op);
        (void)SSFFSRAppend(&vol, salt, 1u, NULL);
        isFired = (_ssfFSRUTSim.isFailArmed == false);
        SSFFSSimDisarm(&_ssfFSRUTSim);
    }
    _SSFFSRUTAppendRec(&vol, 1u, true);
    SSF_ASSERT(vol.isNewerAfter == false);
    if (shape < SSF_FSR_UT_PAST_FLAPS) SSF_ASSERT(vol.headPassed == (isBack ? 0u : bad));
    at = vol.lastOffset;
    if (shape != SSF_FSR_UT_PAST_FLAPS) _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* The bit reads programmed from now on, unless its sector was erased */
    if (memcmp(weak, &_ssfFSRUTMem[base], sizeof(weak)) == 0) *p &= (uint8_t)~(1u << b);
    _ssfFSRUTSim.unreadableCount = 0;
    _ssfFSRUTSim.marginalCount = 0;
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    _SSFFSRUTCheckLast(&vol, at, 1u);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    return isFired;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests two newer headers one bit short, the first right after the head and read anew each */
/* time, the second past a bad sector and reading bad (J2-04 of wip/fs_audit_9.txt): whatever    */
/* the first reads in Mount, the second is found, and the next Append erases it.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTMountFirstTurns(void)
{
    static uint8_t snap[SSF_FSR_SECTOR_SIZE];
    SSFFSRVol_t vol;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint8_t weak[SSF_FSR_HEADER_SIZE];
    uint32_t first;
    uint32_t base;
    uint16_t head;
    uint8_t *p;
    uint8_t b;
    bool isOldHead;

    _SSFFSRUTFreshVolume(&vol);
    while (vol.headSequence < (2u * SSF_FSR_UT_SECTORS)) _SSFFSRUTAppendRec(&vol, len, true);
    head = vol.head;
    _SSFFSRUTFillToOpen(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memcpy(snap, &_ssfFSRUTMem[(size_t)head * SSF_FSR_SECTOR_SIZE], sizeof(snap));
    _SSFFSRUTAppendRec(&vol, len, true);
    first = (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE;
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, (uint32_t)((head + 2u) % SSF_FSR_UT_SECTORS) *
                                                  SSF_FSR_SECTOR_SIZE));
    _SSFFSRUTFillToOpen(&vol);
    vol.spareState = SSF_FSR_SPARE_NOT_BLANK;
    vol.spareFails = 1u;
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT(vol.head == ((head + 3u) % SSF_FSR_UT_SECTORS));
    base = (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE;
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
    /* The cut comes before the erase-ahead, which is of the old head */
    memcpy(&_ssfFSRUTMem[(size_t)head * SSF_FSR_SECTOR_SIZE], snap, sizeof(snap));

    /* The last programmed bit of each header is weak */
    for (p = &_ssfFSRUTMem[base + SSF_FSR_HEADER_SIZE - 1u]; *p == 0xffu; p--) { }
    for (b = 0; (*p & (1u << b)) != 0; b++) { }
    *p |= (uint8_t)(1u << b);
    memcpy(weak, &_ssfFSRUTMem[base], sizeof(weak));
    for (p = &_ssfFSRUTMem[first + SSF_FSR_HEADER_SIZE - 1u]; *p == 0xffu; p--) { }
    for (b = 0; (*p & (1u << b)) != 0; b++) { }
    SSF_ASSERT(SSFFSSimSetMarginal(&_ssfFSRUTSim, (uint32_t)(p - _ssfFSRUTMem), b));

    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    isOldHead = (vol.head == head);
    SSF_ASSERT(vol.isNewerAfter && vol.isHeadClosed && vol.isSkipNext);
    _SSFFSRUTAppendRec(&vol, 1u, true);
    SSF_ASSERT(memcmp(weak, &_ssfFSRUTMem[base], sizeof(weak)) != 0);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    return isOldHead;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one read with a wrong bit, which makes the header of a good old sector seem newer: */
/* neither an Append that looks for newer headers nor a Format erases that sector before the new */
/* header is there (found with the fixes of wip/fs_audit_9.txt).                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOldSeemsNewer(void)
{
    static uint8_t snap[SSF_FSR_HEADER_SIZE];
    SSFFSRVol_t vol;
    const size_t len = SSF_FSR_UT_LEN(100u);
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint8_t salt[SSF_FSR_SALT_SIZE];
    uint64_t start;
    uint32_t at;
    uint32_t n;
    uint16_t back;
    bool isFormat;

    memcpy(salt, _ssfFSRUTSalt, sizeof(salt));
    salt[7] ^= 0x33u;                                   /* A fresh salt */
    for (n = 0; n < 24u; n++)
    {
        /* Read n % 8 of the header is wrong; the open below drops the oldest, back 2, anyway */
        isFormat = (n >= 8u);
        back = ((n >= 8u) && (n < 16u)) ? 2u : 3u;
        _SSFFSRUTFreshVolume(&vol);
        while (vol.headSequence < (2u * SSF_FSR_UT_SECTORS)) _SSFFSRUTAppendRec(&vol, len, true);
        _SSFFSRUTFillToOpen(&vol);
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        if (vol.spareState == SSF_FSR_SPARE_ERASING) SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));
        at = (uint32_t)((vol.head + back) % SSF_FSR_UT_SECTORS) * SSF_FSR_SECTOR_SIZE;
        memcpy(snap, &_ssfFSRUTMem[at], sizeof(snap));
        start = vol.startOffset;
        if (isFormat) SSFFSRUnmount(&vol);
        else vol.isNewerAfter = true;

        /* Bit 23 of the sequence, and power fails in the program of the Format's header */
        SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim, at + 18u, n % 8u, SSF_FS_SIM_READ_FAULT_FLIP,
                                        7u));
        if (isFormat == false) _SSFFSRUTAppendRec(&vol, len, true);
        else
        {
            SSFFSSimCutAt(&_ssfFSRUTSim, 1u, SSF_FS_SIM_CUT_CLEAN);
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, keyOpt,
                                    (keyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                                    (keyOpt == NULL) ? NULL : salt, NULL) == false);
        }
        SSFFSSimDisarm(&_ssfFSRUTSim);
        SSFFSSimPowerOn(&_ssfFSRUTSim);
        SSF_ASSERT(memcmp(snap, &_ssfFSRUTMem[at], sizeof(snap)) == 0);
        if (isFormat)
        {
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSF_ASSERT(vol.startOffset == start);
        }
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a bad sector back sectors after the head that no longer erases and whose header    */
/* seems newer, as a cut erase may leave it (the fix of H2-01 of wip/fs_audit_7.txt): the good   */
/* sectors before it are opened, none is passed over for it, and the log goes on.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountBadSeemsNewer(uint16_t back)
{
    SSFFSRVol_t vol;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint8_t *p;
    uint32_t base;
    uint32_t seq;
    uint16_t head;
    uint16_t i;

    _SSFFSRUTFreshVolume(&vol);
    while (vol.headSequence < (2u * SSF_FSR_UT_SECTORS)) _SSFFSRUTAppendRec(&vol, len, true);
    head = vol.head;
    base = (uint32_t)((head + back) % SSF_FSR_UT_SECTORS) * SSF_FSR_SECTOR_SIZE;
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    /* Its sequence reads higher and its checksum is wrong */
    p = &_ssfFSRUTMem[base];
    memset(p, 0xff, SSF_FSR_SECTOR_SIZE);
    memcpy(p, "SFSR", 4);
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, base));

    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == head) && (vol.isNewerAfter == (back == 2u)));
    for (i = 1; i < back; i++)
    {
        seq = vol.headSequence;
        while (vol.headSequence == seq) _SSFFSRUTAppendRec(&vol, len, true);
        SSF_ASSERT((vol.head == ((head + i) % SSF_FSR_UT_SECTORS)) && (vol.headPassed == 0));
    }
    /* Then it is the next one: tried twice and passed over */
    seq = vol.headSequence;
    while (vol.headSequence == seq) _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((vol.head == ((head + back + 1u) % SSF_FSR_UT_SECTORS)) && (vol.headPassed == 1u));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reads that stop in a Format of a full log while erases still work, from each read  */
/* in turn (H2-02 of wip/fs_audit_7.txt): the log is there as it was, or gone; never a part.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatReadsStop(void)
{
    static uint8_t snap[sizeof(_ssfFSRUTMem)];
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    uint64_t start;
    uint32_t r;
    uint32_t devices = 0;
    uint8_t salt[SSF_FSR_SALT_SIZE];

    _SSFFSRUTFreshVolume(&vol);
    while (vol.headSequence < (2u * SSF_FSR_UT_SECTORS))
    { _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true); }
    start = vol.startOffset;
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memcpy(snap, _ssfFSRUTMem, sizeof(snap));
    memcpy(salt, _ssfFSRUTSalt, sizeof(salt));
    salt[3] ^= 0x5au;
    /* Every read of the look at the headers, then every 61st of the blank checks */
    for (r = 0; ; r += ((r < 64u) ? 1u : 61u))
    {
        SSF_ASSERT(r < (1000u + (4u * (SSF_FSR_SECTOR_SIZE / SSF_FSR_WORK_BUF_SIZE))));
        memcpy(_ssfFSRUTMem, snap, sizeof(snap));
        SSFFSSimReadOutageAt(&_ssfFSRUTSim, r, 0xfffffffful);
        outcome = SSF_FSR_OUTCOME_MAX;
        (void)SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                           (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                           (_ssfFSRUTKeyOpt == NULL) ? NULL : salt, &outcome);
        SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT((vol.startOffset == start) || (vol.startOffset == vol.endOffset));
        SSFFSRUnmount(&vol);
        if (outcome == SSF_FSR_OUTCOME_OK) break;
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
        devices++;
    }
    SSF_ASSERT(devices > SSF_FSR_UT_SECTORS);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that stops answering for some reads, from each read in turn, in the Append */
/* that opens a sector of a full ring, with the spare blank or not: the Append returns true or   */
/* can be made again, no sector is passed over and only the oldest leaves the window (LR14).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOutageOpen(bool isBlank)
{
    static uint8_t snap[sizeof(_ssfFSRUTMem)];
    static const uint32_t counts[] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 12u, 40u };
    SSFFSRVol_t vol;
    SSFFSRVol_t ref;
    SSFFSSimCounters_t counters;
    SSFFSROutcome_t outcome;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint32_t r;
    uint32_t w;
    uint8_t rec[100];
    bool isOK;

    memset(rec, 0x33, sizeof(rec));
    _SSFFSRUTFreshVolume(&vol);
    while ((vol.windowCount < (SSF_FSR_UT_SECTORS - 1u)) || (vol.head != 1u))
    {
        _SSFFSRUTFillToOpen(&vol);
        _SSFFSRUTAppendRec(&vol, len, true);
    }
    _SSFFSRUTFillToOpen(&vol);
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memcpy(snap, _ssfFSRUTMem, sizeof(snap));

    /* The open with no outage */
    SSF_ASSERT(_SSFFSRUTMountAs(&ref, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRAppend(&ref, rec, len, NULL));
    SSF_ASSERT((ref.head == 2u) && (ref.windowCount == (SSF_FSR_UT_SECTORS - 1u)));

    for (w = 0; w < (sizeof(counts) / sizeof(counts[0])); w++)
    {
        counters.readFaults = 1u;
        for (r = 0; counters.readFaults != 0; r++)
        {
            while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
            memcpy(_ssfFSRUTMem, snap, sizeof(snap));
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            if (isBlank)
            {
                /* As an erase-ahead of this mount leaves it */
                SSF_ASSERT(SSFFSSimEraseStart(&_ssfFSRUTSim, 2u * SSF_FSR_SECTOR_SIZE));
                while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
                vol.spareState = SSF_FSR_SPARE_BLANK;
            }
            SSFFSSimResetCounters(&_ssfFSRUTSim);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, r, counts[w]);
            isOK = SSFFSRAppend(&vol, rec, len, &outcome);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
            SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
            SSF_ASSERT(vol.readGuard == SSF_FSR_GUARD_OFF);
            if (isOK == false)
            {
                /* Not opened, or opened and the record did not read back (its sector is closed) */
                SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
                if (vol.head != ref.head) SSF_ASSERT(SSFFSRAppend(&vol, rec, len, NULL));
            }
            SSF_ASSERT((vol.head == ref.head) && (vol.headPassed == 0));
            SSF_ASSERT((vol.windowCount == ref.windowCount) &&
                       (vol.startOffset == ref.startOffset) && (vol.oldest == ref.oldest));
            if (isOK == false) SSF_ASSERT(SSFFSRAppend(&vol, rec, len, NULL));
            _SSFFSRUTCheckLast(&vol, vol.lastOffset, len);
            SSFFSRUnmount(&vol);
        }
        SSF_ASSERT(r > 4u);
    }
    SSFFSRUnmount(&ref);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an outage, from each read in turn, in an open after one that failed (LR14). isBad  */
/* false: an outage before the first erase is not the sector's fault, so no good sector is       */
/* passed over unless it was tried. isBad: the sectors tried never erase, and the window keeps   */
/* what a failed open with no outage leaves.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOutageAgain(bool isBad)
{
    static uint8_t snap[sizeof(_ssfFSRUTMem)];
    static const uint32_t counts[] = { 3u, 5u, 6u, 7u, 8u, 12u };
    SSFFSRVol_t vol;
    SSFFSRVol_t ref;
    SSFFSSimCounters_t counters;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint32_t r;
    uint32_t w;
    uint32_t kept = 0;
    uint32_t tried;
    uint8_t rec[100];

    memset(rec, 0x33, sizeof(rec));
    memset(&ref, 0, sizeof(ref));
    _SSFFSRUTFreshVolume(&vol);
    while ((vol.windowCount < (SSF_FSR_UT_SECTORS - 1u)) || (vol.head != 1u))
    {
        _SSFFSRUTFillToOpen(&vol);
        _SSFFSRUTAppendRec(&vol, len, true);
    }
    _SSFFSRUTFillToOpen(&vol);
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memcpy(snap, _ssfFSRUTMem, sizeof(snap));
    if (isBad)
    {
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 2u * SSF_FSR_SECTOR_SIZE));
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 3u * SSF_FSR_SECTOR_SIZE));
        SSF_ASSERT(_SSFFSRUTMountAs(&ref, SSF_FSR_OUTCOME_OK));
        ref.spareFails = 1u;
        SSF_ASSERT(SSFFSRAppend(&ref, rec, len, NULL) == false);
        SSF_ASSERT((ref.head == 1u) && (ref.windowCount >= 2u));
    }

    for (w = 0; w < (sizeof(counts) / sizeof(counts[0])); w++)
    {
        counters.readFaults = 1u;
        for (r = 0; counters.readFaults != 0; r++)
        {
            while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
            memcpy(_ssfFSRUTMem, snap, sizeof(snap));
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            vol.spareFails = 1u;
            tried = _ssfFSRUTEraseCounts[2];
            SSFFSSimResetCounters(&_ssfFSRUTSim);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, r, counts[w]);
            (void)SSFFSRAppend(&vol, rec, len, NULL);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
            SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
            SSF_ASSERT(vol.readGuard == SSF_FSR_GUARD_OFF);
            if (isBad)
            {
                SSF_ASSERT((vol.head == 1u) && (vol.windowCount >= ref.windowCount) &&
                           (vol.startOffset <= ref.startOffset));
            }
            /* Was nothing erased? Then nothing was learned of the sector */
            else if (counters.erases == 0)
            {
                SSF_ASSERT((vol.head == 1u) && (vol.spareFails == 1u));
                kept++;
            }
            /* Was sector 2 passed over? Then its erase was tried */
            else if (vol.headPassed != 0) SSF_ASSERT(_ssfFSRUTEraseCounts[2] != tried);
            SSFFSRUnmount(&vol);
        }
        SSF_ASSERT(r > 4u);
    }
    SSF_ASSERT(isBad || (kept > 0u));
    if (isBad) SSFFSRUnmount(&ref);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flash that stops answering for some reads, from each read in turn, in an Append  */
/* within a sector: after false no reader of this mount gets the record, and the Append made     */
/* again gives one, not two (LR04).                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOutageRecord(void)
{
    static const uint32_t counts[] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 12u, 40u };
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    const size_t len = SSF_FSR_UT_LEN(100u);
    size_t got;
    uint32_t w;
    uint32_t r;
    uint32_t n;
    uint32_t fails = 0;
    uint8_t rec[100];
    uint8_t buf[100];
    uint8_t c;
    bool isOK;

    memset(rec, 0x33, sizeof(rec));
    for (w = 0; w < (sizeof(counts) / sizeof(counts[0])); w++)
    {
        counters.readFaults = 1u;
        for (r = 0; counters.readFaults != 0; r++)
        {
            _SSFFSRUTFreshVolume(&vol);
            _SSFFSRUTAppendRec(&vol, len, true);
            SSFFSSimResetCounters(&_ssfFSRUTSim);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, r, counts[w]);
            isOK = SSFFSRAppend(&vol, rec, len, &outcome);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
            SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
            SSF_ASSERT(isOK || (outcome == SSF_FSR_OUTCOME_DEVICE));
            if (isOK == false) fails++;

            /* The first record, then this one if it was acknowledged; then made again */
            for (c = 0; c < 2u; c++)
            {
                SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
                n = 0;
                do
                {
                    if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &got, &outcome)) n++;
                    SSF_ASSERT(outcome != SSF_FSR_OUTCOME_DEVICE);
                }
                while (outcome != SSF_FSR_OUTCOME_END);
                SSF_ASSERT(n == ((isOK || (c == 1u)) ? 2u : 1u));
                if (isOK) break;
                SSF_ASSERT(SSFFSRAppend(&vol, rec, len, NULL));
            }
            SSFFSRUnmount(&vol);
        }
    }
    SSF_ASSERT(fails > 0u);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an Append that opens a sector and then fails at program at of its record: with     */
/* Task run until moreWork is false, no later Append waits for an erase or starts two (LR18).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOpenedFails(uint32_t at)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t counters;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint32_t opens = 0;
    uint16_t head;
    bool isMore;

    _SSFFSRUTFreshVolume(&vol);
    /* A first open, whose erase-ahead leaves the spare blank */
    _SSFFSRUTFillToOpen(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    _SSFFSRUTFillToOpen(&vol);
    SSFFSSimSetEraseBusy(&_ssfFSRUTSim, 3u);
    head = vol.head;
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
    SSFFSSimFailAt(&_ssfFSRUTSim, 1u + at);   /* After the sector header */
    _SSFFSRUTAppendRec(&vol, len, false);
    SSF_ASSERT((vol.head != head) && (_ssfFSRUTSim.isFailArmed == false));
    while (opens < 3u)
    {
        do { SSF_ASSERT(SSFFSRTask(&vol, &isMore, NULL)); } while (isMore);
        head = vol.head;
        SSFFSSimResetCounters(&_ssfFSRUTSim);
        _SSFFSRUTAppendRec(&vol, len, true);
        SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
        SSF_ASSERT((counters.erases <= 1u) && (counters.busyWaits == 0));
        if (vol.head != head) opens++;
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a newer header that flickers and an outage in a sector open, plain and encrypted.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFlickerOutage(void)
{
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    uint8_t pass;
    uint8_t mode;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        for (mode = 0; mode < 5u; mode++) _SSFFSRUTMountFlicker(mode);
        _SSFFSRUTOutageOpen(false);
        _SSFFSRUTOutageOpen(true);
        _SSFFSRUTOutageRecord();
        _SSFFSRUTOpenedFails(0);
        /* Encrypted, a record takes fewer programs than the count, which is of a plain one */
        if ((_ssfFSRUTKeyOpt == NULL) && (_SSFFSRUTRecPrograms(SSF_FSR_UT_LEN(100u)) > 1u))
        { _SSFFSRUTOpenedFails(1u); }
        _SSFFSRUTOutageAgain(false);
        _SSFFSRUTOutageAgain(true);
    }
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads with reader into a buffer of bufSize bytes (bufSize 0: a length query) and asserts the  */
/* outcome.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadSized(SSFFSRVol_t *vol, SSFFSRReader_t *reader, size_t bufSize,
                               SSFFSROutcome_t expect)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    size_t len;

    SSF_ASSERT(SSFFSRReadRecord(vol, reader, (bufSize == 0) ? NULL : buf, bufSize, &len,
                                &outcome) == (expect == SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(outcome == expect);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a length query or BUF_TOO_SMALL keeps the retry: the payload read after it is */
/* the same read again (ssffsr audit 4 R01, plan J00).                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReadQuery(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const size_t len = SSF_FSR_UT_LEN(40u);
    uint32_t payload;
    uint8_t pass;
    uint8_t k;

    /* Not possible where the payload's last byte shares a program unit with the record */
    /* header (8 + len <= PU, audit 8 R01; tiny records, S39)                           */
    if ((SSF_FSR_REC_HDR_SIZE + len) <= SSF_FSR_PROGRAM_UNIT) return;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        for (k = 0; k < 3u; k++)
        {
            /* r1 r2 r3; r2's payload never reads back (k 0, 1) or fails once (k 2): its last */
            /* byte, whose program unit holds no header byte                                  */
            _SSFFSRUTFreshVolume(&vol);
            payload = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA +
                      SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize()) +
                      SSF_FSR_REC_HDR_SIZE + (uint32_t)len - 1u;
            _SSFFSRUTAppendRec(&vol, len, true);
            _SSFFSRUTAppendRec(&vol, len, true);
            _SSFFSRUTAppendRec(&vol, len, true);
            if (k < 2u) SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, payload));
            else SSFFSSimReadFaultAt(&_ssfFSRUTSim, payload, 0, SSF_FS_SIM_READ_FAULT_FAIL);
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
            _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, len);

            /* A length query (k 0, 2) or a buffer one byte short (k 1) before each read */
            _SSFFSRUTReadSized(&vol, &reader, (k == 1u) ? (len - 1u) : 0,
                               SSF_FSR_OUTCOME_BUF_TOO_SMALL);
            _SSFFSRUTReadSized(&vol, &reader, len, SSF_FSR_OUTCOME_DEVICE);
            _SSFFSRUTReadSized(&vol, &reader, (k == 1u) ? (len - 1u) : 0,
                               SSF_FSR_OUTCOME_BUF_TOO_SMALL);
            if (k < 2u)
            {
                _SSFFSRUTReadSized(&vol, &reader, len, SSF_FSR_OUTCOME_CORRUPT);
                _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, len);
            }
            else
            {
                _SSFFSRUTReadSized(&vol, &reader, len, SSF_FSR_OUTCOME_OK);
                _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, len);
            }
            _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
            SSFFSRUnmount(&vol);
            _SSFFSRUTSimDeInit();
        }
    }
    _ssfFSRUTKeyOpt = keyOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSRService(): records, the no-room path (S33), failures and cuts, the boundary  */
/* check (S34).                                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTService(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t m;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    SSFFSSimCut_t kind;
    uint64_t old;
    uint64_t through;
    uint32_t pos;
    uint32_t k;
    uint16_t head;
    bool isOk;

    /* A service record; UNCHANGED for an offset at or below the cursor; readers skip it */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    through = vol.endOffset;
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(11u), true);
    SSF_ASSERT(SSFFSRService(&vol, 0, through, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (SSFFSRServiceTell(&vol, 0) == through));
    SSF_ASSERT(vol.endOffset ==
               (through + SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(11u), SSF_FSR_REC_CRC_SIZE) +
                SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_REC_CRC_SIZE)));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    SSF_ASSERT(SSFFSRService(&vol, 0, through, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_UNCHANGED);
    SSF_ASSERT(SSFFSRService(&vol, 0, 0, NULL));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT((counters.programs == 0) && (counters.erases == 0));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(12u), true);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(11u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_OK, SSF_FSR_UT_LEN(12u));
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    _SSFFSRUTCheckSameAsMount(&vol);

    /* Servicing the end: the cursor is the end (the service record lies before it) */
    through = vol.endOffset;
    SSF_ASSERT(SSFFSRService(&vol, 0, through, NULL));
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == through);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_END, 0);
    SSFFSRUnmount(&vol);

    /* No room in the head: the new sector's header carries the cursor, no record (S33) */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_REC_CRC_SIZE) - 1u);
    through = vol.endOffset;
    head = vol.head;
    SSF_ASSERT(SSFFSRService(&vol, 0, through, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (vol.head != head));
    SSF_ASSERT((vol.headPos == SSF_FSR_RECORD_AREA) && (vol.endOffset == through));
    SSF_ASSERT(_SSFFSRUTGetHeader(vol.head, &hdr) && (hdr.cursor[0] == through));
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* The service record's first program lands nothing: the next header has the cursor (J1-05) */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    through = vol.endOffset;
    head = vol.head;
    SSFFSSimFailAt(&_ssfFSRUTSim, 0);
    SSF_ASSERT(SSFFSRService(&vol, 0, through, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head != head) && (SSFFSRServiceTell(&vol, 0) == through));
    SSF_ASSERT(_SSFFSRUTGetHeader(vol.head, &hdr) && (hdr.cursor[0] == through));
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* The other headers take no program either: DEVICE, cursor unchanged in RAM and on flash */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    through = vol.endOffset;
    for (k = 0; k < SSF_FSR_UT_SECTORS; k++)
    {
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSRUTSim, (k * SSF_FSR_SECTOR_SIZE) +
                                             ((k == vol.head) ? vol.headPos : 0u),
                                             SSF_FS_SIM_FAIL_CLEAN));
    }
    SSF_ASSERT(SSFFSRService(&vol, 0, through, &outcome) == false);
    _ssfFSRUTSim.badProgramCount = 0;
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (SSFFSRServiceTell(&vol, 0) == 0));
    SSF_ASSERT(vol.isHeadClosed);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == 0);
    SSF_ASSERT(SSFFSRService(&vol, 0, through, NULL));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == through);
    SSFFSRUnmount(&vol);

    /* Power cuts at each op of a Service in the head (its programs) and of one that opens */
    /* (erase, header, erase-ahead): after Mount the cursor is the old or the new value,     */
    /* the new one whenever Service returned true                                           */
    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (k = 0; k < 6u; k++)
        {
            _SSFFSRUTBeforeOpen(&vol);
            if (k < 3u) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
            else
            {
                _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN,
                                                            SSF_FSR_REC_CRC_SIZE) - 1u);
            }
            old = SSFFSRServiceTell(&vol, 0);
            through = vol.endOffset;
            SSFFSSimCutAt(&_ssfFSRUTSim, k % 3u, kind);
            isOk = SSFFSRService(&vol, 0, through, NULL);
            SSFFSRUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSF_ASSERT(_SSFFSRUTMountAs(&m, SSF_FSR_OUTCOME_OK));
            SSF_ASSERT((SSFFSRServiceTell(&m, 0) == old) ||
                       (SSFFSRServiceTell(&m, 0) == through));
            if (isOk) SSF_ASSERT(SSFFSRServiceTell(&m, 0) == through);
            SSF_ASSERT(SSFFSRService(&m, 0, through, NULL));
            SSF_ASSERT(SSFFSRServiceTell(&m, 0) == through);
            _SSFFSRUTCheckSameAsMount(&m);
            SSFFSRUnmount(&m);
        }
    }

    /* S34: an offset inside a record asserts; one past a header that cannot be decoded */
    /* cannot be checked and is accepted                                                  */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    pos = SSF_FSR_RECORD_AREA + (uint32_t)vol.endOffset;
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
    through = vol.endOffset;
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
    SSF_ASSERT_TEST(SSFFSRService(&vol, 0, 1, NULL));
    SSF_ASSERT_TEST(SSFFSRService(&vol, 0, vol.endOffset - 1u, NULL));
    if ((vol.endOffset - through) > SSF_FSR_PROGRAM_UNIT)   /* Not 1-byte records at P 16 (S39) */
    {
        SSF_ASSERT_TEST(SSFFSRService(&vol, 0, through + SSF_FSR_PROGRAM_UNIT, NULL));
        SSFFSSimFlipBit(&_ssfFSRUTSim, pos, 0);
        SSF_ASSERT(SSFFSRService(&vol, 0, through + SSF_FSR_PROGRAM_UNIT, NULL));
    }
    SSFFSRUnmount(&vol);

    /* A lagging consumer services an offset the ring already dropped: below the window, */
    /* not checked, accepted                                                              */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    through = vol.endOffset;
    while (vol.startOffset <= through) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    SSF_ASSERT(SSFFSRService(&vol, 0, through, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (SSFFSRServiceTell(&vol, 0) == through));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    _SSFFSRUTRead(&vol, &reader, SSF_FSR_OUTCOME_LOST, 0);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the limit LR01 (LR10) on a plain volume: a flip of any bit of the only header, the */
/* sector holding a record, gives NOT_FORMATTED.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTDecayOnly(void)
{
    SSFFSRVol_t vol;
    uint32_t at;
    uint32_t bit;

    SSF_ASSERT(_ssfFSRUTKeyOpt == NULL);
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    at = (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE;
    SSFFSRUnmount(&vol);
    for (bit = 0; bit < (8u * SSF_FSR_HEADER_SIZE); bit++)
    {
        _ssfFSRUTMem[at + (bit / 8u)] ^= (uint8_t)(1u << (bit % 8u));
        _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_NOT_FORMATTED);
        _ssfFSRUTMem[at + (bit / 8u)] ^= (uint8_t)(1u << (bit % 8u));
    }
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests S37: the head sector's header decays; the next open skips its sequence.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTDecayHead(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t lostStart;
    uint64_t first;
    uint32_t lostSeq;
    uint32_t count;
    uint32_t n;
    uint32_t r;
    size_t len;
    uint16_t lost;
    uint16_t prev;

    /* A window of 3 sectors with records in the head; the head's header decays */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    while (vol.windowCount < 3u) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    lost = vol.head;
    lostSeq = vol.headSequence;
    lostStart = vol.headStart;
    prev = (uint16_t)((lost + SSF_FSR_UT_SECTORS - 1u) % SSF_FSR_UT_SECTORS);
    SSFFSRUnmount(&vol);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)lost * SSF_FSR_SECTOR_SIZE) + 20u, 0);

    /* Mount: the sector before is the head, closed, and the lost sequence is to be skipped */
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT((vol.head == prev) && (vol.headSequence == (lostSeq - 1u)));
    SSF_ASSERT((vol.endOffset == lostStart) && (vol.windowCount == 2u));
    SSF_ASSERT(vol.isHeadClosed && vol.isSkipNext && (vol.isHeadSkip == false));
    SSF_ASSERT(vol.oldestSequence == (lostSeq - 2u));
    count = _SSFFSRUTWalk(&vol);

    /* The end of the oldest record (with small sectors the first one has left the window) */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, NULL));
    first = SSFFSRTell(&reader);

    /* The next open takes the lost sector with sequence + 2, flagged; older sectors stay */
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    SSF_ASSERT((vol.head == lost) && (vol.headSequence == (lostSeq + 1u)));
    SSF_ASSERT((vol.windowCount == 3u) && (vol.oldestSequence == (lostSeq - 2u)));
    SSF_ASSERT(vol.isHeadSkip && (vol.isSkipNext == false) && (vol.isHeadClosed == false));
    SSF_ASSERT(_SSFFSRUTGetHeader(lost, &hdr));
    SSF_ASSERT(hdr.flags == SSF_FSR_HEADER_FLAG_SKIP);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == (count + 1u));
    _SSFFSRUTCheckSameAsMount(&vol);

    /* Readers cross the skip forward (from the oldest) and back (found by offset) */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (n = 0; SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome); n++) { }
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) && (n == (count + 1u)));
    SSF_ASSERT(SSFFSRService(&vol, 0, first, NULL));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    for (n = 0; SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome); n++) { }
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) && (n == count));

    /* Round the ring twice: the flagged sector leaves the window, readers see LOST then data */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (r = 0; r < (2u * SSF_FSR_UT_SECTORS); r++)
    {
        prev = vol.head;
        while (vol.head == prev) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
        SSF_ASSERT(_SSFFSRUTGetHeader(vol.oldest, &hdr));
        SSF_ASSERT(vol.oldestSequence == hdr.sequence);
        SSF_ASSERT(vol.windowCount == (SSF_FSR_UT_SECTORS - 1u));   /* Across the skip too */
        if (r == 0)
        {
            /* The flagged sector is inside the window now: a reader found in the sector before */
            /* it (by offset) crosses it forward                                                */
            SSF_ASSERT(_SSFFSRUTGetHeader(vol.oldest, &hdr));
            SSF_ASSERT(SSFFSRService(&vol, 0, hdr.sectorStart, NULL));
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
            while (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome)) { }
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        }
        _SSFFSRUTWalk(&vol);
        _SSFFSRUTCheckSameAsMount(&vol);
    }
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_LOST);
    for (n = 0; SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome); n++) { }
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) && (n > 0));
    SSFFSRUnmount(&vol);

    /* Format after a head header decayed also skips the lost sequence */
    _SSFFSRUTFreshVolume(&vol);
    while (vol.windowCount < 2u) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    lost = vol.head;
    lostSeq = vol.headSequence;
    SSFFSRUnmount(&vol);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)lost * SSF_FSR_SECTOR_SIZE) + 20u, 0);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT((vol.head == lost) && (vol.headSequence == (lostSeq + 1u)));
    SSF_ASSERT(vol.isSkipNext == false);
    SSFFSRUnmount(&vol);

    /* Not blank, no header after an intact head (a torn erase): the skip is harmless */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    lost = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    lostSeq = vol.headSequence;
    SSFFSRUnmount(&vol);
    _ssfFSRUTMem[((size_t)lost * SSF_FSR_SECTOR_SIZE) + 200u] = 0;
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT(vol.isSkipNext == false);   /* Header region blank: nothing to skip */
    SSFFSRUnmount(&vol);
    _ssfFSRUTMem[((size_t)lost * SSF_FSR_SECTOR_SIZE) + 3u] = 0;
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT(vol.isSkipNext && vol.isHeadClosed);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    SSF_ASSERT((vol.head == lost) && (vol.headSequence == (lostSeq + 2u)) && vol.isHeadSkip);
    SSF_ASSERT(vol.windowCount == 2u);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Power-cut suite (stream_plan 20).                                                             */
/* --------------------------------------------------------------------------------------------- */
/* Most records the 4-sector test volume holds (1-byte records), plus one per sector */
#define SSF_FSR_UT_CUT_MAX_RECS \
    (SSF_FSR_UT_SECTORS * (((SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) / \
                            SSF_FSR_RECORD_SIZE(1u, SSF_FSR_REC_CRC_SIZE)) + 1u))
#define SSF_FSR_UT_CUT_POLLS (50u)     /* Busy polls that outlast any call */
#define SSF_FSR_UT_CUT_ANY_START (0xffffffffffffffffull)
typedef enum
{
    SSF_FSR_UT_CUT_APPEND,
    SSF_FSR_UT_CUT_SERVICE,
    SSF_FSR_UT_CUT_RESET,
    SSF_FSR_UT_CUT_FORMAT,
    SSF_FSR_UT_CUT_FILL_HEAD,          /* Setup, not cut: leave at most len bytes in the head */
    SSF_FSR_UT_CUT_FILL_WINDOW         /* Setup, not cut: a full window */
} SSFFSRUTCutOp_t;

typedef struct
{
    SSFFSRUTCutOp_t op;
    uint32_t len;
} SSFFSRUTCutStep_t;

typedef struct
{
    uint64_t offset[SSF_FSR_UT_CUT_MAX_RECS];
    uint16_t len[SSF_FSR_UT_CUT_MAX_RECS];
    uint32_t count;
    uint64_t cursor[SSF_FSR_CURSOR_SLOTS];
} SSFFSRUTCutModel_t;

/* State before a step, and what the clean run of it produced */
typedef struct
{
    uint64_t start;
    uint64_t end;
    uint64_t through;                  /* Service: the offset serviced */
    uint64_t recordAt;                 /* Append: where the record lands (a torn head opens at */
                                       /* its full end, audit R04)                             */
    uint64_t cleanStart;               /* Start after the step ran without a cut; for a retry */
                                       /* SSF_FSR_UT_CUT_ANY_START (opens may drop more)       */
} SSFFSRUTCutPre_t;

static SSFFSRUTCutModel_t _ssfFSRUTCutModel;
static SSFFSRUTCutModel_t _ssfFSRUTCutModelPre;
static uint8_t _ssfFSRUTCutSnap[SSF_FSR_UT_SECTORS * SSF_FSR_SECTOR_SIZE];
static uint32_t _ssfFSRUTCutCases;

/* --------------------------------------------------------------------------------------------- */
/* Drops the model's records the ring has dropped (below vol's start), keeping the order.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutCompact(const SSFFSRVol_t *vol, SSFFSRUTCutModel_t *model)
{
    uint32_t r;

    for (r = 0; (r < model->count) && (model->offset[r] < vol->startOffset); r++) { }
    memmove(&model->offset[0], &model->offset[r], (model->count - r) * sizeof(model->offset[0]));
    memmove(&model->len[0], &model->len[r], (model->count - r) * sizeof(model->len[0]));
    model->count -= r;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends a pattern record of len bytes and adds it to model; returns Append's result.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTCutAppend(SSFFSRVol_t *vol, SSFFSRUTCutModel_t *model, size_t len)
{
    static uint8_t data[SSF_FSR_MAX_RECORD];
    uint64_t offset = vol->isHeadTorn ?   /* A torn head opens at its full end (audit R04) */
                      (vol->headStart + SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) :
                      vol->endOffset;
    size_t i;

    for (i = 0; i < len; i++) data[i] = _SSFFSRUTPattern(offset, len, i);
    if (SSFFSRAppend(vol, data, len, NULL) == false) return false;
    if (model->count == SSF_FSR_UT_CUT_MAX_RECS) _SSFFSRUTCutCompact(vol, model);
    SSF_ASSERT(model->count < SSF_FSR_UT_CUT_MAX_RECS);
    model->offset[model->count] = offset;
    model->len[model->count] = (uint16_t)len;
    model->count++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Walker (20.4): the window, records, head tail and spare on flash agree with vol.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutWalk(const SSFFSRVol_t *vol)
{
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t next;
    SSFFSRRecHdr_t rec;
    const uint8_t *sector;
    uint64_t offset = vol->startOffset;
    uint64_t bound;
    uint32_t sequence = 0;
    uint32_t pos;
    uint16_t i = vol->oldest;
    uint16_t k;
    uint8_t c;

    for (k = 0; k < vol->windowCount; k++)
    {
        i = (k == 0) ? vol->oldest : _SSFFSRUTNextSector(i, &hdr);
        sector = &_ssfFSRUTMem[(size_t)i * SSF_FSR_SECTOR_SIZE];
        SSF_ASSERT(_SSFFSRUTGetHeader(i, &hdr));
        if (k == 0) SSF_ASSERT(hdr.sequence == vol->oldestSequence);
        else
        {
            SSF_ASSERT(hdr.sequence == (sequence + 1u + hdr.passed +
                                        (((hdr.flags & SSF_FSR_HEADER_FLAG_SKIP) != 0) ? 1u : 0)));
        }
        sequence = hdr.sequence;
        SSF_ASSERT((hdr.sectorStart == offset) && (hdr.sectorIndex == i));
        SSF_ASSERT((hdr.flags & ((~SSF_FSR_HEADER_FLAG_SKIP) & 0xFFu)) ==
                   (vol->encrypted ? SSF_FSR_HEADER_FLAG_ENCRYPTED : 0u));
        SSF_ASSERT(memcmp(hdr.kcv, vol->kcv, SSF_FSR_KCV_SIZE) == 0);
        SSF_ASSERT(memcmp(hdr.salt, vol->salt, SSF_FSR_SALT_SIZE) == 0);
        bound = vol->endOffset;
        if (i != vol->head)
        {
            (void)_SSFFSRUTNextSector(i, &next);
            bound = next.sectorStart;
        }
        pos = SSF_FSR_RECORD_AREA;
        while (offset < bound)
        {
            if ((_SSFFSRRecHdrDecodeForTest(&sector[pos], SSF_FSR_REC_HDR_SIZE, &rec) == false) ||
                (SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRUTCheckSize()) >
                 (SSF_FSR_SECTOR_SIZE - pos))) break;
            pos += SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRUTCheckSize());
            offset = hdr.sectorStart + (pos - SSF_FSR_RECORD_AREA);
        }
        if ((offset != bound) && (i != vol->head))
        {
            /* Torn at Mount: the next sector starts at this one's full end (audit R04) */
            SSF_ASSERT((offset < bound) &&
                       (bound == (hdr.sectorStart + SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)));
            offset = bound;
        }
        SSF_ASSERT(offset == bound);
        if (i == vol->head)
        {
            SSF_ASSERT(pos == vol->headPos);
            if (vol->isHeadClosed == false)
            { SSF_ASSERT(_SSFFSRUTIsBlank(&sector[pos], SSF_FSR_SECTOR_SIZE - pos)); }
        }
    }
    SSF_ASSERT((offset == vol->endOffset) && (sequence == vol->headSequence));
    if (vol->spareState == SSF_FSR_SPARE_BLANK)
    {
        i = (uint16_t)((vol->head + 1u) % SSF_FSR_UT_SECTORS);
        SSF_ASSERT(_SSFFSRUTIsBlank(&_ssfFSRUTMem[(size_t)i * SSF_FSR_SECTOR_SIZE],
                                    SSF_FSR_SECTOR_SIZE));
    }
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    { SSF_ASSERT(vol->serviceCursor[c] <= vol->endOffset); }
}

/* --------------------------------------------------------------------------------------------- */
/* Appends model records until the head has at most left bytes of room.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutFillHead(SSFFSRVol_t *vol, SSFFSRUTCutModel_t *model, uint32_t left)
{
    uint32_t len;

    for (;;)
    {
        len = SSF_FSR_SECTOR_SIZE - vol->headPos;
        if (len <= left) break;
        len -= left;
        if (len > (SSF_FSR_REC_HDR_SIZE + SSF_FSR_MAX_RECORD + _SSFFSRUTCheckSize()))
        { len = (SSF_FSR_MAX_RECORD / 2u) + 1u; }   /* Not 0 at a 1-byte maximum */
        else if (len <= (SSF_FSR_REC_HDR_SIZE + _SSFFSRUTCheckSize()))
        {
            /* A 1-byte record closes the gap if it fits, as in _SSFFSRUTFillHead() */
            if ((SSF_FSR_SECTOR_SIZE - vol->headPos) <
                SSF_FSR_RECORD_SIZE(1u, _SSFFSRUTCheckSize())) break;
            len = 1;
        }
        else len -= SSF_FSR_REC_HDR_SIZE + _SSFFSRUTCheckSize();
        SSF_ASSERT(_SSFFSRUTCutAppend(vol, model, len));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs step on vol (remounting after a Format); pre gets the state before it. Returns the       */
/* call's result (true for setup steps).                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTCutRun(SSFFSRVol_t *vol, SSFFSRUTCutModel_t *model,
                            const SSFFSRUTCutStep_t *step, SSFFSRUTCutPre_t *pre)
{
    bool result = true;

    pre->start = vol->startOffset;
    pre->end = vol->endOffset;
    pre->through = vol->endOffset;
    pre->recordAt = vol->isHeadTorn ?
                    (vol->headStart + SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) : vol->endOffset;
    switch (step->op)
    {
    case SSF_FSR_UT_CUT_APPEND:
        result = _SSFFSRUTCutAppend(vol, model, step->len);
        break;
    case SSF_FSR_UT_CUT_SERVICE:
        result = SSFFSRService(vol, 0, pre->through, NULL);
        break;
    case SSF_FSR_UT_CUT_RESET:
        result = SSFFSRReset(vol, NULL);
        break;
    case SSF_FSR_UT_CUT_FORMAT:
        SSFFSRUnmount(vol);
        result = SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                              (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                              (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSalt, NULL);
        if (result) SSF_ASSERT(_SSFFSRUTMountKeyed(vol, NULL));
        break;
    case SSF_FSR_UT_CUT_FILL_WINDOW:
        while (vol->windowCount < (SSF_FSR_UT_SECTORS - 1u))
        { SSF_ASSERT(_SSFFSRUTCutAppend(vol, model, SSF_FSR_MAX_RECORD)); }
        _SSFFSRUTCutFillHead(vol, model, step->len);
        break;
    default:
        _SSFFSRUTCutFillHead(vol, model, step->len);
        break;
    }

    /* With erases busy, one pump call after the step (FS-V05); it reads at most */
    if ((_ssfFSRUTBusy > 0) && (vol->magic != 0)) (void)SSFFSRTask(vol, NULL, NULL);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts an Append or Service left the start where it was or where the clean run put it; a     */
/* retry after a cut may open more sectors (a closed empty head is passed over), so any later    */
/* start is allowed then (the records from it on are still checked exactly).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutCheckStart(const SSFFSRVol_t *vol, const SSFFSRUTCutPre_t *pre)
{
    if (pre->cleanStart == SSF_FSR_UT_CUT_ANY_START) SSF_ASSERT(vol->startOffset >= pre->start);
    else SSF_ASSERT((vol->startOffset == pre->start) || (vol->startOffset == pre->cleanStart));
}

/* --------------------------------------------------------------------------------------------- */
/* Oracle (20.5) after a cut step and a remount: checks vol against model (the state before the  */
/* step) and updates model to what the volume shows.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutOracle(SSFFSRVol_t *vol, SSFFSRUTCutModel_t *model,
                               const SSFFSRUTCutStep_t *step, const SSFFSRUTCutPre_t *pre,
                               bool result)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t offset;
    uint32_t r;
    uint32_t svc;
    uint32_t torn;
    uint32_t corrupts;
    uint32_t devices = 0;
    size_t len;
    size_t j;
    uint8_t c;
    bool isNew = false;

    _SSFFSRUTCutWalk(vol);
    _SSFFSRUTCheckSameAsMount(vol);

    /* What the step left: all or nothing */
    switch (step->op)
    {
    case SSF_FSR_UT_CUT_APPEND:
        /* An open alone may move the end to a torn head's full end: new only past that */
        /* A torn record the head goes on after moves the end too, but is not the newest (F9-03) */
        torn = SSF_FSR_RECORD_SIZE(step->len, _SSFFSRUTCheckSize());
        isNew = (vol->endOffset > pre->recordAt) && (vol->lastOffset == pre->recordAt);
        SSF_ASSERT(isNew || (result == false));
        SSF_ASSERT(isNew || (vol->endOffset == pre->end) || (vol->endOffset == pre->recordAt) ||
                   (_SSFFSRUTIsTornOpen(step->len) &&
                    (vol->endOffset == (pre->recordAt + torn))));
        if (isNew && (result == false))
        {
            /* On flash although the call failed (cut after the record): the model takes it */
            SSF_ASSERT(model->count < SSF_FSR_UT_CUT_MAX_RECS);
            model->offset[model->count] = pre->recordAt;
            model->len[model->count] = (uint16_t)step->len;
            model->count++;
        }
        _SSFFSRUTCutCheckStart(vol, pre);
        break;
    case SSF_FSR_UT_CUT_SERVICE:
        isNew = (vol->serviceCursor[0] == pre->through);
        SSF_ASSERT(isNew || ((result == false) && (vol->serviceCursor[0] == model->cursor[0])));
        if (isNew) model->cursor[0] = pre->through;

        /* A completed Service adds its record, or (no room, S33) opens a sector: same end; */
        /* after a torn head the sector opens at the head's full end (audit R04)            */
        svc = SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, _SSFFSRUTCheckSize());
        SSF_ASSERT((vol->endOffset == pre->end) || (vol->endOffset == pre->recordAt) ||
                   ((isNew || _SSFFSRUTIsTornOpen(SSF_FSR_SERVICE_LEN)) &&
                             ((vol->endOffset == (pre->end + svc)) ||
                              (vol->endOffset == (pre->recordAt + svc)))));
        _SSFFSRUTCutCheckStart(vol, pre);
        break;
    case SSF_FSR_UT_CUT_RESET:
    case SSF_FSR_UT_CUT_FORMAT:
        isNew = (vol->startOffset != pre->start);
        SSF_ASSERT(isNew || (result == false) ||
                   ((step->op == SSF_FSR_UT_CUT_RESET) && (pre->start == pre->end)));
        if (isNew)
        {
            /* Emptied: Reset at the old end, Format beyond every old record */
            SSF_ASSERT(vol->startOffset == vol->endOffset);
            if (step->op == SSF_FSR_UT_CUT_RESET) SSF_ASSERT(vol->endOffset == pre->end);
            else SSF_ASSERT(vol->endOffset > pre->end);
            model->count = 0;
            for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) model->cursor[c] = vol->endOffset;
        }
        else SSF_ASSERT(vol->endOffset == pre->end);
        break;
    default:
        SSF_ERROR();
        break;
    }
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    { SSF_ASSERT(vol->serviceCursor[c] == model->cursor[c]); }

    /* Exactly the model's records from the start on, in order, then END; the only CORRUPTs  */
    /* (AUTH_FAIL encrypted) are tears, one for each cut at most: the step's and its retry's    */
    for (r = 0; (r < model->count) && (model->offset[r] < vol->startOffset); r++) { }
    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    corrupts = 0;
    for (;;)
    {
        outcome = SSF_FSR_OUTCOME_MAX;
        if (SSFFSRReadRecord(vol, &reader, buf, sizeof(buf), &len, &outcome) == false)
        {
            /* A unit a cut left unreadable: DEVICE once for the place, then CORRUPT (LR13) */
            if ((outcome == SSF_FSR_OUTCOME_DEVICE) && (_ssfFSRUTSim.unreadableCount > 0))
            {
                devices++;
                SSF_ASSERT(devices <= _ssfFSRUTSim.unreadableCount);
                continue;
            }
            if ((outcome != SSF_FSR_OUTCOME_CORRUPT) &&
                ((vol->encrypted == false) || (outcome != SSF_FSR_OUTCOME_AUTH_FAIL))) break;
            corrupts++;
            SSF_ASSERT(corrupts <= 2u);
            continue;
        }
        SSF_ASSERT(r < model->count);
        offset = SSFFSRTell(&reader) - SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize());
        SSF_ASSERT((offset == model->offset[r]) && (len == model->len[r]));
        for (j = 0; j < len; j++) SSF_ASSERT(buf[j] == _SSFFSRUTPattern(offset, len, j));
        r++;
    }
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) && (r == model->count));
}

/* --------------------------------------------------------------------------------------------- */
/* Follow-up after the oracle: a small Append succeeds and reads back; the walker still passes.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutFollowUp(SSFFSRVol_t *vol)
{
    static uint8_t big[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint8_t buf[7];
    size_t len;
    size_t j;
    bool isTorn = vol->isHeadTorn;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_END, 0);
    _SSFFSRUTAppendRec(vol, SSF_FSR_UT_LEN(sizeof(buf)), true);

    /* After a tear the reader at the old end meets the torn record: at most one CORRUPT (or   */
    /* AUTH_FAIL), none when the torn end reads erased (R04)                                   */
    if (SSFFSRReadRecord(vol, &reader, buf, sizeof(buf), &len, &outcome) == false)
    {
        SSF_ASSERT(isTorn);
        if (outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL)
        {
            /* Its header is whole: its length first, then its bad check */
            SSF_ASSERT(SSFFSRReadRecord(vol, &reader, big, sizeof(big), &len, &outcome) ==
                       false);
        }
        if (outcome == SSF_FSR_OUTCOME_DEVICE)
        {
            /* A unit the cut left unreadable: the same read failing again is CORRUPT (LR13) */
            SSF_ASSERT(SSFFSRReadRecord(vol, &reader, big, sizeof(big), &len, &outcome) ==
                       false);
        }
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                   (vol->encrypted && (outcome == SSF_FSR_OUTCOME_AUTH_FAIL)));
        SSF_ASSERT(SSFFSRReadRecord(vol, &reader, buf, sizeof(buf), &len, &outcome));
    }
    for (j = 0; j < len; j++)
    {
        SSF_ASSERT(buf[j] == _SSFFSRUTPattern(SSFFSRTell(&reader) -
                                              SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize()),
                                              len, j));
    }
    _SSFFSRUTCutWalk(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Gives model what step, run without a cut, did beyond its record.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutApply(const SSFFSRVol_t *vol, SSFFSRUTCutModel_t *model,
                              const SSFFSRUTCutStep_t *step, const SSFFSRUTCutPre_t *pre)
{
    uint8_t c;

    if (step->op == SSF_FSR_UT_CUT_SERVICE) model->cursor[0] = pre->through;
    if ((step->op == SSF_FSR_UT_CUT_RESET) || (step->op == SSF_FSR_UT_CUT_FORMAT))
    {
        model->count = 0;
        for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) model->cursor[c] = vol->endOffset;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Restores the device to the snapshot and seeds torn patterns with (volume, step, k, pass).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCutRestore(uint32_t s1, uint32_t s2)
{
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];

    memset(seed, 0, sizeof(seed));
    _SSFFSRUTSimInit();
    memcpy(_ssfFSRUTMem, _ssfFSRUTCutSnap, sizeof(_ssfFSRUTCutSnap));
    SSF_PUTU32LE(&seed[0], s1);
    SSF_PUTU32LE(&seed[4], s2);
    SSFFSSimSetSeed(&_ssfFSRUTSim, seed, sizeof(seed));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the workload (20.3) with a cut at every op of every step, each kind, and a seeded  */
/* second cut during the retry (20.5) on the volumes the helpers make (plain or encrypted).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPowerCuts(void)
{
    static const SSFFSRUTCutStep_t steps[] =
    {
        { SSF_FSR_UT_CUT_APPEND, 1u }, { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(10u) },
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(255u) },
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_MAX_RECORD },
        { SSF_FSR_UT_CUT_SERVICE, 0 },
        { SSF_FSR_UT_CUT_FILL_HEAD,
          SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_REC_CRC_SIZE) - 1u },
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(40u) },
        { SSF_FSR_UT_CUT_FILL_WINDOW,
          SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_REC_CRC_SIZE) - 1u },
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(40u) },
        { SSF_FSR_UT_CUT_FILL_HEAD, SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN,
                                                        SSF_FSR_REC_CRC_SIZE) - 1u },
        { SSF_FSR_UT_CUT_SERVICE, 0 },
        { SSF_FSR_UT_CUT_FILL_WINDOW, 0 },
        { SSF_FSR_UT_CUT_FORMAT, 0 }, { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(30u) },
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(20u) }, { SSF_FSR_UT_CUT_RESET, 0 },
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(20u) }
    };
    SSFFSRVol_t vol;
    SSFFSRUTCutPre_t pre;
    SSFFSRUTCutPre_t pre2;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    SSFFSSimCut_t kind;
    uint32_t volId = (_ssfFSRUTKeyOpt == NULL) ? 0 : 1u;
    uint32_t seed = 0x2545f491ul + volId;
    uint32_t n;
    uint32_t k;
    uint32_t st;
    bool result;

    _SSFFSRUTFreshVolume(&vol);
    memset(&_ssfFSRUTCutModel, 0, sizeof(_ssfFSRUTCutModel));
    for (st = 0; st < (sizeof(steps) / sizeof(steps[0])); st++)
    {
        /* The clean run: snapshot before, op count, the start it leaves */
        memcpy(_ssfFSRUTCutSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTCutSnap));
        memcpy(&_ssfFSRUTCutModelPre, &_ssfFSRUTCutModel, sizeof(_ssfFSRUTCutModel));
        SSFFSSimGetCounters(&_ssfFSRUTSim, &before);
        SSF_ASSERT(_SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &steps[st], &pre));
        SSFFSSimGetCounters(&_ssfFSRUTSim, &after);
        if (steps[st].op >= SSF_FSR_UT_CUT_FILL_HEAD) continue;
        n = (uint32_t)((after.programs - before.programs) + (after.erases - before.erases));
        SSF_ASSERT(n > 0);
        pre.cleanStart = vol.startOffset;
        SSFFSRUnmount(&vol);

        /* A cut at every op of the step, each kind */
        for (k = 0; k < n; k++)
        {
            for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX;
                 kind = (SSFFSSimCut_t)(kind + 1))
            {
                _SSFFSRUTCutRestore((volId << 24) | (st << 16) | k, (uint32_t)kind);
                memcpy(&_ssfFSRUTCutModel, &_ssfFSRUTCutModelPre, sizeof(_ssfFSRUTCutModel));
                SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
                SSFFSSimCutAt(&_ssfFSRUTSim, k, kind);
                result = _SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &steps[st], &pre2);
                SSF_ASSERT(_ssfFSRUTSim.isCutArmed == false);
                if (vol.magic != 0) SSFFSRUnmount(&vol);
                SSFFSSimPowerOn(&_ssfFSRUTSim);
                SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
                pre2.cleanStart = pre.cleanStart;
                _SSFFSRUTCutOracle(&vol, &_ssfFSRUTCutModel, &steps[st], &pre2, result);
                _ssfFSRUTCutCases++;

                /* A seeded 1 in 8: the app retries and power is cut again during the retry */
                seed = (seed * 1103515245u) + 12345u;
                if (((seed >> 16) & 7u) == 0)
                {
                    SSFFSSimCutAt(&_ssfFSRUTSim, (seed >> 4) % (n + 1u),
                                  (SSFFSSimCut_t)((seed >> 8) % SSF_FS_SIM_CUT_MAX));
                    result = _SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &steps[st], &pre2);
                    _ssfFSRUTSim.isCutArmed = false;   /* The retry may finish before its cut */
                    if (vol.magic != 0) SSFFSRUnmount(&vol);
                    SSFFSSimPowerOn(&_ssfFSRUTSim);
                    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
                    pre2.cleanStart = SSF_FSR_UT_CUT_ANY_START;
                    _SSFFSRUTCutOracle(&vol, &_ssfFSRUTCutModel, &steps[st], &pre2, result);
                    _ssfFSRUTCutCases++;
                }
                _SSFFSRUTCutFollowUp(&vol);
                SSFFSRUnmount(&vol);
            }
        }

        /* Continue from the clean run's state */
        _SSFFSRUTCutRestore(0, 0);
        memcpy(&_ssfFSRUTCutModel, &_ssfFSRUTCutModelPre, sizeof(_ssfFSRUTCutModel));
        SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
        SSF_ASSERT(_SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &steps[st], &pre));
        _SSFFSRUTCutApply(&vol, &_ssfFSRUTCutModel, &steps[st], &pre);
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut in a call entered with the erase-ahead of the call before it still in flight */
/* (T04): no remount between them, so the later call runs on the RAM state the first one left.   */
/* The cut comes while the call waits for the erase (that sector is torn) or at each op the call */
/* makes, each kind. On an almost empty and on a full window.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPowerCutsInFlight(void)
{
    /* Each opens a sector and leaves its erase-ahead running; the head has less room than left */
    static const struct { SSFFSRUTCutStep_t step; uint32_t left; } firsts[] =
    {
        { { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(40u) },
          SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_REC_CRC_SIZE) - 1u },
        { { SSF_FSR_UT_CUT_SERVICE, 0 },
          SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_REC_CRC_SIZE) - 1u },
        { { SSF_FSR_UT_CUT_RESET, 0 }, SSF_FSR_SECTOR_SIZE / 2u }
    };
    static const SSFFSRUTCutStep_t steps[] =
    {
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_UT_LEN(20u) },
        { SSF_FSR_UT_CUT_APPEND, SSF_FSR_MAX_RECORD },
        { SSF_FSR_UT_CUT_SERVICE, 0 }, { SSF_FSR_UT_CUT_RESET, 0 }, { SSF_FSR_UT_CUT_FORMAT, 0 }
    };
    static const SSFFSRUTCutStep_t fill = { SSF_FSR_UT_CUT_FILL_WINDOW, SSF_FSR_SECTOR_SIZE / 2u };
    SSFFSRUTCutStep_t head = { SSF_FSR_UT_CUT_FILL_HEAD, 0 };
    SSFFSRVol_t vol;
    SSFFSRUTCutPre_t pre;
    SSFFSRUTCutPre_t pre2;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    SSFFSSimCut_t kind;
    uint32_t volId = (_ssfFSRUTKeyOpt == NULL) ? 0 : 1u;
    uint64_t cleanStart;
    uint32_t f;
    uint32_t st;
    uint32_t k;
    uint32_t n;
    uint8_t full;
    bool result;

    for (full = 0; full < 2u; full++)
    {
        for (f = 0; f < (sizeof(firsts) / sizeof(firsts[0])); f++)
        {
            _ssfFSRUTBusy = 0;
            _SSFFSRUTFreshVolume(&vol);
            memset(&_ssfFSRUTCutModel, 0, sizeof(_ssfFSRUTCutModel));
            SSF_ASSERT(_SSFFSRUTCutAppend(&vol, &_ssfFSRUTCutModel, SSF_FSR_UT_LEN(10u)));
            if (full == 1u)
            { SSF_ASSERT(_SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &fill, &pre)); }
            head.len = firsts[f].left;
            SSF_ASSERT(_SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &head, &pre));
            SSFFSRUnmount(&vol);
            memcpy(_ssfFSRUTCutSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTCutSnap));
            memcpy(&_ssfFSRUTCutModelPre, &_ssfFSRUTCutModel, sizeof(_ssfFSRUTCutModel));
            _ssfFSRUTBusy = SSF_FSR_UT_CUT_POLLS;
            for (st = 0; st < (sizeof(steps) / sizeof(steps[0])); st++)
            {
                /* k 0 is the clean run, k 1 the cut in the wait, k 2 on the ops */
                n = 0;
                cleanStart = 0;
                for (k = 0; k < (n + 2u); k++)
                {
                    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX;
                         kind = (SSFFSSimCut_t)(kind + 1))
                    {
                        _SSFFSRUTCutRestore((volId << 24) | (full << 23) | (f << 20) |
                                            (st << 16) | k, 0x100u + (uint32_t)kind);
                        memcpy(&_ssfFSRUTCutModel, &_ssfFSRUTCutModelPre,
                               sizeof(_ssfFSRUTCutModel));
                        SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
                        SSF_ASSERT(_SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &firsts[f].step,
                                                   &pre));
                        _SSFFSRUTCutApply(&vol, &_ssfFSRUTCutModel, &firsts[f].step, &pre);
                        SSF_ASSERT(_ssfFSRUTSim.isErasing);
                        if (k == 1u) SSFFSSimCutNow(&_ssfFSRUTSim, kind);
                        else if (k > 1u) SSFFSSimCutAt(&_ssfFSRUTSim, k - 2u, kind);
                        SSFFSSimGetCounters(&_ssfFSRUTSim, &before);
                        result = _SSFFSRUTCutRun(&vol, &_ssfFSRUTCutModel, &steps[st], &pre2);
                        if (k == 0)
                        {
                            SSF_ASSERT(result);
                            SSFFSSimGetCounters(&_ssfFSRUTSim, &after);
                            n = (uint32_t)((after.programs - before.programs) +
                                           (after.erases - before.erases));
                            cleanStart = vol.startOffset;
                            SSFFSRUnmount(&vol);
                            break;
                        }
                        SSF_ASSERT(_ssfFSRUTSim.isPoweredOff);
                        if (vol.magic != 0) SSFFSRUnmount(&vol);
                        SSFFSSimPowerOn(&_ssfFSRUTSim);
                        SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
                        pre2.cleanStart = cleanStart;
                        _SSFFSRUTCutOracle(&vol, &_ssfFSRUTCutModel, &steps[st], &pre2, result);
                        _SSFFSRUTCutFollowUp(&vol);
                        SSFFSRUnmount(&vol);
                        _ssfFSRUTCutCases++;
                    }
                }
            }
        }
    }
    _SSFFSRUTSimDeInit();
    _ssfFSRUTBusy = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the power-cut suite plain and encrypted at busy 0, 1 and 3 (FS-V05 D130 b): the same     */
/* ops, so the same case count each time (36.2).                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPowerCutsBusy(void)
{
    uint32_t cases0 = 0;
    uint32_t busy;

    for (busy = 0; busy <= 3u; busy += (busy == 0) ? 1u : 2u)
    {
        _ssfFSRUTBusy = busy;
        _ssfFSRUTCutCases = 0;
        _SSFFSRUTPowerCuts();
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = _ssfFSRUTKey;
        _SSFFSRUTPowerCuts();
        _ssfFSRUTKeyOpt = NULL;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        if (busy == 0) cases0 = _ssfFSRUTCutCases;
        SSF_ASSERT((cases0 > 0) && (_ssfFSRUTCutCases == cases0));
    }
    _ssfFSRUTBusy = 0;

    /* Calls entered with an erase in flight */
    _ssfFSRUTCutCases = 0;
    _SSFFSRUTPowerCutsInFlight();
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTPowerCutsInFlight();
    _ssfFSRUTKeyOpt = NULL;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    SSF_ASSERT(_ssfFSRUTCutCases > 300u);
}

/* --------------------------------------------------------------------------------------------- */
/* Decay suite (stream_plan 21).                                                                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _ssfFSRUTDecaySeq[SSF_FSR_UT_CUT_MAX_RECS];  /* Sector sequence of each record */
static uint32_t _ssfFSRUTDecayCases;
static uint64_t _ssfFSRUTDecayStart;   /* Window start before the flip (large records drop the */
static uint32_t _ssfFSRUTDecayOldest;  /* first sector while building); its oldest sequence     */

/* --------------------------------------------------------------------------------------------- */
/* Builds the decay volume: a window of 3 sectors of mixed records with service records in the   */
/* middle sector and at the head's start, then more records in the head. Fills the model.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTDecayBuild(SSFFSRVol_t *vol, SSFFSRUTCutModel_t *model)
{
    static const uint16_t lens[] =
    {
        1u, SSF_FSR_UT_LEN(40u), SSF_FSR_UT_LEN(255u), (SSF_FSR_MAX_RECORD / 2u) + 1u,
        SSF_FSR_MAX_RECORD
    };
    uint16_t head;
    uint32_t i = 0;
    uint32_t inHead = 0;

    _ssfFSRUTSeedCount = 0;   /* The same nonces with and without busy erases (36.2) */
    _SSFFSRUTFreshVolume(vol);
    memset(model, 0, sizeof(*model));
    while ((vol->windowCount < 3u) ||
           ((inHead < 6u) && (vol->headPos < (SSF_FSR_SECTOR_SIZE / 2u))))   /* Small sectors */
    {
        head = vol->head;
        SSF_ASSERT(_SSFFSRUTCutAppend(vol, model, lens[i % (sizeof(lens) / sizeof(lens[0]))]));
        if (_ssfFSRUTBusy > 0) SSF_ASSERT(SSFFSRTask(vol, NULL, NULL));
        _ssfFSRUTDecaySeq[model->count - 1u] = vol->headSequence;
        i++;
        inHead = (vol->head == head) ? (inHead + 1u) : 1u;

        /* A service record in the middle sector, and one right after the head's first record */
        if (((vol->windowCount == 2u) && (inHead == 2u)) ||
            ((vol->windowCount == 3u) && (inHead == 1u)))
        {
            SSF_ASSERT(SSFFSRService(vol, 0, vol->endOffset, NULL));
            model->cursor[0] = vol->endOffset;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* One decay case: restore the image, flip bit of byte offset, remount and check (21.3).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTDecayCase(const SSFFSRUTCutModel_t *model, uint32_t maxSeq, uint32_t offset,
                               uint8_t bit)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    static bool found[SSF_FSR_UT_CUT_MAX_RECS];
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    uint64_t at;
    uint32_t seqF = 0;
    uint32_t r = 0;
    uint32_t n;
    size_t len;
    size_t j;
    uint8_t c;
    bool isTorn;

    /* The flipped sector's sequence before the flip; 0 outside the window (nothing lost) */
    if (_SSFFSRUTGetHeader((uint16_t)(offset / SSF_FSR_SECTOR_SIZE), &hdr) &&
        (hdr.sequence >= _ssfFSRUTDecayOldest) && (hdr.sequence <= maxSeq))
    { seqF = hdr.sequence; }
    SSFFSSimFlipBit(&_ssfFSRUTSim, offset, bit);

    /* Mount succeeds and writes nothing */
    SSFFSSimGetCounters(&_ssfFSRUTSim, &before);
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &after);
    SSF_ASSERT((after.programs == before.programs) && (after.erases == before.erases));

    /* Every record read is the model's, exactly; anything else is reported, never returned */
    memset(found, 0, sizeof(found));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (n = 0; n < ((4u * model->count) + 16u); n++)
    {
        outcome = SSF_FSR_OUTCOME_MAX;
        if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome))
        {
            at = SSFFSRTell(&reader) - SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize());
            while ((r < model->count) && (model->offset[r] < at)) r++;
            SSF_ASSERT((r < model->count) && (model->offset[r] == at) && (model->len[r] == len));
            for (j = 0; j < len; j++) SSF_ASSERT(buf[j] == _SSFFSRUTPattern(at, len, j));
            found[r] = true;
            continue;
        }
        if (outcome == SSF_FSR_OUTCOME_END) break;
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_CORRUPT) || (outcome == SSF_FSR_OUTCOME_LOST) ||
                   (outcome == SSF_FSR_OUTCOME_AUTH_FAIL));
    }
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);

    /* Only the flipped sector's records and older ones may be missing */
    for (r = 0; r < model->count; r++)
    {
        if ((_ssfFSRUTDecaySeq[r] > seqF) && (model->offset[r] >= _ssfFSRUTDecayStart))
        { SSF_ASSERT(found[r]); }
    }

    /* Cursors only fall back (records delivered again, never skipped) */
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    { SSF_ASSERT(vol.serviceCursor[c] <= model->cursor[c]); }

    /* Follow-up: an Append reads back (decayed sectors break the walker's rules, so it runs  */
    /* after the Reset); the next open's sequence was never used before the flip (S37)         */
    isTorn = vol.isHeadTorn;
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_END, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(7u), true);
    if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) == false)
    {
        /* A head torn at Mount: the rest of it reads as one CORRUPT first (R04) */
        SSF_ASSERT(isTorn && ((outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                              (outcome == SSF_FSR_OUTCOME_AUTH_FAIL)));
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome));
    }
    SSF_ASSERT(len == SSF_FSR_UT_LEN(7u));
    at = SSFFSRTell(&reader) - SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize());
    for (j = 0; j < len; j++) SSF_ASSERT(buf[j] == _SSFFSRUTPattern(at, len, j));
    SSF_ASSERT(SSFFSRReset(&vol, NULL));
    SSF_ASSERT(vol.headSequence > maxSeq);
    _SSFFSRUTCutWalk(&vol);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);
    _ssfFSRUTDecayCases++;
}

static uint32_t _ssfFSRUTDecayCrc[2]; /* CRC-32 of the decay image built at busy 0: plain, keyed */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests decay (21.4) on the volumes the helpers make (plain or encrypted): every bit of    */
/* the head's and the middle sector's header and first records, plus seeded flips anywhere and   */
/* in programmed bytes (isRegions false: seeded only); every bit of the volume with              */
/* SSF_FSR_EXHAUSTIVE_UNIT_TEST.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTDecay(uint32_t seeded, bool isRegions)
{
    SSFFSRVol_t vol;
    uint32_t crc;
    uint32_t region[2];
    uint32_t maxSeq;
    uint32_t seed = 0x6d2b79f5ul + seeded;
    uint32_t offset;
    uint32_t i;
    uint32_t k;
    uint8_t bit;
    const uint32_t size = SSF_FSR_UT_SECTORS * SSF_FSR_SECTOR_SIZE;
    const uint32_t span = SSF_FSR_RECORD_AREA + 256u;

    _SSFFSRUTDecayBuild(&vol, &_ssfFSRUTCutModel);
    maxSeq = vol.headSequence;
    _ssfFSRUTDecayStart = vol.startOffset;
    _ssfFSRUTDecayOldest = vol.oldestSequence;
    region[0] = (uint32_t)vol.head * SSF_FSR_SECTOR_SIZE;
    region[1] = (uint32_t)((vol.oldest + 1u) % SSF_FSR_UT_SECTORS) * SSF_FSR_SECTOR_SIZE;
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    memcpy(_ssfFSRUTCutSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTCutSnap));

    /* Built with erases busy, the image is the one built without (36.2) */
    crc = SSFCRC32(_ssfFSRUTCutSnap, sizeof(_ssfFSRUTCutSnap), SSF_CRC32_INITIAL);
    if (_ssfFSRUTBusy == 0) _ssfFSRUTDecayCrc[_ssfFSRUTKeyOpt != NULL] = crc;
    else SSF_ASSERT(crc == _ssfFSRUTDecayCrc[_ssfFSRUTKeyOpt != NULL]);

#if SSF_FSR_EXHAUSTIVE_UNIT_TEST == 1
    SSF_UNUSED_INT(span);
    SSF_UNUSED_INT(region[0]);
    SSF_UNUSED_INT(isRegions);
    k = 0;   /* Used only by the sampled form below */
    SSF_UNUSED_INT(k);
    for (offset = 0; offset < size; offset++)
    {
        for (bit = 0; bit < 8u; bit++)
        {
            _SSFFSRUTCutRestore(offset, bit);
            _SSFFSRUTDecayCase(&_ssfFSRUTCutModel, maxSeq, offset, bit);
        }
    }
#else
    /* Every bit of both regions */
    for (k = 0; isRegions && (k < 2u); k++)
    {
        for (offset = region[k]; offset < (region[k] + span); offset++)
        {
            for (bit = 0; bit < 8u; bit++)
            {
                _SSFFSRUTCutRestore(offset, bit);
                _SSFFSRUTDecayCase(&_ssfFSRUTCutModel, maxSeq, offset, bit);
            }
        }
    }
#endif /* SSF_FSR_EXHAUSTIVE_UNIT_TEST */

    /* Seeded: anywhere, then in programmed bytes */
    for (i = 0; i < (2u * seeded); i++)
    {
        do
        {
            seed = (seed * 1103515245u) + 12345u;
            offset = (seed >> 3) % size;
        } while ((i >= seeded) && (_ssfFSRUTCutSnap[offset] == 0xffu));
        bit = (uint8_t)((seed >> 24) & 7u);
        _SSFFSRUTCutRestore(offset, 0x100u + i);
        _SSFFSRUTDecayCase(&_ssfFSRUTCutModel, maxSeq, offset, bit);
    }
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Rotation and endurance (stream_plan 22).                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FSR_UT_WEAR_1K,                /* 1 KB records (or the maximum if smaller) */
    SSF_FSR_UT_WEAR_SERVICE,           /* Random sizes, Service every 7 */
    SSF_FSR_UT_WEAR_RESET,             /* Random sizes, Reset every 50 */
    SSF_FSR_UT_WEAR_REMOUNT,           /* Random sizes, remount every 50 */
    SSF_FSR_UT_WEAR_FORMAT,            /* Random sizes, Format every 500 */
    SSF_FSR_UT_WEAR_MIXED              /* Long run: random sizes, Service every 7, remount */
                                       /* every 10,000                                      */
} SSFFSRUTWear_t;

static uint32_t _ssfFSRUTWearExpect[SSF_FSR_UT_SECTORS];  /* Expected erases per sector */
static uint64_t _ssfFSRUTWearBytes;    /* Expected bytes programmed */
static bool _ssfFSRUTWearMounted;      /* Mounted since the last open: it re-erases the spare */

/* --------------------------------------------------------------------------------------------- */
/* Accounts for a sector open by the call that ran from (seq, head): the spare's erase after a   */
/* Mount (S38), the header, the erase-ahead (S31). Strict rotation: the open is the next sector. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTWearOpened(const SSFFSRVol_t *vol, uint32_t seq, uint16_t head)
{
    if (vol->headSequence == seq) return;
    SSF_ASSERT(vol->headSequence == (seq + 1u));
    SSF_ASSERT(vol->head == ((head + 1u) % SSF_FSR_UT_SECTORS));
    if (_ssfFSRUTWearMounted) _ssfFSRUTWearExpect[vol->head]++;
    _ssfFSRUTWearExpect[(vol->head + 1u) % SSF_FSR_UT_SECTORS]++;
    _ssfFSRUTWearMounted = false;
    _ssfFSRUTWearBytes += SSF_FSR_RECORD_AREA;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the simulator's per-sector erases and bytes programmed are exactly as expected.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTWearCheck(void)
{
    SSFFSSimCounters_t c;
    uint16_t i;

    SSFFSSimGetCounters(&_ssfFSRUTSim, &c);
    SSF_ASSERT(c.bytesProgrammed == _ssfFSRUTWearBytes);
    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    { SSF_ASSERT(_ssfFSRUTEraseCounts[i] == _ssfFSRUTWearExpect[i]); }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one wear workload of n Appends on the volume the helpers make (22.3, 22.4): exact  */
/* erases per sector and bytes programmed, then every record left reads back. With isReport the  */
/* report is printed.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTWear(SSFFSRUTWear_t mode, uint32_t n, bool isReport)
{
    static uint8_t data[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t payload = 0;
    uint64_t at;
    uint32_t rng = 0x9e3779b9ul + (uint32_t)mode;
    uint32_t pump = 0x85ebca6bul + (uint32_t)mode;
    uint32_t mn = 0xfffffffful;
    uint32_t mx = 0;
    uint32_t sum = 0;
    uint32_t seq;
    uint32_t i;
    size_t len;
    size_t j;
    uint16_t head;

    _SSFFSRUTFreshVolume(&vol);
    memset(_ssfFSRUTEraseCounts, 0, sizeof(_ssfFSRUTEraseCounts));
    memset(_ssfFSRUTWearExpect, 0, sizeof(_ssfFSRUTWearExpect));
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    _ssfFSRUTWearBytes = 0;
    _ssfFSRUTWearMounted = true;
    for (i = 0; i < n; i++)
    {
        /* An Append of a pattern record (the open, if any, keeps the end: offset known) */
        rng = (rng * 1103515245u) + 12345u;
        len = (mode == SSF_FSR_UT_WEAR_1K) ? SSF_MIN(1024u, SSF_FSR_MAX_RECORD) :
              (1u + ((rng >> 8) % SSF_FSR_MAX_RECORD));
        at = vol.endOffset;
        for (j = 0; j < len; j++) data[j] = _SSFFSRUTPattern(at, len, j);
        seq = vol.headSequence;
        head = vol.head;
        SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
        payload += len;
        _ssfFSRUTWearBytes += SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize());
        _SSFFSRUTWearOpened(&vol, seq, head);

        /* With erases busy, 0 to 3 pump calls (their own seed: the busy 0 run is unchanged) */
        if (_ssfFSRUTBusy > 0)
        {
            pump = (pump * 1103515245u) + 12345u;
            for (j = 0; j < ((pump >> 16) % 4u); j++) SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));
        }

        /* A Service: a record, or a new sector's header when the head has no room (S33) */
        if (((mode == SSF_FSR_UT_WEAR_SERVICE) || (mode == SSF_FSR_UT_WEAR_MIXED)) &&
            ((i % 7u) == 0))
        {
            seq = vol.headSequence;
            head = vol.head;
            SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
            if (vol.headSequence == seq)
            {
                _ssfFSRUTWearBytes += SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN,
                                                          _SSFFSRUTCheckSize());
            }
            _SSFFSRUTWearOpened(&vol, seq, head);
        }
        if ((mode == SSF_FSR_UT_WEAR_RESET) && ((i % 50u) == 49u))
        {
            seq = vol.headSequence;
            head = vol.head;
            SSF_ASSERT(SSFFSRReset(&vol, NULL));
            SSF_ASSERT(vol.headSequence != seq);
            _SSFFSRUTWearOpened(&vol, seq, head);
        }
        if (((mode == SSF_FSR_UT_WEAR_REMOUNT) && ((i % 50u) == 49u)) ||
            ((mode == SSF_FSR_UT_WEAR_MIXED) && ((i % 10000u) == 9999u)))
        {
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
            _ssfFSRUTWearMounted = true;
        }
        if ((mode == SSF_FSR_UT_WEAR_FORMAT) && ((i % 500u) == 499u))
        {
            /* Format erases the sector after the head and the one after that (S24) */
            head = vol.head;
            SSFFSRUnmount(&vol);
            SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                                    (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                                    (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSalt, NULL));
            _ssfFSRUTWearExpect[(head + 1u) % SSF_FSR_UT_SECTORS]++;
            _ssfFSRUTWearExpect[(head + 2u) % SSF_FSR_UT_SECTORS]++;
            _ssfFSRUTWearBytes += SSF_FSR_RECORD_AREA;
            SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
            _ssfFSRUTWearMounted = true;
        }
        if ((i % 1000u) == 999u) _SSFFSRUTWearCheck();
    }
    _SSFFSRUTWearCheck();

    /* Only opens erase: strict rotation keeps every sector within 1 of the others */
    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    {
        mn = SSF_MIN(mn, _ssfFSRUTEraseCounts[i]);
        mx = SSF_MAX(mx, _ssfFSRUTEraseCounts[i]);
        sum += _ssfFSRUTEraseCounts[i];
    }
    if ((mode == SSF_FSR_UT_WEAR_1K) || (mode == SSF_FSR_UT_WEAR_SERVICE) ||
        (mode == SSF_FSR_UT_WEAR_RESET))
    { SSF_ASSERT((mx - mn) <= 1u); }

    /* Every record left reads back */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (i = 0; SSFFSRReadRecord(&vol, &reader, data, sizeof(data), &len, &outcome); i++)
    {
        at = SSFFSRTell(&reader) - SSF_FSR_RECORD_SIZE(len, _SSFFSRUTCheckSize());
        for (j = 0; j < len; j++) SSF_ASSERT(data[j] == _SSFFSRUTPattern(at, len, j));
    }
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
    SSF_ASSERT((i > 0) == (vol.startOffset != vol.endOffset));   /* Reset may end the run */
    if (isReport)
    {
        printf("ssffsr endurance: P %u, sector %lu, %u sectors, %s, workload %d, %lu Appends\n",
               (unsigned)SSF_FSR_PROGRAM_UNIT, (unsigned long)SSF_FSR_SECTOR_SIZE,
               (unsigned)SSF_FSR_UT_SECTORS, (_ssfFSRUTKeyOpt == NULL) ? "plain" : "encrypted",
               (int)mode, (unsigned long)n);
        printf("  erases per sector min %lu max %lu mean %.1f; write amplification %.3f\n",
               (unsigned long)mn, (unsigned long)mx, (double)sum / SSF_FSR_UT_SECTORS,
               (double)_ssfFSRUTWearBytes / (double)payload);
        printf("  payload per 100k-cycle volume life: %.1f MB\n",
               ((double)payload / (double)mx) * 100000.0 / 1e6);
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the erases of one call that may open the sector after head, or of a Format, against    */
/* the only ones allowed (LR17): the next sector if isSpareErased (the spare again, after a      */
/* Mount or in a Format), then the one after it (the erase-ahead). A call cut short may have     */
/* made only the first of them; counts before is before the call. Adds the first kind to extra   */
/* and returns how many of the two were made.                                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTWearCall(const uint32_t *before, uint16_t head, bool isSpareErased,
                                  bool isOpened, bool isCut, uint32_t *extra)
{
    uint16_t next = (uint16_t)((head + 1u) % SSF_FSR_UT_SECTORS);
    uint16_t ahead = (uint16_t)((head + 2u) % SSF_FSR_UT_SECTORS);
    uint32_t n = 0;
    uint32_t d;
    uint16_t i;

    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    {
        d = _ssfFSRUTEraseCounts[i] - before[i];
        SSF_ASSERT(d <= 1u);
        if (d == 0) continue;
        SSF_ASSERT((i == ahead) || ((i == next) && isSpareErased));
        n++;
    }
    /* In order: no erase-ahead before the spare's own erase */
    if (isSpareErased && (_ssfFSRUTEraseCounts[ahead] != before[ahead]))
    { SSF_ASSERT(_ssfFSRUTEraseCounts[next] != before[next]); }
    if (isCut == false) SSF_ASSERT(n == (isOpened ? (isSpareErased ? 2u : 1u) : 0u));
    if (isSpareErased && (_ssfFSRUTEraseCounts[next] != before[next])) extra[next]++;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads vol from whence to the end: every record left is whole, one a cut tore reads once as    */
/* damaged (LR02), after DEVICE where the cut left it unreadable. Returns the damaged ones.      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTWearRead(SSFFSRVol_t *vol, SSFFSRFrom_t from)
{
    static uint8_t data[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t tell;
    uint32_t torn = 0;
    uint32_t devices = 0;
    size_t len;
    size_t i;

    SSFFSRReaderInit(vol, &reader, from, 0);
    do
    {
        tell = SSFFSRTell(&reader);
        if (SSFFSRReadRecord(vol, &reader, data, sizeof(data), &len, &outcome))
        { for (i = 0; i < len; i++) SSF_ASSERT(data[i] == 0x5au); }
        else if (outcome == SSF_FSR_OUTCOME_DEVICE)
        {
            /* It may have passed service records before the one that does not read */
            SSF_ASSERT((_ssfFSRUTSim.unreadableCount > 0) && (SSFFSRTell(&reader) >= tell));
            devices++;
            SSF_ASSERT(devices <= (4u * SSF_FSR_UT_SECTORS));
        }
        else if (outcome != SSF_FSR_OUTCOME_END)
        {
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                       ((outcome == SSF_FSR_OUTCOME_AUTH_FAIL) && (_ssfFSRUTKeyOpt != NULL)));
            torn++;
        }
    } while (outcome != SSF_FSR_OUTCOME_END);
    return torn;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests wear under power cuts (LR17 with F02): n Appends with Services, Resets, Formats    */
/* and clean remounts, cut at random operations and often inside a sector open. Mount erases     */
/* nothing, every call erases only what _SSFFSRUTWearCall allows, so at most one extra erase per */
/* boot and none without a sector open, and what is left is a strict rotation: without the extra */
/* erases, and with the erase-aheads a cut prevented, every sector is within 1 of the others.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTWearCuts(uint32_t n, bool isReport)
{
    static uint8_t data[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    uint32_t before[SSF_FSR_UT_SECTORS];
    uint32_t extra[SSF_FSR_UT_SECTORS];
    uint32_t missed[SSF_FSR_UT_SECTORS];
    uint32_t cutIn[3] = { 0, 0, 0 };       /* Cuts in an open or Format, by erases made */
    uint32_t boots = 0;
    uint32_t torn = 0;                     /* Damaged records read after a cut Append */
    uint32_t tears;
    uint32_t cuts = 0;                     /* Cuts since the last good Append */
    uint32_t again = 0;                    /* Cuts in the same open as the cut before */
    uint32_t rng = 0x5bd1e995ul;
    uint32_t mn = 0xfffffffful;
    uint32_t mx = 0;
    uint32_t turnsMin = 0xfffffffful;
    uint32_t turnsMax = 0;
    uint32_t extraMax = 0;
    uint32_t turns;
    uint32_t seq;
    uint32_t made;
    uint32_t i;
    uint32_t op;
    size_t len;
    uint16_t head;
    uint16_t ahead;
    uint16_t s;
    bool isMounted = true;
    bool isNear;
    bool isCut;
    bool isOpened;
    bool isSpareErased;
    bool wasCutInOpen = false;
    SSFFSSimCut_t kind;

    _SSFFSRUTFreshVolume(&vol);
    memset(_ssfFSRUTEraseCounts, 0, sizeof(_ssfFSRUTEraseCounts));
    memset(extra, 0, sizeof(extra));
    memset(missed, 0, sizeof(missed));
    memset(data, 0x5a, sizeof(data));
    for (i = 0; i < n; i++)
    {
        rng = (rng * 1103515245u) + 12345u;
        len = 1u + ((rng >> 8) % SSF_FSR_MAX_RECORD);
        rng = (rng * 1103515245u) + 12345u;
        op = (rng >> 16) % 64u;

        /* Cut in one of the first operations of a call that may open a sector, or anywhere */
        isNear = (op < 3u) || ((vol.headPos + SSF_FSR_RECORD_SIZE((uint32_t)len,
                                              _SSFFSRUTCheckSize())) > SSF_FSR_SECTOR_SIZE);
        rng = (rng * 1103515245u) + 12345u;
        if ((_ssfFSRUTSim.isCutArmed == false) &&
            (((rng >> 16) % ((isNear == false) ? 256u : (wasCutInOpen ? 2u : 4u))) == 0))
        {
            /* A long run can fill the simulator's table of unreadable units: up to 3 more must */
            /* fit (C1-02), else the next kind                                                  */
            kind = (SSFFSSimCut_t)((rng >> 8) % (uint32_t)SSF_FS_SIM_CUT_MAX);
            if ((kind == SSF_FS_SIM_CUT_UNREADABLE) &&
                ((_ssfFSRUTSim.unreadableCount + 3u) > SSF_FS_SIM_MAX_UNREADABLE))
            { kind = (SSFFSSimCut_t)((kind + 1) % SSF_FS_SIM_CUT_MAX); }
            SSFFSSimCutAt(&_ssfFSRUTSim, (rng >> 24) % 8u, kind);
        }

        memcpy(before, _ssfFSRUTEraseCounts, sizeof(before));
        head = vol.head;
        ahead = (uint16_t)((head + 2u) % SSF_FSR_UT_SECTORS);
        seq = vol.headSequence;
        isSpareErased = isMounted;
        isOpened = false;
        if (op == 0)
        {
            SSFFSRUnmount(&vol);
            isSpareErased = true;
            isOpened = SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                                    (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                                    (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSalt, NULL);
            SSF_ASSERT(isOpened || _ssfFSRUTSim.isPoweredOff);
        }
        else
        {
            if (op == 1u) (void)SSFFSRReset(&vol, &outcome);
            else if (op < 10u) (void)SSFFSRService(&vol, 0, vol.endOffset, &outcome);
            else if (op < 12u) outcome = SSF_FSR_OUTCOME_OK;
            else (void)SSFFSRAppend(&vol, data, len, &outcome);
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) || (outcome == SSF_FSR_OUTCOME_UNCHANGED) ||
                       ((outcome == SSF_FSR_OUTCOME_DEVICE) && _ssfFSRUTSim.isPoweredOff));
            isOpened = (vol.headSequence != seq);
            if (isOpened) SSF_ASSERT(vol.head == ((head + 1u) % SSF_FSR_UT_SECTORS));
        }
        isCut = _ssfFSRUTSim.isPoweredOff;
        made = _SSFFSRUTWearCall(before, head, isSpareErased, isOpened, isCut, extra);
        if (isOpened) isMounted = false;
        if (isCut == false) wasCutInOpen = false;
        if (isCut) cuts++;
        else if (op >= 12u) cuts = 0;
        if ((isCut == false) && (op != 0) && (op != 10u))
        {
            /* With erases busy, the pump finishes the erase-ahead; it starts none */
            memcpy(before, _ssfFSRUTEraseCounts, sizeof(before));
            if ((op & 1u) != 0) SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));
            SSF_ASSERT(memcmp(before, _ssfFSRUTEraseCounts, sizeof(before)) == 0);
            continue;
        }

        /* A cut, a Format or a clean remount: Mount erases nothing */
        if (op != 0) SSFFSRUnmount(&vol);
        SSFFSSimPowerOn(&_ssfFSRUTSim);
        memcpy(before, _ssfFSRUTEraseCounts, sizeof(before));
        SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
        SSF_ASSERT(memcmp(before, _ssfFSRUTEraseCounts, sizeof(before)) == 0);
        SSF_ASSERT((vol.head == head) || (vol.head == ((head + 1u) % SSF_FSR_UT_SECTORS)));
        isMounted = true;
        boots++;
        if (isCut)
        {
            /* Was the cut in an open? One that took hold may lack its erase-ahead */
            if ((vol.head != head) || (made > 0))
            {
                cutIn[made]++;
                if (wasCutInOpen) again++;
                wasCutInOpen = true;
            }
            if ((vol.head != head) && (made < (isSpareErased ? 2u : 1u))) missed[ahead]++;
            /* Was it in an Append? The record is whole, torn or not there: no more damage is */
            /* read than there were cuts since the last good Append                           */
            if (op >= 12u)
            {
                tears = _SSFFSRUTWearRead(&vol, SSF_FSR_FROM_LAST);
                SSF_ASSERT(tears <= cuts);
                torn += tears;
            }
        }
    }

    for (s = 0; s < SSF_FSR_UT_SECTORS; s++)
    {
        turns = (_ssfFSRUTEraseCounts[s] + missed[s]) - extra[s];
        turnsMin = SSF_MIN(turnsMin, turns);
        turnsMax = SSF_MAX(turnsMax, turns);
        extraMax = SSF_MAX(extraMax, extra[s]);
        mn = SSF_MIN(mn, _ssfFSRUTEraseCounts[s]);
        mx = SSF_MAX(mx, _ssfFSRUTEraseCounts[s]);
    }
    SSF_ASSERT((turnsMax - turnsMin) <= 1u);
    SSF_ASSERT((mx - mn) <= (extraMax + 1u));

    /* The cuts reached an open before, between and after its erases, and one open repeatedly; */
    /* where a sector holds many records, opens are too few to require it                     */
    SSF_ASSERT(((SSF_FSR_SECTOR_SIZE / SSF_FSR_MAX_RECORD) > 16u) ||
               ((cutIn[0] >= 3u) && (cutIn[1] >= 3u) && (cutIn[2] >= 3u) && (again >= 1u)));
    /* Cuts tore records (C9-16), where a record takes more than one program. In one program of */
    /* more than one unit the header can land whole (LR02): then either is right                  */
    if (_SSFFSRUTIsTornOpen(SSF_FSR_MAX_RECORD)) SSF_ASSERT(torn > 0);
    else if (SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, _SSFFSRUTCheckSize()) == SSF_FSR_PROGRAM_UNIT)
    { SSF_ASSERT(torn == 0); }
    (void)_SSFFSRUTWearRead(&vol, SSF_FSR_FROM_OLDEST);
    if (isReport)
    {
        printf("ssffsr endurance with cuts: P %u, sector %lu, %u sectors, %s, %lu calls\n",
               (unsigned)SSF_FSR_PROGRAM_UNIT, (unsigned long)SSF_FSR_SECTOR_SIZE,
               (unsigned)SSF_FSR_UT_SECTORS, (_ssfFSRUTKeyOpt == NULL) ? "plain" : "encrypted",
               (unsigned long)n);
        printf("  boots %lu; cuts in an open by erases made %lu/%lu/%lu, in the same one again "
               "%lu\n", (unsigned long)boots, (unsigned long)cutIn[0], (unsigned long)cutIn[1],
               (unsigned long)cutIn[2], (unsigned long)again);
        printf("  erases per sector min %lu max %lu; ring turns %lu..%lu; most extra %lu\n",
               (unsigned long)mn, (unsigned long)mx, (unsigned long)turnsMin,
               (unsigned long)turnsMax, (unsigned long)extraMax);
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests rotation and endurance: the short workloads (22.3), and with                       */
/* SSF_FSR_ENDURANCE_TEST the long run and its report (22.4).                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTEndurance(void)
{
    /* Then with erases busy and seeded pump calls (FS-V05): the same exact accounting */
    for (_ssfFSRUTBusy = 0; _ssfFSRUTBusy <= 2u; _ssfFSRUTBusy += 2u)
    {
        _SSFFSRUTWear(SSF_FSR_UT_WEAR_1K, 10000u, false);
        _SSFFSRUTWear(SSF_FSR_UT_WEAR_SERVICE, 10000u, false);
        _SSFFSRUTWear(SSF_FSR_UT_WEAR_RESET, 10000u, false);
        _SSFFSRUTWear(SSF_FSR_UT_WEAR_REMOUNT, 10000u, false);
        _SSFFSRUTWear(SSF_FSR_UT_WEAR_FORMAT, 10000u, false);
        _SSFFSRUTWearCuts(20000u, false);
    }
    _ssfFSRUTBusy = 0;
#if SSF_FSR_ENDURANCE_TEST == 1
    _SSFFSRUTWear(SSF_FSR_UT_WEAR_MIXED, 2000000ul, true);
    _SSFFSRUTWearCuts(500000ul, true);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTWear(SSF_FSR_UT_WEAR_MIXED, 2000000ul, true);
    _SSFFSRUTWearCuts(500000ul, true);
    _ssfFSRUTKeyOpt = NULL;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
#endif /* SSF_FSR_ENDURANCE_TEST */
}

/* --------------------------------------------------------------------------------------------- */
/* Rewrites sector i's header on flash (bypassing NOR rules) after edit changes hdr.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRewriteHeader(uint16_t i, const SSFFSRHeader_t *hdr)
{
    _SSFFSRHeaderEncodeForTest(hdr, &_ssfFSRUTMem[(size_t)i * SSF_FSR_SECTOR_SIZE],
                               SSF_FSR_RECORD_AREA);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the records after a decayed record header in the head read as one CORRUPT and */
/* their offsets are never reused (ssffsr audit R04, FD04 a).                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTTornGap(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint8_t buf[SSF_FSR_MAX_RECORD];
    size_t len;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    uint64_t headStart;
    uint32_t sixth = 0;
    uint32_t k;

    /* Ten records in the head; the sixth's header decays, then a remount */
    _SSFFSRUTFreshVolume(&vol);
    headStart = vol.headStart;
    for (k = 0; k < 10u; k++)
    {
        if (k == 5u) sixth = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
    }
    SSFFSRUnmount(&vol);
    _ssfFSRUTMem[sixth + 1u] ^= 0x01u;
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.isHeadClosed);

    /* The next sector starts at the head's full end: no offset is used twice */
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
    SSF_ASSERT(vol.headStart == (headStart + ra));

    /* Five records, one CORRUPT for the rest of the old head, the new record, the end */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (k = 0; k < 5u; k++)
    { SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome)); }
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_CORRUPT);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_ASSERT(SSFFSRTell(&reader) == vol.endOffset);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
    SSFFSRUnmount(&vol);

    /* Reset after a tear: the cursors move to the new start, not into the gap */
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRReset(&vol, NULL));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == vol.endOffset);
    SSF_ASSERT(vol.startOffset == vol.endOffset);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a sector open whose header program lands but reports failure (its verify read      */
/* fails): no later Append goes into the old head, and RAM matches Mount (ssffsr audit R02).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOpenLanded(void)
{
    SSFFSRVol_t vol;
    uint32_t count;
    uint32_t k;
    uint16_t s;
    uint8_t pass;

    /* Not possible where the largest record is no larger than the one left room for (S39) */
    if (SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_REC_CRC_SIZE) <=
        SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE)) return;

    for (pass = 0; pass < 2u; pass++)
    {
        /* One open first, so the spare is known blank and the header verify is its first read */
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTFillHead(&vol, 0);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
        _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE));
        SSF_ASSERT((SSF_FSR_SECTOR_SIZE - vol.headPos) >=
                   SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(10u), SSF_FSR_REC_CRC_SIZE));
        count = _SSFFSRUTWalk(&vol);

        /* The header lands; its verify read fails twice, and neither that sector nor the one */
        /* after it erases any more: DEVICE                                                   */
        s = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
        for (k = 0; k < 2u; k++)
        {
            SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, ((s + k) % SSF_FSR_UT_SECTORS) *
                                           (uint32_t)SSF_FSR_SECTOR_SIZE));
        }
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)s * SSF_FSR_SECTOR_SIZE, 0,
                            SSF_FS_SIM_READ_FAULT_FAIL);
        SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim, (uint32_t)s * SSF_FSR_SECTOR_SIZE, 1u,
                                        SSF_FS_SIM_READ_FAULT_FAIL, 0));
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, false) ==
                   SSF_FSR_OUTCOME_DEVICE);
        SSF_ASSERT(vol.isHeadClosed);

        /* A record that would fit the old head goes to a new sector; pass 1 remounts first */
        if (pass == 1u)
        {
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        }
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
        if (pass == 0)
        {
            /* Passed over: the header after it is newer than the one that landed (F7-03). With */
            /* two of four sectors left the old head is the spare, so the new one stands alone  */
            SSF_ASSERT((vol.head == ((s + 2u) % SSF_FSR_UT_SECTORS)) && (vol.headPassed == 2u));
            SSF_ASSERT(vol.windowCount == 1u);
            count = 0;
        }
        else SSF_ASSERT(vol.head == s);
        _SSFFSRUTCheckSameAsMount(&vol);
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == (count + 1u));
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(_SSFFSRUTWalk(&vol) == (count + 1u));
        SSFFSRUnmount(&vol);
    }
    _SSFFSRUTSimDeInit();
}

static uint64_t _ssfFSRUTFreeTearsTo;  /* Records that end at or before it may read CORRUPT */

/* --------------------------------------------------------------------------------------------- */
/* Reads vol from the oldest record to the end: every record reads, but for at most maxTears     */
/* CORRUPT, each after at most one DEVICE if units do not read. Records up to                    */
/* _ssfFSRUTFreeTearsTo are not counted. Returns the number of records.                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTReadAll(SSFFSRVol_t *vol, uint32_t maxTears)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    size_t i;
    uint64_t at;
    uint32_t count = 0;
    uint32_t tears = 0;
    uint32_t devices = 0;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        if (SSFFSRReadRecord(vol, &reader, buf, sizeof(buf), &len, &outcome) == false)
        {
            if (outcome == SSF_FSR_OUTCOME_END) break;
            if ((outcome == SSF_FSR_OUTCOME_DEVICE) && (_ssfFSRUTSim.unreadableCount > 0))
            {
                devices++;
                SSF_ASSERT(devices <= maxTears);
                continue;
            }
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                       (outcome == SSF_FSR_OUTCOME_AUTH_FAIL));
            if (SSFFSRTell(&reader) <= _ssfFSRUTFreeTearsTo) continue;
            tears++;
            SSF_ASSERT(tears <= maxTears);
            continue;
        }
        at = SSFFSRTell(&reader) - SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRUTCheckSize());
        for (i = 0; i < len; i++) SSF_ASSERT(buf[i] == _SSFFSRUTPattern(at, len, i));
        count++;
    }
    SSF_ASSERT(SSFFSRTell(&reader) == vol->endOffset);
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads vol from the oldest record to the end; returns the number of records that read, and in  */
/* *tearsOut the number of CORRUPT and AUTH_FAIL outcomes.                                       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTCountAll(SSFFSRVol_t *vol, uint32_t *tearsOut)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    uint32_t count = 0;

    *tearsOut = 0;
    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        if (SSFFSRReadRecord(vol, &reader, buf, sizeof(buf), &len, &outcome)) count++;
        else if (outcome == SSF_FSR_OUTCOME_END) break;
        else
        {
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                       (outcome == SSF_FSR_OUTCOME_AUTH_FAIL));
            (*tearsOut)++;
        }
    }
    SSF_ASSERT(SSFFSRTell(&reader) == vol->endOffset);
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes a fresh volume whose ring is full and has dropped a sector, its head just opened.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFullRing(SSFFSRVol_t *vol, size_t len)
{
    _SSFFSRUTFreshVolume(vol);
    while ((vol->windowCount < (SSF_FSR_UT_SECTORS - 1u)) || (vol->startOffset == 0))
    {
        _SSFFSRUTFillHead(vol, 0);
        _SSFFSRUTAppendRec(vol, len, true);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a failed program of a record costs that record only, unless it was the        */
/* record's first program or the record landed whole: the head goes on after it as after a       */
/* Mount, the retry lands in the same sector and a full ring drops nothing (LR04, C6-01). Plain  */
/* and encrypted, Append and Service, each program of the record, each kind of failure.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFailGoesOn(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t m;
    SSFFSRReader_t reader;
    SSFFSSimCounters_t counters;
    SSFFSROutcome_t outcome;
    SSFFSSimFail_t kind;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const size_t len = SSF_FSR_UT_LEN(100u);
    uint64_t start;
    uint64_t end;
    uint64_t last;
    uint32_t size;
    uint32_t count;
    uint32_t tears;
    uint32_t n = 1;
    uint32_t k;
    uint32_t ons = 0;
    uint16_t head;
    uint8_t pass;
    uint8_t isService;
    bool isOn;
    bool isSame;
    bool isOK;
    bool isDone;
    static uint8_t data[SSF_FSR_MAX_RECORD];
    size_t i;

    for (pass = 0; pass < 2u; pass++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
#else
        if (pass > 0) break;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        for (isService = 0; isService < 2u; isService++)
        {
            size = SSF_FSR_RECORD_SIZE(isService ? SSF_FSR_SERVICE_LEN : (uint32_t)len,
                                       _SSFFSRUTCheckSize());
            /* kind MIN: no failure, to count the record's programs */
            for (kind = SSF_FS_SIM_FAIL_MIN; kind < SSF_FS_SIM_FAIL_MAX; kind++)
            {
                if (kind == SSF_FS_SIM_FAIL_SILENT) continue;   /* The read back finds it (C09) */
                for (k = 0; k < n; k++)
                {
                    _SSFFSRUTFullRing(&vol, len);
                    /* Not possible where a sector holds one record (S39) */
                    if (size > (SSF_FSR_SECTOR_SIZE - vol.headPos))
                    {
                        SSFFSRUnmount(&vol);
                        continue;
                    }
                    head = vol.head;
                    start = vol.startOffset;
                    end = vol.endOffset;
                    last = vol.lastOffset;
                    count = _SSFFSRUTCountAll(&vol, &tears);
                    SSF_ASSERT((tears == 0) && (start > 0));
                    SSFFSSimResetCounters(&_ssfFSRUTSim);
                    if (kind != SSF_FS_SIM_FAIL_MIN) SSFFSSimFailKindAt(&_ssfFSRUTSim, k, kind);
                    outcome = SSF_FSR_OUTCOME_MAX;
                    for (i = 0; i < len; i++) data[i] = _SSFFSRUTPattern(end, len, i);
                    isDone = isService ? SSFFSRService(&vol, 0, end, &outcome) :
                                         SSFFSRAppend(&vol, data, len, &outcome);
                    /* With nothing landed the same call goes on in the next sector (J1-05). With */
                    /* a work buffer of a few bytes a torn program may land nothing too           */
                    isOK = (kind == SSF_FS_SIM_FAIL_MIN) ||
                           ((kind == SSF_FS_SIM_FAIL_CLEAN) && (k == 0)) ||
                           ((SSF_FSR_WORK_BUF_SIZE < 8u) && (kind == SSF_FS_SIM_FAIL_TORN) &&
                            (k < SSF_FSR_UT_HDR_PROGRAMS) && isDone);
                    SSF_ASSERT((isDone == isOK) && ((outcome == SSF_FSR_OUTCOME_OK) == isOK));
                    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
                    if (isOK && (kind != SSF_FS_SIM_FAIL_MIN))
                    {
                        SSF_ASSERT((counters.erases == 1u) && (counters.busyWaits == 0));
                        SSF_ASSERT((vol.head != head) && (vol.headStart == end));
                        SSF_ASSERT(vol.startOffset > start);
                        SSF_ASSERT(vol.lastOffset == (isService ? last : end));
                        SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == (isService ? end : 0u));
                        (void)_SSFFSRUTCountAll(&vol, &tears);
                        SSF_ASSERT(tears == 0);
                        _SSFFSRUTCheckSameAsMount(&vol);
                        SSFFSRUnmount(&vol);
                        continue;
                    }
                    SSF_ASSERT(counters.erases == 0);
                    if (kind == SSF_FS_SIM_FAIL_MIN)
                    {
                        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (vol.head == head));
                        n = (uint32_t)counters.programs;
                        SSFFSRUnmount(&vol);
                        break;
                    }
                    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);

                    /* The head goes on after a program past the header's failed, unless the */
                    /* record's last program landed: then it reads whole. A torn last program */
                    /* may have landed whole too, and with a work buffer of a few bytes a     */
                    /* landed program may leave under 4 bytes of the record: not told here    */
                    isOn = (k >= SSF_FSR_UT_HDR_PROGRAMS) &&
                           ((kind != SSF_FS_SIM_FAIL_LATE) || ((k + 1u) < n));
                    if (((kind == SSF_FS_SIM_FAIL_TORN) && ((k + 1u) == n)) ||
                        ((SSF_FSR_WORK_BUF_SIZE < 8u) && isOn &&
                         ((kind != SSF_FS_SIM_FAIL_CLEAN) || ((k + 4u) >= n))))
                    { isOn = !vol.isHeadClosed; }
                    SSF_ASSERT(vol.isHeadClosed == (isOn == false));
                    SSF_ASSERT((vol.head == head) && (vol.startOffset == start));
                    SSF_ASSERT(vol.endOffset == (end + (isOn ? size : 0u)));
                    SSF_ASSERT(vol.headPos == (SSF_FSR_RECORD_AREA + (uint32_t)(vol.endOffset -
                                                                             vol.headStart)));
                    SSF_ASSERT(vol.isLastTorn == (isOn && (isService == 0)));
                    SSF_ASSERT((vol.lastOffset == last) && (vol.serviceCursor[0] == 0));

                    /* No reader of this mount sees the record: CORRUPT once, or nothing */
                    SSF_ASSERT(_SSFFSRUTCountAll(&vol, &tears) == count);
                    SSF_ASSERT(tears == (isOn ? 1u : 0u));
                    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
                    SSF_ASSERT(SSFFSRTell(&reader) == last);

                    /* Mount agrees where it can know the header whole: bytes past the first */
                    /* program. With none it ends the head before the record                  */
                    if (isOn)
                    {
                        ons++;
                        isSame = (k > SSF_FSR_UT_HDR_PROGRAMS) || (kind == SSF_FS_SIM_FAIL_LATE);
                        SSF_ASSERT(_SSFFSRUTMountKeyed(&m, NULL));
                        if ((kind == SSF_FS_SIM_FAIL_TORN) && (isSame == false))
                        { isSame = (m.isHeadClosed == false); }
                        SSF_ASSERT(m.isHeadClosed == (isSame == false));
                        SSF_ASSERT(m.endOffset == (isSame ? vol.endOffset : end));
                        SSF_ASSERT(m.headPos == (isSame ? vol.headPos : (vol.headPos - size)));
                        SSF_ASSERT(m.isLastTorn == (isService == 0));
                        SSF_ASSERT(_SSFFSRUTLastStart(&m) == last);
                        SSF_ASSERT((m.startOffset == start) && (m.serviceCursor[0] == 0));
                        SSFFSRUnmount(&m);
                    }

                    /* The retry: in the same sector with nothing dropped, else in the next, */
                    /* as when the sector has no room for it (small sectors, S39)             */
                    if (size > (SSF_FSR_SECTOR_SIZE - vol.headPos)) isOn = false;
                    if (isService) SSF_ASSERT(SSFFSRService(&vol, 0, end, NULL));
                    else _SSFFSRUTAppendRec(&vol, len, true);
                    SSF_ASSERT((vol.head == head) == isOn);
                    SSF_ASSERT((vol.startOffset == start) == isOn);
                    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == (isService ? end : 0u));
                    SSF_ASSERT(vol.isLastTorn == false);
                    if (isOn)
                    {
                        SSF_ASSERT(_SSFFSRUTCountAll(&vol, &tears) == (count + 1u - isService));
                        SSF_ASSERT(tears == 1u);
                    }
                    _SSFFSRUTCheckSameAsMount(&vol);
                    SSFFSRUnmount(&vol);
                }
            }
        }
    }
    /* Reached wherever a plain record of this size has a program after its header's */
    SSF_ASSERT((ons > 0) || (_SSFFSRUTRecPrograms(len) <= SSF_FSR_UT_HDR_PROGRAMS));

    /* Padding is not checked: a record whose last program failed and landed but for its    */
    /* padding still reads whole, so the head is closed. Two wrong reads of the last padding */
    /* byte stand for padding that did not land; no other read of the Append covers it       */
    _ssfFSRUTKeyOpt = NULL;
    size = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(101u), SSF_FSR_REC_CRC_SIZE);
    n = _SSFFSRUTRecPrograms(SSF_FSR_UT_LEN(101u));
    if ((size > (SSF_FSR_REC_HDR_SIZE + SSF_FSR_UT_LEN(101u) + SSF_FSR_REC_CRC_SIZE)) &&
        (n > SSF_FSR_UT_HDR_PROGRAMS))
    {
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(101u), true);
        end = vol.endOffset;
        k = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos + size - 1u;
        SSFFSSimFailKindAt(&_ssfFSRUTSim, n - 1u, SSF_FS_SIM_FAIL_LATE);
        SSFFSSimReadFaultAt(&_ssfFSRUTSim, k, 0, SSF_FS_SIM_READ_FAULT_FLIP);
        SSF_ASSERT(SSFFSSimReadFaultAdd(&_ssfFSRUTSim, k, 1u, SSF_FS_SIM_READ_FAULT_FLIP, 0));
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(101u), false) ==
                   SSF_FSR_OUTCOME_DEVICE);
        SSFFSSimDisarm(&_ssfFSRUTSim);
        SSF_ASSERT(vol.isHeadClosed && (vol.endOffset == end));
        SSFFSRUnmount(&vol);
    }

#if (SSF_FSR_ENABLE_ENCRYPTION == 1) && (SSF_FSR_WORK_BUF_SIZE == 64u) && \
    (SSF_FSR_MAX_RECORD >= 97u)
    /* An encrypted record of 129 bytes takes programs of 64, 64 and 1 byte and padding. The  */
    /* second fails: if it landed, the one byte left may be meant to read erased, so the     */
    /* record may read whole and the head is closed; if not, the head goes on                */
    for (k = 0; k < 2u; k++)
    {
        _ssfFSRUTKeyOpt = _ssfFSRUTKey;
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, 20u, true);
        end = vol.endOffset;
        SSFFSSimResetCounters(&_ssfFSRUTSim);
        SSFFSSimFailKindAt(&_ssfFSRUTSim, 1u, (k == 0) ? SSF_FS_SIM_FAIL_LATE :
                                                         SSF_FS_SIM_FAIL_CLEAN);
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, 97u, false) == SSF_FSR_OUTCOME_DEVICE);
        SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
        /* The second program failed, the third was not made; a failed one with no effect */
        /* is not counted                                                                 */
        SSF_ASSERT(counters.programs == ((k == 0) ? 2u : 1u));
        SSF_ASSERT(vol.isHeadClosed == (k == 0));
        SSF_ASSERT(vol.endOffset == (end + ((k == 0) ? 0u :
                                            SSF_FSR_RECORD_SIZE(97u, SSF_FSR_ENC_CHECK_SIZE))));
        SSFFSRUnmount(&vol);
    }
#endif
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a log with a unit that never programs again, torn or with no effect (J1-03): in a  */
/* header copy, at the start of the records, further on and at the end of a sector. An Append    */
/* that meets it may fail; the next one works, and the log reads after a Mount, also with a      */
/* Mount before each Append (J1-05). Every other call is a Service.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTBadProgram(void)
{
    static const uint32_t offs[] =
    {
        0, SSF_FSR_RECORD_AREA / 2u, SSF_FSR_RECORD_AREA,
        SSF_FSR_RECORD_AREA + SSF_FSR_PROGRAM_UNIT, SSF_FSR_SECTOR_SIZE / 2u,
        SSF_FSR_SECTOR_SIZE - SSF_FSR_PROGRAM_UNIT
    };
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    SSFFSRReader_t reader;
    static uint8_t data[SSF_FSR_MAX_RECORD];
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    size_t got;
    const size_t len = SSF_MIN((size_t)SSF_FSR_MAX_RECORD, (size_t)40u);
    uint32_t fails;
    uint32_t n;
    uint8_t face;
    uint8_t w;
    uint8_t last = 0xffu;
    bool isClean;
    bool isBoots;

    memset(data, 0x5a, sizeof(data));
    for (face = 0; face < 4u; face++)
    {
        isClean = ((face & 1u) != 0);
        isBoots = (face >= 2u);
        for (w = 0; w < (sizeof(offs) / sizeof(offs[0])); w++)
        {
            _SSFFSRUTFreshVolume(&vol);
            SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSRUTSim, (2u * SSF_FSR_SECTOR_SIZE) +
                                                 (offs[w] - (offs[w] % SSF_FSR_PROGRAM_UNIT)),
                                                 isClean ? SSF_FS_SIM_FAIL_CLEAN :
                                                           SSF_FS_SIM_FAIL_TORN));
            fails = 0;
            for (n = 0; vol.headSequence < (2u * SSF_FSR_UT_SECTORS); n++)
            {
                SSF_ASSERT(n < 1000000ul);
                if (isBoots)
                {
                    SSFFSRUnmount(&vol);
                    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                }
                if ((n & 1u) == 0) (void)SSFFSRAppend(&vol, data, len, &outcome);
                else (void)SSFFSRService(&vol, 0, vol.endOffset, &outcome);
                SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) || (outcome == SSF_FSR_OUTCOME_DEVICE) ||
                           (((n & 1u) != 0) && (outcome == SSF_FSR_OUTCOME_UNCHANGED)));
                fails = (outcome == SSF_FSR_OUTCOME_DEVICE) ? (fails + 1u) : 0;
                SSF_ASSERT(fails <= 1u);
            }
            /* After a Mount every record in the window reads, the newest one last; the one that */
            /* failed may read as damage, once                                                    */
            data[0] = (uint8_t)w;
            SSF_ASSERT(SSFFSRAppend(&vol, data, len, &outcome) ||
                       SSFFSRAppend(&vol, data, len, &outcome));
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
            for (n = 0, fails = 0; ; )
            {
                if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &got, &outcome))
                {
                    SSF_ASSERT((got == len) && (memcmp(&buf[1], &data[1], len - 1u) == 0));
                    last = buf[0];
                    n++;
                }
                else if (outcome == SSF_FSR_OUTCOME_CORRUPT) fails++;
                else break;
            }
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) && (n > 1u) && (fails <= 1u));
            SSF_ASSERT(last == w);
            data[0] = 0x5au;
            SSFFSRUnmount(&vol);
            _SSFFSRUTSimDeInit();
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a sector of the window that no longer erases and keeps one 0 of its old header, in */
/* the sequence (K2-01 of wip/fs_audit_10.txt): it does not close the head at each Mount.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTBadRemains(void)
{
    const size_t len = SSF_FSR_UT_LEN(4u);
    const uint16_t sectors = SSF_FSR_UT_SECTORS;
    SSFFSRVol_t vol;
    uint32_t base;
    uint32_t seq;
    uint32_t n;
    uint32_t changes;
    uint16_t back;

    for (back = 1u; back < sectors; back++)
    {
        /* The sector fails as the log goes by it, back sectors before the head at the end */
        _SSFFSRUTFreshVolume(&vol);
        while (vol.headSequence < ((3u * sectors) - 1u - back))
        { _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true); }
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        if (vol.spareState == SSF_FSR_SPARE_ERASING) SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));
        base = (uint32_t)((vol.head + 1u) % sectors) * SSF_FSR_SECTOR_SIZE;
        SSFFSRUnmount(&vol);
        memset(&_ssfFSRUTMem[base], 0xff, SSF_FSR_SECTOR_SIZE);
        _ssfFSRUTMem[base + 18u] = 0xfeu;
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, base));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        seq = vol.headSequence;
        while (vol.headSequence < (seq + back)) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);

        /* One small record a boot: the head is full once and gives up the two before the bad one */
        changes = 0;
        for (n = 0; n < 14u; n++)
        {
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            seq = vol.headSequence;
            _SSFFSRUTAppendRec(&vol, len, true);
            if (vol.headSequence != seq) changes++;
        }
        SSF_ASSERT(changes <= 3u);
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an Append that no sector takes: DEVICE, though the sector it goes on to does not   */
/* erase or takes no header (K5-02 of wip/fs_audit_10.txt), and the log is as it was.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRefusedTwice(void)
{
    SSFFSRVol_t vol;
    uint64_t end;
    uint32_t at;
    uint16_t i;

    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), true);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    at = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
    SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSRUTSim, at, SSF_FS_SIM_FAIL_CLEAN));
    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    {
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, (uint32_t)i * SSF_FSR_SECTOR_SIZE));
        if (i == vol.head) continue;
        SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSRUTSim, (uint32_t)i * SSF_FSR_SECTOR_SIZE,
                                             SSF_FS_SIM_FAIL_CLEAN));
    }
    end = vol.endOffset;
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(20u), false) == SSF_FSR_OUTCOME_DEVICE);
    SSF_ASSERT(vol.endOffset == end);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.endOffset == end);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

#if SSF_FSR_SECTOR_SIZE <= 4096u
/* --------------------------------------------------------------------------------------------- */
/* Unit tests a header, cut and with one weak bit, past two bad sectors in a sector the lap      */
/* before passed over, so in the window's span (M2-01 of wip/fs_audit_11.txt): Mount closes the  */
/* head for it, and what is appended then stays when the bit reads right. Five sectors. isSkip:   */
/* that open skips a sequence, as after a header that did not read.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTWeakInSpan(bool isSkip)
{
    static uint8_t mem[5u * SSF_FSR_SECTOR_SIZE];
    static uint8_t old[SSF_FSR_SECTOR_SIZE];
    static uint8_t data[SSF_FSR_MAX_RECORD];
    const uint32_t bad = 3u * SSF_FSR_SECTOR_SIZE;
    const size_t len = SSF_FSR_UT_LEN(100u);
    SSFFSSim_t sim;
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint8_t *p;
    size_t got;
    uint8_t last;
    uint32_t n;

    memset(&sim, 0, sizeof(sim));
    SSFFSSimInit(&sim, mem, sizeof(mem), 5u, SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, NULL);
    SSF_ASSERT(SSFFSRFormat(&sim, 5u, NULL, 0, NULL, NULL));
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSRMount(&vol, &sim, 5u, NULL, 0, NULL, NULL));

    /* Sector 3 is passed over in one lap; in the next, 1 and 2 are, and 3 is opened */
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, bad));
    while (vol.head != 4u) (void)SSFFSRAppend(&vol, data, len, NULL);
    memset(sim.badErase, 0, sizeof(sim.badErase));
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, 2u * SSF_FSR_SECTOR_SIZE));
    while (vol.head != 0) SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
    vol.isSkipNext = isSkip;
    while (vol.head != 3u)
    {
        while (SSFFSSimIsBusy(&sim)) { }
        memcpy(old, &mem[4u * SSF_FSR_SECTOR_SIZE], sizeof(old));
        (void)SSFFSRAppend(&vol, data, len, NULL);
    }
    SSF_ASSERT(vol.headPassed == 2u);
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&sim)) { }

    /* The cut came at the end of its header program, before the erase-ahead of sector 4 */
    memcpy(&mem[4u * SSF_FSR_SECTOR_SIZE], old, sizeof(old));
    memset(&mem[bad + SSF_FSR_RECORD_AREA], 0xff, SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
    for (p = &mem[bad + SSF_FSR_HEADER_SIZE - 1u]; *p == 0xffu; p--) { }
    last = *p;
    *p |= (uint8_t)(last + 1u);
    memset(sim.badErase, 0, sizeof(sim.badErase));
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSRMount(&vol, &sim, 5u, NULL, 0, NULL, NULL));
    SSF_ASSERT((vol.head == 0) && vol.isHeadClosed && vol.isNewerAfter);
    for (n = 0; n < 3u; n++)
    {
        memset(data, (int)(0xa0u + n), len);
        SSF_ASSERT(SSFFSRAppend(&vol, data, len, NULL));
    }
    SSFFSRUnmount(&vol);
    while (SSFFSSimIsBusy(&sim)) { }

    /* The bit reads right, unless the sector was erased */
    if (SSF_GETU32LE(&mem[bad]) != 0xfffffffful) *p = last;
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(SSFFSRMount(&vol, &sim, 5u, NULL, 0, NULL, NULL));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    n = 0;
    do
    {
        outcome = SSF_FSR_OUTCOME_OK;
        if (SSFFSRReadRecord(&vol, &reader, data, sizeof(data), &got, &outcome) &&
            (data[0] == (0xa0u + n))) n++;
    } while (outcome != SSF_FSR_OUTCOME_END);
    SSF_ASSERT(n == 3u);
    SSFFSRUnmount(&vol);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a read outage in the open that erases headers which may be newer: no good sector   */
/* is erased for one that did not read (M5-02 of wip/fs_audit_11.txt).                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTNewerOutage(void)
{
    SSFFSRVol_t vol;
    uint32_t base;
    uint32_t at;
    uint32_t count;
    uint64_t start;
    bool isFired = true;

    _SSFFSRUTFreshVolume(&vol);
    while (vol.windowCount < 2u) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(100u), true);
    _SSFFSRUTFillToOpen(&vol);
    start = vol.startOffset;
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    base = (uint32_t)((vol.head + 2u) % SSF_FSR_UT_SECTORS) * SSF_FSR_SECTOR_SIZE;
    SSFFSRUnmount(&vol);
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));

    for (at = 0; isFired; at++)
    {
        for (count = 1; count <= 8u; count++)
        {
            _SSFFSRUTSimInit();
            memcpy(_ssfFSRUTMem, _ssfFSRUTSnap, sizeof(_ssfFSRUTSnap));
            SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, base));
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSF_ASSERT(vol.isNewerAfter);
            SSFFSSimReadOutageAt(&_ssfFSRUTSim, at, count);
            (void)SSFFSRAppend(&vol, _ssfFSRUTSnap, 1u, NULL);
            isFired = (_ssfFSRUTSim.readOutageCount != count);
            SSFFSSimDisarm(&_ssfFSRUTSim);
            SSFFSRUnmount(&vol);
            SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
            SSF_ASSERT((vol.startOffset == start) && (vol.windowCount >= 2u));
            SSFFSRUnmount(&vol);
        }
    }
    SSF_ASSERT(at > 5u);
    _SSFFSRUTSimDeInit();
}
#endif /* SSF_FSR_SECTOR_SIZE */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a header past a bad sector that lands whole though its program failed: that sector */
/* is erased before the open goes back to the first (M5-11 of wip/fs_audit_11.txt).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSpareErased(void)
{
    const size_t len = SSF_FSR_UT_LEN(20u);
    uint8_t data[SSF_FSR_UT_LEN(20u)];
    SSFFSRVol_t vol;
    SSFFSRVol_t saved;
    SSFFSRHeader_t hdr;
    SSFFSROutcome_t outcome;
    uint64_t end;
    uint32_t tries;

    memset(data, 0x5a, sizeof(data));
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT(vol.head == 0);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, SSF_FSR_SECTOR_SIZE));
    memset(&_ssfFSRUTMem[SSF_FSR_SECTOR_SIZE], 0, SSF_FSR_PROGRAM_UNIT);
    memset(&_ssfFSRUTMem[3u * SSF_FSR_SECTOR_SIZE], 0, SSF_FSR_PROGRAM_UNIT);
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 3u * SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimSetBadProgramKind(&_ssfFSRUTSim, 2u * SSF_FSR_SECTOR_SIZE,
                                         SSF_FS_SIM_FAIL_CLEAN));
    vol.spareState = SSF_FSR_SPARE_NOT_BLANK;
    vol.isHeadClosed = true;
    for (tries = 0; (vol.spareBase == 0) && (tries < 4u); tries++)
    { SSF_ASSERT(SSFFSRAppend(&vol, data, len, &outcome) == false); }
    SSF_ASSERT(vol.spareBase == 1u);

    /* The header is there after all */
    _ssfFSRUTSim.badProgramCount = 0;
    _SSFFSRUTMakeHeader(&hdr, 2, vol.headSequence + 2u, vol.endOffset, 0);
    _SSFFSRUTProgramHeader(2, &hdr);

    /* Sector 1 is good again: it is opened, and nothing newer is left in sector 2 */
    memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
    memcpy(&saved, &vol, sizeof(saved));
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    /* First of all: a cut at the second operation finds it gone */
    SSFFSSimCutAt(&_ssfFSRUTSim, 1u, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSRAppend(&vol, data, len, &outcome) == false);
    SSFFSSimPowerOn(&_ssfFSRUTSim);
    SSF_ASSERT(SSF_GETU32LE(&_ssfFSRUTMem[2u * SSF_FSR_SECTOR_SIZE]) == 0xfffffffful);
    SSFFSRUnmount(&vol);
    memcpy(&vol, &saved, sizeof(vol));
    memcpy(_ssfFSRUTMem, _ssfFSRUTSnap, sizeof(_ssfFSRUTSnap));
    SSF_ASSERT(SSFFSRAppend(&vol, data, len, &outcome));
    SSF_ASSERT(vol.head == 1u);
    end = vol.headStart;
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    SSF_ASSERT(SSF_GETU32LE(&_ssfFSRUTMem[2u * SSF_FSR_SECTOR_SIZE]) == 0xfffffffful);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == 1u) && (vol.windowCount == 2u) && (vol.endOffset > end));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the first sector failing its erase for a while, then the next one dying in its     */
/* header program with no good one after it (M2-02 of wip/fs_audit_11.txt): an Append soon takes */
/* the first again, with no new Mount.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSpareEnd(void)
{
    const size_t len = SSF_FSR_UT_LEN(20u);
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    uint32_t tries;
    uint32_t n;

    _SSFFSRUTFreshVolume(&vol);
    while (vol.headSequence < (SSF_FSR_UT_SECTORS + 1u))
    { _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true); }
    SSF_ASSERT(vol.head == 0);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    _SSFFSRUTFillToOpen(&vol);
    n = _SSFFSRUTReadAll(&vol, 0);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    vol.isHeadClosed = true;
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 3u * SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimSetBadProgram(&_ssfFSRUTSim, 2u * SSF_FSR_SECTOR_SIZE));
    for (tries = 0; (vol.spareBase == 0) && (tries < 4u); tries++)
    {
        SSF_ASSERT(SSFFSRAppend(&vol, _ssfFSRUTSnap, len, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
    }
    SSF_ASSERT(vol.spareBase == 1u);

    /* Sector 1 is good again, sector 2 does not erase from here on */
    memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 2u * SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 3u * SSF_FSR_SECTOR_SIZE));
    for (tries = 0; SSFFSRAppend(&vol, _ssfFSRUTSnap, len, &outcome) == false; tries++)
    { SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (tries < 4u)); }
    SSF_ASSERT((vol.head == 1u) && (n > 0));
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.head == 1u);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a header that lands whole though its program failed, in the last sector an open can */
/* try, which then no longer erases (LR01): the open must not go back to the first sector, whose */
/* header would be older. What is acknowledged after it is there after the next Mount.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTLandedAhead(void)
{
    const uint32_t last = (SSF_FSR_UT_SECTORS - 1u) * SSF_FSR_SECTOR_SIZE;
    const size_t len = SSF_FSR_UT_LEN(20u);
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    uint64_t end;
    uint32_t landed = 0;
    uint32_t at;
    uint16_t i;
    uint8_t before;
    uint8_t n;
    uint8_t isOut;

    _SSFFSRUTFreshVolume(&vol);
    while (vol.headSequence < (SSF_FSR_UT_SECTORS + 1u))
    { _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true); }
    SSF_ASSERT(vol.head == 0);
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    SSFFSRUnmount(&vol);
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));

    /* Each operation of the first Appends in turn lands and reports a failure */
    for (at = 0; at < (4u * 12u * 2u); at++)
    {
        before = (uint8_t)(at / 24u);
        isOut = (uint8_t)(at % 2u);
        _SSFFSRUTSimInit();
        memcpy(_ssfFSRUTMem, _ssfFSRUTSnap, sizeof(_ssfFSRUTSnap));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        vol.isHeadClosed = true;
        for (i = 1u; i < (SSF_FSR_UT_SECTORS - 1u); i++)
        { SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, (uint32_t)i * SSF_FSR_SECTOR_SIZE)); }
        for (n = 0; n < before; n++) (void)SSFFSRAppend(&vol, _ssfFSRUTSnap, len, &outcome);
        SSFFSSimFailKindAt(&_ssfFSRUTSim, (at / 2u) % 12u, SSF_FS_SIM_FAIL_LATE);
        (void)SSFFSRAppend(&vol, _ssfFSRUTSnap, len, &outcome);
        SSFFSSimDisarm(&_ssfFSRUTSim);
        if ((vol.head == 0) &&
            (SSF_GETU32LE(&_ssfFSRUTMem[last + 16u]) == (vol.headSequence + SSF_FSR_UT_SECTORS - 1u)))
        { landed++; }

        /* The others are good again, the last sector does not erase from here on */
        memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, last));
        /* isOut: its header does not read for one more Append */
        if (isOut != 0) SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, last));
        end = 0;
        for (n = 0; n < 5u; n++)
        {
            if (SSFFSRAppend(&vol, _ssfFSRUTSnap, len, &outcome)) end = vol.endOffset;
            else SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
            _ssfFSRUTSim.unreadableCount = 0;
        }
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT((end == 0) || (vol.endOffset == end));
        /* And the log goes on */
        for (n = 0; SSFFSRAppend(&vol, _ssfFSRUTSnap, len, &outcome) == false; n++)
        { SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (n < 4u)); }
        SSFFSRUnmount(&vol);
    }
    SSF_ASSERT(landed > 0);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests what the documented limits of weak bits and forged bytes cost (K5-07 of            */
/* wip/fs_audit_10.txt): a record over a weak bit in free space is lost alone (LR01); a header   */
/* that read erased at one Mount and whole at the next hides what was appended between (LR01);   */
/* a record header forged after the newest record moves the end, within the sector (LS03).       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTWeakLimits(void)
{
    static uint8_t header[SSF_FSR_RECORD_AREA];
    const size_t len = SSF_FSR_UT_LEN(20u);
    SSFFSRVol_t vol;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    SSFFSRRecHdr_t hdr;
    uint64_t end;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    uint8_t *p;
    uint32_t i;

    /* A cell that read erased when the record was written, where that needs a 1, reads 0 */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    p = &_ssfFSRUTMem[((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos];
    _SSFFSRUTAppendRec(&vol, len, true);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSFFSRUnmount(&vol);
    for (i = SSF_FSR_REC_HDR_SIZE; p[i] == 0; i++) { }
    p[i] &= (uint8_t)(p[i] - 1u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(_SSFFSRUTReadAll(&vol, 1u) == 2u);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();

    /* The header of a Reset, cut: it reads erased, two records are appended, it reads whole */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT(SSFFSRReset(&vol, NULL));
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    p = &_ssfFSRUTMem[(uint32_t)vol.head * SSF_FSR_SECTOR_SIZE];
    SSFFSRUnmount(&vol);
    memcpy(header, p, sizeof(header));
    memset(p, 0xff, SSF_FSR_SECTOR_SIZE);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) == 1u);
    if (vol.isHeadClosed == false)
    {
        _SSFFSRUTAppendRec(&vol, len, true);
        _SSFFSRUTAppendRec(&vol, len, true);
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
        SSFFSRUnmount(&vol);
        memcpy(p, header, sizeof(header));
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) == 0);
        _SSFFSRUTAppendRec(&vol, len, true);
        SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) == 1u);
    }
    else SSF_ERROR();
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTFreshVolume(&vol);
    for (i = 0; i < 3u; i++) _SSFFSRUTAppendRec(&vol, len, true);
    end = vol.endOffset;
    p = &_ssfFSRUTMem[((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos];
    SSFFSRUnmount(&vol);
    hdr.type = SSF_FSR_REC_TYPE_DATA;
    hdr.consumer = 0;
    hdr.length = (uint16_t)len;
    /* Two: a last one that is bad may be torn, so the head ends before it */
    for (i = 0; i < 2u; i++)
    {
        _SSFFSRRecHdrEncodeForTest(&hdr, &p[i * SSF_FSR_RECORD_SIZE((uint32_t)len,
                                                                    _SSFFSRUTCheckSize())],
                                   SSF_FSR_REC_HDR_SIZE);
    }
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.endOffset > end) &&
               (vol.endOffset <= (vol.headStart + SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)));
    SSF_ASSERT(_SSFFSRUTReadAll(&vol, 1u) == 3u);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT(_SSFFSRUTReadAll(&vol, 2u) == 4u);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = keyOpt;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a log with a sector that never erases again (F7-03): every Append, Reset and       */
/* Format still works, no reader sees a gap, Mount agrees, also after a cut at each op.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTBadSector(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRStat_t stat;
    SSFFSSimCut_t kind;
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const size_t len = (SSF_FSR_MAX_RECORD / 2u) + 1u;
    static uint8_t data[SSF_FSR_MAX_RECORD];
    uint64_t last;
    uint32_t passes = 0;
    uint32_t n;
    uint32_t k;
    uint16_t b;
    uint8_t mode;
    bool isFired;

    for (mode = 0; mode < 4u; mode++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = ((mode & 1u) == 0) ? NULL : _ssfFSRUTKey;
#else
        if ((mode & 1u) != 0) continue;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        for (b = 0; b < SSF_FSR_UT_SECTORS; b++)
        {
            /* Several laps; modes 2 and 3 mount before each Append, as a log of one record a */
            /* boot does                                                                       */
            _SSFFSRUTFreshVolume(&vol);
            SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, b * ss));
            for (n = 0; vol.headSequence < 20u; n++)
            {
                SSF_ASSERT(n < 1000000ul);
                if (mode >= 2u)
                {
                    SSFFSRUnmount(&vol);
                    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                }
                last = vol.endOffset;
                k = vol.head;
                _SSFFSRUTAppendRec(&vol, len, true);
                if (vol.head == k) continue;
                /* A new head: checked against Mount, the flash and a reader */
                if (vol.headPassed != 0) passes++;
                SSF_ASSERT(vol.head != b);
                _SSFFSRUTCheckSameAsMount(&vol);
                _SSFFSRUTCutWalk(&vol);
                SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) > 0);
                SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, 0);
                SSF_ASSERT(SSFFSRTell(&reader) == last);
                /* Never more free than the sectors that hold records */
                SSFFSRStat(&vol, &stat);
                SSF_ASSERT(stat.freeLen <= ((SSF_FSR_UT_SECTORS - 2u) * (ss - SSF_FSR_RECORD_AREA)));
            }
            /* Every sector but the spare, and the bad one if that is another */
            SSF_ASSERT(vol.windowCount == (SSF_FSR_UT_SECTORS - 1u -
                                           ((b != ((vol.head + 1u) % SSF_FSR_UT_SECTORS)) ?
                                            1u : 0)));

            /* Reset and Format */
            SSF_ASSERT(SSFFSRReset(&vol, NULL));
            _SSFFSRUTCheckSameAsMount(&vol);
            SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) == 0);
            SSFFSRUnmount(&vol);
            for (n = 0; n < (2u * SSF_FSR_UT_SECTORS); n++)
            {
                SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKeyOpt,
                                        (_ssfFSRUTKeyOpt == NULL) ? 0 : SSF_FSR_KEY_SIZE,
                                        (_ssfFSRUTKeyOpt == NULL) ? NULL : _ssfFSRUTSalt, NULL));
                SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                SSF_ASSERT((vol.head != b) && (vol.startOffset == vol.endOffset));
                _SSFFSRUTAppendRec(&vol, len, true);
                SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) == 1u);
                SSFFSRUnmount(&vol);
            }
        }
    }
    SSF_ASSERT(passes > 20u);

    /* A cut at each op of an Append that passes sector 2 over */
    for (mode = 0; mode < 2u; mode++)
    {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = (mode == 0) ? NULL : _ssfFSRUTKey;
#else
        if (mode != 0) continue;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            for (k = 0, isFired = true; isFired; k++)
            {
                _SSFFSRUTFreshVolume(&vol);
                SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 2u * ss));
                while ((vol.headSequence < 6u) || (vol.head != 1u))
                { _SSFFSRUTAppendRec(&vol, len, true); }
                _SSFFSRUTFillHead(&vol, 0);
                last = vol.endOffset;
                for (n = 0; n < len; n++) data[n] = _SSFFSRUTPattern(last, len, n);
                SSFFSSimCutAt(&_ssfFSRUTSim, k, kind);
                (void)SSFFSRAppend(&vol, data, len, NULL);
                isFired = (_ssfFSRUTSim.isCutArmed == false);
                SSFFSRUnmount(&vol);
                if (isFired == false) break;
                SSFFSSimPowerOn(&_ssfFSRUTSim);

                /* The records of the old head are still there, and the log goes on */
                SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
                SSF_ASSERT((vol.startOffset < last) && (vol.endOffset >= last));
                /* The cut may be in the erase of the oldest sector, done early past the bad one: */
                /* with its header whole its records read CORRUPT (F7-03; LR19 limit)             */
                _ssfFSRUTFreeTearsTo = vol.startOffset +
                                       (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
                SSF_ASSERT(_SSFFSRUTReadAll(&vol, (vol.endOffset > last) ? 1u : 0) > 0);
                _ssfFSRUTFreeTearsTo = 0;
                last = vol.endOffset;
                while (vol.startOffset <= last) _SSFFSRUTAppendRec(&vol, len, true);
                SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) > 0);
                _SSFFSRUTCheckSameAsMount(&vol);
                _SSFFSRUTCutWalk(&vol);
                SSFFSRUnmount(&vol);
            }
            SSF_ASSERT(k > 3u);
        }
    }
    _ssfFSRUTKeyOpt = keyOpt;

    /* The header past sector 1 lands but is reported failed, then sector 1 erases again: the */
    /* next open goes back to it, once the landed header, which would be the newer, is erased  */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillHead(&vol, 0);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, ss));
    SSFFSSimFailKindAt(&_ssfFSRUTSim, 3u, SSF_FS_SIM_FAIL_LATE);   /* After erases 1, 1, 2 */
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, len, false) == SSF_FSR_OUTCOME_DEVICE);
    SSF_ASSERT((vol.head == 0) && vol.isHeadClosed && (_ssfFSRUTSim.isFailArmed == false));
    memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((vol.head == 1u) && (vol.headPassed == 0) && (vol.spareBase == 0));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* The same past two bad sectors, which both erase again later, with the late failure at */
    /* each op: the erase-ahead of the first sector does not reach a header two sectors on   */
    for (k = 0; k < 12u; k++)
    {
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTFillHead(&vol, 0);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, ss));
        SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 2u * ss));
        SSFFSSimFailKindAt(&_ssfFSRUTSim, k, SSF_FS_SIM_FAIL_LATE);
        for (b = 0; (b < 6u) && _ssfFSRUTSim.isFailArmed; b++)
        {
            last = vol.endOffset;
            for (n = 0; n < len; n++) data[n] = _SSFFSRUTPattern(last, len, n);
            (void)SSFFSRAppend(&vol, data, len, NULL);
        }
        memset(_ssfFSRUTSim.badErase, 0, sizeof(_ssfFSRUTSim.badErase));
        for (n = 0; n < 3u; n++) _SSFFSRUTAppendRec(&vol, len, true);
        _SSFFSRUTCheckSameAsMount(&vol);
        SSFFSRUnmount(&vol);
    }

    /* Past sector 3 the oldest one is erased, then its header program fails: DEVICE, and the */
    /* window no longer holds it                                                               */
    _SSFFSRUTFreshVolume(&vol);
    while (vol.windowCount < 3u) _SSFFSRUTAppendRec(&vol, len, true);
    _SSFFSRUTFillHead(&vol, 0);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == 2u) && (vol.oldest == 0));
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 3u * ss));
    SSFFSSimFailAt(&_ssfFSRUTSim, 3u);   /* After erases 3, 3, 0 */
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, len, false) == SSF_FSR_OUTCOME_DEVICE);
    SSF_ASSERT((vol.head == 2u) && (vol.oldest == 1u) && (vol.windowCount == 2u));
    SSF_ASSERT(_SSFFSRUTReadAll(&vol, 0) > 0);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((vol.head == 0) && (vol.headPassed == 1u));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* Two bad sectors in a row: the first Append gives DEVICE and drops nothing it can keep, */
    /* the next one passes both. With no other sector left, DEVICE, and the head still reads  */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillHead(&vol, 0);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, ss) &&
               SSFFSSimSetBadErase(&_ssfFSRUTSim, 2u * ss));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    n = _SSFFSRUTReadAll(&vol, 0);
    SSF_ASSERT(_SSFFSRUTAppendRec(&vol, len, false) == SSF_FSR_OUTCOME_DEVICE);
    SSF_ASSERT((vol.head == 0) && (_SSFFSRUTReadAll(&vol, 0) == n));
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((vol.head == 3u) && (vol.headPassed == 2u) && (_SSFFSRUTReadAll(&vol, 0) == 1u));
    _SSFFSRUTFillHead(&vol, 0);
    SSF_ASSERT(SSFFSSimSetBadErase(&_ssfFSRUTSim, 0));
    SSFFSRUnmount(&vol);   /* The spare, blank already, is erased again */
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    n = _SSFFSRUTReadAll(&vol, 0);
    for (k = 0; k < 6u; k++)
    {
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, len, false) == SSF_FSR_OUTCOME_DEVICE);
        SSF_ASSERT((vol.head == 3u) && (_SSFFSRUTReadAll(&vol, 0) == n));
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that each erase is read back (C09, LR16, C6-06): one that reports success and does */
/* nothing on a sector that is not blank is made again, in the first open after a Mount, in the  */
/* open after such an erase ahead, and in Format; the new head is blank after its records.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSilentErase(void)
{
    SSFFSRVol_t vol;
    const size_t len = SSF_FSR_UT_LEN(10u);
    const uint32_t programs = _SSFFSRUTRecPrograms(len);
    uint8_t junk[SSF_FSR_PROGRAM_UNIT] = { 0 };
    uint16_t next;

    /* The first open after a Mount, with bytes left at the end of the spare */
    _SSFFSRUTBeforeOpen(&vol);
    next = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, ((next + 1u) * SSF_FSR_SECTOR_SIZE) - sizeof(junk),
                               junk, sizeof(junk)));
    SSFFSSimFailKindAt(&_ssfFSRUTSim, 0, SSF_FS_SIM_FAIL_SILENT);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((_ssfFSRUTSim.isFailArmed == false) && (vol.head == next) && (vol.headPassed == 0));
    _SSFFSRUTCutWalk(&vol);
    _SSFFSRUTCheckSameAsMount(&vol);

    /* A full ring: the erase ahead of the oldest sector, after the header and the record, does */
    /* nothing, and nor does the first erase of the open after it                               */
    while (vol.windowCount < (SSF_FSR_UT_SECTORS - 1u)) _SSFFSRUTAppendRec(&vol, len, true);
    while ((SSF_FSR_SECTOR_SIZE - vol.headPos) >= SSF_FSR_RECORD_SIZE(len, SSF_FSR_REC_CRC_SIZE))
    { _SSFFSRUTAppendRec(&vol, len, true); }
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
    SSFFSSimFailKindAt(&_ssfFSRUTSim, 1u + programs, SSF_FS_SIM_FAIL_SILENT);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((_ssfFSRUTSim.isFailArmed == false) && (vol.spareState == SSF_FSR_SPARE_NOT_BLANK));
    while ((SSF_FSR_SECTOR_SIZE - vol.headPos) >= SSF_FSR_RECORD_SIZE(len, SSF_FSR_REC_CRC_SIZE))
    { _SSFFSRUTAppendRec(&vol, len, true); }
    next = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSSimFailKindAt(&_ssfFSRUTSim, 0, SSF_FS_SIM_FAIL_SILENT);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSF_ASSERT((_ssfFSRUTSim.isFailArmed == false) && (vol.head == next) && (vol.headPassed == 0));
    _SSFFSRUTCutWalk(&vol);
    _SSFFSRUTCheckSameAsMount(&vol);
    next = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSRUnmount(&vol);

    /* Format, with bytes left at the end of the new head */
    SSF_ASSERT(SSFFSSimProgram(&_ssfFSRUTSim, ((next + 1u) * SSF_FSR_SECTOR_SIZE) - sizeof(junk),
                               junk, sizeof(junk)));
    SSFFSSimFailKindAt(&_ssfFSRUTSim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(_ssfFSRUTSim.isFailArmed == false);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == next) && (vol.isHeadClosed == false));
    _SSFFSRUTCutWalk(&vol);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the two bounds of an open that fails (LR15, C6-07). Of three bad sectors in a row  */
/* each call passes one more, and none is erased past the last one it may try. While the flash   */
/* does not answer no sector is passed or counted as failed: only the spare may be erased.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOpenBounds(void)
{
    SSFFSSim_t sim;
    SSFFSRVol_t vol;
    SSFFSRVol_t m;
    SSFFSRReader_t reader;
    uint32_t before[SSF_FSR_UT_SECTORS];
    const uint8_t *behind = &_ssfFSRUTPassedMem[4u * SSF_FSR_SECTOR_SIZE];
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const size_t len = (SSF_FSR_MAX_RECORD / 2u) + 1u;
    uint64_t start;
    uint32_t tears;
    uint16_t next;
    uint16_t i;
    uint8_t call;

    /* A full ring of 6 sectors, the head sector 0 and full; sectors 1, 2 and 3 never erase */
    _SSFFSRUTPassedStart(&vol, &sim, len, 5u);
    while (vol.head != 0) _SSFFSRUTModelAppend(&vol, len);
    _SSFFSRUTModelFill(&vol, len);
    SSFFSRUnmount(&vol);
    for (i = 1; i < 4u; i++) SSF_ASSERT(SSFFSSimSetBadErase(&sim, i * ss));
    SSF_ASSERT(_SSFFSRUTPassedMount(&vol, &sim));
    SSF_ASSERT((vol.head == 0) && (vol.oldest == 2u) && (vol.windowCount == 5u));
    start = vol.startOffset;
    memcpy(_ssfFSRUTSnap, behind, ss);

    /* The first call tries sectors 1 and 2, the second 1 to 3: DEVICE, sector 4 not touched and */
    /* every record still there                                                                 */
    for (call = 0; call < 2u; call++)
    {
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, len, false) == SSF_FSR_OUTCOME_DEVICE);
        SSF_ASSERT((vol.head == 0) && (vol.startOffset == start) && (vol.windowCount == 5u));
        SSF_ASSERT(memcmp(_ssfFSRUTSnap, behind, ss) == 0);
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        SSF_ASSERT((_SSFFSRUTModelReadAll(&vol, &reader, 0, 0, &tears) == 0) && (tears == 0));
    }

    /* The third passes all of them */
    _SSFFSRUTModelAppend(&vol, len);
    SSF_ASSERT((vol.head == 4u) && (vol.headPassed == 3u) && (vol.windowCount == 2u));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    SSF_ASSERT((_SSFFSRUTModelReadAll(&vol, &reader, 0, 0, &tears) == 0) && (tears == 0));
    SSF_ASSERT(_SSFFSRUTPassedMount(&m, &sim));
    SSF_ASSERT((m.head == vol.head) && (m.oldest == vol.oldest) &&
               (m.windowCount == vol.windowCount) && (m.startOffset == vol.startOffset) &&
               (m.endOffset == vol.endOffset));
    SSFFSRUnmount(&m);
    SSFFSRUnmount(&vol);
    SSFFSSimDeInit(&sim);

    /* Every read of an open fails, twice; once the flash answers, the first failed erase of the */
    /* spare is made again and no sector is passed                                               */
    _SSFFSRUTBeforeOpen(&vol);
    next = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0xfffffffful);
    for (call = 0; call < 2u; call++)
    {
        memcpy(before, _ssfFSRUTEraseCounts, sizeof(before));
        SSF_ASSERT(_SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), false) == SSF_FSR_OUTCOME_DEVICE);
        for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
        { SSF_ASSERT((_ssfFSRUTEraseCounts[i] - before[i]) <= ((i == next) ? 1u : 0u)); }
    }
    SSFFSSimReadOutageAt(&_ssfFSRUTSim, 0, 0);
    SSFFSSimFailAt(&_ssfFSRUTSim, 0);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(10u), true);
    SSF_ASSERT((_ssfFSRUTSim.isFailArmed == false) && (vol.head == next) && (vol.headPassed == 0));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a header read that fails (not one that decodes badly) fails Mount and Format  */
/* with DEVICE and no flash activity, so a transient error cannot roll the ring back (ssffsr     */
/* audit R01, FD01 c).                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTHeaderReadFail(void)
{
    SSFFSRVol_t vol;
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t counters;
    uint64_t end;
    uint32_t count;
    uint16_t head;

    /* Three sectors of records; the newest header's read fails once */
    _SSFFSRUTFreshVolume(&vol);
    while (vol.windowCount < 3u) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    head = vol.head;
    end = vol.endOffset;
    count = _SSFFSRUTWalk(&vol);
    SSFFSRUnmount(&vol);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)head * SSF_FSR_SECTOR_SIZE, 0,
                        SSF_FS_SIM_READ_FAULT_FAIL);

    /* It is read again (audit 3 HD02): the real head; nothing was lost */
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == head) && (vol.endOffset == end));
    SSF_ASSERT(_SSFFSRUTWalk(&vol) == count);
    SSFFSRUnmount(&vol);

    /* Format: the same; the new head follows the real head */
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)head * SSF_FSR_SECTOR_SIZE, 0,
                        SSF_FS_SIM_READ_FAULT_FAIL);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &counters);
    SSF_ASSERT(counters.readFaults == 1u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head == ((head + 1u) % SSF_FSR_UT_SECTORS)) &&
               (vol.endOffset == vol.startOffset) && (vol.startOffset >= end));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that offsets from CRC-valid but inconsistent headers never take a read outside its */
/* sector or wrap the stream (ssffsr audit R05, R06).                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMountOffsets(void)
{
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint8_t buf[SSF_FSR_MAX_RECORD];
    size_t len;
    const uint32_t ss = SSF_FSR_SECTOR_SIZE;
    const uint32_t ra = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
    const uint64_t max = 0xffffffffffffffffull;
    uint32_t pos;

    /* A sector longer than its record area ends the window; exactly full stays in it */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 1, 0);
    _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x41u);
    _SSFFSRUTPutHeader(1, 2, ra + 1u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.windowCount == 1u) && (vol.startOffset == (ra + 1u)));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(0, 1, 0);
    _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x41u);
    _SSFFSRUTPutHeader(1, 2, ra);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.windowCount == 2u) && (vol.startOffset == 0));
    SSFFSRUnmount(&vol);

    /* A window header changed after Mount: the reader's position stays inside the sector */
    _SSFFSRUTSimInit();
    _SSFFSRUTPutHeader(2, 1, 0);
    _SSFFSRUTPutDataRec(2, SSF_FSR_RECORD_AREA, 50u, 0x42u);
    _SSFFSRUTPutHeader(3, 2, ra);
    pos = _SSFFSRUTPutDataRec(3, SSF_FSR_RECORD_AREA, 50u, 0x43u);
    _SSFFSRUTPutHeader(0, 3, 2u * (uint64_t)ra);
    _SSFFSRUTPutDataRec(0, SSF_FSR_RECORD_AREA, 50u, 0x44u);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.windowCount == 3u);
    SSF_ASSERT(SSFFSRService(&vol, 0, ra + (pos - SSF_FSR_RECORD_AREA), NULL));
    SSF_ASSERT(_SSFFSRUTGetHeader(3, &hdr));
    hdr.sectorStart = 0;                        /* Sector 3 now seems to span 2 record areas */
    _SSFFSRUTRewriteHeader(3, &hdr);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_CORRUPT);
    SSFFSRUnmount(&vol);

    /* A head that starts after its stream start, or too near 2^64 to fill: MISMATCH */
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, 100u, 200u);
    _SSFFSRUTProgramHeader(0, &hdr);
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_MISMATCH);
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, max - 0xffu, max - 0xffu);
    _SSFFSRUTProgramHeader(0, &hdr);
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_MISMATCH);
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, max - ss + 1u, max - ss + 1u);
    _SSFFSRUTProgramHeader(0, &hdr);
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_MISMATCH);
    _SSFFSRUTSimInit();
    _SSFFSRUTMakeHeader(&hdr, 0, 1, max - ss, max - ss);   /* The last start an open writes */
    _SSFFSRUTProgramHeader(0, &hdr);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Encryption tests (stream_plan 19).                                                            */
/* --------------------------------------------------------------------------------------------- */
#include "fsr_oracle.h"
#define SSF_FSR_UT_CTR_MAX (4096u * SSF_FSR_UT_MODEL_BATCH)
typedef struct
{
    uint8_t block[16];
} SSFFSRUTCtrUse_t;
static SSFFSRUTCtrUse_t _ssfFSRUTCtrUse[SSF_FSR_UT_CTR_MAX];
static uint32_t _ssfFSRUTCtrUseCount;

/* --------------------------------------------------------------------------------------------- */
/* Derives subkeys and key check value as section 19.2 specifies, independently of ssffsr.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTSubkeys(const uint8_t *key, const uint8_t *salt, uint8_t *enc, uint8_t *mac,
                             uint8_t *kcv)
{
    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                       (const uint8_t *)"ssffsr v1 enc", 13u, enc, SSF_FSR_KEY_SIZE));
    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                       (const uint8_t *)"ssffsr v1 mac", 13u, mac, SSF_FSR_KEY_SIZE));
    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                       (const uint8_t *)"ssffsr v1 kcv", 13u, kcv, SSF_FSR_KCV_SIZE));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts sector i's stored header tag is the AES-CMAC, under the oracle's header key, of the  */
/* header bytes before its CRC.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckHeaderTag(uint16_t i)
{
    const uint8_t *stored = &_ssfFSRUTMem[(size_t)i * SSF_FSR_SECTOR_SIZE];
    uint8_t tag[SSF_FSR_TAG_SIZE];

    SSFAESCMAC(_fsrOracleHdrKey, SSF_FSR_KEY_SIZE, stored, SSF_FSR_HEADER_CRC_AT, tag, sizeof(tag));
    SSF_ASSERT(memcmp(tag, &stored[SSF_FSR_HEADER_TAG_AT], sizeof(tag)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes to out the section 19.2 encoding of pt under enc and mac (sector sequence seq,         */
/* position pos, logical offset, sector nonce, the 8 record nonce bytes as stored): header,      */
/* ciphertext, tag, record nonce, zero padding. Returns the record's size on flash.             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTEncodeRecord(const uint8_t *enc, const uint8_t *mac, uint32_t seq,
                                      uint32_t pos, uint64_t offset, uint64_t sectorNonce,
                                      const uint8_t *recNonce, uint8_t type, uint8_t consumer,
                                      const uint8_t *pt, size_t len, uint8_t *out)
{
    static uint8_t msg[28u + SSF_FSR_REC_HDR_SIZE + SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN];
    SSFFSRRecHdr_t rec;
    uint8_t block[16];
    uint32_t size = SSF_FSR_RECORD_SIZE((uint32_t)len, SSF_FSR_ENC_CHECK_SIZE);
    uint32_t j;

    SSF_ASSERT(len <= (SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN));
    memset(out, 0, size);
    rec.length = (uint16_t)len;
    rec.type = type;
    rec.consumer = consumer;
    _SSFFSRRecHdrEncodeForTest(&rec, out, SSF_FSR_REC_HDR_SIZE);

    /* The record's nonce (little endian after the tag) is counter block bytes 8..15 (big */
    /* endian) and a tag input (audit 6 R01); the sector's nonce is a tag input (R01)     */
    memset(block, 0, sizeof(block));
    for (j = 0; j < 4u; j++)
    {
        block[j] = (uint8_t)(seq >> (24u - (8u * j)));
        block[4u + j] = (uint8_t)(pos >> (24u - (8u * j)));
    }
    for (j = 0; j < 8u; j++) block[8u + j] = recNonce[7u - j];
    if (len > 0) SSFAESCTR(enc, SSF_FSR_KEY_SIZE, block, pt, &out[SSF_FSR_REC_HDR_SIZE], len);
    for (j = 0; j < 4u; j++) msg[j] = (uint8_t)(seq >> (8u * j));
    for (j = 0; j < 8u; j++) msg[4u + j] = (uint8_t)(offset >> (8u * j));
    for (j = 0; j < 8u; j++) msg[12u + j] = (uint8_t)(sectorNonce >> (8u * j));
    memcpy(&msg[20], recNonce, SSF_FSR_REC_NONCE_SIZE);
    memcpy(&msg[28], out, SSF_FSR_REC_HDR_SIZE + len);
    SSFAESCMAC(mac, SSF_FSR_KEY_SIZE, msg, 28u + SSF_FSR_REC_HDR_SIZE + len,
               &out[SSF_FSR_REC_HDR_SIZE + len], SSF_FSR_TAG_SIZE);
    memcpy(&out[SSF_FSR_REC_HDR_SIZE + len + SSF_FSR_TAG_SIZE], recNonce, SSF_FSR_REC_NONCE_SIZE);
    return size;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the record at pos of sector i is exactly the section 19.2 encoding of pt (sector      */
/* sequence seq, logical offset) under the oracle's subkeys (fsr_oracle.h): header, ciphertext,  */
/* tag, record nonce (as stored: it is random), zero padding. Asserts the sector's nonce is not  */
/* 0 if isNonceSet.                                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckEncRecord(uint16_t i, uint32_t pos, uint32_t seq, uint64_t offset,
                                    uint8_t type, uint8_t consumer, const uint8_t *pt, size_t len,
                                    bool isNonceSet)
{
    static uint8_t exp[SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN,
                                           SSF_FSR_ENC_CHECK_SIZE)];
    SSFFSRHeader_t hdr;
    const uint8_t *stored = &_ssfFSRUTMem[((size_t)i * SSF_FSR_SECTOR_SIZE) + pos];
    uint32_t size;

    SSF_ASSERT(_SSFFSRUTGetHeader(i, &hdr));
    SSF_ASSERT((isNonceSet == false) || (hdr.nonce != 0));
    size = _SSFFSRUTEncodeRecord(_fsrOracleEncKey, _fsrOracleMacKey, seq, pos, offset, hdr.nonce,
                                 &stored[SSF_FSR_REC_HDR_SIZE + len + SSF_FSR_TAG_SIZE], type,
                                 consumer, pt, len, exp);
    SSF_ASSERT(memcmp(stored, exp, size) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the test's own encoder and key derivation match the independent implementation        */
/* (fsr_oracle.h, LS10), and that no ssffsr key equals an ssffs one under the same key and salt  */
/* (LS07, AS05).                                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOracle(void)
{
    static uint8_t pt[SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN];
    static uint8_t out[SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN,
                                           SSF_FSR_ENC_CHECK_SIZE)];
    const FSROracleRec_t *v;
    uint8_t enc[SSF_FSR_KEY_SIZE];
    uint8_t mac[SSF_FSR_KEY_SIZE];
    uint8_t kcv[SSF_FSR_KCV_SIZE];
    uint8_t nonce[SSF_FSR_REC_NONCE_SIZE];
    const uint8_t *fsKeys[3] = { _fsrOracleFSSivKey, &_fsrOracleFSSivKey[32], _fsrOracleFSDirKey };
    const uint8_t *fsrKeys[3] = { _fsrOracleEncKey, _fsrOracleMacKey, _fsrOracleHdrKey };
    size_t i;
    size_t j;
    size_t k;

    /* Keys: the test's derivation agrees; no purpose or module shares one */
    _SSFFSRUTSubkeys(_ssfFSRUTKey, _ssfFSRUTSalt, enc, mac, kcv);
    SSF_ASSERT(memcmp(enc, _fsrOracleEncKey, sizeof(enc)) == 0);
    SSF_ASSERT(memcmp(mac, _fsrOracleMacKey, sizeof(mac)) == 0);
    SSF_ASSERT(memcmp(kcv, _fsrOracleKCV, sizeof(kcv)) == 0);
    SSF_ASSERT(memcmp(kcv, _fsrOracleFSKCV, sizeof(kcv)) != 0);
    for (j = 0; j < 3u; j++)
    {
        for (k = 0; k < 3u; k++)
        {
            SSF_ASSERT(memcmp(fsrKeys[j], fsKeys[k], SSF_FSR_KEY_SIZE) != 0);
            if (k > j) SSF_ASSERT(memcmp(fsrKeys[j], fsrKeys[k], SSF_FSR_KEY_SIZE) != 0);
        }
    }

    /* Records: the test's encoder gives the oracle's bytes */
    for (i = 0; i < (sizeof(_fsrOracleRecs) / sizeof(_fsrOracleRecs[0])); i++)
    {
        v = &_fsrOracleRecs[i];
#if (SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN) < 65535ul
        if (v->len > (SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN)) continue;
#endif
        for (j = 0; j < v->len; j++)
        { pt[j] = (uint8_t)((j * 29u) + (i * 53u) + (j >> 7) + 1u); }
        for (j = 0; j < SSF_FSR_REC_NONCE_SIZE; j++) nonce[j] = (uint8_t)(v->recNonce >> (8u * j));
        (void)_SSFFSRUTEncodeRecord(_fsrOracleEncKey, _fsrOracleMacKey, v->seq, v->pos, v->offset,
                                    v->sectorNonce, nonce, v->type, v->consumer, pt, v->len, out);
        SSF_ASSERT(memcmp(out, v->bytes, SSF_FSR_REC_HDR_SIZE + v->len + SSF_FSR_ENC_CHECK_SIZE) ==
                   0);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Counter block hook: a record's first counter block never repeats, not even a retry after a    */
/* cut that left nothing on flash (each record draws its own nonce, audit 6 R01).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCtrHook(const uint8_t *ctrBlock, uint32_t offset, uint32_t len)
{
    SSFFSRUTCtrUse_t *use;
    uint32_t k;

    (void)offset;
    (void)len;
    for (k = 0; k < _ssfFSRUTCtrUseCount; k++)
    {
        use = &_ssfFSRUTCtrUse[k];
        SSF_ASSERT(memcmp(use->block, ctrBlock, sizeof(use->block)) != 0);
    }
    SSF_ASSERT(_ssfFSRUTCtrUseCount < SSF_FSR_UT_CTR_MAX);
    use = &_ssfFSRUTCtrUse[_ssfFSRUTCtrUseCount++];
    memcpy(use->block, ctrBlock, sizeof(use->block));
}

/* --------------------------------------------------------------------------------------------- */
/* Reads with reader expecting outcome; on AUTH_FAIL the buffer must be zeroized, on OK the      */
/* record must be the pattern of its offset.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTEncRead(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSROutcome_t expect)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    uint64_t offset = SSFFSRTell(reader);
    size_t len = 12345u;
    size_t j;

    memset(buf, 0xeeu, sizeof(buf));
    SSF_ASSERT(SSFFSRReadRecord(vol, reader, buf, sizeof(buf), &len, &outcome) ==
               (expect == SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(outcome == expect);
    if (expect == SSF_FSR_OUTCOME_OK)
    {
        for (j = 0; j < len; j++) SSF_ASSERT(buf[j] == _SSFFSRUTPattern(offset, len, j));
    }
    if (expect == SSF_FSR_OUTCOME_AUTH_FAIL)
    {
        SSF_ASSERT(len == 0);
        for (j = 0; j < sizeof(buf); j++) SSF_ASSERT(buf[j] == 0);   /* All of it (J5-01) */
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests keyed Format and Mount, record encoding, round trips and key handling.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTEncrypt(void)
{
    static uint8_t pt[SSF_FSR_MAX_RECORD + SSF_FSR_SERVICE_LEN];   /* A service payload too */
    /* The largest record that fits the head with the others and a service record (S39) */
#define SSF_FSR_UT_ENC_ROOM ((SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) - \
                             SSF_FSR_RECORD_SIZE(1u, SSF_FSR_ENC_CHECK_SIZE) - \
                             SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(37u), SSF_FSR_ENC_CHECK_SIZE) - \
                             SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_ENC_CHECK_SIZE) - \
                             (SSF_FSR_REC_HDR_SIZE + SSF_FSR_ENC_CHECK_SIZE))
    static const size_t lens[] = { 1u, SSF_FSR_UT_LEN(37u),
                                   SSF_MIN(SSF_FSR_MAX_RECORD, SSF_FSR_UT_ENC_ROOM) };
    static const uint8_t wrong[SSF_FSR_KEY_SIZE] = { 0x02u };
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    SSFFSRStat_t stat;
    SSFFSROutcome_t outcome;
    uint8_t enc[SSF_FSR_KEY_SIZE];
    uint8_t mac[SSF_FSR_KEY_SIZE];
    uint8_t kcv[SSF_FSR_KCV_SIZE];
    uint64_t offset;
    uint32_t pos;
    uint32_t seq;
    uint16_t head;
    size_t k;
    size_t j;

    /* Format: encrypted flag, the app's salt, the key check value under key and salt */
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTFreshVolume(&vol);
    SSF_ASSERT(_SSFFSRUTGetHeader(vol.head, &hdr));
    SSF_ASSERT(hdr.flags == SSF_FSR_HEADER_FLAG_ENCRYPTED);
    SSF_ASSERT(memcmp(hdr.salt, _ssfFSRUTSalt, SSF_FSR_SALT_SIZE) == 0);
    _SSFFSRUTSubkeys(_ssfFSRUTKey, _ssfFSRUTSalt, enc, mac, kcv);
    SSF_ASSERT(memcmp(hdr.kcv, kcv, SSF_FSR_KCV_SIZE) == 0);
    SSF_ASSERT(memcmp(vol.encKey, enc, SSF_FSR_KEY_SIZE) == 0);
    SSF_ASSERT(memcmp(vol.macKey, mac, SSF_FSR_KEY_SIZE) == 0);

    /* The keys and the header tag match an independent implementation (LS07, LS10) */
    _SSFFSRUTOracle();
    SSF_ASSERT(memcmp(vol.encKey, _fsrOracleEncKey, SSF_FSR_KEY_SIZE) == 0);
    SSF_ASSERT(memcmp(vol.macKey, _fsrOracleMacKey, SSF_FSR_KEY_SIZE) == 0);
    SSF_ASSERT(memcmp(vol.hdrKey, _fsrOracleHdrKey, SSF_FSR_KEY_SIZE) == 0);
    SSF_ASSERT(memcmp(vol.kcv, _fsrOracleKCV, SSF_FSR_KCV_SIZE) == 0);
    _SSFFSRUTCheckHeaderTag(vol.head);
    SSFFSRStat(&vol, &stat);
    SSF_ASSERT(stat.encrypted);

    /* Records are the exact section 19.2 encoding; a service record too */
    for (k = 0; k < (sizeof(lens) / sizeof(lens[0])); k++)
    {
        head = vol.head;
        pos = vol.headPos;
        seq = vol.headSequence;
        offset = vol.endOffset;
        _SSFFSRUTAppendRec(&vol, lens[k], true);
        SSF_ASSERT(vol.head == head);
        for (j = 0; j < lens[k]; j++) pt[j] = _SSFFSRUTPattern(offset, lens[k], j);
        _SSFFSRUTCheckEncRecord(head, pos, seq, offset, SSF_FSR_REC_TYPE_DATA, 0, pt, lens[k],
                                false);
        SSF_ASSERT(vol.endOffset ==
                   (offset + SSF_FSR_RECORD_SIZE(lens[k], SSF_FSR_ENC_CHECK_SIZE)));
    }
    pos = vol.headPos;
    offset = vol.endOffset;
    SSF_ASSERT(SSFFSRService(&vol, 0, offset, NULL));
    for (j = 0; j < 8u; j++) pt[j] = (uint8_t)(offset >> (8u * j));
    _SSFFSRUTCheckEncRecord(vol.head, pos, vol.headSequence, offset, SSF_FSR_REC_TYPE_SERVICE, 0,
                            pt, SSF_FSR_SERVICE_LEN, false);

    /* Round trip, then again after a remount (the service record raises the cursor) */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (k = 0; k < (sizeof(lens) / sizeof(lens[0])); k++)
    { _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK); }
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_END);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTIsVolZero(&vol));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == offset);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (k = 0; k < (sizeof(lens) / sizeof(lens[0])); k++)
    { _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK); }

    /* A sector opened after Mount has a random nonce, and its records bind it (LS02) */
    _SSFFSRUTFillHead(&vol, 0);
    head = vol.head;
    offset = vol.endOffset;
    _SSFFSRUTAppendRec(&vol, lens[1], true);
    SSF_ASSERT(vol.head != head);
    _SSFFSRUTCheckHeaderTag(vol.head);
    pos = (uint32_t)(vol.headPos - SSF_FSR_RECORD_SIZE(lens[1], SSF_FSR_ENC_CHECK_SIZE));
    for (j = 0; j < lens[1]; j++) pt[j] = _SSFFSRUTPattern(offset, lens[1], j);
    _SSFFSRUTCheckEncRecord(vol.head, pos, vol.headSequence, offset, SSF_FSR_REC_TYPE_DATA, 0,
                            pt, lens[1], true);
    SSFFSRUnmount(&vol);

    /* No key, or the wrong key: KEY, and nothing of the key is left in the volume */
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_KEY) && _SSFFSRUTIsVolZero(&vol));
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, wrong, sizeof(wrong),
                           _ssfFSRUTSeed, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_KEY) && _SSFFSRUTIsVolZero(&vol));

    /* The same key with another salt: another key check value, other ciphertext; the same */
    /* salt again: the same bytes (so the salt is what changed them). Each Mount gets the   */
    /* same seed, so the record nonce repeats too                                           */
    for (k = 0; k < 3u; k++)
    {
        static uint8_t first[SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_ENC_CHECK_SIZE)];
        uint8_t salt[SSF_FSR_SALT_SIZE];
        uint8_t *rec = &_ssfFSRUTMem[SSF_FSR_RECORD_AREA];

        memcpy(salt, _ssfFSRUTSalt, sizeof(salt));
        if (k == 1u) salt[SSF_FSR_SALT_SIZE - 1u] ^= 0x80u;
        _SSFFSRUTSimInit();
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                SSF_FSR_KEY_SIZE, salt, NULL));
        _ssfFSRUTSeedCount = 0;
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK) && (vol.head == 0));
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        if (k == 0) memcpy(first, rec, sizeof(first));
        else
        {
            SSF_ASSERT(memcmp(first, rec, SSF_FSR_REC_HDR_SIZE) == 0);
            SSF_ASSERT((memcmp(&first[SSF_FSR_REC_HDR_SIZE], &rec[SSF_FSR_REC_HDR_SIZE],
                               SSF_FSR_UT_LEN(40u)) == 0) == (k == 2u));
            SSF_ASSERT((memcmp(&first[SSF_FSR_REC_HDR_SIZE + SSF_FSR_UT_LEN(40u)],
                               &rec[SSF_FSR_REC_HDR_SIZE + SSF_FSR_UT_LEN(40u)],
                               SSF_FSR_TAG_SIZE) == 0) == (k == 2u));
        }
        SSFFSRUnmount(&vol);
    }

    /* A key on an unencrypted volume: KEY */
    _ssfFSRUTKeyOpt = NULL;
    _SSFFSRUTFreshVolume(&vol);
    SSFFSRUnmount(&vol);
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                           SSF_FSR_KEY_SIZE, _ssfFSRUTSeed, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_KEY) && _SSFFSRUTIsVolZero(&vol));
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that changed, moved or replayed encrypted records fail (AUTH_FAIL) (19.3).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTEncryptTamper(void)
{
    static uint8_t tmp[SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_ENC_CHECK_SIZE)];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    SSFFSRRecHdr_t rec;
    uint32_t rs = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_ENC_CHECK_SIZE);
    uint32_t base;
    uint32_t svc;
    uint32_t k;
    uint64_t end;
    uint16_t first;

    /* The layout below needs 40-byte records, 9 of them and a service record in one sector   */
    /* (S39: not at 512-byte sectors or small maximums; the other encryption tests run there) */
    if ((SSF_FSR_MAX_RECORD < 40u) ||
        (((9u * rs) + SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_ENC_CHECK_SIZE)) >
         (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA))) return;
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;

    /* Records 0..5 of 40 bytes, a service record, record 6; then record 7 */
    _SSFFSRUTFreshVolume(&vol);
    base = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA;
    for (k = 0; k < 6u; k++) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    svc = base + (6u * rs);
    SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);

    /* A payload bit, a tag bit, two records swapped; a service record made a data record */
    /* with a good header CRC; record 7 unreadable (DEVICE, then CORRUPT: not an          */
    /* authentication result)                                                             */
    SSFFSSimFlipBit(&_ssfFSRUTSim, base + rs + SSF_FSR_REC_HDR_SIZE + 3u, 2);
    SSFFSSimFlipBit(&_ssfFSRUTSim, base + (2u * rs) + SSF_FSR_REC_HDR_SIZE + 40u + 5u, 0);
    memcpy(tmp, &_ssfFSRUTMem[base + (3u * rs)], rs);
    memcpy(&_ssfFSRUTMem[base + (3u * rs)], &_ssfFSRUTMem[base + (4u * rs)], rs);
    memcpy(&_ssfFSRUTMem[base + (4u * rs)], tmp, rs);
    rec.length = SSF_FSR_SERVICE_LEN;
    rec.type = SSF_FSR_REC_TYPE_DATA;
    rec.consumer = 0;
    _SSFFSRRecHdrEncodeForTest(&rec, &_ssfFSRUTMem[svc], SSF_FSR_REC_HDR_SIZE);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, svc + SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN,
                                     SSF_FSR_ENC_CHECK_SIZE) + rs + 32u));   /* Payload only */

    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK);
    for (k = 1; k < 5u; k++) _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_AUTH_FAIL);
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK);
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_AUTH_FAIL);   /* The service record */
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK);
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_DEVICE);
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_CORRUPT);
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_END);
    SSFFSRUnmount(&vol);

    /* A record replayed from another sector at the same position */
    _SSFFSRUTFreshVolume(&vol);
    first = vol.head;
    while (vol.head == first) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    SSF_ASSERT(vol.headPos == (SSF_FSR_RECORD_AREA + (2u * rs)));
    memcpy(&_ssfFSRUTMem[(vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA + rs],
           &_ssfFSRUTMem[(first * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA + rs], rs);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    reader.offset = vol.headStart;
    reader.isPosValid = false;
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK);
    _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_AUTH_FAIL);
    SSFFSRUnmount(&vol);

    /* The only header given another sequence, or another start, its CRC good: its tag fails, */
    /* so no header is authentic under the key and Mount refuses (crypto audit USE-06)        */
    for (k = 0; k < 2u; k++)
    {
        _SSFFSRUTFreshVolume(&vol);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTGetHeader(0, &hdr));
        if (k == 0) hdr.sequence += 5u;
        else { hdr.sectorStart += 16u; hdr.streamStart += 16u; }
        _SSFFSRUTRewriteHeader(0, &hdr);
        _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_KEY);
    }

    /* Service with room for a plain service record but not an encrypted one: the cursor goes */
    /* in the next sector's header (S33)                                                      */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_ENC_CHECK_SIZE) - 1u);
    first = vol.head;
    SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
    SSF_ASSERT((vol.head != first) && (vol.headPos == SSF_FSR_RECORD_AREA));
    SSF_ASSERT(_SSFFSRUTGetHeader(vol.head, &hdr) && (hdr.cursor[0] == vol.endOffset));
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);

    /* Mount: the last record unreadable within its ciphertext: the head goes on after it, or */
    /* closes before it if the record is no longer than its first program (F9-03)             */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSSimSetUnreadable(&_ssfFSRUTSim, (uint32_t)SSF_FSR_RECORD_AREA + rs + 32u));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    if (_SSFFSRUTIsTornOpen(SSF_FSR_UT_LEN(40u)))
    { SSF_ASSERT((vol.isHeadClosed == false) && (vol.endOffset == (vol.headStart + (2u * rs)))); }
    else SSF_ASSERT(vol.isHeadClosed && (vol.endOffset == (vol.headStart + rs)));
    SSFFSRUnmount(&vol);

    /* Mount: a service record with a bad tag does not raise the cursor */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    svc = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
    SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == (vol.headStart + rs));
    SSFFSRUnmount(&vol);
    SSFFSSimFlipBit(&_ssfFSRUTSim, svc + SSF_FSR_REC_HDR_SIZE, 7);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == vol.headStart);
    SSF_ASSERT(vol.isHeadClosed == false);
    SSFFSRUnmount(&vol);

    /* A window sector with another salt or key check value ends the window */
    for (k = 0; k < 2u; k++)
    {
        _SSFFSRUTFreshVolume(&vol);
        while (vol.windowCount < 3u) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
        first = vol.oldest;
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTGetHeader(first, &hdr));
        if (k == 0) hdr.salt[0] ^= 1u;
        else hdr.kcv[0] ^= 1u;
        _SSFFSRUTRewriteHeader(first, &hdr);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT(vol.windowCount == 2u);
        SSFFSRUnmount(&vol);
    }

    /* Limit (LS06, N05): the encrypted flag is not authenticated without the key. With it      */
    /* cleared and the CRC made good, a Mount without the key takes the volume as unencrypted,  */
    /* and the record appended next is stored in the clear (P10: never retry KEY without it)    */
    _SSFFSRUTFreshVolume(&vol);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTGetHeader(0, &hdr));
    SSF_ASSERT((hdr.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) != 0);
    hdr.flags &= (uint8_t)((~SSF_FSR_HEADER_FLAG_ENCRYPTED) & 0xFFu);
    _SSFFSRUTRewriteHeader(0, &hdr);
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_KEY);
    _ssfFSRUTKeyOpt = NULL;
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    first = vol.head;
    svc = vol.headPos;
    end = vol.endOffset;
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    SSF_ASSERT(vol.head == first);
    base = ((uint32_t)first * SSF_FSR_SECTOR_SIZE) + svc + SSF_FSR_REC_HDR_SIZE;
    for (k = 0; k < SSF_FSR_UT_LEN(40u); k++)
    { SSF_ASSERT(_ssfFSRUTMem[base + k] == _SSFFSRUTPattern(end, SSF_FSR_UT_LEN(40u), k)); }
    SSFFSRUnmount(&vol);
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a keyed Format cut one bit short in its header's tag (FSR-7), at every tag bit:    */
/* alone it is no header (NOT_FORMATTED, not KEY); over a volume under another key, that volume  */
/* mounts with its record.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatCutTag(void)
{
    static const uint8_t newKey[SSF_FSR_KEY_SIZE] = { 0xc3u, 0x3cu };
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint32_t tagAt;
    uint32_t bit;
    uint32_t cuts = 0;
    uint16_t next;

    _ssfFSRUTKeyOpt = _ssfFSRUTKey;

    /* The first Format of a device */
    _SSFFSRUTFreshVolume(&vol);
    tagAt = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_HEADER_TAG_AT;
    SSFFSRUnmount(&vol);
    for (bit = 0; bit < (8u * SSF_FSR_TAG_SIZE); bit++)
    {
        /* Only a 0 bit can be left unprogrammed */
        if ((_ssfFSRUTMem[tagAt + (bit / 8u)] & (1u << (bit % 8u))) != 0u) continue;
        _ssfFSRUTMem[tagAt + (bit / 8u)] ^= (uint8_t)(1u << (bit % 8u));
        _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_NOT_FORMATTED);
        _ssfFSRUTMem[tagAt + (bit / 8u)] ^= (uint8_t)(1u << (bit % 8u));
        cuts++;
    }
    SSF_ASSERT(cuts > 0);

    /* Format to a new key over a volume with a record; the cut is after the new header */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    next = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSRUnmount(&vol);
    SSFFSSimCutAt(&_ssfFSRUTSim, 2, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, newKey, SSF_FSR_KEY_SIZE,
                            _ssfFSRUTSalt, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_DEVICE);
    SSFFSSimPowerOn(&_ssfFSRUTSim);
    _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_KEY);       /* The header is whole: the new key's */
    tagAt = ((uint32_t)next * SSF_FSR_SECTOR_SIZE) + SSF_FSR_HEADER_TAG_AT;
    for (bit = 0; bit < (8u * SSF_FSR_TAG_SIZE); bit++)
    {
        if ((_ssfFSRUTMem[tagAt + (bit / 8u)] & (1u << (bit % 8u))) != 0u) continue;
        _ssfFSRUTMem[tagAt + (bit / 8u)] ^= (uint8_t)(1u << (bit % 8u));
        _SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK);
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK);
        SSFFSRUnmount(&vol);
        _ssfFSRUTMem[tagAt + (bit / 8u)] ^= (uint8_t)(1u << (bit % 8u));
    }
    _ssfFSRUTKeyOpt = NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that service records written over data records do not hide them: a reader checks  */
/* each service record as it does a data record, CORRUPT or AUTH_FAIL, and never copies it out   */
/* (crypto audit USE-04).                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFakeService(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRRecHdr_t rec;
    SSFFSROutcome_t outcome;
    SSFFSROutcome_t expect;
    size_t n;
    uint32_t svc;
    uint32_t len;
    uint32_t base;
    uint32_t k;
    uint8_t pass;

    for (pass = 0; pass < 2u; pass++)
    {
        _ssfFSRUTKeyOpt = (pass == 0) ? NULL : _ssfFSRUTKey;
        expect = (_ssfFSRUTKeyOpt == NULL) ? SSF_FSR_OUTCOME_CORRUPT : SSF_FSR_OUTCOME_AUTH_FAIL;

        /* Three data records each the size of two service records */
        svc = SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, _SSFFSRUTCheckSize());
        len = (2u * svc) - SSF_FSR_REC_HDR_SIZE - _SSFFSRUTCheckSize();
        if ((len > SSF_FSR_MAX_RECORD) ||
            ((6u * svc) > (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA))) continue;
        _SSFFSRUTFreshVolume(&vol);
        base = (uint32_t)(vol.head * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA;
        for (k = 0; k < 3u; k++) _SSFFSRUTAppendRec(&vol, len, true);
        SSFFSRUnmount(&vol);

        /* The middle one overwritten by two service records with good header CRCs */
        memset(&_ssfFSRUTMem[base + (2u * svc)], 0, 2u * svc);
        rec.length = SSF_FSR_SERVICE_LEN;
        rec.type = SSF_FSR_REC_TYPE_SERVICE;
        rec.consumer = 0;
        _SSFFSRRecHdrEncodeForTest(&rec, &_ssfFSRUTMem[base + (2u * svc)], SSF_FSR_REC_HDR_SIZE);
        _SSFFSRRecHdrEncodeForTest(&rec, &_ssfFSRUTMem[base + (3u * svc)], SSF_FSR_REC_HDR_SIZE);
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));

        /* The first record, then each fake fails its check, then the third record */
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK);
        for (k = 0; k < 2u; k++)
        {
            memset(buf, 0xeeu, sizeof(buf));
            outcome = SSF_FSR_OUTCOME_MAX;
            n = 12345u;
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &n, &outcome) == false);
            SSF_ASSERT((outcome == expect) && (n == 0) && (buf[0] == 0xeeu));
        }
        _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_OK);
        _SSFFSRUTEncRead(&vol, &reader, SSF_FSR_OUTCOME_END);
        SSFFSRUnmount(&vol);
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Appends the NUL-terminated string rec, or what of it fits a record, as one; asserts OK.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTAppendStr(SSFFSRVol_t *vol, const char *rec)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;

    SSF_ASSERT(SSFFSRAppend(vol, (const uint8_t *)rec, SSF_FSR_UT_LEN(strlen(rec)),
                            &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a volume formatted again under another key, or without one (ssffsr audit 10 R01): */
/* the old volume's sectors are still on flash and authentic under the old key, yet Mount with   */
/* it gives KEY (an older head mounted would erase the new head at its next write); the new      */
/* volume keeps every record. A newest header of the key's own volume whose tag fails (a cut in  */
/* its program, or an edit) is still passed over.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReformatOtherKey(void)
{
    static const uint8_t newKey[SSF_FSR_KEY_SIZE] = { 0x02u };
    static const uint8_t newSalt[SSF_FSR_SALT_SIZE] = { 0x6bu, 0x28u };
    static const char *const recs[] = { "new-1", "new-2", "new-3" };
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint8_t buf[16];
    const uint8_t *nk;
    size_t n;
    uint32_t i;
    uint32_t r;
    uint16_t first;
    uint8_t isKeyed;
    SSFFSRHeader_t hdr;
    const uint8_t *keyOpt;

    for (isKeyed = 0; isKeyed < 2u; isKeyed++)
    {
        nk = (isKeyed != 0) ? newKey : NULL;

        /* An old volume under the test key with records in two sectors */
        _SSFFSRUTSimInit();
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, SSF_FSR_KEY_SIZE,
                                _ssfFSRUTSalt, NULL));
        _SSFFSRUTNextSeed();
        memset(&vol, 0, sizeof(vol));
        SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                               SSF_FSR_KEY_SIZE, _ssfFSRUTSeed, NULL));
        for (i = 0; vol.windowCount < 2u; i++) _SSFFSRUTAppendStr(&vol, "old-record");
        SSFFSRUnmount(&vol);

        /* Formatted again, under the new key or without one, with records */
        SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, nk,
                                (nk != NULL) ? SSF_FSR_KEY_SIZE : 0,
                                (nk != NULL) ? newSalt : NULL, NULL));
        _SSFFSRUTNextSeed();
        memset(&vol, 0, sizeof(vol));
        SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, nk,
                               (nk != NULL) ? SSF_FSR_KEY_SIZE : 0,
                               (nk != NULL) ? _ssfFSRUTSeed : NULL, NULL));
        for (r = 0; r < (sizeof(recs) / sizeof(recs[0])); r++) _SSFFSRUTAppendStr(&vol, recs[r]);
        SSFFSRUnmount(&vol);

        /* The old key finds nothing of its own: KEY, twice, so nothing it could write */
        for (i = 0; i < 2u; i++)
        {
            _SSFFSRUTNextSeed();
            memset(&vol, 0, sizeof(vol));
            outcome = SSF_FSR_OUTCOME_MAX;
            SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                   SSF_FSR_KEY_SIZE, _ssfFSRUTSeed, &outcome) == false);
            SSF_ASSERT(outcome == SSF_FSR_OUTCOME_KEY);
        }

        /* The new volume reads back exactly its own records */
        _SSFFSRUTNextSeed();
        memset(&vol, 0, sizeof(vol));
        SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, nk,
                               (nk != NULL) ? SSF_FSR_KEY_SIZE : 0,
                               (nk != NULL) ? _ssfFSRUTSeed : NULL, NULL));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        for (r = 0; r < (sizeof(recs) / sizeof(recs[0])); r++)
        {
            SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &n, NULL));
            SSF_ASSERT((n == SSF_FSR_UT_LEN(strlen(recs[r]))) && (memcmp(buf, recs[r], n) == 0));
        }
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &n, &outcome) == false);
        SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
        SSFFSRUnmount(&vol);
    }

    /* The newest header with its key check value good but its tag not (zeroed, as a program  */
    /* cut after the CRC leaves it): passed over, the sector before it is the head            */
    keyOpt = _ssfFSRUTKeyOpt;
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTFreshVolume(&vol);
    first = vol.head;
    while (vol.head == first) _SSFFSRUTAppendStr(&vol, "fill-the-first-sector");
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTGetHeader((uint16_t)((first + 1u) % SSF_FSR_UT_SECTORS), &hdr));
    _SSFFSRUTRewriteHeader((uint16_t)((first + 1u) % SSF_FSR_UT_SECTORS), &hdr);
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(vol.head == first);
    SSFFSRUnmount(&vol);
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a sector header rewritten with a good CRC is not trusted on an encrypted      */
/* volume (crypto audit USE-03, USE-06): records slid down over the first one with sectorStart   */
/* raised to match, or only a cursor or the stream start changed. No read returns anything but  */
/* the genuine records; the forged sector leaves the window.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTForgedHeader(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    const uint8_t *keyOpt = _ssfFSRUTKeyOpt;
    const uint32_t rs = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_ENC_CHECK_SIZE);
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSRHeader_t hdr;
    SSFFSROutcome_t outcome;
    uint64_t at;
    uint32_t base;
    uint32_t used;
    size_t n;
    uint16_t first;
    uint8_t k;

    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    for (k = 0; k < 3u; k++)
    {
        /* A full first sector, then two records in the head */
        _SSFFSRUTFreshVolume(&vol);
        first = vol.head;
        while (vol.head == first) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        SSF_ASSERT(vol.windowCount == 2u);
        SSFFSRUnmount(&vol);
        SSF_ASSERT(_SSFFSRUTGetHeader(first, &hdr));
        if (k == 0)
        {
            /* The first record dropped, the rest slid down onto it, sectorStart raised */
            base = (uint32_t)(first * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA;
            used = SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA;
            used -= used % rs;
            memmove(&_ssfFSRUTMem[base], &_ssfFSRUTMem[base + rs], used - rs);
            memset(&_ssfFSRUTMem[base + used - rs], 0xffu, rs);
            hdr.sectorStart += rs;
            hdr.streamStart = hdr.sectorStart;
        }
        else if (k == 1u) hdr.cursor[0] = hdr.sectorStart + 8u;
        else hdr.streamStart += rs;
        _SSFFSRUTRewriteHeader(first, &hdr);

        /* Only the head's records are in the window, and they read back genuine */
        SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
        SSF_ASSERT((vol.windowCount == 1u) && (vol.oldest == vol.head));
        SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
        for (;;)
        {
            at = SSFFSRTell(&reader);
            outcome = SSF_FSR_OUTCOME_MAX;
            if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &n, &outcome))
            {
                SSF_ASSERT((n == SSF_FSR_UT_LEN(40u)) &&
                           (buf[n - 1u] == _SSFFSRUTPattern(at, n, n - 1u)) &&
                           (buf[0] == _SSFFSRUTPattern(at, n, 0)));
            }
            else if (outcome == SSF_FSR_OUTCOME_END) break;
        }
        SSFFSRUnmount(&vol);
    }
    _ssfFSRUTKeyOpt = keyOpt;
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests nonce uniqueness: Appends, Services and Resets with power cuts and remounts; a     */
/* counter block repeats only where the earlier attempt left nothing on flash (19.3).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTEncryptNonce(void)
{
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSSimCut_t kind = SSF_FS_SIM_CUT_CLEAN;
    uint32_t seed = 11;
    uint32_t op;
    uint32_t r;

    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTFreshVolume(&vol);
    _ssfFSRUTCtrUseCount = 0;
    _ssffsrCtrTestHook = _SSFFSRUTCtrHook;

    /* A clean cut at a record's first program leaves nothing; the retry draws a new record   */
    /* nonce, so even that block is not used again (audit 6 R01)                              */
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
    SSFFSSimCutAt(&_ssfFSRUTSim, 0, SSF_FS_SIM_CUT_CLEAN);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), false);
    SSFFSRUnmount(&vol);
    SSFFSSimPowerOn(&_ssfFSRUTSim);
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL) && (vol.isHeadClosed == false));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);

    for (op = 0; op < 1500u; op++)
    {
        seed = (seed * 1103515245u) + 12345u;
        r = seed >> 8;
        if ((r % 10u) == 0)
        {
            /* A power cut at one of the next few flash ops, inside the Appends until it hits,  */
            /* then a remount. Large sectors keep their unreadable units for long: one more cut */
            /* that leaves up to 3 must fit the simulator's table (C1-02), else the next kind   */
            if ((kind == SSF_FS_SIM_CUT_UNREADABLE) &&
                ((_ssfFSRUTSim.unreadableCount + 3u) > SSF_FS_SIM_MAX_UNREADABLE))
            { kind = (SSFFSSimCut_t)((kind + 1) % SSF_FS_SIM_CUT_MAX); }
            SSFFSSimCutAt(&_ssfFSRUTSim, (r >> 4) % 6u, kind);
            kind = (SSFFSSimCut_t)((kind + 1) % SSF_FS_SIM_CUT_MAX);
            while (SSFFSRAppend(&vol, _ssfFSRUTMem, 1u + ((r >> 8) % SSF_FSR_UT_LEN(200u)), NULL))
            { r = (r * 1103515245u) + 12345u; }
            SSFFSRUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
        }
        else if ((r % 10u) == 1u) SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, NULL));
        else if ((r % 97u) == 2u) SSF_ASSERT(SSFFSRReset(&vol, NULL));
        else _SSFFSRUTAppendRec(&vol, 1u + ((r >> 8) % ((SSF_FSR_MAX_RECORD / 4u) + 1u)), true);
    }
    _ssffsrCtrTestHook = NULL;
    SSF_ASSERT(vol.headSequence > (4u * SSF_FSR_UT_SECTORS));
    _SSFFSRUTCheckSameAsMount(&vol);

    /* Every record still in the window reads (none torn into a good-looking record); a tear */
    /* found at Mount reads as CORRUPT or AUTH_FAIL (R04), one with a unit that does not read */
    /* as DEVICE first, once                                                                  */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    while (SSFFSRTell(&reader) < vol.endOffset)
    {
        static uint8_t buf[SSF_FSR_MAX_RECORD];
        SSFFSROutcome_t outcome;
        size_t len;

        if (SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) == false)
        {
            if (outcome == SSF_FSR_OUTCOME_DEVICE)
            {
                SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome) ==
                           false);
            }
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) || (outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                       (outcome == SSF_FSR_OUTCOME_AUTH_FAIL));
        }
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Builds an encrypted volume three sectors deep, damages it so Mount rolls the ring back, then  */
/* appends past the lost sectors: the counter block hook fails on any reuse (audit R01, FD02).   */
/* isErase: the newest sector is erased (an attacker); else two newest headers decay.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRollbackCase(bool isErase)
{
    SSFFSRVol_t vol;
    SSFFSRHeader_t hdr;
    uint64_t nonces[SSF_FSR_UT_SECTORS];
    uint16_t head;
    uint16_t prev;
    uint16_t k;
    uint16_t j;

    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTFreshVolume(&vol);
    _ssfFSRUTCtrUseCount = 0;
    _ssffsrCtrTestHook = _SSFFSRUTCtrHook;
    while (vol.windowCount < 3u) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
    head = vol.head;
    prev = (uint16_t)((head + SSF_FSR_UT_SECTORS - 1u) % SSF_FSR_UT_SECTORS);

    /* Every sector opened by an Append has its own nonce; Format's head has 0 */
    for (k = 0; k < SSF_FSR_UT_SECTORS; k++)
    {
        nonces[k] = 0;
        if (_SSFFSRUTGetHeader(k, &hdr)) nonces[k] = hdr.nonce;
    }
    for (k = 0; k < SSF_FSR_UT_SECTORS; k++)
    {
        for (j = (uint16_t)(k + 1u); j < SSF_FSR_UT_SECTORS; j++)
        { SSF_ASSERT((nonces[k] == 0) || (nonces[k] != nonces[j])); }
    }
    SSF_ASSERT(nonces[head] != 0);
    SSFFSRUnmount(&vol);

    if (isErase)
    {
        SSF_ASSERT(SSFFSSimEraseStart(&_ssfFSRUTSim, (uint32_t)head * SSF_FSR_SECTOR_SIZE));
        while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    }
    else
    {
        SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)head * SSF_FSR_SECTOR_SIZE) + 40u, 2u);
        SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)prev * SSF_FSR_SECTOR_SIZE) + 40u, 2u);
    }
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT(vol.head != head);

    /* Appends through the lost sequences: no counter block of a record on flash comes back */
    while (vol.head != (uint16_t)((head + 1u) % SSF_FSR_UT_SECTORS))
    { _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true); }
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(30u), true);
    _ssffsrCtrTestHook = NULL;
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = NULL;
}

/* A keystream buffer: a data record's or a service record's payload, the larger (tiny records) */
#define SSF_FSR_UT_KS_SIZE SSF_MAX(SSF_FSR_MAX_RECORD, SSF_FSR_SERVICE_LEN)

/* --------------------------------------------------------------------------------------------- */
/* Writes a record (service with isService: consumer 0 through the end, else len bytes of fill)  */
/* and puts its keystream (ciphertext XOR plaintext) in ksOut. Returns its payload's offset.     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTKeystream(SSFFSRVol_t *vol, bool isService, size_t len, uint8_t fill,
                                   uint8_t *ksOut)
{
    uint8_t pt[SSF_FSR_UT_KS_SIZE];
    uint32_t at;
    size_t j;

    at = ((uint32_t)vol->head * SSF_FSR_SECTOR_SIZE) + vol->headPos + SSF_FSR_REC_HDR_SIZE;
    if (isService)
    {
        len = SSF_FSR_SERVICE_LEN;
        for (j = 0; j < len; j++) pt[j] = (uint8_t)(vol->endOffset >> (8u * j));
        SSF_ASSERT(SSFFSRService(vol, 0, vol->endOffset, NULL));
    }
    else
    {
        memset(pt, fill, len);
        SSF_ASSERT(SSFFSRAppend(vol, pt, len, NULL));
    }
    for (j = 0; j < len; j++) ksOut[j] = (uint8_t)(_ssfFSRUTMem[at + j] ^ pt[j]);
    return at;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a rollback of the head sector to an older image never repeats a keystream: a  */
/* record written after it at a removed record's position, from the Format head (nonce 0) or a   */
/* later one, data or service (ssffsr audit 6 R01, LD01 a).                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRollbackHead(void)
{
    static uint8_t ksB[SSF_FSR_UT_KS_SIZE];
    static uint8_t ksC[SSF_FSR_UT_KS_SIZE];
    SSFFSRVol_t vol;
    const size_t len = SSF_FSR_UT_LEN(64u);
    uint32_t atB;
    uint32_t same;
    size_t n;
    size_t j;
    uint8_t k;

    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    for (k = 0; k < 2u; k++)
    {
        /* The attacker's image: just after Format (k 0), or after one record (k 1) */
        _SSFFSRUTFreshVolume(&vol);
        if (k == 1u) _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
        SSFFSRUnmount(&vol);
        memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));

        /* B, removed by restoring the image; then C at B's position after a new Mount */
        SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
        atB = _SSFFSRUTKeystream(&vol, k == 1u, len, 0x42u, ksB);
        SSFFSRUnmount(&vol);
        memcpy(_ssfFSRUTMem, _ssfFSRUTSnap, sizeof(_ssfFSRUTMem));
        SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
        SSF_ASSERT(_SSFFSRUTKeystream(&vol, k == 1u, len, 0x00u, ksC) == atB);

        /* Independent keystreams agree on about 1 byte in 256 */
        n = (k == 1u) ? SSF_FSR_SERVICE_LEN : len;
        same = 0;
        for (j = 0; j < n; j++) if (ksB[j] == ksC[j]) same++;
        SSF_ASSERT(same <= (n / 4u));
        SSFFSRUnmount(&vol);
        _SSFFSRUTSimDeInit();
    }
    _ssfFSRUTKeyOpt = NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a rollback of the ring (attacker erase, or two decayed headers) never reuses  */
/* an AES-CTR counter block (audit R01, FD02 a).                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRollbackNonce(void)
{
    _SSFFSRUTRollbackCase(true);
    _SSFFSRUTRollbackCase(false);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the limit LS03: genuine old service records and sector headers replayed in place   */
/* are taken. The head rolled back to before its newest service record: the cursor is the older  */
/* one. A sector put back to its use one lap before: Mount takes the volume, the sector's newer  */
/* records are gone with no sign, and every record left reads OK.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReplay(void)
{
    static uint8_t img[sizeof(_ssfFSRUTMem)];
    static uint8_t rec[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t readLen;
    uint64_t c1;
    uint64_t end;
    uint32_t pos;
    uint16_t s0;
    uint16_t window;

    _ssfFSRUTKeyOpt = _ssfFSRUTKey;

    /* The newest service record removed: the older cursor counts */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    c1 = vol.endOffset;
    SSF_ASSERT(SSFFSRService(&vol, 0, c1, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    _SSFFSRUTAppendRec(&vol, SSF_FSR_UT_LEN(40u), true);
    pos = ((uint32_t)vol.head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
    SSF_ASSERT(SSFFSRService(&vol, 0, vol.endOffset, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSFFSRUnmount(&vol);
    memset(&_ssfFSRUTMem[pos], 0xff, SSF_FSR_SECTOR_SIZE - (pos % SSF_FSR_SECTOR_SIZE));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == c1);
    SSFFSRUnmount(&vol);

    /* Sector s0 after its first use kept; the ring goes round until s0 is the head again */
    _SSFFSRUTFreshVolume(&vol);
    s0 = vol.head;
    while (vol.head == s0) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    SSFFSRUnmount(&vol);
    memcpy(img, _ssfFSRUTMem, sizeof(img));
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    while (vol.head != s0) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
    end = vol.endOffset;
    window = vol.windowCount;
    SSFFSRUnmount(&vol);

    /* s0's old header and records put back: taken, s0's newer records gone, the rest OK */
    memcpy(&_ssfFSRUTMem[(size_t)s0 * SSF_FSR_SECTOR_SIZE],
           &img[(size_t)s0 * SSF_FSR_SECTOR_SIZE], SSF_FSR_SECTOR_SIZE);
    SSF_ASSERT(_SSFFSRUTMountAs(&vol, SSF_FSR_OUTCOME_OK));
    SSF_ASSERT((vol.head != s0) && (vol.windowCount == (window - 1u)) && (vol.endOffset < end));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    while (SSFFSRReadRecord(&vol, &reader, rec, sizeof(rec), &readLen, &outcome))
    { SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK); }
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) && (SSFFSRTell(&reader) == vol.endOffset));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the limits LS02 and N04: after a rollback, records of two histories mix at their   */
/* own offsets and each reads OK; a whole image of the volume from before a reformat, under the  */
/* same key, mounts and reads as genuine.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRollbackMix(void)
{
    static uint8_t imgA[sizeof(_ssfFSRUTMem)];
    static uint8_t rec[SSF_FSR_UT_LEN(40u)];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    const size_t len = SSF_FSR_UT_LEN(40u);
    const uint32_t rs = SSF_FSR_RECORD_SIZE(SSF_FSR_UT_LEN(40u), SSF_FSR_ENC_CHECK_SIZE);
    size_t readLen;
    size_t i;
    uint32_t at = 0;
    uint16_t head = 0;
    uint8_t h;
    uint8_t j;

    /* Record 0, then two of 40 bytes in history A (fill 0x10, 0x20) and, from the same image */
    /* after a new Mount, in history B (0x11, 0x21)                                           */
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSFFSRUnmount(&vol);
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    for (h = 0; h < 2u; h++)
    {
        memcpy(_ssfFSRUTMem, _ssfFSRUTSnap, sizeof(_ssfFSRUTMem));
        SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
        head = vol.head;
        at = ((uint32_t)head * SSF_FSR_SECTOR_SIZE) + vol.headPos;
        for (j = 1; j <= 2u; j++)
        {
            memset(rec, (int)((0x10u * j) + h), len);
            SSF_ASSERT(SSFFSRAppend(&vol, rec, len, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
        }
        SSF_ASSERT(vol.head == head);
        SSFFSRUnmount(&vol);
        if (h == 0) memcpy(imgA, _ssfFSRUTMem, sizeof(imgA));
    }

    /* B's image with A's first record put back in its place: each reads OK, A's then B's */
    memcpy(&_ssfFSRUTMem[at], &imgA[at], rs);
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, rec, sizeof(rec), &readLen, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (readLen == len));
    for (j = 1; j <= 2u; j++)
    {
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, rec, sizeof(rec), &readLen, &outcome));
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (readLen == len));
        for (i = 0; i < len; i++) SSF_ASSERT(rec[i] == ((j == 1u) ? 0x10u : 0x21u));
    }
    SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, rec, sizeof(rec), &readLen, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
    SSFFSRUnmount(&vol);

    /* The volume formatted again and written; A's whole image put back mounts and reads */
    _SSFFSRUTFreshVolume(&vol);
    _SSFFSRUTAppendRec(&vol, len, true);
    SSFFSRUnmount(&vol);
    memcpy(_ssfFSRUTMem, imgA, sizeof(_ssfFSRUTMem));
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (j = 0; j <= 2u; j++)
    {
        SSF_ASSERT(SSFFSRReadRecord(&vol, &reader, rec, sizeof(rec), &readLen, &outcome));
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (readLen == len));
        if (j > 0) SSF_ASSERT(rec[0] == (uint8_t)(0x10u * j));
    }
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = NULL;
}

#define SSF_FSR_UT_SCAN_LEN ((SSF_FSR_MAX_RECORD < 300u) ? SSF_FSR_MAX_RECORD : 300u)
#define SSF_FSR_UT_SCAN_NEEDLES ((3u * SSF_FSR_UT_SCAN_LEN) + 512u)

/* A key whose 8-byte windows all have distinct bytes, so each can be searched for */
static const uint8_t _ssfFSRUTScanKey[SSF_FSR_KEY_SIZE] =
{
    0x3bu, 0xc4u, 0x17u, 0x82u, 0x5eu, 0xa9u, 0xf0u, 0x26u, 0x71u, 0xdbu, 0x08u, 0x9cu, 0x4fu,
    0xe5u, 0x33u, 0xbau, 0x60u, 0x1du, 0xc7u, 0x94u, 0x2au, 0x7fu, 0xe1u, 0x58u, 0xb3u, 0x0cu,
    0x86u, 0x49u, 0xd2u, 0x6du, 0x15u, 0xaeu
};
static uint64_t _ssfFSRUTNeedle[SSF_FSR_UT_SCAN_NEEDLES];
static size_t _ssfFSRUTNeedles;

/* --------------------------------------------------------------------------------------------- */
/* Fills buf[0..len) with the image-scan payload of seed; returns buf.                           */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t *_SSFFSRUTScanData(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0; i < len; i++) buf[i] = (uint8_t)((i * 13u) + (seed * 29u) + (i >> 8));
    return buf;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds each 8-byte window of buf[0..len) with at least 6 distinct bytes as a needle: windows    */
/* with fewer (erased flash, zero padding) could match by chance.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTAddNeedles(const uint8_t *buf, size_t len)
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
        SSF_ASSERT(_ssfFSRUTNeedles < SSF_FSR_UT_SCAN_NEEDLES);
        memcpy(&_ssfFSRUTNeedle[_ssfFSRUTNeedles], &buf[i], 8);
        _ssfFSRUTNeedles++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Orders needles for bsearch.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static int _SSFFSRUTCmpNeedle(const void *a, const void *b)
{
    uint64_t x;
    uint64_t y;

    memcpy(&x, a, sizeof(x));
    memcpy(&y, b, sizeof(y));
    return (x < y) ? -1 : ((x > y) ? 1 : 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that no 8-byte window of the flash image is a needle; erased windows are passed by.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTCheckNoNeedle(void)
{
    size_t i;
    uint64_t w;

    for (i = 0; (i + 8u) <= sizeof(_ssfFSRUTMem); i++)
    {
        memcpy(&w, &_ssfFSRUTMem[i], sizeof(w));
        if (w == 0xffffffffffffffffull) continue;
        SSF_ASSERT(bsearch(&w, _ssfFSRUTNeedle, _ssfFSRUTNeedles, sizeof(uint64_t),
                           _SSFFSRUTCmpNeedle) == NULL);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Restores the image-scan snapshot and mounts it with the same seed each time.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTScanRestore(SSFFSRVol_t *vol)
{
    _SSFFSRUTSimInit();
    memcpy(_ssfFSRUTMem, _ssfFSRUTSnap, sizeof(_ssfFSRUTMem));
    _ssfFSRUTSeedCount = 0;
    SSF_ASSERT(_SSFFSRUTMountKeyed(vol, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* The image-scan workload: two records, a service record, a read, a Reset into the next sector, */
/* one more record and the erase-ahead. Any call may fail.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTScanWork(SSFFSRVol_t *vol)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    size_t len;
    bool more = true;
    uint8_t n;

    (void)SSFFSRAppend(vol, _SSFFSRUTScanData(buf, SSF_FSR_UT_SCAN_LEN, 1), SSF_FSR_UT_SCAN_LEN,
                       NULL);
    (void)SSFFSRAppend(vol, _SSFFSRUTScanData(buf, SSF_FSR_UT_LEN(37u), 2),
                       SSF_FSR_UT_LEN(37u), NULL);
    (void)SSFFSRService(vol, 0, vol->endOffset, NULL);
    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    (void)SSFFSRReadRecord(vol, &reader, buf, sizeof(buf), &len, NULL);
    (void)SSFFSRReset(vol, NULL);
    (void)SSFFSRAppend(vol, _SSFFSRUTScanData(buf, SSF_FSR_UT_SCAN_LEN, 3), SSF_FSR_UT_SCAN_LEN,
                       NULL);
    for (n = 0; more && (n < 20u); n++) { if (SSFFSRTask(vol, &more, NULL) == false) break; }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that no payload, key, derived key, seed or nonce state reaches flash (LS01): the   */
/* image is scanned after the workload, after a cut at each of its ops (clean, torn, prefix) and */
/* after a failure at each (clean, late, silent).                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTImageScan(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    uint32_t k;
    uint32_t runs = 0;
    uint8_t kind;

    _ssfFSRUTKeyOpt = _ssfFSRUTScanKey;
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTScanKey,
                            SSF_FSR_KEY_SIZE, _ssfFSRUTSalt, NULL));
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    _SSFFSRUTScanRestore(&vol);

    /* Needles: the key, the derived keys, the seed, the nonce generator and every payload */
    _ssfFSRUTNeedles = 0;
    _SSFFSRUTAddNeedles(_ssfFSRUTScanKey, sizeof(_ssfFSRUTScanKey));
    _SSFFSRUTAddNeedles(vol.encKey, sizeof(vol.encKey));
    _SSFFSRUTAddNeedles(vol.macKey, sizeof(vol.macKey));
    _SSFFSRUTAddNeedles(vol.hdrKey, sizeof(vol.hdrKey));
    _SSFFSRUTAddNeedles(_ssfFSRUTSeed, sizeof(_ssfFSRUTSeed));
    _SSFFSRUTAddNeedles((const uint8_t *)&vol.prng, sizeof(vol.prng));
    _SSFFSRUTAddNeedles(_SSFFSRUTScanData(buf, SSF_FSR_UT_SCAN_LEN, 1), SSF_FSR_UT_SCAN_LEN);
    _SSFFSRUTAddNeedles(_SSFFSRUTScanData(buf, SSF_FSR_UT_LEN(37u), 2), SSF_FSR_UT_LEN(37u));
    _SSFFSRUTAddNeedles(_SSFFSRUTScanData(buf, SSF_FSR_UT_SCAN_LEN, 3), SSF_FSR_UT_SCAN_LEN);
    SSF_ASSERT((_ssfFSRUTNeedles + 16u) > (2u * SSF_FSR_UT_SCAN_LEN));
    qsort(_ssfFSRUTNeedle, _ssfFSRUTNeedles, sizeof(uint64_t), _SSFFSRUTCmpNeedle);
    SSFFSRUnmount(&vol);
    _SSFFSRUTCheckNoNeedle();

    /* The workload with no fault, then a cut at each op */
    for (kind = 0; kind < 4u; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < 100000ul);
            _SSFFSRUTScanRestore(&vol);
            if (kind > 0) SSFFSSimCutAt(&_ssfFSRUTSim, k, (SSFFSSimCut_t)((kind == 1u) ?
                                        SSF_FS_SIM_CUT_CLEAN : ((kind == 2u) ?
                                        SSF_FS_SIM_CUT_TORN : SSF_FS_SIM_CUT_PREFIX)));
            _SSFFSRUTScanWork(&vol);
            SSFFSRUnmount(&vol);
            _SSFFSRUTCheckNoNeedle();
            runs++;
            /* Was there no cut, or was it not reached? */
            if ((kind == 0) || _ssfFSRUTSim.isCutArmed) break;
            SSFFSSimPowerOn(&_ssfFSRUTSim);
        }
    }

    /* A failure at each op */
    for (kind = (uint8_t)SSF_FS_SIM_FAIL_CLEAN; kind <= (uint8_t)SSF_FS_SIM_FAIL_SILENT; kind++)
    {
        for (k = 0; ; k++)
        {
            SSF_ASSERT(k < 100000ul);
            _SSFFSRUTScanRestore(&vol);
            SSFFSSimFailKindAt(&_ssfFSRUTSim, k, (SSFFSSimFail_t)kind);
            _SSFFSRUTScanWork(&vol);
            SSFFSRUnmount(&vol);
            _SSFFSRUTCheckNoNeedle();
            runs++;
            if (_ssfFSRUTSim.isFailArmed) break;
        }
    }
    /* The sweeps reached past the workload's first records */
    SSF_ASSERT(runs > 30u);
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that metadata stays visible on an encrypted volume (N01): from the image alone,    */
/* without the key, the record headers give each record's type and length in turn, so lengths   */
/* and count show, and the next byte past the last is blank.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTMetaVisible(void)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    static const size_t lens[3] = { SSF_FSR_UT_LEN(60u), SSF_FSR_UT_LEN(17u),
                                    SSF_FSR_UT_LEN(200u) };
    SSFFSRVol_t vol;
    SSFFSRRecHdr_t rec;
    uint32_t at = 0;
    uint16_t i;
    uint16_t sectors = 0;
    uint8_t j;

    /* Do the three not fit one sector? */
    for (j = 0; j < 3u; j++) at += SSF_FSR_RECORD_SIZE(lens[j], SSF_FSR_ENC_CHECK_SIZE);
    if (at > (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)) return;

    _ssfFSRUTKeyOpt = _ssfFSRUTScanKey;
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTScanKey,
                            SSF_FSR_KEY_SIZE, _ssfFSRUTSalt, NULL));
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    _SSFFSRUTScanRestore(&vol);
    for (j = 0; j < 3u; j++)
    { SSF_ASSERT(SSFFSRAppend(&vol, _SSFFSRUTScanData(buf, lens[j], j), lens[j], NULL)); }
    SSFFSRUnmount(&vol);

    /* The only sector with records is found by its first record header */
    for (i = 0; i < SSF_FSR_UT_SECTORS; i++)
    {
        if (_SSFFSRRecHdrDecodeForTest(&_ssfFSRUTMem[((size_t)i * SSF_FSR_SECTOR_SIZE) +
                                                     SSF_FSR_RECORD_AREA],
                                       SSF_FSR_REC_HDR_SIZE, &rec) == false) continue;
        at = ((uint32_t)i * SSF_FSR_SECTOR_SIZE) + SSF_FSR_RECORD_AREA;
        sectors++;
    }
    SSF_ASSERT(sectors == 1u);

    /* Each header decodes without the key, in append order, to a data record of its length */
    for (j = 0; j < 3u; j++)
    {
        SSF_ASSERT(_SSFFSRRecHdrDecodeForTest(&_ssfFSRUTMem[at], SSF_FSR_REC_HDR_SIZE, &rec));
        SSF_ASSERT((rec.type == SSF_FSR_REC_TYPE_DATA) && (rec.length == lens[j]));
        at += SSF_FSR_RECORD_SIZE(rec.length, SSF_FSR_ENC_CHECK_SIZE);
    }
    SSF_ASSERT(_SSFFSRUTIsBlank(&_ssfFSRUTMem[at], SSF_FSR_REC_HDR_SIZE));
    _SSFFSRUTSimDeInit();
    _ssfFSRUTKeyOpt = NULL;
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
/* --------------------------------------------------------------------------------------------- */
/* Multi-thread test (stream_plan 18): a writer, two readers and a servicer on one volume.       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_UT_THREADS (4u)
#define SSF_FSR_UT_THREAD_ROUNDS (1500u)

typedef struct
{
    SSFFSRVol_t *vol;
    uint32_t rand;
    uint32_t records;                  /* Data records read (readers), Services (servicer) */
    uint8_t id;
    uint8_t buf[SSF_FSR_MAX_RECORD];
} SSFFSRUTThread_t;
static SSFFSRUTThread_t _ssfFSRUTThread[SSF_FSR_UT_THREADS];
static bool _ssfFSRUTWriterDone;
static SSF_MUTEX_DECLARATION(_ssfFSRUTDoneMutex);

/* --------------------------------------------------------------------------------------------- */
/* Sets, or returns, whether the writer is done; the flag is shared, so it is under a lock.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTWriterDone(bool isSet)
{
    bool isDone;

    SSF_MUTEX_ACQUIRE(_ssfFSRUTDoneMutex);
    if (isSet) _ssfFSRUTWriterDone = true;
    isDone = _ssfFSRUTWriterDone;
    SSF_MUTEX_RELEASE(_ssfFSRUTDoneMutex);
    return isDone;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the next value of the thread's own generator.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTThreadRand(SSFFSRUTThread_t *t)
{
    t->rand = (t->rand * 1103515245u) + 12345u;
    return t->rand >> 8;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills (or checks, returning false on a mismatch) a self-describing record: the first bytes    */
/* hold a seed and the rest is a pattern of seed and length (service records from other threads  */
/* move the end, so the writer cannot know its record's offset).                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRUTThreadPattern(uint8_t *buf, size_t len, uint32_t seed, bool isFill)
{
    uint8_t b;
    size_t i;

    if (isFill == false)
    {
        seed = 0;
        for (i = 0; (i < len) && (i < 4u); i++) seed |= (uint32_t)buf[i] << (8u * i);
    }
    for (i = 0; i < len; i++)
    {
        b = (i < 4u) ? (uint8_t)(seed >> (8u * i)) : _SSFFSRUTPattern(seed, len, i);
        if (isFill) buf[i] = b;
        else if (buf[i] != b) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writer: self-describing records of varied length, an occasional Reset.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTWriter(SSFFSRUTThread_t *t)
{
    uint32_t round;
    uint32_t r;
    size_t len;

    for (round = 0; round < SSF_FSR_UT_THREAD_ROUNDS; round++)
    {
        r = _SSFFSRUTThreadRand(t);
        if ((r % 200u) == 0) { SSF_ASSERT(SSFFSRReset(t->vol, NULL)); continue; }
        len = 1u + (r % SSF_FSR_MAX_RECORD);
        (void)_SSFFSRUTThreadPattern(t->buf, len, _SSFFSRUTThreadRand(t), true);
        SSF_ASSERT(SSFFSRAppend(t->vol, t->buf, len, NULL));
    }
    (void)_SSFFSRUTWriterDone(true);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads one record with reader; an OK record must be a whole self-describing record. Returns    */
/* the outcome.                                                                                  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRUTThreadRead(SSFFSRUTThread_t *t, SSFFSRReader_t *reader)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_MAX;
    size_t len;

    if (SSFFSRReadRecord(t->vol, reader, t->buf, sizeof(t->buf), &len, &outcome))
    {
        SSF_ASSERT(_SSFFSRUTThreadPattern(t->buf, len, 0, false));
        t->records++;
    }
    else SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) || (outcome == SSF_FSR_OUTCOME_LOST));
    return outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Reader: reads from the oldest record while the writer runs, now and then the newest one too   */
/* (FROM_LAST, fsr_from_last L06), then drains to the end.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTReaderThread(SSFFSRUTThread_t *t)
{
    SSFFSRReader_t reader;
    SSFFSRReader_t latest;

    SSFFSRReaderInit(t->vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    while (_SSFFSRUTWriterDone(false) == false)
    {
        (void)_SSFFSRUTThreadRead(t, &reader);
        if ((_SSFFSRUTThreadRand(t) % 16u) == 0)
        {
            SSFFSRReaderInit(t->vol, &latest, SSF_FSR_FROM_LAST, 0);
            (void)_SSFFSRUTThreadRead(t, &latest);
        }
    }
    while (_SSFFSRUTThreadRead(t, &reader) != SSF_FSR_OUTCOME_END) { }
}

/* --------------------------------------------------------------------------------------------- */
/* Servicer: reads a few records from consumer 0's cursor, then Services through its Tell; the   */
/* cursor never moves back (a Reset moves it to the end, beyond any earlier value).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTServicer(SSFFSRUTThread_t *t)
{
    SSFFSRReader_t reader;
    SSFFSRStat_t stat;
    uint64_t cursor;
    uint64_t tell;
    uint32_t n;

    /* At least once: a fast writer (small records, S39) can finish before this thread runs */
    do
    {
        SSFFSRReaderInit(t->vol, &reader, SSF_FSR_FROM_SERVICE, 0);
        for (n = (_SSFFSRUTThreadRand(t) % 4u) + 1u; n > 0; n--)
        { if (_SSFFSRUTThreadRead(t, &reader) == SSF_FSR_OUTCOME_END) break; }
        cursor = SSFFSRServiceTell(t->vol, 0);
        tell = SSFFSRTell(&reader);
        SSF_ASSERT(SSFFSRService(t->vol, 0, tell, NULL));
        SSF_ASSERT(SSFFSRServiceTell(t->vol, 0) >= SSF_MAX(cursor, tell));
        cursor = SSFFSRServiceTell(t->vol, 0);

        /* The cursor may fall below the start (dropped by the ring), never past the end */
        SSFFSRStat(t->vol, &stat);
        SSF_ASSERT(cursor <= stat.endOffset);
        t->records++;
    } while (_SSFFSRUTWriterDone(false) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Thread entry point: runs the role of the thread record passed in arg.                         */
/* --------------------------------------------------------------------------------------------- */
#ifdef _WIN32
static DWORD WINAPI _SSFFSRUTThreadMain(LPVOID arg)
#else /* _WIN32 */
static void *_SSFFSRUTThreadMain(void *arg)
#endif /* _WIN32 */
{
    SSFFSRUTThread_t *t = (SSFFSRUTThread_t *)arg;

    SSF_REQUIRE(t != NULL);

    if (t->id == 0) _SSFFSRUTWriter(t);
    else if (t->id < 3u) _SSFFSRUTReaderThread(t);
    else _SSFFSRUTServicer(t);
#ifdef _WIN32
    return 0;
#else /* _WIN32 */
    return NULL;
#endif /* _WIN32 */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests concurrent calls on one volume; RAM equals Mount after join and cursors survive.   */
/* The readers and the servicer run until the writer ends, so the work done, and the test's      */
/* program count, differ from run to run with the scheduler (standard T12).                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTThreads(void)
{
    SSFFSRVol_t vol;
    uint64_t cursor;
    uint8_t i;
#ifdef _WIN32
    HANDLE handle[SSF_FSR_UT_THREADS];
#else /* _WIN32 */
    pthread_t handle[SSF_FSR_UT_THREADS];
#endif /* _WIN32 */

    _SSFFSRUTFreshVolume(&vol);
    _ssfFSRUTWriterDone = false;
    SSF_MUTEX_INIT(_ssfFSRUTDoneMutex);
    for (i = 0; i < SSF_FSR_UT_THREADS; i++)
    {
        memset(&_ssfFSRUTThread[i], 0, sizeof(SSFFSRUTThread_t));
        _ssfFSRUTThread[i].vol = &vol;
        _ssfFSRUTThread[i].id = i;
        _ssfFSRUTThread[i].rand = 0x9e3779b9ul * (i + 1u);
#ifdef _WIN32
        handle[i] = CreateThread(NULL, 0, _SSFFSRUTThreadMain, &_ssfFSRUTThread[i], 0, NULL);
        SSF_ASSERT(handle[i] != NULL);
#else /* _WIN32 */
        SSF_ASSERT(pthread_create(&handle[i], NULL, _SSFFSRUTThreadMain,
                                  &_ssfFSRUTThread[i]) == 0);
#endif /* _WIN32 */
    }
    for (i = 0; i < SSF_FSR_UT_THREADS; i++)
    {
#ifdef _WIN32
        SSF_ASSERT(WaitForSingleObject(handle[i], INFINITE) == WAIT_OBJECT_0);
        CloseHandle(handle[i]);
#else /* _WIN32 */
        SSF_ASSERT(pthread_join(handle[i], NULL) == 0);
#endif /* _WIN32 */
    }
    SSF_MUTEX_DEINIT(_ssfFSRUTDoneMutex);

    /* Everyone did work; the ring wrapped; RAM equals Mount; the cursor survives a remount */
    SSF_ASSERT((_ssfFSRUTThread[1].records > 0) && (_ssfFSRUTThread[2].records > 0));
    SSF_ASSERT(_ssfFSRUTThread[3].records > 0);
    SSF_ASSERT(vol.headSequence > (2u * SSF_FSR_UT_SECTORS));
    _SSFFSRUTCheckSameAsMount(&vol);
    cursor = SSFFSRServiceTell(&vol, 0);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT(SSFFSRServiceTell(&vol, 0) == cursor);
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Multi-volume test: each thread formats, mounts and uses a volume of its own (FSR-8).          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_UT_OWN_ROUNDS (200u)

typedef struct
{
    SSFFSRVol_t vol;
    SSFFSSim_t sim;
    uint8_t id;
    uint8_t mem[SSF_FSR_MIN_SECTORS * SSF_FSR_SECTOR_SIZE];
} SSFFSRUTOwn_t;
static SSFFSRUTOwn_t _ssfFSRUTOwn[SSF_FSR_UT_THREADS];

/* --------------------------------------------------------------------------------------------- */
/* Thread entry point: remounts the volume in arg; each mount appends, and reads its own record. */
/* --------------------------------------------------------------------------------------------- */
#ifdef _WIN32
static DWORD WINAPI _SSFFSRUTOwnMain(LPVOID arg)
#else /* _WIN32 */
static void *_SSFFSRUTOwnMain(void *arg)
#endif /* _WIN32 */
{
    SSFFSRUTOwn_t *t = (SSFFSRUTOwn_t *)arg;
    SSFFSRReader_t reader;
    uint8_t rec[2];
    uint8_t got[2];
    uint32_t round;
    size_t len;

    SSF_REQUIRE(t != NULL);

    SSF_ASSERT(SSFFSRFormat(&t->sim, SSF_FSR_MIN_SECTORS, NULL, 0, NULL, NULL));
    for (round = 1u; round <= SSF_FSR_UT_OWN_ROUNDS; round++)
    {
        SSF_ASSERT(SSFFSRMount(&t->vol, &t->sim, SSF_FSR_MIN_SECTORS, NULL, 0, NULL, NULL));
        SSF_ASSERT(t->vol.mountId == round);
        SSFFSRReaderInit(&t->vol, &reader, SSF_FSR_FROM_END, 0);
        rec[0] = t->id;
        rec[1] = (uint8_t)round;
        SSF_ASSERT(SSFFSRAppend(&t->vol, rec, SSF_FSR_UT_LEN(sizeof(rec)), NULL));
        SSF_ASSERT(SSFFSRReadRecord(&t->vol, &reader, got, sizeof(got), &len, NULL));
        SSF_ASSERT((len == SSF_FSR_UT_LEN(sizeof(rec))) && (memcmp(got, rec, len) == 0));
        SSFFSRUnmount(&t->vol);
    }
#ifdef _WIN32
    return 0;
#else /* _WIN32 */
    return NULL;
#endif /* _WIN32 */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests overlapping Format, Mount, use and Unmount of different volumes.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTOwnVolumes(void)
{
    uint8_t i;
#ifdef _WIN32
    HANDLE handle[SSF_FSR_UT_THREADS];
#else /* _WIN32 */
    pthread_t handle[SSF_FSR_UT_THREADS];
#endif /* _WIN32 */

    for (i = 0; i < SSF_FSR_UT_THREADS; i++)
    {
        memset(&_ssfFSRUTOwn[i], 0, sizeof(SSFFSRUTOwn_t));
        _ssfFSRUTOwn[i].id = i;
        SSFFSSimInit(&_ssfFSRUTOwn[i].sim, _ssfFSRUTOwn[i].mem, sizeof(_ssfFSRUTOwn[i].mem),
                     SSF_FSR_MIN_SECTORS, SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, NULL);
    }
    for (i = 0; i < SSF_FSR_UT_THREADS; i++)
    {
#ifdef _WIN32
        handle[i] = CreateThread(NULL, 0, _SSFFSRUTOwnMain, &_ssfFSRUTOwn[i], 0, NULL);
        SSF_ASSERT(handle[i] != NULL);
#else /* _WIN32 */
        SSF_ASSERT(pthread_create(&handle[i], NULL, _SSFFSRUTOwnMain, &_ssfFSRUTOwn[i]) == 0);
#endif /* _WIN32 */
    }
    for (i = 0; i < SSF_FSR_UT_THREADS; i++)
    {
#ifdef _WIN32
        SSF_ASSERT(WaitForSingleObject(handle[i], INFINITE) == WAIT_OBJECT_0);
        CloseHandle(handle[i]);
#else /* _WIN32 */
        SSF_ASSERT(pthread_join(handle[i], NULL) == 0);
#endif /* _WIN32 */
        SSFFSSimDeInit(&_ssfFSRUTOwn[i].sim);
    }
}
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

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
    SSF_ASSERT_TEST(SSFFSRFormat(NULL, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS + 1u, NULL, 0, NULL, &outcome));
    SSFFSSimInit(&other, otherMem, sizeof(otherMem), SSF_FSR_UT_SECTORS, 2u * SSF_FSR_SECTOR_SIZE,
                 SSF_FSR_PROGRAM_UNIT, NULL);
    SSF_ASSERT_TEST(SSFFSRFormat(&other, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSFFSSimDeInit(&other);
    /* With an odd sector size 1 is the only unit */
#if (SSF_FSR_PROGRAM_UNIT > 1u) || ((SSF_FSR_SECTOR_SIZE % 2u) == 0)
    SSFFSSimInit(&other, otherMem, sizeof(otherMem), SSF_FSR_UT_SECTORS, SSF_FSR_SECTOR_SIZE,
                 (SSF_FSR_PROGRAM_UNIT == 1u) ? 2u : 1u, NULL);
    SSF_ASSERT_TEST(SSFFSRFormat(&other, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSFFSSimDeInit(&other);
#endif
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* A salt goes with a key and only with a key (S36) */
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, _ssfFSRUTSalt,
                                 &outcome));
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, SSF_FSR_KEY_SIZE,
                            _ssfFSRUTSalt, &outcome));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, 0, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_MIN_SECTORS - 1u, NULL, 0, NULL,
                                 &outcome));
#if SSF_FSR_SECTOR_SIZE > 65536ul
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, 65535u, NULL, 0, NULL, &outcome));
#endif /* SSF_FSR_SECTOR_SIZE */
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, SSF_FSR_KEY_SIZE,
                                 NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, 0,
                                 _ssfFSRUTSalt, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE - 1u, _ssfFSRUTSalt, &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                 SSF_FSR_KEY_SIZE, _ssfFSRUTSalt, &outcome));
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
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT_TEST(SSFFSRMount(NULL, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, 0, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_MIN_SECTORS - 1u, NULL, 0, NULL,
                                &outcome));
#if SSF_FSR_SECTOR_SIZE > 65536ul
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, 65535u, NULL, 0, NULL, &outcome));
#endif /* SSF_FSR_SECTOR_SIZE */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, SSF_FSR_KEY_SIZE,
                                NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey, 0,
                                _ssfFSRUTSeed, &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                SSF_FSR_KEY_SIZE, _ssfFSRUTSeed, &outcome));
#else
    /* A seed with a key only (audit R01) */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, _ssfFSRUTKey,
                                SSF_FSR_KEY_SIZE, NULL, &outcome));

#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, _ssfFSRUTSeed,
                                &outcome));

    SSF_ASSERT_TEST(SSFFSRUnmount(NULL));
    SSF_ASSERT_TEST(SSFFSRUnmount(&vol));

    /* The simulator instance must exist, match the geometry and hold the volume */
    SSF_ASSERT_TEST(SSFFSRMount(&vol, NULL, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS + 1u, NULL, 0, NULL,
                                &outcome));

    /* Mount with and without the optional outcome, then unmount; no double mount */
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_OK);
    SSF_ASSERT_TEST(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSFFSRUnmount(&vol);
    SSF_ASSERT_TEST(SSFFSRUnmount(&vol));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSFFSRUnmount(&vol);

    /* A volume of another sector count than the one formatted: MISMATCH */
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_MIN_SECTORS, NULL, 0, NULL, &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_MIN_SECTORS, NULL, 0, NULL, NULL) == false);
    _SSFFSRUTSimDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Logs a step of _SSFFSRUTNullRun(): its result, a value it gives, and a CRC of the flash, at   */
/* every step unless tiny records make the steps too many (C9-05).                               */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_UT_NULL_DATA SSF_FSR_UT_LEN(SSF_FSR_SECTOR_SIZE / 16u)
#define SSF_FSR_UT_NULL_COUNT \
    ((2u * (SSF_FSR_UT_SECTORS + 1u) * (size_t)SSF_FSR_SECTOR_SIZE) / \
     SSF_FSR_RECORD_SIZE((uint32_t)SSF_FSR_UT_NULL_DATA, SSF_FSR_REC_CRC_SIZE))
#define SSF_FSR_UT_NULL_STRIDE (3u * (1u + (SSF_FSR_UT_NULL_COUNT / 1024u)))
#define SSF_FSR_UT_NULL_LOG ((SSF_FSR_UT_NULL_COUNT * 6u) + 400u)
static void _SSFFSRUTNullStep(uint32_t *log, size_t *n, bool result, uint32_t value)
{
    SSF_ASSERT((*n + 3u) <= SSF_FSR_UT_NULL_LOG);
    log[(*n)++] = result ? 1u : 0u;
    log[(*n)++] = value;
    log[*n] = (((*n - 2u) % SSF_FSR_UT_NULL_STRIDE) == 0) ?
              SSFCRC32(_ssfFSRUTMem, (uint32_t)sizeof(_ssfFSRUTMem), 0) : 0;
    (*n)++;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs one fixed script on fresh flash, with every optional output given or, when isNull, NULL; */
/* logs each step. Returns the number of entries logged.                                         */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_UT_OPT(p) (isNull ? NULL : (p))
static size_t _SSFFSRUTNullRun(bool isNull, uint32_t *log)
{
    static const uint8_t simSeed[SSF_PRNG_ENTROPY_SIZE] = { 0x4eu, 0x55u };
    static uint8_t data[SSF_FSR_UT_NULL_DATA];
    static uint8_t buf[SSF_FSR_UT_NULL_DATA];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    const uint8_t *key = NULL;
    const uint8_t *salt = NULL;
    const uint8_t *seed = NULL;
    size_t keyLen = 0;
    size_t len;
    size_t n = 0;
    size_t i;
    bool more;

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    key = _ssfFSRUTKey;
    keyLen = sizeof(_ssfFSRUTKey);
    salt = _ssfFSRUTSalt;
    seed = simSeed;
#endif
    /* The same device both runs: same seed, blank memory, erases busy for a few polls */
    _SSFFSRUTSimDeInit();
    SSFFSSimInit(&_ssfFSRUTSim, _ssfFSRUTMem, sizeof(_ssfFSRUTMem), SSF_FSR_UT_SECTORS,
                 SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, NULL);
    SSFFSSimSetEraseBusy(&_ssfFSRUTSim, 2u);
    SSFFSSimSetSeed(&_ssfFSRUTSim, simSeed, sizeof(simSeed));
    _ssfFSRUTSimUp = true;

    _SSFFSRUTNullStep(log, &n, SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, key, keyLen, salt,
                      SSF_FSR_UT_OPT(&outcome)), 0);
    _SSFFSRUTNullStep(log, &n, SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, key, keyLen,
                      seed, SSF_FSR_UT_OPT(&outcome)), 0);
    /* Records over more than the volume, so sectors are retired and erased ahead; a Task after */
    /* each                                                                                     */
    for (i = 0; i < SSF_FSR_UT_NULL_COUNT; i++)
    {
        memset(data, (int)(uint8_t)i, sizeof(data));
        len = 1u + ((i * 37u) % sizeof(data));
        _SSFFSRUTNullStep(log, &n, SSFFSRAppend(&vol, data, len, SSF_FSR_UT_OPT(&outcome)),
                          (uint32_t)i);
        _SSFFSRUTNullStep(log, &n, SSFFSRTask(&vol, SSF_FSR_UT_OPT(&more),
                          SSF_FSR_UT_OPT(&outcome)), 0);
    }
    /* Reads to the end, a too-small buffer first; service through the third record */
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    _SSFFSRUTNullStep(log, &n, SSFFSRReadRecord(&vol, &reader, buf, 0, &len,
                      SSF_FSR_UT_OPT(&outcome)), 0);
    for (i = 0; i < 64u; i++)
    {
        bool isRead;

        len = 0;
        isRead = SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len,
                                  SSF_FSR_UT_OPT(&outcome));
        _SSFFSRUTNullStep(log, &n, isRead, (uint32_t)len);
        if (i == 2u)
        {
            _SSFFSRUTNullStep(log, &n, SSFFSRService(&vol, 0, SSFFSRTell(&reader),
                              SSF_FSR_UT_OPT(&outcome)), 0);
            _SSFFSRUTNullStep(log, &n, SSFFSRService(&vol, 0, SSFFSRTell(&reader),
                              SSF_FSR_UT_OPT(&outcome)), 0);
        }
        if (isRead == false) break;
    }
    /* Reset, twice (the second UNCHANGED); Tasks; a new Mount */
    _SSFFSRUTNullStep(log, &n, SSFFSRReset(&vol, SSF_FSR_UT_OPT(&outcome)), 0);
    _SSFFSRUTNullStep(log, &n, SSFFSRReset(&vol, SSF_FSR_UT_OPT(&outcome)), 0);
    for (i = 0; i < 8u; i++)
    {
        _SSFFSRUTNullStep(log, &n, SSFFSRTask(&vol, SSF_FSR_UT_OPT(&more),
                          SSF_FSR_UT_OPT(&outcome)), 0);
    }
    while (SSFFSSimIsBusy(&_ssfFSRUTSim)) { }
    SSFFSRUnmount(&vol);
    _SSFFSRUTNullStep(log, &n, SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, key, keyLen,
                      seed, SSF_FSR_UT_OPT(&outcome)),
                      SSFCRC32(_ssfFSRUTMem, (uint32_t)sizeof(_ssfFSRUTMem), 0));
    SSFFSRUnmount(&vol);
    _SSFFSRUTSimDeInit();
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that NULL for every optional output changes no result and no flash byte (C01).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTNullOutputs(void)
{
    static uint32_t given[SSF_FSR_UT_NULL_LOG];
    static uint32_t none[SSF_FSR_UT_NULL_LOG];
    size_t nGiven;
    size_t i;

    nGiven = _SSFFSRUTNullRun(false, given);
    SSF_ASSERT(_SSFFSRUTNullRun(true, none) == nGiven);
    for (i = 0; i < nGiven; i++) SSF_ASSERT(given[i] == none[i]);
    /* The script did its work: Format, Mount and the last Mount succeeded */
    SSF_ASSERT((given[0] == 1u) && (given[3] == 1u) && (given[nGiven - 3u] == 1u));
}

/* A call that must trap with outcome, preset to MAX, unchanged (C02) */
#define SSF_FSR_UT_TRAP(call) \
    do { SSF_ASSERT_TEST(call); SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MAX); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of the record, reader and service functions.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTRecordDBC(void)
{
    SSFFSRVol_t vol;
    SSFFSRVol_t other;
    SSFFSRVol_t unmounted;
    SSFFSRVol_t cleared;
    SSFFSRReader_t reader;
    SSFFSRReader_t stale;
    SSFFSRReader_t blank;
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    uint8_t buf[8];
    size_t len;
    uint32_t id;
    uint8_t c;
    bool isMore;

    memset(&unmounted, 0, sizeof(unmounted));
    memset(&vol, 0, sizeof(vol));
    memset(&other, 0, sizeof(other));
    memset(&blank, 0, sizeof(blank));
    _SSFFSRUTSimInit();
    SSF_ASSERT(SSFFSRFormat(&_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, NULL));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(SSFFSRMount(&other, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));

    /* Traps change no flash and no output (C02): the outcome is checked after each trap,      */
    /* the other outputs and the flash counters after all of them                               */
    outcome = SSF_FSR_OUTCOME_MAX;
    len = 0x5a5au;
    memset(buf, 0xa5, sizeof(buf));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &before);

    /* Volume must be mounted: NULL, zeroed, or a mounted volume's bytes with its mark cleared  */
    /* (its port ctx valid, so only the module's own check stops a write)                       */
    memcpy(&cleared, &vol, sizeof(cleared));
    cleared.magic = 0;
    SSF_FSR_UT_TRAP(SSFFSRAppend(&cleared, buf, 1, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReset(&cleared, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRService(&cleared, 0, 0, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRTask(&cleared, &isMore, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRAppend(NULL, buf, 1, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRAppend(&unmounted, buf, 1, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReset(NULL, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReset(&unmounted, &outcome));
    SSF_ASSERT_TEST(SSFFSRStat(NULL, &stat));
    SSF_ASSERT_TEST(SSFFSRStat(&unmounted, &stat));
    SSF_ASSERT_TEST(SSFFSRStat(&vol, NULL));
    SSF_ASSERT_TEST(SSFFSRReaderInit(NULL, &reader, SSF_FSR_FROM_OLDEST, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&unmounted, &reader, SSF_FSR_FROM_OLDEST, 0));
    SSF_FSR_UT_TRAP(SSFFSRService(NULL, 0, 0, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRService(&unmounted, 0, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRServiceTell(NULL, 0));
    SSF_ASSERT_TEST(SSFFSRServiceTell(&unmounted, 0));

    /* Append: data required, 1..SSF_FSR_MAX_RECORD bytes */
    SSF_FSR_UT_TRAP(SSFFSRAppend(&vol, NULL, 1, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRAppend(&vol, buf, 0, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRAppend(&vol, buf, SSF_FSR_MAX_RECORD + 1u, &outcome));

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
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_LAST, SSF_FSR_MAX_CONSUMERS);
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
    SSF_FSR_UT_TRAP(SSFFSRReadRecord(NULL, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReadRecord(&unmounted, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReadRecord(&vol, NULL, buf, sizeof(buf), &len, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReadRecord(&vol, &blank, buf, sizeof(buf), &len, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReadRecord(&other, &reader, buf, sizeof(buf), &len, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReadRecord(&vol, &reader, NULL, sizeof(buf), &len, &outcome));
    SSF_FSR_UT_TRAP(SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), NULL, &outcome));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &after);
    SSF_ASSERT((after.programs == before.programs) && (after.erases == before.erases));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_MAX) && (len == 0x5a5au));
    for (c = 0; c < sizeof(buf); c++) SSF_ASSERT(buf[c] == 0xa5u);

    /* A reader of an earlier mount of the same volume is rejected */
    stale = reader;
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, &stale, buf, sizeof(buf), &len, &outcome));

    /* Also with a failed Mount on the way: the volume keeps its mount count */
    SSFFSRReaderInit(&vol, &stale, SSF_FSR_FROM_OLDEST, 0);
    SSFFSRUnmount(&vol);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS - 1u, NULL, 0, NULL,
                           &outcome) == false);
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_MISMATCH);
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&vol, &stale, buf, sizeof(buf), &len, &outcome));

    /* The count is the volume's own: another volume's Mount leaves it alone (FSR-8) */
    SSFFSRUnmount(&vol);
    id = vol.mountId;
    SSFFSRUnmount(&other);
    SSF_ASSERT(SSFFSRMount(&other, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(vol.mountId == (id + 1u));

    /* It wraps past 0 */
    SSFFSRUnmount(&vol);
    vol.mountId = 0xfffffffful;
    SSF_ASSERT(SSFFSRMount(&vol, &_ssfFSRUTSim, SSF_FSR_UT_SECTORS, NULL, 0, NULL, &outcome));
    SSF_ASSERT(vol.mountId == 1u);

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
/* Pumps vol with SSFFSRTask until it reports no more work (SS-M09).                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTPump(SSFFSRVol_t *vol)
{
    uint32_t k;
    bool more = true;

    for (k = 0; more && (k < 1000u); k++) SSF_ASSERT(SSFFSRTask(vol, &more, NULL));
    SSF_ASSERT(more == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs SSFFSSimIsBusy on the unit test simulator until the erase in flight completes.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTDeviceIdle(void)
{
    uint32_t k;

    for (k = 0; SSFFSSimIsBusy(&_ssfFSRUTSim) && (k < 1000u); k++) { }
    SSF_ASSERT(SSFFSSimIsBusy(&_ssfFSRUTSim) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the head, then appends a maximum record that opens a sector; returns its erases.        */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRUTRollOver(SSFFSRVol_t *vol)
{
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    uint32_t seq;

    /* The open skips a sequence when Mount found a written sector after the head (S37) */
    _SSFFSRUTFillHead(vol, SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, _SSFFSRUTCheckSize()) - 1u);
    seq = vol->headSequence + (vol->isSkipNext ? 2u : 1u);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c0);
    _SSFFSRUTAppendRec(vol, SSF_FSR_MAX_RECORD, true);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c1);
    SSF_ASSERT(vol->headSequence == seq);
    return c1.erases - c0.erases;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the folded outcomes of a workload with busy erases, pumped or not (SS-M09).           */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRUTBusyWorkload(uint32_t busy, bool isPumped, SSFFSSimCounters_t *counters)
{
    static uint8_t buf[SSF_FSR_MAX_RECORD];
    SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    size_t len;
    uint32_t fold = 0;
    uint32_t n;
    uint32_t count;
    uint8_t op;
    bool isBounded;

    _SSFFSRUTFreshVolume(&vol);
    SSFFSSimSetEraseBusy(&_ssfFSRUTSim, busy);
    SSFFSSimResetCounters(&_ssfFSRUTSim);

    /* About six roll-overs of maximum records, a service and a read now and then, one Reset */
    count = (6u * SSF_FSR_SECTOR_SIZE) / SSF_FSR_MAX_RECORD;
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (n = 0; n < count; n++)
    {
        for (op = 0; op < 4u; op++)
        {
            /* An Append; a read and a service every third; the Reset once */
            if ((op == 1u) || (op == 2u)) { if ((n % 3u) != 2u) continue; }
            else if ((op == 3u) && (n != (count / 2u))) continue;

            /* Pumped: a call that finds the spare blank never waits and starts <= 1 erase */
            isBounded = isPumped && (vol.spareState == SSF_FSR_SPARE_BLANK);
            SSFFSSimGetCounters(&_ssfFSRUTSim, &c0);
            outcome = SSF_FSR_OUTCOME_MAX;
            len = 0;
            if (op == 0) outcome = _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
            else if (op == 1u)
            {
                (void)SSFFSRReadRecord(&vol, &reader, buf, sizeof(buf), &len, &outcome);
            }
            else if (op == 2u) (void)SSFFSRService(&vol, 0, SSFFSRTell(&reader), &outcome);
            else
            {
                (void)SSFFSRReset(&vol, &outcome);
                SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
            }
            fold = (fold * 31u) + (uint32_t)outcome + (uint32_t)len;
            SSFFSSimGetCounters(&_ssfFSRUTSim, &c1);
            if (isBounded)
            {
                SSF_ASSERT(c1.busyWaits == c0.busyWaits);
                SSF_ASSERT((c1.erases - c0.erases) <= 1u);
            }
            if (isPumped) _SSFFSRUTPump(&vol);
        }
    }
    _SSFFSRUTDeviceIdle();
    SSF_ASSERT(_SSFFSRUTWalk(&vol) > 0);
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);
    SSFFSSimGetCounters(&_ssfFSRUTSim, counters);
    return fold;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the background erase-ahead (SS-M09): busy 0 and 3 agree; pumped never waits.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTEraseBusy(void)
{
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c3;
    uint32_t fold0;
    uint32_t fold3;

    /* Not pumped: the same outcomes, flash and erases; opens finish the erase-ahead */
    fold0 = _SSFFSRUTBusyWorkload(0, false, &c0);
    memcpy(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap));
    fold3 = _SSFFSRUTBusyWorkload(3, false, &c3);
    SSF_ASSERT(fold0 == fold3);
    SSF_ASSERT(memcmp(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap)) == 0);
    SSF_ASSERT((c0.erases >= 6u) && (c0.erases == c3.erases) && (c0.programs == c3.programs));
    SSF_ASSERT((c0.busyWaits == 0) && (c0.busyPolls == 0) && (c3.busyPolls > 0));

    /* Pumped: the same again, and no call after the first erase-ahead waits for an erase */
    fold3 = _SSFFSRUTBusyWorkload(3, true, &c3);
    SSF_ASSERT(fold0 == fold3);
    SSF_ASSERT(memcmp(_ssfFSRUTSnap, _ssfFSRUTMem, sizeof(_ssfFSRUTSnap)) == 0);
    SSF_ASSERT((c0.erases == c3.erases) && (c3.busyPolls > 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSRTask (D117, D127 c), opens finishing the erase-ahead and finish failures.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTBackground(void)
{
    SSFFSRVol_t vol;
    SSFFSSimCounters_t c0;
    SSFFSSimCounters_t c1;
    SSFFSROutcome_t outcome;
    uint64_t end;
    uint16_t spare;
    uint8_t k;
    bool more;

    /* After Mount the spare is not known blank: the pump does nothing (D127 c) */
    _SSFFSRUTFreshVolume(&vol);
    SSFFSSimSetEraseBusy(&_ssfFSRUTSim, 100);
    SSFFSSimResetCounters(&_ssfFSRUTSim);
    outcome = SSF_FSR_OUTCOME_MAX;
    more = true;
    SSF_ASSERT(SSFFSRTask(&vol, &more, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_UNCHANGED) && (more == false));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c1);
    SSF_ASSERT((c1.reads == 0) && (c1.busyPolls == 0) && (c1.erases == 0));
    SSF_ASSERT(SSFFSRTask(&vol, NULL, NULL));

    /* The first roll-over erases the spare in the call, then starts the erase-ahead */
    SSF_ASSERT(_SSFFSRUTRollOver(&vol) == 2u);
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_ERASING);

    /* While it runs the pump only polls; the poll after it completes blank-checks the spare, */
    /* and one failed read of it there is read again, so the spare is still blank (LR14)      */
    spare = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSSimReadFaultAt(&_ssfFSRUTSim, (uint32_t)spare * SSF_FSR_SECTOR_SIZE, 0,
                        SSF_FS_SIM_READ_FAULT_FAIL);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c0);
    for (k = 0; k < 3u; k++)
    {
        outcome = SSF_FSR_OUTCOME_MAX;
        SSF_ASSERT(SSFFSRTask(&vol, &more, &outcome));
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && more);
    }
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c1);
    SSF_ASSERT((c1.reads == c0.reads) && (c1.programs == c0.programs) &&
               (c1.erases == c0.erases) && (c1.busyPolls == (c0.busyPolls + 3u)));
    _SSFFSRUTDeviceIdle();
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c0);
    SSF_ASSERT(SSFFSRTask(&vol, &more, &outcome));
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (more == false));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c1);
    SSF_ASSERT((c1.reads > c0.reads) && (c1.programs == c0.programs) &&
               (c1.busyWaits == c0.busyWaits) && (c1.readFaults == (c0.readFaults + 1u)));
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_BLANK);
    SSF_ASSERT(SSFFSRTask(&vol, &more, &outcome) && (outcome == SSF_FSR_OUTCOME_UNCHANGED));

    /* A pumped roll-over erases once (the next erase-ahead) */
    SSF_ASSERT(_SSFFSRUTRollOver(&vol) == 1u);
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_ERASING);

    /* An open that finds the erase-ahead unfinished finishes it, so it erases only once */
    SSF_ASSERT(_SSFFSRUTRollOver(&vol) == 1u);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) > 0);
    _SSFFSRUTDeviceIdle();
    _SSFFSRUTCheckSameAsMount(&vol);

    /* A finish that finds the spare not blank: DEVICE from the pump, the next open erases it */
    /* and the Append succeeds                                                                */
    spare = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)spare * SSF_FSR_SECTOR_SIZE) + 100u, 3);
    outcome = SSF_FSR_OUTCOME_MAX;
    SSF_ASSERT(SSFFSRTask(&vol, &more, &outcome) == false);
    SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) && (more == false));
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_NOT_BLANK);
    SSF_ASSERT(SSFFSRTask(&vol, &more, &outcome) && (outcome == SSF_FSR_OUTCOME_UNCHANGED));
    SSF_ASSERT(_SSFFSRUTRollOver(&vol) == 2u);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) > 0);

    /* ... and the same found by an open: it erases the spare again and goes on */
    _SSFFSRUTDeviceIdle();
    spare = (uint16_t)((vol.head + 1u) % SSF_FSR_UT_SECTORS);
    SSFFSSimFlipBit(&_ssfFSRUTSim, ((uint32_t)spare * SSF_FSR_SECTOR_SIZE) + 7u, 0);
    SSF_ASSERT(_SSFFSRUTRollOver(&vol) == 2u);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) > 0);

    /* Reset and a Service that opens a sector start the erase-ahead too, and return at once */
    _SSFFSRUTPump(&vol);
    _SSFFSRUTDeviceIdle();
    _SSFFSRUTPump(&vol);
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c0);
    SSF_ASSERT(SSFFSRReset(&vol, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c1);
    SSF_ASSERT((c1.erases == (c0.erases + 1u)) && (c1.busyWaits == c0.busyWaits));
    SSF_ASSERT(vol.spareState == SSF_FSR_SPARE_ERASING);
    _SSFFSRUTDeviceIdle();
    _SSFFSRUTPump(&vol);
    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, _SSFFSRUTCheckSize()) - 1u);
    end = vol.endOffset;
    _SSFFSRUTDeviceIdle();
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c0);
    SSF_ASSERT(SSFFSRService(&vol, 0, end, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSFFSSimGetCounters(&_ssfFSRUTSim, &c1);
    SSF_ASSERT((c1.erases == (c0.erases + 1u)) && (c1.busyWaits == c0.busyWaits));
    SSF_ASSERT((vol.spareState == SSF_FSR_SPARE_ERASING) && (SSFFSRServiceTell(&vol, 0) == end));

    /* Unmount with the erase running: Mount does not trust the spare; the next open erases it */
    SSFFSRUnmount(&vol);
    memset(&vol, 0, sizeof(vol));
    SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
    SSF_ASSERT((vol.spareState == SSF_FSR_SPARE_NOT_BLANK) && (SSFFSRServiceTell(&vol, 0) == end));
    SSF_ASSERT(_SSFFSRUTRollOver(&vol) == 2u);
    SSF_ASSERT(_SSFFSRUTWalk(&vol) > 0);
    _SSFFSRUTDeviceIdle();
    _SSFFSRUTCheckSameAsMount(&vol);
    SSFFSRUnmount(&vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a power cut before each call of a workload with a background erase-ahead.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTBackgroundCuts(void)
{
    SSFFSRVol_t vol;
    SSFFSSimCut_t kind;
    uint64_t end;
    uint32_t inFlight = 0;
    uint32_t cut;
    uint32_t op;

    for (kind = SSF_FS_SIM_CUT_CLEAN; kind < SSF_FS_SIM_CUT_MAX; kind++)
    {
        for (cut = 0; cut <= 15u; cut++)
        {
            _SSFFSRUTFreshVolume(&vol);
            SSFFSSimSetEraseBusy(&_ssfFSRUTSim, 2);

            /* Calls: fill the head, a roll-over Append, one pump call; five times */
            end = vol.endOffset;
            for (op = 0; op < cut; op++)
            {
                if ((op % 3u) == 0)
                {
                    _SSFFSRUTFillHead(&vol, SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD,
                                                                _SSFFSRUTCheckSize()) - 1u);
                }
                else if ((op % 3u) == 1u) _SSFFSRUTAppendRec(&vol, SSF_FSR_MAX_RECORD, true);
                else (void)SSFFSRTask(&vol, NULL, NULL);
                end = vol.endOffset;
            }
            if (_ssfFSRUTSim.isErasing) inFlight++;
            SSFFSSimCutNow(&_ssfFSRUTSim, kind);
            SSFFSRUnmount(&vol);
            SSFFSSimPowerOn(&_ssfFSRUTSim);
            SSFFSSimSetEraseBusy(&_ssfFSRUTSim, 0);

            /* Every completed Append holds (R01); the volume rolls over again */
            memset(&vol, 0, sizeof(vol));
            SSF_ASSERT(_SSFFSRUTMountKeyed(&vol, NULL));
            SSF_ASSERT(vol.endOffset == end);
            (void)_SSFFSRUTWalk(&vol);
            (void)_SSFFSRUTRollOver(&vol);
            (void)_SSFFSRUTWalk(&vol);
            _SSFFSRUTCheckSameAsMount(&vol);
            SSFFSRUnmount(&vol);
        }
    }
    SSF_ASSERT(inFlight >= 6u);
}


/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnitTest(void)
{
    uint16_t i;
    uint16_t olds;

    _SSFFSRUTHeaderCodec();
    _SSFFSRUTRecHdrCodec();
    _SSFFSRUTFormat();
    _SSFFSRUTFormatCut();
    _SSFFSRUTFormatRestart();
    _SSFFSRUTMount();
    _SSFFSRUTMountTorn();
    _SSFFSRUTMountLongHeader();
    _SSFFSRUTLongerRecord();
    _SSFFSRUTMountService();
    _SSFFSRUTMountServiceRead();
    _SSFFSRUTMountOffsets();
    _SSFFSRUTTornGap();
    _SSFFSRUTOpenLanded();
    _SSFFSRUTBadSector();
    _SSFFSRUTBadProgram();
    _SSFFSRUTBadRemains();
    _SSFFSRUTRefusedTwice();
#if SSF_FSR_SECTOR_SIZE <= 4096u
    _SSFFSRUTWeakInSpan(false);
    _SSFFSRUTWeakInSpan(true);
    _SSFFSRUTNewerOutage();
#endif /* SSF_FSR_SECTOR_SIZE */
    _SSFFSRUTSpareEnd();
    _SSFFSRUTSpareErased();
    _SSFFSRUTLandedAhead();
    _SSFFSRUTWeakLimits();
    _SSFFSRUTSilentErase();
    _SSFFSRUTOpenBounds();
    _SSFFSRUTHeaderReadFail();
    _SSFFSRUTAppend();
    _SSFFSRUTAppendFail();
    _SSFFSRUTFailGoesOn();
    _SSFFSRUTAppendReadAgain();
    _SSFFSRUTReset();
    _SSFFSRUTResetFailedAppend();
    _SSFFSRUTReadBadPlaces();
    _SSFFSRUTReadPassed();
    _SSFFSRUTReadOverlap();
    _SSFFSRUTReadModel();
    _ssfFSRUTBusy = 2u;
    _SSFFSRUTReadModel();   /* With erases busy, pump calls and idle devices (FS-V05) */
    _ssfFSRUTBusy = 0;
    _SSFFSRUTReadEdges();
    _SSFFSRUTFromLast();
    _SSFFSRUTFromLastWalk();
    _SSFFSRUTErasedRest();
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    _SSFFSRUTForgedCursor();
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _SSFFSRUTService();
    _SSFFSRUTServiceCrafted();
    _SSFFSRUTCraftedCursor();
    _SSFFSRUTOpenWindow();
    _SSFFSRUTReadDevice();
    _SSFFSRUTMountReadFail();
    _SSFFSRUTTornOnce();
    _SSFFSRUTTornGoesOn();
    _SSFFSRUTMountHeadMisread();
    _SSFFSRUTMountMisread();
    _SSFFSRUTMountTearMisread();
    _SSFFSRUTMountCutMisread();
    _SSFFSRUTCutLimits();
    _SSFFSRUTMountHeaderMisread();
    (void)_SSFFSRUTMountPastBad(1u, false, SSF_FSR_UT_PAST_BIT, 0);
    (void)_SSFFSRUTMountPastBad(2u, false, SSF_FSR_UT_PAST_BIT, 0);
    (void)_SSFFSRUTMountPastBad(1u, true, SSF_FSR_UT_PAST_BIT, 0);
    (void)_SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_BIT, 0);
    (void)_SSFFSRUTMountPastBad(2u, false, SSF_FSR_UT_PAST_BLANK, 0);
    (void)_SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_BLANK, 0);
    (void)_SSFFSRUTMountPastBad(1u, false, SSF_FSR_UT_PAST_UNREAD, 0);
    (void)_SSFFSRUTMountPastBad(1u, true, SSF_FSR_UT_PAST_UNREAD, 0);
    for (i = 0; i < 200u; i++) (void)_SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_FLAPS, 0);
    (void)_SSFFSRUTMountPastBad(1u, true, SSF_FSR_UT_PAST_FORMAT, 0);
    (void)_SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_FORMAT, 0);
    for (i = 0; _SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_APPEND_FAIL, i); i++) { }
    SSF_ASSERT(i >= 3u);
    for (i = 0; _SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_FORMAT_FAIL, i); i++) { }
    SSF_ASSERT(i >= 4u);
    for (i = 0; _SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_FORMAT_CUT, i); i++) { }
    SSF_ASSERT(i >= 4u);
    for (i = 1; _SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_FORMAT_BOTH, i); i++) { }
    SSF_ASSERT(i >= 5u);
    for (i = 0; _SSFFSRUTMountPastBad(2u, true, SSF_FSR_UT_PAST_FORMAT_UNREAD, i); i++) { }
    SSF_ASSERT(i >= 4u);
    olds = 0;
    for (i = 0; i < 200u; i++) { if (_SSFFSRUTMountFirstTurns()) olds++; }
    SSF_ASSERT((olds > 0u) && (olds < 200u));
    _SSFFSRUTOldSeemsNewer();
    _SSFFSRUTMountBadSeemsNewer(2u);
    _SSFFSRUTMountBadSeemsNewer(3u);
    _SSFFSRUTFormatReadsStop();
    _SSFFSRUTHeaderNeverReads();
    _SSFFSRUTReadQuery();
    _SSFFSRUTNoAnswer();
    _SSFFSRUTOutage();
    _SSFFSRUTFlickerOutage();
    _SSFFSRUTFailWipes();
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    _SSFFSRUTThreads();
    _SSFFSRUTOwnVolumes();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    _SSFFSRUTDecayHead();
    _SSFFSRUTDecayOnly();
    _SSFFSRUTEraseBusy();
    _SSFFSRUTBackground();
    _SSFFSRUTBackgroundCuts();
    _SSFFSRUTPowerCutsBusy();
    _SSFFSRUTEndurance();
    _ssfFSRUTDecayCases = 0;
    for (_ssfFSRUTBusy = 0; _ssfFSRUTBusy <= 2u; _ssfFSRUTBusy += 2u)
    {
        /* Then built with erases busy and pumped (FS-V05, D131 c): the same image */
        _SSFFSRUTDecay(500u, true);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        _ssfFSRUTKeyOpt = _ssfFSRUTKey;
        _SSFFSRUTDecay(200u, false);   /* Seeded only: every case decrypts the whole window */
        _ssfFSRUTKeyOpt = NULL;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    }
    _ssfFSRUTBusy = 0;
    SSF_ASSERT(_ssfFSRUTDecayCases >= 14000u);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    _SSFFSRUTEncrypt();
    _SSFFSRUTEncryptTamper();
    _SSFFSRUTFormatCutTag();
    _SSFFSRUTFakeService();
    _SSFFSRUTForgedHeader();
    _SSFFSRUTReformatOtherKey();
    _SSFFSRUTEncryptNonce();
    _SSFFSRUTRollbackNonce();
    _SSFFSRUTRollbackHead();
    _SSFFSRUTRollbackMix();
    _SSFFSRUTReplay();
    _SSFFSRUTImageScan();
    _SSFFSRUTMetaVisible();

    /* The reader model and the threaded test again on an encrypted volume */
    _ssfFSRUTKeyOpt = _ssfFSRUTKey;
    _SSFFSRUTReadModel();
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    _SSFFSRUTThreads();
    _SSFFSRUTOwnVolumes();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    _ssfFSRUTKeyOpt = NULL;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
#if SSF_FSR_MAX_RECORD >= 100u
    _SSFFSRUTNoWipe();
#endif
    _SSFFSRUTFormatDBC();
    _SSFFSRUTMountDBC();
    _SSFFSRUTRecordDBC();
    _SSFFSRUTNullOutputs();
}
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
