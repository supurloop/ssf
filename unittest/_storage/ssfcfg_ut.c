 /* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfcfg_ut.c                                                                                   */
/* Provides unit test for configuration data storage interface.                                  */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2022 Supurloop Software LLC                                                         */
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
#include <stdio.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfcfg.h"
#include "ssfcrc32.h"

#if SSF_CFG_ENABLE_STORAGE_RAM == 1
extern uint8_t _ssfCfgStorageRAM[SSF_CFG_MAX_SECTORS][SSF_CFG_MAX_STORAGE_SIZE];
#endif

#if SSF_CFG_MAX_SECTORS < 2
#error ssfcfg_ut.c requires at least 2 sectors.
#endif

#if SSF_CFG_ENABLE_STORAGE_RAM == 1
/* Data longer than one chunk of Write's check, which differs after the first chunk only */
#define SSF_CFG_UT_LONG (SSF_CFG_WRITE_CHECK_CHUNK_SIZE + 8u)
#define SSF_CFG_UT_HEADER_SIZE (16u)

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that new data is stored when its CRC-32 is that of the stored data (CFG-1).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTSameCRC(void)
{
    /* The CRC-32 polynomial: changing these bits of any data leaves its CRC as it was */
    static const uint8_t poly[] = { 0x41u, 0x06u, 0x71u, 0xdbu, 0x01u };
    uint8_t old[SSF_CFG_UT_LONG];
    uint8_t data[SSF_CFG_UT_LONG];
    uint8_t in[SSF_CFG_UT_LONG];
    uint16_t lens[2];
    uint16_t len;
    uint16_t inLen;
    uint8_t i;
    uint8_t j;

    lens[0] = sizeof(poly);
    lens[1] = SSF_CFG_UT_LONG;
    for (i = 0; i < 2u; i++)
    {
        len = lens[i];
        memset(old, 0x31, sizeof(old));
        SSF_ASSERT(SSFCfgWrite(old, len, 0, 7));
        SSF_ASSERT(SSFCfgWrite(old, len, 0, 7) == false);

        memcpy(data, old, sizeof(data));
        for (j = 0; j < sizeof(poly); j++) data[len - sizeof(poly) + j] ^= poly[j];
        SSF_ASSERT(SSFCRC32(data, len, SSF_CRC32_INITIAL) ==
                   SSFCRC32(old, len, SSF_CRC32_INITIAL));

        SSF_ASSERT(SSFCfgWrite(data, len, 0, 7));
        memset(in, 0, sizeof(in));
        SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == 7);
        SSF_ASSERT((inLen == len) && (memcmp(in, data, len) == 0));
        SSF_ASSERT(SSFCfgWrite(data, len, 0, 7) == false);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a read rejects a block with any one bit of its header, CRC or data flipped    */
/* (CFG-3), and that writing the same data repairs it (CFG-2).                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlippedBit(void)
{
    uint8_t data[4];
    uint8_t in[64];
    uint16_t inLen;
    uint16_t bit;

    memset(data, 0x5a, sizeof(data));
    SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 1));
    SSF_ASSERT(memcmp(&_ssfCfgStorageRAM[0][SSF_CFG_UT_HEADER_SIZE], data, sizeof(data)) == 0);
    for (bit = 0; bit < ((SSF_CFG_UT_HEADER_SIZE + sizeof(data)) * 8u); bit++)
    {
        SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 1) == false);
        _ssfCfgStorageRAM[0][bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
        SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == SSF_CFG_DATA_VERSION_INVALID);

        SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 1));
        SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == 1);
        SSF_ASSERT((inLen == sizeof(data)) && (memcmp(in, data, sizeof(data)) == 0));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that one wrong read of the header or of the data does not make a good block read   */
/* as not found (A2-01), and that a blank or damaged block still does.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTReadAgain(void)
{
    uint8_t data[40];
    uint8_t in[64];
    uint16_t inLen;
    uint8_t n;
    uint8_t i;

    for (i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i + 3u);
    (void)SSFCfgWrite(data, sizeof(data), 0, 9);
    for (n = 1; n <= 2u; n++)
    {
        /* Read n of the call is wrong once: 1 the header, 2 the data */
        memset(in, 0, sizeof(in));
        inLen = 0;
        _ssfCfgReadFaultForTest = n;
        SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == 9);
        SSF_ASSERT(_ssfCfgReadFaultForTest == 0);
        SSF_ASSERT((inLen == sizeof(data)) && (memcmp(in, data, sizeof(data)) == 0));
    }

    /* Damage on the storage reads the same twice: not found */
    _ssfCfgStorageRAM[0][SSF_CFG_UT_HEADER_SIZE] ^= 0x01u;
    SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == SSF_CFG_DATA_VERSION_INVALID);
    memset(_ssfCfgStorageRAM[0], 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == SSF_CFG_DATA_VERSION_INVALID);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that one wrong read of the header or of the data in an unchanged SSFCfgWrite()     */
/* does not erase and rewrite the block (A2-04), and that changed data still is written.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTUnchangedReadAgain(void)
{
    uint8_t data[40];
    uint8_t n;
    uint8_t i;

    for (i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i + 5u);
    (void)SSFCfgWrite(data, sizeof(data), 0, 9);
    for (n = 1; n <= 3u; n++)
    {
        /* Read n of the call is wrong once: 1 the header, 2 and 3 a data chunk */
        _ssfCfgReadFaultForTest = n;
        SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 9) == false);
        SSF_ASSERT(_ssfCfgReadFaultForTest == 0);
    }
    data[39] ^= 0x10u;
    SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 9));
    SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 9) == false);
    SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 10));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that SSFCfgRewrite() erases and programs a block that already holds the same data  */
/* (A2-02), which SSFCfgWrite() leaves as it is, and that it stores new data.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTRewrite(void)
{
    uint8_t data[40];
    uint8_t in[64];
    uint16_t inLen;
    uint8_t i;

    for (i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i + 7u);
    (void)SSFCfgWrite(data, sizeof(data), 0, 4);
    /* A mark past the block shows an erase of the sector */
    _ssfCfgStorageRAM[0][SSF_CFG_MAX_STORAGE_SIZE - 1u] = 0x00u;
    SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 4) == false);
    SSF_ASSERT(_ssfCfgStorageRAM[0][SSF_CFG_MAX_STORAGE_SIZE - 1u] == 0x00u);
    SSFCfgRewrite(data, sizeof(data), 0, 4);
    SSF_ASSERT(_ssfCfgStorageRAM[0][SSF_CFG_MAX_STORAGE_SIZE - 1u] == 0xffu);
    SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == 4);
    SSF_ASSERT((inLen == sizeof(data)) && (memcmp(in, data, sizeof(data)) == 0));
    SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 4) == false);

    /* New data and version */
    data[0] ^= 0xffu;
    SSFCfgRewrite(data, sizeof(data) - 1u, 0, 5);
    SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == 5);
    SSF_ASSERT((inLen == (sizeof(data) - 1u)) && (memcmp(in, data, inLen) == 0));
    SSF_ASSERT_TEST(SSFCfgRewrite(NULL, 1, 0, 0));
    SSF_ASSERT_TEST(SSFCfgRewrite(data, 1, SSF_CFG_MAX_SECTORS, 0));
    SSF_ASSERT_TEST(SSFCfgRewrite(data, 1, 0, -1));
}
#endif /* SSF_CFG_ENABLE_STORAGE_RAM */

/* --------------------------------------------------------------------------------------------- */
/* Units tests the for configuration data storage interface.                                     */
/* --------------------------------------------------------------------------------------------- */
void SSFCfgUnitTest(void)
{
    uint8_t data1[32];
    uint8_t data2[32];
    uint16_t data1Len;
    uint16_t data2Len;

    /* Check SSFCfgWrite requirements */
    SSF_ASSERT_TEST(SSFCfgWrite(NULL, 1, 0, 0));
    SSF_ASSERT_TEST(SSFCfgWrite(data1, 65535, 0, 0));
    SSF_ASSERT_TEST(SSFCfgWrite(data1, 1, 0, SSF_CFG_DATA_VERSION_INVALID));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT_TEST(SSFCfgWrite(data1, 1, 0, 0));
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

    /* Check SSFCfgRead requirements */
    SSF_ASSERT_TEST(SSFCfgRead(NULL, &data1Len, sizeof(data1), 0));
    SSF_ASSERT_TEST(SSFCfgRead(data1, NULL, sizeof(data1), 0));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT_TEST(SSFCfgRead(data1, &data1Len, sizeof(data1), 0));
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

    /* dataId must be below SSF_CFG_MAX_SECTORS whatever the storage */
    SSF_ASSERT_TEST(SSFCfgWrite(data1, 1, SSF_CFG_MAX_SECTORS, 0));
    SSF_ASSERT_TEST(SSFCfgRead(data1, &data1Len, sizeof(data1), SSF_CFG_MAX_SECTORS));

#if SSF_CFG_ENABLE_STORAGE_RAM == 0
    /* RAM storage off: the shipped port macros model blank storage, so a read finds no data */
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSFCfgInit();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    memset(data2, 0, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), SSF_CFG_MAX_SECTORS - 1) ==
               SSF_CFG_DATA_VERSION_INVALID);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSFCfgDeInit();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
#else
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT_TEST(SSFCfgDeInit());
    SSFCfgInit();
    SSF_ASSERT_TEST(SSFCfgInit());
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

    /* Check basic write then read cases */
    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 0) == false);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1) - 5, 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == sizeof(data1) - 5);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1) - 5, 0, 0) == false);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, 0, 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == 0);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, 0, 0, 0) == false);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 0) == false);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 1));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 1);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 1) == false);

    /* Zero both bytes of header dataLen so the corruption is the same on either byte order */
    _ssfCfgStorageRAM[0][0] = 0;
    _ssfCfgStorageRAM[0][1] = 0;
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == SSF_CFG_DATA_VERSION_INVALID);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 1));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 1);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 1) == false);

    memset(data1, 0x11, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 1, 2));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 1) == 2);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 1, 2) == false);

    memset(data1, 0x01, sizeof(data1));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 1);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 1) == false);
    memset(data1, 0x11, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 1, 2) == false);

    /* Read with dataSize too small for stored data */
    memset(data1, 0xAA, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 3));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data1) - 1, 0) == SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, 1, 0) == SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data1), 0) == 3);
    SSF_ASSERT(data2Len == sizeof(data1));

    /* Read from pristine/erased sector (never written, all 0xFF) */
    memset(_ssfCfgStorageRAM[1], 0xFF, SSF_CFG_MAX_STORAGE_SIZE);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 1) == SSF_CFG_DATA_VERSION_INVALID);
    /* All zeros is also invalid (magic won't match) */
    memset(_ssfCfgStorageRAM[1], 0x00, SSF_CFG_MAX_STORAGE_SIZE);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 1) == SSF_CFG_DATA_VERSION_INVALID);

    /* Write different data to same sector overwrites previous */
    memset(data1, 0xBB, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 4));
    memset(data1, 0xCC, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 4));
    memset(data2, 0, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 4);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(data2[0] == 0xCC);

    /* Write same data but different version succeeds (returns true) */
    memset(data1, 0xDD, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 5));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 5) == false);
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 6));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 6);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);

    /* Write different data same id/version succeeds (data changed, CRC differs) */
    memset(data1, 0xEE, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, sizeof(data1), 0, 6));
    memset(data2, 0, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 6);
    SSF_ASSERT(data2Len == sizeof(data1));
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(data2[0] == 0xEE);

    _SSFCfgUTSameCRC();
    _SSFCfgUTFlippedBit();
    _SSFCfgUTReadAgain();
    _SSFCfgUTUnchangedReadAgain();
    _SSFCfgUTRewrite();

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT_TEST(SSFCfgInit());
    SSFCfgDeInit();
    SSF_ASSERT_TEST(SSFCfgDeInit());
    SSFCfgInit();
    SSFCfgDeInit();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
#endif /* SSF_CFG_ENABLE_STORAGE_RAM */
}
