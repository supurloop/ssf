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

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSRFormat().                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRUTFormatDBC(void)
{
    SSFFSROutcome_t outcome;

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
    _SSFFSRUTFormatDBC();
    _SSFFSRUTMountDBC();
    _SSFFSRUTRecordDBC();
}
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
