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
#include "ssffs.h"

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

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSFormat().                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUTFormatDBC(void)
{
    SSFFSOutcome_t outcome;

    SSF_ASSERT_TEST(SSFFSFormat(&_ssfFSUTCtx, 0, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_ssfFSUTCtx, SSF_FS_MIN_SECTORS - 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_ssfFSUTCtx, SSF_FS_MAX_SECTORS + 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_ssfFSUTCtx, SSF_FS_UT_SECTORS, NULL, SSF_FS_KEY_SIZE, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_ssfFSUTCtx, SSF_FS_UT_SECTORS, _ssfFSUTKey, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_ssfFSUTCtx, SSF_FS_UT_SECTORS, _ssfFSUTKey,
                                SSF_FS_KEY_SIZE - 1u, &outcome));
#if SSF_FS_ENABLE_ENCRYPTION == 0
    SSF_ASSERT_TEST(SSFFSFormat(&_ssfFSUTCtx, SSF_FS_UT_SECTORS, _ssfFSUTKey, SSF_FS_KEY_SIZE,
                                &outcome));
#endif /* SSF_FS_ENABLE_ENCRYPTION */
}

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
    _SSFFSUTFormatDBC();
    _SSFFSUTMountDBC();
    _SSFFSUTFileDBC();
}
#endif /* SSF_CONFIG_FS_UNIT_TEST */
