/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs.c                                                                                       */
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
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssffs.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_INIT_MAGIC (0x53534653ul)   /* 'SSFS' */

#if SSF_FS_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#define SSF_FS_PORT_READ(ctx, offset, buf, len) SSFFSSimRead(ctx, offset, buf, len)
#define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) SSFFSSimProgram(ctx, offset, data, len)
#define SSF_FS_PORT_ERASE(ctx, offset) SSFFSSimErase(ctx, offset)
#else
#if !defined(SSF_FS_PORT_READ) || !defined(SSF_FS_PORT_PROGRAM) || !defined(SSF_FS_PORT_ERASE)
#error SSF_FS_ENABLE_STORAGE_SIM is 0: define SSF_FS_PORT_READ, _PROGRAM and _ERASE.
#endif
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if nameStr is 1..SSF_FS_NAME_MAX_LEN characters from A-Z a-z 0-9 . _ -.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsNameValid(const char *nameStr)
{
    size_t i;
    char c;

    if (nameStr == NULL) return false;
    for (i = 0; i <= SSF_FS_NAME_MAX_LEN; i++)
    {
        c = nameStr[i];
        if (c == 0) return (i > 0);
        if (((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) ||
            ((c >= '0') && (c <= '9')) || (c == '.') || (c == '_') || (c == '-')) continue;
        return false;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key arguments are consistent with each other and the build.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsKeyValid(const uint8_t *keyOpt, size_t keyLen)
{
    /* Is a key given? */
    if (keyOpt == NULL)
    {
        /* No, length must be 0 */
        return (keyLen == 0);
    }
    else
    {
        /* Yes, encryption must be compiled in and the key must be full size */
#if SSF_FS_ENABLE_ENCRYPTION == 1
        return (keyLen == SSF_FS_KEY_SIZE);
#else
        return false;
#endif /* SSF_FS_ENABLE_ENCRYPTION */
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *outcomeOpt to outcome when outcomeOpt is not NULL.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSetOutcome(SSFFSOutcome_t *outcomeOpt, SSFFSOutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FS_OUTCOME_MIN) && (outcome < SSF_FS_OUTCOME_MAX));

    if (outcomeOpt != NULL) *outcomeOpt = outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was formatted, else false with the reason in *outcomeOpt.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));

    SSF_UNUSED_PTR(ctxOpt);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOpt.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FS_INIT_MAGIC);
    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));

    memset(vol, 0, sizeof(SSFFSVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    vol->magic = SSF_FS_INIT_MAGIC;
    _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume; it may then be mounted again.                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnmount(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    memset(vol, 0, sizeof(SSFFSVol_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Fills stat with the volume's space, file count and wear figures.                              */
/* --------------------------------------------------------------------------------------------- */
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *stat)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(stat != NULL);

    SSF_ERROR();
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the whole file was copied to buf, else false with the reason in *outcomeOpt.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *buf, size_t bufSize,
                   size_t *readLen, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(readLen != NULL);

    SSF_UNUSED_INT(bufSize);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the file now holds data, else false with the reason in *outcomeOpt.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(dataLen <= SSF_FS_MAX_FILE_SIZE);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the file's length in *fileLen, else false with the reason in *outcomeOpt.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLen,
               SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(fileLen != NULL);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the file no longer exists, else false with the reason in *outcomeOpt.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the name after nameStr in sorted order, else false at the end.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStr, size_t nameStrSize, size_t *fileLenOpt,
                   SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(nameStrSize > SSF_FS_NAME_MAX_LEN);
    SSF_REQUIRE((nameStr[0] == 0) || _SSFFSIsNameValid(nameStr));

    SSF_UNUSED_PTR(fileLenOpt);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true after at most one unit of reclaim work, else false with the reason.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOpt, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    SSF_UNUSED_PTR(moreWorkOpt);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}
