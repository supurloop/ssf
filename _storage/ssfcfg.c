/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfcfg.c                                                                                      */
/* Provides interface for reliably reading and writing configuration data to NV storage.         */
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
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfcfg.h"
#include "ssfcrc32.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
SSF_CFG_TYPEDEF_STRUCT SSFCfgHeader
{
    uint16_t dataLen;
    dataVersion_t dataVersion;
    dataId_t dataId;
    uint32_t magic;
    uint32_t crc; /* Last field: CRC-32 of the fields above, then the data */
    /* ...data follows */
} SSFCfgHeader_t;

#define SSF_CFG_STORAGE_LIMIT (65536ul)
/* A sector holds the 16-byte header and at least 1 data byte: a smaller one wraps the data limit */
#if (SSF_CFG_MAX_STORAGE_SIZE < 17) || (SSF_CFG_MAX_STORAGE_SIZE > SSF_CFG_STORAGE_LIMIT)
#error SSF_CFG_MAX_STORAGE_SIZE must be 17 to SSF_CFG_STORAGE_LIMIT
#endif
/* The chunk length is a uint16_t: 0 or 65536 never ends the unchanged check */
#if (SSF_CFG_WRITE_CHECK_CHUNK_SIZE < 1) || (SSF_CFG_WRITE_CHECK_CHUNK_SIZE > 65535)
#error SSF_CFG_WRITE_CHECK_CHUNK_SIZE must be 1 to 65535
#endif
#define SSF_MAX_CFG_DATA_SIZE (SSF_CFG_MAX_STORAGE_SIZE - sizeof(SSFCfgHeader_t))
#define SSF_CFG_MAGIC (0x52504F57ul)
/* The limit of 17 above and the stored format take the header as 16 bytes */
typedef char SSFCfgHeaderSizeCheck_t[(sizeof(SSFCfgHeader_t) == 16u) ? 1 : -1];
/* dataId_t is 32 bits */
#if (SSF_CFG_MAX_SECTORS < 1) || (SSF_CFG_MAX_SECTORS > 4294967295)
#error SSF_CFG_MAX_SECTORS must be 1 to 4294967295
#endif

/* --------------------------------------------------------------------------------------------- */
/* Virtual NV Storage in RAM                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CFG_ENABLE_STORAGE_RAM == 1
uint8_t _ssfCfgStorageRAM[SSF_CFG_MAX_SECTORS][SSF_CFG_MAX_STORAGE_SIZE];
#endif

#define SSF_CFG_READ_TRIES (2u) /* Reads of a block before it counts as not valid */

#if SSF_CONFIG_CFG_UNIT_TEST == 1
/* Test hook: the n-th storage read from now (1 = the next) returns its first byte with bit 0    */
/* inverted, once; 0 = none. The storage is not changed: one wrong read.                         */
uint32_t _ssfCfgReadFaultForTest;
#define SSF_CFG_READ(data, dataSize, dataId, dataOffset) do { \
    SSF_CFG_READ_STORAGE(data, dataSize, dataId, dataOffset); \
    if ((_ssfCfgReadFaultForTest != 0) && ((dataSize) > 0)) \
    { \
        _ssfCfgReadFaultForTest--; \
        if (_ssfCfgReadFaultForTest == 0) ((uint8_t *)(data))[0] ^= 0x01u; \
    } \
} while (0)
#else
#define SSF_CFG_READ(data, dataSize, dataId, dataOffset) \
    SSF_CFG_READ_STORAGE(data, dataSize, dataId, dataOffset)
#endif /* SSF_CONFIG_CFG_UNIT_TEST */

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
bool _ssfcfgIsInited;
SSF_CFG_THREAD_SYNC_DECLARATION;
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
/* --------------------------------------------------------------------------------------------- */
/* Initializes the ssfcfg interface.                                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFCfgInit(void)
{
    SSF_ASSERT(_ssfcfgIsInited == false);
    SSF_CFG_THREAD_SYNC_INIT();
    _ssfcfgIsInited = true;
}
/* --------------------------------------------------------------------------------------------- */
/* Deinitializes the ssfcfg interface.                                                           */
/* --------------------------------------------------------------------------------------------- */
void SSFCfgDeInit(void)
{
    SSF_ASSERT(_ssfcfgIsInited);
    _ssfcfgIsInited = false;
    SSF_CFG_THREAD_SYNC_DEINIT();
}
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

/* --------------------------------------------------------------------------------------------- */
/* Returns the CRC of header's fields before its crc, followed by its dataLen bytes of data.     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFCfgCRC(const SSFCfgHeader_t *header, const uint8_t *data)
{
    uint32_t crc;

    SSF_REQUIRE(header != NULL);
    SSF_REQUIRE(data != NULL);

    crc = SSFCRC32((const uint8_t *)header, (uint32_t)offsetof(SSFCfgHeader_t, crc),
                   SSF_CRC32_INITIAL);
    return SSFCRC32(data, header->dataLen, crc);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data written to storage, else false if not isAlways and data matched existing */
/* storage.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCfgWrite(uint8_t *data, uint16_t dataLen, dataId_t dataId,
                         dataVersion_t dataVersion, bool isAlways)
{
    SSFCfgHeader_t header;
    SSFCfgHeader_t stored;
    uint8_t tmp[SSF_CFG_WRITE_CHECK_CHUNK_SIZE];
    uint16_t remainingLen;
    uint16_t chunkLen;
    size_t offset;
    uint8_t tries;
    bool retVal = true;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(dataLen <= SSF_MAX_CFG_DATA_SIZE);
    SSF_REQUIRE(dataId < SSF_CFG_MAX_SECTORS);
    SSF_REQUIRE(dataVersion >= 0);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(_ssfcfgIsInited);
    SSF_CFG_THREAD_SYNC_ACQUIRE();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

    /* Make the header that stores data */
    memset(&header, 0, sizeof(header));
    header.dataLen = dataLen;
    header.dataVersion = dataVersion;
    header.dataId = dataId;
    header.magic = SSF_CFG_MAGIC;
    header.crc = _SSFCfgCRC(&header, data);

    /* Is the same block already stored? Checked once more if not: one wrong read would erase */
    /* and rewrite a good block, with the window in which a power cut loses it                */
    for (tries = 0; (isAlways == false) && (tries < SSF_CFG_READ_TRIES); tries++)
    {
        /* Is the same header, and so length, version and CRC, stored? */
        offset = 0;
        memset(&stored, 0xff, sizeof(stored)); /* As in SSFCfgRead() */
        SSF_CFG_READ((uint8_t *)&stored, sizeof(stored), dataId, offset);
        if (memcmp(&stored, &header, sizeof(header)) != 0) continue;

        /* Yes, compare the data in chunks; equal CRCs would not prove equal data */
        remainingLen = dataLen;
        offset += sizeof(header);
        while (remainingLen)
        {
            chunkLen = (uint16_t) sizeof(tmp);
            if (chunkLen > remainingLen) chunkLen = remainingLen;
            memset(tmp, 0xff, chunkLen); /* Not the chunk before, if the read delivers nothing */
            SSF_CFG_READ(tmp, chunkLen, dataId, offset);
            if (memcmp(tmp, &data[offset - sizeof(header)], chunkLen) != 0) break;
            offset += chunkLen;
            remainingLen -= chunkLen;
        }

        /* If all of it matches then nothing to do */
        if (remainingLen == 0)
        {
            retVal = false;
            goto _ssfcfgReadExit;
        }
    }

    /* New data, write data to storage */
    SSF_CFG_ERASE_STORAGE(dataId);
    SSF_CFG_WRITE_STORAGE((uint8_t *)&header, sizeof(header), dataId, 0);
    SSF_CFG_WRITE_STORAGE(data, dataLen, dataId, sizeof(header));

_ssfcfgReadExit:
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_CFG_THREAD_SYNC_RELEASE();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    return retVal;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data written to storage, else false if data matched existing storage.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFCfgWrite(uint8_t *data, uint16_t dataLen, dataId_t dataId, dataVersion_t dataVersion)
{
    SSF_REQUIRE(data != NULL);

    return _SSFCfgWrite(data, dataLen, dataId, dataVersion, false);
}

/* --------------------------------------------------------------------------------------------- */
/* Erases and writes data to storage, also if it matches existing storage: a block that a power  */
/* cut left with marginal cells reads whole now and may not later, and SSFCfgWrite() would leave */
/* it as it is.                                                                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFCfgRewrite(uint8_t *data, uint16_t dataLen, dataId_t dataId, dataVersion_t dataVersion)
{
    SSF_REQUIRE(data != NULL);

    (void)_SSFCfgWrite(data, dataLen, dataId, dataVersion, true);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SSF_CFG_DATA_VERSION_INVALID if cfg bad, else version with dataOut and dataLenOut     */
/* set. A block that does not check is read once more: one wrong read is not a bad block, and    */
/* callers answer "not found" by writing defaults over it.                                       */
/* --------------------------------------------------------------------------------------------- */
dataVersion_t SSFCfgRead(uint8_t *dataOut, uint16_t *dataLenOut, size_t dataSize, dataId_t dataId)
{
    SSFCfgHeader_t header;
    dataVersion_t dataVersion = SSF_CFG_DATA_VERSION_INVALID;
    uint8_t tries;

    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(dataLenOut != NULL);
    SSF_REQUIRE(dataId < SSF_CFG_MAX_SECTORS);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(_ssfcfgIsInited);
    SSF_CFG_THREAD_SYNC_ACQUIRE();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

    for (tries = 0; (tries < SSF_CFG_READ_TRIES) && (dataVersion == SSF_CFG_DATA_VERSION_INVALID);
         tries++)
    {
        /* Read Header. A port read that fails may deliver nothing: what the buffer held, maybe */
        /* the header of the read before, must not pass for it, so it reads as erased           */
        memset(&header, 0xff, sizeof(header));
        SSF_CFG_READ((uint8_t *)&header, sizeof(header), dataId, 0);

        /* Is header OK? */
        if ((header.dataLen <= SSF_MAX_CFG_DATA_SIZE) &&
            (header.dataLen <= dataSize) &&
            (header.dataId == dataId) &&
            (header.dataVersion >= 0) &&
            (header.magic == SSF_CFG_MAGIC))
        {
            /* Yes, read data */
            SSF_CFG_READ(dataOut, header.dataLen, dataId, sizeof(header));

            /* Does the CRC of the header and data match? */
            if (_SSFCfgCRC(&header, dataOut) == header.crc)
            {
                /* Yes, report back that valid data has been read */
                *dataLenOut = header.dataLen;
                dataVersion = header.dataVersion;
            }
        }
    }

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_CFG_THREAD_SYNC_RELEASE();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    return dataVersion;
}
