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

#define SSF_CFG_UT_HEADER_SIZE (16u)
/* The most data of one block: a sector less the header */
#define SSF_CFG_UT_MAX_DATA (SSF_CFG_MAX_STORAGE_SIZE - SSF_CFG_UT_HEADER_SIZE)

/* --------------------------------------------------------------------------------------------- */
/* Strict flash port (A2-05). RAM storage copies bytes, so it cannot tell a missing erase, the   */
/* order of the programs or a reach past a sector. A second copy of ssfcfg.c is compiled here,   */
/* its functions renamed _SSFCfgUTStrict..., onto a model of NOR flash: a program only clears    */
/* bits, a sector takes the header and then the data once per erase, and nothing reaches outside */
/* a sector. The model traps nothing: it counts faults, and the tests require none. The lock of  */
/* the copy is a counter, so that the tests see it held, released and destroyed.                 */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint32_t erases;       /* Erases made */
    uint32_t programs;     /* Programs made, of 1 byte or more */
    uint32_t boundsFaults; /* Operations on no sector, or that reached past the sector's end */
    uint32_t bitFaults;    /* Programs that needed a 0 bit set: the sector was not erased */
    uint32_t orderFaults;  /* Programs other than the header at 0, then the data after it */
    uint32_t lockFaults;   /* Operations made without the lock */
} SSFCfgUTFlashStats_t;

/* What a sector holds since its last erase */
#define SSF_CFG_UT_FLASH_ERASED (0u)
#define SSF_CFG_UT_FLASH_HEADER (1u)
#define SSF_CFG_UT_FLASH_FULL (2u)

static uint8_t _ssfCfgUTFlash[SSF_CFG_MAX_SECTORS][SSF_CFG_MAX_STORAGE_SIZE];
static uint8_t _ssfCfgUTFlashState[SSF_CFG_MAX_SECTORS];
static SSFCfgUTFlashStats_t _ssfCfgUTFlashStats;
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
static int32_t _ssfCfgUTMutexCount; /* Mutexes initialized and not yet destroyed */
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

static void _SSFCfgUTFlashErase(dataId_t dataId);
static void _SSFCfgUTFlashProgram(const uint8_t *data, size_t dataLen, dataId_t dataId,
                                  size_t dataOffset);
static void _SSFCfgUTFlashRead(uint8_t *data, size_t dataSize, dataId_t dataId, size_t dataOffset);

/* The copy's storage, lock and names */
#undef SSF_CFG_ERASE_STORAGE
#undef SSF_CFG_WRITE_STORAGE
#undef SSF_CFG_READ_STORAGE
#define SSF_CFG_ERASE_STORAGE(dataId) _SSFCfgUTFlashErase(dataId)
#define SSF_CFG_WRITE_STORAGE(data, dataLen, dataId, dataOffset) \
    _SSFCfgUTFlashProgram(data, dataLen, dataId, dataOffset)
#define SSF_CFG_READ_STORAGE(data, dataSize, dataId, dataOffset) \
    _SSFCfgUTFlashRead(data, dataSize, dataId, dataOffset)
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
#undef SSF_CFG_THREAD_SYNC_DECLARATION
#undef SSF_CFG_THREAD_SYNC_INIT
#undef SSF_CFG_THREAD_SYNC_DEINIT
#undef SSF_CFG_THREAD_SYNC_ACQUIRE
#undef SSF_CFG_THREAD_SYNC_RELEASE
#define SSF_CFG_THREAD_SYNC_DECLARATION static int32_t _ssfCfgUTLockDepth
#define SSF_CFG_THREAD_SYNC_INIT() do { _ssfCfgUTMutexCount++; } while (0)
#define SSF_CFG_THREAD_SYNC_DEINIT() do { _ssfCfgUTMutexCount--; } while (0)
#define SSF_CFG_THREAD_SYNC_ACQUIRE() do { _ssfCfgUTLockDepth++; } while (0)
#define SSF_CFG_THREAD_SYNC_RELEASE() do { _ssfCfgUTLockDepth--; } while (0)
#define SSFCfgInit _SSFCfgUTStrictInit
#define SSFCfgDeInit _SSFCfgUTStrictDeInit
#define _ssfcfgIsInited _ssfCfgUTStrictIsInited
void SSFCfgInit(void);
void SSFCfgDeInit(void);
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
#define SSFCfgWrite _SSFCfgUTStrictWrite
#define SSFCfgRewrite _SSFCfgUTStrictRewrite
#define SSFCfgRead _SSFCfgUTStrictRead
#define _ssfCfgReadFaultForTest _ssfCfgUTStrictReadFault
bool SSFCfgWrite(uint8_t *data, uint16_t dataLen, dataId_t dataId, dataVersion_t dataVersion);
void SSFCfgRewrite(uint8_t *data, uint16_t dataLen, dataId_t dataId, dataVersion_t dataVersion);
dataVersion_t SSFCfgRead(uint8_t *dataOut, uint16_t *dataLenOut, size_t dataSize, dataId_t dataId);

/* The copy has no RAM storage of its own; the option is put back after it */
#if SSF_CFG_ENABLE_STORAGE_RAM == 1
#define SSF_CFG_UT_ENABLE_STORAGE_RAM (1u)
#else
#define SSF_CFG_UT_ENABLE_STORAGE_RAM (0u)
#endif
#undef SSF_CFG_ENABLE_STORAGE_RAM
#define SSF_CFG_ENABLE_STORAGE_RAM (0u)
#include "ssfcfg.c"
#undef SSF_CFG_ENABLE_STORAGE_RAM
#define SSF_CFG_ENABLE_STORAGE_RAM SSF_CFG_UT_ENABLE_STORAGE_RAM
#undef SSFCfgInit
#undef SSFCfgDeInit
#undef _ssfcfgIsInited
#undef SSFCfgWrite
#undef SSFCfgRewrite
#undef SSFCfgRead
#undef _ssfCfgReadFaultForTest

/* Buffers of a whole sector, so 1 byte more than the most data */
static uint8_t _ssfCfgUTOut[SSF_CFG_MAX_STORAGE_SIZE];
static uint8_t _ssfCfgUTIn[SSF_CFG_MAX_STORAGE_SIZE];

/* --------------------------------------------------------------------------------------------- */
/* Counts a lock fault if a storage operation of the strict port is made without the lock.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlashCheckLock(void)
{
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    if (_ssfCfgUTLockDepth != 1) _ssfCfgUTFlashStats.lockFaults++;
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
}

/* --------------------------------------------------------------------------------------------- */
/* Strict port erase: the sector reads 0xff and takes a header again.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlashErase(dataId_t dataId)
{
    _SSFCfgUTFlashCheckLock();
    if (dataId >= SSF_CFG_MAX_SECTORS)
    {
        _ssfCfgUTFlashStats.boundsFaults++;
        return;
    }
    memset(_ssfCfgUTFlash[dataId], 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    _ssfCfgUTFlashState[dataId] = SSF_CFG_UT_FLASH_ERASED;
    _ssfCfgUTFlashStats.erases++;
}

/* --------------------------------------------------------------------------------------------- */
/* Strict port program: stores the old byte AND the new one. A fault is counted for a program    */
/* that reaches outside the sector (nothing is stored), that needs a 0 bit set, or that is not   */
/* the header at offset 0 of an erased sector followed by one program of the data after it.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlashProgram(const uint8_t *data, size_t dataLen, dataId_t dataId,
                                  size_t dataOffset)
{
    uint8_t *sector;
    size_t i;

    _SSFCfgUTFlashCheckLock();
    if ((dataId >= SSF_CFG_MAX_SECTORS) || (dataOffset > SSF_CFG_MAX_STORAGE_SIZE) ||
        (dataLen > (SSF_CFG_MAX_STORAGE_SIZE - dataOffset)))
    {
        _ssfCfgUTFlashStats.boundsFaults++;
        return;
    }
    /* A block with no data programs nothing */
    if (dataLen == 0) return;

    if ((dataOffset == 0) && (dataLen == SSF_CFG_UT_HEADER_SIZE) &&
        (_ssfCfgUTFlashState[dataId] == SSF_CFG_UT_FLASH_ERASED))
    {
        _ssfCfgUTFlashState[dataId] = SSF_CFG_UT_FLASH_HEADER;
    }
    else if ((dataOffset == SSF_CFG_UT_HEADER_SIZE) &&
             (_ssfCfgUTFlashState[dataId] == SSF_CFG_UT_FLASH_HEADER))
    {
        _ssfCfgUTFlashState[dataId] = SSF_CFG_UT_FLASH_FULL;
    }
    else
    {
        _ssfCfgUTFlashStats.orderFaults++;
    }

    sector = _ssfCfgUTFlash[dataId];
    for (i = 0; i < dataLen; i++)
    {
        if ((sector[dataOffset + i] & data[i]) != data[i]) _ssfCfgUTFlashStats.bitFaults++;
        sector[dataOffset + i] &= data[i];
    }
    _ssfCfgUTFlashStats.programs++;
}

/* --------------------------------------------------------------------------------------------- */
/* Strict port read. A byte outside the sector reads 0xff and counts one bounds fault per read.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlashRead(uint8_t *data, size_t dataSize, dataId_t dataId, size_t dataOffset)
{
    bool isOutside = false;
    size_t i;

    _SSFCfgUTFlashCheckLock();
    for (i = 0; i < dataSize; i++)
    {
        if ((dataId < SSF_CFG_MAX_SECTORS) && (dataOffset < SSF_CFG_MAX_STORAGE_SIZE) &&
            (i < (SSF_CFG_MAX_STORAGE_SIZE - dataOffset)))
        {
            data[i] = _ssfCfgUTFlash[dataId][dataOffset + i];
        }
        else
        {
            data[i] = 0xffu;
            isOutside = true;
        }
    }
    if (isOutside || (dataId >= SSF_CFG_MAX_SECTORS)) _ssfCfgUTFlashStats.boundsFaults++;
}

/* --------------------------------------------------------------------------------------------- */
/* Requires that the strict port counted no fault, that the erases and programs made are the     */
/* ones given, and that the lock is free; then zeroes the counts.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictCheck(uint32_t erases, uint32_t programs)
{
    SSF_ASSERT(_ssfCfgUTFlashStats.boundsFaults == 0);
    SSF_ASSERT(_ssfCfgUTFlashStats.bitFaults == 0);
    SSF_ASSERT(_ssfCfgUTFlashStats.orderFaults == 0);
    SSF_ASSERT(_ssfCfgUTFlashStats.lockFaults == 0);
    SSF_ASSERT(_ssfCfgUTFlashStats.erases == erases);
    SSF_ASSERT(_ssfCfgUTFlashStats.programs == programs);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(_ssfCfgUTLockDepth == 0);
    SSF_ASSERT(_ssfCfgUTMutexCount == 1);
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    memset(&_ssfCfgUTFlashStats, 0, sizeof(_ssfCfgUTFlashStats));
}

/* --------------------------------------------------------------------------------------------- */
/* Puts a block made by hand on the strict flash of dataId: its header names storedId, dataLen,  */
/* dataVersion and magic, and its CRC is right for them, so that a read can refuse it only by    */
/* the field under test. A dataLen past the sector's end is covered by the CRC as the 0xff that  */
/* the port reads there.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictCraft(dataId_t dataId, dataId_t storedId, uint16_t dataLen,
                                 dataVersion_t dataVersion, uint32_t magic)
{
    SSFCfgHeader_t header;
    uint8_t *sector = _ssfCfgUTFlash[dataId];
    uint8_t erased = 0xffu;
    uint32_t inLen = dataLen;
    uint32_t i;

    SSF_ASSERT(sizeof(header) == SSF_CFG_UT_HEADER_SIZE);
    if (inLen > SSF_CFG_UT_MAX_DATA) inLen = SSF_CFG_UT_MAX_DATA;
    memset(sector, 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    for (i = 0; i < inLen; i++) sector[SSF_CFG_UT_HEADER_SIZE + i] = (uint8_t)((i * 3u) + 1u);

    memset(&header, 0, sizeof(header));
    header.dataLen = dataLen;
    header.dataVersion = dataVersion;
    header.dataId = storedId;
    header.magic = magic;
    header.crc = SSFCRC32((const uint8_t *)&header, SSF_CFG_UT_HEADER_SIZE - sizeof(uint32_t),
                          SSF_CRC32_INITIAL);
    header.crc = SSFCRC32(&sector[SSF_CFG_UT_HEADER_SIZE], inLen, header.crc);
    for (i = inLen; i < dataLen; i++) header.crc = SSFCRC32(&erased, 1, header.crc);
    memcpy(sector, &header, sizeof(header));
    _ssfCfgUTFlashState[dataId] = SSF_CFG_UT_FLASH_FULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Requires that a read of dataId on the strict flash, into a buffer of a whole sector, finds no */
/* valid block, leaves the length out as it was, programs nothing and stays inside the sector.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictReadFails(dataId_t dataId)
{
    uint16_t inLen = 0xa5a5u;

    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), dataId) ==
               SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(inLen == 0xa5a5u);
    _SSFCfgUTStrictCheck(0, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests, on the strict flash, that a write of 1 byte more than the most data traps and     */
/* that nothing is erased or programmed.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictTooLong(dataId_t dataId)
{
    SSF_ASSERT_TEST(_SSFCfgUTStrictWrite(_ssfCfgUTOut, (uint16_t)(SSF_CFG_UT_MAX_DATA + 1u),
                                         dataId, 0));
    SSF_ASSERT_TEST(_SSFCfgUTStrictRewrite(_ssfCfgUTOut, (uint16_t)(SSF_CFG_UT_MAX_DATA + 1u),
                                           dataId, 0));
    _SSFCfgUTStrictCheck(0, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests, on the strict flash, a block of the most data and of the highest version in the   */
/* first and in the last ID: one erase, the header and then the data, nothing past the sector,   */
/* the CRC over the header fields and the data, read back whole; the same block again programs   */
/* nothing; a shorter block after it erases first; 1 byte more than the most data traps.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictMaxLen(void)
{
    dataId_t ids[2];
    dataId_t id;
    uint32_t crc;
    uint32_t stored;
    uint32_t i;
    uint16_t inLen;
    uint8_t n;

    ids[0] = 0;
    ids[1] = SSF_CFG_MAX_SECTORS - 1u;
    for (n = 0; n < 2u; n++)
    {
        id = ids[n];
        for (i = 0; i < SSF_CFG_UT_MAX_DATA; i++) _ssfCfgUTOut[i] = (uint8_t)((i * 7u) + id);
        SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, (uint16_t)SSF_CFG_UT_MAX_DATA, id, 32767));
        _SSFCfgUTStrictCheck(1, 2);
        SSF_ASSERT(memcmp(&_ssfCfgUTFlash[id][SSF_CFG_UT_HEADER_SIZE], _ssfCfgUTOut,
                          SSF_CFG_UT_MAX_DATA) == 0);

        /* The stored CRC, the header's last 4 bytes, covers the fields before it and the data */
        crc = SSFCRC32(_ssfCfgUTFlash[id], SSF_CFG_UT_HEADER_SIZE - sizeof(crc),
                       SSF_CRC32_INITIAL);
        crc = SSFCRC32(_ssfCfgUTOut, SSF_CFG_UT_MAX_DATA, crc);
        memcpy(&stored, &_ssfCfgUTFlash[id][SSF_CFG_UT_HEADER_SIZE - sizeof(stored)],
               sizeof(stored));
        SSF_ASSERT(stored == crc);

        /* Read into a buffer of just that size */
        memset(_ssfCfgUTIn, 0, sizeof(_ssfCfgUTIn));
        inLen = 0;
        SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, SSF_CFG_UT_MAX_DATA, id) == 32767);
        SSF_ASSERT(inLen == SSF_CFG_UT_MAX_DATA);
        SSF_ASSERT(memcmp(_ssfCfgUTIn, _ssfCfgUTOut, SSF_CFG_UT_MAX_DATA) == 0);
        SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, (uint16_t)SSF_CFG_UT_MAX_DATA, id, 32767) ==
                   false);
        _SSFCfgUTStrictCheck(0, 0);

        _SSFCfgUTStrictTooLong(id);
    }

    /* The first ID kept its block while the last was written */
    for (i = 0; i < SSF_CFG_UT_MAX_DATA; i++) _ssfCfgUTOut[i] = (uint8_t)(i * 7u);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 32767);
    SSF_ASSERT(inLen == SSF_CFG_UT_MAX_DATA);
    SSF_ASSERT(memcmp(_ssfCfgUTIn, _ssfCfgUTOut, SSF_CFG_UT_MAX_DATA) == 0);

    /* A shorter block over a longer one: erased first, and erased past its end */
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, 1, 0, 0));
    _SSFCfgUTStrictCheck(1, 2);
    for (i = SSF_CFG_UT_HEADER_SIZE + 1u; i < SSF_CFG_MAX_STORAGE_SIZE; i++)
    {
        SSF_ASSERT(_ssfCfgUTFlash[0][i] == 0xffu);
    }
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 0);
    SSF_ASSERT((inLen == 1u) && (_ssfCfgUTIn[0] == _ssfCfgUTOut[0]));

    /* The same block stored again: one more erase, the same two programs */
    _SSFCfgUTStrictRewrite(_ssfCfgUTOut, 1, 0, 0);
    _SSFCfgUTStrictCheck(1, 2);
    /* A block with no data: the header alone */
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, 0, 0, 0));
    _SSFCfgUTStrictCheck(1, 1);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 0);
    SSF_ASSERT(inLen == 0);
    _SSFCfgUTStrictCheck(0, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests, on the strict flash, that a read refuses a block whose CRC is right and whose     */
/* header has a version below 0, another magic, another ID (a sector image copied to another     */
/* sector) or a length past the sector, and a block that does not fit dataSize or has a wrong    */
/* data bit; each time the length out is left as it was.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictBadBlock(void)
{
    dataId_t last = SSF_CFG_MAX_SECTORS - 1u;
    uint32_t magic;
    uint16_t inLen = 0;
    uint16_t i;

    /* A block made by hand reads as one made by a write, and a write finds it unchanged */
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, 8, 0, 3));
    _SSFCfgUTStrictCheck(1, 2);
    memcpy(&magic, &_ssfCfgUTFlash[0][8], sizeof(magic));
    _SSFCfgUTStrictCraft(0, 0, 8, 3, magic);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 3);
    SSF_ASSERT(inLen == 8u);
    for (i = 0; i < 8u; i++) SSF_ASSERT(_ssfCfgUTIn[i] == (uint8_t)((i * 3u) + 1u));
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTIn, 8, 0, 3) == false);
    _SSFCfgUTStrictCheck(0, 0);

    /* A version below 0 */
    _SSFCfgUTStrictCraft(0, 0, 8, -2, magic);
    _SSFCfgUTStrictReadFails(0);
    _SSFCfgUTStrictCraft(0, 0, 8, -32767 - 1, magic);
    _SSFCfgUTStrictReadFails(0);
    _SSFCfgUTStrictCraft(0, 0, 8, SSF_CFG_DATA_VERSION_INVALID, magic);
    _SSFCfgUTStrictReadFails(0);

    /* Another magic */
    _SSFCfgUTStrictCraft(0, 0, 8, 3, magic ^ 0x01ul);
    _SSFCfgUTStrictReadFails(0);
    _SSFCfgUTStrictCraft(0, 0, 8, 3, 0xfffffffful);
    _SSFCfgUTStrictReadFails(0);

    /* The block of another ID, made by hand and as a sector image copied from the first ID */
    _SSFCfgUTStrictCraft(last, 0, 8, 3, magic);
    _SSFCfgUTStrictReadFails(last);
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, 8, 0, 3));
    _SSFCfgUTStrictCheck(1, 2);
    memcpy(_ssfCfgUTFlash[last], _ssfCfgUTFlash[0], SSF_CFG_MAX_STORAGE_SIZE);
    _SSFCfgUTStrictReadFails(last);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 3);

    /* A length 1 byte past the sector, that fits the buffer */
    _SSFCfgUTStrictCraft(0, 0, (uint16_t)(SSF_CFG_UT_MAX_DATA + 1u), 3, magic);
    _SSFCfgUTStrictReadFails(0);
    /* The most data is not refused */
    _SSFCfgUTStrictCraft(0, 0, (uint16_t)SSF_CFG_UT_MAX_DATA, 3, magic);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 3);
    SSF_ASSERT(inLen == SSF_CFG_UT_MAX_DATA);

    /* A buffer 1 byte too small, then a wrong data bit: the length out is left as it was */
    _SSFCfgUTStrictCraft(0, 0, 8, 3, magic);
    inLen = 0x5a5au;
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, 7, 0) == SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(inLen == 0x5a5au);
    _ssfCfgUTFlash[0][SSF_CFG_UT_HEADER_SIZE + 7u] ^= 0x80u;
    _SSFCfgUTStrictReadFails(0);
    /* A sector never erased, and an erased one */
    memset(_ssfCfgUTFlash[0], 0x00, SSF_CFG_MAX_STORAGE_SIZE);
    _SSFCfgUTStrictReadFails(0);
    memset(_ssfCfgUTFlash[0], 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    _SSFCfgUTStrictReadFails(0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests ssfcfg on the strict flash port: every sector starts as never erased, all bits 0,  */
/* so a program without an erase before it is a fault. In builds with thread support the lock is */
/* made once by Init, free between calls and destroyed by DeInit.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrict(void)
{
    dataId_t id;

    memset(_ssfCfgUTFlash, 0x00, sizeof(_ssfCfgUTFlash));
    for (id = 0; id < SSF_CFG_MAX_SECTORS; id++) _ssfCfgUTFlashState[id] = SSF_CFG_UT_FLASH_FULL;
    memset(&_ssfCfgUTFlashStats, 0, sizeof(_ssfCfgUTFlashStats));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(_ssfCfgUTMutexCount == 0);
    _SSFCfgUTStrictInit();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    _SSFCfgUTStrictCheck(0, 0);

    _SSFCfgUTStrictMaxLen();
    _SSFCfgUTStrictBadBlock();

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    _SSFCfgUTStrictDeInit();
    SSF_ASSERT(_ssfCfgUTMutexCount == 0);
    SSF_ASSERT(_ssfCfgUTLockDepth == 0);
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
}

#if SSF_CFG_ENABLE_STORAGE_RAM == 1
/* Data longer than one chunk of Write's check, which differs after the first chunk only */
#define SSF_CFG_UT_LONG (SSF_CFG_WRITE_CHECK_CHUNK_SIZE + 8u)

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

    /* The module again, on a strict flash port, whatever the storage of the build */
    _SSFCfgUTStrict();
}
