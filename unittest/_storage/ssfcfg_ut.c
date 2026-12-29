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

#define SSF_CFG_UT_HEADER_SIZE (16u)
/* The most data of one block: a sector less the header */
#define SSF_CFG_UT_MAX_DATA (SSF_CFG_MAX_STORAGE_SIZE - SSF_CFG_UT_HEADER_SIZE)
/* The tests run at every option value, so their block sizes come from the options */
#define SSF_CFG_UT_MIN(a, b) (((a) < (b)) ? (a) : (b))
#define SSF_CFG_UT_LEN SSF_CFG_UT_MIN(32u, SSF_CFG_UT_MAX_DATA) /* Block of most tests */
#define SSF_CFG_UT_LEN40 SSF_CFG_UT_MIN(40u, SSF_CFG_UT_MAX_DATA)
/* The strict flash backs the first and the last sector only, so that it exists at any count */
#define SSF_CFG_UT_LAST_ID (SSF_CFG_MAX_SECTORS - 1u)
#define SSF_CFG_UT_LAST ((SSF_CFG_MAX_SECTORS > 1u) ? 1u : 0u) /* Its slot */
#define SSF_CFG_UT_SLOTS (2u)
#define SSF_CFG_UT_NO_CUT (0xfffffffful)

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
    uint32_t headerFaults; /* Reads at offset 0 of other than a header's size */
    uint32_t reads;        /* Reads made */
    size_t maxDataRead;    /* Largest read past the header */
} SSFCfgUTFlashStats_t;

/* What a sector holds since its last erase */
#define SSF_CFG_UT_FLASH_ERASED (0u)
#define SSF_CFG_UT_FLASH_HEADER (1u)
#define SSF_CFG_UT_FLASH_FULL (2u)

static uint8_t _ssfCfgUTFlash[SSF_CFG_UT_SLOTS][SSF_CFG_MAX_STORAGE_SIZE];
static uint8_t _ssfCfgUTFlashState[SSF_CFG_UT_SLOTS];
/* Bits that may still change before the power is cut, and the order they change in */
static uint32_t _ssfCfgUTCut = SSF_CFG_UT_NO_CUT;
static bool _ssfCfgUTCutDown;
/* 0 = none, else this read and every later one delivers nothing: the buffer is not touched */
static uint32_t _ssfCfgUTDeadRead;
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
/* Returns the slot that backs dataId, else -1.                                                  */
/* --------------------------------------------------------------------------------------------- */
static int8_t _SSFCfgUTSlot(dataId_t dataId)
{
    if (dataId == 0) return 0;
    if (dataId == SSF_CFG_UT_LAST_ID) return 1;
    return -1;
}

/* --------------------------------------------------------------------------------------------- */
/* Changes len bytes to data, or to 0xff if data is NULL, as far as the program (bits to 0) or   */
/* the erase (bits to 1) goes before the cut, one bit at a time, from the first byte or the last.*/
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlashChange(uint8_t *out, const uint8_t *data, size_t len)
{
    size_t i;
    size_t at;
    uint8_t want;
    uint8_t bit;
    uint8_t b;

    for (i = 0; i < len; i++)
    {
        at = _ssfCfgUTCutDown ? (len - 1u - i) : i;
        want = (data == NULL) ? 0xffu : (uint8_t)(out[at] & data[at]);
        for (b = 0; (b < 8u) && (out[at] != want); b++)
        {
            bit = (uint8_t)(1u << (_ssfCfgUTCutDown ? (7u - b) : b));
            if (((out[at] ^ want) & bit) == 0) continue;
            if (_ssfCfgUTCut == 0) return;
            if (_ssfCfgUTCut != SSF_CFG_UT_NO_CUT) _ssfCfgUTCut--;
            out[at] ^= bit;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Strict port erase: the sector reads 0xff and takes a header again.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlashErase(dataId_t dataId)
{
    int8_t slot = _SSFCfgUTSlot(dataId);

    _SSFCfgUTFlashCheckLock();
    if (slot < 0)
    {
        _ssfCfgUTFlashStats.boundsFaults++;
        return;
    }
    if (_ssfCfgUTCut == SSF_CFG_UT_NO_CUT)
    {
        memset(_ssfCfgUTFlash[slot], 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    }
    else _SSFCfgUTFlashChange(_ssfCfgUTFlash[slot], NULL, SSF_CFG_MAX_STORAGE_SIZE);
    _ssfCfgUTFlashState[slot] = SSF_CFG_UT_FLASH_ERASED;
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
    int8_t slot = _SSFCfgUTSlot(dataId);

    _SSFCfgUTFlashCheckLock();
    if ((slot < 0) || (dataOffset > SSF_CFG_MAX_STORAGE_SIZE) ||
        (dataLen > (SSF_CFG_MAX_STORAGE_SIZE - dataOffset)))
    {
        _ssfCfgUTFlashStats.boundsFaults++;
        return;
    }
    /* A block with no data programs nothing */
    if (dataLen == 0) return;

    if ((dataOffset == 0) && (dataLen == SSF_CFG_UT_HEADER_SIZE) &&
        (_ssfCfgUTFlashState[slot] == SSF_CFG_UT_FLASH_ERASED))
    {
        _ssfCfgUTFlashState[slot] = SSF_CFG_UT_FLASH_HEADER;
    }
    else if ((dataOffset == SSF_CFG_UT_HEADER_SIZE) &&
             (_ssfCfgUTFlashState[slot] == SSF_CFG_UT_FLASH_HEADER))
    {
        _ssfCfgUTFlashState[slot] = SSF_CFG_UT_FLASH_FULL;
    }
    else
    {
        _ssfCfgUTFlashStats.orderFaults++;
    }

    sector = _ssfCfgUTFlash[slot];
    for (i = 0; i < dataLen; i++)
    {
        if ((sector[dataOffset + i] & data[i]) != data[i]) _ssfCfgUTFlashStats.bitFaults++;
    }
    _SSFCfgUTFlashChange(&sector[dataOffset], data, dataLen);
    _ssfCfgUTFlashStats.programs++;
}

/* --------------------------------------------------------------------------------------------- */
/* Strict port read. A byte outside the sector reads 0xff and counts one bounds fault per read.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlashRead(uint8_t *data, size_t dataSize, dataId_t dataId, size_t dataOffset)
{
    bool isOutside = false;
    size_t i;
    int8_t slot = _SSFCfgUTSlot(dataId);

    _SSFCfgUTFlashCheckLock();
    _ssfCfgUTFlashStats.reads++;
    if ((dataOffset == 0) && (dataSize != SSF_CFG_UT_HEADER_SIZE))
    {
        _ssfCfgUTFlashStats.headerFaults++;
    }
    if ((dataOffset != 0) && (dataSize > _ssfCfgUTFlashStats.maxDataRead))
    {
        _ssfCfgUTFlashStats.maxDataRead = dataSize;
    }
    /* A port read that fails and has no way to say so */
    if (_ssfCfgUTDeadRead > 1u) _ssfCfgUTDeadRead--;
    else if (_ssfCfgUTDeadRead == 1u) return;
    for (i = 0; i < dataSize; i++)
    {
        if ((slot >= 0) && (dataOffset < SSF_CFG_MAX_STORAGE_SIZE) &&
            (i < (SSF_CFG_MAX_STORAGE_SIZE - dataOffset)))
        {
            data[i] = _ssfCfgUTFlash[slot][dataOffset + i];
        }
        else
        {
            data[i] = 0xffu;
            isOutside = true;
        }
    }
    if (isOutside || (slot < 0)) _ssfCfgUTFlashStats.boundsFaults++;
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
    SSF_ASSERT(_ssfCfgUTFlashStats.headerFaults == 0);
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
    int8_t slot = _SSFCfgUTSlot(dataId);
    uint8_t *sector = _ssfCfgUTFlash[slot];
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
    _ssfCfgUTFlashState[slot] = SSF_CFG_UT_FLASH_FULL;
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
/* Requires that the strict port counted the faults given and no other; then zeroes the counts.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictFaultsAre(uint32_t bounds, uint32_t bits, uint32_t order,
                                     uint32_t header, uint32_t lock)
{
    SSF_ASSERT(_ssfCfgUTFlashStats.boundsFaults == bounds);
    SSF_ASSERT(_ssfCfgUTFlashStats.bitFaults == bits);
    SSF_ASSERT(_ssfCfgUTFlashStats.orderFaults == order);
    SSF_ASSERT(_ssfCfgUTFlashStats.headerFaults == header);
    SSF_ASSERT(_ssfCfgUTFlashStats.lockFaults == lock);
    memset(&_ssfCfgUTFlashStats, 0, sizeof(_ssfCfgUTFlashStats));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the strict port itself: each wrong use counts its fault, so that the counts of 0   */
/* the other tests require say something (C9-16). Leaves the first ID's sector erased.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictFaults(void)
{
    static const uint8_t zeros[SSF_CFG_UT_HEADER_SIZE + 1u] = { 0 };
    static const uint8_t one = 0x01u;
    const dataId_t none = (dataId_t)((SSF_CFG_UT_LAST_ID == 1u) ? 2u : 1u);   /* In no sector */
    uint8_t b[SSF_CFG_UT_HEADER_SIZE + 1u];

    SSF_ASSERT(_SSFCfgUTSlot(none) < 0);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* Each operation without the lock */
    _SSFCfgUTFlashErase(0);
    _SSFCfgUTFlashProgram(zeros, 0, 0, 0);
    _SSFCfgUTFlashRead(b, SSF_CFG_UT_HEADER_SIZE, 0, 0);
    _SSFCfgUTStrictFaultsAre(0, 0, 0, 0, 3u);
    _ssfCfgUTLockDepth++;
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    _SSFCfgUTFlashErase(0);
    _SSFCfgUTStrictFaultsAre(0, 0, 0, 0, 0);

    /* No sector, and past the end of one: a program there stores nothing */
    _SSFCfgUTFlashErase(none);
    _SSFCfgUTFlashProgram(zeros, 1u, none, 0);
    _SSFCfgUTFlashProgram(zeros, 1u, 0, SSF_CFG_MAX_STORAGE_SIZE + 1u);
    _SSFCfgUTFlashProgram(zeros, 2u, 0, SSF_CFG_MAX_STORAGE_SIZE - 1u);
    SSF_ASSERT(_ssfCfgUTFlash[0][SSF_CFG_MAX_STORAGE_SIZE - 1u] == 0xffu);
    _SSFCfgUTFlashRead(b, SSF_CFG_UT_HEADER_SIZE, none, 0);
    b[0] = 0;
    b[1] = 0;
    _SSFCfgUTFlashRead(b, 2u, 0, SSF_CFG_MAX_STORAGE_SIZE - 1u);
    SSF_ASSERT((b[0] == 0xffu) && (b[1] == 0xffu));
    _SSFCfgUTStrictFaultsAre(6u, 0, 0, 0, 0);

    /* A read at offset 0 that is not of a header */
    _SSFCfgUTFlashRead(b, SSF_CFG_UT_HEADER_SIZE + 1u, 0, 0);
    _SSFCfgUTStrictFaultsAre(0, 0, 0, 1u, 0);

    /* The data before the header, the header after it, and bits that the first program cleared */
    _SSFCfgUTFlashProgram(zeros, 1u, 0, SSF_CFG_UT_HEADER_SIZE);
    _SSFCfgUTFlashProgram(zeros, SSF_CFG_UT_HEADER_SIZE, 0, 0);
    _SSFCfgUTStrictFaultsAre(0, 0, 1u, 0, 0);
    _SSFCfgUTFlashProgram(&one, 1u, 0, SSF_CFG_UT_HEADER_SIZE);
    _SSFCfgUTStrictFaultsAre(0, 1u, 0, 0, 0);
    _SSFCfgUTFlashProgram(&one, 1u, 0, SSF_CFG_UT_HEADER_SIZE);
    _SSFCfgUTStrictFaultsAre(0, 1u, 1u, 0, 0);

    _SSFCfgUTFlashErase(0);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    _ssfCfgUTLockDepth--;
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    memset(&_ssfCfgUTFlashStats, 0, sizeof(_ssfCfgUTFlashStats));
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
    uint8_t slot;

    ids[0] = 0;
    ids[1] = SSF_CFG_UT_LAST_ID;
    /* With 1 sector the first ID is the last */
    for (n = 0; n <= SSF_CFG_UT_LAST; n++)
    {
        id = ids[n];
        slot = (n == 0) ? 0 : SSF_CFG_UT_LAST;
        for (i = 0; i < SSF_CFG_UT_MAX_DATA; i++) _ssfCfgUTOut[i] = (uint8_t)((i * 7u) + id);
        SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, (uint16_t)SSF_CFG_UT_MAX_DATA, id, 32767));
        _SSFCfgUTStrictCheck(1, 2);
        SSF_ASSERT(memcmp(&_ssfCfgUTFlash[slot][SSF_CFG_UT_HEADER_SIZE], _ssfCfgUTOut,
                          SSF_CFG_UT_MAX_DATA) == 0);

        /* The stored CRC, the header's last 4 bytes, covers the fields before it and the data */
        crc = SSFCRC32(_ssfCfgUTFlash[slot], SSF_CFG_UT_HEADER_SIZE - sizeof(crc),
                       SSF_CRC32_INITIAL);
        crc = SSFCRC32(_ssfCfgUTOut, SSF_CFG_UT_MAX_DATA, crc);
        memcpy(&stored, &_ssfCfgUTFlash[slot][SSF_CFG_UT_HEADER_SIZE - sizeof(stored)],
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
    /* A block that fits any sector */
    uint16_t len = (uint16_t)SSF_CFG_UT_MIN(8u, SSF_CFG_UT_MAX_DATA);
    uint32_t magic;
    uint16_t inLen = 0;
    uint16_t i;

    /* A block made by hand reads as one made by a write, and a write finds it unchanged */
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 3));
    _SSFCfgUTStrictCheck(1, 2);
    memcpy(&magic, &_ssfCfgUTFlash[0][8], sizeof(magic));
    _SSFCfgUTStrictCraft(0, 0, len, 3, magic);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 3);
    SSF_ASSERT(inLen == len);
    for (i = 0; i < len; i++) SSF_ASSERT(_ssfCfgUTIn[i] == (uint8_t)((i * 3u) + 1u));
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTIn, len, 0, 3) == false);
    _SSFCfgUTStrictCheck(0, 0);

    /* A version below 0 */
    _SSFCfgUTStrictCraft(0, 0, len, -2, magic);
    _SSFCfgUTStrictReadFails(0);
    _SSFCfgUTStrictCraft(0, 0, len, -32767 - 1, magic);
    _SSFCfgUTStrictReadFails(0);
    _SSFCfgUTStrictCraft(0, 0, len, SSF_CFG_DATA_VERSION_INVALID, magic);
    _SSFCfgUTStrictReadFails(0);

    /* Another magic */
    _SSFCfgUTStrictCraft(0, 0, len, 3, magic ^ 0x01ul);
    _SSFCfgUTStrictReadFails(0);
    _SSFCfgUTStrictCraft(0, 0, len, 3, 0xfffffffful);
    _SSFCfgUTStrictReadFails(0);

#if SSF_CFG_MAX_SECTORS > 1
    /* The block of another ID, made by hand and as a sector image copied from the first ID. With */
    /* 1 sector there is no other ID.                                                            */
    _SSFCfgUTStrictCraft(SSF_CFG_UT_LAST_ID, 0, len, 3, magic);
    _SSFCfgUTStrictReadFails(SSF_CFG_UT_LAST_ID);
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 3));
    _SSFCfgUTStrictCheck(1, 2);
    memcpy(_ssfCfgUTFlash[SSF_CFG_UT_LAST], _ssfCfgUTFlash[0], SSF_CFG_MAX_STORAGE_SIZE);
    _SSFCfgUTStrictReadFails(SSF_CFG_UT_LAST_ID);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 3);
#endif /* SSF_CFG_MAX_SECTORS */

    /* A length 1 byte past the sector, that fits the buffer */
    _SSFCfgUTStrictCraft(0, 0, (uint16_t)(SSF_CFG_UT_MAX_DATA + 1u), 3, magic);
    _SSFCfgUTStrictReadFails(0);
    /* The most data is not refused */
    _SSFCfgUTStrictCraft(0, 0, (uint16_t)SSF_CFG_UT_MAX_DATA, 3, magic);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 3);
    SSF_ASSERT(inLen == SSF_CFG_UT_MAX_DATA);

    /* A buffer 1 byte too small, then a wrong data bit: the length out is left as it was */
    _SSFCfgUTStrictCraft(0, 0, len, 3, magic);
    inLen = 0x5a5au;
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, len - 1u, 0) ==
               SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(inLen == 0x5a5au);
    _ssfCfgUTFlash[0][SSF_CFG_UT_HEADER_SIZE + len - 1u] ^= 0x80u;
    _SSFCfgUTStrictReadFails(0);
    /* A sector never erased, and an erased one */
    memset(_ssfCfgUTFlash[0], 0x00, SSF_CFG_MAX_STORAGE_SIZE);
    _SSFCfgUTStrictReadFails(0);
    memset(_ssfCfgUTFlash[0], 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    _SSFCfgUTStrictReadFails(0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests, on the strict flash, that the stored bytes of a block are the documented format:  */
/* a write makes these bytes, and these bytes read as that block. The bytes, CRC and all, are    */
/* constants worked out outside the module, one image for each byte order.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictFormat(void)
{
#if SSF_CONFIG_LITTLE_ENDIAN == 1
    static const uint8_t image[] = { 0x01u, 0x00u, 0x34u, 0x12u, 0x00u, 0x00u, 0x00u, 0x00u,
                                     0x57u, 0x4fu, 0x50u, 0x52u, 0xfdu, 0xebu, 0xc3u, 0x62u,
                                     0xa5u };
#else
    static const uint8_t image[] = { 0x00u, 0x01u, 0x12u, 0x34u, 0x00u, 0x00u, 0x00u, 0x00u,
                                     0x52u, 0x50u, 0x4fu, 0x57u, 0xa2u, 0x0du, 0x90u, 0xa5u,
                                     0xa5u };
#endif /* SSF_CONFIG_LITTLE_ENDIAN */
    uint8_t data = 0xa5u;
    uint16_t inLen = 0;

    /* 1 byte of data, so that it fits the smallest sector */
    _SSFCfgUTStrictRewrite(&data, 1, 0, 0x1234);
    _SSFCfgUTStrictCheck(1, 2);
    SSF_ASSERT(memcmp(_ssfCfgUTFlash[0], image, sizeof(image)) == 0);

    memset(_ssfCfgUTFlash[0], 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    memcpy(_ssfCfgUTFlash[0], image, sizeof(image));
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 0x1234);
    SSF_ASSERT((inLen == 1u) && (_ssfCfgUTIn[0] == data));
    _SSFCfgUTStrictCheck(0, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests, on the strict flash, that a block is read at most twice, by a read and by the     */
/* unchanged check of a write, and that no read is longer than the header or a chunk.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictReadTries(void)
{
    uint16_t len = (uint16_t)SSF_CFG_UT_LEN40;
    uint16_t chunk = (uint16_t)SSF_CFG_UT_MIN(SSF_CFG_WRITE_CHECK_CHUNK_SIZE, SSF_CFG_UT_LEN40);
    uint32_t chunks = (uint32_t)((len + chunk - 1u) / chunk);
    uint16_t inLen = 0;
    uint16_t i;

    for (i = 0; i < len; i++) _ssfCfgUTOut[i] = (uint8_t)(i + 11u);

    /* A blank sector: the header twice, by a read and by a write's check */
    memset(_ssfCfgUTFlash[0], 0xff, SSF_CFG_MAX_STORAGE_SIZE);
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) ==
               SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(_ssfCfgUTFlashStats.reads == 2u);
    _SSFCfgUTStrictCheck(0, 0);
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 1));
    SSF_ASSERT(_ssfCfgUTFlashStats.reads == 2u);
    _SSFCfgUTStrictCheck(1, 2);

    /* A good block: once, the data in one read by a read and in chunks by the check */
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 1);
    SSF_ASSERT(_ssfCfgUTFlashStats.reads == 2u);
    _SSFCfgUTStrictCheck(0, 0);
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 1) == false);
    SSF_ASSERT(_ssfCfgUTFlashStats.reads == (1u + chunks));
    SSF_ASSERT(_ssfCfgUTFlashStats.maxDataRead == chunk);
    _SSFCfgUTStrictCheck(0, 0);

    /* A wrong data bit: the header and the data twice */
    _ssfCfgUTFlash[0][SSF_CFG_UT_HEADER_SIZE] ^= 0x01u;
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) ==
               SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(_ssfCfgUTFlashStats.reads == 4u);
    _SSFCfgUTStrictCheck(0, 0);
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 1));
    SSF_ASSERT(_ssfCfgUTFlashStats.reads == 4u);
    _SSFCfgUTStrictCheck(1, 2);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests, on the strict flash, that a port read which delivers nothing, leaving the buffer  */
/* as it was, is not answered with what the buffer held before (C2-01).                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictDeadRead(void)
{
    uint16_t len = (uint16_t)SSF_CFG_UT_LEN40;
    uint16_t inLen = 0;
    uint16_t i;

    for (i = 0; i < len; i++) _ssfCfgUTOut[i] = 0x5au;
    _SSFCfgUTStrictRewrite(_ssfCfgUTOut, len, 0, 2);
    _SSFCfgUTStrictCheck(1, 2);

    /* A good read, then the same read with every port read dead: not found */
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 2);
    inLen = 0x5a5au;
    _ssfCfgUTDeadRead = 1;
    SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) ==
               SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(inLen == 0x5a5au);
    _ssfCfgUTDeadRead = 0;
    _SSFCfgUTStrictCheck(0, 0);

    /* A good unchanged write, then the same write with every port read dead: written */
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 2) == false);
    _ssfCfgUTDeadRead = 1;
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 2));
    _ssfCfgUTDeadRead = 0;
    _SSFCfgUTStrictCheck(1, 2);

#if SSF_CFG_WRITE_CHECK_CHUNK_SIZE < (SSF_CFG_MAX_STORAGE_SIZE - 16)
    /* The second chunk's read dead, with a wrong bit stored there: written. The data repeats, so */
    /* the first chunk left in the buffer would match. A sector of 1 chunk has no second one.     */
    len = (uint16_t)SSF_CFG_UT_MIN(2u * SSF_CFG_WRITE_CHECK_CHUNK_SIZE, SSF_CFG_UT_MAX_DATA);
    for (i = 0; i < len; i++) _ssfCfgUTOut[i] = 0x5au;
    _SSFCfgUTStrictRewrite(_ssfCfgUTOut, len, 0, 2);
    _SSFCfgUTStrictCheck(1, 2);
    _ssfCfgUTFlash[0][SSF_CFG_UT_HEADER_SIZE + SSF_CFG_WRITE_CHECK_CHUNK_SIZE] ^= 0x01u;
    _ssfCfgUTDeadRead = 3;
    SSF_ASSERT(_SSFCfgUTStrictWrite(_ssfCfgUTOut, len, 0, 2));
    _ssfCfgUTDeadRead = 0;
    _SSFCfgUTStrictCheck(1, 2);
#endif /* SSF_CFG_WRITE_CHECK_CHUNK_SIZE */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests, on the strict flash, a power cut after each bit that a write changes, the bits    */
/* taken from the first byte and from the last: a read then gives the old block, the new one or  */
/* none, and the next write stores the new one.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictCut(void)
{
    uint8_t oldData[8];
    uint8_t newData[8];
    uint16_t oldLen = (uint16_t)SSF_CFG_UT_MIN(sizeof(oldData), SSF_CFG_UT_MAX_DATA);
    uint16_t newLen = (uint16_t)((oldLen > 1u) ? (oldLen - 1u) : 1u);
    uint16_t inLen;
    dataVersion_t version;
    uint32_t cut;
    uint32_t olds = 0;
    uint32_t news = 0;
    uint32_t nones = 0;
    uint8_t down;
    bool isDone;

    memset(oldData, 0x3c, sizeof(oldData));
    memset(newData, 0xc5, sizeof(newData));
    for (down = 0; down < 2u; down++)
    {
        isDone = false;
        for (cut = 0; isDone == false; cut++)
        {
            (void)_SSFCfgUTStrictWrite(oldData, oldLen, 0, 1);
            memset(&_ssfCfgUTFlashStats, 0, sizeof(_ssfCfgUTFlashStats));

            _ssfCfgUTCut = cut;
            _ssfCfgUTCutDown = (down != 0);
            (void)_SSFCfgUTStrictWrite(newData, newLen, 0, 2);
            isDone = (_ssfCfgUTCut != 0);
            _ssfCfgUTCut = SSF_CFG_UT_NO_CUT;
            _ssfCfgUTCutDown = false;

            inLen = 0;
            version = _SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0);
            if (version == 1)
            {
                SSF_ASSERT((inLen == oldLen) && (memcmp(_ssfCfgUTIn, oldData, oldLen) == 0));
                olds++;
            }
            else if (version == 2)
            {
                SSF_ASSERT((inLen == newLen) && (memcmp(_ssfCfgUTIn, newData, newLen) == 0));
                news++;
            }
            else
            {
                SSF_ASSERT(version == SSF_CFG_DATA_VERSION_INVALID);
                nones++;
            }
            if (isDone) SSF_ASSERT(version == 2);
            SSF_ASSERT(_ssfCfgUTFlashStats.boundsFaults == 0);
            SSF_ASSERT(_ssfCfgUTFlashStats.lockFaults == 0);

            /* The power is back: the block is stored */
            (void)_SSFCfgUTStrictWrite(newData, newLen, 0, 2);
            SSF_ASSERT(_SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, sizeof(_ssfCfgUTIn), 0) == 2);
            SSF_ASSERT((inLen == newLen) && (memcmp(_ssfCfgUTIn, newData, newLen) == 0));
            memset(&_ssfCfgUTFlashStats, 0, sizeof(_ssfCfgUTFlashStats));
        }
    }
    SSF_ASSERT((olds > 0) && (news > 0) && (nones > 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reads of blocks made by hand (C7-02): any length, ID, version and magic, with a    */
/* CRC that is right for them or one bit of the block changed after it, into a buffer of any     */
/* size. Read takes exactly the blocks that are good and fit, never reads past the sector, and   */
/* writes nothing past the buffer's size.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrictHostile(void)
{
    uint32_t r = 0x0c7002u;
    uint32_t goods = 0;
    uint32_t fits = 0;
    uint32_t pick[6];
    uint32_t round;
    uint32_t i;
    size_t dataSize;
    dataId_t id;
    dataId_t storedId;
    dataVersion_t version;
    dataVersion_t got;
    uint32_t magic;
    uint16_t len;
    uint16_t inLen;
    bool isGood;

    for (round = 0; round < 6000u; round++)
    {
        for (i = 0; i < 6u; i++)
        {
            r = (r * 1103515245u) + 12345u;
            pick[i] = r >> 8;
        }
        /* The length is mostly near the most data, the buffer mostly near the length */
        id = ((pick[0] & 1u) != 0) ? SSF_CFG_UT_LAST_ID : 0;
        len = (uint16_t)pick[1];
        if ((pick[0] & 6u) != 0) len = (uint16_t)(pick[1] % (SSF_CFG_UT_MAX_DATA + 1u));
        if ((pick[0] & 24u) == 0) len = (uint16_t)(SSF_CFG_UT_MAX_DATA + (pick[1] % 20u));
        dataSize = pick[2] % (sizeof(_ssfCfgUTIn) + 1u);
        if ((pick[0] & 32u) != 0)
        {
            dataSize = (size_t)len + (pick[2] % 3u);
            if (dataSize > 0) dataSize--;
            dataSize = SSF_CFG_UT_MIN(dataSize, sizeof(_ssfCfgUTIn));
        }
        storedId = ((pick[3] % 8u) == 0) ? (dataId_t)(pick[3] >> 3) : id;
        version = (dataVersion_t)(pick[4] & 0x7fffu);
        if (((pick[4] >> 16) % 8u) == 0) version = (dataVersion_t)(-1 - (int32_t)version);
        magic = ((pick[5] % 8u) == 0) ? pick[5] : SSF_CFG_MAGIC;

        _SSFCfgUTStrictCraft(id, storedId, len, version, magic);
        isGood = (storedId == id) && (version >= 0) && (magic == SSF_CFG_MAGIC) &&
                 (len <= SSF_CFG_UT_MAX_DATA);
        if (((pick[5] >> 8) % 8u) == 0)
        {
            i = SSF_CFG_UT_HEADER_SIZE + SSF_CFG_UT_MIN((uint32_t)len, SSF_CFG_UT_MAX_DATA);
            i = (pick[2] >> 4) % (i * 8u);
            _ssfCfgUTFlash[_SSFCfgUTSlot(id)][i / 8u] ^= (uint8_t)(1u << (i % 8u));
            isGood = false;
        }
        if (isGood) goods++;

        memset(_ssfCfgUTIn, 0xa5, sizeof(_ssfCfgUTIn));
        inLen = 0xa5a5u;
        got = _SSFCfgUTStrictRead(_ssfCfgUTIn, &inLen, dataSize, id);
        if (isGood && (len <= dataSize))
        {
            SSF_ASSERT((got == version) && (inLen == len));
            i = (uint32_t)_SSFCfgUTSlot(id);
            SSF_ASSERT(memcmp(_ssfCfgUTIn, &_ssfCfgUTFlash[i][SSF_CFG_UT_HEADER_SIZE], len) == 0);
            fits++;
        }
        else SSF_ASSERT((got == SSF_CFG_DATA_VERSION_INVALID) && (inLen == 0xa5a5u));
        for (i = (uint32_t)dataSize; i < sizeof(_ssfCfgUTIn); i++)
        { SSF_ASSERT(_ssfCfgUTIn[i] == 0xa5u); }
        _SSFCfgUTStrictCheck(0, 0);
    }
    SSF_ASSERT((fits > 0) && (goods > fits) && (round > goods));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests ssfcfg on the strict flash port: every sector starts as never erased, all bits 0,  */
/* so a program without an erase before it is a fault. In builds with thread support the lock is */
/* made once by Init, free between calls and destroyed by DeInit.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTStrict(void)
{
    memset(_ssfCfgUTFlash, 0x00, sizeof(_ssfCfgUTFlash));
    memset(_ssfCfgUTFlashState, SSF_CFG_UT_FLASH_FULL, sizeof(_ssfCfgUTFlashState));
    memset(&_ssfCfgUTFlashStats, 0, sizeof(_ssfCfgUTFlashStats));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(_ssfCfgUTMutexCount == 0);
    _SSFCfgUTStrictInit();
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    _SSFCfgUTStrictCheck(0, 0);

    _SSFCfgUTStrictFaults();
    _SSFCfgUTStrictMaxLen();
    _SSFCfgUTStrictBadBlock();
    _SSFCfgUTStrictFormat();
    _SSFCfgUTStrictReadTries();
    _SSFCfgUTStrictDeadRead();
    _SSFCfgUTStrictCut();
    _SSFCfgUTStrictHostile();

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    _SSFCfgUTStrictDeInit();
    SSF_ASSERT(_ssfCfgUTMutexCount == 0);
    SSF_ASSERT(_ssfCfgUTLockDepth == 0);
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
}

#if SSF_CFG_ENABLE_STORAGE_RAM == 1
/* Data longer than one chunk of Write's check, which differs after the first chunk only; in a  */
/* sector of 1 chunk, the most data.                                                             */
#define SSF_CFG_UT_LONG \
    SSF_CFG_UT_MIN(SSF_CFG_WRITE_CHECK_CHUNK_SIZE + 8u, SSF_CFG_UT_MAX_DATA)

/* Under 5 data bytes no 2 blocks of one length have one CRC-32 */
#if SSF_CFG_MAX_STORAGE_SIZE >= 21

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that new data is stored when its CRC-32 is that of the stored data (CFG-1).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTSameCRC(void)
{
    /* The CRC-32 polynomial: changing these bits of any data leaves its CRC as it was */
    static const uint8_t poly[] = { 0x41u, 0x06u, 0x71u, 0xdbu, 0x01u };
    static uint8_t old[SSF_CFG_UT_LONG];
    static uint8_t data[SSF_CFG_UT_LONG];
    static uint8_t in[SSF_CFG_UT_LONG];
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

#endif /* SSF_CFG_MAX_STORAGE_SIZE */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a read rejects a block with any one bit of its header, CRC or data flipped    */
/* (CFG-3), and that writing the same data repairs it (CFG-2).                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCfgUTFlippedBit(void)
{
    uint8_t data[SSF_CFG_UT_MIN(4u, SSF_CFG_UT_MAX_DATA)];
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
    uint8_t data[SSF_CFG_UT_LEN40];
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
    uint8_t data[SSF_CFG_UT_LEN40];
    /* Reads of an unchanged write's check: the header and each data chunk */
    uint32_t reads = 1u + ((SSF_CFG_UT_LEN40 + SSF_CFG_WRITE_CHECK_CHUNK_SIZE - 1u) /
                           SSF_CFG_WRITE_CHECK_CHUNK_SIZE);
    uint8_t n;
    uint8_t i;

    for (i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i + 5u);
    (void)SSFCfgWrite(data, sizeof(data), 0, 9);
    for (n = 1; (n <= 3u) && (n <= reads); n++)
    {
        /* Read n of the call is wrong once: 1 the header, 2 and 3 a data chunk */
        _ssfCfgReadFaultForTest = n;
        SSF_ASSERT(SSFCfgWrite(data, sizeof(data), 0, 9) == false);
        SSF_ASSERT(_ssfCfgReadFaultForTest == 0);
    }
    data[sizeof(data) - 1u] ^= 0x10u;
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
    /* Shorter than the most data, so that a byte of the sector lies past the block */
    uint16_t len = (uint16_t)SSF_CFG_UT_MIN(40u, SSF_CFG_UT_MAX_DATA - 1u);
    uint16_t newLen = (uint16_t)((len > 0) ? (len - 1u) : 1u);
    uint8_t data[40];
    uint8_t in[64];
    uint16_t inLen;
    uint8_t i;

    for (i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i + 7u);
    (void)SSFCfgWrite(data, len, 0, 4);
    /* A mark past the block shows an erase of the sector */
    _ssfCfgStorageRAM[0][SSF_CFG_MAX_STORAGE_SIZE - 1u] = 0x00u;
    SSF_ASSERT(SSFCfgWrite(data, len, 0, 4) == false);
    SSF_ASSERT(_ssfCfgStorageRAM[0][SSF_CFG_MAX_STORAGE_SIZE - 1u] == 0x00u);
    SSFCfgRewrite(data, len, 0, 4);
    SSF_ASSERT(_ssfCfgStorageRAM[0][SSF_CFG_MAX_STORAGE_SIZE - 1u] == 0xffu);
    SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == 4);
    SSF_ASSERT((inLen == len) && (memcmp(in, data, len) == 0));
    SSF_ASSERT(SSFCfgWrite(data, len, 0, 4) == false);

    /* New data and version */
    data[0] ^= 0xffu;
    SSFCfgRewrite(data, newLen, 0, 5);
    SSF_ASSERT(SSFCfgRead(in, &inLen, sizeof(in), 0) == 5);
    SSF_ASSERT((inLen == newLen) && (memcmp(in, data, inLen) == 0));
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
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 0) == false);

/* A sector of 5 data bytes or fewer has no block that is 5 shorter and not the empty one below */
#if SSF_CFG_MAX_STORAGE_SIZE > 21
    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN - 5u, 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN - 5u);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN - 5u, 0, 0) == false);
#endif /* SSF_CFG_MAX_STORAGE_SIZE */

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, 0, 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == 0);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, 0, 0, 0) == false);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 0));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 0);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 0) == false);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 1));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 1);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 1) == false);

    /* Zero both bytes of header dataLen so the corruption is the same on either byte order */
    _ssfCfgStorageRAM[0][0] = 0;
    _ssfCfgStorageRAM[0][1] = 0;
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == SSF_CFG_DATA_VERSION_INVALID);

    memset(data1, 0x01, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 1));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 1);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 1) == false);

#if SSF_CFG_MAX_SECTORS > 1 /* With 1 sector there is no second block */
    memset(data1, 0x11, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 1, 2));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 1) == 2);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 1, 2) == false);
#endif /* SSF_CFG_MAX_SECTORS */

    memset(data1, 0x01, sizeof(data1));
    memset(data2, 0x02, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 1);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 1) == false);
#if SSF_CFG_MAX_SECTORS > 1
    memset(data1, 0x11, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 1, 2) == false);
#endif /* SSF_CFG_MAX_SECTORS */

    /* Read with dataSize too small for stored data */
    memset(data1, 0xAA, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 3));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, SSF_CFG_UT_LEN - 1u, 0) ==
               SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, 0, 0) == SSF_CFG_DATA_VERSION_INVALID);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, SSF_CFG_UT_LEN, 0) == 3);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);

    /* Read from pristine/erased sector (never written, all 0xFF) */
    memset(_ssfCfgStorageRAM[SSF_CFG_UT_LAST_ID], 0xFF, SSF_CFG_MAX_STORAGE_SIZE);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), SSF_CFG_UT_LAST_ID) ==
               SSF_CFG_DATA_VERSION_INVALID);
    /* All zeros is also invalid (magic won't match) */
    memset(_ssfCfgStorageRAM[SSF_CFG_UT_LAST_ID], 0x00, SSF_CFG_MAX_STORAGE_SIZE);
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), SSF_CFG_UT_LAST_ID) ==
               SSF_CFG_DATA_VERSION_INVALID);

    /* Write different data to same sector overwrites previous */
    memset(data1, 0xBB, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 4));
    memset(data1, 0xCC, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 4));
    memset(data2, 0, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 4);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(data2[0] == 0xCC);

    /* Write same data but different version succeeds (returns true) */
    memset(data1, 0xDD, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 5));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 5) == false);
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 6));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 6);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);

    /* Write different data same id/version succeeds (data changed, CRC differs) */
    memset(data1, 0xEE, sizeof(data1));
    SSF_ASSERT(SSFCfgWrite(data1, SSF_CFG_UT_LEN, 0, 6));
    memset(data2, 0, sizeof(data2));
    SSF_ASSERT(SSFCfgRead(data2, &data2Len, sizeof(data2), 0) == 6);
    SSF_ASSERT(data2Len == SSF_CFG_UT_LEN);
    SSF_ASSERT(memcmp(data1, data2, data2Len) == 0);
    SSF_ASSERT(data2[0] == 0xEE);

#if SSF_CFG_MAX_STORAGE_SIZE >= 21
    _SSFCfgUTSameCRC();
#endif /* SSF_CFG_MAX_STORAGE_SIZE */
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
