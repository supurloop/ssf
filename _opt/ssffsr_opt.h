/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssffsr configuration                                                */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_FSR_OPT_H_INCLUDE
#define SSF_FSR_OPT_H_INCLUDE

#include "ssfport.h"        /* SSF_CONFIG_FSR_UNIT_TEST, SSF_CONFIG_ENABLE_THREAD_SUPPORT */

#ifdef __cplusplus
extern "C" {
#endif

/* Options are independent of ssffs's (wip/stream_plan.txt S13); set both on a shared device. */

/* Erase sector size of the NOR device, bytes; a multiple of SSF_FSR_PROGRAM_UNIT */
#ifndef SSF_FSR_SECTOR_SIZE
#define SSF_FSR_SECTOR_SIZE         (65536ul)
#endif

/* Smallest programmable unit of the device, bytes: 1, 2, 4, 8 or 16 */
#ifndef SSF_FSR_PROGRAM_UNIT
#define SSF_FSR_PROGRAM_UNIT        (1u)
#endif

/* Largest record SSFFSRAppend() accepts, bytes (S05) */
#ifndef SSF_FSR_MAX_RECORD
#define SSF_FSR_MAX_RECORD          (4096u)
#endif

/* Stack buffer used for chunked flash reads and copies, bytes; at most 15872, the largest whose */
/* SSF_FSR_STACK_WIPE_SIZE default is within that option's limit                                 */
#ifndef SSF_FSR_WORK_BUF_SIZE
#define SSF_FSR_WORK_BUF_SIZE       (64u)
#endif

/* Consumers whose service cursors each volume tracks (S18) */
#ifndef SSF_FSR_MAX_CONSUMERS
#define SSF_FSR_MAX_CONSUMERS       (1u)
#endif

/* 1 to compile in record encryption and authentication (S08), else 0 */
#ifndef SSF_FSR_ENABLE_ENCRYPTION
#if SSF_CONFIG_FSR_UNIT_TEST == 1
#define SSF_FSR_ENABLE_ENCRYPTION   (1u)   /* The unit test covers the encrypted path */
#else
#define SSF_FSR_ENABLE_ENCRYPTION   (0u)
#endif
#endif

/* 1 to use the ssffssim NOR simulator as the port, 0 to define the SSF_FSR_PORT_ macros */
#ifndef SSF_FSR_ENABLE_STORAGE_SIM
#define SSF_FSR_ENABLE_STORAGE_SIM  (1u)
#endif
#if SSF_FSR_ENABLE_STORAGE_SIM == 0
/* bool SSF_FSR_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)            */
/* bool SSF_FSR_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)  */
/* bool SSF_FSR_PORT_ERASE_START(void *ctx, uint32_t offset): false on failure             */
/* bool SSF_FSR_PORT_IS_BUSY(void *ctx): true while erasing; READ/PROGRAM wait             */
#endif

/* Bytes of dead stack an encrypted volume's calls zero before they return, 0 to not zero any: */
/* compilers spill key words that no wipe in the source can name (FS-38). A multiple of 8. It   */
/* grows with the work buffer, which lies above the frames that hold them (F8-03).             */
#ifndef SSF_FSR_STACK_WIPE_SIZE
#define SSF_FSR_STACK_WIPE_SIZE \
    (2304u + ((SSF_FSR_WORK_BUF_SIZE > 64u) ? (((SSF_FSR_WORK_BUF_SIZE - 63u) / 2u) * 8u) : 0u))
#endif

/* 1 to run the decay unit test on every bit of its volume (slow), else 0 (stream_plan 21) */
#ifndef SSF_FSR_EXHAUSTIVE_UNIT_TEST
#define SSF_FSR_EXHAUSTIVE_UNIT_TEST (0u)
#endif

/* 1 to run the long endurance unit test and print its report (slow), else 0 (stream_plan 22) */
#ifndef SSF_FSR_ENDURANCE_TEST
#define SSF_FSR_ENDURANCE_TEST (0u)
#endif

/* Volume lock (stream_plan 18, as ssffs D51, D52): one mutex per mounted volume, held for each */
/* whole call; empty without thread support. The member is declared only with thread support.   */
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
#define SSF_FSR_THREAD_SYNC_DECLARATION SSF_MUTEX_DECLARATION(mutex)
#define SSF_FSR_THREAD_SYNC_INIT(vol) SSF_MUTEX_INIT(((vol)->mutex))
#define SSF_FSR_THREAD_SYNC_DEINIT(vol) SSF_MUTEX_DEINIT(((vol)->mutex))
#define SSF_FSR_THREAD_SYNC_ACQUIRE(vol) SSF_MUTEX_ACQUIRE(((vol)->mutex))
#define SSF_FSR_THREAD_SYNC_RELEASE(vol) SSF_MUTEX_RELEASE(((vol)->mutex))
#else /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
#define SSF_FSR_THREAD_SYNC_INIT(vol)
#define SSF_FSR_THREAD_SYNC_DEINIT(vol)
#define SSF_FSR_THREAD_SYNC_ACQUIRE(vol)
#define SSF_FSR_THREAD_SYNC_RELEASE(vol)
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

#if (SSF_FSR_PROGRAM_UNIT != 1u) && (SSF_FSR_PROGRAM_UNIT != 2u) && \
    (SSF_FSR_PROGRAM_UNIT != 4u) && (SSF_FSR_PROGRAM_UNIT != 8u) && (SSF_FSR_PROGRAM_UNIT != 16u)
#error SSF_FSR_PROGRAM_UNIT must be 1, 2, 4, 8 or 16.
#endif
#if (SSF_FSR_SECTOR_SIZE < 512ul) || (SSF_FSR_SECTOR_SIZE > 16777216ul) || \
    ((SSF_FSR_SECTOR_SIZE % SSF_FSR_PROGRAM_UNIT) != 0u)
#error SSF_FSR_SECTOR_SIZE must be 512..16777216 and a multiple of SSF_FSR_PROGRAM_UNIT.
#endif
#if (SSF_FSR_MAX_RECORD < 1u) || (SSF_FSR_MAX_RECORD > 65535ul) || \
    (SSF_FSR_MAX_RECORD >= SSF_FSR_SECTOR_SIZE)
#error SSF_FSR_MAX_RECORD must be 1..65535 and less than SSF_FSR_SECTOR_SIZE.
#endif
#if (SSF_FSR_WORK_BUF_SIZE < SSF_FSR_PROGRAM_UNIT) || (SSF_FSR_WORK_BUF_SIZE > 15872ul) || \
    ((SSF_FSR_WORK_BUF_SIZE % SSF_FSR_PROGRAM_UNIT) != 0u)
#error SSF_FSR_WORK_BUF_SIZE must be a multiple of SSF_FSR_PROGRAM_UNIT, at most 15872.
#endif
#if (SSF_FSR_MAX_CONSUMERS < 1u) || (SSF_FSR_MAX_CONSUMERS > 4u)
#error SSF_FSR_MAX_CONSUMERS must be 1..4.
#endif
/* The default passes 65536 only with a work buffer too large, reported above (C6-04) */
#if (SSF_FSR_WORK_BUF_SIZE <= 15872ul) && \
    ((SSF_FSR_STACK_WIPE_SIZE > 65536ul) || ((SSF_FSR_STACK_WIPE_SIZE % 8u) != 0u))
#error SSF_FSR_STACK_WIPE_SIZE must be 0..65536 and a multiple of 8.
#endif
#if (SSF_FSR_ENABLE_ENCRYPTION != 0u) && (SSF_FSR_ENABLE_ENCRYPTION != 1u)
#error SSF_FSR_ENABLE_ENCRYPTION must be 0 or 1.
#endif
#if (SSF_FSR_ENABLE_STORAGE_SIM != 0u) && (SSF_FSR_ENABLE_STORAGE_SIM != 1u)
#error SSF_FSR_ENABLE_STORAGE_SIM must be 0 or 1.
#endif
#if (SSF_FSR_EXHAUSTIVE_UNIT_TEST != 0u) && (SSF_FSR_EXHAUSTIVE_UNIT_TEST != 1u)
#error SSF_FSR_EXHAUSTIVE_UNIT_TEST must be 0 or 1.
#endif
#if (SSF_FSR_ENDURANCE_TEST != 0u) && (SSF_FSR_ENDURANCE_TEST != 1u)
#error SSF_FSR_ENDURANCE_TEST must be 0 or 1.
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_FSR_OPT_H_INCLUDE */
