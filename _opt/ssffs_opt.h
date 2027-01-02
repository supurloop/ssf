/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssffs configuration                                                 */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_FS_OPT_H_INCLUDE
#define SSF_FS_OPT_H_INCLUDE

#include "ssfport.h"        /* SSF_CONFIG_ENABLE_THREAD_SUPPORT, SSF_MUTEX_* */

#ifdef __cplusplus
extern "C" {
#endif

/* Erase sector size of the NOR device, bytes; a multiple of 4 and of SSF_FS_PROGRAM_UNIT */
#ifndef SSF_FS_SECTOR_SIZE
#define SSF_FS_SECTOR_SIZE          (65536u)
#endif

/* Smallest programmable unit of the device, bytes: 1, 2, 4, 8 or 16 */
#ifndef SSF_FS_PROGRAM_UNIT
#define SSF_FS_PROGRAM_UNIT         (1u)
#endif

/* Most files in any volume; sizes the RAM index in SSFFSVol_t and each sector's directory */
#ifndef SSF_FS_MAX_FILES
#define SSF_FS_MAX_FILES            (32u)
#endif

/* Stack buffer for chunked flash reads, compares and copies; the longest program, bytes */
#ifndef SSF_FS_WORK_BUF_SIZE
#define SSF_FS_WORK_BUF_SIZE        (256u)
#endif

/* Most programs a sector takes between erases, 0 for no limit (NOR). Over ssfnand: its block's */
/* pages less 2, with SSF_FS_WORK_BUF_SIZE what one page holds. A sector is then full when its   */
/* bytes or its programs run out.                                                                */
#ifndef SSF_FS_SECTOR_PROGRAMS
#define SSF_FS_SECTOR_PROGRAMS      (0u)
#endif

/* 1 to compile in AES-SIV file encryption, else 0 */
#ifndef SSF_FS_ENABLE_ENCRYPTION
#define SSF_FS_ENABLE_ENCRYPTION    (1u)
#endif

/* Bytes of dead stack an encrypted volume's calls zero before they return, 0 to not zero any: */
/* compilers spill key words that no wipe in the source can name. A multiple of 8.              */
#ifndef SSF_FS_STACK_WIPE_SIZE
#define SSF_FS_STACK_WIPE_SIZE \
    (1536ul + (((SSF_FS_WORK_BUF_SIZE + 7ul) / 8ul) * 16ul) + (SSF_FS_MAX_FILES * 32ul))
#endif

/* 1 to use the ssffssim NOR simulator as the port, 0 to define the SSF_FS_PORT_ macros */
#ifndef SSF_FS_ENABLE_STORAGE_SIM
#define SSF_FS_ENABLE_STORAGE_SIM   (1u)
#endif
#if SSF_FS_ENABLE_STORAGE_SIM == 0
/* bool SSF_FS_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)            */
/* bool SSF_FS_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)  */
/* bool SSF_FS_PORT_ERASE(void *ctx, uint32_t offset): returns when done, false if failed */
#endif

/* Most unreadable units one ssffssim instance can simulate at once */
#ifndef SSF_FS_SIM_MAX_UNREADABLE
#define SSF_FS_SIM_MAX_UNREADABLE   (8u)
#endif

#if (SSF_FS_PROGRAM_UNIT != 1u) && (SSF_FS_PROGRAM_UNIT != 2u) && \
    (SSF_FS_PROGRAM_UNIT != 4u) && (SSF_FS_PROGRAM_UNIT != 8u) && (SSF_FS_PROGRAM_UNIT != 16u)
#error SSF_FS_PROGRAM_UNIT must be 1, 2, 4, 8 or 16.
#endif
#if (SSF_FS_SECTOR_SIZE < 512u) || (SSF_FS_SECTOR_SIZE > 65536u) || \
    ((SSF_FS_SECTOR_SIZE % SSF_FS_PROGRAM_UNIT) != 0u) || ((SSF_FS_SECTOR_SIZE % 4u) != 0u)
#error SSF_FS_SECTOR_SIZE must be 512..65536 and a multiple of 4 and of SSF_FS_PROGRAM_UNIT.
#endif
/* The directory counts files in 16 bits */
#if (SSF_FS_MAX_FILES < 1u) || (SSF_FS_MAX_FILES > 32767u)
#error SSF_FS_MAX_FILES must be 1..32767.
#endif
#if (SSF_FS_WORK_BUF_SIZE < SSF_FS_PROGRAM_UNIT) || \
    ((SSF_FS_WORK_BUF_SIZE % SSF_FS_PROGRAM_UNIT) != 0u)
#error SSF_FS_WORK_BUF_SIZE must be a multiple of SSF_FS_PROGRAM_UNIT.
#endif
#if SSF_FS_SECTOR_PROGRAMS > 65535u
#error SSF_FS_SECTOR_PROGRAMS must be 0..65535.
#endif
#if (SSF_FS_ENABLE_STORAGE_SIM != 0u) && (SSF_FS_ENABLE_STORAGE_SIM != 1u)
#error SSF_FS_ENABLE_STORAGE_SIM must be 0 or 1.
#endif
#if (SSF_FS_SIM_MAX_UNREADABLE < 1u) || (SSF_FS_SIM_MAX_UNREADABLE > 255u)
#error SSF_FS_SIM_MAX_UNREADABLE must be 1..255.
#endif
#if (SSF_FS_STACK_WIPE_SIZE > 4194304ul) || ((SSF_FS_STACK_WIPE_SIZE % 8u) != 0u)
#error SSF_FS_STACK_WIPE_SIZE must be 0..4194304 and a multiple of 8.
#endif
#if (SSF_FS_ENABLE_ENCRYPTION != 0u) && (SSF_FS_ENABLE_ENCRYPTION != 1u)
#error SSF_FS_ENABLE_ENCRYPTION must be 0 or 1.
#endif

/* Volume lock: one mutex per mounted volume, held for each whole call; empty */
/* without thread support. The member is declared only with thread support.   */
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
#define SSF_FS_THREAD_SYNC_DECLARATION SSF_MUTEX_DECLARATION(mutex)
#define SSF_FS_THREAD_SYNC_INIT(vol) SSF_MUTEX_INIT(((vol)->mutex))
#define SSF_FS_THREAD_SYNC_DEINIT(vol) SSF_MUTEX_DEINIT(((vol)->mutex))
#define SSF_FS_THREAD_SYNC_ACQUIRE(vol) SSF_MUTEX_ACQUIRE(((vol)->mutex))
#define SSF_FS_THREAD_SYNC_RELEASE(vol) SSF_MUTEX_RELEASE(((vol)->mutex))
#else /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
#define SSF_FS_THREAD_SYNC_INIT(vol)
#define SSF_FS_THREAD_SYNC_DEINIT(vol)
#define SSF_FS_THREAD_SYNC_ACQUIRE(vol)
#define SSF_FS_THREAD_SYNC_RELEASE(vol)
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

#ifdef __cplusplus
}
#endif

#endif /* SSF_FS_OPT_H_INCLUDE */
