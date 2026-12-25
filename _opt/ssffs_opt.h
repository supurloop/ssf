/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssffs configuration                                                 */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_FS_OPT_H_INCLUDE
#define SSF_FS_OPT_H_INCLUDE

#include "ssfport.h"        /* SSF_CONFIG_ENABLE_THREAD_SUPPORT, SSF_MUTEX_* */

#ifdef __cplusplus
extern "C" {
#endif

/* Erase sector size of the NOR device, bytes; a multiple of SSF_FS_PROGRAM_UNIT */
#ifndef SSF_FS_SECTOR_SIZE
#define SSF_FS_SECTOR_SIZE          (4096u)
#endif

/* Smallest programmable unit of the device, bytes: 1, 2, 4, 8 or 16 */
#ifndef SSF_FS_PROGRAM_UNIT
#define SSF_FS_PROGRAM_UNIT         (1u)
#endif

/* Most sectors in any volume; sizes the per-sector state in SSFFSVol_t */
#ifndef SSF_FS_MAX_SECTORS
#define SSF_FS_MAX_SECTORS          (32u)
#endif

/* Most files in any volume; sizes the RAM index in SSFFSVol_t */
#ifndef SSF_FS_MAX_FILES
#define SSF_FS_MAX_FILES            (32u)
#endif

/* Largest file SSFFSWriteFile() accepts, bytes */
#ifndef SSF_FS_MAX_FILE_SIZE
#define SSF_FS_MAX_FILE_SIZE        (12288u)
#endif

/* Smallest file extent started in a partly used sector, bytes */
#ifndef SSF_FS_MIN_EXTENT
#define SSF_FS_MIN_EXTENT           (256u)
#endif

/* Stack buffer used for chunked flash reads, compares and copies, bytes */
#ifndef SSF_FS_WORK_BUF_SIZE
#define SSF_FS_WORK_BUF_SIZE        (64u)
#endif

/* 1 to compile in AES-SIV file encryption, else 0 */
#ifndef SSF_FS_ENABLE_ENCRYPTION
#if SSF_CONFIG_FS_UNIT_TEST == 1
#define SSF_FS_ENABLE_ENCRYPTION    (1u)   /* The unit test covers the encrypted path (D57) */
#else
#define SSF_FS_ENABLE_ENCRYPTION    (0u)
#endif
#endif

/* Bytes of dead stack an encrypted volume's calls zero before they return, 0 to not zero any: */
/* compilers spill key words that no wipe in the source can name (FS-38). A multiple of 8. It   */
/* grows with what lies above the frames that hold them: the work buffer (F8-03), Mount's 24    */
/* bytes for each file over 32 and the 12 bytes for each extent of a file over 5 (A7-01).       */
/* SSF_FS_MAX_EXTENTS is ssffs.h's, derived from the options; it is known where this is used.   */
/* The default stops at the option's limit, 65536 (about 2,650 files).                          */
#ifndef SSF_FS_STACK_WIPE_SIZE
#define SSF_FS_STACK_WIPE_WANT \
    (2560ul + ((SSF_FS_WORK_BUF_SIZE > 64u) ? (((SSF_FS_WORK_BUF_SIZE - 63u) / 2u) * 8u) : 0u) + \
     ((SSF_FS_MAX_FILES > 32u) ? ((SSF_FS_MAX_FILES - 32u) * 24u) : 0u) + \
     ((SSF_FS_MAX_EXTENTS > 5u) ? ((SSF_FS_MAX_EXTENTS - 5u) * 16u) : 0u))
#define SSF_FS_STACK_WIPE_SIZE \
    ((SSF_FS_STACK_WIPE_WANT > 65536ul) ? 65536ul : SSF_FS_STACK_WIPE_WANT)
#endif

/* 1 to run the decay unit test on every bit of its volume (slow), else 0 */
#ifndef SSF_FS_EXHAUSTIVE_UNIT_TEST
#define SSF_FS_EXHAUSTIVE_UNIT_TEST (0u)
#endif

/* 1 to run the long endurance unit test and print its report (slow), else 0 */
#ifndef SSF_FS_ENDURANCE_TEST
#define SSF_FS_ENDURANCE_TEST       (0u)
#endif

/* 1 to use the ssffssim NOR simulator as the port, 0 to define the SSF_FS_PORT_ macros */
#ifndef SSF_FS_ENABLE_STORAGE_SIM
#define SSF_FS_ENABLE_STORAGE_SIM   (1u)
#endif
#if SSF_FS_ENABLE_STORAGE_SIM == 0
/* bool SSF_FS_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)            */
/* bool SSF_FS_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)  */
/* bool SSF_FS_PORT_ERASE_START(void *ctx, uint32_t offset): false on failure             */
/* bool SSF_FS_PORT_IS_BUSY(void *ctx): true while erasing; READ/PROGRAM wait             */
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
    ((SSF_FS_SECTOR_SIZE % SSF_FS_PROGRAM_UNIT) != 0u)
#error SSF_FS_SECTOR_SIZE must be 512..65536 and a multiple of SSF_FS_PROGRAM_UNIT.
#endif
#if (SSF_FS_MAX_SECTORS < 2u) || (SSF_FS_MAX_SECTORS > 65535u)
#error SSF_FS_MAX_SECTORS must be 2..65535.
#endif
/* Index entries are numbered by int16_t */
#if (SSF_FS_MAX_FILES < 1u) || (SSF_FS_MAX_FILES > 32767u)
#error SSF_FS_MAX_FILES must be 1..32767.
#endif
#if SSF_FS_MAX_FILE_SIZE < 1u
#error SSF_FS_MAX_FILE_SIZE must be at least 1.
#endif
#if (SSF_FS_MIN_EXTENT < 1u) || (SSF_FS_MIN_EXTENT >= SSF_FS_SECTOR_SIZE)
#error SSF_FS_MIN_EXTENT must be 1..SSF_FS_SECTOR_SIZE - 1.
#endif
#if ((SSF_FS_MAX_FILE_SIZE / SSF_FS_MIN_EXTENT) + 2u) > 255u
#error SSF_FS_MAX_FILE_SIZE / SSF_FS_MIN_EXTENT + 2 must fit the 1-byte extent count (255).
#endif
#if (SSF_FS_WORK_BUF_SIZE < SSF_FS_PROGRAM_UNIT) || \
    ((SSF_FS_WORK_BUF_SIZE % SSF_FS_PROGRAM_UNIT) != 0u)
#error SSF_FS_WORK_BUF_SIZE must be a multiple of SSF_FS_PROGRAM_UNIT.
#endif
#if (SSF_FS_ENABLE_STORAGE_SIM != 0u) && (SSF_FS_ENABLE_STORAGE_SIM != 1u)
#error SSF_FS_ENABLE_STORAGE_SIM must be 0 or 1.
#endif
#if (SSF_FS_SIM_MAX_UNREADABLE < 1u) || (SSF_FS_SIM_MAX_UNREADABLE > 255u)
#error SSF_FS_SIM_MAX_UNREADABLE must be 1..255.
#endif
#if (SSF_FS_EXHAUSTIVE_UNIT_TEST != 0u) && (SSF_FS_EXHAUSTIVE_UNIT_TEST != 1u)
#error SSF_FS_EXHAUSTIVE_UNIT_TEST must be 0 or 1.
#endif
#if (SSF_FS_ENDURANCE_TEST != 0u) && (SSF_FS_ENDURANCE_TEST != 1u)
#error SSF_FS_ENDURANCE_TEST must be 0 or 1.
#endif
#if (SSF_FS_STACK_WIPE_SIZE > 65536ul) || ((SSF_FS_STACK_WIPE_SIZE % 8u) != 0u)
#error SSF_FS_STACK_WIPE_SIZE must be 0..65536 and a multiple of 8.
#endif
#if (SSF_FS_ENABLE_ENCRYPTION != 0u) && (SSF_FS_ENABLE_ENCRYPTION != 1u)
#error SSF_FS_ENABLE_ENCRYPTION must be 0 or 1.
#endif

/* Volume lock (D51, D52): one mutex per mounted volume, held for each whole call; empty     */
/* without thread support. The member is declared only with thread support.                  */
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
