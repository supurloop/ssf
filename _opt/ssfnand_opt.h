/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfnand configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_NAND_OPT_H_INCLUDE
#define SSF_NAND_OPT_H_INCLUDE

#include "ssfport.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 1 to use the ssfnandsim NAND simulator as the port, 0 to define the SSF_NAND_PORT_ macros */
#ifndef SSF_NAND_ENABLE_STORAGE_SIM
#define SSF_NAND_ENABLE_STORAGE_SIM (1u)
#endif
#if SSF_NAND_ENABLE_STORAGE_SIM == 0
/* bool SSF_NAND_PORT_READ(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut,      */
/*                         uint8_t *spareOut, SSFNANDEcc_t *eccOut, uint8_t *bitsOut)       */
/* bool SSF_NAND_PORT_PROGRAM(void *ctx, uint16_t block, uint16_t page, const uint8_t *data, */
/*                            const uint8_t *spare): spare NULL programs all 0xFF           */
/* bool SSF_NAND_PORT_ERASE(void *ctx, uint16_t block): blocks until done                   */
#endif

/* Most NAND blocks one instance manages (RAM: 7 bytes each) */
#ifndef SSF_NAND_MAX_BLOCKS
#define SSF_NAND_MAX_BLOCKS         (1024u)
#endif

/* Most pages per block (RAM: 6 bytes per page per virtual sector, the log index) */
#ifndef SSF_NAND_MAX_PAGES_PER_BLOCK
#define SSF_NAND_MAX_PAGES_PER_BLOCK (64u)
#endif

/* Largest page data and spare sizes (RAM: two page buffers) */
#ifndef SSF_NAND_MAX_PAGE_SIZE
#define SSF_NAND_MAX_PAGE_SIZE      (2048u)
#endif
#ifndef SSF_NAND_MAX_SPARE_SIZE
#define SSF_NAND_MAX_SPARE_SIZE     (64u)
#endif

/* Most virtual sectors over all partitions, and most partitions */
#ifndef SSF_NAND_MAX_SECTORS
#define SSF_NAND_MAX_SECTORS        (32u)
#endif
#ifndef SSF_NAND_MAX_PARTS
#define SSF_NAND_MAX_PARTS          (2u)
#endif

/* Blocks SSFNANDTask keeps erased ahead of allocation (plan 9.3, 9.4) */
#ifndef SSF_NAND_PRE_ERASED
#define SSF_NAND_PRE_ERASED         (2u)
#endif

/* Good blocks Format requires beyond one per virtual sector (plan ND10) */
#ifndef SSF_NAND_SPARE_BLOCKS
#define SSF_NAND_SPARE_BLOCKS       (24u)
#endif

/* Most injected bit errors one ssfnandsim instance tracks at once */
#ifndef SSF_NAND_SIM_MAX_ERRORS
#define SSF_NAND_SIM_MAX_ERRORS     (16u)
#endif

/* Most ECC codewords per page ssfnandsim supports */
#ifndef SSF_NAND_SIM_MAX_CODEWORDS
#define SSF_NAND_SIM_MAX_CODEWORDS  (16u)
#endif

#if (SSF_NAND_ENABLE_STORAGE_SIM != 0u) && (SSF_NAND_ENABLE_STORAGE_SIM != 1u)
#error SSF_NAND_ENABLE_STORAGE_SIM must be 0 or 1.
#endif
#if (SSF_NAND_MAX_BLOCKS < 2u) || (SSF_NAND_MAX_BLOCKS > 65534u)
#error SSF_NAND_MAX_BLOCKS must be 2..65534.
#endif
#if (SSF_NAND_MAX_PAGES_PER_BLOCK < 4u) || (SSF_NAND_MAX_PAGES_PER_BLOCK > 65535u)
#error SSF_NAND_MAX_PAGES_PER_BLOCK must be 4..65535.
#endif
#if (SSF_NAND_MAX_PAGE_SIZE < 512u) || (SSF_NAND_MAX_PAGE_SIZE > 16384u)
#error SSF_NAND_MAX_PAGE_SIZE must be 512..16384.
#endif
#if (SSF_NAND_MAX_SPARE_SIZE < 1u) || (SSF_NAND_MAX_SPARE_SIZE > 2048u)
#error SSF_NAND_MAX_SPARE_SIZE must be 1..2048.
#endif
#if (SSF_NAND_MAX_SECTORS < 1u) || (SSF_NAND_MAX_SECTORS > 65534u)
#error SSF_NAND_MAX_SECTORS must be 1..65534.
#endif
#if (SSF_NAND_MAX_PARTS < 1u) || (SSF_NAND_MAX_PARTS > 255u)
#error SSF_NAND_MAX_PARTS must be 1..255.
#endif
#if SSF_NAND_PRE_ERASED > 65534u
#error SSF_NAND_PRE_ERASED must be 0..65534.
#endif
#if SSF_NAND_SPARE_BLOCKS > 65533u
#error SSF_NAND_SPARE_BLOCKS must be 0..65533.
#endif
#if (SSF_NAND_SIM_MAX_ERRORS < 1u) || (SSF_NAND_SIM_MAX_ERRORS > 65535u)
#error SSF_NAND_SIM_MAX_ERRORS must be 1..65535.
#endif
#if (SSF_NAND_SIM_MAX_CODEWORDS < 1u) || (SSF_NAND_SIM_MAX_CODEWORDS > 16u)
#error SSF_NAND_SIM_MAX_CODEWORDS must be 1..16.
#endif

/* Instance lock (plan ND13): one mutex per mounted instance, held for each whole call; empty */
/* without thread support. The member is declared only with thread support.                  */
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
#define SSF_NAND_THREAD_SYNC_DECLARATION SSF_MUTEX_DECLARATION(mutex)
#define SSF_NAND_THREAD_SYNC_INIT(nand) SSF_MUTEX_INIT(((nand)->mutex))
#define SSF_NAND_THREAD_SYNC_DEINIT(nand) SSF_MUTEX_DEINIT(((nand)->mutex))
#define SSF_NAND_THREAD_SYNC_ACQUIRE(nand) SSF_MUTEX_ACQUIRE(((nand)->mutex))
#define SSF_NAND_THREAD_SYNC_RELEASE(nand) SSF_MUTEX_RELEASE(((nand)->mutex))
#else /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
#define SSF_NAND_THREAD_SYNC_INIT(nand)
#define SSF_NAND_THREAD_SYNC_DEINIT(nand)
#define SSF_NAND_THREAD_SYNC_ACQUIRE(nand)
#define SSF_NAND_THREAD_SYNC_RELEASE(nand)
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

#ifdef __cplusplus
}
#endif

#endif /* SSF_NAND_OPT_H_INCLUDE */
