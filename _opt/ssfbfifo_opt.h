/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfbfifo configuration                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_BFIFO_OPT_H_INCLUDE
#define SSF_BFIFO_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Define the maximum fifo size. */
#ifndef SSF_BFIFO_CONFIG_MAX_BFIFO_SIZE
#define SSF_BFIFO_CONFIG_MAX_BFIFO_SIZE (255UL)
#endif

/* Runtime fifo sizes: any up to the maximum, only 255, or 2^n - 1 up to the maximum */
#define SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE_ANY         (0u)
#define SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE_255         (1u)
#define SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE_POW2_MINUS1 (2u)

/* Define the allowed runtime fifo size. */
#ifndef SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE
#define SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE (SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE_255)
#endif

/* Enable or disable the multi-byte fifo interface. */
#ifndef SSF_BFIFO_MULTI_BYTE_ENABLE
#define SSF_BFIFO_MULTI_BYTE_ENABLE                     (1u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_BFIFO_OPT_H_INCLUDE */
