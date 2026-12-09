/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfmpool configuration                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_MPOOL_OPT_H_INCLUDE
#define SSF_MPOOL_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Enable pool debug struct that tracks all blocks and who allocated them */
#ifndef SSF_MPOOL_DEBUG
#define SSF_MPOOL_DEBUG (0u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_MPOOL_OPT_H_INCLUDE */
