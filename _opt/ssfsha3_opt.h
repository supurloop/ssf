/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfsha3 configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_SHA3_OPT_H_INCLUDE
#define SSF_SHA3_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* 1 builds ssfsha3, 0 compiles it to nothing (ssfsha3.md) */
#define SSF_SHA3_CONFIG_ENABLE (1u)

/* 1 uses the fused-round Keccak-f[1600]: 2x faster or more, 0.9-1.2 KB more flash (ssfsha3.md) */
#define SSF_SHA3_CONFIG_FAST_PERMUTATION (0u)

#ifdef __cplusplus
}
#endif

#endif /* SSF_SHA3_OPT_H_INCLUDE */
