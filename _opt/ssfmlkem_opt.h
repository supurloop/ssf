/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfmlkem configuration                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_MLKEM_OPT_H_INCLUDE
#define SSF_MLKEM_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* 1 builds the ML-KEM parameter set, 0 leaves it out; all 0 compiles ssfmlkem to nothing.   */
/* Any set enabled requires SSF_SHA3_CONFIG_ENABLE 1 (ssfmlkem.md).                          */
#ifndef SSF_MLKEM_CONFIG_ENABLE_512
#define SSF_MLKEM_CONFIG_ENABLE_512 (0u)
#endif
#ifndef SSF_MLKEM_CONFIG_ENABLE_768
#define SSF_MLKEM_CONFIG_ENABLE_768 (1u)
#endif
#ifndef SSF_MLKEM_CONFIG_ENABLE_1024
#define SSF_MLKEM_CONFIG_ENABLE_1024 (1u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_MLKEM_OPT_H_INCLUDE */
