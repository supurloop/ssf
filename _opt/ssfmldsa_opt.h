/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfmldsa configuration                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_MLDSA_OPT_H_INCLUDE
#define SSF_MLDSA_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* 1 builds the ML-DSA parameter set, 0 leaves it out; all 0 compiles ssfmldsa to nothing.   */
/* Any set enabled requires SSF_SHA3_CONFIG_ENABLE 1.                                        */
#define SSF_MLDSA_CONFIG_ENABLE_44 (0u)
#define SSF_MLDSA_CONFIG_ENABLE_65 (1u)
#define SSF_MLDSA_CONFIG_ENABLE_87 (1u)

/* 1 builds key generation and signing; 0 builds a verify-only module. */
#define SSF_MLDSA_CONFIG_ENABLE_SIGN (1u)

#ifdef __cplusplus
}
#endif

#endif /* SSF_MLDSA_OPT_H_INCLUDE */
