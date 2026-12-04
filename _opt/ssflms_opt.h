/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssflms configuration                                                */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_LMS_OPT_H_INCLUDE
#define SSF_LMS_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* 1 accepts the RFC 8554 SHA-256 M32 / N32 typecodes, 0 leaves them out; with every family 0  */
/* ssflms compiles to nothing (ssflms.md).                                                       */
#define SSF_LMS_CONFIG_ENABLE_SHA256_M32 (1u)

/* Most HSS levels accepted in a public key and signature, 1..8 (RFC 8554 section 6)           */
#define SSF_LMS_CONFIG_MAX_LEVELS (8u)

#ifdef __cplusplus
}
#endif

#endif /* SSF_LMS_OPT_H_INCLUDE */
