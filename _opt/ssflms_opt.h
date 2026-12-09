/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssflms configuration                                                */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_LMS_OPT_H_INCLUDE
#define SSF_LMS_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Hash families accepted, each 1 or 0: SHA-256 (RFC 8554), SHA-256/192, SHAKE256/256 and     */
/* SHAKE256/192 (RFC 9858); the SHAKE families need ssfsha3. All 0: ssflms compiles to nothing. */
#ifndef SSF_LMS_CONFIG_ENABLE_SHA256_M32
#define SSF_LMS_CONFIG_ENABLE_SHA256_M32 (1u)
#endif
#ifndef SSF_LMS_CONFIG_ENABLE_SHA256_M24
#define SSF_LMS_CONFIG_ENABLE_SHA256_M24 (1u)
#endif
#ifndef SSF_LMS_CONFIG_ENABLE_SHAKE_M32
#define SSF_LMS_CONFIG_ENABLE_SHAKE_M32 (1u)
#endif
#ifndef SSF_LMS_CONFIG_ENABLE_SHAKE_M24
#define SSF_LMS_CONFIG_ENABLE_SHAKE_M24 (1u)
#endif

/* Most HSS levels accepted in a public key and signature, 1..8 (RFC 8554 section 6)           */
#ifndef SSF_LMS_CONFIG_MAX_LEVELS
#define SSF_LMS_CONFIG_MAX_LEVELS (8u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_LMS_OPT_H_INCLUDE */
