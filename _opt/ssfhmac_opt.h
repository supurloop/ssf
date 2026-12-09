/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfhmac configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_HMAC_OPT_H_INCLUDE
#define SSF_HMAC_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* 1 adds the HMAC-SHA3 selectors (and so HKDF-SHA3); needs SSF_SHA3_CONFIG_ENABLE 1 */
/* (ssfhmac.md). 0 keeps ssfhmac free of ssfsha3: no SHA-3 code linked, 128-byte block. */
#ifndef SSF_HMAC_CONFIG_ENABLE_SHA3
#define SSF_HMAC_CONFIG_ENABLE_SHA3 (0u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_HMAC_OPT_H_INCLUDE */
