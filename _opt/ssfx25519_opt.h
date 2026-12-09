/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfx25519 configuration                                             */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_X25519_OPT_H_INCLUDE
#define SSF_X25519_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* 1 scrubs ladder residue from the stack after each call, 0 skips it (ssfx25519.md) */
#ifndef SSF_X25519_CONFIG_ENABLE_STACK_SCRUB
#define SSF_X25519_CONFIG_ENABLE_STACK_SCRUB (1u)
#endif

/* Bytes the scrub zeroes; must cover the ladder call chain (see ssfx25519.md) */
#ifndef SSF_X25519_CONFIG_STACK_SCRUB_SIZE
#define SSF_X25519_CONFIG_STACK_SCRUB_SIZE   (1536u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_X25519_OPT_H_INCLUDE */
