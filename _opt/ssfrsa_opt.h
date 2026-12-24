/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfrsa configuration                                                */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_RSA_OPT_H_INCLUDE
#define SSF_RSA_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* ssfrsa key sizes; with all three 0u ssfrsa compiles to nothing. Each size requires            */
/* SSF_BN_CONFIG_MAX_BITS to be at least twice the modulus width, for products. Disabling unused */
/* sizes shrinks the public-key validator's accepted set and lets the linker drop unused KeyGen  */
/* retry-budget code.                                                                            */
#ifndef SSF_RSA_CONFIG_ENABLE_2048
#define SSF_RSA_CONFIG_ENABLE_2048           (1u)
#endif
#ifndef SSF_RSA_CONFIG_ENABLE_3072
#define SSF_RSA_CONFIG_ENABLE_3072           (1u)
#endif
#ifndef SSF_RSA_CONFIG_ENABLE_4096
#define SSF_RSA_CONFIG_ENABLE_4096           (1u)
#endif

/* ssfrsa features */
#ifndef SSF_RSA_CONFIG_ENABLE_KEYGEN
#define SSF_RSA_CONFIG_ENABLE_KEYGEN         (1u)
#endif
#ifndef SSF_RSA_CONFIG_ENABLE_PKCS1_V15
#define SSF_RSA_CONFIG_ENABLE_PKCS1_V15      (1u)
#endif
#ifndef SSF_RSA_CONFIG_ENABLE_PSS
#define SSF_RSA_CONFIG_ENABLE_PSS            (1u)
#endif
/* Smallest modulus, in bits, the verify functions accept a key with (they also refuse an even */
/* exponent or one below 3). At least 1024; lower it only to check trusted legacy signatures.  */
#ifndef SSF_RSA_CONFIG_VERIFY_MIN_BITS
#define SSF_RSA_CONFIG_VERIFY_MIN_BITS       (2048u)
#endif
#ifndef SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS
#define SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS   (5u)
#endif
/* Floor from FIPS 186-5 Table B.1 (Miller-Rabin only, error 2^-112 / 2^-128 / 2^-144): 5      */
/* rounds for the 1024-bit primes of 2048-bit keys, 4 for those of 3072- and 4096-bit keys     */
#if (SSF_RSA_CONFIG_ENABLE_2048 == 1) && (SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS < 5u)
#error SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS must be at least 5 with 2048-bit keys enabled
#elif SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS < 4u
#error SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS must be at least 4
#endif

/* Bytes added to the stack scrub at the end of each sign / keygen entry point. The            */
/* scrub is sized to the stack the ssfbn calls below the entry point use, as measured with      */
/* Cortex-M4 GCC -Os; other compilers and flags can use more (GCC, sign / keygen: M4 -O2 0 /   */
/* 80 B, M0+ -Os 56 / 96 B, M0+ -O2 72 / 216 B), so set 224u there to scrub it all, at the     */
/* cost of that much more peak stack. With -flto more is inlined into the deep chains and 224u */
/* does not cover M0+ (sign: M4 -O3 152 B, M0+ -Os 272 B, M0+ -O3 648 B; keygen on M0+ with     */
/* SSF_BN_MODEXP_WIN_K below 4: -Os 232 B, -O2 576 B); measure an LTO build of your own.        */
#ifndef SSF_RSA_CONFIG_STACK_SCRUB_MARGIN
#define SSF_RSA_CONFIG_STACK_SCRUB_MARGIN    (0u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_RSA_OPT_H_INCLUDE */
