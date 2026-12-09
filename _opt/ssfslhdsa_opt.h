/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfslhdsa configuration                                             */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_SLHDSA_OPT_H_INCLUDE
#define SSF_SLHDSA_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Hash families verified, each 1 or 0: the six SLH-DSA-SHA2 sets and the six SLH-DSA-SHAKE     */
/* sets (FIPS 205 Table 2); SHAKE needs ssfsha3. Both 0: ssfslhdsa compiles to nothing.          */
#ifndef SSF_SLHDSA_CONFIG_ENABLE_SHA2
#define SSF_SLHDSA_CONFIG_ENABLE_SHA2 (1u)
#endif
#ifndef SSF_SLHDSA_CONFIG_ENABLE_SHAKE
#define SSF_SLHDSA_CONFIG_ENABLE_SHAKE (1u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_SLHDSA_OPT_H_INCLUDE */
