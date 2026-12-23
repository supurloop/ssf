/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfubjson configuration                                             */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_UBJSON_OPT_H_INCLUDE
#define SSF_UBJSON_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Define the maximum parse depth, each opening { or [ starts a new depth level; 1..254. */
#ifndef SSF_UBJSON_CONFIG_MAX_IN_DEPTH
#define SSF_UBJSON_CONFIG_MAX_IN_DEPTH (4u)
#endif
#if (SSF_UBJSON_CONFIG_MAX_IN_DEPTH < 1u) || (SSF_UBJSON_CONFIG_MAX_IN_DEPTH > 254u)
#error SSF_UBJSON_CONFIG_MAX_IN_DEPTH must be 1..254.
#endif

/* Define the maximum JSON string length to be parsed. */
#ifndef SSF_UBJSON_CONFIG_MAX_IN_LEN
#define SSF_UBJSON_CONFIG_MAX_IN_LEN  (2047u)
#endif

/* Allow parser to return HPN type as a string instead of considering parse invalid. */
#ifndef SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING
#define SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING (1u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_UBJSON_OPT_H_INCLUDE */
