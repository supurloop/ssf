/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfgobj configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_GOBJ_OPT_H_INCLUDE
#define SSF_GOBJ_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum tree depth (root is 0); a value nests at most this deep - 1; 1..254. */
#ifndef SSF_GOBJ_CONFIG_MAX_IN_DEPTH
#define SSF_GOBJ_CONFIG_MAX_IN_DEPTH (4u)
#endif
#if (SSF_GOBJ_CONFIG_MAX_IN_DEPTH < 1u) || (SSF_GOBJ_CONFIG_MAX_IN_DEPTH > 254u)
#error SSF_GOBJ_CONFIG_MAX_IN_DEPTH must be 1..254.
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_GOBJ_OPT_H_INCLUDE */
