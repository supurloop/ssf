/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfgobj configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_GOBJ_OPT_H_INCLUDE
#define SSF_GOBJ_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum tree depth (root is 0); every node counts, so values nest at most this deep - 1. */
#ifndef SSF_GOBJ_CONFIG_MAX_IN_DEPTH
#define SSF_GOBJ_CONFIG_MAX_IN_DEPTH (4u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_GOBJ_OPT_H_INCLUDE */
