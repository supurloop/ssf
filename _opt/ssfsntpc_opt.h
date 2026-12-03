/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfsntpc configuration                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_SNTPC_OPT_H_INCLUDE
#define SSF_SNTPC_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Sizes include the NUL terminator; see ssfsntpc.md */

/* Maximum NTP servers in the Start options, 1..3 */
#ifndef SSF_SNTPC_CONFIG_MAX_SERVERS
#define SSF_SNTPC_CONFIG_MAX_SERVERS        (3u)
#endif

/* Maximum server host name or IPv4 address size, 2..256 */
#ifndef SSF_SNTPC_CONFIG_MAX_HOST_SIZE
#define SSF_SNTPC_CONFIG_MAX_HOST_SIZE      (64u)
#endif

/* Largest root distance accepted in a reply, milliseconds, 1..16000 (MAXDIST, RFC 5905) */
#ifndef SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS
#define SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS   (1000u)
#endif

/* Longest wait between pump calls while a query is resolving or awaiting its reply, ticks */
#ifndef SSF_SNTPC_CONFIG_IO_POLL_TICKS
#define SSF_SNTPC_CONFIG_IO_POLL_TICKS      (SSF_TICKS_PER_SEC / 100u)
#endif

/* Unix seconds where the NTP era window starts; it then spans 2^32 s (RFC 5905 section 6). */
/* Not a date floor: every NTP time maps into the window. At most 2085978496 (2036-02-07).  */
#ifndef SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX
#define SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX     (1767225600ull)   /* 2026-01-01 00:00:00 UTC */
#endif

#if (SSF_SNTPC_CONFIG_MAX_SERVERS < 1) || (SSF_SNTPC_CONFIG_MAX_SERVERS > 3)
#error SSF_SNTPC_CONFIG_MAX_SERVERS must be 1..3.
#endif
#if (SSF_SNTPC_CONFIG_MAX_HOST_SIZE < 2) || (SSF_SNTPC_CONFIG_MAX_HOST_SIZE > 256)
#error SSF_SNTPC_CONFIG_MAX_HOST_SIZE must be 2..256.
#endif
#if (SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS < 1) || (SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS > 16000)
#error SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS must be 1..16000.
#endif
#if SSF_SNTPC_CONFIG_IO_POLL_TICKS < 1
#error SSF_SNTPC_CONFIG_IO_POLL_TICKS must be at least 1.
#endif
#if SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX > 2085978496ull
#error SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX must be at most 2085978496 (the end of NTP era 0).
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_SNTPC_OPT_H_INCLUDE */
