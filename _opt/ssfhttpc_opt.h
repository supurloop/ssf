/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfhttpc configuration                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_HTTPC_OPT_H_INCLUDE
#define SSF_HTTPC_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Sizes include the NUL terminator; see ssfhttpc.md */

/* Simultaneous connections, 1..64; each is one ssfsm state machine (SSF_SM_HTTPC block) */
#ifndef SSF_HTTPC_CONFIG_MAX_CONNS
#define SSF_HTTPC_CONFIG_MAX_CONNS              (4u)
#endif

/* Maximum host name or address size, 2..256 */
#ifndef SSF_HTTPC_CONFIG_MAX_HOST_SIZE
#define SSF_HTTPC_CONFIG_MAX_HOST_SIZE          (256u)
#endif

/* Smallest tx buffer a connection may have, in bytes */
#ifndef SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE
#define SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE        (128u)
#endif

/* Smallest rx buffer a connection may have, in bytes */
#ifndef SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE
#define SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE        (256u)
#endif

/* Ticks between pollOpen() calls while a connection is opening (TCP connect, TLS handshake) */
#ifndef SSF_HTTPC_CONFIG_OPEN_POLL_TICKS
#define SSF_HTTPC_CONFIG_OPEN_POLL_TICKS        (SSF_TICKS_PER_SEC / 100u)
#endif

/* Interim (1xx) response heads skipped per request before it fails as malformed, 0..255 */
#ifndef SSF_HTTPC_CONFIG_MAX_INTERIM
#define SSF_HTTPC_CONFIG_MAX_INTERIM            (8u)
#endif

/* Most ticks a graceful close (shutdown() before close()) may take before it is cut off */
#ifndef SSF_HTTPC_CONFIG_SHUTDOWN_TICKS
#define SSF_HTTPC_CONFIG_SHUTDOWN_TICKS         (SSF_TICKS_PER_SEC * 2u)
#endif

/* 1 allows https connections (tlsOpt); 0 compiles the TLS calls out, so a build that only */
/* opens plain TCP does not link ssftlsc and the crypto it needs; see ssfhttpc.md */
#ifndef SSF_HTTPC_CONFIG_ENABLE_TLS
#define SSF_HTTPC_CONFIG_ENABLE_TLS             (1u)
#endif

#if (SSF_HTTPC_CONFIG_MAX_CONNS < 1) || (SSF_HTTPC_CONFIG_MAX_CONNS > 64)
#error SSF_HTTPC_CONFIG_MAX_CONNS must be 1..64.
#endif
#if (SSF_HTTPC_CONFIG_MAX_HOST_SIZE < 2) || (SSF_HTTPC_CONFIG_MAX_HOST_SIZE > 256)
#error SSF_HTTPC_CONFIG_MAX_HOST_SIZE must be 2..256.
#endif
#if (SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE < 64)
#error SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE must be at least 64.
#endif
#if (SSF_HTTPC_CONFIG_MAX_INTERIM > 255)
#error SSF_HTTPC_CONFIG_MAX_INTERIM must be 0..255.
#endif
#if (SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE < 64)
#error SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE must be at least 64.
#endif
#if (SSF_HTTPC_CONFIG_ENABLE_TLS != 0) && (SSF_HTTPC_CONFIG_ENABLE_TLS != 1)
#error SSF_HTTPC_CONFIG_ENABLE_TLS must be 0 or 1.
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_HTTPC_OPT_H_INCLUDE */
