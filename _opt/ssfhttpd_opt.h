/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfhttpd configuration                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_HTTPD_OPT_H_INCLUDE
#define SSF_HTTPD_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Simultaneous client connections, 1..64; a browser opens up to 6 per origin, see ssfhttpd.md */
#ifndef SSF_HTTPD_CONFIG_MAX_CONNS
#define SSF_HTTPD_CONFIG_MAX_CONNS              (6u)
#endif

/* Listening ports, 1..8, sharing the routes and connections */
#ifndef SSF_HTTPD_CONFIG_MAX_LISTENERS
#define SSF_HTTPD_CONFIG_MAX_LISTENERS          (2u)
#endif

/* Receive buffer per connection: the largest request head plus a buffered body, 256..65535 */
#ifndef SSF_HTTPD_CONFIG_RX_BUF_SIZE
#define SSF_HTTPD_CONFIG_RX_BUF_SIZE            (2048u)
#endif

/* Send buffer per connection: a response head plus a copied body, 512..65535 */
#ifndef SSF_HTTPD_CONFIG_TX_BUF_SIZE
#define SSF_HTTPD_CONFIG_TX_BUF_SIZE            (1024u)
#endif

/* Most {name} parameters in one route pattern, 1..16 */
#ifndef SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS
#define SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS       (4u)
#endif

/* Most ticks a closing connection reads after its stream ended, for the client to close first */
#ifndef SSF_HTTPD_CONFIG_LINGER_TICKS
#define SSF_HTTPD_CONFIG_LINGER_TICKS           (SSF_TICKS_PER_SEC * 2u)
#endif

/* Most ticks between Task calls while running: listeners and connections are polled */
#ifndef SSF_HTTPD_CONFIG_POLL_TICKS
#define SSF_HTTPD_CONFIG_POLL_TICKS             (SSF_TICKS_PER_SEC / 100u)
#endif

/* 1 to answer CORS preflights and add CORS fields for opts corsOpt; needs TX_BUF_SIZE >= 1024 */
#ifndef SSF_HTTPD_CONFIG_ENABLE_CORS
#define SSF_HTTPD_CONFIG_ENABLE_CORS            (1u)
#endif

/* 1 for Server-Sent Events: SSFHTTPDSSEBegin(), SSFHTTPDSSESend(), SSFHTTPDSSEEnd() */
#ifndef SSF_HTTPD_CONFIG_ENABLE_SSE
#define SSF_HTTPD_CONFIG_ENABLE_SSE             (1u)
#endif

/* 1 to serve the files of an opts staticOpt table */
#ifndef SSF_HTTPD_CONFIG_ENABLE_STATIC
#define SSF_HTTPD_CONFIG_ENABLE_STATIC          (1u)
#endif

/* 1 to hold the connections in one SSF_MALLOC block, from the first Start to DeInit */
#ifndef SSF_HTTPD_CONFIG_ENABLE_HEAP
#define SSF_HTTPD_CONFIG_ENABLE_HEAP            (0u)
#endif

#if (SSF_HTTPD_CONFIG_MAX_CONNS < 1) || (SSF_HTTPD_CONFIG_MAX_CONNS > 64)
#error SSF_HTTPD_CONFIG_MAX_CONNS must be 1..64.
#endif
#if (SSF_HTTPD_CONFIG_MAX_LISTENERS < 1) || (SSF_HTTPD_CONFIG_MAX_LISTENERS > 8)
#error SSF_HTTPD_CONFIG_MAX_LISTENERS must be 1..8.
#endif
#if (SSF_HTTPD_CONFIG_RX_BUF_SIZE < 256) || (SSF_HTTPD_CONFIG_RX_BUF_SIZE > 65535)
#error SSF_HTTPD_CONFIG_RX_BUF_SIZE must be 256..65535.
#endif
#if (SSF_HTTPD_CONFIG_TX_BUF_SIZE < 512) || (SSF_HTTPD_CONFIG_TX_BUF_SIZE > 65535)
#error SSF_HTTPD_CONFIG_TX_BUF_SIZE must be 512..65535.
#endif
#if (SSF_HTTPD_CONFIG_ENABLE_CORS != 0) && (SSF_HTTPD_CONFIG_ENABLE_CORS != 1)
#error SSF_HTTPD_CONFIG_ENABLE_CORS must be 0 or 1.
#endif
#if (SSF_HTTPD_CONFIG_ENABLE_CORS == 1) && (SSF_HTTPD_CONFIG_TX_BUF_SIZE < 1024)
#error SSF_HTTPD_CONFIG_ENABLE_CORS needs SSF_HTTPD_CONFIG_TX_BUF_SIZE of at least 1024.
#endif
#if (SSF_HTTPD_CONFIG_ENABLE_SSE != 0) && (SSF_HTTPD_CONFIG_ENABLE_SSE != 1)
#error SSF_HTTPD_CONFIG_ENABLE_SSE must be 0 or 1.
#endif
#if (SSF_HTTPD_CONFIG_ENABLE_STATIC != 0) && (SSF_HTTPD_CONFIG_ENABLE_STATIC != 1)
#error SSF_HTTPD_CONFIG_ENABLE_STATIC must be 0 or 1.
#endif
#if (SSF_HTTPD_CONFIG_ENABLE_HEAP != 0) && (SSF_HTTPD_CONFIG_ENABLE_HEAP != 1)
#error SSF_HTTPD_CONFIG_ENABLE_HEAP must be 0 or 1.
#endif
#if (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS < 1) || (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS > 16)
#error SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS must be 1..16.
#endif
#if (SSF_HTTPD_CONFIG_LINGER_TICKS < 1)
#error SSF_HTTPD_CONFIG_LINGER_TICKS must be at least 1.
#endif
#if (SSF_HTTPD_CONFIG_POLL_TICKS < 1)
#error SSF_HTTPD_CONFIG_POLL_TICKS must be at least 1.
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_HTTPD_OPT_H_INCLUDE */
