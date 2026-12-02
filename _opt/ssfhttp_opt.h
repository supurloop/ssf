/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- HTTP (ssfhttphdr and its users) configuration                       */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_HTTP_OPT_H_INCLUDE
#define SSF_HTTP_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum fields a parsed response head may hold, 1..255; CDNs send 25 or more (HTTPC-V02) */
#ifndef SSF_HTTP_CONFIG_MAX_FIELDS
#define SSF_HTTP_CONFIG_MAX_FIELDS              (48u)
#endif

#if (SSF_HTTP_CONFIG_MAX_FIELDS < 1) || (SSF_HTTP_CONFIG_MAX_FIELDS > 255)
#error SSF_HTTP_CONFIG_MAX_FIELDS must be 1..255.
#endif

/* Maximum bytes of a chunk-size line before its CRLF: digits, leading zeros, extensions */
#ifndef SSF_HTTP_CONFIG_MAX_CHUNK_LINE
#define SSF_HTTP_CONFIG_MAX_CHUNK_LINE          (256u)
#endif

#if (SSF_HTTP_CONFIG_MAX_CHUNK_LINE < 1) || (SSF_HTTP_CONFIG_MAX_CHUNK_LINE > 65535)
#error SSF_HTTP_CONFIG_MAX_CHUNK_LINE must be 1..65535.
#endif

/* Maximum bytes of chunked trailer field lines, CRLFs included; 0 refuses any trailer field */
#ifndef SSF_HTTP_CONFIG_MAX_TRAILER_SIZE
#define SSF_HTTP_CONFIG_MAX_TRAILER_SIZE        (1024u)
#endif

#if (SSF_HTTP_CONFIG_MAX_TRAILER_SIZE > 65535)
#error SSF_HTTP_CONFIG_MAX_TRAILER_SIZE must be 0..65535.
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_HTTP_OPT_H_INCLUDE */
