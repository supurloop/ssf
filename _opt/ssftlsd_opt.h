/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssftlsd configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_TLSD_OPT_H_INCLUDE
#define SSF_TLSD_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Largest record plaintext received in bytes, 2048..16384; a ClientHello must fit one record */
#ifndef SSF_TLSD_CONFIG_MAX_RECV_RECORD
#define SSF_TLSD_CONFIG_MAX_RECV_RECORD (16384u)
#endif
#if (SSF_TLSD_CONFIG_MAX_RECV_RECORD < 2048u) || (SSF_TLSD_CONFIG_MAX_RECV_RECORD > 16384u)
#error SSF_TLSD_CONFIG_MAX_RECV_RECORD must be 2048..16384.
#endif

/* Largest record plaintext sent in bytes, 768..16384 */
#ifndef SSF_TLSD_CONFIG_MAX_SEND_RECORD
#define SSF_TLSD_CONFIG_MAX_SEND_RECORD (8192u)
#endif
#if (SSF_TLSD_CONFIG_MAX_SEND_RECORD < 768u) || (SSF_TLSD_CONFIG_MAX_SEND_RECORD > 16384u)
#error SSF_TLSD_CONFIG_MAX_SEND_RECORD must be 768..16384.
#endif

/* Handshakes one listener runs at once, 1..255; a child without a permit waits */
#ifndef SSF_TLSD_CONFIG_MAX_HANDSHAKES
#define SSF_TLSD_CONFIG_MAX_HANDSHAKES (1u)
#endif
#if (SSF_TLSD_CONFIG_MAX_HANDSHAKES < 1u) || (SSF_TLSD_CONFIG_MAX_HANDSHAKES > 255u)
#error SSF_TLSD_CONFIG_MAX_HANDSHAKES must be 1..255.
#endif

/* 1 = a client listing a hybrid group (RFC 10024) without its share is asked for it, 0 = not */
#ifndef SSF_TLSD_CONFIG_HRR_FOR_PQ
#define SSF_TLSD_CONFIG_HRR_FOR_PQ (1u)
#endif
#if SSF_TLSD_CONFIG_HRR_FOR_PQ > 1u
#error SSF_TLSD_CONFIG_HRR_FOR_PQ must be 0 or 1.
#endif

/* 1 compiles in SSFTLSDListenerSetValidityPolicy(), 0 (default outside unit test) omits it */
#ifndef SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
#define SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT (1u)
#else
#define SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT (0u)
#endif
#endif

/* Earliest RTC time (Unix seconds) trusted for client certificate dates */
#ifndef SSF_TLSD_CONFIG_MIN_TRUSTED_UNIX_SEC
#define SSF_TLSD_CONFIG_MIN_TRUSTED_UNIX_SEC (1735689600ull)
#endif

/* Records sent under one application traffic key before a KeyUpdate, 1..2^24; AES-CCM stops at */
/* 2^23 (RFC 9147 4.5.3)                                                                        */
#ifndef SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS
#define SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS (16777216ul)
#endif
#if (SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS < 1u) || (SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS > 16777216ul)
#error SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS must be 1..2^24.
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_TLSD_OPT_H_INCLUDE */
