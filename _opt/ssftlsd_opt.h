/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssftlsd configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_TLSD_OPT_H_INCLUDE
#define SSF_TLSD_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Largest record plaintext received in bytes, advertised as record_size_limit, 2048..16384. A */
/* ClientHello arrives before the limit is sent, so it must fit one record of this size.       */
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

/* 1 = a ClientHello listing a hybrid group (RFC 10024) without its share gets a               */
/* HelloRetryRequest for it, though a classical share was usable; 0 = the classical share is   */
/* used, and a HelloRetryRequest is sent only when no share is usable                          */
#ifndef SSF_TLSD_CONFIG_HRR_FOR_PQ
#define SSF_TLSD_CONFIG_HRR_FOR_PQ (1u)
#endif
#if SSF_TLSD_CONFIG_HRR_FOR_PQ > 1u
#error SSF_TLSD_CONFIG_HRR_FOR_PQ must be 0 or 1.
#endif

/* Records sent under one application traffic key before a KeyUpdate, 1..2^24 */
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
