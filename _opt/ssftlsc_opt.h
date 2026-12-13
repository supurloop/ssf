/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssftlsc configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_TLSC_OPT_H_INCLUDE
#define SSF_TLSC_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* 1 compiles in SSFTLSCSetUnauthenticated(), 0 compiles it out; defaults to 1 only for unit test */
#ifndef SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
#define SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED (1u)
#else
#define SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED (0u)
#endif
#endif

/* 1 compiles in SSFTLSCSetNoServerName(), 0 compiles it out; defaults to 1 only for unit test */
#ifndef SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
#define SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME (1u)
#else
#define SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME (0u)
#endif
#endif

/* 1 compiles in SSFTLSCSetValidityPolicy(), 0 compiles it out; defaults to 1 only for unit test */
#ifndef SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
#define SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT (1u)
#else
#define SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT (0u)
#endif
#endif

/* Largest record plaintext received in bytes, advertised as record_size_limit, 121..16384 */
#ifndef SSF_TLSC_CONFIG_MAX_RECV_RECORD
#define SSF_TLSC_CONFIG_MAX_RECV_RECORD (16384u)
#endif

/* Largest record plaintext sent in bytes, 768..16384; the least is SSF_TLSC_CH_SIZE, which   */
/* grows with the hybrid groups and ML-DSA sets offered (ssftlsc.h)                           */
#ifndef SSF_TLSC_CONFIG_MAX_SEND_RECORD
#define SSF_TLSC_CONFIG_MAX_SEND_RECORD (8192u)
#endif

/* HelloRetryRequest cookie bytes ClientHello2 always has room for, 0..16384; 0 = only what   */
/* room is left over (none is promised). Each byte adds one to SSF_TLSC_CH_SIZE (ssftlsc.h)   */
#ifndef SSF_TLSC_CONFIG_MAX_HRR_COOKIE
#define SSF_TLSC_CONFIG_MAX_HRR_COOKIE (0u)
#endif

#if SSF_TLSC_CONFIG_MAX_HRR_COOKIE > 16384u
#error SSF_TLSC_CONFIG_MAX_HRR_COOKIE must be 0..16384.
#endif
#if (SSF_TLSC_CONFIG_MAX_RECV_RECORD < 121u) || (SSF_TLSC_CONFIG_MAX_RECV_RECORD > 16384u)
#error SSF_TLSC_CONFIG_MAX_RECV_RECORD must be 121..16384 (121: an X25519 ServerHello, below).
#endif
#if (SSF_TLSC_CONFIG_MAX_SEND_RECORD < 768u) || (SSF_TLSC_CONFIG_MAX_SEND_RECORD > 16384u)
#error SSF_TLSC_CONFIG_MAX_SEND_RECORD must be 768..16384.
#endif

/* Post-quantum hybrid key exchange groups (RFC 10024), one option each: 0 = not offered; 1 =  */
/* listed in supported_groups, reached through a HelloRetryRequest; 2 = listed, with its key    */
/* share in ClientHello1 (at most one group). Defaults: X25519MLKEM768 2 when ML-KEM-768 is     */
/* built; SecP256r1MLKEM768 1 when ML-KEM-768 and P-256 are built; SecP384r1MLKEM1024 1 when    */
/* ML-KEM-1024 and P-384 are built; else 0                                                      */
/* The former SSF_TLSC_CONFIG_X25519MLKEM768: 0 is GROUP_X25519MLKEM768 0; 1 is 2; 2 is 2 with */
/* SSF_TLSC_CONFIG_PQ_ONLY 1                                                                    */
#ifdef SSF_TLSC_CONFIG_X25519MLKEM768
#error SSF_TLSC_CONFIG_X25519MLKEM768 is replaced by SSF_TLSC_CONFIG_GROUP_* (ssftlsc_opt.h).
#endif
#ifndef SSF_TLSC_CONFIG_GROUP_X25519MLKEM768
#if SSF_MLKEM_CONFIG_ENABLE_768 == 1
#define SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 (2u)
#else
#define SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 (0u)
#endif
#endif
#ifndef SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768
#if (SSF_MLKEM_CONFIG_ENABLE_768 == 1) && (SSF_EC_CONFIG_ENABLE_P256 == 1)
#define SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 (1u)
#else
#define SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 (0u)
#endif
#endif
#ifndef SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024
#if (SSF_MLKEM_CONFIG_ENABLE_1024 == 1) && (SSF_EC_CONFIG_ENABLE_P384 == 1)
#define SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 (1u)
#else
#define SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 (0u)
#endif
#endif
#if (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 > 2u) || \
    (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 > 2u) || \
    (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 > 2u)
#error SSF_TLSC_CONFIG_GROUP_* must be 0, 1 or 2.
#endif
#if (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 0u) && (SSF_MLKEM_CONFIG_ENABLE_768 != 1)
#error SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 needs SSF_MLKEM_CONFIG_ENABLE_768 1.
#endif
#if (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u) && \
    ((SSF_MLKEM_CONFIG_ENABLE_768 != 1) || (SSF_EC_CONFIG_ENABLE_P256 != 1))
#error SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 needs SSF_MLKEM_CONFIG_ENABLE_768 1 and P-256.
#endif
#if (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u) && \
    ((SSF_MLKEM_CONFIG_ENABLE_1024 != 1) || (SSF_EC_CONFIG_ENABLE_P384 != 1))
#error SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 needs SSF_MLKEM_CONFIG_ENABLE_1024 1 and P-384.
#endif
#if ((SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u) + \
     (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 2u) + \
     (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 2u)) > 1
#error Only one SSF_TLSC_CONFIG_GROUP_* may be 2 (the one key share in ClientHello1).
#endif

/* 1 = ClientHello1 carries only the share of the group at 2, the classical groups still    */
/* listed for a HelloRetryRequest; 0 = the classical shares too                              */
#ifndef SSF_TLSC_CONFIG_PQ_ONLY
#define SSF_TLSC_CONFIG_PQ_ONLY (0u)
#endif
#if SSF_TLSC_CONFIG_PQ_ONLY > 1u
#error SSF_TLSC_CONFIG_PQ_ONLY must be 0 or 1.
#endif
#if (SSF_TLSC_CONFIG_PQ_ONLY == 1u) && (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 2u) && \
    (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 2u) && \
    (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 2u)
#error SSF_TLSC_CONFIG_PQ_ONLY 1 needs one SSF_TLSC_CONFIG_GROUP_* at 2.
#endif

/* A ServerHello with a hybrid share is held whole in the receive buffer: the share plus 89 */
#if (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 0u) && (SSF_TLSC_CONFIG_MAX_RECV_RECORD < 1209u)
#error SSF_TLSC_CONFIG_MAX_RECV_RECORD must be at least 1209 with X25519MLKEM768.
#endif
#if (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u) && (SSF_TLSC_CONFIG_MAX_RECV_RECORD < 1242u)
#error SSF_TLSC_CONFIG_MAX_RECV_RECORD must be at least 1242 with SecP256r1MLKEM768.
#endif
#if (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u) && (SSF_TLSC_CONFIG_MAX_RECV_RECORD < 1754u)
#error SSF_TLSC_CONFIG_MAX_RECV_RECORD must be at least 1754 with SecP384r1MLKEM1024.
#endif
/* So is a classical one, the same share + 89: X25519 (always offered) 32, P-256 65, P-384 97 */
#if (SSF_EC_CONFIG_ENABLE_P256 == 1) && (SSF_TLSC_CONFIG_MAX_RECV_RECORD < 154u)
#error SSF_TLSC_CONFIG_MAX_RECV_RECORD must be at least 154 with P-256.
#endif
#if (SSF_EC_CONFIG_ENABLE_P384 == 1) && (SSF_TLSC_CONFIG_MAX_RECV_RECORD < 186u)
#error SSF_TLSC_CONFIG_MAX_RECV_RECORD must be at least 186 with P-384.
#endif

/* Largest handshake message received in bytes, its 4-byte header included. 0 keeps the      */
/* handshake buffer at one record: a message then fits only if it and the rest of the record */
/* that completes it fit SSF_TLSC_CONFIG_MAX_RECV_RECORD. Another value, at least that record */
/* size, makes the buffer this plus one record, so that any message up to it is received    */
/* however the server cuts its records (for example an ML-DSA-87 chain of three              */
/* certificates, about 22300 bytes). RAM per session.                                        */
#ifndef SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG
#define SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG (0u)
#endif
#if (SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG != 0u) && \
    ((SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG < SSF_TLSC_CONFIG_MAX_RECV_RECORD) || \
     (SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG > 65536ul))
#error SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG must be 0 or SSF_TLSC_CONFIG_MAX_RECV_RECORD..65536.
#endif

/* ML-DSA authentication (draft-ietf-tls-mldsa): 0 = none; 1 = ML-DSA server certificates and */
/* CertificateVerify are verified; 2 = also an ML-DSA client key signs for mutual TLS, built  */
/* in the handshake buffer. Defaults to 2 when an ML-DSA set is built with signing and the    */
/* handshake buffer holds the largest set's signature, to 1 when a set is built, else 0      */
#define SSF_TLSC_MLDSA_ANY ((SSF_MLDSA_CONFIG_ENABLE_44 == 1) || \
                            (SSF_MLDSA_CONFIG_ENABLE_65 == 1) || \
                            (SSF_MLDSA_CONFIG_ENABLE_87 == 1))
/* The client CertificateVerify and Finished of the largest set built: 8 + signature + 52 */
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
#define SSF_TLSC_MLDSA_FLIGHT_SIZE (8u + 4627u + 52u)
#elif SSF_MLDSA_CONFIG_ENABLE_65 == 1
#define SSF_TLSC_MLDSA_FLIGHT_SIZE (8u + 3309u + 52u)
#else
#define SSF_TLSC_MLDSA_FLIGHT_SIZE (8u + 2420u + 52u)
#endif
/* The handshake buffer's data room (SSF_TLSC_HSBUF_SIZE of ssftlsc.h) */
#define SSF_TLSC_HSBUF_ROOM (((SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG != 0u) ? \
                              SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG : 0u) + \
                             SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u)
#ifndef SSF_TLSC_CONFIG_MLDSA
#if SSF_TLSC_MLDSA_ANY && (SSF_MLDSA_CONFIG_ENABLE_SIGN == 1) && \
    (SSF_TLSC_HSBUF_ROOM >= SSF_TLSC_MLDSA_FLIGHT_SIZE)
#define SSF_TLSC_CONFIG_MLDSA (2u)
#elif SSF_TLSC_MLDSA_ANY
#define SSF_TLSC_CONFIG_MLDSA (1u)
#else
#define SSF_TLSC_CONFIG_MLDSA (0u)
#endif
#endif
#if SSF_TLSC_CONFIG_MLDSA > 2u
#error SSF_TLSC_CONFIG_MLDSA must be 0, 1 or 2.
#endif
#if (SSF_TLSC_CONFIG_MLDSA != 0u) && (!SSF_TLSC_MLDSA_ANY)
#error SSF_TLSC_CONFIG_MLDSA needs an ML-DSA parameter set (SSF_MLDSA_CONFIG_ENABLE_44/65/87).
#endif
#if (SSF_TLSC_CONFIG_MLDSA == 2u) && (SSF_MLDSA_CONFIG_ENABLE_SIGN != 1)
#error SSF_TLSC_CONFIG_MLDSA 2 needs SSF_MLDSA_CONFIG_ENABLE_SIGN 1.
#endif
#if (SSF_TLSC_CONFIG_MLDSA == 2u) && (SSF_TLSC_HSBUF_ROOM < SSF_TLSC_MLDSA_FLIGHT_SIZE)
#error SSF_TLSC_CONFIG_MLDSA 2 needs a larger SSF_TLSC_CONFIG_MAX_RECV_RECORD (see ssftlsc_opt.h).
#endif

/* Records sent under one application traffic key before a KeyUpdate, 1..2^24 */
#ifndef SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS
#define SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS (16777216ul)
#endif
#if (SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS < 1u) || (SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS > 16777216ul)
#error SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS must be 1..2^24.
#endif

/* Earliest Unix time in seconds trusted for certificate validity, default 2025-01-01T00:00:00Z */
#ifndef SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC
#define SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC (1735689600ull)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_TLSC_OPT_H_INCLUDE */
