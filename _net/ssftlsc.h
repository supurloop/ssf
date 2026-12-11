/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsc.h                                                                                     */
/* Provides TLS 1.3 client handshake and encrypted transport interface (RFC 8446).               */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2024 Supurloop Software LLC                                                         */
/*                                                                                               */
/* Redistribution and use in source and binary forms, with or without modification, are          */
/* permitted provided that the following conditions are met:                                     */
/*                                                                                               */
/* 1. Redistributions of source code must retain the above copyright notice, this list of        */
/* conditions and the following disclaimer.                                                      */
/* 2. Redistributions in binary form must reproduce the above copyright notice, this list of     */
/* conditions and the following disclaimer in the documentation and/or other materials provided  */
/* with the distribution.                                                                        */
/* 3. Neither the name of the copyright holder nor the names of its contributors may be used to  */
/* endorse or promote products derived from this software without specific prior written         */
/* permission.                                                                                   */
/*                                                                                               */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS   */
/* OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF               */
/* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE    */
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL      */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_TLSC_H_INCLUDE
#define SSF_TLSC_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssftls.h"
#include "ssfnet.h"
#include "ssfx509.h"
#include "ssfpkey.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */

/* Trust store: array of DER-encoded CA certificates */
typedef struct SSFTLSCTrustStore
{
    const uint8_t **caDer;
    const uint32_t *caDerLen;
    uint8_t count;
} SSFTLSCTrustStore_t;

/* SSFTLSCTrustFromPEM() results */
typedef enum
{
    SSF_TLSC_TRUST_OK,
    SSF_TLSC_TRUST_ERR_PEM,     /* A malformed PEM block (BEGIN / END lines, Base64) */
    SSF_TLSC_TRUST_ERR_LABEL,   /* A block that is not a CERTIFICATE */
    SSF_TLSC_TRUST_ERR_CERT,    /* A CERTIFICATE that is not exactly one X.509 certificate */
    SSF_TLSC_TRUST_ERR_COUNT,   /* More certificates than maxCount (255 when measuring) */
    SSF_TLSC_TRUST_ERR_SIZE,    /* The certificates do not fit poolSize bytes */
    SSF_TLSC_TRUST_ERR_EMPTY,   /* No certificate in the input */
} SSFTLSCTrustResult_t;

/* TLS client handshake states, advanced by pollOpen(). The handshake has no timer of its own:  */
/* the caller's connect timeout bounds it. Compatibility change_cipher_spec records are dropped */
/* in any number (RFC 8446 5), at most 4 per pollOpen() call, so a flood of them cannot keep    */
/* pollOpen() from returning to that timeout.                                                   */
typedef enum
{
    SSF_TLSC_HS_IDLE,
    SSF_TLSC_HS_SEND_CH,             /* Inner transport connecting, ClientHello going out */
    SSF_TLSC_HS_RECV_SH,             /* ClientHello sent; ServerHello (or HRR) awaited */
    SSF_TLSC_HS_DERIVE_HS_KEYS,      /* Crypto step: ECDH + handshake key schedule */
    SSF_TLSC_HS_RECV_EE_CERT,
    SSF_TLSC_HS_VERIFY_CHAIN,        /* Crypto step: certificate chain verification */
    SSF_TLSC_HS_RECV_CV,
    SSF_TLSC_HS_VERIFY_SIG,          /* Crypto step: CertificateVerify signature */
    SSF_TLSC_HS_RECV_FIN_SEND_FIN,   /* Without client authentication, also sends the Finished */
    SSF_TLSC_HS_SEND_CLIENT_CERT,    /* Client authentication: the Certificate, record by record */
    SSF_TLSC_HS_SIGN_CV,             /* Crypto step: the client CertificateVerify signature */
    SSF_TLSC_HS_SEND_CV_FIN,         /* Client authentication: CertificateVerify + Finished */
    SSF_TLSC_HS_COMPLETE,
    SSF_TLSC_HS_ERROR,
} SSFTLSCHandshakeState_t;

/* When the server chain's validity periods (dates) are checked; see SSFTLSCSetValidityPolicy() */
typedef enum
{
    SSF_TLSC_VALIDITY_ALWAYS = 0,    /* Default: checked; no trusted time fails the handshake */
    SSF_TLSC_VALIDITY_IF_TIME_KNOWN, /* Checked with a trusted time, skipped (warned) without */
    SSF_TLSC_VALIDITY_NEVER,         /* Never checked (warned): expired certificates accepted */
    SSF_TLSC_VALIDITY_MAX,
} SSFTLSCValidityPolicy_t;

/* Forward declaration for self-reference in crypto work struct */
struct SSFTLSCSession;

/* Inputs and results of the crypto steps, carried between pollOpen() calls */
typedef struct SSFTLSCCryptoWork
{
    struct SSFTLSCSession *session;

    /* Phase 3: key exchange results */
    uint16_t serverPubKeyLen;        /* The server's key share, in hsScratch.serverShare */
    uint16_t serverGroup;
    bool keyExchangeOk;

    /* Phase 5b: cert chain verification */
    const uint8_t *chainDerPtrs[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint32_t chainDerLens[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t chainLen;                /* Certificates kept (at most the x509 chain depth) */
    uint8_t chainSeen;               /* Certificates the server sent (saturates at 255) */
    const char *hostname;
    uint64_t nowUnixSec;
    bool nowValid;                   /* nowUnixSec came from a set RTC */
    bool checkDates;                 /* Validity periods are checked, at nowUnixSec */
    bool chainVerifyOk;
    SSFX509VerifyErr_t chainVerifyErr;    /* Why chain verification failed */

    /* Phase 6b: CertificateVerify signature verification */
    uint16_t sigScheme;
    /* Sign content hash, or for Ed25519 (0x0807) the raw sign content (RFC 8032 hashes it) */
    uint8_t contentHash[SSF_TLS_CV_SIGN_CONTENT_MAX_SIZE];
    size_t contentHashLen;
    const uint8_t *sigData;
    uint32_t sigDataLen;
    const uint8_t *leafPubKey;
    uint32_t leafPubKeyLen;
    bool sigVerifyOk;
} SSFTLSCCryptoWork_t;

/* Public key type of the server's end-entity certificate, for matching CertificateVerify */
typedef enum
{
    SSF_TLSC_LEAF_KEY_UNKNOWN,
    SSF_TLSC_LEAF_KEY_P256,          /* id-ecPublicKey, secp256r1 */
    SSF_TLSC_LEAF_KEY_P384,          /* id-ecPublicKey, secp384r1 */
    SSF_TLSC_LEAF_KEY_RSA,           /* rsaEncryption */
    SSF_TLSC_LEAF_KEY_ED25519,
    SSF_TLSC_LEAF_KEY_MLDSA44,       /* id-ml-dsa-44 / 65 / 87 (RFC 9881) */
    SSF_TLSC_LEAF_KEY_MLDSA65,
    SSF_TLSC_LEAF_KEY_MLDSA87
} SSFTLSCLeafKey_t;

/* Partial I/O tracking for resumable record send/receive */
typedef struct SSFTLSCIOCtx
{
    uint8_t hdr[SSF_TLS_RECORD_HEADER_SIZE]; /* The record header being received / judged */
    size_t hdrPos;                   /* Header bytes received into hdr */
    uint16_t fragLen;
    size_t fragPos;
    uint8_t *fragDst;                /* Where the fragment is being received (in hsBuf) */
    bool hdrComplete;
    uint8_t sendRecordBuf[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CONFIG_MAX_SEND_RECORD + 1u +
                          SSF_TLS_AEAD_TAG_SIZE];
    size_t sendTotal;
    size_t sendPos;
    bool sendPending;
} SSFTLSCIOCtx_t;

#define SSF_TLSC_MAX_HOST_SIZE (256u)   /* Host name passed to open(), including the NUL */
/* hsBuf's data room for a whole TLSInnerPlaintext, behind a partly received handshake message */
/* of up to SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG when that is set; hsBuf holds the AEAD tag beyond */
#define SSF_TLSC_HSBUF_SIZE SSF_TLSC_HSBUF_ROOM
/* Hybrid client key_exchange lengths (RFC 10024 4.1) */
#define SSF_TLSC_X25519MLKEM768_CH_LEN (1184u + 32u)       /* ek || X25519 public key */
#define SSF_TLSC_SECP256R1MLKEM768_CH_LEN (65u + 1184u)    /* P-256 point || ek */
#define SSF_TLSC_SECP384R1MLKEM1024_CH_LEN (97u + 1568u)   /* P-384 point || ek */
/* The hybrid with the ClientHello1 share: its key_exchange length and ECDH private key size */
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u
#define SSF_TLSC_PQ_SHARE_LEN SSF_TLSC_X25519MLKEM768_CH_LEN
#define SSF_TLSC_PQ_SHARE_EC_SIZE (0u)                     /* The X25519 share's key is used */
#elif SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 2u
#define SSF_TLSC_PQ_SHARE_LEN SSF_TLSC_SECP256R1MLKEM768_CH_LEN
#define SSF_TLSC_PQ_SHARE_EC_SIZE (32u)
#elif SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 2u
#define SSF_TLSC_PQ_SHARE_LEN SSF_TLSC_SECP384R1MLKEM1024_CH_LEN
#define SSF_TLSC_PQ_SHARE_EC_SIZE (48u)                    /* Its own key, not secp384r1's */
#else
#define SSF_TLSC_PQ_SHARE_LEN (0u)
#define SSF_TLSC_PQ_SHARE_EC_SIZE (0u)
#endif
/* The hybrids listed, and the longest key_exchange a ClientHello2 for one of them carries */
#define SSF_TLSC_PQ_NLISTED ((SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 0u) + \
                             (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u) + \
                             (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u))
#if SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u
#define SSF_TLSC_PQ_MAX_LISTED_LEN SSF_TLSC_SECP384R1MLKEM1024_CH_LEN
#elif SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u
#define SSF_TLSC_PQ_MAX_LISTED_LEN SSF_TLSC_SECP256R1MLKEM768_CH_LEN
#elif SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 0u
#define SSF_TLSC_PQ_MAX_LISTED_LEN SSF_TLSC_X25519MLKEM768_CH_LEN
#else
#define SSF_TLSC_PQ_MAX_LISTED_LEN (0u)
#endif
/* ClientHello1's growth: the supported_groups entries and the hybrid share entry */
#define SSF_TLSC_PQ_CH_EXTRA ((2u * SSF_TLSC_PQ_NLISTED) + \
                              ((SSF_TLSC_PQ_SHARE_LEN != 0u) ? (4u + SSF_TLSC_PQ_SHARE_LEN) : 0u))
/* A ClientHello2 after an HRR to the longest listed hybrid */
#define SSF_TLSC_PQ_CH2_EXTRA ((2u * SSF_TLSC_PQ_NLISTED) + \
                               ((SSF_TLSC_PQ_MAX_LISTED_LEN != 0u) ? \
                                (4u + SSF_TLSC_PQ_MAX_LISTED_LEN) : 0u))
/* Ephemeral keys: X25519 [0, 32), secp384r1 [32, 80), the hybrid share's ECDH key and ML-KEM */
/* seed after them; after an HRR the new key at [0] and a hybrid's seed at [48]               */
#define SSF_TLSC_PQ_SEED_AT (80u + SSF_TLSC_PQ_SHARE_EC_SIZE)
#define SSF_TLSC_PQ_HRR_SEED_AT (48u)
#define SSF_TLSC_EPH_CH1_SIZE ((SSF_TLSC_PQ_SHARE_LEN != 0u) ? (SSF_TLSC_PQ_SEED_AT + 64u) : 80u)
#define SSF_TLSC_EPH_SIZE (((SSF_TLSC_PQ_NLISTED != 0u) && \
                            (SSF_TLSC_EPH_CH1_SIZE < (SSF_TLSC_PQ_HRR_SEED_AT + 64u))) ? \
                           (SSF_TLSC_PQ_HRR_SEED_AT + 64u) : SSF_TLSC_EPH_CH1_SIZE)
/* The ML-DSA schemes of the sets built, in signature_algorithms */
#define SSF_TLSC_MLDSA_CH_EXTRA ((SSF_TLSC_CONFIG_MLDSA != 0u) ? \
                                 (2u * ((SSF_MLDSA_CONFIG_ENABLE_44 == 1) + \
                                        (SSF_MLDSA_CONFIG_ENABLE_65 == 1) + \
                                        (SSF_MLDSA_CONFIG_ENABLE_87 == 1))) : 0u)
/* Handshake scratch: ClientHello, server key share, server key, client flight */
#define SSF_TLSC_CH_SIZE (768u + SSF_TLSC_MLDSA_CH_EXTRA + \
                          ((SSF_TLSC_PQ_CH_EXTRA > SSF_TLSC_PQ_CH2_EXTRA) ? \
                           SSF_TLSC_PQ_CH_EXTRA : SSF_TLSC_PQ_CH2_EXTRA))
/* The largest ClientHello1 without ALPN (a 255-byte host name in server_name) */
#define SSF_TLSC_CH1_MAX_NO_ALPN (543u + SSF_TLSC_PQ_CH_EXTRA + SSF_TLSC_MLDSA_CH_EXTRA)
/* The server key held from Certificate to CertificateVerify: an ML-DSA key is the largest */
#if (SSF_TLSC_CONFIG_MLDSA != 0u) && (SSF_MLDSA_CONFIG_ENABLE_87 == 1)
#define SSF_TLSC_MLDSA_PK_SIZE (2592u)
#elif (SSF_TLSC_CONFIG_MLDSA != 0u) && (SSF_MLDSA_CONFIG_ENABLE_65 == 1)
#define SSF_TLSC_MLDSA_PK_SIZE (1952u)
#elif SSF_TLSC_CONFIG_MLDSA != 0u
#define SSF_TLSC_MLDSA_PK_SIZE (1312u)
#else
#define SSF_TLSC_MLDSA_PK_SIZE (0u)
#endif
#define SSF_TLSC_LEAF_KEY_SIZE ((SSF_TLSC_MLDSA_PK_SIZE > SSF_TLSC_CH_SIZE) ? \
                                SSF_TLSC_MLDSA_PK_SIZE : SSF_TLSC_CH_SIZE)
/* The ClientHello goes out as one plaintext record, so a record must hold the largest one */
#if SSF_TLSC_CONFIG_MAX_SEND_RECORD < SSF_TLSC_CH_SIZE
#error SSF_TLSC_CONFIG_MAX_SEND_RECORD must hold SSF_TLSC_CH_SIZE (768, more with hybrids, ML-DSA).
#endif

/* TLS client session */
typedef struct SSFTLSCSession
{
    SSFNetTransport_t transport;     /* Must be first; this is what a client is handed */
    SSFNetTransport_t *inner;        /* Byte stream the records travel over */
    bool peerClosed;                 /* Inner transport reported CLOSED */
    bool innerOpen;                  /* inner->open() succeeded and close() is still owed */
    bool ioFailed;                   /* Inner transport failed: no alert can be delivered */
    bool peerAlerted;                /* Peer sent a fatal alert: none is sent back (RFC 8446 6) */
    bool peerCloseNotify;            /* Peer sent close_notify: answered with close_notify */
    bool closeNotifySent;            /* shutdown() encrypted close_notify: no more data sent */
    bool clientHelloSent;            /* The peer has seen this handshake begin */
    uint8_t pendingAlert;            /* Fatal alert for the first failure; 0 = none recorded */

    /* Negotiated */
    uint16_t cipherSuite;
    SSFHMACHash_t hash;
    uint16_t hashLen;
    uint16_t keyLen;
    bool connected;

    /* Key material */
    uint8_t clientHsTrafficSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t serverHsTrafficSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t clientAppTrafficSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t serverAppTrafficSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t exporterMasterSecret[SSF_TLS_MAX_HASH_SIZE];

    /* Record encryption state (send/recv) */
    SSFTLSRecordState_t sendState;
    SSFTLSRecordState_t recvState;
    bool sendStateInited;            /* sendState holds keys and must be de-initialized */
    bool recvStateInited;
    bool sendEncrypted;
    bool recvEncrypted;

    /* Runtime trace callback (NULL = disabled, zero overhead) */
    SSFTLSTraceCtx_t trace;

    /* Transcript hash */
    SSFTLSTranscript_t transcript;

    /* Trust store */
    SSFTLSCTrustStore_t trust;
    bool allowUnauthenticated;       /* Opt-in: connect with no trust anchors (test use only) */
    bool allowNoServerName;          /* Opt-in: open with an empty host, no SNI, no name check */
    SSFTLSCValidityPolicy_t validityPolicy;   /* Opt-out of date checks; default ALWAYS */

    /* Client certificate (SSFTLSCSetClientCert), caller memory kept across connections */
    const uint8_t *const *clientChainDer;
    const uint32_t *clientChainLens;
    const SSFPKey_t *clientKey;
    uint8_t clientChainCount;        /* 0 = none */

    /* ALPN (SSFTLSCSetALPN), caller memory kept across connections */
    const char *const *alpnProtos;
    uint8_t alpnCount;               /* 0 = not offered */
    uint8_t alpnChosen;              /* 1 + index of the server's choice, 0 = none */

    /* Ephemeral ClientHello keys (layout at SSF_TLSC_EPH_SIZE) */
    uint8_t ephemeralPrivKey[SSF_TLSC_EPH_SIZE];

    /* Handshake secret */
    uint8_t savedHandshakeSecret[SSF_TLS_MAX_HASH_SIZE];

    /* HelloRetryRequest bookkeeping for validating the second ServerHello (RFC 8446 4.1.4) */
    SSFTLSCLeafKey_t leafKeyType;    /* Key type of the server's end-entity certificate */
    bool hrrDone;
    uint16_t hrrGroup;               /* Group the HRR selected; the only share in ClientHello2 */
    uint16_t hrrSuite;               /* Cipher suite the HRR selected; ServerHello must match */

    /* record_size_limit (RFC 8449): largest TLSInnerPlaintext the server accepts, 0 = none */
    uint16_t peerRecordLimit;

    /* CertificateRequest received; clientScheme 0 = answer with an empty Certificate */
    bool certRequested;
    uint16_t clientScheme;
    uint32_t certSendOff;            /* Bytes of the client flight message sent so far */

    /* Post-handshake handshake message (RFC 8446 4.6) being parsed record by record */
    uint8_t phHdr[4];
    uint8_t phHdrLen;
    uint8_t phType;
    uint32_t phRemain;
    bool keyUpdateOwed;              /* Server asked for a KeyUpdate: sent before the next data */
    uint32_t sendRecordsOnKey;       /* Records sent under the current client application key */

    /* Handshake scratch: one buffer owned by one phase at a time, length in hsScratchLen */
    union
    {
        uint8_t clientHello[SSF_TLSC_CH_SIZE];   /* SEND_CH until the ServerHello is processed */
        uint8_t serverShare[SSF_TLSC_CH_SIZE];   /* Then the server's key share until the ECDH */
        uint8_t leafPubKey[SSF_TLSC_LEAF_KEY_SIZE]; /* RECV_EE_CERT until VERIFY_SIG */
        uint8_t clientFlight[SSF_TLSC_CH_SIZE];  /* SIGN_CV until SEND_CV_FIN has sent it; */
                                                 /* an ML-DSA flight is built in hsBuf     */
    } hsScratch;
    size_t hsScratchLen;

    /* The one receive buffer: records decrypted in place, handshake messages reassembled */
    uint8_t hsBuf[SSF_TLSC_HSBUF_SIZE + SSF_TLS_AEAD_TAG_SIZE];
    size_t hsBufLen;                 /* Total bytes in hsBuf */
    size_t hsBufPos;                 /* Current parse position */

    /* Partial I/O context for resumable record send/receive */
    SSFTLSCIOCtx_t ioCtx;

    /* Async handshake state */
    SSFTLSCHandshakeState_t hsState;
    SSFTLSCCryptoWork_t cryptoWork;
    char host[SSF_TLSC_MAX_HOST_SIZE];
    const char *hsHostname;          /* = host */
    uint16_t hsPort;
    uint8_t helperStep;              /* Per-state helper sub-step, reset to 0 on each transition */
    uint32_t magic;
} SSFTLSCSession_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */

/* Initializes a session over inner; pass &session->transport to the client */
void SSFTLSCInit(SSFTLSCSession_t *session, SSFNetTransport_t *inner,
                 const SSFTLSCTrustStore_t *trustStoreOpt);

/* Builds a trust store from a PEM certificate or bundle, or measures it with poolOpt NULL */
SSFTLSCTrustResult_t SSFTLSCTrustFromPEM(const char *pem, size_t pemLen, uint8_t *poolOpt,
                                         size_t poolSize, const uint8_t **dersOpt,
                                         uint32_t *lensOpt, uint8_t maxCount,
                                         SSFTLSCTrustStore_t *storeOutOpt, size_t *poolUsedOut,
                                         uint8_t *countOut);

/* Closes any connection, wipes the session and releases it */
void SSFTLSCDeInit(SSFTLSCSession_t *session);

#if SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED == 1
/* Opts in to connecting with no trust anchors; for tests and development only */
void SSFTLSCSetUnauthenticated(SSFTLSCSession_t *session, bool allow);
#else
/* Compiled out (SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED is 0): any call is a compile error */
#define SSFTLSCSetUnauthenticated(session, allow) do { \
    typedef char SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED_is_0_unauthenticated_mode_compiled_out[-1]; \
    } while (0)
#endif

#if SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME == 1
/* Opts in to opening with an empty host: no SNI, the chain verified, its names not matched */
void SSFTLSCSetNoServerName(SSFTLSCSession_t *session, bool allow);
#else
/* Compiled out (SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME is 0): any call is a compile error */
#define SSFTLSCSetNoServerName(session, allow) do { \
    typedef char SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME_is_0_no_name_mode_compiled_out[-1]; \
    } while (0)
#endif

#if SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
/* Sets when the server chain's validity periods are checked: ALWAYS, IF_TIME_KNOWN or NEVER */
void SSFTLSCSetValidityPolicy(SSFTLSCSession_t *session, SSFTLSCValidityPolicy_t policy);
#else
/* Compiled out (SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT is 0): any call is a compile error */
#define SSFTLSCSetValidityPolicy(session, policy) do { \
    typedef char SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT_is_0_date_checks_always_on[-1]; \
    } while (0)
#endif

/* Longest exporter label and output accepted by SSFTLSCExportKeyingMaterial() */
#define SSF_TLSC_EXPORT_MAX_LABEL_LEN (249u)
#define SSF_TLSC_EXPORT_MAX_OUT_LEN (255u)

/* Exports okmLen bytes of keying material (RFC 8446 7.5) once the handshake is complete */
bool SSFTLSCExportKeyingMaterial(SSFTLSCSession_t *session, const char *labelStr,
                                 const uint8_t *contextOpt, size_t contextLen, uint8_t *okmOut,
                                 size_t okmLen);

/* Sets, or clears with all NULL / 0, the client certificate chain and key for mutual TLS */
bool SSFTLSCSetClientCert(SSFTLSCSession_t *session, const uint8_t *const *chainDerOpt,
                          const uint32_t *chainLensOpt, uint8_t chainCount,
                          const SSFPKey_t *keyOpt);

/* Sets, or clears with NULL, 0, the protocols offered with ALPN, in preference order */
bool SSFTLSCSetALPN(SSFTLSCSession_t *session, const char *const *protosOpt, uint8_t count);

/* Returns the protocol the server chose once the handshake is complete, else NULL */
const char *SSFTLSCGetALPN(const SSFTLSCSession_t *session);

/* Sets an optional per-connection trace callback; NULL traceFnOpt disables tracing */
void SSFTLSCSetTrace(SSFTLSCSession_t *session, SSFTLSTraceFn_t traceFnOpt, void *traceCtxOpt);

/* Returns the current handshake state */
SSFTLSCHandshakeState_t SSFTLSCGetHandshakeState(const SSFTLSCSession_t *session);

/* Returns true if the server's close_notify ended this connection; reset by open() / close() */
bool SSFTLSCIsPeerCloseNotify(const SSFTLSCSession_t *session);

/* Returns true if the last open()'s ClientHello was fully sent, so the server saw the handshake */
/* begin; kept after a failed handshake and after close(), cleared by the next open() */
bool SSFTLSCIsClientHelloSent(const SSFTLSCSession_t *session);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
void SSFTLSCUnitTest(void);
bool _SSFTLSCParseCertificateForTest(const uint8_t *body, size_t bodyLen, const uint8_t **dersOut,
                                     uint32_t *lensOut, uint8_t *countOut);
bool _SSFTLSCParseCertificateSeenForTest(const uint8_t *body, size_t bodyLen,
                                         const uint8_t **dersOut, uint32_t *lensOut,
                                         uint8_t *countOut, uint8_t *seenOut);
extern void (*_ssftlscScrubTestHook)(void *ctx, const char *whatStr, const void *buf,
                                     size_t bufLen);
extern void *_ssftlscScrubTestHookCtx;
extern bool (*_ssftlscEntropyTestHook)(const uint8_t *buf, size_t bufLen);
bool _SSFTLSCIsIPLiteralForTest(const char *hostStr);
bool _SSFTLSCSchemeMatchesKeyForTest(uint16_t scheme, SSFTLSCLeafKey_t key);
bool _SSFTLSCSaveLeafKeyForTest(SSFTLSCSession_t *session, const uint8_t *der, uint32_t derLen);
uint8_t _SSFTLSCChainAlertForTest(SSFX509VerifyCode_t code);
bool _SSFTLSCVerifyChainForTest(SSFTLSCSession_t *session, const uint8_t **chainDer,
                                const uint32_t *chainDerLen, uint8_t chainLen,
                                bool nowValid, uint64_t nowUnixSec,
                                SSFX509VerifyErr_t *errOut);
bool _SSFTLSCParseEncryptedExtensionsForTest(const uint8_t *body, size_t bodyLen, bool sniSent,
                                             uint8_t *alertOut);
void _SSFTLSCInjectClientHelloForTest(const uint8_t *chOpt, size_t chLen,
                                      const uint8_t *x25519PrivOpt);
void _SSFTLSCInjectMlkemSeedForTest(const uint8_t *seedOpt);
void _SSFTLSCInjectHybridEcForTest(const uint8_t *ecPrivOpt);
void _SSFTLSCInjectClientHello2ForTest(const uint8_t *ch2Opt, size_t ch2Len,
                                       const uint8_t *ecPrivOpt);
bool _SSFTLSCParseServerHelloExForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                       size_t bodyLen, bool isHrr, uint16_t hrrGroup,
                                       uint16_t hrrSuite, uint8_t *alertOut, uint16_t *groupOut,
                                       uint8_t *pubOut, size_t *pubLenOut,
                                       const uint8_t **cookieOut, uint16_t *cookieLenOut);
bool _SSFTLSCDeriveHandshakeKeysForTest(SSFTLSCSession_t *session, const uint8_t *serverPubKey,
                                        size_t serverPubKeyLen, uint16_t serverGroup);
bool _SSFTLSCParseServerHelloForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                     size_t bodyLen, bool isHrr, uint8_t *alertOut);
SSFTLSIOResult_t _SSFTLSCSendHandshakeForTest(SSFTLSCSession_t *session, const uint8_t *msg,
                                              size_t msgLen);
bool _SSFTLSCParseEncryptedExtensionsAlpnForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                                 size_t bodyLen, uint8_t *alertOut);
bool _SSFTLSCParseEncryptedExtensionsRslForTest(const uint8_t *body, size_t bodyLen,
                                                uint8_t *alertOut, uint16_t *recordLimitOut);
bool _SSFTLSCParseCertificateVerifyForTest(const uint8_t *body, size_t bodyLen,
                                           uint16_t *schemeOut, uint16_t *sigLenOut);
bool _SSFTLSCParseCertificateRequestForTest(const uint8_t *body, size_t bodyLen,
                                            uint8_t *alertOut);
bool _SSFTLSCChooseClientSchemeForTest(const uint8_t *body, size_t bodyLen, SSFPKeyType_t keyType,
                                       uint16_t *schemeOut, uint8_t *alertOut);
bool _SSFTLSCPostHandshakeFeedForTest(SSFTLSCSession_t *session, const uint8_t *rec,
                                      size_t recLen, uint8_t *alertOut, uint8_t *keyUpdateOut);
void _SSFTLSCNextTrafficSecretForTest(const SSFTLSCSession_t *session, uint8_t *secretInOut);
bool _SSFTLSCRecordTypeAllowedForTest(const SSFTLSCSession_t *session, uint8_t contentType);
bool _SSFTLSCChooseClientSchemeChainForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                            size_t bodyLen, bool nowValid, uint64_t nowUnixSec,
                                            uint16_t *schemeOut, uint8_t *alertOut);
size_t _SSFTLSCClientCertMsgLenForTest(const SSFTLSCSession_t *session);
void _SSFTLSCClientCertMsgCopyForTest(const SSFTLSCSession_t *session, size_t off, uint8_t *dstOut,
                                      size_t dstSize);
bool _SSFTLSCSignClientCVForTest(SSFTLSCSession_t *session, uint16_t scheme,
                                 const uint8_t *transcriptHash, size_t hashLen, uint8_t *msgOut,
                                 size_t msgSize, size_t *msgLenOut);
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_TLSC_H_INCLUDE */
