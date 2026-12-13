/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsd.h                                                                                     */
/* Provides a TLS 1.3 server (RFC 8446) as a listener over another listener.                     */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2026 Supurloop Software LLC                                                         */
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
#ifndef SSF_TLSD_H_INCLUDE
#define SSF_TLSD_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssftls.h"
#include "ssfnet.h"
#include "ssftlsrec.h"
#include "ssfpkey.h"
#include "ssfmlkem.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
/* The receive buffer's data room: one record plaintext and its inner content type */
#define SSF_TLSD_HSBUF_SIZE (SSF_TLSD_CONFIG_MAX_RECV_RECORD + 1u)

/* The largest client key share of the groups built (RFC 10024: an EC share before ML-KEM's) */
#if (SSF_MLKEM_CONFIG_ENABLE_1024 == 1) && (SSF_EC_CONFIG_ENABLE_P384 == 1)
#define SSF_TLSD_SHARE_SIZE (97u + SSF_MLKEM_1024_EK_SIZE)
#elif (SSF_MLKEM_CONFIG_ENABLE_768 == 1) && (SSF_EC_CONFIG_ENABLE_P256 == 1)
#define SSF_TLSD_SHARE_SIZE (65u + SSF_MLKEM_768_EK_SIZE)
#elif SSF_MLKEM_CONFIG_ENABLE_768 == 1
#define SSF_TLSD_SHARE_SIZE (SSF_MLKEM_768_EK_SIZE + 32u)
#elif SSF_EC_CONFIG_ENABLE_P384 == 1
#define SSF_TLSD_SHARE_SIZE (97u)
#elif SSF_EC_CONFIG_ENABLE_P256 == 1
#define SSF_TLSD_SHARE_SIZE (65u)
#else
#define SSF_TLSD_SHARE_SIZE (32u)
#endif

/* No ALPN protocol chosen */
#define SSF_TLSD_ALPN_NONE (0xFFu)

/* Bytes of SSFTLSDConnGetPeerCertHash()'s hash: SHA-256 */
#define SSF_TLSD_PEER_CERT_HASH_SIZE (32u)

/* Returns true if the server answers to nameStr, the client's server_name (RFC 6066 3) */
typedef bool (*SSFTLSDSNIFn_t)(const char *nameStr, void *ctxOpt);

/* Returns true to accept child's client, whose verified leaf certificate is leafDer (D06a) */
typedef bool (*SSFTLSDClientCertFn_t)(SSFNetTransport_t *child, const uint8_t *leafDer,
                                      uint32_t leafLen, void *ctxOpt);

/* Whether a listener asks clients for a certificate */
typedef enum
{
    SSF_TLSD_CLIENT_AUTH_MIN = -1,
    SSF_TLSD_CLIENT_AUTH_NONE,       /* Default: no CertificateRequest */
    SSF_TLSD_CLIENT_AUTH_REQUEST,    /* Asked; a client may send none */
    SSF_TLSD_CLIENT_AUTH_REQUIRE,    /* Asked; without one the handshake fails */
    SSF_TLSD_CLIENT_AUTH_MAX
} SSFTLSDClientAuth_t;

/* When client certificate validity periods are checked; see SSFTLSDListenerSetValidityPolicy() */
typedef enum
{
    SSF_TLSD_VALIDITY_ALWAYS = 0,    /* Default: checked; no trusted time fails the handshake */
    SSF_TLSD_VALIDITY_IF_TIME_KNOWN, /* Checked with a trusted time, skipped (warned) without */
    SSF_TLSD_VALIDITY_NEVER,         /* Never checked (warned): expired certificates accepted */
    SSF_TLSD_VALIDITY_MAX
} SSFTLSDValidityPolicy_t;

/* Where an accepted child is */
typedef enum
{
    SSF_TLSD_CONN_MIN = -1,
    SSF_TLSD_CONN_IDLE,              /* Initialized or closed; may be accepted into */
    SSF_TLSD_CONN_WAIT_PERMIT,       /* Accepted; reads its ClientHello, then waits for a permit */
    SSF_TLSD_CONN_HANDSHAKE,         /* Holds a permit; the handshake is running */
    SSF_TLSD_CONN_CONNECTED,         /* Handshake complete; application data flows */
    SSF_TLSD_CONN_CLOSED,            /* Ended by close_notify, either side's; keys wiped; */
                                     /* recv() and send() return CLOSED                   */
    SSF_TLSD_CONN_ERROR,             /* Failed; every call but close() returns ERROR or CLOSED */
    SSF_TLSD_CONN_MAX
} SSFTLSDConnState_t;

typedef struct SSFTLSDConn SSFTLSDConn_t;

/* A TLS listener: pass &ls->listener to a server. Its children are SSFTLSDConn_t. */
typedef struct SSFTLSDListener
{
    SSFNetListener_t listener;       /* Must be first; this is what a server is handed */
    SSFNetListener_t *inner;         /* The listener the connections arrive on (TCP) */
    SSFPortTick_t hsTimeout;         /* Most time a child holds a handshake permit */
    SSFTLSTraceCtx_t trace;          /* Copied into each child at accept() */
    const uint8_t *const *chainDer;  /* The certificate chain, leaf first; app owned */
    const uint32_t *chainLens;
    uint8_t chainCount;              /* 0 = no certificate set: listen() refuses */
    const SSFPKey_t *key;            /* The leaf's private key; app owned */
    const char *const *alpnProtos;   /* ALPN protocols in preference order; app owned */
    uint8_t alpnCount;               /* 0 = no ALPN */
    SSFTLSDSNIFn_t sniFn;            /* NULL = any server_name */
    void *sniCtx;
    SSFTLSDClientAuth_t clientAuth;  /* Client authentication; NONE sends no CertificateRequest */
    SSFTLSRecTrustStore_t trust;     /* Client certificates' anchors; the arrays app owned */
    SSFTLSDClientCertFn_t certFn;    /* NULL = any verified client certificate */
    void *certCtx;
    SSFTLSDValidityPolicy_t validityPolicy; /* Client certificate dates; default ALWAYS */
    SSFTLSDConn_t *holder[SSF_TLSD_CONFIG_MAX_HANDSHAKES]; /* Permit holders; NULL = free */
    uint16_t attached;               /* Children accepted and not yet closed */
    uint32_t cfgGen;                 /* Bumped by each setter: a parsed ClientHello is stale */
    uint32_t magic;
} SSFTLSDListener_t;

/* A TLS child: one per connection, paired with an idle child of the inner listener */
struct SSFTLSDConn
{
    SSFNetTransport_t transport;     /* Must be first; this is what the server is handed */
    SSFTLSRec_t rec;                 /* The record connection, role server */
    SSFTLSDConnState_t state;
    SSFTLSDListener_t *listener;     /* The listener that accepted it, until close() */
    SSFPortTick_t hsDeadline;        /* When the permit expires, in HANDSHAKE */
    uint32_t cfgGen;                 /* The listener's cfgGen its ClientHello was parsed under */

    /* What the ClientHello selected */
    uint16_t group;                  /* Key exchange group */
    bool isHrr;                      /* A HelloRetryRequest asks for a share of group (one) */
    uint16_t scheme;                 /* CertificateVerify signature scheme */
    uint8_t alpnIndex;               /* Index in the listener's ALPN list, or ALPN_NONE */
    const char *alpnName;            /* The protocol chosen, kept past SetALPN; NULL for none */
    bool isEarlyData;                /* The client sent early_data; its records are skipped */
    uint8_t sessionId[32];           /* legacy_session_id, echoed in ServerHello */
    uint8_t sessionIdLen;
    uint8_t clientShare[SSF_TLSD_SHARE_SIZE];
    uint16_t clientShareLen;
    bool isSniAck;                   /* A server_name was accepted: EncryptedExtensions says so */
    uint8_t sniHash[32];             /* SHA-256 of ClientHello1's server_name, 0s for none */
    bool isInCallback;               /* An app check is running: its transport is off limits */
    bool isCertReq;                  /* The flight asks for a client certificate */

    /* The server flight */
    uint8_t hsStep;                  /* Where the handshake is, in HANDSHAKE */
    uint16_t eeLen;                  /* EncryptedExtensions bytes at hsBuf[0] */
    uint16_t cvFinLen;               /* CertificateVerify and Finished bytes after them */
    uint32_t msgLen;                 /* Bytes of the ServerHello or flight being sent */
    uint32_t msgOff;                 /* Bytes of it cut into records so far */
    uint8_t handshakeSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t clientHsSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t serverHsSecret[SSF_TLS_MAX_HASH_SIZE];

    /* Client authentication: the chain and CertificateVerify stay in hsBuf until verified */
    const uint8_t *peerChain[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint32_t peerChainLens[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t peerChainLen;
    SSFTLSRecLeafKey_t peerKeyType;  /* The leaf's key type */
    uint16_t peerKeyLen;             /* Its public key, kept in sendRecordBuf until CONNECTED */
    const uint8_t *cvMsg;            /* The client CertificateVerify, header included */
    uint16_t cvMsgLen;
    bool isPeerCert;                 /* A client certificate was verified */
    uint8_t peerCertHash[SSF_TLSD_PEER_CERT_HASH_SIZE]; /* Its leaf's SHA-256 */

    /* rec's buffers: receive (records decrypted in place, messages reassembled) and send */
    uint8_t hsBuf[SSF_TLSD_HSBUF_SIZE + SSF_TLS_AEAD_TAG_SIZE];
    uint8_t sendRecordBuf[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSD_CONFIG_MAX_SEND_RECORD + 1u +
                          SSF_TLS_AEAD_TAG_SIZE];
    uint32_t magic;
};

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Prepares a TLS listener over inner; hsTimeout > 0 bounds each handshake from its permit */
void SSFTLSDListenerInit(SSFTLSDListener_t *ls, SSFNetListener_t *inner, SSFPortTick_t hsTimeout);

/* Stops listening and releases the listener; every child it accepted must be closed first */
void SSFTLSDListenerDeInit(SSFTLSDListener_t *ls);

/* Sets an optional trace callback for the children accepted from now; NULL disables tracing */
void SSFTLSDListenerSetTrace(SSFTLSDListener_t *ls, SSFTLSTraceFn_t traceFnOpt,
                             void *traceCtxOpt);

/* Sets, or clears with all NULL / 0, the certificate chain (leaf first) and the leaf's key */
bool SSFTLSDListenerSetCert(SSFTLSDListener_t *ls, const uint8_t *const *chainDerOpt,
                            const uint32_t *chainLensOpt, uint8_t chainCount,
                            const SSFPKey_t *keyOpt);

/* Sets, or clears with NULL, 0, the ALPN protocols in preference order; false if invalid */
bool SSFTLSDListenerSetALPN(SSFTLSDListener_t *ls, const char *const *protosOpt, uint8_t count);

/* Sets, or clears with NULL, the server_name check; without one any name is answered */
void SSFTLSDListenerSetSNICheck(SSFTLSDListener_t *ls, SSFTLSDSNIFn_t fnOpt, void *ctxOpt);

/* Sets client authentication and, unless NONE, its trust anchors; false if none are given */
bool SSFTLSDListenerSetClientAuth(SSFTLSDListener_t *ls, SSFTLSDClientAuth_t mode,
                                  const SSFTLSRecTrustStore_t *trustOpt);

/* Sets, or clears with NULL, the check of each verified client certificate */
void SSFTLSDListenerSetClientCertCheck(SSFTLSDListener_t *ls, SSFTLSDClientCertFn_t fnOpt,
                                       void *ctxOpt);

#if SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
/* Sets when client certificate validity periods are checked */
void SSFTLSDListenerSetValidityPolicy(SSFTLSDListener_t *ls, SSFTLSDValidityPolicy_t policy);
#else
/* Compiled out (SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT is 0): any call is a compile error */
#define SSFTLSDListenerSetValidityPolicy(ls, policy) do { \
    typedef char SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT_is_0_validity_opt_out_compiled_out[-1]; \
    } while (0)
#endif

/* Prepares a TLS child over inner, an idle child of the inner listener's kind */
void SSFTLSDConnInit(SSFTLSDConn_t *c, SSFNetTransport_t *inner);

/* Closes any connection and wipes the child */
void SSFTLSDConnDeInit(SSFTLSDConn_t *c);

/* Returns where the child is */
SSFTLSDConnState_t SSFTLSDConnGetState(const SSFTLSDConn_t *c);

/* Copies the verified client certificate's SHA-256; false if the client sent none */
bool SSFTLSDConnGetPeerCertHash(SSFNetTransport_t *child, uint8_t *hashOut, size_t hashSize);

/* Returns the ALPN protocol chosen, one of the listener's strings, or NULL before CONNECTED or */
/* if none was                                                                                  */
const char *SSFTLSDConnGetALPN(SSFNetTransport_t *child);

#if SSF_CONFIG_TLSD_UNIT_TEST == 1
/* Unit-test injection for the RFC 8448 replay; a NULL or 0 member is not injected */
typedef struct
{
    const uint8_t *random;           /* 32 bytes: the ServerHello random */
    const uint8_t *x25519Priv;       /* 32 bytes: the X25519 ephemeral private key */
    uint16_t suite;                  /* Chosen first when the client lists it */
    const uint8_t *ee;               /* The whole EncryptedExtensions message */
    uint16_t eeLen;
    const uint8_t *sig;              /* The CertificateVerify signature */
    uint16_t sigLen;
    uint16_t group;                  /* Chosen first when the client lists it */
    const uint8_t *cookie;           /* A cookie for the HelloRetryRequest, at most 255 bytes */
    uint16_t cookieLen;
    const uint8_t *ecPriv;           /* The P-256 or P-384 ephemeral private key */
    bool isCvBad;                    /* The client CertificateVerify checked on altered content */
    uint32_t earlySkip;              /* Not 0: ClientHello1 taken as sending early_data, */
                                     /* with this skip bound                             */
    uint16_t cvScheme;               /* The client CertificateVerify's scheme replaced */
} SSFTLSDUTInject_t;
extern SSFTLSDUTInject_t _ssftlsdUTInject;

void SSFTLSDUnitTest(void);
#endif /* SSF_CONFIG_TLSD_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_TLSD_H_INCLUDE */
