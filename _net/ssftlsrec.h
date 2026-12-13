/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsrec.h                                                                                   */
/* Provides the TLS 1.3 record connection shared by the TLS client and server (RFC 8446).        */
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
#ifndef SSF_TLSREC_H_INCLUDE
#define SSF_TLSREC_H_INCLUDE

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
/* Unit-test builds of a TLS role get the scrub report hook */
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
#define SSF_TLSREC_TEST_HOOKS (1)
#else
#define SSF_TLSREC_TEST_HOOKS (0)
#endif

/* Which side of the connection a record connection is */
typedef enum
{
    SSF_TLSREC_ROLE_MIN = -1,
    SSF_TLSREC_ROLE_CLIENT,
    SSF_TLSREC_ROLE_SERVER,
    SSF_TLSREC_ROLE_MAX
} SSFTLSRecRole_t;

/* Partial I/O tracking for resumable record send/receive */
typedef struct SSFTLSRecIO
{
    uint8_t hdr[SSF_TLS_RECORD_HEADER_SIZE]; /* The record header being received / judged */
    size_t hdrPos;                   /* Header bytes received into hdr */
    uint16_t fragLen;
    size_t fragPos;
    uint8_t *fragDst;                /* Where the fragment is being received */
    bool hdrComplete;
    bool isDiscard;                  /* A skipped 0-RTT record: read and dropped, not buffered */
    uint8_t *sendBuf;                /* The role's send record buffer */
    size_t sendBufSize;
    size_t sendTotal;
    size_t sendPos;
    bool sendPending;
} SSFTLSRecIO_t;

/* The record connection: a role embeds one and sets its buffers and limits before use */
typedef struct SSFTLSRec
{
    SSFTLSRecRole_t role;
    SSFNetTransport_t *inner;        /* Byte stream the records travel over */
    bool peerClosed;                 /* Inner transport reported CLOSED */
    bool peerClosedMidRecord;        /* ...with part of a record read: truncated */
    bool innerOpen;                  /* The inner transport is open and close() is still owed */
    bool ioFailed;                   /* Inner transport failed: no alert can be delivered */
    bool peerAlerted;                /* Peer sent a fatal alert: none is sent back (RFC 8446 6) */
    bool peerCloseNotify;            /* Peer sent close_notify: answered with close_notify */
    bool closeNotifySent;            /* shutdown() encrypted close_notify: no more data sent */
    bool isSendLost;                 /* Bytes send() took were not delivered: no orderly end */
    bool helloSent;                  /* The peer has seen this handshake begin */
    bool hsSendMid;                  /* A handshake message is part-sent: no other record (5.1) */
    bool peerHelloSeen;              /* Server: ClientHello1 parsed; change_cipher_spec may come */
    uint8_t pendingAlert;            /* Fatal alert for the first failure; 0 = none recorded */

    /* Negotiated */
    uint16_t cipherSuite;
    SSFHMACHash_t hash;
    uint16_t hashLen;
    uint16_t keyLen;
    bool connected;

    /* Application secrets, kept for KeyUpdate and the exporter */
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

    /* The one receive buffer: records decrypted in place, handshake messages reassembled */
    uint8_t *buf;                    /* The role's buffer: bufRoom bytes + the AEAD tag */
    size_t bufRoom;
    size_t bufLen;                   /* Total bytes in buf */
    size_t bufPos;                   /* Current parse position */
    SSFTLSRecIO_t io;

    /* Limits set by the role */
    size_t maxRecvRecord;            /* Largest record plaintext received (record_size_limit) */
    size_t maxSendRecord;            /* Largest record plaintext sent */
    size_t maxHandshakeMsg;          /* Largest handshake message, 0 = what buf holds */
    uint32_t keyUpdateRecords;       /* Records sent on one key before a KeyUpdate */

    /* A server's skip of a client's 0-RTT records (RFC 8446 4.2.10): fragment bytes still */
    /* skippable, 0 = none; set by the role, cleared once a record deprotects              */
    uint32_t earlySkip;

    /* record_size_limit (RFC 8449): largest TLSInnerPlaintext the peer accepts, 0 = none */
    uint16_t peerRecordLimit;

    /* Post-handshake handshake message (RFC 8446 4.6) being parsed record by record */
    uint8_t phHdr[4];
    uint8_t phHdrLen;
    uint8_t phType;
    uint32_t phRemain;
    bool keyUpdateOwed;              /* Peer asked for a KeyUpdate: sent before the next data */
    uint32_t sendRecordsOnKey;       /* Records sent under the current application send key */
} SSFTLSRec_t;

/* Trust store: DER CA certificates (trust anchors) in caller memory, for ssftlsc and ssftlsd */
typedef struct SSFTLSRecTrustStore
{
    const uint8_t **caDer;
    const uint32_t *caDerLen;
    uint8_t count;
} SSFTLSRecTrustStore_t;

/* SSFTLSRecTrustFromPEM() results */
typedef enum
{
    SSF_TLSREC_TRUST_OK,
    SSF_TLSREC_TRUST_ERR_PEM,     /* A malformed PEM block (BEGIN / END lines, Base64) */
    SSF_TLSREC_TRUST_ERR_LABEL,   /* A block that is not a CERTIFICATE */
    SSF_TLSREC_TRUST_ERR_CERT,    /* A CERTIFICATE that is not exactly one X.509 certificate */
    SSF_TLSREC_TRUST_ERR_COUNT,   /* More certificates than maxCount (255 when measuring) */
    SSF_TLSREC_TRUST_ERR_SIZE,    /* The certificates do not fit poolSize bytes */
    SSF_TLSREC_TRUST_ERR_EMPTY,   /* No certificate in the input */
} SSFTLSRecTrustResult_t;

/* Public key type of the peer's end-entity certificate, for matching CertificateVerify */
typedef enum
{
    SSF_TLSREC_LEAF_KEY_UNKNOWN,
    SSF_TLSREC_LEAF_KEY_P256,          /* id-ecPublicKey, secp256r1 */
    SSF_TLSREC_LEAF_KEY_P384,          /* id-ecPublicKey, secp384r1 */
    SSF_TLSREC_LEAF_KEY_RSA,           /* rsaEncryption */
    SSF_TLSREC_LEAF_KEY_ED25519,
    SSF_TLSREC_LEAF_KEY_MLDSA44,       /* id-ml-dsa-44 / 65 / 87 (RFC 9881) */
    SSF_TLSREC_LEAF_KEY_MLDSA65,
    SSF_TLSREC_LEAF_KEY_MLDSA87
} SSFTLSRecLeafKey_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Builds a trust store from a PEM certificate or bundle, or measures it with poolOpt NULL */
SSFTLSRecTrustResult_t SSFTLSRecTrustFromPEM(const char *pem, size_t pemLen, uint8_t *poolOpt,
                                             size_t poolSize, const uint8_t **dersOpt,
                                             uint32_t *lensOpt, uint8_t maxCount,
                                             SSFTLSRecTrustStore_t *storeOutOpt,
                                             size_t *poolUsedOut, uint8_t *countOut);

/* For the TLS roles (ssftlsc, ssftlsd) only; an application uses a role's interface. */
void SSFTLSRecScrubBuf(void *buf, size_t bufLen);
#if SSF_TLSREC_TEST_HOOKS == 1
void SSFTLSRecScrub(const char *whatStr, void *buf, size_t bufLen);
#else
/* Without the test hook nothing reads whatStr, so the name strings stay out of the image */
#define SSFTLSRecScrub(whatStr, buf, bufLen) SSFTLSRecScrubBuf((buf), (bufLen))
#endif
void SSFTLSRecSetAlert(SSFTLSRec_t *r, uint8_t desc);
SSFTLSIOResult_t SSFTLSRecSendPending(SSFTLSRec_t *r);
void SSFTLSRecSetKeys(SSFTLSRec_t *r, SSFTLSRecordState_t *stateInOut, bool *initedInOut,
                      const uint8_t *key, const uint8_t *iv);
SSFTLSIOResult_t SSFTLSRecSendPlainOnce(SSFTLSRec_t *r, uint8_t ct, const uint8_t *data,
                                        size_t len);
SSFTLSIOResult_t SSFTLSRecSendEncOnce(SSFTLSRec_t *r, uint8_t ct, const uint8_t *data,
                                      size_t len);
SSFTLSIOResult_t SSFTLSRecRecvHandshakeOnce(SSFTLSRec_t *r, const uint8_t **msgOut,
                                            size_t *bodyLenOut, uint8_t *hsTypeOut,
                                            bool addToTranscript);
bool SSFTLSRecHandshakeAtRecordEnd(SSFTLSRec_t *r, const char *whatStr);
size_t SSFTLSRecSendRecordMax(const SSFTLSRec_t *r);
bool SSFTLSRecPostHandshakeFeed(SSFTLSRec_t *r, const uint8_t *rec, size_t recLen,
                                uint8_t *alertOut, uint8_t *kuOut);
bool SSFTLSRecRecordTypeAllowed(const SSFTLSRec_t *r, uint8_t contentType);
void SSFTLSRecNextTrafficSecret(const SSFTLSRec_t *r, uint8_t *secretInOut);
void SSFTLSRecSendAlert(SSFTLSRec_t *r, uint8_t level, uint8_t desc);
void SSFTLSRecWipe(SSFTLSRec_t *r);
SSFNetIOResult_t SSFTLSRecFail(SSFTLSRec_t *r);
SSFTLSIOResult_t SSFTLSRecAppSend(SSFTLSRec_t *r, const uint8_t *buf, size_t bufLen,
                                  size_t *sentOut);
SSFTLSIOResult_t SSFTLSRecAppRecv(SSFTLSRec_t *r, uint8_t *bufOut, size_t bufSize,
                                  size_t *gotOut);
SSFTLSIOResult_t SSFTLSRecShutdown(SSFTLSRec_t *r);
SSFTLSIOResult_t SSFTLSRecCloseAnswer(SSFTLSRec_t *r);
void SSFTLSRecClose(SSFTLSRec_t *r, bool isHandshaking);
void SSFTLSRecDeriveAppSecrets(SSFTLSRec_t *r, const uint8_t *handshakeSecret);
void SSFTLSRecEnterAppRecvKeys(SSFTLSRec_t *r);
void SSFTLSRecEnterAppSendKeys(SSFTLSRec_t *r);
void SSFTLSRecExport(const SSFTLSRec_t *r, const char *labelStr, const uint8_t *contextOpt,
                     size_t contextLen, uint8_t *okmOut, size_t okmLen);
bool SSFTLSRecCertMatchesKey(const uint8_t *der, uint32_t derLen, const SSFPKey_t *key);
bool SSFTLSRecCertChainFits(const uint8_t *const *chainDer, const uint32_t *chainLens,
                            uint8_t count);
size_t SSFTLSRecCertMsgLen(const uint32_t *chainLens, uint8_t count);
void SSFTLSRecCertMsgCopy(const uint8_t *const *chainDer, const uint32_t *chainLens,
                          uint8_t count, size_t off, uint8_t *dstOut, size_t dstSize);

/* The HelloRetryRequest random (RFC 8446 4.1.3) */
SSFTLSRecLeafKey_t SSFTLSRecLeafKeyType(const SSFX509Cert_t *cert);
bool SSFTLSRecSchemeMatchesKey(uint16_t scheme, SSFTLSRecLeafKey_t key);
uint8_t SSFTLSRecChainAlert(SSFX509VerifyCode_t code);
bool SSFTLSRecParseCertificate(const uint8_t *body, size_t bodyLen,
                               const uint8_t **chainDerPtrsOut, uint32_t *chainDerLensOut,
                               uint8_t *chainLenOut, uint8_t *seenOut, uint8_t *alertOut);
bool SSFTLSRecVerifyCV(uint16_t scheme, const uint8_t *pubKey, size_t pubKeyLen,
                       const uint8_t *content, size_t contentLen, const uint8_t *sig,
                       size_t sigLen);
extern const uint8_t SSFTLSRecHrrRandom[32];

#if SSF_TLSREC_TEST_HOOKS == 1
/* Unit-test builds report each secret wipe here when it is set */
extern void (*_ssftlsrecScrubTestHook)(void *ctx, const char *whatStr, const void *buf,
                                       size_t bufLen);
extern void *_ssftlsrecScrubTestHookCtx;
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_TLSREC_H_INCLUDE */
