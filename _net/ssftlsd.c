/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsd.c                                                                                     */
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
#include <string.h>
#include <stddef.h>
#include "ssfassert.h"
#include "ssftlsd.h"
#include "ssfcrypt.h"
#include "ssfnet.h"
#include "ssfrsa.h"
#include "ssfstr.h"
#include "ssfhkdf.h"
#include "ssfprng.h"
#include "ssfx25519.h"
#include "ssfecdsa.h"
#include "ssfed25519.h"
#include "ssfmldsa.h"
#include "ssfsha2.h"
#include "ssfx509.h"
#include "ssfrtc.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines                                                                                */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSD_LISTENER_MAGIC (0x544c534cul)   /* 'TLSL' */
#define SSF_TLSD_CONN_MAGIC (0x544c5344ul)       /* 'TLSD' */

/* Extensions ssftls.h does not name */
#define SSF_TLSD_EXT_RECORD_SIZE_LIMIT (28u)     /* RFC 8449 4 */
#define SSF_TLSD_EXT_EARLY_DATA (42u)            /* RFC 8446 4.2.10 */
#define SSF_TLSD_EXT_SIG_ALGS_CERT (50u)         /* RFC 8446 4.2.3 */
#define SSF_TLSD_EXT_COOKIE (44u)                /* RFC 8446 4.2.2 */
#define SSF_TLSD_HS_MESSAGE_HASH (254u)          /* RFC 8446 4.4.1 */
#define SSF_TLSD_ALERT_UNRECOGNIZED_NAME ((uint8_t)112u) /* RFC 6066 3 */
#define SSF_TLSD_ALERT_ACCESS_DENIED ((uint8_t)49u)      /* RFC 8446 6.2 */

/* record_size_limit: a TLSInnerPlaintext limit of 64..2^14+1 (larger values mean 2^14+1) */
#define SSF_TLSD_RSL_MIN (64u)
#define SSF_TLSD_RSL_MAX (16384u + 1u)

/* Extensions checked for duplicates, one bit each */
#define SSF_TLSD_SEEN_VERSIONS (0x0001ul)
#define SSF_TLSD_SEEN_GROUPS (0x0002ul)
#define SSF_TLSD_SEEN_KEY_SHARE (0x0004ul)
#define SSF_TLSD_SEEN_SIG_ALGS (0x0008ul)
#define SSF_TLSD_SEEN_SIG_ALGS_CERT (0x0010ul)
#define SSF_TLSD_SEEN_SERVER_NAME (0x0020ul)
#define SSF_TLSD_SEEN_ALPN (0x0040ul)
#define SSF_TLSD_SEEN_RSL (0x0080ul)
#define SSF_TLSD_SEEN_EARLY_DATA (0x0100ul)
#define SSF_TLSD_SEEN_PSK (0x0200ul)
#define SSF_TLSD_SEEN_PSK_MODES (0x0400ul)

/* Where a child is within SSF_TLSD_CONN_HANDSHAKE */
#define SSF_TLSD_STEP_RECV_CH (0u)               /* Reading the ClientHello */
#define SSF_TLSD_STEP_SEND_HRR (1u)              /* Sending the HelloRetryRequest */
#define SSF_TLSD_STEP_HRR_CCS (2u)               /* Sending change_cipher_spec after it, if any */
#define SSF_TLSD_STEP_RECV_CH2 (3u)              /* Reading the second ClientHello */
#define SSF_TLSD_STEP_KEYX (4u)                  /* Key exchange and ServerHello (a crypto step) */
#define SSF_TLSD_STEP_SEND_SH (5u)               /* Sending the ServerHello */
#define SSF_TLSD_STEP_CCS (6u)                   /* Sending change_cipher_spec, if any */
#define SSF_TLSD_STEP_SIGN (7u)                  /* The flight and its signature (a crypto step) */
#define SSF_TLSD_STEP_SEND_FLIGHT (8u)           /* Sending EE, Certificate, CV, Finished */
#define SSF_TLSD_STEP_RECV_FIN (9u)              /* Reading the client Finished */
#define SSF_TLSD_STEP_RECV_CERT (10u)            /* Reading the client Certificate */
#define SSF_TLSD_STEP_VERIFY_CHAIN (11u)         /* Its chain (a crypto step) */
#define SSF_TLSD_STEP_RECV_CV (12u)              /* Reading the client CertificateVerify */
#define SSF_TLSD_STEP_VERIFY_CV (13u)            /* Its signature (a crypto step) */

/* The largest EncryptedExtensions: server_name, a 255-byte ALPN name, record_size_limit */
#define SSF_TLSD_EE_MAX (6u + 4u + (7u + 255u) + 6u)
/* The largest Finished */
#define SSF_TLSD_FIN_MAX (4u + SSF_TLS_MAX_HASH_SIZE)
/* Most 0-RTT record bytes skipped for a client that sent early_data (RFC 8446 4.2.10) */
#define SSF_TLSD_EARLY_SKIP_MAX (65536ul)
/* CertificateRequest: an empty context and signature_algorithms of at most 11 schemes */
#define SSF_TLSD_CR_MAX (4u + 1u + 2u + (6u + (2u * 11u)))
/* The signed content of a CertificateVerify: 64 spaces, a 33-byte context string, its 0 */
#define SSF_TLSD_CV_PREFIX (64u + 33u + 1u)
/* The largest ServerHello: a 32-byte session id and SecP384r1MLKEM1024's share */
#define SSF_TLSD_SH_MAX (4u + 2u + 32u + 33u + 3u + 2u + (8u + 97u + 1568u) + 6u)
typedef char _SSFTLSDServerHelloFits_t[(SSF_TLSD_HSBUF_SIZE >= SSF_TLSD_SH_MAX) ? 1 : -1];

/* What a ClientHello decided, which ClientHello2 must decide alike (RFC 8446 4.1.2) */
typedef struct
{
    uint16_t suite;
    uint16_t group;
    uint16_t scheme;
    uint8_t alpnIndex;
    bool isSniAck;
    bool isHrr;
    uint16_t peerRecordLimit;        /* record_size_limit, 0 = not sent */
    uint8_t sessionIdLen;
    uint8_t sessionId[32];
} SSFTLSDChoice_t;

/* What reading a ClientHello collects, for the checks and choices that follow */
typedef struct
{
    const uint8_t *suites;           /* cipher_suites */
    size_t suitesLen;
    const uint8_t *groups;           /* supported_groups, NULL = not sent */
    size_t groupsLen;
    const uint8_t *shares;           /* key_share, NULL = not sent */
    size_t sharesLen;
    const uint8_t *sigAlgs;          /* signature_algorithms, NULL = not sent */
    size_t sigAlgsLen;
    const uint8_t *alpn;             /* ALPN protocol list, NULL = not sent */
    size_t alpnLen;
    const uint8_t *name;             /* server_name host_name, NULL = not sent */
    size_t nameLen;
    uint32_t seen;                   /* SSF_TLSD_SEEN_ bits of the extensions read */
    bool hasVersion13;               /* supported_versions lists TLS 1.3 */
    bool isCompBad;                  /* Compression other than the one null method */
} _SSFTLSDHello_t;

/* The groups, suites and signatures this build can compute */
#define _SSF_TLSD_P256 (SSF_EC_CONFIG_ENABLE_P256 == 1)
#define _SSF_TLSD_P384 (SSF_EC_CONFIG_ENABLE_P384 == 1)
#define _SSF_TLSD_XM (SSF_MLKEM_CONFIG_ENABLE_768 == 1)
#define _SSF_TLSD_H256 (_SSF_TLSD_XM && _SSF_TLSD_P256)
#define _SSF_TLSD_H384 ((SSF_MLKEM_CONFIG_ENABLE_1024 == 1) && _SSF_TLSD_P384)
#define _SSF_TLSD_ECDSA_SIGN (SSF_ECDSA_CONFIG_ENABLE_SIGN == 1)
#define _SSF_TLSD_PSS ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1))
#define _SSF_TLSD_PKCS1 ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1))
#define _SSF_TLSD_MLDSA_SIGN (SSF_MLDSA_ENABLE && (SSF_MLDSA_CONFIG_ENABLE_SIGN == 1))
/* An ML-DSA set's client key is verified if its public key fits the stash, sendRecordBuf */
#define _SSF_TLSD_STASH (SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSD_CONFIG_MAX_SEND_RECORD + 1u + \
                         SSF_TLS_AEAD_TAG_SIZE)
#define _SSF_TLSD_V44 ((SSF_MLDSA_CONFIG_ENABLE_44 == 1) && \
                       (SSF_MLDSA_44_PK_SIZE <= _SSF_TLSD_STASH))
#define _SSF_TLSD_V65 ((SSF_MLDSA_CONFIG_ENABLE_65 == 1) && \
                       (SSF_MLDSA_65_PK_SIZE <= _SSF_TLSD_STASH))
#define _SSF_TLSD_V87 ((SSF_MLDSA_CONFIG_ENABLE_87 == 1) && \
                       (SSF_MLDSA_87_PK_SIZE <= _SSF_TLSD_STASH))

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
SSFTLSDUTInject_t _ssftlsdUTInject;
#endif

/* The schemes offered in CertificateRequest. rsa_pkcs1_* is for certificate signatures only     */
/* (RFC 9846 4.3.3): it fits no key in SSFTLSRecSchemeMatchesKey(), so a client CertificateVerify */
/* that uses it is refused.                                                                      */
static const uint16_t _SSFTLSDVerifySchemes[] = {
#if _SSF_TLSD_P256
    SSF_TLS_SIG_ECDSA_SECP256R1_SHA256,
#endif
#if _SSF_TLSD_P384
    SSF_TLS_SIG_ECDSA_SECP384R1_SHA384,
#endif
    SSF_TLS_SIG_ED25519,
#if _SSF_TLSD_PSS
    SSF_TLS_SIG_RSA_PSS_RSAE_SHA256,
    SSF_TLS_SIG_RSA_PSS_RSAE_SHA384,
#endif
#if _SSF_TLSD_PKCS1
    SSF_TLS_SIG_RSA_PKCS1_SHA256,
    SSF_TLS_SIG_RSA_PKCS1_SHA384,
    SSF_TLS_SIG_RSA_PKCS1_SHA512,
#endif
#if _SSF_TLSD_V44
    SSF_TLS_SIG_MLDSA44,
#endif
#if _SSF_TLSD_V65
    SSF_TLS_SIG_MLDSA65,
#endif
#if _SSF_TLSD_V87
    SSF_TLS_SIG_MLDSA87,
#endif
};

/* Cipher suites in the server's preference order */
static const uint16_t _SSFTLSDSuites[] = {
    SSF_TLS_CS_CHACHA20_POLY1305_SHA256,
    SSF_TLS_CS_AES_128_GCM_SHA256,
    SSF_TLS_CS_AES_256_GCM_SHA384,
    SSF_TLS_CS_AES_128_CCM_SHA256
};

/* Key exchange groups in the server's preference order: hybrids first (RFC 10024) */
static const uint16_t _SSFTLSDGroups[] = {
#if _SSF_TLSD_XM
    SSF_TLS_GROUP_X25519MLKEM768,
#endif
#if _SSF_TLSD_H256
    SSF_TLS_GROUP_SECP256R1MLKEM768,
#endif
#if _SSF_TLSD_H384
    SSF_TLS_GROUP_SECP384R1MLKEM1024,
#endif
    SSF_TLS_GROUP_X25519,
#if _SSF_TLSD_P256
    SSF_TLS_GROUP_SECP256R1,
#endif
#if _SSF_TLSD_P384
    SSF_TLS_GROUP_SECP384R1,
#endif
};

/* --------------------------------------------------------------------------------------------- */
/* Returns the big-endian 16-bit value at buf.                                                   */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFTLSDGet16(const uint8_t *buf)
{
    return (uint16_t)((((uint16_t)buf[0]) << 8) | buf[1]);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of the NUL-terminated str.                                                 */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSDStrLen(SSFCStrIn_t str)
{
    size_t len;

    SSF_REQUIRE(str != NULL);

    SSF_ASSERT(SSFStrLen(str, SIZE_MAX, &len));
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the list of 16-bit values list[0..listLen) holds v.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDListHas(const uint8_t *list, size_t listLen, uint16_t v)
{
    size_t i;

    SSF_REQUIRE((list != NULL) || (listLen == 0u));

    for (i = 0; (i + 1u) < listLen; i += 2u)
    {
        if (_SSFTLSDGet16(&list[i]) == v) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the exact key_exchange length of a client share for group, 0 if not built.            */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFTLSDShareLen(uint16_t group)
{
    switch (group)
    {
    case SSF_TLS_GROUP_X25519: return 32u;
#if _SSF_TLSD_P256
    case SSF_TLS_GROUP_SECP256R1: return 65u;
#endif
#if _SSF_TLSD_P384
    case SSF_TLS_GROUP_SECP384R1: return 97u;
#endif
#if _SSF_TLSD_XM
    case SSF_TLS_GROUP_X25519MLKEM768: return (uint16_t)(SSF_MLKEM_768_EK_SIZE + 32u);
#endif
#if _SSF_TLSD_H256
    case SSF_TLS_GROUP_SECP256R1MLKEM768: return (uint16_t)(65u + SSF_MLKEM_768_EK_SIZE);
#endif
#if _SSF_TLSD_H384
    case SSF_TLS_GROUP_SECP384R1MLKEM1024: return (uint16_t)(97u + SSF_MLKEM_1024_EK_SIZE);
#endif
    default: return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if group is a post-quantum hybrid (RFC 10024).                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsHybrid(uint16_t group)
{
    return ((group == SSF_TLS_GROUP_X25519MLKEM768) ||
            (group == SSF_TLS_GROUP_SECP256R1MLKEM768) ||
            (group == SSF_TLS_GROUP_SECP384R1MLKEM1024));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if this build can sign a CertificateVerify with a key of type.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDCanSignWithKey(SSFPKeyType_t type)
{
    switch (type)
    {
    case SSF_PKEY_TYPE_P256: return (_SSF_TLSD_P256 && _SSF_TLSD_ECDSA_SIGN);
    case SSF_PKEY_TYPE_P384: return (_SSF_TLSD_P384 && _SSF_TLSD_ECDSA_SIGN);
    case SSF_PKEY_TYPE_RSA: return _SSF_TLSD_PSS;
    case SSF_PKEY_TYPE_ED25519: return true;
    case SSF_PKEY_TYPE_MLDSA44: return ((SSF_MLDSA_CONFIG_ENABLE_44 == 1) && _SSF_TLSD_MLDSA_SIGN);
    case SSF_PKEY_TYPE_MLDSA65: return ((SSF_MLDSA_CONFIG_ENABLE_65 == 1) && _SSF_TLSD_MLDSA_SIGN);
    case SSF_PKEY_TYPE_MLDSA87: return ((SSF_MLDSA_CONFIG_ENABLE_87 == 1) && _SSF_TLSD_MLDSA_SIGN);
    default: return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the CertificateVerify scheme for a key of type that the client lists, 0 if none.      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFTLSDChooseScheme(SSFPKeyType_t type, const uint8_t *algs, size_t algsLen)
{
    SSF_REQUIRE(algs != NULL);

    /* Is the key one this build cannot sign with? */
    if (!_SSFTLSDCanSignWithKey(type))
    {
        /* Yes */
        return 0;
    }
    /* No, RSA prefers SHA-256; every other key has one scheme (RFC 8446 4.2.3) */
    switch (type)
    {
    case SSF_PKEY_TYPE_RSA:
        if (_SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_RSA_PSS_RSAE_SHA256))
        {
            return SSF_TLS_SIG_RSA_PSS_RSAE_SHA256;
        }
        if (_SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_RSA_PSS_RSAE_SHA384))
        {
            return SSF_TLS_SIG_RSA_PSS_RSAE_SHA384;
        }
        return 0;
    case SSF_PKEY_TYPE_P256:
        return _SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256) ?
               SSF_TLS_SIG_ECDSA_SECP256R1_SHA256 : 0u;
    case SSF_PKEY_TYPE_P384:
        return _SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_ECDSA_SECP384R1_SHA384) ?
               SSF_TLS_SIG_ECDSA_SECP384R1_SHA384 : 0u;
    case SSF_PKEY_TYPE_ED25519:
        return _SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_ED25519) ? SSF_TLS_SIG_ED25519 : 0u;
    case SSF_PKEY_TYPE_MLDSA44:
        return _SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_MLDSA44) ? SSF_TLS_SIG_MLDSA44 : 0u;
    case SSF_PKEY_TYPE_MLDSA65:
        return _SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_MLDSA65) ? SSF_TLS_SIG_MLDSA65 : 0u;
    case SSF_PKEY_TYPE_MLDSA87:
        return _SSFTLSDListHas(algs, algsLen, SSF_TLS_SIG_MLDSA87) ? SSF_TLS_SIG_MLDSA87 : 0u;
    default:
        return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the listener whose table is l.                                                        */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSDListener_t *_SSFTLSDListenerSelf(SSFNetListener_t *l)
{
    SSFTLSDListener_t *ls;

    SSF_REQUIRE(l != NULL);
    ls = (SSFTLSDListener_t *)(void *)l;
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    return ls;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the child whose table is t.                                                           */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSDConn_t *_SSFTLSDSelf(SSFNetTransport_t *t)
{
    SSFTLSDConn_t *c;

    SSF_REQUIRE(t != NULL);
    c = (SSFTLSDConn_t *)(void *)t;
    SSF_REQUIRE(c->magic == SSF_TLSD_CONN_MAGIC);
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the child whose table is t, asserting no app check of its handshake is running.       */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSDConn_t *_SSFTLSDSelfIdle(SSFNetTransport_t *t)
{
    SSFTLSDConn_t *c = _SSFTLSDSelf(t);

    SSF_REQUIRE(c->isInCallback == false);
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Points the record connection at the child's buffers and sets its limits.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDRecSetup(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);

    c->rec.role = SSF_TLSREC_ROLE_SERVER;
    c->rec.buf = c->hsBuf;
    c->rec.bufRoom = SSF_TLSD_HSBUF_SIZE;
    c->rec.io.sendBuf = c->sendRecordBuf;
    c->rec.io.sendBufSize = sizeof(c->sendRecordBuf);
    c->rec.maxRecvRecord = SSF_TLSD_CONFIG_MAX_RECV_RECORD;
    c->rec.maxSendRecord = SSF_TLSD_CONFIG_MAX_SEND_RECORD;
    c->rec.maxHandshakeMsg = 0;
    c->rec.keyUpdateRecords = SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS;
}

/* --------------------------------------------------------------------------------------------- */
/* Wipes all per-connection state, keys included, and returns the child to IDLE.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDReset(SSFTLSDConn_t *c)
{
    SSFNetTransport_t transport;
    SSFNetTransport_t *inner;
    uint32_t magic;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener == NULL);

    /* Keep the configuration across the wipe */
    transport = c->transport;
    inner = c->rec.inner;
    magic = c->magic;

    if (c->rec.sendStateInited) SSFTLSRecordStateDeInit(&c->rec.sendState);
    if (c->rec.recvStateInited) SSFTLSRecordStateDeInit(&c->rec.recvState);
    SSFCryptSecureZero(c, sizeof(*c));

    c->transport = transport;
    c->rec.inner = inner;
    c->magic = magic;
    _SSFTLSDRecSetup(c);
    c->state = SSF_TLSD_CONN_IDLE;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives back the child's handshake permit if it holds one.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDReleasePermit(SSFTLSDConn_t *c)
{
    uint16_t i;

    SSF_REQUIRE(c != NULL);

    /* Does it hold a permit? */
    if ((c->state == SSF_TLSD_CONN_HANDSHAKE) && (c->listener != NULL))
    {
        /* Yes, find it in the listener's table */
        for (i = 0; i < SSF_TLSD_CONFIG_MAX_HANDSHAKES; i++)
        {
            /* Is this its permit? */
            if (c->listener->holder[i] == c)
            {
                /* Yes, free it */
                c->listener->holder[i] = NULL;
                return;
            }
        }
        SSF_ERROR();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Takes a free handshake permit; false if the listener has none.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDTakePermit(SSFTLSDConn_t *c, SSFPortTick_t now)
{
    uint16_t i;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_WAIT_PERMIT);
    SSF_REQUIRE(c->listener != NULL);

    for (i = 0; i < SSF_TLSD_CONFIG_MAX_HANDSHAKES; i++)
    {
        /* Is this permit free? */
        if (c->listener->holder[i] == NULL)
        {
            /* Yes, the handshake timeout runs from now */
            c->listener->holder[i] = c;
            c->state = SSF_TLSD_CONN_HANDSHAKE;
            c->hsDeadline = now + c->listener->hsTimeout;
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Wipes the handshake secrets the child holds.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDWipeSecrets(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);

    SSFTLSRecScrub("handshakeSecret", c->handshakeSecret, sizeof(c->handshakeSecret));
    SSFTLSRecScrub("clientHsSecret", c->clientHsSecret, sizeof(c->clientHsSecret));
    SSFTLSRecScrub("serverHsSecret", c->serverHsSecret, sizeof(c->serverHsSecret));
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a connection: CLOSED (and returns CLOSED) for an orderly close_notify end, else ERROR.   */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDFail(SSFTLSDConn_t *c)
{
    bool isClean;

    SSF_REQUIRE(c != NULL);

    /* In order (RFC 8446 6.1): its close_notify, or ours then a TCP close between records */
    isClean = (c->state == SSF_TLSD_CONN_CONNECTED) && (!c->rec.isSendLost) &&
              (c->rec.peerCloseNotify ||
               (c->rec.closeNotifySent && c->rec.peerClosed && (!c->rec.peerClosedMidRecord)));
    (void)SSFTLSRecFail(&c->rec);
    _SSFTLSDWipeSecrets(c);
    _SSFTLSDReleasePermit(c);
    c->state = isClean ? SSF_TLSD_CONN_CLOSED : SSF_TLSD_CONN_ERROR;
    /* The result says what the state says */
    return isClean ? SSF_NET_IO_CLOSED : SSF_NET_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a handshake that held its permit too long: user_canceled, close_notify (RFC 8446 6.1).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDExpire(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_HANDSHAKE);

    SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Handshake timed out");
    SSFTLSRecClose(&c->rec, true);
    SSFTLSRecWipe(&c->rec);
    _SSFTLSDWipeSecrets(c);
    _SSFTLSDReleasePermit(c);
    c->state = SSF_TLSD_CONN_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Traces why a ClientHello is refused, sets its alert and returns false.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDRefuse(SSFTLSDConn_t *c, const char *whyStr, uint8_t alert,
                           uint8_t *alertOut)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(whyStr != NULL);
    SSF_REQUIRE(alertOut != NULL);

    SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "ClientHello refused: %s", whyStr);
    *alertOut = alert;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if list[0..listLen) is a well-formed vector of 16-bit values, 1 or more.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsList16(const uint8_t *ext, size_t extLen, const uint8_t **listOut,
                             size_t *listLenOut)
{
    size_t n;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(listOut != NULL);
    SSF_REQUIRE(listLenOut != NULL);

    if (extLen < 4u) return false;
    n = _SSFTLSDGet16(ext);
    /* Is the list's length inexact or odd? */
    if ((n != (extLen - 2u)) || ((n & 1u) != 0u)) return false;
    *listOut = &ext[2];
    *listLenOut = n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key_share client_shares vector is well formed (RFC 8446 4.2.8).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsShares(const uint8_t *ext, size_t extLen, const uint8_t **sharesOut,
                             size_t *sharesLenOut)
{
    size_t n;
    size_t pos;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(sharesOut != NULL);
    SSF_REQUIRE(sharesLenOut != NULL);

    if (extLen < 2u) return false;
    n = _SSFTLSDGet16(ext);
    if (n != (extLen - 2u)) return false;
    for (pos = 2u; pos < extLen; )
    {
        size_t kLen;

        /* Is the entry's header cut short? */
        if ((pos + 4u) > extLen) return false;
        kLen = _SSFTLSDGet16(&ext[pos + 2u]);
        /* Is its key_exchange<1..2^16-1> empty or cut short? */
        if ((kLen == 0u) || (kLen > ((extLen - pos) - 4u))) return false;
        pos += (4u + kLen);
    }
    *sharesOut = &ext[2];
    *sharesLenOut = n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the key share for group in shares[0..sharesLen), with its length, else NULL.          */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t *_SSFTLSDFindShare(const uint8_t *shares, size_t sharesLen, uint16_t group,
                                        size_t *kLenOut)
{
    size_t pos;

    SSF_REQUIRE((shares != NULL) || (sharesLen == 0u));
    SSF_REQUIRE(kLenOut != NULL);

    for (pos = 0; pos < sharesLen; )
    {
        size_t kLen = _SSFTLSDGet16(&shares[pos + 2u]);

        if (_SSFTLSDGet16(&shares[pos]) == group)
        {
            *kLenOut = kLen;
            return &shares[pos + 4u];
        }
        pos += (4u + kLen);
    }
    *kLenOut = 0;
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if each share for a group the server computes is listed and alone (8446 4.2.8).  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDSharesListed(const uint8_t *shares, size_t sharesLen, const uint8_t *groups,
                                 size_t groupsLen)
{
    size_t g;
    size_t pos;
    uint32_t count;

    SSF_REQUIRE((shares != NULL) || (sharesLen == 0u));
    SSF_REQUIRE(groups != NULL);

    /* Only the server's groups are checked (4.2.8), so the cost is linear in the ClientHello */
    for (g = 0; g < (sizeof(_SSFTLSDGroups) / sizeof(_SSFTLSDGroups[0])); g++)
    {
        count = 0;
        for (pos = 0; pos < sharesLen; pos += (4u + _SSFTLSDGet16(&shares[pos + 2u])))
        {
            if (_SSFTLSDGet16(&shares[pos]) == _SSFTLSDGroups[g]) count++;
        }
        /* Two shares for it, or one for a group not listed in supported_groups? */
        if (count > 1u) return false;
        if ((count == 1u) && (!_SSFTLSDListHas(groups, groupsLen, _SSFTLSDGroups[g])))
        {
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if server_name's ServerNameList is well formed; the host_name, if any, out.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsServerName(const uint8_t *ext, size_t extLen, const uint8_t **nameOut,
                                 size_t *nameLenOut, bool *isDupOut)
{
    size_t pos;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(nameOut != NULL);
    SSF_REQUIRE(nameLenOut != NULL);
    SSF_REQUIRE(isDupOut != NULL);

    *nameOut = NULL;
    *nameLenOut = 0;
    *isDupOut = false;
    /* Is the list's length inexact, or the list empty? */
    if ((extLen < 2u) || (_SSFTLSDGet16(ext) != (extLen - 2u)) || (extLen == 2u)) return false;
    for (pos = 2u; pos < extLen; )
    {
        size_t nLen;

        if ((pos + 3u) > extLen) return false;
        nLen = _SSFTLSDGet16(&ext[pos + 1u]);
        /* Is the name empty or cut short? */
        if ((nLen == 0u) || (nLen > ((extLen - pos) - 3u))) return false;
        /* Is it a host_name, of which there may be one (RFC 6066 3)? */
        if (ext[pos] == 0u)
        {
            /* Yes */
            if (*nameOut != NULL) *isDupOut = true;
            *nameOut = &ext[pos + 3u];
            *nameLenOut = nLen;
        }
        pos += (3u + nLen);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if name is an RFC 1123 host name without a trailing dot, not an IP literal.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsHostName(const uint8_t *name, size_t nameLen)
{
    size_t i;
    size_t labelLen = 0;
    bool isLiteral = true;

    SSF_REQUIRE(name != NULL);

    /* Is its length out of range? */
    if ((nameLen == 0u) || (nameLen > 255u)) return false;
    /* One pass; the end acts as a final dot, so a trailing dot leaves an empty label */
    for (i = 0; i <= nameLen; i++)
    {
        uint8_t ch = (i < nameLen) ? name[i] : (uint8_t)'.';

        /* Does a label end here? */
        if (ch == '.')
        {
            /* Yes, is it empty, over 63, or does it start or end with a hyphen (1123 2.1)? */
            if ((labelLen == 0u) || (labelLen > 63u) || (name[i - 1u] == '-') ||
                (name[i - labelLen] == '-'))
            {
                /* Yes */
                return false;
            }
            labelLen = 0;
            continue;
        }
        labelLen++;
        /* Is it a letter or hyphen? */
        if (((ch >= 'a') && (ch <= 'z')) || ((ch >= 'A') && (ch <= 'Z')) || (ch == '-'))
        {
            /* Yes, not an IPv4 literal */
            isLiteral = false;
        }
        /* No, is it other than a digit (an underscore, say)? */
        else if ((ch < '0') || (ch > '9'))
        {
            /* Yes */
            return false;
        }
        else { /* No, a digit, as an IPv4 literal has */ }
    }
    return (isLiteral == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the ALPN ProtocolNameList is well formed (RFC 7301 3.1).                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsAlpnList(const uint8_t *ext, size_t extLen, const uint8_t **listOut,
                               size_t *listLenOut)
{
    size_t pos;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(listOut != NULL);
    SSF_REQUIRE(listLenOut != NULL);

    /* Is the list too short, or its length inexact? */
    if ((extLen < 4u) || (_SSFTLSDGet16(ext) != (extLen - 2u))) return false;
    for (pos = 2u; pos < extLen; pos += (1u + ext[pos]))
    {
        /* Is the name empty or cut short? */
        if ((ext[pos] == 0u) || ((pos + 1u + ext[pos]) > extLen)) return false;
    }
    *listOut = &ext[2];
    *listLenOut = extLen - 2u;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of the server's first ALPN protocol the client lists, or ALPN_NONE.         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFTLSDChooseAlpn(const SSFTLSDListener_t *ls, const uint8_t *list,
                                  size_t listLen)
{
    uint8_t i;

    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(list != NULL);

    for (i = 0; i < ls->alpnCount; i++)
    {
        size_t n = _SSFTLSDStrLen(ls->alpnProtos[i]);
        size_t pos;

        for (pos = 0; pos < listLen; pos += (1u + list[pos]))
        {
            /* Is it this protocol? */
            if ((list[pos] == n) && (memcmp(&list[pos + 1u], ls->alpnProtos[i], n) == 0))
            {
                return i;
            }
        }
    }
    return SSF_TLSD_ALPN_NONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the extension's duplicate-check bit, 0 for one not checked.                           */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFTLSDExtBit(uint16_t type)
{
    switch (type)
    {
    case SSF_TLS_EXT_SUPPORTED_VERSIONS: return SSF_TLSD_SEEN_VERSIONS;
    case SSF_TLS_EXT_SUPPORTED_GROUPS: return SSF_TLSD_SEEN_GROUPS;
    case SSF_TLS_EXT_KEY_SHARE: return SSF_TLSD_SEEN_KEY_SHARE;
    case SSF_TLS_EXT_SIGNATURE_ALGS: return SSF_TLSD_SEEN_SIG_ALGS;
    case SSF_TLSD_EXT_SIG_ALGS_CERT: return SSF_TLSD_SEEN_SIG_ALGS_CERT;
    case SSF_TLS_EXT_SERVER_NAME: return SSF_TLSD_SEEN_SERVER_NAME;
    case SSF_TLS_EXT_ALPN: return SSF_TLSD_SEEN_ALPN;
    case SSF_TLSD_EXT_RECORD_SIZE_LIMIT: return SSF_TLSD_SEEN_RSL;
    case SSF_TLSD_EXT_EARLY_DATA: return SSF_TLSD_SEEN_EARLY_DATA;
    case SSF_TLS_EXT_PRE_SHARED_KEY: return SSF_TLSD_SEEN_PSK;
    case SSF_TLS_EXT_PSK_KEY_EXCHANGE: return SSF_TLSD_SEEN_PSK_MODES;
    default: return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Chooses the key exchange group: false if the client lists none the server computes.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDChooseGroup(SSFTLSDConn_t *c, const uint8_t *groups, size_t groupsLen,
                                const uint8_t *shares, size_t sharesLen)
{
    size_t i;
    size_t kLen;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(groups != NULL);
    SSF_REQUIRE(shares != NULL);

    c->group = 0;
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is the RFC 8448 replay's group injected and listed? */
    if ((_ssftlsdUTInject.group != 0u) &&
        _SSFTLSDListHas(groups, groupsLen, _ssftlsdUTInject.group))
    {
        /* Yes */
        c->group = _ssftlsdUTInject.group;
    }
#endif
    /* Does a listed hybrid win over any classical share? */
    if (SSF_TLSD_CONFIG_HRR_FOR_PQ == 1u)
    {
        /* Yes, the server's first hybrid the client sent a share for: no retry */
        for (i = 0; (i < (sizeof(_SSFTLSDGroups) / sizeof(_SSFTLSDGroups[0]))) &&
                    (c->group == 0u); i++)
        {
            /* Is it a hybrid with a share? */
            if (_SSFTLSDIsHybrid(_SSFTLSDGroups[i]) &&
                (_SSFTLSDFindShare(shares, sharesLen, _SSFTLSDGroups[i], &kLen) != NULL))
            {
                /* Yes, chosen */
                c->group = _SSFTLSDGroups[i];
            }
        }
        /* Else the server's first hybrid the client lists, reached by a retry */
        for (i = 0; (i < (sizeof(_SSFTLSDGroups) / sizeof(_SSFTLSDGroups[0]))) &&
                    (c->group == 0u); i++)
        {
            /* Is it a hybrid the client lists? */
            if (_SSFTLSDIsHybrid(_SSFTLSDGroups[i]) &&
                _SSFTLSDListHas(groups, groupsLen, _SSFTLSDGroups[i]))
            {
                /* Yes, chosen */
                c->group = _SSFTLSDGroups[i];
            }
        }
    }
    /* No hybrid chosen: the server's first group the client sent a share for */
    for (i = 0; (i < (sizeof(_SSFTLSDGroups) / sizeof(_SSFTLSDGroups[0]))) && (c->group == 0u);
         i++)
    {
        if (_SSFTLSDFindShare(shares, sharesLen, _SSFTLSDGroups[i], &kLen) != NULL)
        {
            c->group = _SSFTLSDGroups[i];
        }
    }
    /* None: the server's first group the client lists, reached by a HelloRetryRequest */
    for (i = 0; (i < (sizeof(_SSFTLSDGroups) / sizeof(_SSFTLSDGroups[0]))) && (c->group == 0u);
         i++)
    {
        if (_SSFTLSDListHas(groups, groupsLen, _SSFTLSDGroups[i])) c->group = _SSFTLSDGroups[i];
    }
    return (c->group != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* True if supported_versions<2..254> is well formed; *has13Out is set if it lists TLS 1.3.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsVersions(const uint8_t *ext, size_t extLen, bool *has13Out)
{
    size_t i;
    bool isOk;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(has13Out != NULL);

    /* versions<2..254> */
    isOk = ((extLen >= 3u) && (ext[0] == (extLen - 1u)) && (((extLen - 1u) & 1u) == 0u));
    for (i = 1u; isOk && (i < extLen); i += 2u)
    {
        if (_SSFTLSDGet16(&ext[i]) == SSF_TLS_VERSION_13) *has13Out = true;
    }
    return isOk;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks one ClientHello extension and keeps what it carries in h; false with the alert.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDParseExt(SSFTLSDConn_t *c, uint16_t eType, const uint8_t *ext, size_t eLen,
                             _SSFTLSDHello_t *h, uint8_t *alertOut)
{
    bool isOk = true;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(alertOut != NULL);

    switch (eType)
    {
    case SSF_TLS_EXT_SUPPORTED_VERSIONS:
        isOk = _SSFTLSDIsVersions(ext, eLen, &h->hasVersion13);
        break;
    case SSF_TLS_EXT_SUPPORTED_GROUPS:
        isOk = _SSFTLSDIsList16(ext, eLen, &h->groups, &h->groupsLen);
        break;
    case SSF_TLS_EXT_KEY_SHARE:
        isOk = _SSFTLSDIsShares(ext, eLen, &h->shares, &h->sharesLen);
        break;
    case SSF_TLS_EXT_SIGNATURE_ALGS:
        isOk = _SSFTLSDIsList16(ext, eLen, &h->sigAlgs, &h->sigAlgsLen);
        break;
    case SSF_TLSD_EXT_SIG_ALGS_CERT:
    {
        const uint8_t *certAlgs;
        size_t certAlgsLen;

        isOk = _SSFTLSDIsList16(ext, eLen, &certAlgs, &certAlgsLen);
        break;
    }
    case SSF_TLS_EXT_SERVER_NAME:
    {
        bool isDup;

        isOk = _SSFTLSDIsServerName(ext, eLen, &h->name, &h->nameLen, &isDup);
        /* Is there a second host_name (RFC 6066 3)? */
        if (isOk && isDup)
        {
            return _SSFTLSDRefuse(c, "two host_names", SSF_TLS_ALERT_ILLEGAL_PARAMETER, alertOut);
        }
        break;
    }
    case SSF_TLS_EXT_ALPN:
        isOk = _SSFTLSDIsAlpnList(ext, eLen, &h->alpn, &h->alpnLen);
        break;
    case SSF_TLSD_EXT_RECORD_SIZE_LIMIT:
        isOk = (eLen == 2u);
        /* Is the limit below the least allowed (RFC 8449 4)? */
        if (isOk && (_SSFTLSDGet16(ext) < SSF_TLSD_RSL_MIN))
        {
            return _SSFTLSDRefuse(c, "record_size_limit", SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                  alertOut);
        }
        if (isOk)
        {
            c->rec.peerRecordLimit = (_SSFTLSDGet16(ext) > SSF_TLSD_RSL_MAX) ?
                                     (uint16_t)SSF_TLSD_RSL_MAX : _SSFTLSDGet16(ext);
        }
        break;
    case SSF_TLSD_EXT_EARLY_DATA:
        isOk = (eLen == 0u);
        c->isEarlyData = true;
        break;
    case SSF_TLS_EXT_PSK_KEY_EXCHANGE:
        /* ke_modes<1..255>, its length byte exact; not otherwise used (no PSK, 4.2.9) */
        isOk = (eLen >= 2u) && (((size_t)ext[0]) == (eLen - 1u));
        break;
    default:
        /* Unknown, or ignored: no resumption, PSK or cookie is used */
        break;
    }
    if (!isOk)
    {
        return _SSFTLSDRefuse(c, "malformed extension", SSF_TLS_ALERT_DECODE_ERROR, alertOut);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the extension list from pos to the end of the body into h; false with the alert.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDParseExts(SSFTLSDConn_t *c, const uint8_t *body, size_t pos, size_t bodyLen,
                              _SSFTLSDHello_t *h, uint8_t *alertOut)
{
    size_t extEnd;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(pos <= bodyLen);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* extensions: the list must fill the rest of the body exactly */
    if ((pos + 2u) > bodyLen)
    {
        return _SSFTLSDRefuse(c, "no extensions", SSF_TLS_ALERT_PROTOCOL_VERSION, alertOut);
    }
    extEnd = (pos + 2u) + _SSFTLSDGet16(&body[pos]);
    pos += 2u;
    if (extEnd != bodyLen)
    {
        return _SSFTLSDRefuse(c, "extensions length", SSF_TLS_ALERT_DECODE_ERROR, alertOut);
    }
    while (pos < extEnd)
    {
        uint16_t eType;
        size_t eLen;
        const uint8_t *ext;
        uint32_t bit;

        if ((pos + 4u) > extEnd)
        {
            return _SSFTLSDRefuse(c, "extension header", SSF_TLS_ALERT_DECODE_ERROR, alertOut);
        }
        eType = _SSFTLSDGet16(&body[pos]);
        eLen = _SSFTLSDGet16(&body[pos + 2u]);
        pos += 4u;
        if (eLen > (extEnd - pos))
        {
            return _SSFTLSDRefuse(c, "extension length", SSF_TLS_ALERT_DECODE_ERROR, alertOut);
        }
        ext = &body[pos];
        pos += eLen;
        /* Does an extension follow pre_shared_key, which must be last (4.2.11)? */
        if ((h->seen & SSF_TLSD_SEEN_PSK) != 0u)
        {
            return _SSFTLSDRefuse(c, "pre_shared_key is not last", SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                  alertOut);
        }
        bit = _SSFTLSDExtBit(eType);
        /* Is it a second extension of one type (4.2)? */
        if ((h->seen & bit) != 0u)
        {
            return _SSFTLSDRefuse(c, "duplicate extension", SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                  alertOut);
        }
        h->seen |= bit;
        if (!_SSFTLSDParseExt(c, eType, ext, eLen, h, alertOut)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads legacy_session_id, cipher_suites and compression; *posOut is then at the extensions.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDParseHelloHead(SSFTLSDConn_t *c, const uint8_t *body, size_t bodyLen,
                                   _SSFTLSDHello_t *h, size_t *posOut, uint8_t *alertOut)
{
    size_t pos;
    size_t n;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(posOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* legacy_version, random, legacy_session_id */
    if (bodyLen < (2u + 32u + 1u))
    {
        return _SSFTLSDRefuse(c, "too short", SSF_TLS_ALERT_DECODE_ERROR, alertOut);
    }
    /* Is legacy_version other than 0x0303, all TLS 1.3 clients send (RFC 9846 4.2.2)? */
    if (_SSFTLSDGet16(body) != 0x0303u)
    {
        return _SSFTLSDRefuse(c, "legacy_version is not 0x0303", SSF_TLS_ALERT_PROTOCOL_VERSION,
                              alertOut);
    }
    pos = 2u + 32u;
    n = body[pos++];
    /* Is it too long or cut short? */
    if ((n > 32u) || ((pos + n + 2u) > bodyLen))
    {
        return _SSFTLSDRefuse(c, "legacy_session_id", SSF_TLS_ALERT_DECODE_ERROR, alertOut);
    }
    memcpy(c->sessionId, &body[pos], n);
    c->sessionIdLen = (uint8_t)n;
    pos += n;

    /* cipher_suites<2..2^16-2>, legacy_compression_methods<1..2^8-1> */
    h->suitesLen = _SSFTLSDGet16(&body[pos]);
    pos += 2u;
    /* Is the suite list empty, odd or cut short? */
    if ((h->suitesLen == 0u) || ((h->suitesLen & 1u) != 0u) || (h->suitesLen >= (bodyLen - pos)))
    {
        return _SSFTLSDRefuse(c, "cipher_suites", SSF_TLS_ALERT_DECODE_ERROR, alertOut);
    }
    h->suites = &body[pos];
    pos += h->suitesLen;
    n = body[pos++];
    /* Is the compression list empty or cut short? */
    if ((n == 0u) || ((pos + n) > bodyLen))
    {
        return _SSFTLSDRefuse(c, "legacy_compression_methods", SSF_TLS_ALERT_DECODE_ERROR,
                              alertOut);
    }
    /* Judged once TLS 1.3 is known to be offered: an older hello gets protocol_version */
    h->isCompBad = ((n != 1u) || (body[pos] != 0u));
    *posOut = pos + n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Refuses a hello without TLS 1.3 or with an extension missing; false with the alert.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDCheckHelloExts(SSFTLSDConn_t *c, const _SSFTLSDHello_t *h, uint8_t *alertOut)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* Is TLS 1.3 not offered, by a client of TLS 1.2 or earlier (4.2.1)? */
    if (!h->hasVersion13)
    {
        return _SSFTLSDRefuse(c, "TLS 1.3 not offered", SSF_TLS_ALERT_PROTOCOL_VERSION, alertOut);
    }
    /* No, is the compression other than the one null method TLS 1.3 requires (4.1.2)? */
    if (h->isCompBad)
    {
        return _SSFTLSDRefuse(c, "compression method", SSF_TLS_ALERT_ILLEGAL_PARAMETER, alertOut);
    }
    /* Is pre_shared_key offered without psk_key_exchange_modes (4.2.9)? */
    if (((h->seen & SSF_TLSD_SEEN_PSK) != 0u) && ((h->seen & SSF_TLSD_SEEN_PSK_MODES) == 0u))
    {
        return _SSFTLSDRefuse(c, "pre_shared_key without psk_key_exchange_modes",
                              SSF_TLS_ALERT_MISSING_EXTENSION, alertOut);
    }
    /* Is signature_algorithms missing, which certificate authentication needs (4.2.3)? */
    if (h->sigAlgs == NULL)
    {
        return _SSFTLSDRefuse(c, "no signature_algorithms", SSF_TLS_ALERT_MISSING_EXTENSION,
                              alertOut);
    }
    /* Is supported_groups or key_share missing, needed together without a PSK (9.2)? */
    if ((h->groups == NULL) || (h->shares == NULL))
    {
        return _SSFTLSDRefuse(c, "no supported_groups or key_share",
                              SSF_TLS_ALERT_MISSING_EXTENSION, alertOut);
    }
    /* Is there a share for an unlisted group, or two for one group (4.2.8)? */
    if (!_SSFTLSDSharesListed(h->shares, h->sharesLen, h->groups, h->groupsLen))
    {
        return _SSFTLSDRefuse(c, "key_share does not match supported_groups",
                              SSF_TLS_ALERT_ILLEGAL_PARAMETER, alertOut);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the server_name, if any, against ClientHello1 or the app; false with the alert.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDCheckSni(SSFTLSDConn_t *c, const uint8_t *name, size_t nameLen,
                             uint8_t *alertOut)
{
    SSFTLSDListener_t *ls;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener != NULL);
    SSF_REQUIRE((name != NULL) || (nameLen == 0u));
    SSF_REQUIRE(alertOut != NULL);
    ls = c->listener;

    /* Is there a server_name, to check before any other choice? */
    if (name != NULL)
    {
        /* Yes, a host name without a trailing dot, never an IP literal (RFC 6066 3) */
        char nameStr[256];

        if (!_SSFTLSDIsHostName(name, nameLen))
        {
            return _SSFTLSDRefuse(c, "server_name is not a host name",
                                  SSF_TLS_ALERT_ILLEGAL_PARAMETER, alertOut);
        }
        memcpy(nameStr, name, nameLen);
        nameStr[nameLen] = '\0';
        SSF_TLS_TRACE_HS_INFO(&c->rec.trace, "server_name %.200s", nameStr);
        /* Is it ClientHello2, whose name must be ClientHello1's (4.1.2)? */
        if (c->isHrr)
        {
            uint8_t hash[sizeof(c->sniHash)];

            /* Yes, the name was checked then: compared, not checked again */
            SSFSHA256(name, (uint32_t)nameLen, hash, sizeof(hash));
            if (memcmp(hash, c->sniHash, sizeof(hash)) != 0)
            {
                return _SSFTLSDRefuse(c, "server_name differs from ClientHello1",
                                      SSF_TLS_ALERT_ILLEGAL_PARAMETER, alertOut);
            }
        }
        else
        {
            /* No, the app's check, then the name is kept for ClientHello2 */
            bool isOk = true;

            /* Is there an app check? It runs with this child's transport off limits */
            if (ls->sniFn != NULL)
            {
                /* Yes */
                c->isInCallback = true;
                isOk = ls->sniFn(nameStr, ls->sniCtx);
                c->isInCallback = false;
            }
            /* Did it refuse the name? */
            if (!isOk)
            {
                return _SSFTLSDRefuse(c, "server_name not served",
                                      SSF_TLSD_ALERT_UNRECOGNIZED_NAME, alertOut);
            }
            SSFSHA256(name, (uint32_t)nameLen, c->sniHash, sizeof(c->sniHash));
        }
        c->isSniAck = true;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Chooses the server's first cipher suite the client lists; false with the alert if none.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDChooseSuite(SSFTLSDConn_t *c, const uint8_t *suites, size_t suitesLen,
                                uint8_t *alertOut)
{
    size_t i;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(suites != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* The server's first cipher suite the client lists */
    c->rec.cipherSuite = 0;
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is the RFC 8448 replay's suite injected and listed? */
    if ((_ssftlsdUTInject.suite != 0u) &&
        _SSFTLSDListHas(suites, suitesLen, _ssftlsdUTInject.suite))
    {
        /* Yes */
        c->rec.cipherSuite = _ssftlsdUTInject.suite;
    }
#endif
    for (i = 0; (i < (sizeof(_SSFTLSDSuites) / sizeof(_SSFTLSDSuites[0]))) &&
                (c->rec.cipherSuite == 0u); i++)
    {
        if (_SSFTLSDListHas(suites, suitesLen, _SSFTLSDSuites[i]))
        {
            c->rec.cipherSuite = _SSFTLSDSuites[i];
        }
    }
    if (c->rec.cipherSuite == 0u)
    {
        return _SSFTLSDRefuse(c, "no cipher suite in common", SSF_TLS_ALERT_HANDSHAKE_FAILURE,
                              alertOut);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Chooses the group and takes the client's share, or asks for one; false with the alert.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDTakeShare(SSFTLSDConn_t *c, const _SSFTLSDHello_t *h, uint8_t *alertOut)
{
    size_t n;
    const uint8_t *share;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* The group, with its share, or without one for a HelloRetryRequest */
    if (!_SSFTLSDChooseGroup(c, h->groups, h->groupsLen, h->shares, h->sharesLen))
    {
        return _SSFTLSDRefuse(c, "no group in common", SSF_TLS_ALERT_HANDSHAKE_FAILURE, alertOut);
    }
    share = _SSFTLSDFindShare(h->shares, h->sharesLen, c->group, &n);
    /* Is it ClientHello2, which must hold one share, for the retried group (4.2.8)? */
    if (c->isHrr)
    {
        /* Yes, is that share missing, or not the only one? */
        if ((share == NULL) || (h->sharesLen != (4u + n)))
        {
            return _SSFTLSDRefuse(c, "ClientHello2 key_share", SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                  alertOut);
        }
    }
    else
    {
        /* No, without a share a HelloRetryRequest asks for one */
        c->isHrr = (share == NULL);
    }
    /* Is there a share of the wrong size for its group? */
    if ((share != NULL) && (n != _SSFTLSDShareLen(c->group)))
    {
        return _SSFTLSDRefuse(c, "key share size", SSF_TLS_ALERT_ILLEGAL_PARAMETER, alertOut);
    }
    if (share != NULL)
    {
        memcpy(c->clientShare, share, n);
        c->clientShareLen = (uint16_t)n;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Parses a ClientHello body and makes the server's choices; false with the alert to send.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDParseClientHello(SSFTLSDConn_t *c, const uint8_t *body, size_t bodyLen,
                                     uint8_t *alertOut)
{
    SSFTLSDListener_t *ls;
    _SSFTLSDHello_t h;
    size_t pos;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener != NULL);
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(alertOut != NULL);
    ls = c->listener;
    c->alpnIndex = SSF_TLSD_ALPN_NONE;
    c->alpnName = NULL;
    memset(&h, 0, sizeof(h));

    /* The fixed fields, then the extensions */
    if (!_SSFTLSDParseHelloHead(c, body, bodyLen, &h, &pos, alertOut)) return false;
    if (!_SSFTLSDParseExts(c, body, pos, bodyLen, &h, alertOut)) return false;

    /* The required extensions, the server_name, then the suite and group choices */
    if (!_SSFTLSDCheckHelloExts(c, &h, alertOut)) return false;
    if (!_SSFTLSDCheckSni(c, h.name, h.nameLen, alertOut)) return false;
    if (!_SSFTLSDChooseSuite(c, h.suites, h.suitesLen, alertOut)) return false;
    if (!_SSFTLSDTakeShare(c, &h, alertOut)) return false;

    /* Was the certificate cleared since listen()? */
    if ((ls->key == NULL) || (ls->chainCount == 0u))
    {
        /* Yes, there is nothing to authenticate with */
        return _SSFTLSDRefuse(c, "no certificate set", SSF_TLS_ALERT_INTERNAL_ERROR, alertOut);
    }
    /* No, the certificate's signature scheme */
    c->scheme = _SSFTLSDChooseScheme(ls->key->type, h.sigAlgs, h.sigAlgsLen);
    if (c->scheme == 0u)
    {
        return _SSFTLSDRefuse(c, "no signature scheme for the certificate's key",
                              SSF_TLS_ALERT_HANDSHAKE_FAILURE, alertOut);
    }

    /* Do both sides list ALPN protocols, with none in common (RFC 7301 3.2)? */
    if ((ls->alpnCount != 0u) && (h.alpn != NULL))
    {
        c->alpnIndex = _SSFTLSDChooseAlpn(ls, h.alpn, h.alpnLen);
        if (c->alpnIndex == SSF_TLSD_ALPN_NONE)
        {
            return _SSFTLSDRefuse(c, "no ALPN protocol in common",
                                  SSF_TLS_ALERT_NO_APPLICATION_PROTOCOL, alertOut);
        }
        /* The name itself is kept: a later SetALPN() may replace the list */
        c->alpnName = ls->alpnProtos[c->alpnIndex];
    }
    SSF_TLS_TRACE_HS_INFO(&c->rec.trace, "ClientHello: suite 0x%04x group 0x%04x%s scheme 0x%04x",
                          c->rec.cipherSuite, c->group, c->isHrr ? " (retry)" : "", c->scheme);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes v as a big-endian 16-bit value at bufOut.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDPut16(uint8_t *bufOut, size_t v)
{
    bufOut[0] = (uint8_t)((v >> 8) & 0xFFu);
    bufOut[1] = (uint8_t)(v & 0xFFu);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes v as a big-endian 24-bit value at bufOut.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDPut24(uint8_t *bufOut, size_t v)
{
    bufOut[0] = (uint8_t)((((uint32_t)v) >> 16) & 0xFFu);  /* size_t may be 16 bits wide */
    _SSFTLSDPut16(&bufOut[1], v);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the hash and key length of the chosen cipher suite.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDSetSuite(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);

    switch (c->rec.cipherSuite)
    {
    case SSF_TLS_CS_AES_256_GCM_SHA384:
        c->rec.hash = SSF_HMAC_HASH_SHA384; c->rec.hashLen = 48; c->rec.keyLen = 32; break;
    case SSF_TLS_CS_CHACHA20_POLY1305_SHA256:
        c->rec.hash = SSF_HMAC_HASH_SHA256; c->rec.hashLen = 32; c->rec.keyLen = 32; break;
    case SSF_TLS_CS_AES_128_GCM_SHA256:
    case SSF_TLS_CS_AES_128_CCM_SHA256:
        c->rec.hash = SSF_HMAC_HASH_SHA256; c->rec.hashLen = 32; c->rec.keyLen = 16; break;
    default:
        SSF_ERROR();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Fills bufOut with public random bytes (ssfprng, one entropy draw); false if the draw fails.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDGetPublicRandom(uint8_t *bufOut, size_t bufLen)
{
    SSFPRNGContext_t prng;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    size_t n;

    SSF_REQUIRE(bufOut != NULL);

    if (!SSFPortGetEntropy(seed, (uint16_t)sizeof(seed))) return false;
    SSFPRNGInitContext(&prng, seed, sizeof(seed));
    SSFTLSRecScrub("prngSeed", seed, sizeof(seed));
    while (bufLen > 0u)
    {
        n = SSF_MIN(bufLen, (size_t)SSF_PRNG_RANDOM_MAX_SIZE);
        SSFPRNGGetRandom(&prng, bufOut, n);
        bufOut += n;
        bufLen -= n;
    }
    SSFPRNGDeInitContext(&prng);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes an X25519 key pair, public key at pubOut; false if it cannot.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDX25519KeyGen(uint8_t privOut[32], uint8_t pubOut[32])
{
    SSF_REQUIRE(privOut != NULL);
    SSF_REQUIRE(pubOut != NULL);

#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is the RFC 8448 replay's key injected? */
    if (_ssftlsdUTInject.x25519Priv != NULL)
    {
        /* Yes */
        memcpy(privOut, _ssftlsdUTInject.x25519Priv, 32u);
        SSFX25519PubKeyFromPrivKey(privOut, pubOut);
        return true;
    }
#endif
    return SSFX25519KeyGen(privOut, pubOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Completes an ECDHE exchange: point at pubOut, secret at secretOut; else false, *alertOut.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDEcdhe(SSFECCurve_t curve, size_t coord, const uint8_t *peer,
                          uint8_t *pubOut, uint8_t *secretOut, uint8_t *alertOut)
{
    uint8_t priv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    size_t pubLen = 0;
    size_t secretLen = 0;
    bool isOk;

    SSF_REQUIRE((coord > 0u) && (coord <= sizeof(priv)));
    SSF_REQUIRE(peer != NULL);
    SSF_REQUIRE(pubOut != NULL);
    SSF_REQUIRE(secretOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    *alertOut = SSF_TLS_ALERT_INTERNAL_ERROR;
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is the RFC 8448 replay's key injected? */
    if (_ssftlsdUTInject.ecPriv != NULL)
    {
        /* Yes */
        memcpy(priv, _ssftlsdUTInject.ecPriv, coord);
        isOk = SSFECDSAPubKeyFromPrivKey(curve, priv, coord, pubOut, (2u * coord) + 1u, &pubLen);
    }
    else
#endif
    {
        /* No */
        isOk = SSFECDSAKeyGen(curve, priv, sizeof(priv), pubOut, (2u * coord) + 1u, &pubLen);
    }
    isOk = isOk && (pubLen == ((2u * coord) + 1u));
    /* Was the key made? */
    if (isOk)
    {
        /* Yes, a client point off the curve fails here (RFC 8446 4.2.8.2) */
        *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
        isOk = SSFECDHComputeSecret(curve, priv, coord, peer, (2u * coord) + 1u, secretOut,
                                    coord, &secretLen) && (secretLen == coord);
    }
    SSFTLSRecScrub("ecdhePriv", priv, sizeof(priv));
    return isOk;
}

#if _SSF_TLSD_XM || _SSF_TLSD_H256 || _SSF_TLSD_H384
/* --------------------------------------------------------------------------------------------- */
/* Encapsulates to the client's ML-KEM key: ciphertext, K at secretOut; else false, *alertOut.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDEncaps(SSFMLKEMParam_t kem, const uint8_t *ek, size_t ekLen, uint8_t *ctOut,
                           size_t ctSize, uint8_t *secretOut, uint8_t *alertOut)
{
    SSF_REQUIRE(ek != NULL);
    SSF_REQUIRE(ctOut != NULL);
    SSF_REQUIRE(secretOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* Does the key fail FIPS 203's input check (7.2)? */
    if (!SSFMLKEMCheckEncapsKey(kem, ek, ekLen))
    {
        /* Yes */
        *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
        return false;
    }
    *alertOut = SSF_TLS_ALERT_INTERNAL_ERROR;
    return SSFMLKEMEncaps(kem, ek, ekLen, ctOut, ctSize, secretOut);
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Makes the server share and shared secret (RFC 10024 3); else false with *alertOut.            */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSDKeyExchange(SSFTLSDConn_t *c, uint8_t *shareOut,
                                             size_t *shareLenOut, uint8_t *secretOut,
                                             size_t *secretLenOut, uint8_t *alertOut)
{
    uint8_t xPriv[32];
    const uint8_t *cs;
    bool isOk = false;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(shareOut != NULL);
    SSF_REQUIRE(shareLenOut != NULL);
    SSF_REQUIRE(secretOut != NULL);
    SSF_REQUIRE(secretLenOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    cs = c->clientShare;
    *alertOut = SSF_TLS_ALERT_INTERNAL_ERROR;
    switch (c->group)
    {
    case SSF_TLS_GROUP_X25519:
        *shareLenOut = 32u;
        *secretLenOut = 32u;
        /* Was the key made? */
        if (_SSFTLSDX25519KeyGen(xPriv, shareOut))
        {
            /* Yes, an all-zero secret, from a small-order point, fails (RFC 8446 7.4.2) */
            *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
            isOk = SSFX25519ComputeSecret(xPriv, cs, secretOut);
        }
        break;
#if _SSF_TLSD_P256
    case SSF_TLS_GROUP_SECP256R1:
        *shareLenOut = 65u;
        *secretLenOut = 32u;
        isOk = _SSFTLSDEcdhe(SSF_EC_CURVE_P256, 32u, cs, shareOut, secretOut, alertOut);
        break;
#endif
#if _SSF_TLSD_P384
    case SSF_TLS_GROUP_SECP384R1:
        *shareLenOut = 97u;
        *secretLenOut = 48u;
        isOk = _SSFTLSDEcdhe(SSF_EC_CURVE_P384, 48u, cs, shareOut, secretOut, alertOut);
        break;
#endif
#if _SSF_TLSD_XM
    case SSF_TLS_GROUP_X25519MLKEM768:
        /* ML-KEM first in share and secret, X25519 after (RFC 10024 3.1) */
        *shareLenOut = SSF_MLKEM_768_CT_SIZE + 32u;
        *secretLenOut = SSF_MLKEM_SHARED_SIZE + 32u;
        /* Is the encapsulation done and the X25519 key made? */
        if (_SSFTLSDEncaps(SSF_MLKEM_PARAM_768, cs, SSF_MLKEM_768_EK_SIZE, shareOut,
                           SSF_MLKEM_768_CT_SIZE, secretOut, alertOut) &&
            _SSFTLSDX25519KeyGen(xPriv, &shareOut[SSF_MLKEM_768_CT_SIZE]))
        {
            /* Yes */
            *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
            isOk = SSFX25519ComputeSecret(xPriv, &cs[SSF_MLKEM_768_EK_SIZE],
                                          &secretOut[SSF_MLKEM_SHARED_SIZE]);
        }
        break;
#endif
#if _SSF_TLSD_H256
    case SSF_TLS_GROUP_SECP256R1MLKEM768:
        /* The ECDHE point first in share and secret, ML-KEM after (RFC 10024 3.2) */
        *shareLenOut = 65u + SSF_MLKEM_768_CT_SIZE;
        *secretLenOut = 32u + SSF_MLKEM_SHARED_SIZE;
        isOk = _SSFTLSDEncaps(SSF_MLKEM_PARAM_768, &cs[65], SSF_MLKEM_768_EK_SIZE,
                              &shareOut[65], SSF_MLKEM_768_CT_SIZE, &secretOut[32], alertOut) &&
               _SSFTLSDEcdhe(SSF_EC_CURVE_P256, 32u, cs, shareOut, secretOut, alertOut);
        break;
#endif
#if _SSF_TLSD_H384
    case SSF_TLS_GROUP_SECP384R1MLKEM1024:
        *shareLenOut = 97u + SSF_MLKEM_1024_CT_SIZE;
        *secretLenOut = 48u + SSF_MLKEM_SHARED_SIZE;
        isOk = _SSFTLSDEncaps(SSF_MLKEM_PARAM_1024, &cs[97], SSF_MLKEM_1024_EK_SIZE,
                              &shareOut[97], SSF_MLKEM_1024_CT_SIZE, &secretOut[48], alertOut) &&
               _SSFTLSDEcdhe(SSF_EC_CURVE_P384, 48u, cs, shareOut, secretOut, alertOut);
        break;
#endif
    default:
        SSF_ERROR();
    }
    SSFTLSRecScrub("x25519Priv", xPriv, sizeof(xPriv));
    return isOk;
}

/* --------------------------------------------------------------------------------------------- */
/* Derives the handshake secrets and installs the handshake keys (RFC 8446 7.1, 7.3).            */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE void _SSFTLSDDeriveHandshakeKeys(SSFTLSDConn_t *c, const uint8_t *secret,
                                                     size_t secretLen)
{
    uint8_t emptyHash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t earlySecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t derivedSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t zeros[SSF_TLS_MAX_HASH_SIZE];
    uint8_t th[SSF_TLS_MAX_HASH_SIZE];
    uint8_t key[SSF_TLS_MAX_KEY_SIZE];
    uint8_t iv[SSF_TLS_IV_SIZE];
    SSFTLSTranscript_t empty = { 0 };
    size_t hl;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE((c->rec.hashLen > 0u) && (c->rec.hashLen <= SSF_TLS_MAX_HASH_SIZE));
    SSF_REQUIRE(secret != NULL);
    SSF_REQUIRE(secretLen > 0u);

    hl = c->rec.hashLen;
    SSFTLSTranscriptInit(&empty, c->rec.hash);
    SSFTLSTranscriptHash(&empty, emptyHash, sizeof(emptyHash));
    SSFTLSTranscriptDeInit(&empty);

    /* Early Secret = HKDF-Extract(0, 0) without a PSK; then the Handshake Secret */
    memset(zeros, 0, sizeof(zeros));
    SSFHKDFExtract(c->rec.hash, zeros, hl, zeros, hl, earlySecret, sizeof(earlySecret));
    SSFTLSDeriveSecret(c->rec.hash, earlySecret, hl, "derived", emptyHash, hl, derivedSecret,
                       hl);
    SSFHKDFExtract(c->rec.hash, derivedSecret, hl, secret, secretLen, c->handshakeSecret,
                   sizeof(c->handshakeSecret));

    SSFTLSTranscriptHash(&c->rec.transcript, th, sizeof(th));
    SSFTLSDeriveSecret(c->rec.hash, c->handshakeSecret, hl, "c hs traffic", th, hl,
                       c->clientHsSecret, hl);
    SSFTLSDeriveSecret(c->rec.hash, c->handshakeSecret, hl, "s hs traffic", th, hl,
                       c->serverHsSecret, hl);

    /* The server sends with its own handshake keys and receives with the client's */
    SSFTLSDeriveTrafficKeys(c->rec.hash, c->serverHsSecret, hl, key, c->rec.keyLen, iv,
                            sizeof(iv));
    SSFTLSRecSetKeys(&c->rec, &c->rec.sendState, &c->rec.sendStateInited, key, iv);
    SSFTLSDeriveTrafficKeys(c->rec.hash, c->clientHsSecret, hl, key, c->rec.keyLen, iv,
                            sizeof(iv));
    SSFTLSRecSetKeys(&c->rec, &c->rec.recvState, &c->rec.recvStateInited, key, iv);

    SSFTLSRecScrub("earlySecret", earlySecret, sizeof(earlySecret));
    SSFTLSRecScrub("derivedSecret", derivedSecret, sizeof(derivedSecret));
    SSFTLSRecScrub("key", key, sizeof(key));
    SSFTLSRecScrub("iv", iv, sizeof(iv));
}

/* --------------------------------------------------------------------------------------------- */
/* KEYX step: key exchange, ServerHello in hsBuf, handshake keys; else false with *alertOut.     */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSDKeyxStep(SSFTLSDConn_t *c, uint8_t *alertOut)
{
    uint8_t secret[SSF_TLS_MAX_HASH_SIZE + SSF_MLKEM_SHARED_SIZE];
    size_t secretLen = 0;
    size_t shareLen = 0;
    uint8_t *sh;
    size_t i;
    bool isOk;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(alertOut != NULL);

    sh = c->hsBuf;
    sh[0] = SSF_TLS_HS_SERVER_HELLO;
    sh[4] = 0x03u;                                                /* legacy_version */
    sh[5] = 0x03u;
    *alertOut = SSF_TLS_ALERT_INTERNAL_ERROR;
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    if (_ssftlsdUTInject.random != NULL) memcpy(&sh[6], _ssftlsdUTInject.random, 32u);
    else
#endif
    if (!_SSFTLSDGetPublicRandom(&sh[6], 32u)) return false;
    sh[38] = c->sessionIdLen;                                     /* legacy_session_id_echo */
    memcpy(&sh[39], c->sessionId, c->sessionIdLen);
    i = 39u + c->sessionIdLen;
    _SSFTLSDPut16(&sh[i], c->rec.cipherSuite);
    sh[i + 2u] = 0;                                               /* legacy_compression_method */
    /* key_share first, then supported_versions, as RFC 8448's server orders them */
    _SSFTLSDPut16(&sh[i + 5u], SSF_TLS_EXT_KEY_SHARE);
    _SSFTLSDPut16(&sh[i + 9u], c->group);
    isOk = _SSFTLSDKeyExchange(c, &sh[i + 13u], &shareLen, secret, &secretLen, alertOut);
    /* Did the key exchange fail? */
    if (!isOk)
    {
        /* Yes */
        SSF_TLS_TRACE_CRYPTO_ERROR(&c->rec.trace, "Key exchange failed (group 0x%04x)",
                                   c->group);
        SSFTLSRecScrub("sharedSecret", secret, sizeof(secret));
        return false;
    }
    /* No */
    _SSFTLSDPut16(&sh[i + 7u], 4u + shareLen);
    _SSFTLSDPut16(&sh[i + 11u], shareLen);
    i += (13u + shareLen);
    _SSFTLSDPut16(&sh[i], SSF_TLS_EXT_SUPPORTED_VERSIONS);
    _SSFTLSDPut16(&sh[i + 2u], 2u);
    _SSFTLSDPut16(&sh[i + 4u], 0x0304u);
    i += 6u;
    _SSFTLSDPut16(&sh[42u + c->sessionIdLen], i - (44u + c->sessionIdLen));  /* extensions */
    _SSFTLSDPut24(&sh[1], i - 4u);
    c->msgLen = (uint32_t)i;
    c->msgOff = 0;

    SSFTLSTranscriptUpdate(&c->rec.transcript, sh, i);
    _SSFTLSDDeriveHandshakeKeys(c, secret, secretLen);
    SSFTLSRecScrub("sharedSecret", secret, sizeof(secret));
    SSF_TLS_TRACE_CRYPTO_INFO(&c->rec.trace, "Key exchange done (group 0x%04x)", c->group);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds EncryptedExtensions at eeOut (RFC 8446 4.3.1); returns its length.                     */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSDBuildEE(const SSFTLSDConn_t *c, uint8_t *eeOut)
{
    size_t i = 6u;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(eeOut != NULL);

#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is the RFC 8448 replay's message injected? */
    if (_ssftlsdUTInject.ee != NULL)
    {
        /* Yes */
        memcpy(eeOut, _ssftlsdUTInject.ee, _ssftlsdUTInject.eeLen);
        return _ssftlsdUTInject.eeLen;
    }
#endif
    /* Was a server_name used? An empty server_name says so (RFC 6066 3) */
    if (c->isSniAck)
    {
        /* Yes */
        _SSFTLSDPut16(&eeOut[i], SSF_TLS_EXT_SERVER_NAME);
        _SSFTLSDPut16(&eeOut[i + 2u], 0u);
        i += 4u;
    }
    /* Was an ALPN protocol chosen? The list holds just it (RFC 7301 3.1) */
    if (c->alpnName != NULL)
    {
        /* Yes */
        const char *name = c->alpnName;
        size_t n = _SSFTLSDStrLen(name);

        _SSFTLSDPut16(&eeOut[i], SSF_TLS_EXT_ALPN);
        _SSFTLSDPut16(&eeOut[i + 2u], 3u + n);
        _SSFTLSDPut16(&eeOut[i + 4u], 1u + n);
        eeOut[i + 6u] = (uint8_t)n;
        memcpy(&eeOut[i + 7u], name, n);
        i += (7u + n);
    }
    /* Did the client send record_size_limit? The server's own limit answers (RFC 8449 4) */
    if (c->rec.peerRecordLimit != 0u)
    {
        /* Yes, a TLSInnerPlaintext of the largest record plus its content type */
        _SSFTLSDPut16(&eeOut[i], SSF_TLSD_EXT_RECORD_SIZE_LIMIT);
        _SSFTLSDPut16(&eeOut[i + 2u], 2u);
        _SSFTLSDPut16(&eeOut[i + 4u], SSF_TLSD_CONFIG_MAX_RECV_RECORD + 1u);
        i += 6u;
    }
    eeOut[0] = SSF_TLS_HS_ENCRYPTED_EXTENSIONS;
    _SSFTLSDPut24(&eeOut[1], i - 4u);
    _SSFTLSDPut16(&eeOut[4], i - 6u);
    return i;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds CertificateRequest at crOut (RFC 8446 4.3.2); returns its length.                      */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSDBuildCR(uint8_t *crOut)
{
    size_t n = sizeof(_SSFTLSDVerifySchemes) / sizeof(_SSFTLSDVerifySchemes[0]);
    size_t i;

    SSF_REQUIRE(crOut != NULL);
    SSF_REQUIRE(n <= 11u);

    /* An empty certificate_request_context: the handshake's own request (4.3.2) */
    crOut[0] = SSF_TLS_HS_CERTIFICATE_REQUEST;
    _SSFTLSDPut24(&crOut[1], (1u + 2u + 6u) + (2u * n));
    crOut[4] = 0;
    _SSFTLSDPut16(&crOut[5], 6u + (2u * n));
    /* signature_algorithms, the one extension it must hold */
    _SSFTLSDPut16(&crOut[7], SSF_TLS_EXT_SIGNATURE_ALGS);
    _SSFTLSDPut16(&crOut[9], 2u + (2u * n));
    _SSFTLSDPut16(&crOut[11], 2u * n);
    for (i = 0; i < n; i++) _SSFTLSDPut16(&crOut[13u + (2u * i)], _SSFTLSDVerifySchemes[i]);
    return 13u + (2u * n);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the largest CertificateVerify signature a key of type makes, 0 if none.               */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSDSigMax(SSFPKeyType_t type)
{
    switch (type)
    {
    case SSF_PKEY_TYPE_ED25519: return SSF_ED25519_SIG_SIZE;
#if _SSF_TLSD_ECDSA_SIGN
    case SSF_PKEY_TYPE_P256:
    case SSF_PKEY_TYPE_P384: return SSF_ECDSA_MAX_SIG_SIZE;
#endif
#if _SSF_TLSD_PSS
    case SSF_PKEY_TYPE_RSA: return SSF_RSA_MAX_SIG_SIZE;
#endif
#if _SSF_TLSD_MLDSA_SIGN
    case SSF_PKEY_TYPE_MLDSA44: return SSF_MLDSA_44_SIG_SIZE;
    case SSF_PKEY_TYPE_MLDSA65: return SSF_MLDSA_65_SIG_SIZE;
    case SSF_PKEY_TYPE_MLDSA87: return SSF_MLDSA_87_SIG_SIZE;
#endif
    default: return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Signs content with key under scheme into sigOut; false if it cannot (RFC 8446 4.4.3).         */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSDSign(const SSFPKey_t *k, uint16_t scheme, const uint8_t *content,
                                      size_t contentLen, uint8_t *sigOut, size_t sigSize,
                                      size_t *sigLenOut)
{
#if _SSF_TLSD_ECDSA_SIGN || _SSF_TLSD_PSS
    uint8_t h[SSF_SHA2_384_BYTE_SIZE];
#endif
    bool isOk = false;

    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(content != NULL);
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigLenOut != NULL);

    *sigLenOut = 0;
    switch (scheme)
    {
    case SSF_TLS_SIG_ED25519:
        if (sigSize < SSF_ED25519_SIG_SIZE) return false;
        isOk = SSFEd25519Sign(k->priv, k->pub, content, contentLen, sigOut);
        *sigLenOut = SSF_ED25519_SIG_SIZE;
        break;
#if _SSF_TLSD_ECDSA_SIGN
    case SSF_TLS_SIG_ECDSA_SECP256R1_SHA256:
        SSFSHA256(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFECDSASign(SSF_EC_CURVE_P256, k->priv, k->privLen, h, SSF_SHA2_256_BYTE_SIZE,
                            sigOut, sigSize, sigLenOut);
        break;
    case SSF_TLS_SIG_ECDSA_SECP384R1_SHA384:
        SSFSHA384(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFECDSASign(SSF_EC_CURVE_P384, k->priv, k->privLen, h, SSF_SHA2_384_BYTE_SIZE,
                            sigOut, sigSize, sigLenOut);
        break;
#endif
#if _SSF_TLSD_PSS
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA256:
        SSFSHA256(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFRSASignPSS(k->rsaDer, k->rsaDerLen, SSF_RSA_HASH_SHA256, h,
                             SSF_SHA2_256_BYTE_SIZE, sigOut, sigSize, sigLenOut);
        break;
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA384:
        SSFSHA384(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFRSASignPSS(k->rsaDer, k->rsaDerLen, SSF_RSA_HASH_SHA384, h,
                             SSF_SHA2_384_BYTE_SIZE, sigOut, sigSize, sigLenOut);
        break;
#endif
#if _SSF_TLSD_MLDSA_SIGN
    case SSF_TLS_SIG_MLDSA44:
    case SSF_TLS_SIG_MLDSA65:
    case SSF_TLS_SIG_MLDSA87:
    {
        /* Pure ML-DSA, hedged, with the empty context (draft-ietf-tls-mldsa 3.2) */
        SSFMLDSAParam_t p = (scheme == SSF_TLS_SIG_MLDSA44) ? SSF_MLDSA_PARAM_44 :
                            ((scheme == SSF_TLS_SIG_MLDSA65) ? SSF_MLDSA_PARAM_65 :
                             SSF_MLDSA_PARAM_87);
        size_t n = (scheme == SSF_TLS_SIG_MLDSA44) ? SSF_MLDSA_44_SIG_SIZE :
                   ((scheme == SSF_TLS_SIG_MLDSA65) ? SSF_MLDSA_65_SIG_SIZE :
                    SSF_MLDSA_87_SIG_SIZE);

        if (sigSize < n) return false;
        /* Is the key held as its seed? */
        if (k->privLen == SSF_MLDSA_SEED_SIZE)
        {
            /* Yes */
            isOk = SSFMLDSASignFromSeed(p, k->priv, content, contentLen, NULL, 0, sigOut,
                                        sigSize);
        }
        else
        {
            /* No, as its expanded key */
            isOk = (k->mldsaSk != NULL) &&
                   SSFMLDSASign(p, k->mldsaSk, k->mldsaSkLen, content, contentLen, NULL, 0,
                                sigOut, sigSize);
        }
        *sigLenOut = n;
        break;
    }
#endif
    default:
        break;
    }
    return isOk;
}

/* --------------------------------------------------------------------------------------------- */
/* SIGN step: EE, Certificate hashed, CertificateVerify, Finished, app secrets; false if fails.  */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSDSignStep(SSFTLSDConn_t *c)
{
    static const char ctxStr[] = "TLS 1.3, server CertificateVerify";
    uint8_t content[64u + sizeof(ctxStr) + SSF_TLS_MAX_HASH_SIZE];
    const SSFTLSDListener_t *ls;
    uint8_t *cv;
    size_t certLen;
    size_t off;
    size_t sigLen = 0;
    size_t hl;
    bool isOk;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener != NULL);

    ls = c->listener;
    hl = c->rec.hashLen;
    c->eeLen = (uint16_t)_SSFTLSDBuildEE(c, c->hsBuf);
    c->isCertReq = (ls->clientAuth != SSF_TLSD_CLIENT_AUTH_NONE);
    /* Is a client certificate asked for? CertificateRequest follows EncryptedExtensions */
    if (c->isCertReq)
    {
        /* Yes, eeLen covers both */
        c->eeLen = (uint16_t)(c->eeLen + _SSFTLSDBuildCR(&c->hsBuf[c->eeLen]));
    }
    SSFTLSTranscriptUpdate(&c->rec.transcript, c->hsBuf, c->eeLen);

    /* The Certificate is hashed through the room after EncryptedExtensions, and sent later */
    cv = &c->hsBuf[c->eeLen];
    certLen = SSFTLSRecCertMsgLen(ls->chainLens, ls->chainCount);
    for (off = 0; off < certLen; off += (SSF_TLSD_HSBUF_SIZE - c->eeLen))
    {
        size_t n = SSF_MIN(certLen - off, (size_t)(SSF_TLSD_HSBUF_SIZE - c->eeLen));

        SSFTLSRecCertMsgCopy(ls->chainDer, ls->chainLens, ls->chainCount, off, cv, n);
        SSFTLSTranscriptUpdate(&c->rec.transcript, cv, n);
    }

    /* The signed content: 64 spaces, the context string with its 0, the transcript hash */
    memset(content, 0x20, 64);
    memcpy(&content[64], ctxStr, sizeof(ctxStr));
    SSFTLSTranscriptHash(&c->rec.transcript, &content[64u + sizeof(ctxStr)],
                         SSF_TLS_MAX_HASH_SIZE);
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is the RFC 8448 replay's signature injected? */
    if (_ssftlsdUTInject.sig != NULL)
    {
        /* Yes */
        memcpy(&cv[8], _ssftlsdUTInject.sig, _ssftlsdUTInject.sigLen);
        sigLen = _ssftlsdUTInject.sigLen;
        isOk = true;
    }
    else
#endif
    {
        isOk = _SSFTLSDSign(ls->key, c->scheme, content, 64u + sizeof(ctxStr) + hl, &cv[8],
                            (SSF_TLSD_HSBUF_SIZE - c->eeLen) - (8u + SSF_TLSD_FIN_MAX), &sigLen);
    }
    /* Did signing fail? */
    if ((!isOk) || (sigLen > 0xFFFFu))
    {
        /* Yes */
        SSF_TLS_TRACE_CRYPTO_ERROR(&c->rec.trace, "CertificateVerify signing failed");
        return false;
    }
    /* No */
    cv[0] = SSF_TLS_HS_CERTIFICATE_VERIFY;
    _SSFTLSDPut24(&cv[1], 4u + sigLen);
    _SSFTLSDPut16(&cv[4], c->scheme);
    _SSFTLSDPut16(&cv[6], sigLen);
    SSFTLSTranscriptUpdate(&c->rec.transcript, cv, 8u + sigLen);

    /* Finished over the transcript through CertificateVerify (4.4.4) */
    cv = &cv[8u + sigLen];
    SSFTLSTranscriptHash(&c->rec.transcript, content, sizeof(content));
    cv[0] = SSF_TLS_HS_FINISHED;
    _SSFTLSDPut24(&cv[1], hl);
    SSFTLSComputeFinished(c->rec.hash, c->serverHsSecret, hl, content, hl, &cv[4], hl);
    SSFTLSTranscriptUpdate(&c->rec.transcript, cv, 4u + hl);
    c->cvFinLen = (uint16_t)((8u + sigLen) + (4u + hl));

    /* The application secrets follow the transcript through the server Finished (7.1) */
    SSFTLSRecDeriveAppSecrets(&c->rec, c->handshakeSecret);
    SSFTLSRecScrub("handshakeSecret", c->handshakeSecret, sizeof(c->handshakeSecret));
    SSFTLSRecScrub("serverHsSecret", c->serverHsSecret, sizeof(c->serverHsSecret));
    SSFTLSRecScrub("cvContent", content, sizeof(content));
    c->msgLen = (uint32_t)((c->eeLen + certLen) + c->cvFinLen);
    c->msgOff = 0;
    SSF_TLS_TRACE_CRYPTO_INFO(&c->rec.trace, "CertificateVerify signed (scheme 0x%04x)",
                              c->scheme);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes off..off+n of the flight EE [| CR] | Certificate | CertificateVerify | Finished. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDFlightCopy(const SSFTLSDConn_t *c, size_t off, uint8_t *dstOut, size_t n)
{
    const SSFTLSDListener_t *ls;
    size_t certEnd;
    size_t k;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener != NULL);
    SSF_REQUIRE(dstOut != NULL);
    SSF_REQUIRE((off + n) <= c->msgLen);

    ls = c->listener;
    certEnd = c->eeLen + SSFTLSRecCertMsgLen(ls->chainLens, ls->chainCount);
    /* Does the window start in EncryptedExtensions? */
    if (off < c->eeLen)
    {
        /* Yes */
        k = SSF_MIN(n, c->eeLen - off);
        memcpy(dstOut, &c->hsBuf[off], k);
        dstOut += k; off += k; n -= k;
    }
    /* Does it reach into the Certificate? */
    if ((n > 0u) && (off < certEnd))
    {
        /* Yes */
        k = SSF_MIN(n, certEnd - off);
        SSFTLSRecCertMsgCopy(ls->chainDer, ls->chainLens, ls->chainCount, off - c->eeLen,
                             dstOut, k);
        dstOut += k; off += k; n -= k;
    }
    /* The rest is CertificateVerify and Finished, after EncryptedExtensions in hsBuf */
    if (n > 0u) memcpy(dstOut, &c->hsBuf[c->eeLen + (off - certEnd)], n);
}

/* --------------------------------------------------------------------------------------------- */
/* Sends the ServerHello (plaintext) or the flight (protected, built in place); resumable.       */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSDSendMsg(SSFTLSDConn_t *c, bool isProtected)
{
    uint8_t *piece;
    size_t chunk;
    size_t n;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(c != NULL);

    /* The client's record_size_limit applies to protected records only (RFC 8449 4) */
    chunk = isProtected ? SSFTLSRecSendRecordMax(&c->rec) : c->rec.maxSendRecord;
    piece = &c->sendRecordBuf[SSF_TLS_RECORD_HEADER_SIZE];
    for (;;)
    {
        n = 0;
        /* Is a new record to be cut? */
        if (!c->rec.io.sendPending)
        {
            /* Yes, unless the message is all sent */
            if (c->msgOff >= c->msgLen) return SSF_TLS_IO_SUCCESS;
            n = SSF_MIN((size_t)(c->msgLen - c->msgOff), chunk);
            /* Is it the flight? It is staged where it is encrypted */
            if (isProtected) _SSFTLSDFlightCopy(c, c->msgOff, piece, n);
            else piece = &c->hsBuf[c->msgOff];
            c->msgOff += (uint32_t)n;
            /* Until the last piece is cut, no other record may be sent (RFC 8446 5.1) */
            c->rec.hsSendMid = (c->msgOff < c->msgLen);
        }
        r = isProtected ? SSFTLSRecSendEncOnce(&c->rec, SSF_TLS_CT_HANDSHAKE, piece, n) :
                          SSFTLSRecSendPlainOnce(&c->rec, SSF_TLS_CT_HANDSHAKE, piece, n);
        if (r != SSF_TLS_IO_SUCCESS) return r;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* RECV_FIN step: checks the client Finished (RFC 8446 4.4.4) and enters the application keys.   */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSDRecvFinished(SSFTLSDConn_t *c)
{
    uint8_t th[SSF_TLS_MAX_HASH_SIZE];
    uint8_t expected[SSF_TLS_MAX_HASH_SIZE];
    const uint8_t *msg = NULL;
    size_t bodyLen = 0;
    uint8_t hsType = 0;
    bool isOk;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(c != NULL);

    /* verify_data covers the transcript before the client Finished: hashed first */
    SSFTLSTranscriptHash(&c->rec.transcript, th, sizeof(th));
    r = SSFTLSRecRecvHandshakeOnce(&c->rec, &msg, &bodyLen, &hsType, true);
    if (r != SSF_TLS_IO_SUCCESS) return r;
    /* Is it another message? */
    if (hsType != SSF_TLS_HS_FINISHED)
    {
        /* Yes */
        SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Expected Finished, got handshake type %u",
                               hsType);
        SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return SSF_TLS_IO_ERROR;
    }
    /* No, nothing may follow it under the handshake keys */
    if (!SSFTLSRecHandshakeAtRecordEnd(&c->rec, "Client Finished")) return SSF_TLS_IO_ERROR;
    SSFTLSComputeFinished(c->rec.hash, c->clientHsSecret, c->rec.hashLen, th, c->rec.hashLen,
                          expected, c->rec.hashLen);
    isOk = (bodyLen == (size_t)c->rec.hashLen) &&
           SSFCryptCTMemEq(expected, &msg[4], c->rec.hashLen);
    SSFTLSRecScrub("expectedFinished", expected, sizeof(expected));
    /* Is the client Finished wrong? */
    if (!isOk)
    {
        /* Yes */
        SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Client Finished verify_data mismatch");
        SSFTLSRecSetAlert(&c->rec, (bodyLen == (size_t)c->rec.hashLen) ?
                          SSF_TLS_ALERT_DECRYPT_ERROR : SSF_TLS_ALERT_DECODE_ERROR);
        return SSF_TLS_IO_ERROR;
    }
    /* No */
    SSFTLSRecEnterAppRecvKeys(&c->rec);
    SSFTLSRecScrub("clientHsSecret", c->clientHsSecret, sizeof(c->clientHsSecret));
    c->rec.bufLen = 0;
    c->rec.bufPos = 0;
    c->rec.connected = true;
    SSF_TLS_TRACE_HS_INFO(&c->rec.trace, "Handshake complete, connected (suite 0x%04x)",
                          c->rec.cipherSuite);
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* RECV_CERT step: the client Certificate (RFC 8446 4.4.2); *isEmptyOut if it holds none.        */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSDRecvCert(SSFTLSDConn_t *c, bool *isEmptyOut)
{
    const uint8_t *msg = NULL;
    size_t bodyLen = 0;
    uint8_t hsType = 0;
    uint8_t seen = 0;
    uint8_t alert = 0;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(isEmptyOut != NULL);

    *isEmptyOut = false;
    r = SSFTLSRecRecvHandshakeOnce(&c->rec, &msg, &bodyLen, &hsType, true);
    if (r != SSF_TLS_IO_SUCCESS) return r;
    /* Is it another message? */
    if (hsType != SSF_TLS_HS_CERTIFICATE)
    {
        /* Yes, the Certificate was asked for (4.4.2) */
        SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Expected Certificate, got handshake type %u",
                               hsType);
        SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return SSF_TLS_IO_ERROR;
    }
    /* No, is it an empty one: an empty context and an empty certificate_list? */
    if ((bodyLen == 4u) && (msg[4] == 0u) && (msg[5] == 0u) && (msg[6] == 0u) && (msg[7] == 0u))
    {
        /* Yes, the client has no certificate */
        *isEmptyOut = true;
        SSF_TLS_TRACE_CERT_INFO(&c->rec.trace, "Client sent no certificate");
        return SSF_TLS_IO_SUCCESS;
    }
    /* No, does it fail to parse? */
    if (!SSFTLSRecParseCertificate(&msg[4], bodyLen, c->peerChain, c->peerChainLens,
                                   &c->peerChainLen, &seen, &alert))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&c->rec.trace, "Client Certificate malformed");
        SSFTLSRecSetAlert(&c->rec, alert);
        return SSF_TLS_IO_ERROR;
    }
    SSF_TLS_TRACE_CERT_INFO(&c->rec.trace, "Client chain: %u of %u cert(s) kept",
                            c->peerChainLen, seen);
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Decides if client certificate dates are checked, at what time; false if they must but cannot. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDValidityDecide(const SSFTLSDConn_t *c, bool *checkOut, uint64_t *nowOut)
{
    SSFPortTick_t unixSys = 0;
    bool isTimeValid;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener != NULL);
    SSF_REQUIRE(checkOut != NULL);
    SSF_REQUIRE(nowOut != NULL);

    *checkOut = false;
    *nowOut = 0;
    /* Are dates never checked? */
    if (c->listener->validityPolicy == SSF_TLSD_VALIDITY_NEVER)
    {
        /* Yes, by opt-out only */
        SSF_TLS_TRACE_CERT_INFO(&c->rec.trace, "Client certificate validity periods NOT "
                                "checked (validity policy NEVER)");
        return true;
    }
    /* No, a trusted time is the RTC at or past the floor */
    isTimeValid = SSFRTCGetUnixNow(&unixSys);
    *nowOut = (uint64_t)(unixSys / SSF_TICKS_PER_SEC);
    if (*nowOut < SSF_TLSD_CONFIG_MIN_TRUSTED_UNIX_SEC) isTimeValid = false;
    /* Is there one? */
    if (isTimeValid)
    {
        /* Yes */
        *checkOut = true;
        return true;
    }
    /* No, may dates be skipped without one? */
    if (c->listener->validityPolicy == SSF_TLSD_VALIDITY_IF_TIME_KNOWN)
    {
        /* Yes, by opt-out only */
        SSF_TLS_TRACE_CERT_INFO(&c->rec.trace, "No trusted time: client certificate validity "
                                "periods NOT checked (validity policy IF_TIME_KNOWN)");
        return true;
    }
    /* No */
    SSF_TLS_TRACE_CERT_ERROR(&c->rec.trace, "No trusted time (RTC unreadable or before "
                             "SSF_TLSD_CONFIG_MIN_TRUSTED_UNIX_SEC): cannot check client "
                             "certificate validity");
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* VERIFY_CHAIN step: the client chain, its leaf key kept and hashed, the app's check.           */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSDVerifyChainStep(SSFTLSDConn_t *c, uint8_t *alertOut)
{
    SSFX509Cert_t leaf;
    SSFX509VerifyErr_t err;
    const SSFTLSDListener_t *ls;
    uint64_t now;
    bool isChecked;
    bool isAccepted = true;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener != NULL);
    SSF_REQUIRE(alertOut != NULL);
    SSF_REQUIRE(c->peerChainLen >= 1u);

    ls = c->listener;
    *alertOut = SSF_TLS_ALERT_CERTIFICATE_UNKNOWN;
    if (!_SSFTLSDValidityDecide(c, &isChecked, &now)) return false;
    /* Does the chain fail to reach an anchor, or fail a check on the way? */
    if (!SSFX509VerifyChainEx(c->peerChain, c->peerChainLens, c->peerChainLen,
                              ls->trust.caDer, ls->trust.caDerLen, ls->trust.count,
                              SSF_X509_PURPOSE_CLIENT_AUTH, NULL, isChecked ? &now : NULL,
                              &err))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&c->rec.trace, "Client chain rejected (code %d, cert %u)",
                                 (int)err.code, err.certIdx);
        *alertOut = SSFTLSRecChainAlert(err.code);
        return false;
    }
    /* No, the leaf's key decides which CertificateVerify fits */
    *alertOut = SSF_TLS_ALERT_UNSUPPORTED_CERTIFICATE;
    if (!SSFX509Parse(c->peerChain[0], c->peerChainLens[0], &leaf)) return false;
    c->peerKeyType = SSFTLSRecLeafKeyType(&leaf);
    /* Is the key of no type verified here, or too large to keep? */
    if ((c->peerKeyType == SSF_TLSREC_LEAF_KEY_UNKNOWN) || (leaf.pubKeyLen == 0u) ||
        (leaf.pubKeyLen > sizeof(c->sendRecordBuf)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&c->rec.trace, "Client key unsupported (%u bytes)",
                                 (unsigned int)leaf.pubKeyLen);
        return false;
    }
    /* No, the server flight is sent, so sendRecordBuf keeps it until CertificateVerify */
    memcpy(c->sendRecordBuf, leaf.pubKey, leaf.pubKeyLen);
    c->peerKeyLen = (uint16_t)leaf.pubKeyLen;
    SSFSHA256(c->peerChain[0], c->peerChainLens[0], c->peerCertHash,
              sizeof(c->peerCertHash));
    /* Is there an app check of this client? It may not call this child's transport */
    if (ls->certFn != NULL)
    {
        /* Yes, there is one */
        c->isInCallback = true;
        isAccepted = ls->certFn(&c->transport, c->peerChain[0], c->peerChainLens[0],
                                ls->certCtx);
        c->isInCallback = false;
    }
    /* Does the app refuse this client? */
    if (!isAccepted)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&c->rec.trace, "Client certificate refused by the app");
        *alertOut = SSF_TLSD_ALERT_ACCESS_DENIED;
        return false;
    }
    SSF_TLS_TRACE_CERT_INFO(&c->rec.trace, "Client chain verified");
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* RECV_CV step: the client CertificateVerify (4.4.3), kept out of the transcript until checked. */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSDRecvCV(SSFTLSDConn_t *c)
{
    const uint8_t *msg = NULL;
    size_t bodyLen = 0;
    uint8_t hsType = 0;
    uint16_t scheme;
    size_t i;
    bool isOffered = false;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(c != NULL);

    r = SSFTLSRecRecvHandshakeOnce(&c->rec, &msg, &bodyLen, &hsType, false);
    if (r != SSF_TLS_IO_SUCCESS) return r;
    /* Is it another message? */
    if (hsType != SSF_TLS_HS_CERTIFICATE_VERIFY)
    {
        /* Yes, a client that sent a certificate must prove its key (4.4.3) */
        SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Expected CertificateVerify, got handshake type "
                               "%u", hsType);
        SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return SSF_TLS_IO_ERROR;
    }
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is another scheme injected? The message is in hsBuf */
    if ((_ssftlsdUTInject.cvScheme != 0u) && (bodyLen >= 4u))
    {
        _SSFTLSDPut16(&c->hsBuf[(size_t)(msg - c->hsBuf) + 4u], _ssftlsdUTInject.cvScheme);
    }
#endif
    /* No, is it other than a scheme and a non-empty signature, exactly filling it? */
    if ((bodyLen < 4u) || (_SSFTLSDGet16(&msg[6]) == 0u) ||
        ((4u + (size_t)_SSFTLSDGet16(&msg[6])) != bodyLen))
    {
        SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Client CertificateVerify malformed");
        SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_DECODE_ERROR);
        return SSF_TLS_IO_ERROR;
    }
    scheme = _SSFTLSDGet16(&msg[4]);
    for (i = 0; i < (sizeof(_SSFTLSDVerifySchemes) / sizeof(_SSFTLSDVerifySchemes[0])); i++)
    {
        if (_SSFTLSDVerifySchemes[i] == scheme) isOffered = true;
    }
    /* Is the scheme one not offered, or not the key's (4.4.3)? */
    if ((!isOffered) || (!SSFTLSRecSchemeMatchesKey(scheme, c->peerKeyType)))
    {
        /* Yes */
        SSF_TLS_TRACE_CRYPTO_ERROR(&c->rec.trace, "Client CertificateVerify scheme 0x%04x "
                                   "unfit", scheme);
        SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        return SSF_TLS_IO_ERROR;
    }
    /* No, it stays in hsBuf for the next step: nothing is received before it */
    c->cvMsg = msg;
    c->cvMsgLen = (uint16_t)(4u + bodyLen);
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* VERIFY_CV step: the client's signature over the transcript through its Certificate.           */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSDVerifyCVStep(SSFTLSDConn_t *c)
{
    static const char ctxStr[] = "TLS 1.3, client CertificateVerify";
    uint8_t content[SSF_TLSD_CV_PREFIX + SSF_TLS_MAX_HASH_SIZE];
    bool isOk;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->cvMsg != NULL);
    SSF_REQUIRE(sizeof(ctxStr) == (SSF_TLSD_CV_PREFIX - 64u));

    memset(content, 0x20, 64);
    memcpy(&content[64], ctxStr, sizeof(ctxStr));
    SSFTLSTranscriptHash(&c->rec.transcript, &content[SSF_TLSD_CV_PREFIX],
                         SSF_TLS_MAX_HASH_SIZE);
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is a bad signature injected? Only what is checked changes, not the transcript */
    if (_ssftlsdUTInject.isCvBad) content[0] ^= 1u;
#endif
    isOk = SSFTLSRecVerifyCV(_SSFTLSDGet16(&c->cvMsg[4]), c->sendRecordBuf, c->peerKeyLen,
                             content, SSF_TLSD_CV_PREFIX + c->rec.hashLen, &c->cvMsg[8],
                             (size_t)c->cvMsgLen - 8u);
    SSFTLSRecScrub("peerKey", c->sendRecordBuf, c->peerKeyLen);
    /* Does the signature fail? */
    if (!isOk)
    {
        /* Yes */
        SSF_TLS_TRACE_CRYPTO_ERROR(&c->rec.trace, "Client CertificateVerify signature bad");
        return false;
    }
    /* No, the message joins the transcript the Finished covers */
    SSFTLSTranscriptUpdate(&c->rec.transcript, c->cvMsg, c->cvMsgLen);
    c->cvMsg = NULL;
    c->isPeerCert = true;
    SSF_TLS_TRACE_CRYPTO_INFO(&c->rec.trace, "Client CertificateVerify verified");
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies what the ClientHello decided to choiceOut.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDGetChoice(const SSFTLSDConn_t *c, SSFTLSDChoice_t *choiceOut)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(choiceOut != NULL);

    choiceOut->suite = c->rec.cipherSuite;
    choiceOut->group = c->group;
    choiceOut->scheme = c->scheme;
    choiceOut->alpnIndex = c->alpnIndex;
    choiceOut->isSniAck = c->isSniAck;
    choiceOut->isHrr = c->isHrr;
    choiceOut->peerRecordLimit = c->rec.peerRecordLimit;
    choiceOut->sessionIdLen = c->sessionIdLen;
    memcpy(choiceOut->sessionId, c->sessionId, sizeof(choiceOut->sessionId));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ClientHello2 decided as ClientHello1 did (RFC 8446 4.1.2, 4.1.4).             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDSameChoice(const SSFTLSDConn_t *c, const SSFTLSDChoice_t *first)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(first != NULL);

    return (c->rec.cipherSuite == first->suite) && (c->group == first->group) &&
           (c->scheme == first->scheme) && (c->alpnIndex == first->alpnIndex) &&
           (c->isSniAck == first->isSniAck) && (c->sessionIdLen == first->sessionIdLen) &&
           (c->rec.peerRecordLimit == first->peerRecordLimit) &&
           (memcmp(c->sessionId, first->sessionId, c->sessionIdLen) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the HelloRetryRequest in hsBuf; the transcript restarts with message_hash (4.4.1).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDBuildHrr(SSFTLSDConn_t *c)
{
    uint8_t synth[4u + SSF_TLS_MAX_HASH_SIZE];
    uint8_t *m;
    size_t i;
    size_t e;

    SSF_REQUIRE(c != NULL);

    /* ClientHello1 is replaced in the transcript by its hash */
    synth[0] = SSF_TLSD_HS_MESSAGE_HASH;
    _SSFTLSDPut24(&synth[1], c->rec.hashLen);
    SSFTLSTranscriptHash(&c->rec.transcript, &synth[4], SSF_TLS_MAX_HASH_SIZE);
    SSFTLSTranscriptDeInit(&c->rec.transcript);
    SSFTLSTranscriptInit(&c->rec.transcript, c->rec.hash);
    SSFTLSTranscriptUpdate(&c->rec.transcript, synth, 4u + (size_t)c->rec.hashLen);

    /* The ServerHello form with the retry random (4.1.3, 4.1.4) */
    m = c->hsBuf;
    m[0] = SSF_TLS_HS_SERVER_HELLO;
    m[4] = 0x03u;                                                 /* legacy_version */
    m[5] = 0x03u;
    memcpy(&m[6], SSFTLSRecHrrRandom, sizeof(SSFTLSRecHrrRandom));
    m[38] = c->sessionIdLen;                                      /* legacy_session_id_echo */
    memcpy(&m[39], c->sessionId, c->sessionIdLen);
    i = 39u + c->sessionIdLen;
    _SSFTLSDPut16(&m[i], c->rec.cipherSuite);
    m[i + 2u] = 0;                                                /* legacy_compression_method */
    e = i + 5u;
    _SSFTLSDPut16(&m[e], SSF_TLS_EXT_KEY_SHARE);                  /* selected_group */
    _SSFTLSDPut16(&m[e + 2u], 2u);
    _SSFTLSDPut16(&m[e + 4u], c->group);
    e += 6u;
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is the RFC 8448 replay's cookie injected? */
    if (_ssftlsdUTInject.cookie != NULL)
    {
        /* Yes */
        SSF_ASSERT(_ssftlsdUTInject.cookieLen <= 255u);
        _SSFTLSDPut16(&m[e], SSF_TLSD_EXT_COOKIE);
        _SSFTLSDPut16(&m[e + 2u], 2u + (size_t)_ssftlsdUTInject.cookieLen);
        _SSFTLSDPut16(&m[e + 4u], _ssftlsdUTInject.cookieLen);
        memcpy(&m[e + 6u], _ssftlsdUTInject.cookie, _ssftlsdUTInject.cookieLen);
        e += 6u + (size_t)_ssftlsdUTInject.cookieLen;
    }
#endif
    _SSFTLSDPut16(&m[e], SSF_TLS_EXT_SUPPORTED_VERSIONS);
    _SSFTLSDPut16(&m[e + 2u], 2u);
    _SSFTLSDPut16(&m[e + 4u], 0x0304u);
    e += 6u;
    _SSFTLSDPut16(&m[i + 3u], e - (i + 5u));                       /* extensions */
    _SSFTLSDPut24(&m[1], e - 4u);
    c->msgLen = (uint32_t)e;
    c->msgOff = 0;
    SSFTLSTranscriptUpdate(&c->rec.transcript, m, e);
    SSF_TLS_TRACE_HS_INFO(&c->rec.trace, "HelloRetryRequest for group 0x%04x", c->group);
}

/* --------------------------------------------------------------------------------------------- */
/* Sends the compatibility change_cipher_spec if the client sent a session id (D.4).             */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSDSendCcs(SSFTLSDConn_t *c)
{
    static const uint8_t ccs[1] = { 1u };

    SSF_REQUIRE(c != NULL);

    /* Did the client send a legacy_session_id, so expects a change_cipher_spec? */
    if (c->sessionIdLen == 0u)
    {
        /* No */
        return SSF_TLS_IO_SUCCESS;
    }
    /* Yes */
    return SSFTLSRecSendPlainOnce(&c->rec, SSF_TLS_CT_CHANGE_CIPHER, ccs, sizeof(ccs));
}

/* --------------------------------------------------------------------------------------------- */
/* RECV_CH steps: reads a ClientHello, parses it, adds it to the transcript; false if refused.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDRecvClientHello(SSFTLSDConn_t *c, SSFTLSIOResult_t *rOut, uint8_t *alertOut)
{
    const uint8_t *msg = NULL;
    size_t bodyLen = 0;
    uint8_t hsType = 0;
    SSFTLSDChoice_t first;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    *alertOut = 0;
    *rOut = SSFTLSRecRecvHandshakeOnce(&c->rec, &msg, &bodyLen, &hsType, false);
    if (*rOut != SSF_TLS_IO_SUCCESS) return (*rOut != SSF_TLS_IO_ERROR);
    /* Is the first message other than a ClientHello? */
    if (hsType != SSF_TLS_HS_CLIENT_HELLO)
    {
        /* Yes */
        SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Expected ClientHello, got handshake type %u",
                               hsType);
        *alertOut = SSF_TLS_ALERT_UNEXPECTED_MSG;
        return false;
    }
    /* No, it must end its record, as the keys change after it (RFC 8446 5.1) */
    if (!SSFTLSRecHandshakeAtRecordEnd(&c->rec, "ClientHello")) return false;
    _SSFTLSDGetChoice(c, &first);
    /* Is it ClientHello2? What it alone sets starts over */
    if (c->isHrr)
    {
        /* Yes */
        c->isSniAck = false;
        c->isEarlyData = false;
        c->rec.peerRecordLimit = 0;
    }
    if (!_SSFTLSDParseClientHello(c, &msg[4], bodyLen, alertOut)) return false;
    /* Is it ClientHello2? */
    if (first.isHrr)
    {
        /* Yes, did it change a choice, or keep early_data (4.1.2, 4.1.4, 4.2.10)? */
        if ((!_SSFTLSDSameChoice(c, &first)) || c->isEarlyData)
        {
            /* Yes */
            SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "ClientHello2 differs from ClientHello1");
            *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
            return false;
        }
        /* No */
        SSFTLSTranscriptUpdate(&c->rec.transcript, msg, 4u + bodyLen);
    }
    else
    {
        /* No, the transcript starts with it under the suite's hash */
        _SSFTLSDSetSuite(c);
        SSFTLSTranscriptInit(&c->rec.transcript, c->rec.hash);
        SSFTLSTranscriptUpdate(&c->rec.transcript, msg, 4u + bodyLen);
        /* Was no share sent for the group chosen? */
        if (c->isHrr)
        {
            /* Yes, a HelloRetryRequest asks for one */
            _SSFTLSDBuildHrr(c);
        }
    }
    /* Did the client send early_data? Its 0-RTT records are skipped, never read */
    c->rec.earlySkip = c->isEarlyData ? SSF_TLSD_EARLY_SKIP_MAX : 0u;
#if SSF_CONFIG_TLSD_UNIT_TEST == 1
    /* Is early_data injected, with its bound (ClientHello1 only)? */
    if ((_ssftlsdUTInject.earlySkip != 0u) && (!first.isHrr))
    {
        c->isEarlyData = true;
        c->rec.earlySkip = _ssftlsdUTInject.earlySkip;
    }
#endif
    /* hsBuf now builds the server's messages */
    c->rec.bufLen = 0;
    c->rec.bufPos = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads and parses ClientHello1, before any permit: SUCCESS once parsed, else WANT_READ/ERROR   */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDRecvFirst(SSFTLSDConn_t *c)
{
    uint8_t alert = 0;
    SSFTLSIOResult_t r = SSF_TLS_IO_SUCCESS;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_WAIT_PERMIT);
    SSF_REQUIRE(c->hsStep == SSF_TLSD_STEP_RECV_CH);

    /* Is the ClientHello refused, or did its receive fail? */
    if (!_SSFTLSDRecvClientHello(c, &r, &alert))
    {
        /* Yes */
        if (alert != 0u) SSFTLSRecSetAlert(&c->rec, alert);
        return _SSFTLSDFail(c);
    }
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    /* Parsed: change_cipher_spec may follow it (RFC 8446 5) */
    c->rec.peerHelloSeen = true;
    c->hsStep = c->isHrr ? SSF_TLSD_STEP_SEND_HRR : SSF_TLSD_STEP_KEYX;
    c->cfgGen = c->listener->cfgGen;
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* True if a step's result r ends this call, with *resOut: WANT_READ, WANT_WRITE or the failure. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsStop(SSFTLSDConn_t *c, SSFTLSIOResult_t r, SSFNetIOResult_t *resOut)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(resOut != NULL);

    /* Is the step waiting to read? */
    if (r == SSF_TLS_IO_WANT_READ)
    {
        /* Yes */
        *resOut = SSF_NET_IO_WANT_READ;
        return true;
    }
    /* No, is it waiting to write? */
    if (r == SSF_TLS_IO_WANT_WRITE)
    {
        /* Yes */
        *resOut = SSF_NET_IO_WANT_WRITE;
        return true;
    }
    /* No, did it fail? */
    if (r != SSF_TLS_IO_SUCCESS)
    {
        /* Yes */
        *resOut = _SSFTLSDFail(c);
        return true;
    }
    /* No, it is done */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs one step of the HelloRetryRequest round trip; false to return *resOut.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDStepRetry(SSFTLSDConn_t *c, SSFNetIOResult_t *resOut)
{
    uint8_t alert = 0;
    SSFTLSIOResult_t r = SSF_TLS_IO_SUCCESS;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(resOut != NULL);

    switch (c->hsStep)
    {
    case SSF_TLSD_STEP_RECV_CH2:
        /* Is ClientHello2 refused, or did its receive fail? */
        if (!_SSFTLSDRecvClientHello(c, &r, &alert))
        {
            /* Yes */
            if (alert != 0u) SSFTLSRecSetAlert(&c->rec, alert);
            *resOut = _SSFTLSDFail(c);
            return false;
        }
        if (_SSFTLSDIsStop(c, r, resOut)) return false;
        c->hsStep = SSF_TLSD_STEP_KEYX;
        break;

    case SSF_TLSD_STEP_SEND_HRR:
        if (_SSFTLSDIsStop(c, _SSFTLSDSendMsg(c, false), resOut)) return false;
        c->hsStep = SSF_TLSD_STEP_HRR_CCS;
        break;

    case SSF_TLSD_STEP_HRR_CCS:
        /* The change_cipher_spec follows the server's first message (D.4) */
        if (_SSFTLSDIsStop(c, _SSFTLSDSendCcs(c), resOut)) return false;
        c->hsStep = SSF_TLSD_STEP_RECV_CH2;
        break;

    default:
        SSF_ERROR();
        *resOut = SSF_NET_IO_ERROR;
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs one step of the key exchange and the server's flight; false to return *resOut.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDStepServer(SSFTLSDConn_t *c, SSFNetIOResult_t *resOut)
{
    uint8_t alert = 0;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(resOut != NULL);

    switch (c->hsStep)
    {
    case SSF_TLSD_STEP_KEYX:
        /* Did the key exchange fail? */
        if (!_SSFTLSDKeyxStep(c, &alert))
        {
            /* Yes */
            SSFTLSRecSetAlert(&c->rec, alert);
            *resOut = _SSFTLSDFail(c);
            return false;
        }
        c->hsStep = SSF_TLSD_STEP_SEND_SH;
        *resOut = SSF_NET_IO_WANT_WRITE;   /* The key exchange was this call's step */
        return false;

    case SSF_TLSD_STEP_SEND_SH:
        if (_SSFTLSDIsStop(c, _SSFTLSDSendMsg(c, false), resOut)) return false;
        c->hsStep = SSF_TLSD_STEP_CCS;
        break;

    case SSF_TLSD_STEP_CCS:
        /* Did a change_cipher_spec already follow a HelloRetryRequest (D.4)? */
        if (!c->isHrr)
        {
            /* No, it follows the ServerHello */
            if (_SSFTLSDIsStop(c, _SSFTLSDSendCcs(c), resOut)) return false;
        }
        /* Everything from here is protected both ways */
        c->rec.sendEncrypted = true;
        c->rec.recvEncrypted = true;
        c->hsStep = SSF_TLSD_STEP_SIGN;
        break;

    case SSF_TLSD_STEP_SIGN:
        /* Did signing fail? */
        if (!_SSFTLSDSignStep(c))
        {
            /* Yes */
            SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_INTERNAL_ERROR);
            *resOut = _SSFTLSDFail(c);
            return false;
        }
        c->hsStep = SSF_TLSD_STEP_SEND_FLIGHT;
        *resOut = SSF_NET_IO_WANT_WRITE;   /* The signature was this call's step */
        return false;

    case SSF_TLSD_STEP_SEND_FLIGHT:
        if (_SSFTLSDIsStop(c, _SSFTLSDSendMsg(c, true), resOut)) return false;
        /* The server may send under its application keys from its Finished on (RFC 8446 2) */
        SSFTLSRecEnterAppSendKeys(&c->rec);
        c->hsStep = c->isCertReq ? SSF_TLSD_STEP_RECV_CERT : SSF_TLSD_STEP_RECV_FIN;
        break;

    default:
        SSF_ERROR();
        *resOut = SSF_NET_IO_ERROR;
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs one step of the client's Certificate, CertificateVerify and Finished; false to return.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDStepClient(SSFTLSDConn_t *c, SSFNetIOResult_t *resOut)
{
    uint8_t alert = 0;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(resOut != NULL);

    switch (c->hsStep)
    {
    case SSF_TLSD_STEP_RECV_CERT:
    {
        bool isEmpty;

        if (_SSFTLSDIsStop(c, _SSFTLSDRecvCert(c, &isEmpty), resOut)) return false;
        /* Did the client send no certificate? */
        if (isEmpty)
        {
            /* Yes, is one required (4.4.2.4)? */
            if (c->listener->clientAuth == SSF_TLSD_CLIENT_AUTH_REQUIRE)
            {
                /* Yes */
                SSF_TLS_TRACE_CERT_ERROR(&c->rec.trace, "Client certificate required");
                SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_CERTIFICATE_REQUIRED);
                *resOut = _SSFTLSDFail(c);
                return false;
            }
            /* No, no CertificateVerify follows */
            c->hsStep = SSF_TLSD_STEP_RECV_FIN;
        }
        else
        {
            /* No */
            c->hsStep = SSF_TLSD_STEP_VERIFY_CHAIN;
        }
        break;
    }

    case SSF_TLSD_STEP_VERIFY_CHAIN:
        /* Is the client's chain or certificate refused? */
        if (!_SSFTLSDVerifyChainStep(c, &alert))
        {
            /* Yes */
            SSFTLSRecSetAlert(&c->rec, alert);
            *resOut = _SSFTLSDFail(c);
            return false;
        }
        c->hsStep = SSF_TLSD_STEP_RECV_CV;
        *resOut = SSF_NET_IO_WANT_WRITE;   /* The chain was this call's step */
        return false;

    case SSF_TLSD_STEP_RECV_CV:
        if (_SSFTLSDIsStop(c, _SSFTLSDRecvCV(c), resOut)) return false;
        c->hsStep = SSF_TLSD_STEP_VERIFY_CV;
        break;

    case SSF_TLSD_STEP_VERIFY_CV:
        /* Is the client's signature bad? */
        if (!_SSFTLSDVerifyCVStep(c))
        {
            /* Yes */
            SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_DECRYPT_ERROR);
            *resOut = _SSFTLSDFail(c);
            return false;
        }
        c->hsStep = SSF_TLSD_STEP_RECV_FIN;
        *resOut = SSF_NET_IO_WANT_WRITE;   /* The signature was this call's step */
        return false;

    case SSF_TLSD_STEP_RECV_FIN:
        if (_SSFTLSDIsStop(c, _SSFTLSDRecvFinished(c), resOut)) return false;
        _SSFTLSDReleasePermit(c);
        c->state = SSF_TLSD_CONN_CONNECTED;
        *resOut = SSF_NET_IO_SUCCESS;
        return false;

    default:
        SSF_ERROR();
        *resOut = SSF_NET_IO_ERROR;
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Advances the server handshake; a crypto step ends its call with WANT_WRITE.                   */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDDrive(SSFTLSDConn_t *c)
{
    SSFNetIOResult_t res = SSF_NET_IO_ERROR;
    bool isMore = true;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_HANDSHAKE);

    while (isMore)
    {
        /* Is it a step of the HelloRetryRequest round trip? */
        if (c->hsStep <= SSF_TLSD_STEP_RECV_CH2)
        {
            /* Yes */
            isMore = _SSFTLSDStepRetry(c, &res);
        }
        /* No, is it the key exchange or the server's flight, up to sending that flight? */
        else if (c->hsStep <= SSF_TLSD_STEP_SEND_FLIGHT)
        {
            /* Yes */
            isMore = _SSFTLSDStepServer(c, &res);
        }
        else
        {
            /* No, of the client's reply */
            isMore = _SSFTLSDStepClient(c, &res);
        }
    }
    return res;
}

/* --------------------------------------------------------------------------------------------- */
/* Moves the child toward CONNECTED; SUCCESS once there, else WANT_READ/WANT_WRITE/CLOSED/ERROR. */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDAdvance(SSFTLSDConn_t *c)
{
    SSFPortTick_t now;

    SSF_REQUIRE(c != NULL);

    if (c->state == SSF_TLSD_CONN_CONNECTED) return SSF_NET_IO_SUCCESS;
    if (c->state == SSF_TLSD_CONN_CLOSED) return SSF_NET_IO_CLOSED;
    /* Is it failed or not accepted? */
    if ((c->state == SSF_TLSD_CONN_ERROR) || (c->state == SSF_TLSD_CONN_IDLE))
    {
        /* Yes, it has no connection */
        return SSF_NET_IO_ERROR;
    }
    now = SSFPortGetTick64();
    /* No, is it waiting for a permit? */
    if (c->state == SSF_TLSD_CONN_WAIT_PERMIT)
    {
        /* Yes, is its ClientHello still to come? It is read and parsed without one */
        if (c->hsStep == SSF_TLSD_STEP_RECV_CH)
        {
            /* Yes */
            SSFNetIOResult_t nr = _SSFTLSDRecvFirst(c);

            if (nr != SSF_NET_IO_SUCCESS) return nr;
        }
        /* Is no permit free for the costly steps? */
        if (_SSFTLSDTakePermit(c, now) == false)
        {
            /* Yes, it waits with its ClientHello parsed */
            return SSF_NET_IO_WANT_READ;
        }
        /* No, did a setter change what its ClientHello was answered with? */
        if (c->cfgGen != c->listener->cfgGen)
        {
            /* Yes */
            SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Listener changed during the handshake");
            SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_INTERNAL_ERROR);
            return _SSFTLSDFail(c);
        }
    }
    /* Has its permit expired? */
    if (now >= c->hsDeadline)
    {
        /* Yes */
        _SSFTLSDExpire(c);
        return SSF_NET_IO_ERROR;
    }
    return _SSFTLSDDrive(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns false: a server child is only accepted, never opened.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                         uint16_t port)
{
    SSF_REQUIRE(hostStr != NULL);
    SSF_REQUIRE(hostSize > 0);
    SSF_UNUSED_INT(hostSize);
    SSF_UNUSED_INT(port);
    (void)_SSFTLSDSelf(t);

    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns ERROR: a server child is only accepted, never opened.                                 */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDPollOpen(SSFNetTransport_t *t)
{
    (void)_SSFTLSDSelf(t);

    return SSF_NET_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Answers the client's close_notify; CLOSED once answered, ERROR if sent bytes were lost.       */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDCloseAnswer(SSFTLSDConn_t *c)
{
    SSFTLSIOResult_t r;

    SSF_REQUIRE(c != NULL);

    r = SSFTLSRecCloseAnswer(&c->rec);
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    return _SSFTLSDFail(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS with up to one record's worth of bytes accepted, else WANT_WRITE/CLOSED/ERROR */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                     size_t *sentOut)
{
    SSFTLSDConn_t *c;
    SSFNetIOResult_t nr;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen > 0);
    SSF_REQUIRE(sentOut != NULL);
    c = _SSFTLSDSelfIdle(t);

    *sentOut = 0;
    nr = _SSFTLSDAdvance(c);
    /* Is the handshake still running? */
    if ((nr == SSF_NET_IO_WANT_READ) || (nr == SSF_NET_IO_WANT_WRITE))
    {
        /* Yes, no application byte can be taken yet */
        return SSF_NET_IO_WANT_WRITE;
    }
    if (nr != SSF_NET_IO_SUCCESS) return nr;
    /* Is the client's close_notify being answered? No new byte is taken */
    if (c->rec.peerCloseNotify) return _SSFTLSDCloseAnswer(c);
    if (c->rec.closeNotifySent) return SSF_NET_IO_ERROR;

    r = SSFTLSRecAppSend(&c->rec, buf, bufLen, sentOut);
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r != SSF_TLS_IO_SUCCESS) return _SSFTLSDFail(c);
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS with application bytes, else WANT_READ/WANT_WRITE/CLOSED/ERROR.               */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                     size_t *gotOut)
{
    SSFTLSDConn_t *c;
    SSFNetIOResult_t nr;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize > 0);
    SSF_REQUIRE(gotOut != NULL);
    c = _SSFTLSDSelfIdle(t);

    *gotOut = 0;
    nr = _SSFTLSDAdvance(c);
    if (nr != SSF_NET_IO_SUCCESS) return nr;
    if (c->rec.peerCloseNotify) return _SSFTLSDCloseAnswer(c);

    r = SSFTLSRecAppRecv(&c->rec, bufOut, bufSize, gotOut);
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r == SSF_TLS_IO_SUCCESS) return SSF_NET_IO_SUCCESS;
    /* Did the client's close_notify end it, to be answered once our sent bytes are out? */
    if (c->rec.peerCloseNotify) return _SSFTLSDCloseAnswer(c);
    return _SSFTLSDFail(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes sending: the partly written record, close_notify, then the inner shutdown().         */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDShutdown(SSFNetTransport_t *t)
{
    SSFTLSDConn_t *c;
    SSFTLSIOResult_t r;

    c = _SSFTLSDSelfIdle(t);
    if (c->state == SSF_TLSD_CONN_CLOSED) return SSF_NET_IO_CLOSED;
    if (c->state != SSF_TLSD_CONN_CONNECTED) return SSF_NET_IO_ERROR;
    if (c->rec.peerCloseNotify) return _SSFTLSDCloseAnswer(c);

    r = SSFTLSRecShutdown(&c->rec);
    if (r == SSF_TLS_IO_SUCCESS) return SSF_NET_IO_SUCCESS;
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    return _SSFTLSDFail(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the connection without blocking: permit back, best-effort alert, inner close, wipe.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDClose(SSFNetTransport_t *t)
{
    SSFTLSDConn_t *c;
    bool isHandshaking;

    c = _SSFTLSDSelfIdle(t);
    isHandshaking = ((c->state == SSF_TLSD_CONN_WAIT_PERMIT) ||
                     (c->state == SSF_TLSD_CONN_HANDSHAKE));

    _SSFTLSDReleasePermit(c);
    /* Was it accepted from a listener? */
    if (c->listener != NULL)
    {
        /* Yes, detach from it */
        SSF_ASSERT(c->listener->attached > 0u);
        c->listener->attached--;
        c->listener = NULL;
    }
    SSFTLSRecClose(&c->rec, isHandshaking);
    _SSFTLSDReset(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the inner listener is listening at *localInOut.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDListen(SSFNetListener_t *l, SSFNetAddr_t *localInOut, uint16_t backlog)
{
    SSFTLSDListener_t *ls;

    SSF_REQUIRE(localInOut != NULL);
    ls = _SSFTLSDListenerSelf(l);

    /* Is there no certificate to answer with? */
    if (ls->chainCount == 0u)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&ls->trace, "No certificate: SSFTLSDListenerSetCert() first");
        return false;
    }
    return ls->inner->listen(ls->inner, localInOut, backlog);
}

/* --------------------------------------------------------------------------------------------- */
/* Fails every permit holder whose handshake timed out, but not one inside its own callback.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDReap(SSFTLSDListener_t *ls, SSFPortTick_t now)
{
    uint16_t i;

    SSF_REQUIRE(ls != NULL);

    for (i = 0; i < SSF_TLSD_CONFIG_MAX_HANDSHAKES; i++)
    {
        SSFTLSDConn_t *c = ls->holder[i];

        /* Has this holder's permit expired, outside a callback? */
        if ((c != NULL) && (now >= c->hsDeadline) && (!c->isInCallback))
        {
            /* Yes, fail its handshake, which frees its permit */
            _SSFTLSDExpire(c);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS when a connection was adopted into child, else WANT_READ/ERROR.               */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDAccept(SSFNetListener_t *l, SSFNetTransport_t *child,
                                       SSFNetAddr_t *peerOutOpt)
{
    SSFTLSDListener_t *ls;
    SSFTLSDConn_t *c;
    SSFNetIOResult_t nr;

    ls = _SSFTLSDListenerSelf(l);
    c = _SSFTLSDSelf(child);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_IDLE);
    SSF_REQUIRE(ls->attached < UINT16_MAX);

    /* Handshakes nobody polls still give their permits back */
    _SSFTLSDReap(ls, SSFPortGetTick64());
    nr = ls->inner->accept(ls->inner, c->rec.inner, peerOutOpt);
    if (nr != SSF_NET_IO_SUCCESS) return nr;

    c->rec.innerOpen = true;
    /* The client speaks first, so a failure is always announced with its alert */
    c->rec.helloSent = true;
    c->rec.trace = ls->trace;
    c->listener = ls;
    ls->attached++;
    c->state = SSF_TLSD_CONN_WAIT_PERMIT;
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Stops the inner listener; accepted children are not affected.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDListenerClose(SSFNetListener_t *l)
{
    SSFTLSDListener_t *ls;

    ls = _SSFTLSDListenerSelf(l);
    ls->inner->close(ls->inner);
}

/* --------------------------------------------------------------------------------------------- */
/* Prepares a TLS listener over inner.                                                           */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDListenerInit(SSFTLSDListener_t *ls, SSFNetListener_t *inner, SSFPortTick_t hsTimeout)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic != SSF_TLSD_LISTENER_MAGIC);
    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(inner->listen != NULL);
    SSF_REQUIRE(inner->accept != NULL);
    SSF_REQUIRE(inner->close != NULL);
    SSF_REQUIRE(hsTimeout > 0u);

    memset(ls, 0, sizeof(*ls));
    ls->listener.listen = _SSFTLSDListen;
    ls->listener.accept = _SSFTLSDAccept;
    ls->listener.close = _SSFTLSDListenerClose;
    ls->listener.isSecure = true;
    ls->inner = inner;
    ls->hsTimeout = hsTimeout;
    ls->magic = SSF_TLSD_LISTENER_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Stops listening and releases the listener.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDListenerDeInit(SSFTLSDListener_t *ls)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    SSF_REQUIRE(ls->attached == 0u);

    ls->inner->close(ls->inner);
    memset(ls, 0, sizeof(*ls));
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the trace callback copied into each child at accept().                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDListenerSetTrace(SSFTLSDListener_t *ls, SSFTLSTraceFn_t traceFnOpt,
                             void *traceCtxOpt)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);

    ls->trace.fn = traceFnOpt;
    ls->trace.userCtx = traceCtxOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no child holds a permit, once holders past their deadline are failed.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDIsQuietNow(SSFTLSDListener_t *ls)
{
    uint16_t i;

    SSF_REQUIRE(ls != NULL);

    _SSFTLSDReap(ls, SSFPortGetTick64());
    for (i = 0; i < SSF_TLSD_CONFIG_MAX_HANDSHAKES; i++)
    {
        if (ls->holder[i] != NULL) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets, or clears, the certificate chain and the leaf's key.                                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSDListenerSetCert(SSFTLSDListener_t *ls, const uint8_t *const *chainDerOpt,
                            const uint32_t *chainLensOpt, uint8_t chainCount,
                            const SSFPKey_t *keyOpt)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    /* A setting changed under a running handshake would leave it inconsistent */
    if (!_SSFTLSDIsQuietNow(ls)) return false;

    /* Is the request to clear? A listening listener then refuses handshakes */
    if ((chainDerOpt == NULL) && (chainLensOpt == NULL) && (chainCount == 0u) && (keyOpt == NULL))
    {
        /* Yes */
        ls->cfgGen++;                /* A parsed ClientHello waiting for a permit is stale */
        ls->chainDer = NULL;
        ls->chainLens = NULL;
        ls->chainCount = 0;
        ls->key = NULL;
        return true;
    }
    /* No, is any part missing? A failed call keeps the certificate already set */
    if ((chainDerOpt == NULL) || (chainLensOpt == NULL) || (chainCount == 0u) || (keyOpt == NULL))
    {
        /* Yes */
        return false;
    }
    /* No, does the chain not fit a Certificate message? */
    if (!SSFTLSRecCertChainFits(chainDerOpt, chainLensOpt, chainCount))
    {
        /* Yes */
        return false;
    }
    /* Is the key one this build cannot sign with? */
    if (!_SSFTLSDCanSignWithKey(keyOpt->type))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&ls->trace, "Server key type cannot be signed with here");
        return false;
    }
    /* No, does its CertificateVerify not fit hsBuf beside the largest messages before it? */
    if ((SSF_TLSD_EE_MAX + SSF_TLSD_CR_MAX + 8u + _SSFTLSDSigMax(keyOpt->type) +
         SSF_TLSD_FIN_MAX) > SSF_TLSD_HSBUF_SIZE)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&ls->trace, "Server key's signature does not fit "
                                 "SSF_TLSD_CONFIG_MAX_RECV_RECORD");
        return false;
    }
    /* No, does the leaf's public key differ from the key? */
    if (!SSFTLSRecCertMatchesKey(chainDerOpt[0], chainLensOpt[0], keyOpt))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(&ls->trace, "Server certificate does not match its key");
        return false;
    }
    ls->cfgGen++;                    /* A parsed ClientHello waiting for a permit is stale */
    ls->chainDer = chainDerOpt;
    ls->chainLens = chainLensOpt;
    ls->chainCount = chainCount;
    ls->key = keyOpt;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets, or clears, the ALPN protocols in preference order.                                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSDListenerSetALPN(SSFTLSDListener_t *ls, const char *const *protosOpt, uint8_t count)
{
    uint8_t i;

    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    /* A setting changed under a running handshake would leave it inconsistent */
    if (!_SSFTLSDIsQuietNow(ls)) return false;

    /* Is the request to clear? */
    if ((protosOpt == NULL) && (count == 0u))
    {
        /* Yes */
        ls->cfgGen++;                /* A parsed ClientHello waiting for a permit is stale */
        ls->alpnProtos = NULL;
        ls->alpnCount = 0;
        return true;
    }
    /* No, is the list missing, empty or too long? A failed call keeps the one already set */
    if ((protosOpt == NULL) || (count == 0u) || (count == SSF_TLSD_ALPN_NONE)) return false;
    /* ProtocolName<1..2^8-1> (RFC 7301 3.1) */
    for (i = 0; i < count; i++)
    {
        size_t n;

        /* Is the name missing, too long or empty? */
        if ((protosOpt[i] == NULL) || (!SSFStrLen(protosOpt[i], 256u, &n)) || (n == 0u))
        {
            return false;
        }
    }
    ls->cfgGen++;                    /* A parsed ClientHello waiting for a permit is stale */
    ls->alpnProtos = protosOpt;
    ls->alpnCount = count;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets, or clears, the server_name check.                                                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSDListenerSetSNICheck(SSFTLSDListener_t *ls, SSFTLSDSNIFn_t fnOpt, void *ctxOpt)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    /* A setting changed under a running handshake would leave it inconsistent */
    if (!_SSFTLSDIsQuietNow(ls)) return false;
    ls->cfgGen++;                    /* A parsed ClientHello waiting for a permit is stale */

    ls->sniFn = fnOpt;
    ls->sniCtx = ctxOpt;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets client authentication and its trust anchors.                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSDListenerSetClientAuth(SSFTLSDListener_t *ls, SSFTLSDClientAuth_t mode,
                                  const SSFTLSRecTrustStore_t *trustOpt)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    SSF_REQUIRE((mode > SSF_TLSD_CLIENT_AUTH_MIN) && (mode < SSF_TLSD_CLIENT_AUTH_MAX));
    /* A setting changed under a running handshake would leave it inconsistent */
    if (!_SSFTLSDIsQuietNow(ls)) return false;

    /* Is client authentication turned off? */
    if (mode == SSF_TLSD_CLIENT_AUTH_NONE)
    {
        /* Yes */
        ls->cfgGen++;                /* A parsed ClientHello waiting for a permit is stale */
        ls->clientAuth = SSF_TLSD_CLIENT_AUTH_NONE;
        memset(&ls->trust, 0, sizeof(ls->trust));
        return true;
    }
    /* No, are the anchors missing? */
    if ((trustOpt == NULL) || (trustOpt->count == 0u) || (trustOpt->caDer == NULL) ||
        (trustOpt->caDerLen == NULL))
    {
        /* Yes, no client certificate could verify: the setting already made is kept */
        return false;
    }
    /* No */
    ls->cfgGen++;                    /* A parsed ClientHello waiting for a permit is stale */
    ls->trust = *trustOpt;
    ls->clientAuth = mode;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets, or clears, the check of each verified client certificate.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSDListenerSetClientCertCheck(SSFTLSDListener_t *ls, SSFTLSDClientCertFn_t fnOpt,
                                       void *ctxOpt)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    /* A setting changed under a running handshake would leave it inconsistent */
    if (!_SSFTLSDIsQuietNow(ls)) return false;
    ls->cfgGen++;                    /* A parsed ClientHello waiting for a permit is stale */

    ls->certFn = fnOpt;
    ls->certCtx = ctxOpt;
    return true;
}

#if SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
/* --------------------------------------------------------------------------------------------- */
/* Sets when client certificate validity periods are checked.                                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSDListenerSetValidityPolicy(SSFTLSDListener_t *ls, SSFTLSDValidityPolicy_t policy)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    SSF_REQUIRE(policy < SSF_TLSD_VALIDITY_MAX);
    /* A setting changed under a running handshake would leave it inconsistent */
    if (!_SSFTLSDIsQuietNow(ls)) return false;
    ls->cfgGen++;                    /* A parsed ClientHello waiting for a permit is stale */

    ls->validityPolicy = policy;
    return true;
}
#endif /* SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT */

/* --------------------------------------------------------------------------------------------- */
/* Prepares a TLS child over inner.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDConnInit(SSFTLSDConn_t *c, SSFNetTransport_t *inner)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->magic != SSF_TLSD_CONN_MAGIC);
    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(inner->send != NULL);
    SSF_REQUIRE(inner->recv != NULL);
    SSF_REQUIRE(inner->shutdown != NULL);
    SSF_REQUIRE(inner->close != NULL);

    memset(c, 0, sizeof(*c));
    c->transport.open = _SSFTLSDOpen;
    c->transport.pollOpen = _SSFTLSDPollOpen;
    c->transport.send = _SSFTLSDSend;
    c->transport.recv = _SSFTLSDRecv;
    c->transport.shutdown = _SSFTLSDShutdown;
    c->transport.close = _SSFTLSDClose;
    c->rec.inner = inner;
    _SSFTLSDRecSetup(c);
    c->state = SSF_TLSD_CONN_IDLE;
    c->magic = SSF_TLSD_CONN_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Closes any connection and wipes the child.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDConnDeInit(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->magic == SSF_TLSD_CONN_MAGIC);

    _SSFTLSDClose(&c->transport);
    SSFCryptSecureZero(c, sizeof(*c));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns where the child is.                                                                   */
/* --------------------------------------------------------------------------------------------- */
SSFTLSDConnState_t SSFTLSDConnGetState(const SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->magic == SSF_TLSD_CONN_MAGIC);

    return c->state;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the ALPN protocol chosen, or NULL before CONNECTED or if none was.                    */
/* --------------------------------------------------------------------------------------------- */
const char *SSFTLSDConnGetALPN(SSFNetTransport_t *child)
{
    const SSFTLSDConn_t *c = _SSFTLSDSelf(child);

    /* Is the handshake incomplete, or no protocol chosen? */
    if ((c->state != SSF_TLSD_CONN_CONNECTED) || (c->alpnName == NULL))
    {
        /* Yes */
        return NULL;
    }
    /* No, the app's string chosen at the handshake, whatever the listener's list is now */
    return c->alpnName;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the verified client certificate's SHA-256; false if the client sent none.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSDConnGetPeerCertHash(SSFNetTransport_t *child, uint8_t *hashOut, size_t hashSize)
{
    const SSFTLSDConn_t *c = _SSFTLSDSelf(child);

    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(hashSize >= SSF_TLSD_PEER_CERT_HASH_SIZE);

    /* Is the client connected with a verified certificate? */
    if ((c->state != SSF_TLSD_CONN_CONNECTED) || (!c->isPeerCert))
    {
        /* No */
        memset(hashOut, 0, SSF_TLSD_PEER_CERT_HASH_SIZE);
        return false;
    }
    /* Yes */
    memcpy(hashOut, c->peerCertHash, SSF_TLSD_PEER_CERT_HASH_SIZE);
    return true;
}
