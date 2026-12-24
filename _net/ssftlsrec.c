/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsrec.c                                                                                   */
/* TLS 1.3 record connection shared by the TLS client and server (RFC 8446).                     */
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
#include <stddef.h>
#include <string.h>
#include "ssfassert.h"
#include "ssftlsrec.h"
#include "ssfhkdf.h"
#include "ssfcrypt.h"
#include "ssfasn1.h"
#include "ssfsha3.h"
#include "ssfsha2.h"
#include "ssfpem.h"
#include "ssfecdsa.h"
#include "ssfrsa.h"
#include "ssfed25519.h"
#include "ssfmldsa.h"

/* Largest protected fragment a peer may send: 2^14 + 1 TLSInnerPlaintext plus the AEAD tag */
#define SSF_TLSREC_RFC_MAX_CIPHERTEXT (16384u + 1u + SSF_TLS_AEAD_TAG_SIZE)
/* A 0-RTT record is sent before any limit is known: TLSCiphertext's own bound, 2^14 + 256 (5.2) */
#define SSF_TLSREC_RFC_MAX_EARLY (16384u + 256u)

/* Most records consumed per call that give the caller nothing */
#define SSF_TLSREC_RECV_MAX_RECORDS (4u)

/* NewSessionTicket body minimum; the ticket is never used, as there is no resumption */
#define SSF_TLSREC_NST_MIN_BODY (14u)
/* ...and maximum (RFC 8446 4.6.1): lifetime, age_add, nonce, ticket, extensions */
#define SSF_TLSREC_NST_MAX_BODY (4ul + 4ul + (1ul + 255ul) + (2ul + 65535ul) + (2ul + 65534ul))
/* The maximum must not wrap where int is 16 bits */
typedef char _SSFTLSRecNSTMaxBody_t[(SSF_TLSREC_NST_MAX_BODY == 131337ul) ? 1 : -1];
#define SSF_TLSREC_NO_KEY_UPDATE (0xFFu)

/* Full-size records AES-CCM may protect under one key, 2^23 (RFC 9147 4.5.3) */
#define SSF_TLSREC_CCM_KEY_RECORDS (8388608ul)

/* Secret scrubbing; unit-test builds report each wipe to _ssftlsrecScrubTestHook */
#if SSF_TLSREC_TEST_HOOKS == 1
void (*_ssftlsrecScrubTestHook)(void *ctx, const char *whatStr, const void *buf,
                                size_t bufLen) = NULL;
void *_ssftlsrecScrubTestHookCtx = NULL;
#endif
#define _SSF_TLSREC_SCRUB(buf) SSFTLSRecScrub(#buf, (buf), sizeof(buf))

/* What the shared certificate code verifies: each algorithm as the build has it */
#define _SSF_TLSREC_P256 (SSF_EC_CONFIG_ENABLE_P256 == 1)
#define _SSF_TLSREC_P384 (SSF_EC_CONFIG_ENABLE_P384 == 1)
#define _SSF_TLSREC_PSS ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1))
#define _SSF_TLSREC_MLDSA44 (SSF_MLDSA_CONFIG_ENABLE_44 == 1)
#define _SSF_TLSREC_MLDSA65 (SSF_MLDSA_CONFIG_ENABLE_65 == 1)
#define _SSF_TLSREC_MLDSA87 (SSF_MLDSA_CONFIG_ENABLE_87 == 1)
#define _SSF_TLSREC_MLDSA (_SSF_TLSREC_MLDSA44 || _SSF_TLSREC_MLDSA65 || _SSF_TLSREC_MLDSA87)

/* The HelloRetryRequest random: SHA-256 of "HelloRetryRequest" (RFC 8446 4.1.3) */
const uint8_t SSFTLSRecHrrRandom[32] = {
    0xCFu, 0x21u, 0xADu, 0x74u, 0xE5u, 0x9Au, 0x61u, 0x11u,
    0xBEu, 0x1Du, 0x8Cu, 0x02u, 0x1Eu, 0x65u, 0xB8u, 0x91u,
    0xC2u, 0xA2u, 0x11u, 0x16u, 0x7Au, 0xBBu, 0x8Cu, 0x5Eu,
    0x07u, 0x9Eu, 0x09u, 0xE2u, 0xC8u, 0xA8u, 0x33u, 0x9Cu
};

/* --------------------------------------------------------------------------------------------- */
/* Internal: the big-endian 16-bit value at buf                                                  */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFTLSRecGet16(const uint8_t *buf)
{
    return (uint16_t)((((uint16_t)buf[0]) << 8) | ((uint16_t)buf[1]));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: the big-endian 24-bit value at buf                                                  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFTLSRecGet24(const uint8_t *buf)
{
    return (((uint32_t)buf[0]) << 16) | (((uint32_t)buf[1]) << 8) | ((uint32_t)buf[2]);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: the application traffic secret this side sends with                                 */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_SSFTLSRecSendSecret(SSFTLSRec_t *r)
{
    SSF_REQUIRE(r != NULL);

    return (r->role == SSF_TLSREC_ROLE_CLIENT) ? r->clientAppTrafficSecret :
                                                 r->serverAppTrafficSecret;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: the application traffic secret the peer sends with                                  */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_SSFTLSRecRecvSecret(SSFTLSRec_t *r)
{
    SSF_REQUIRE(r != NULL);

    return (r->role == SSF_TLSREC_ROLE_CLIENT) ? r->serverAppTrafficSecret :
                                                 r->clientAppTrafficSecret;
}

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
/* --------------------------------------------------------------------------------------------- */
/* Internal: this side's name for traces                                                         */
/* --------------------------------------------------------------------------------------------- */
static const char *_SSFTLSRecSelfStr(const SSFTLSRec_t *r)
{
    SSF_REQUIRE(r != NULL);

    return (r->role == SSF_TLSREC_ROLE_CLIENT) ? "client" : "server";
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: the peer's name for traces                                                          */
/* --------------------------------------------------------------------------------------------- */
static const char *_SSFTLSRecPeerStr(const SSFTLSRec_t *r)
{
    SSF_REQUIRE(r != NULL);

    return (r->role == SSF_TLSREC_ROLE_CLIENT) ? "server" : "client";
}
#endif /* SSF_TLS_CONFIG_ENABLE_TRACE == 1 */

/* --------------------------------------------------------------------------------------------- */
/* Zeroes bufLen bytes at buf; buf may be NULL only when bufLen is 0.                            */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecScrubBuf(void *buf, size_t bufLen)
{
    SSF_REQUIRE((buf != NULL) || (bufLen == 0u));

    /* Is there anything to zero? */
    if (bufLen > 0u) SSFCryptSecureZero(buf, bufLen);
}

#if SSF_TLSREC_TEST_HOOKS == 1
/* --------------------------------------------------------------------------------------------- */
/* Zeroes bufLen bytes at buf and reports the wipe as whatStr to the unit-test hook.             */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecScrub(const char *whatStr, void *buf, size_t bufLen)
{
    SSF_REQUIRE(whatStr != NULL);
    SSF_REQUIRE((buf != NULL) || (bufLen == 0u));

    SSFTLSRecScrubBuf(buf, bufLen);
    /* Is a test hook set? */
    if (_ssftlsrecScrubTestHook != NULL)
    { _ssftlsrecScrubTestHook(_ssftlsrecScrubTestHookCtx, whatStr, buf, bufLen); }
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Records desc as the fatal alert for the first failure; SSFTLSRecFail() sends it (RFC 8446 6). */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecSetAlert(SSFTLSRec_t *r, uint8_t desc)
{
    SSF_REQUIRE(r != NULL);

    if (r->pendingAlert == 0u) r->pendingAlert = desc;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: records the inner transport's CLOSED, and whether it cut a received record off      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSRecPeerClosed(SSFTLSRec_t *r)
{
    SSF_REQUIRE(r != NULL);

    r->peerClosed = true;
    /* A record header begun, kept through the body, means a record was cut off */
    r->peerClosedMidRecord = (r->io.hdrPos != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: one send() on the inner transport; SUCCESS only once all of len has moved           */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecInnerSendOnce(SSFTLSRec_t *r, const uint8_t *data, size_t len,
                                                size_t *sentOut)
{
    size_t sent = 0;
    SSFNetIOResult_t ior;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->inner != NULL);
    SSF_REQUIRE((data != NULL) || (len == 0u));
    SSF_REQUIRE(sentOut != NULL);

    *sentOut = 0;
    if (len == 0) return SSF_TLS_IO_SUCCESS;
    ior = r->inner->send(r->inner, data, len, &sent);
    /* Did the inner transport accept bytes? */
    if (ior == SSF_NET_IO_SUCCESS)
    {
        /* Yes, report how many */
        *sentOut = sent;
        return (sent == len) ? SSF_TLS_IO_SUCCESS : SSF_TLS_IO_WANT_WRITE;
    }
    /* Is the inner transport not ready? */
    if ((ior == SSF_NET_IO_WANT_WRITE) || (ior == SSF_NET_IO_WANT_READ))
    { return SSF_TLS_IO_WANT_WRITE; }
    if (ior == SSF_NET_IO_CLOSED) _SSFTLSRecPeerClosed(r);
    r->ioFailed = true;
    return SSF_TLS_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: one recv() on the inner transport; SUCCESS only once all of dataSize has arrived    */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecInnerRecvOnce(SSFTLSRec_t *r, uint8_t *dataOut,
                                                size_t dataSize, size_t *recvdOut)
{
    size_t got = 0;
    SSFNetIOResult_t ior;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->inner != NULL);
    SSF_REQUIRE((dataOut != NULL) || (dataSize == 0u));
    SSF_REQUIRE(recvdOut != NULL);

    *recvdOut = 0;
    if (dataSize == 0) return SSF_TLS_IO_SUCCESS;
    ior = r->inner->recv(r->inner, dataOut, dataSize, &got);
    /* Did the inner transport deliver bytes? */
    if (ior == SSF_NET_IO_SUCCESS)
    {
        /* Yes, report how many */
        *recvdOut = got;
        return (got == dataSize) ? SSF_TLS_IO_SUCCESS : SSF_TLS_IO_WANT_READ;
    }
    /* Is the inner transport not ready? */
    if ((ior == SSF_NET_IO_WANT_READ) || (ior == SSF_NET_IO_WANT_WRITE))
    { return SSF_TLS_IO_WANT_READ; }
    /* Did the peer close? */
    if (ior == SSF_NET_IO_CLOSED)
    {
        /* Yes */
        _SSFTLSRecPeerClosed(r);
    }
    r->ioFailed = true;
    return SSF_TLS_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Continues writing the pending record; WANT_WRITE while some of it remains                     */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecSendPending(SSFTLSRec_t *r)
{
    SSFTLSRecIO_t *io;

    SSF_REQUIRE(r != NULL);
    io = &r->io;

    while (io->sendPending && (io->sendPos < io->sendTotal))
    {
        size_t sent = 0;
        SSFTLSIOResult_t ior = _SSFTLSRecInnerSendOnce(r, &io->sendBuf[io->sendPos],
                                                   io->sendTotal - io->sendPos, &sent);
        io->sendPos += sent;
        if (ior == SSF_TLS_IO_ERROR) { io->sendPending = false; return SSF_TLS_IO_ERROR; }
        if (io->sendPos < io->sendTotal) return SSF_TLS_IO_WANT_WRITE;
    }
    io->sendPending = false;
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Installs traffic keys in a record state, de-initializing any keys it already holds.           */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecSetKeys(SSFTLSRec_t *r, SSFTLSRecordState_t *stateInOut,
                      bool *initedInOut, const uint8_t *key, const uint8_t *iv)
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(stateInOut != NULL);
    SSF_REQUIRE(initedInOut != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(iv != NULL);

    if (*initedInOut) SSFTLSRecordStateDeInit(stateInOut);
    SSFTLSRecordStateInit(stateInOut, r->cipherSuite, key, r->keyLen, iv, SSF_TLS_IV_SIZE);
    *initedInOut = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sends a plaintext record, resuming a partly written one                                       */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecSendPlainOnce(SSFTLSRec_t *r, uint8_t ct,
                                        const uint8_t *data, size_t len)
{
    SSFTLSRecIO_t *io;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE((data != NULL) || (len == 0u));
    io = &r->io;

    /* Is this the first call for this record? */
    if (!io->sendPending)
    {
        /* Yes, frame the header and data in the send buffer */
        if (((size_t)5u + len) > io->sendBufSize) return SSF_TLS_IO_ERROR;
        io->sendBuf[0] = ct;
        /* 0x0303, but 0x0301 for the first ClientHello, for older servers (RFC 9846 5.1) */
        io->sendBuf[1] = 0x03u;
        io->sendBuf[2] = ((ct == SSF_TLS_CT_HANDSHAKE) && (r->role == SSF_TLSREC_ROLE_CLIENT) &&
                          (!r->helloSent)) ? 0x01u : 0x03u;
        io->sendBuf[3] = (uint8_t)((len >> 8) & 0xFFu);
        io->sendBuf[4] = (uint8_t)(len & 0xFFu);
        if (len > 0) memcpy(&io->sendBuf[5], data, len);
        io->sendTotal = 5u + len;
        io->sendPos = 0;
        io->sendPending = true;
    }

    return SSFTLSRecSendPending(r);
}

/* --------------------------------------------------------------------------------------------- */
/* Sends an encrypted record, resuming a partly written one                                      */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecSendEncOnce(SSFTLSRec_t *r, uint8_t ct,
                                      const uint8_t *data, size_t len)
{
    SSFTLSRecIO_t *io;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(data != NULL);
    io = &r->io;

    /* Is this the first call for this record? */
    if (!io->sendPending)
    {
        /* Yes, encrypt it once into the send buffer */
        size_t recordLen;

        if (!SSFTLSRecordEncrypt(&r->sendState, ct, data, len,
                                 io->sendBuf, io->sendBufSize, &recordLen))
            return SSF_TLS_IO_ERROR;
        io->sendTotal = recordLen;
        io->sendPos = 0;
        io->sendPending = true;
    }

    return SSFTLSRecSendPending(r);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: skips a client's 0-RTT record; ERROR with alert past the bound (RFC 8446 4.2.10)    */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecSkipEarly(SSFTLSRec_t *r, uint16_t fragLen, uint8_t alert,
                                            uint8_t *contentTypeOut, size_t *ptLenOut)
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(contentTypeOut != NULL);
    SSF_REQUIRE(ptLenOut != NULL);

    /* Would it pass the bound? */
    if ((uint32_t)fragLen > r->earlySkip)
    {
        /* Yes */
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "Early data past the skip bound");
        r->earlySkip = 0;
        SSFTLSRecSetAlert(r, alert);
        return SSF_TLS_IO_ERROR;
    }
    /* No, the caller drops it as it does a change_cipher_spec */
    r->earlySkip -= (uint32_t)fragLen;
    SSF_TLS_TRACE_REC_DEBUG(&r->trace, "Early data record skipped (%u bytes)", fragLen);
    *contentTypeOut = SSF_TLS_CT_CHANGE_CIPHER;
    *ptLenOut = 0;
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: clears the receive state for the next record's header                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSRecRecvReset(SSFTLSRecIO_t *io)
{
    SSF_REQUIRE(io != NULL);

    io->hdrPos = 0;
    io->hdrComplete = false;
    io->fragPos = 0;
    io->fragLen = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if a record of known type ct may come at this point (RFC 8446 5, 5.2)          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSRecIsTypeExpected(const SSFTLSRec_t *r, uint8_t ct, uint16_t fragLen)
{
    SSF_REQUIRE(r != NULL);

    /* Is it change_cipher_spec? */
    if (ct == SSF_TLS_CT_CHANGE_CIPHER)
    {
        /* Yes, one byte during the handshake; a server takes it only after ClientHello1 */
        return (!r->connected) && (fragLen == 1u) &&
               ((r->role != SSF_TLSREC_ROLE_SERVER) || r->peerHelloSeen);
    }
    /* No, are records protected? */
    if (r->recvEncrypted)
    {
        /* Yes, only application_data comes as the outer type */
        return (ct == SSF_TLS_CT_APPLICATION);
    }
    /* No, before keys application_data is a client's 0-RTT record while one may come */
    return (ct != SSF_TLS_CT_APPLICATION) || (r->earlySkip != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if it is a 0-RTT record before keys, or one too large to hold (4.2.10)         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSRecIsEarlyToSkip(const SSFTLSRec_t *r, uint8_t ct, uint16_t fragLen,
                                    size_t ptSize)
{
    SSF_REQUIRE(r != NULL);

    /* Is it application_data while 0-RTT records may come, within the RFC's 0-RTT size? */
    if ((ct != SSF_TLS_CT_APPLICATION) || (r->earlySkip == 0u) ||
        (fragLen > SSF_TLSREC_RFC_MAX_EARLY))
    {
        /* No */
        return false;
    }
    /* Yes, it is skipped if it comes before keys, or cannot be held */
    return (!r->recvEncrypted) ||
           (fragLen > (r->maxRecvRecord + 1u + SSF_TLS_AEAD_TAG_SIZE)) ||
           ((fragLen > SSF_TLS_AEAD_TAG_SIZE) &&
            (((size_t)fragLen - SSF_TLS_AEAD_TAG_SIZE) > ptSize));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: the alert for a record too large for this build or the ptSize bytes offered, else 0 */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFTLSRecFragAlert(SSFTLSRec_t *r, uint8_t ct, uint16_t fragLen, size_t ptSize)
{
    uint8_t alert = 0;

    SSF_REQUIRE(r != NULL);

    /* Is the fragment larger than this build's receive record? */
    if (fragLen > (r->maxRecvRecord + 1u + SSF_TLS_AEAD_TAG_SIZE))
    {
        /* Yes */
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: fragment too large (%u)", fragLen);
        /* Is it also over the RFC or advertised limit? */
        if ((fragLen > SSF_TLSREC_RFC_MAX_CIPHERTEXT) ||
            ((ct != SSF_TLS_CT_APPLICATION) ? (fragLen > 16384u) : (r->peerRecordLimit != 0u)))
        {
            return SSF_TLS_ALERT_RECORD_OVERFLOW;
        }
        return SSF_TLS_ALERT_INTERNAL_ERROR;
    }
    /* No, is the record protected? */
    if (r->recvEncrypted)
    {
        /* Yes, does its plaintext not fit? The tag goes in the room behind */
        if (((size_t)fragLen > SSF_TLS_AEAD_TAG_SIZE) &&
            (((size_t)fragLen - SSF_TLS_AEAD_TAG_SIZE) > ptSize))
        { alert = SSF_TLS_ALERT_INTERNAL_ERROR; }
    }
    else if (fragLen > 16384u)
    {
        /* No, and a plaintext record over 2^14 is the peer's error */
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: plaintext record of %u bytes", fragLen);
        alert = SSF_TLS_ALERT_RECORD_OVERFLOW;
    }
    else if ((size_t)fragLen > ptSize) { alert = SSF_TLS_ALERT_INTERNAL_ERROR; }
    else { /* Fits */ }
    /* Is the record over this build's limit? */
    if (alert == SSF_TLS_ALERT_INTERNAL_ERROR)
    {
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: %u bytes do not fit (%zu free)", fragLen,
                                ptSize);
    }
    return alert;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: judges a record header before its fragment; SUCCESS, or ERROR with the alert set    */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecJudgeHeader(SSFTLSRec_t *r, size_t ptSize,
                                              uint8_t *contentTypeOut, size_t *ptLenOut)
{
    SSFTLSRecIO_t *io;
    uint8_t ct;
    uint16_t fragLen;
    uint8_t alert;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(contentTypeOut != NULL);
    SSF_REQUIRE(ptLenOut != NULL);
    io = &r->io;
    ct = io->hdr[0];
    fragLen = io->fragLen;

    /* Is the content type unknown (RFC 8446 5)? */
    if ((ct < SSF_TLS_CT_CHANGE_CIPHER) || (ct > SSF_TLS_CT_APPLICATION))
    {
        /* Yes */
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: unknown record type %u", ct);
        SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return SSF_TLS_IO_ERROR;
    }
    /* No, is the content type wrong for this point of the connection (RFC 8446 5, 5.2)? */
    if (!_SSFTLSRecIsTypeExpected(r, ct, fragLen))
    {
        /* Yes */
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: record type %u unexpected here", ct);
        SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return SSF_TLS_IO_ERROR;
    }
    /* No, is it a client's 0-RTT record to skip unbuffered? */
    if (_SSFTLSRecIsEarlyToSkip(r, ct, fragLen, ptSize))
    {
        /* Yes, charged to the skip bound now */
        SSFTLSIOResult_t sr = _SSFTLSRecSkipEarly(r, fragLen,
                                                  r->recvEncrypted ?
                                                  SSF_TLS_ALERT_BAD_RECORD_MAC :
                                                  SSF_TLS_ALERT_UNEXPECTED_MSG,
                                                  contentTypeOut, ptLenOut);
        if (sr == SSF_TLS_IO_SUCCESS) io->isDiscard = true;
        return sr;
    }
    /* No, does the fragment fit? */
    alert = _SSFTLSRecFragAlert(r, ct, fragLen, ptSize);
    if (alert != 0u)
    {
        /* No */
        SSFTLSRecSetAlert(r, alert);
        return SSF_TLS_IO_ERROR;
    }
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads and drops a skipped 0-RTT record, reported as change_cipher_spec; resumable   */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecRecvDiscard(SSFTLSRec_t *r, uint8_t *ptOut, size_t ptSize,
                                              uint8_t *contentTypeOut, size_t *ptLenOut)
{
    SSFTLSRecIO_t *io;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(ptOut != NULL);
    SSF_REQUIRE(contentTypeOut != NULL);
    SSF_REQUIRE(ptLenOut != NULL);
    io = &r->io;
    SSF_REQUIRE(io->isDiscard);

    for (;;)
    {
        uint8_t sink[32];
        uint8_t *dst = (ptSize > 0u) ? ptOut : sink;
        size_t room = (ptSize > 0u) ? ptSize : sizeof(sink);
        size_t want = SSF_MIN(room, (size_t)(io->fragLen - io->fragPos));
        size_t recvd = 0;
        SSFTLSIOResult_t ior;

        /* Is the whole record read? */
        if (io->fragPos >= io->fragLen)
        {
            /* Yes, the caller drops it as a change_cipher_spec (set when it was charged) */
            _SSFTLSRecRecvReset(io);
            io->isDiscard = false;
            *contentTypeOut = SSF_TLS_CT_CHANGE_CIPHER;
            *ptLenOut = 0;
            return SSF_TLS_IO_SUCCESS;
        }
        ior = _SSFTLSRecInnerRecvOnce(r, dst, want, &recvd);
        io->fragPos += recvd;
        /* Did the read fail? */
        if (ior == SSF_TLS_IO_ERROR)
        {
            /* Yes */
            SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: fragment read failed");
            _SSFTLSRecRecvReset(io);
            io->isDiscard = false;
            return SSF_TLS_IO_ERROR;
        }
        if (recvd == 0u) return SSF_TLS_IO_WANT_READ;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: decrypts the protected record at ptOut in place, or skips it as 0-RTT (4.2.10)      */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecDeprotect(SSFTLSRec_t *r, uint8_t *ptOut, size_t ptSize,
                                            uint16_t fragLen, size_t *ptLenOut,
                                            uint8_t *contentTypeOut)
{
    bool ok;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(ptOut != NULL);
    SSF_REQUIRE(ptLenOut != NULL);
    SSF_REQUIRE(contentTypeOut != NULL);

    ok = SSFTLSRecordDecrypt(&r->recvState, r->io.hdr, ptOut, (size_t)fragLen, ptOut, ptSize,
                             ptLenOut, contentTypeOut);
    /* Did it fail while a client's 0-RTT records may still come (4.2.10)? */
    if ((!ok) && (r->earlySkip > 0u))
    {
        /* Yes, it is one of them: skipped within the bound, the key unchanged */
        return _SSFTLSRecSkipEarly(r, fragLen, SSF_TLS_ALERT_BAD_RECORD_MAC, contentTypeOut,
                                   ptLenOut);
    }
    /* No, the first record that deprotects ends the skipping */
    r->earlySkip = 0;
    /* Did decryption fail? */
    if (!ok)
    {
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecordDecrypt failed (fragLen=%u seq=%llu)",
                                fragLen, (unsigned long long)r->recvState.seqNum);
        SSFTLSRecSetAlert(r, SSF_TLS_ALERT_BAD_RECORD_MAC); return SSF_TLS_IO_ERROR;
    }
    /* Is the inner type change_cipher_spec or unknown (RFC 8446 5)? */
    if ((*contentTypeOut != SSF_TLS_CT_HANDSHAKE) &&
        (*contentTypeOut != SSF_TLS_CT_ALERT) &&
        (*contentTypeOut != SSF_TLS_CT_APPLICATION))
    {
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: unexpected inner type %u",
                                *contentTypeOut);
        SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG); return SSF_TLS_IO_ERROR;
    }
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: takes an alert record, one two-byte alert (RFC 8446 6); one that ends the           */
/* connection, all but user_canceled, sets peerClosed or peerAlerted.                            */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecOnAlertRecord(SSFTLSRec_t *r, const uint8_t *pt, size_t ptLen)
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(pt != NULL);

    /* Is it other than one two-byte alert? */
    if (ptLen != 2u)
    {
        /* Yes */
        SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: alert length %zu", ptLen);
        SSFTLSRecSetAlert(r, SSF_TLS_ALERT_DECODE_ERROR); return SSF_TLS_IO_ERROR;
    }
    SSF_TLS_TRACE_ALERT(&r->trace, "RecvRecord: ALERT level=%u desc=%u", pt[0], pt[1]);
    /* Did the server require a client certificate? */
    if ((r->role == SSF_TLSREC_ROLE_CLIENT) && (pt[1] == SSF_TLS_ALERT_CERTIFICATE_REQUIRED))
    {
        /* Yes, say so */
        SSF_TLS_TRACE_HS_ERROR(&r->trace, "Server requires a client certificate "
                               "(certificate_required); none is configured");
    }
    /* Did the server require an ALPN protocol not offered? */
    if ((r->role == SSF_TLSREC_ROLE_CLIENT) &&
        (pt[1] == SSF_TLS_ALERT_NO_APPLICATION_PROTOCOL))
    {
        /* Yes, say so */
        SSF_TLS_TRACE_HS_ERROR(&r->trace, "Server requires an ALPN protocol the client "
                               "did not offer (no_application_protocol)");
    }
    /* Is it close_notify (RFC 8446 6.1, 6.2) under the handshake or traffic keys? */
    if ((pt[1] == SSF_TLS_ALERT_CLOSE_NOTIFY) && (r->recvEncrypted))
    {
        /* Yes, it is answered with close_notify */
        r->peerCloseNotify = true;
        r->peerClosed = true;
    }
    /* No, is it a plaintext close_notify, before the server could sign anything? */
    else if (pt[1] == SSF_TLS_ALERT_CLOSE_NOTIFY)
    {
        /* Yes, the handshake failed; not an orderly close, so not answered */
        r->peerAlerted = true;
        r->peerClosed = true;
    }
    /* No, is it other than user_canceled, after which reading goes on until close_notify (6.1)? */
    else if (pt[1] != SSF_TLS_ALERT_USER_CANCELED)
    {
        /* Yes, any other alert ends the connection without a reply */
        r->peerAlerted = true;
    }
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: receives one record to ptOut, decrypting a protected one in place; resumable        */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecRecvOnce(SSFTLSRec_t *r, uint8_t *ptOut, size_t ptSize,
                                           size_t *ptLenOut, uint8_t *contentTypeOut)
{
    SSFTLSRecIO_t *io;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(ptOut != NULL);
    SSF_REQUIRE(ptLenOut != NULL);
    SSF_REQUIRE(contentTypeOut != NULL);
    io = &r->io;

    /* Read the 5-byte header, resumable */
    while (!io->hdrComplete)
    {
        size_t recvd = 0;
        SSFTLSIOResult_t ior = _SSFTLSRecInnerRecvOnce(r, &io->hdr[io->hdrPos],
                                                   ((size_t)SSF_TLS_RECORD_HEADER_SIZE) -
                                                   io->hdrPos, &recvd);
        io->hdrPos += recvd;
        /* Did the header read fail? */
        if (ior == SSF_TLS_IO_ERROR)
        {
            /* Yes, reset the receive state */
            SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: header read failed");
            _SSFTLSRecRecvReset(io);
            return SSF_TLS_IO_ERROR;
        }
        /* Is the header complete? */
        if (io->hdrPos >= SSF_TLS_RECORD_HEADER_SIZE)
        {
            /* Yes, judge it before reading the fragment */
            SSFTLSIOResult_t jr;

            io->hdrComplete = true;
            io->fragLen = _SSFTLSRecGet16(&io->hdr[3]);
            io->fragPos = 0;
            SSF_TLS_TRACE_REC_DEBUG(&r->trace,
                                    "RecvRecord: ct=%u ver=0x%04x fragLen=%u",
                                    io->hdr[0], _SSFTLSRecGet16(&io->hdr[1]), io->fragLen);
            jr = _SSFTLSRecJudgeHeader(r, ptSize, contentTypeOut, ptLenOut);
            /* Is the record refused, or a skipped 0-RTT record that failed its bound? */
            if (jr != SSF_TLS_IO_SUCCESS)
            {
                /* Yes, reset the receive state */
                _SSFTLSRecRecvReset(io);
                return jr;
            }
            io->fragDst = ptOut;
            break;
        }
        /* No, resume the partial header next call */
        return SSF_TLS_IO_WANT_READ;
    }

    /* Read the fragment straight to ptOut, resumable; ptOut must not move mid-fragment */
    SSF_ASSERT(ptOut == io->fragDst);
    /* Is it a skipped 0-RTT record? */
    if (io->isDiscard)
    {
        /* Yes, read and dropped */
        return _SSFTLSRecRecvDiscard(r, ptOut, ptSize, contentTypeOut, ptLenOut);
    }
    while (io->fragPos < io->fragLen)
    {
        size_t recvd = 0;
        SSFTLSIOResult_t ior = _SSFTLSRecInnerRecvOnce(r, &ptOut[io->fragPos],
                                                   io->fragLen - io->fragPos, &recvd);
        io->fragPos += recvd;
        /* Did the fragment read fail? */
        if (ior == SSF_TLS_IO_ERROR)
        {
            SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: fragment read failed");
            _SSFTLSRecRecvReset(io);
            return SSF_TLS_IO_ERROR;
        }
        if (io->fragPos >= io->fragLen) break;
        return SSF_TLS_IO_WANT_READ;
    }

    /* Record complete; the header stays in io->hdr as the AEAD additional data */
    {
        uint8_t hdrCt = io->hdr[0];
        uint16_t fragLen = io->fragLen;

        io->hdrPos = 0; io->hdrComplete = false; io->fragPos = 0;

        /* Is it a plaintext change_cipher_spec (RFC 8446 5)? */
        if (hdrCt == SSF_TLS_CT_CHANGE_CIPHER)
        {
            /* Yes, only the single byte 0x01 is allowed; the caller drops it */
            if (ptOut[0] != 0x01u)
            {
                SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: unexpected change_cipher_spec");
                SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG); return SSF_TLS_IO_ERROR;
            }
            *contentTypeOut = SSF_TLS_CT_CHANGE_CIPHER;
            *ptLenOut = 0;
            return SSF_TLS_IO_SUCCESS;
        }

        /* Is the record protected? */
        if (r->recvEncrypted)
        {
            /* Yes, decrypt it in place; a skipped 0-RTT record comes back as change_cipher_spec */
            SSFTLSIOResult_t dr = _SSFTLSRecDeprotect(r, ptOut, ptSize, fragLen, ptLenOut,
                                                      contentTypeOut);
            if (dr != SSF_TLS_IO_SUCCESS) return dr;
        }
        else
        {
            /* No, the plaintext is already at ptOut */
            *contentTypeOut = hdrCt;
            *ptLenOut = fragLen;
        }

        /* Is it an empty handshake or alert record (RFC 9846 5.1; 5.4 if protected)? */
        if (((*contentTypeOut == SSF_TLS_CT_HANDSHAKE) || (*contentTypeOut == SSF_TLS_CT_ALERT)) &&
            (*ptLenOut == 0u))
        {
            SSF_TLS_TRACE_REC_ERROR(&r->trace, "RecvRecord: empty record of type %u",
                                    *contentTypeOut);
            SSFTLSRecSetAlert(r, r->recvEncrypted ? SSF_TLS_ALERT_UNEXPECTED_MSG :
                                                    SSF_TLS_ALERT_DECODE_ERROR);
            return SSF_TLS_IO_ERROR;
        }
        /* Is it an alert? */
        if (*contentTypeOut == SSF_TLS_CT_ALERT)
        {
            /* Yes */
            return _SSFTLSRecOnAlertRecord(r, ptOut, *ptLenOut);
        }
        return SSF_TLS_IO_SUCCESS;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Receives one handshake message, reassembled in place in buf; resumable                        */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecRecvHandshakeOnce(SSFTLSRec_t *r, const uint8_t **msgOut,
                                            size_t *bodyLenOut, uint8_t *hsTypeOut,
                                            bool addToTranscript)
{
    uint32_t ccsDropped = 0;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(msgOut != NULL);
    SSF_REQUIRE(bodyLenOut != NULL);
    SSF_REQUIRE(hsTypeOut != NULL);

    for (;;)
    {
        size_t avail = r->bufLen - r->bufPos;
        uint8_t ct = 0;
        size_t ptLen = 0;
        SSFTLSIOResult_t ior;

        /* Is a message header buffered? */
        if (avail >= 4u)
        {
            /* Yes, a protected record's inner content type leaves one byte less for a message */
            uint32_t msgLen24 = _SSFTLSRecGet24(&r->buf[r->bufPos + 1u]);
            size_t msgLen;
            size_t msgMax = (r->maxHandshakeMsg != 0u) ? r->maxHandshakeMsg :
                            (r->bufRoom - (r->recvEncrypted ? 1u : 0u));

            /* Is it over this build's buffer? Compared before narrowing to a 16-bit size_t */
            if ((4u + msgLen24) > (uint32_t)msgMax)
            {
                SSF_TLS_TRACE_HS_ERROR(&r->trace, "Handshake message of %lu bytes exceeds the "
                                       "%lu-byte buffer", (unsigned long)(4u + msgLen24),
                                       (unsigned long)msgMax);
                SSFTLSRecSetAlert(r, SSF_TLS_ALERT_INTERNAL_ERROR);
                return SSF_TLS_IO_ERROR;
            }
            msgLen = (size_t)msgLen24;
            /* Is the whole message buffered? */
            if (avail >= (4u + msgLen))
            {
                /* Yes, return it in place */
                *hsTypeOut = r->buf[r->bufPos];
                *msgOut = &r->buf[r->bufPos];
                *bodyLenOut = msgLen;
                if (addToTranscript) SSFTLSTranscriptUpdate(&r->transcript, *msgOut, 4u + msgLen);
                r->bufPos += 4u + msgLen;
                return SSF_TLS_IO_SUCCESS;
            }
        }

        /* No, move the unread bytes to the front, then append the next record's plaintext */
        if (r->bufPos > 0u)
        {
            if (avail > 0u) memmove(r->buf, &r->buf[r->bufPos], avail);
            r->bufPos = 0;
            r->bufLen = avail;
        }
        ior = _SSFTLSRecRecvOnce(r, &r->buf[r->bufLen], r->bufRoom - r->bufLen,
                                   &ptLen, &ct);
        if (ior != SSF_TLS_IO_SUCCESS) return ior;

        /* Is it a compatibility CCS or an alert that does not end the connection, never allowed */
        /* inside a fragmented message (RFC 8446 5.1)?                                           */
        if ((ct == SSF_TLS_CT_CHANGE_CIPHER) ||
            ((ct == SSF_TLS_CT_ALERT) && (!r->peerClosed) && (!r->peerAlerted)))
        {
            /* Yes, is it between messages? */
            if (avail == 0u)
            {
                /* Yes, it is dropped (RFC 9846 5, 6.1); a run of them returns now and then */
                ccsDropped++;
                if (ccsDropped >= SSF_TLSREC_RECV_MAX_RECORDS) return SSF_TLS_IO_WANT_READ;
                continue;
            }
            /* No */
            SSF_TLS_TRACE_HS_ERROR(&r->trace, "Record interleaved in a fragmented handshake "
                                   "message");
            SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG);
            return SSF_TLS_IO_ERROR;
        }
        /* Is it other than a handshake record? */
        if (ct != SSF_TLS_CT_HANDSHAKE)
        {
            /* Yes, an alert ends the handshake; anything else is unexpected */
            if (ct != SSF_TLS_CT_ALERT) SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG);
            return SSF_TLS_IO_ERROR;
        }
        r->bufLen += ptLen;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the last message ended its record, as one ending a key epoch must             */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecHandshakeAtRecordEnd(SSFTLSRec_t *r, const char *whatStr)
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(whatStr != NULL);

    if (r->bufPos == r->bufLen) return true;
    SSF_TLS_TRACE_HS_ERROR(&r->trace, "%s does not end its record (spans a key change)", whatStr);
    SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the largest content sent in one protected record (RFC 8449 4)                         */
/* --------------------------------------------------------------------------------------------- */
size_t SSFTLSRecSendRecordMax(const SSFTLSRec_t *r)
{
    size_t max;

    SSF_REQUIRE(r != NULL);

    max = r->maxSendRecord;
    /* Does the peer's record_size_limit leave less room, minus the content type byte? */
    if ((r->peerRecordLimit != 0u) && ((((size_t)r->peerRecordLimit) - 1u) < max))
    { max = ((size_t)r->peerRecordLimit) - 1u; }
    return max;
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds one record's plaintext to the post-handshake parser; false with the alert               */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecPostHandshakeFeed(SSFTLSRec_t *r, const uint8_t *rec, size_t recLen,
                                uint8_t *alertOut, uint8_t *kuOut)
{
    size_t i = 0;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE((rec != NULL) || (recLen == 0u));
    SSF_REQUIRE(alertOut != NULL);
    SSF_REQUIRE(kuOut != NULL);

    *alertOut = 0;
    *kuOut = SSF_TLSREC_NO_KEY_UPDATE;
    while (i < recLen)
    {
        size_t n;

        /* Is the message header still incomplete? */
        if (r->phHdrLen < sizeof(r->phHdr))
        {
            /* Yes, take its next byte; only KeyUpdate, and from a server NewSessionTicket */
            r->phHdr[r->phHdrLen++] = rec[i++];
            if (r->phHdrLen < sizeof(r->phHdr)) continue;
            r->phType = r->phHdr[0];
            r->phRemain = (((uint32_t)r->phHdr[1]) << 16) | (((uint32_t)r->phHdr[2]) << 8) |
                          ((uint32_t)r->phHdr[3]);
            /* Is it a NewSessionTicket from a server? */
            if ((r->phType == SSF_TLS_HS_NEW_SESSION_TICKET) &&
                (r->role == SSF_TLSREC_ROLE_CLIENT))
            {
                /* Yes, it is skipped; is its length out of bounds? */
                if ((r->phRemain < SSF_TLSREC_NST_MIN_BODY) ||
                    (r->phRemain > SSF_TLSREC_NST_MAX_BODY))
                { *alertOut = SSF_TLS_ALERT_DECODE_ERROR; return false; }
            }
            else if (r->phType == SSF_TLS_HS_KEY_UPDATE)
            {
                /* No, a KeyUpdate has a one-byte body */
                if (r->phRemain != 1u) { *alertOut = SSF_TLS_ALERT_DECODE_ERROR; return false; }
            }
            else { *alertOut = SSF_TLS_ALERT_UNEXPECTED_MSG; return false; }
            continue;
        }

        /* Is it a KeyUpdate, whose one byte is its request and must end the record? */
        if (r->phType == SSF_TLS_HS_KEY_UPDATE)
        {
            if (rec[i] > 1u) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
            if ((i + 1u) != recLen) { *alertOut = SSF_TLS_ALERT_UNEXPECTED_MSG; return false; }
            *kuOut = rec[i];
        }
        n = recLen - i;
        if (n > r->phRemain) n = r->phRemain;
        i += n;
        r->phRemain -= (uint32_t)n;
        if (r->phRemain == 0u) r->phHdrLen = 0;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns false if a part-way handshake message is split by another record type (5.1)           */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecRecordTypeAllowed(const SSFTLSRec_t *r, uint8_t contentType)
{
    SSF_REQUIRE(r != NULL);

    return (contentType == SSF_TLS_CT_HANDSHAKE) || (r->phHdrLen == 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Next secret: HKDF-Expand-Label(secret, "traffic upd", "", Hash.length) (RFC 8446 7.2)         */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecNextTrafficSecret(const SSFTLSRec_t *r, uint8_t *secretInOut)
{
    uint8_t next[SSF_TLS_MAX_HASH_SIZE];

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(secretInOut != NULL);

    SSFTLSHkdfExpandLabel(r->hash, secretInOut, r->hashLen, "traffic upd", NULL, 0, next,
                          r->hashLen);
    memcpy(secretInOut, next, r->hashLen);
    _SSF_TLSREC_SCRUB(next);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: moves secretInOut to its next generation and installs its keys in stateInOut        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSRecUpdateTrafficKeys(SSFTLSRec_t *r, uint8_t *secretInOut,
                                        SSFTLSRecordState_t *stateInOut, bool *initedInOut)
{
    uint8_t key[SSF_TLS_MAX_KEY_SIZE];
    uint8_t iv[SSF_TLS_IV_SIZE];

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(secretInOut != NULL);
    SSF_REQUIRE(stateInOut != NULL);
    SSF_REQUIRE(initedInOut != NULL);

    SSFTLSRecNextTrafficSecret(r, secretInOut);
    SSFTLSDeriveTrafficKeys(r->hash, secretInOut, r->hashLen, key, r->keyLen, iv, SSF_TLS_IV_SIZE);
    SSFTLSRecSetKeys(r, stateInOut, initedInOut, key, iv);
    _SSF_TLSREC_SCRUB(key);
    _SSF_TLSREC_SCRUB(iv);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: sends a KeyUpdate under the current send key, then moves sending to the next key    */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSRecSendKeyUpdate(SSFTLSRec_t *r)
{
    static const uint8_t ku[5] = { SSF_TLS_HS_KEY_UPDATE, 0u, 0u, 1u, 0u };
    SSFTLSIOResult_t ior;

    SSF_REQUIRE(r != NULL);

    /* Once encrypted the record is the old key's last, even while still being written */
    ior = SSFTLSRecSendEncOnce(r, SSF_TLS_CT_HANDSHAKE, ku, sizeof(ku));

    if (ior == SSF_TLS_IO_ERROR) return ior;
    _SSFTLSRecUpdateTrafficKeys(r, _SSFTLSRecSendSecret(r), &r->sendState, &r->sendStateInited);
    SSF_TLS_TRACE_CRYPTO_INFO(&r->trace, "KeyUpdate sent (%s%s); %s key updated",
                              r->keyUpdateOwed ? "requested by the " : "record limit",
                              r->keyUpdateOwed ? _SSFTLSRecPeerStr(r) : "", _SSFTLSRecSelfStr(r));
    r->keyUpdateOwed = false;
    r->sendRecordsOnKey = 0;
    return ior;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes one best-effort attempt to send an alert, protected once send keys exist                */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecSendAlert(SSFTLSRec_t *r, uint8_t level, uint8_t desc)
{
    uint8_t alert[2];

    SSF_REQUIRE(r != NULL);

    /* Is the transport closed or failed? */
    if ((r->innerOpen == false) || r->ioFailed) return;
    /* Is a handshake message part-sent, whose fragments nothing may come between (5.1)? */
    if (r->hsSendMid)
    {
        /* Yes, the connection ends without the alert */
        SSF_TLS_TRACE_ALERT(&r->trace, "Alert level=%u desc=%u not sent: a handshake message is "
                            "part-sent", level, desc);
        return;
    }
    /* Is a partly written record still pending? */
    if (r->io.sendPending)
    {
        /* Yes, finish it */
        if (SSFTLSRecSendPending(r) != SSF_TLS_IO_SUCCESS) return;
        /* Is the handshake still under way? */
        if (!r->connected)
        {
            /* Yes, it may hold our Finished, after which the send key changes: no alert */
            SSF_TLS_TRACE_ALERT(&r->trace, "Alert level=%u desc=%u not sent: it would follow a "
                                "handshake record", level, desc);
            return;
        }
    }
    alert[0] = level;
    alert[1] = desc;
    SSF_TLS_TRACE_ALERT(&r->trace, "Sending alert level=%u desc=%u", level, desc);
    /* Are send keys installed? */
    if (r->sendEncrypted)
    {
        /* Yes, send it protected */
        (void)SSFTLSRecSendEncOnce(r, SSF_TLS_CT_ALERT, alert, sizeof(alert));
    }
    else
    {
        /* No, send it in plaintext */
        (void)SSFTLSRecSendPlainOnce(r, SSF_TLS_CT_ALERT, alert, sizeof(alert));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Wipes the record keys, secrets and buffers, keeping the role's buffers and limits.            */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecWipe(SSFTLSRec_t *r)
{
    uint8_t *sendBuf;
    size_t sendBufSize;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->buf != NULL);
    SSF_REQUIRE(r->io.sendBuf != NULL);

    if (r->sendStateInited) SSFTLSRecordStateDeInit(&r->sendState);
    if (r->recvStateInited) SSFTLSRecordStateDeInit(&r->recvState);
    r->sendStateInited = false;
    r->recvStateInited = false;
    r->sendEncrypted = false;
    r->recvEncrypted = false;
    SSFTLSRecScrub("clientAppTrafficSecret", r->clientAppTrafficSecret,
                   sizeof(r->clientAppTrafficSecret));
    SSFTLSRecScrub("serverAppTrafficSecret", r->serverAppTrafficSecret,
                   sizeof(r->serverAppTrafficSecret));
    SSFTLSRecScrub("exporterMasterSecret", r->exporterMasterSecret,
                   sizeof(r->exporterMasterSecret));
    SSFTLSRecScrub("hsBuf", r->buf, r->bufRoom + SSF_TLS_AEAD_TAG_SIZE);
    sendBuf = r->io.sendBuf;
    sendBufSize = r->io.sendBufSize;
    SSFTLSRecScrub("ioCtx", &r->io, sizeof(r->io));
    SSFTLSRecScrub("sendRecordBuf", sendBuf, sendBufSize);
    r->io.sendBuf = sendBuf;
    r->io.sendBufSize = sendBufSize;
    r->bufLen = 0;
    r->bufPos = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a failed connection: the alert owed, key wipe, inner close; CLOSED if the peer closed.   */
/* --------------------------------------------------------------------------------------------- */
SSFNetIOResult_t SSFTLSRecFail(SSFTLSRec_t *r)
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->inner != NULL);

    /* Has our own close_notify gone out, after which nothing follows (RFC 8446 6.1)? */
    if (r->closeNotifySent) { /* Silent */ }
    else if (r->peerCloseNotify)
    {
        /* No, answer close_notify with close_notify */
        SSFTLSRecSendAlert(r, 1u, SSF_TLS_ALERT_CLOSE_NOTIFY);
    }
    else if (!r->helloSent)
    {
        /* No, and the peer has seen nothing yet: an alert would be the connection's first bytes */
    }
    else if (r->peerAlerted == false)
    {
        /* No, announce the abort with the first failure's fatal alert (RFC 8446 6) */
        SSFTLSRecSendAlert(r, 2u, (r->pendingAlert != 0u) ? r->pendingAlert :
                                                            SSF_TLS_ALERT_INTERNAL_ERROR);
    }
    else { /* Silent after a peer alert */ }
    /* Wipe at once, not at close(): the connection is dead */
    SSFTLSRecWipe(r);
    if (r->innerOpen) r->inner->close(r->inner);
    r->innerOpen = false;
    r->connected = false;
    return (r->peerClosed && (!r->isSendLost)) ? SSF_NET_IO_CLOSED : SSF_NET_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the records r may send on one key before a KeyUpdate (RFC 8446 5.5).        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFTLSRecKeyUpdateAt(const SSFTLSRec_t *r)
{
    SSF_REQUIRE(r != NULL);

    /* Is this AES-CCM, whose limit is lower than the role's (RFC 9147 4.5.3)? */
    if ((r->cipherSuite == SSF_TLS_CS_AES_128_CCM_SHA256) &&
        (r->keyUpdateRecords > SSF_TLSREC_CCM_KEY_RECORDS))
    {
        /* Yes */
        return SSF_TLSREC_CCM_KEY_RECORDS;
    }
    /* No */
    return r->keyUpdateRecords;
}

/* --------------------------------------------------------------------------------------------- */
/* Encrypts up to one record of buf as application data; ERROR means the connection must fail.   */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecAppSend(SSFTLSRec_t *r, const uint8_t *buf, size_t bufLen,
                                  size_t *sentOut)
{
    SSFTLSIOResult_t ior;
    size_t chunk;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen > 0u);
    SSF_REQUIRE(sentOut != NULL);
    SSF_REQUIRE(r->connected);
    SSF_REQUIRE(r->closeNotifySent == false);

    *sentOut = 0;
    ior = SSFTLSRecSendPending(r);
    if (ior != SSF_TLS_IO_SUCCESS) return ior;

    /* Is a KeyUpdate owed, by peer request (4.6.3) or the per-key record limit (5.5)? */
    if (r->keyUpdateOwed || (r->sendRecordsOnKey >= _SSFTLSRecKeyUpdateAt(r)))
    {
        /* Yes, it goes first; the data follows on the next call if its record is pending */
        ior = _SSFTLSRecSendKeyUpdate(r);
        if (ior != SSF_TLS_IO_SUCCESS) return ior;
    }

    chunk = SSFTLSRecSendRecordMax(r);
    if (bufLen < chunk) chunk = bufLen;
    ior = SSFTLSRecSendEncOnce(r, SSF_TLS_CT_APPLICATION, buf, chunk);
    if (ior == SSF_TLS_IO_ERROR) return ior;
    r->sendRecordsOnKey++;
    /* Encrypted; any unsent tail stays pending */
    *sentOut = chunk;
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Delivers buffered or newly received application data; ERROR means the connection must fail.   */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecAppRecv(SSFTLSRec_t *r, uint8_t *bufOut, size_t bufSize,
                                  size_t *gotOut)
{
    uint32_t i;
    SSFTLSIOResult_t sp;
    SSFTLSIOResult_t idle;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize > 0u);
    SSF_REQUIRE(gotOut != NULL);
    SSF_REQUIRE(r->connected);

    *gotOut = 0;
    /* Keep a partly written record moving even when the caller is only reading */
    sp = SSFTLSRecSendPending(r);
    if (sp == SSF_TLS_IO_ERROR) return SSF_TLS_IO_ERROR;
    /* With nothing to read, a tail still unwritten is what to wait for */
    idle = (sp == SSF_TLS_IO_WANT_WRITE) ? SSF_TLS_IO_WANT_WRITE : SSF_TLS_IO_WANT_READ;

    for (i = 0; (r->bufPos >= r->bufLen) && (i < SSF_TLSREC_RECV_MAX_RECORDS); i++)
    {
        uint8_t ct = 0;
        size_t ptLen = 0;
        SSFTLSIOResult_t ior = _SSFTLSRecRecvOnce(r, r->buf, r->bufRoom, &ptLen, &ct);

        if (ior == SSF_TLS_IO_WANT_READ) return idle;
        if (ior != SSF_TLS_IO_SUCCESS) return ior;

        /* Is it application data? */
        if (ct == SSF_TLS_CT_APPLICATION)
        {
            /* Yes, it must not split a post-handshake message */
            if (!SSFTLSRecRecordTypeAllowed(r, ct))
            {
                SSF_TLS_TRACE_HS_ERROR(&r->trace, "Application data inside a split "
                                       "post-handshake message");
                SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG);
                return SSF_TLS_IO_ERROR;
            }
            /* An empty record yields nothing; read on */
            r->bufLen = ptLen;
            r->bufPos = 0;
        }
        else if (ct == SSF_TLS_CT_ALERT)
        {
            /* No, does the alert end the connection? */
            if ((r->peerClosed) || (r->peerAlerted)) return SSF_TLS_IO_ERROR;
            /* No, nothing for the application */
            r->bufLen = 0;
            r->bufPos = 0;
        }
        else if (ct == SSF_TLS_CT_HANDSHAKE)
        {
            /* No, a post-handshake message */
            uint8_t alert;
            uint8_t ku;

            if (!SSFTLSRecPostHandshakeFeed(r, r->buf, ptLen, &alert, &ku))
            {
                SSF_TLS_TRACE_HS_ERROR(&r->trace, "Post-handshake message rejected");
                SSFTLSRecSetAlert(r, alert);
                return SSF_TLS_IO_ERROR;
            }
            /* Did a KeyUpdate end the record? */
            if (ku != SSF_TLSREC_NO_KEY_UPDATE)
            {
                /* Yes, the peer's next records use its next key (RFC 8446 4.6.3) */
                _SSFTLSRecUpdateTrafficKeys(r, _SSFTLSRecRecvSecret(r), &r->recvState,
                                            &r->recvStateInited);
                /* One reply answers any number of requests */
                if (ku == 1u) r->keyUpdateOwed = true;
                SSF_TLS_TRACE_CRYPTO_INFO(&r->trace, "KeyUpdate received (%s); %s key updated",
                                          (ku == 1u) ? "update requested" :
                                          "update not requested", _SSFTLSRecPeerStr(r));
            }
            /* Nothing for the application */
            r->bufLen = 0;
            r->bufPos = 0;
        }
        else
        {
            SSFTLSRecSetAlert(r, SSF_TLS_ALERT_UNEXPECTED_MSG);
            return SSF_TLS_IO_ERROR;
        }
    }
    if (r->bufPos >= r->bufLen) return idle;

    *gotOut = r->bufLen - r->bufPos;
    if (*gotOut > bufSize) *gotOut = bufSize;
    memcpy(bufOut, &r->buf[r->bufPos], *gotOut);
    r->bufPos += *gotOut;
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Sends the pending record, close_notify, then the inner shutdown(); ERROR: must fail.          */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecShutdown(SSFTLSRec_t *r)
{
    SSFTLSIOResult_t ior;
    SSFNetIOResult_t nr;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->connected);

    /* Application data, or a close_notify resumed (RFC 8446 6.1) */
    ior = SSFTLSRecSendPending(r);
    if (ior != SSF_TLS_IO_SUCCESS) return ior;

    /* Is close_notify still to be sent? */
    if (r->closeNotifySent == false)
    {
        /* Yes, a warning-level close_notify */
        static const uint8_t alert[2] = { 1u, SSF_TLS_ALERT_CLOSE_NOTIFY };

        SSF_TLS_TRACE_ALERT(&r->trace, "Sending alert level=%u desc=%u", alert[0], alert[1]);
        ior = SSFTLSRecSendEncOnce(r, SSF_TLS_CT_ALERT, alert, sizeof(alert));
        if (ior == SSF_TLS_IO_ERROR) return ior;
        /* Encrypted; any unsent tail stays pending */
        r->closeNotifySent = true;
        if (ior == SSF_TLS_IO_WANT_WRITE) return ior;
    }

    /* Everything is with the inner transport, which may buffer too */
    nr = r->inner->shutdown(r->inner);
    /* The inner shutdown is done, in progress, or failed */
    if (nr == SSF_NET_IO_SUCCESS) return SSF_TLS_IO_SUCCESS;
    if (nr == SSF_NET_IO_WANT_WRITE) return SSF_TLS_IO_WANT_WRITE;
    if (nr == SSF_NET_IO_WANT_READ) return SSF_TLS_IO_WANT_READ;
    r->ioFailed = true;
    if (nr == SSF_NET_IO_CLOSED) _SSFTLSRecPeerClosed(r);
    return SSF_TLS_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Answers the peer's close_notify: the pending record, then close_notify; ERROR loses bytes.    */
/* --------------------------------------------------------------------------------------------- */
SSFTLSIOResult_t SSFTLSRecCloseAnswer(SSFTLSRec_t *r)
{
    SSFTLSIOResult_t ior;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->connected);
    SSF_REQUIRE(r->peerCloseNotify);

    /* Every byte send() took goes out before the answer (RFC 8446 6.1) */
    ior = SSFTLSRecSendPending(r);
    /* Is the answer still to be encrypted? */
    if ((ior == SSF_TLS_IO_SUCCESS) && (r->closeNotifySent == false))
    {
        /* Yes, a warning-level close_notify; any unsent tail stays pending */
        static const uint8_t alert[2] = { 1u, SSF_TLS_ALERT_CLOSE_NOTIFY };

        SSF_TLS_TRACE_ALERT(&r->trace, "Sending alert level=%u desc=%u", alert[0], alert[1]);
        ior = SSFTLSRecSendEncOnce(r, SSF_TLS_CT_ALERT, alert, sizeof(alert));
        if (ior != SSF_TLS_IO_ERROR) r->closeNotifySent = true;
    }
    if (ior == SSF_TLS_IO_ERROR) r->isSendLost = true;
    return ior;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the connection without waiting: best-effort close_notify, then the inner close().        */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecClose(SSFTLSRec_t *r, bool isHandshaking)
{
    SSF_REQUIRE(r != NULL);

    /* Was shutdown() started but not finished? */
    if (r->closeNotifySent)
    {
        /* Yes, one last push */
        (void)SSFTLSRecSendPending(r);
    }
    else if (r->hsSendMid) { /* No, but a handshake message is part-sent: silent (5.1) */ }
    /* No, is it connected, with no record left pending? */
    else if (r->connected && r->sendEncrypted && (SSFTLSRecSendPending(r) == SSF_TLS_IO_SUCCESS))
    {
        /* Yes, send a warning-level close_notify */
        uint8_t alert[2] = { 1u, SSF_TLS_ALERT_CLOSE_NOTIFY };

        (void)SSFTLSRecSendEncOnce(r, SSF_TLS_CT_ALERT, alert, sizeof(alert));
    }
    /* No, is a handshake the peer has seen abandoned? */
    else if (isHandshaking && r->helloSent)
    {
        /* Yes, user_canceled then close_notify (6.1), neither after a record still pending */
        bool wasPending = r->io.sendPending;

        SSFTLSRecSendAlert(r, 1u, SSF_TLS_ALERT_USER_CANCELED);
        if (!wasPending) SSFTLSRecSendAlert(r, 1u, SSF_TLS_ALERT_CLOSE_NOTIFY);
    }
    else { /* Nothing to announce */ }
    if (r->innerOpen) r->inner->close(r->inner);
    r->innerOpen = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Derives the application and exporter secrets (RFC 8446 7.1); installs no keys.                */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecDeriveAppSecrets(SSFTLSRec_t *r, const uint8_t *handshakeSecret)
{
    uint8_t emptyHash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t derivedSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t masterSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t zeroIKM[SSF_TLS_MAX_HASH_SIZE];
    uint8_t transcriptHash[SSF_TLS_MAX_HASH_SIZE];

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(handshakeSecret != NULL);

    /* Hash("") */
    {
        SSFTLSTranscript_t tmp = { 0 };

        SSFTLSTranscriptInit(&tmp, r->hash);
        SSFTLSTranscriptHash(&tmp, emptyHash, sizeof(emptyHash));
        SSFTLSTranscriptDeInit(&tmp);
    }

    /* derived = Derive-Secret(handshake_secret, "derived", Hash("")) */
    SSFTLSDeriveSecret(r->hash, handshakeSecret, r->hashLen, "derived", emptyHash, r->hashLen,
                       derivedSecret, r->hashLen);

    /* Master Secret = HKDF-Extract(derived, 0) */
    memset(zeroIKM, 0, r->hashLen);
    SSFHKDFExtract(r->hash, derivedSecret, r->hashLen, zeroIKM, r->hashLen, masterSecret,
                   sizeof(masterSecret));

    /* Transcript hash up to server Finished */
    SSFTLSTranscriptHash(&r->transcript, transcriptHash, sizeof(transcriptHash));

    /* Application traffic secrets and the exporter master secret */
    SSFTLSDeriveSecret(r->hash, masterSecret, r->hashLen, "c ap traffic", transcriptHash,
                       r->hashLen, r->clientAppTrafficSecret, r->hashLen);
    SSFTLSDeriveSecret(r->hash, masterSecret, r->hashLen, "s ap traffic", transcriptHash,
                       r->hashLen, r->serverAppTrafficSecret, r->hashLen);
    SSFTLSDeriveSecret(r->hash, masterSecret, r->hashLen, "exp master", transcriptHash,
                       r->hashLen, r->exporterMasterSecret, r->hashLen);

    _SSF_TLSREC_SCRUB(derivedSecret);
    _SSF_TLSREC_SCRUB(masterSecret);
}

/* --------------------------------------------------------------------------------------------- */
/* Installs the receive keys of the peer's application traffic secret.                           */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecEnterAppRecvKeys(SSFTLSRec_t *r)
{
    uint8_t key[SSF_TLS_MAX_KEY_SIZE];
    uint8_t iv[SSF_TLS_IV_SIZE];

    SSF_REQUIRE(r != NULL);

    SSFTLSDeriveTrafficKeys(r->hash, _SSFTLSRecRecvSecret(r), r->hashLen, key, r->keyLen, iv,
                            SSF_TLS_IV_SIZE);
    SSFTLSRecSetKeys(r, &r->recvState, &r->recvStateInited, key, iv);
    _SSF_TLSREC_SCRUB(key);
    _SSF_TLSREC_SCRUB(iv);
}

/* --------------------------------------------------------------------------------------------- */
/* Installs the send keys of this side's application traffic secret.                             */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecEnterAppSendKeys(SSFTLSRec_t *r)
{
    uint8_t key[SSF_TLS_MAX_KEY_SIZE];
    uint8_t iv[SSF_TLS_IV_SIZE];

    SSF_REQUIRE(r != NULL);

    SSFTLSDeriveTrafficKeys(r->hash, _SSFTLSRecSendSecret(r), r->hashLen, key, r->keyLen, iv,
                            SSF_TLS_IV_SIZE);
    SSFTLSRecSetKeys(r, &r->sendState, &r->sendStateInited, key, iv);
    _SSF_TLSREC_SCRUB(key);
    _SSF_TLSREC_SCRUB(iv);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes okmLen bytes of TLS-Exporter keying material (RFC 8446 7.5) to okmOut.                 */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecExport(const SSFTLSRec_t *r, const char *labelStr, const uint8_t *contextOpt,
                     size_t contextLen, uint8_t *okmOut, size_t okmLen)
{
    SSFTLSTranscript_t th = { 0 };
    uint8_t emptyHash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t contextHash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t secret[SSF_TLS_MAX_HASH_SIZE];

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE((contextOpt != NULL) || (contextLen == 0u));
    SSF_REQUIRE(okmOut != NULL);
    SSF_REQUIRE(okmLen >= 1u);

    /* Hash("") and Hash(context_value); an absent context is an empty one */
    SSFTLSTranscriptInit(&th, r->hash);
    SSFTLSTranscriptHash(&th, emptyHash, sizeof(emptyHash));
    SSFTLSTranscriptUpdate(&th, contextOpt, contextLen);
    SSFTLSTranscriptHash(&th, contextHash, sizeof(contextHash));
    SSFTLSTranscriptDeInit(&th);

    /* HKDF-Expand-Label(Derive-Secret(Secret, label, ""), "exporter", Hash(context), len) */
    SSFTLSDeriveSecret(r->hash, r->exporterMasterSecret, r->hashLen, labelStr, emptyHash,
                       r->hashLen, secret, r->hashLen);
    SSFTLSHkdfExpandLabel(r->hash, secret, r->hashLen, "exporter", contextHash, r->hashLen,
                          okmOut, okmLen);
    _SSF_TLSREC_SCRUB(secret);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the modulus and exponent of a PKCS#1 RSA public or private key.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSRecRsaNE(const uint8_t *der, size_t derLen, bool isPriv, const uint8_t **nOut,
                            uint32_t *nLenOut, const uint8_t **eOut, uint32_t *eLenOut)
{
    SSFASN1Cursor_t cur;
    SSFASN1Cursor_t seq;
    SSFASN1Cursor_t next;
    uint64_t version;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(nOut != NULL);
    SSF_REQUIRE(nLenOut != NULL);
    SSF_REQUIRE(eOut != NULL);
    SSF_REQUIRE(eLenOut != NULL);

    if (derLen > 0xFFFFFFFFu) return false;
    cur.buf = der;
    cur.bufLen = (uint32_t)derLen;
    if (!SSFASN1DecOpenConstructed(&cur, SSF_ASN1_TAG_SEQUENCE, &seq, &next)) return false;
    /* Is it a private key without the version that comes first? */
    if (isPriv && (!SSFASN1DecGetIntU64(&seq, &version, &seq))) return false;
    return (SSFASN1DecGetUInt(&seq, nOut, nLenOut, &seq) &&
            SSFASN1DecGetUInt(&seq, eOut, eLenOut, &seq));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the private key type that goes with a parsed certificate's public key.                */
/* --------------------------------------------------------------------------------------------- */
static SSFPKeyType_t _SSFTLSRecCertKeyType(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);

    switch (SSFX509KeyAlg(cert, NULL))
    {
    case SSF_X509_KEY_ALG_RSA: return SSF_PKEY_TYPE_RSA;
    case SSF_X509_KEY_ALG_P256: return SSF_PKEY_TYPE_P256;
    case SSF_X509_KEY_ALG_P384: return SSF_PKEY_TYPE_P384;
    case SSF_X509_KEY_ALG_ED25519: return SSF_PKEY_TYPE_ED25519;
    case SSF_X509_KEY_ALG_MLDSA44: return SSF_PKEY_TYPE_MLDSA44;
    case SSF_X509_KEY_ALG_MLDSA65: return SSF_PKEY_TYPE_MLDSA65;
    case SSF_X509_KEY_ALG_MLDSA87: return SSF_PKEY_TYPE_MLDSA87;
    default: return SSF_PKEY_TYPE_NONE;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the leaf certificate's public key is key's.                                   */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE bool SSFTLSRecCertMatchesKey(const uint8_t *der, uint32_t derLen,
                                          const SSFPKey_t *key)
{
    SSFX509Cert_t leaf;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(key != NULL);

    if (!SSFX509Parse(der, derLen, &leaf)) return false;
    /* Is the certificate's key of another type, or not a whole number of bytes? */
    if ((key->type == SSF_PKEY_TYPE_NONE) || (_SSFTLSRecCertKeyType(&leaf) != key->type) ||
        (leaf.pubKeyUnusedBits != 0u))
    {
        /* Yes */
        return false;
    }
    /* No, is it an RSA key, compared by modulus and exponent? */
    if (key->type == SSF_PKEY_TYPE_RSA)
    {
        /* Yes */
        const uint8_t *n1;
        const uint8_t *e1;
        const uint8_t *n2;
        const uint8_t *e2;
        uint32_t n1Len;
        uint32_t e1Len;
        uint32_t n2Len;
        uint32_t e2Len;

        return (_SSFTLSRecRsaNE(leaf.pubKey, leaf.pubKeyLen, false, &n1, &n1Len, &e1, &e1Len) &&
                _SSFTLSRecRsaNE(key->rsaDer, key->rsaDerLen, true, &n2, &n2Len, &e2, &e2Len) &&
                (n1Len == n2Len) && (memcmp(n1, n2, n1Len) == 0) &&
                (e1Len == e2Len) && (memcmp(e1, e2, e1Len) == 0));
    }
#if SSF_MLDSA_ENABLE && (SSF_MLDSA_CONFIG_ENABLE_SIGN == 1)
    /* No, is it an ML-DSA key, which holds tr, the hash of its public key (FIPS 204 6.1)? */
    if ((key->type == SSF_PKEY_TYPE_MLDSA44) || (key->type == SSF_PKEY_TYPE_MLDSA65) ||
        (key->type == SSF_PKEY_TYPE_MLDSA87))
    {
        /* Yes, compare the hash of the certificate's key */
        uint8_t tr[SSF_PKEY_MLDSA_TR_SIZE];

        SSFSHAKE256(leaf.pubKey, leaf.pubKeyLen, tr, sizeof(tr));
        return ((key->pubLen == sizeof(tr)) && (memcmp(tr, key->pub, sizeof(tr)) == 0));
    }
#endif /* SSF_MLDSA_ENABLE && SSF_MLDSA_CONFIG_ENABLE_SIGN */
    /* No, compare the public key bytes */
    return ((leaf.pubKeyLen == key->pubLen) && (memcmp(leaf.pubKey, key->pub, key->pubLen) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Writes v as a 24-bit big-endian value at bufOut.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSRecPut24(uint8_t *bufOut, size_t v)
{
    bufOut[0] = (uint8_t)((((uint32_t)v) >> 16) & 0xFFu);  /* size_t may be 16 bits wide */
    bufOut[1] = (uint8_t)((v >> 8) & 0xFFu);
    bufOut[2] = (uint8_t)(v & 0xFFu);
}

/* --------------------------------------------------------------------------------------------- */
/* Copies what of piece lies in the window *offInOut / *dstInOut / *dstSizeInOut; passes it.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSRecCopyPiece(size_t *offInOut, uint8_t **dstInOut, size_t *dstSizeInOut,
                                const uint8_t *piece, size_t pieceLen)
{
    size_t c;

    SSF_REQUIRE(offInOut != NULL);
    SSF_REQUIRE(dstInOut != NULL);
    SSF_REQUIRE(dstSizeInOut != NULL);
    SSF_REQUIRE(piece != NULL);

    /* Does the window start after this piece? */
    if (*offInOut >= pieceLen)
    {
        /* Yes, pass it */
        *offInOut -= pieceLen;
        return;
    }
    /* No, copy what of it the window holds */
    c = pieceLen - *offInOut;
    if (c > *dstSizeInOut) c = *dstSizeInOut;
    memcpy(*dstInOut, &piece[*offInOut], c);
    *dstInOut += c;
    *dstSizeInOut -= c;
    *offInOut = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a chain's Certificate message fits its fields and this build's size_t.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecCertChainFits(const uint8_t *const *chainDer, const uint32_t *chainLens,
                            uint8_t count)
{
    uint32_t total = 4u;
    uint8_t i;

    SSF_REQUIRE((chainDer != NULL) || (count == 0u));
    SSF_REQUIRE((chainLens != NULL) || (count == 0u));

    /* Every entry fits CertificateEntry, and the body fits its 24-bit length (RFC 8446 4.4.2) */
    for (i = 0; i < count; i++)
    {
        /* Is the entry missing, empty or too long? */
        if ((chainDer[i] == NULL) || (chainLens[i] == 0u) || (chainLens[i] > 0xFFFFFFu))
        {
            return false;
        }
        total += ((3u + chainLens[i]) + 2u);
        if (total > 0xFFFFFFu) return false;
    }
    /* Does the message, header included, fit size_t, which may be 16 bits? */
    return ((uint32_t)((size_t)(total + 4u)) == (total + 4u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of the Certificate message for a chain of count entries.                   */
/* --------------------------------------------------------------------------------------------- */
size_t SSFTLSRecCertMsgLen(const uint32_t *chainLens, uint8_t count)
{
    size_t len = 4u + 1u + 3u;
    uint8_t i;

    SSF_REQUIRE((chainLens != NULL) || (count == 0u));

    for (i = 0; i < count; i++)
    {
        len += ((3u + ((size_t)chainLens[i])) + 2u);
    }
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes off..off+dstSize of the Certificate message for a chain, read in place.          */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecCertMsgCopy(const uint8_t *const *chainDer, const uint32_t *chainLens,
                          uint8_t count, size_t off, uint8_t *dstOut, size_t dstSize)
{
    static const uint8_t noExts[2] = { 0, 0 };
    uint8_t hdr[8];
    uint8_t len24[3];
    size_t body;
    uint8_t i;

    SSF_REQUIRE((chainDer != NULL) || (count == 0u));
    SSF_REQUIRE((chainLens != NULL) || (count == 0u));
    SSF_REQUIRE(dstOut != NULL);

    body = SSFTLSRecCertMsgLen(chainLens, count) - 4u;
    hdr[0] = SSF_TLS_HS_CERTIFICATE;
    _SSFTLSRecPut24(&hdr[1], body);
    hdr[4] = 0;                                                  /* certificate_request_context */
    _SSFTLSRecPut24(&hdr[5], body - 4u);                         /* certificate_list length */
    _SSFTLSRecCopyPiece(&off, &dstOut, &dstSize, hdr, sizeof(hdr));
    for (i = 0; (i < count) && (dstSize > 0u); i++)
    {
        _SSFTLSRecPut24(len24, chainLens[i]);
        _SSFTLSRecCopyPiece(&off, &dstOut, &dstSize, len24, sizeof(len24));
        _SSFTLSRecCopyPiece(&off, &dstOut, &dstSize, chainDer[i], chainLens[i]);
        _SSFTLSRecCopyPiece(&off, &dstOut, &dstSize, noExts, sizeof(noExts));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the key type of a parsed certificate (its subject public key).                        */
/* --------------------------------------------------------------------------------------------- */
SSFTLSRecLeafKey_t SSFTLSRecLeafKeyType(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);

    switch (SSFX509KeyAlg(cert, NULL))
    {
    case SSF_X509_KEY_ALG_RSA: return SSF_TLSREC_LEAF_KEY_RSA;
    case SSF_X509_KEY_ALG_P256: return SSF_TLSREC_LEAF_KEY_P256;
    case SSF_X509_KEY_ALG_P384: return SSF_TLSREC_LEAF_KEY_P384;
    case SSF_X509_KEY_ALG_ED25519: return SSF_TLSREC_LEAF_KEY_ED25519;
#if _SSF_TLSREC_MLDSA44
    case SSF_X509_KEY_ALG_MLDSA44: return SSF_TLSREC_LEAF_KEY_MLDSA44;
#endif
#if _SSF_TLSREC_MLDSA65
    case SSF_X509_KEY_ALG_MLDSA65: return SSF_TLSREC_LEAF_KEY_MLDSA65;
#endif
#if _SSF_TLSREC_MLDSA87
    case SSF_X509_KEY_ALG_MLDSA87: return SSF_TLSREC_LEAF_KEY_MLDSA87;
#endif
    default: return SSF_TLSREC_LEAF_KEY_UNKNOWN;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a CertificateVerify scheme can be made with the leaf's key type.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecSchemeMatchesKey(uint16_t scheme, SSFTLSRecLeafKey_t key)
{
    /* The ECDSA schemes also fix the curve; a scheme compiled out matches no key */
    switch (scheme)
    {
#if _SSF_TLSREC_P256
    case SSF_TLS_SIG_ECDSA_SECP256R1_SHA256: return (key == SSF_TLSREC_LEAF_KEY_P256);
#endif
#if _SSF_TLSREC_P384
    case SSF_TLS_SIG_ECDSA_SECP384R1_SHA384: return (key == SSF_TLSREC_LEAF_KEY_P384);
#endif
#if _SSF_TLSREC_PSS
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA256:
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA384:    return (key == SSF_TLSREC_LEAF_KEY_RSA);
#endif
    case SSF_TLS_SIG_ED25519:                return (key == SSF_TLSREC_LEAF_KEY_ED25519);
    /* An ML-DSA scheme goes with its own set's key only (draft-ietf-tls-mldsa-06 3.2) */
#if _SSF_TLSREC_MLDSA44
    case SSF_TLS_SIG_MLDSA44:                return (key == SSF_TLSREC_LEAF_KEY_MLDSA44);
#endif
#if _SSF_TLSREC_MLDSA65
    case SSF_TLS_SIG_MLDSA65:                return (key == SSF_TLSREC_LEAF_KEY_MLDSA65);
#endif
#if _SSF_TLSREC_MLDSA87
    case SSF_TLS_SIG_MLDSA87:                return (key == SSF_TLSREC_LEAF_KEY_MLDSA87);
#endif
    default:                                 return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Maps a failed chain verification to its RFC 8446 6.2 alert.                                   */
/* --------------------------------------------------------------------------------------------- */
uint8_t SSFTLSRecChainAlert(SSFX509VerifyCode_t code)
{
    SSF_REQUIRE((code > SSF_X509_VERIFY_OK) && (code < SSF_X509_VERIFY_MAX));

    switch (code)
    {
    case SSF_X509_VERIFY_ERR_VERSION:
    case SSF_X509_VERIFY_ERR_CRITICAL_EXT:
    case SSF_X509_VERIFY_ERR_LEAF_KEY:
        return SSF_TLS_ALERT_UNSUPPORTED_CERTIFICATE;
    case SSF_X509_VERIFY_ERR_NOT_YET_VALID:
    case SSF_X509_VERIFY_ERR_EXPIRED:
        return SSF_TLS_ALERT_CERTIFICATE_EXPIRED;
    case SSF_X509_VERIFY_ERR_UNKNOWN_CA:
        return SSF_TLS_ALERT_UNKNOWN_CA;
    case SSF_X509_VERIFY_ERR_NOT_CA:
    case SSF_X509_VERIFY_ERR_CA_KEY_USAGE:
    case SSF_X509_VERIFY_ERR_PATH_LEN:
    case SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS:
    case SSF_X509_VERIFY_ERR_EKU:
    case SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE:
        return SSF_TLS_ALERT_CERTIFICATE_UNKNOWN;
    default:
        return SSF_TLS_ALERT_BAD_CERTIFICATE;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if eType is one of the extensions recognized in any message.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecIsKnownExt(uint16_t eType)
{
    static const uint8_t known[] = {
        SSF_TLS_EXT_SERVER_NAME, SSF_TLS_EXT_SUPPORTED_GROUPS, SSF_TLS_EXT_RECORD_SIZE_LIMIT,
        SSF_TLS_EXT_ALPN, SSF_TLS_EXT_SUPPORTED_VERSIONS, SSF_TLS_EXT_KEY_SHARE,
        SSF_TLS_EXT_SIGNATURE_ALGS, SSF_TLS_EXT_PSK_KEY_EXCHANGE, SSF_TLS_EXT_COOKIE,
        SSF_TLS_EXT_SIG_ALGS_CERT
    };
    size_t i;

    for (i = 0; i < sizeof(known); i++)
    {
        if (known[i] == eType) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Parses a Certificate message body (RFC 8446 4.4.2)                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecParseCertificate(const uint8_t *body, size_t bodyLen,
                               const uint8_t **chainDerPtrsOut, uint32_t *chainDerLensOut,
                               uint8_t *chainLenOut, uint8_t *seenOut, uint8_t *alertOut)
{
    size_t pos;
    size_t listEnd;
    uint8_t count = 0;
    uint8_t seen = 0;

    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(chainDerPtrsOut != NULL);
    SSF_REQUIRE(chainDerLensOut != NULL);
    SSF_REQUIRE(chainLenOut != NULL);
    SSF_REQUIRE(seenOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    *chainLenOut = 0;
    *seenOut = 0;
    *alertOut = SSF_TLS_ALERT_DECODE_ERROR;

    /* certificate_request_context: empty, as only in-handshake authentication is used (4.4.2) */
    if (bodyLen < (1u + 3u)) return false;
    if (body[0] != 0u) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
    pos = 1;

    /* certificate_list fills the message exactly, compared before narrowing to size_t */
    if (_SSFTLSRecGet24(&body[pos]) != (uint32_t)(bodyLen - (pos + 3u))) return false;
    listEnd = bodyLen;
    pos += 3;
    /* An empty one is rejected (4.4.2.4) */
    if (pos == listEnd) return false;

    /* Validate every entry, keep the first SSF_X509_CONFIG_MAX_CHAIN_DEPTH; no wrap below */
    while (pos < listEnd)
    {
        uint32_t certLen;
        uint16_t extLen;

        /* cert_data<1..2^24-1> */
        if ((listEnd - pos) < 3u) return false;
        certLen = _SSFTLSRecGet24(&body[pos]);
        pos += 3;
        /* Is the certificate empty or cut short? */
        if ((certLen == 0u) || (certLen > (listEnd - pos))) return false;
        /* Is there room to keep this certificate? */
        if (count < SSF_X509_CONFIG_MAX_CHAIN_DEPTH)
        {
            chainDerPtrsOut[count] = &body[pos];
            chainDerLensOut[count] = certLen;
            count++;
        }
        if (seen < 0xffu) seen++;
        pos += certLen;

        /* extensions: none are solicited (no status_request, SCT or OID filters) (4.4.2) */
        if ((listEnd - pos) < 2u) return false;
        extLen = _SSFTLSRecGet16(&body[pos]);
        pos += 2;
        if (extLen > (listEnd - pos)) return false;
        if (extLen != 0u)
        {
            /* Is the first one cut short? */
            if ((extLen < 4u) || (_SSFTLSRecGet16(&body[pos + 2u]) > (extLen - 4u))) return false;
            /* No, is it recognized, but not specified for this message (RFC 9846 4.3)? */
            *alertOut = SSFTLSRecIsKnownExt(_SSFTLSRecGet16(&body[pos])) ?
                        SSF_TLS_ALERT_ILLEGAL_PARAMETER : SSF_TLS_ALERT_UNSUPPORTED_EXT;
            return false;
        }
    }

    *chainLenOut = count;
    *seenOut = seen;
    *alertOut = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sig is the peer's valid CertificateVerify signature over content (4.4.3).     */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE bool SSFTLSRecVerifyCV(uint16_t scheme, const uint8_t *pubKey, size_t pubKeyLen,
                                    const uint8_t *content, size_t contentLen, const uint8_t *sig,
                                    size_t sigLen)
{
#if _SSF_TLSREC_P256 || _SSF_TLSREC_P384 || _SSF_TLSREC_PSS
    uint8_t h[SSF_SHA2_384_BYTE_SIZE];
#endif
#if _SSF_TLSREC_MLDSA
    SSFMLDSAParam_t set;
#endif
    bool isOk = false;

    SSF_REQUIRE(pubKey != NULL);
    SSF_REQUIRE(content != NULL);
    SSF_REQUIRE(sig != NULL);

    switch (scheme)
    {
    case SSF_TLS_SIG_ED25519:
        /* Ed25519 hashes the content itself; a key or signature of another length fails */
        isOk = (pubKeyLen == SSF_ED25519_PUB_KEY_SIZE) && (sigLen == SSF_ED25519_SIG_SIZE) &&
               SSFEd25519Verify(pubKey, content, contentLen, sig);
        break;
#if _SSF_TLSREC_P256
    case SSF_TLS_SIG_ECDSA_SECP256R1_SHA256:
        SSFSHA256(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFECDSAVerify(SSF_EC_CURVE_P256, pubKey, pubKeyLen, h, SSF_SHA2_256_BYTE_SIZE,
                              sig, sigLen);
        break;
#endif
#if _SSF_TLSREC_P384
    case SSF_TLS_SIG_ECDSA_SECP384R1_SHA384:
        SSFSHA384(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFECDSAVerify(SSF_EC_CURVE_P384, pubKey, pubKeyLen, h, SSF_SHA2_384_BYTE_SIZE,
                              sig, sigLen);
        break;
#endif
#if _SSF_TLSREC_PSS
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA256:
        /* RSA-PSS, MGF1 with the same hash, salt length the hash length */
        SSFSHA256(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFRSAVerifyPSS(pubKey, pubKeyLen, SSF_RSA_HASH_SHA256, h, SSF_SHA2_256_BYTE_SIZE,
                               SSF_SHA2_256_BYTE_SIZE, sig, sigLen);
        break;
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA384:
        SSFSHA384(content, (uint32_t)contentLen, h, sizeof(h));
        isOk = SSFRSAVerifyPSS(pubKey, pubKeyLen, SSF_RSA_HASH_SHA384, h, SSF_SHA2_384_BYTE_SIZE,
                               SSF_SHA2_384_BYTE_SIZE, sig, sigLen);
        break;
#endif
#if _SSF_TLSREC_MLDSA
    case SSF_TLS_SIG_MLDSA44:
    case SSF_TLS_SIG_MLDSA65:
    case SSF_TLS_SIG_MLDSA87:
        /* Pure ML-DSA with the empty context (draft-ietf-tls-mldsa 3.2); a set not built fails */
        set = (scheme == SSF_TLS_SIG_MLDSA44) ? SSF_MLDSA_PARAM_44 :
              ((scheme == SSF_TLS_SIG_MLDSA65) ? SSF_MLDSA_PARAM_65 : SSF_MLDSA_PARAM_87);
        isOk = SSFTLSRecSchemeMatchesKey(scheme, (SSFTLSRecLeafKey_t)
                                         (SSF_TLSREC_LEAF_KEY_MLDSA44 +
                                          (scheme - SSF_TLS_SIG_MLDSA44))) &&
               SSFMLDSAVerify(set, pubKey, pubKeyLen, content, contentLen, NULL, 0, sig, sigLen);
        break;
#endif
    default:
        /* Any other scheme, rsa_pkcs1_* included, fails (RFC 8446 4.2.3) */
        break;
    }
#if _SSF_TLSREC_P256 || _SSF_TLSREC_P384 || _SSF_TLSREC_PSS
    SSFTLSRecScrub("cvHash", h, sizeof(h));
#endif
    return isOk;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if der[0..derLen) is exactly one X.509 certificate; parsed out of line         */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSRecIsOneCert(const uint8_t *der, size_t derLen)
{
    SSFX509Cert_t cert;

    SSF_REQUIRE(der != NULL);

    return (derLen <= 0xFFFFFFFFu) && SSFX509Parse(der, (uint32_t)derLen, &cert);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: counts "-----BEGIN" and "-----END" markers in pem[0..pemLen)                        */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSRecPemMarkers(const char *pem, size_t pemLen)
{
    size_t n = 0;
    size_t i;

    SSF_REQUIRE(pem != NULL);

    for (i = 0; (i + 8u) <= pemLen; i++)
    {
        /* Does a marker start here? */
        if ((memcmp(&pem[i], "-----END", 8u) == 0) ||
            (((i + 10u) <= pemLen) && (memcmp(&pem[i], "-----BEGIN", 10u) == 0)))
        {
            n++;
        }
    }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: judges a PEM decode result; TRUST_OK for a clean end or one CERTIFICATE block       */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSRecTrustResult_t _SSFTLSRecPemBlockResult(SSFPEMResult_t pr, const char *pem,
                                                       size_t pemLen, size_t start, size_t pos,
                                                       const char *label, size_t labelLen)
{
    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(start <= pos);
    SSF_REQUIRE(pos <= pemLen);

    /* Is it the end of the input? */
    if (pr == SSF_PEM_END)
    {
        /* Yes, a stray marker rejects the input instead of being dropped */
        if (_SSFTLSRecPemMarkers(&pem[start], pemLen - start) != 0u)
        {
            return SSF_TLSREC_TRUST_ERR_PEM;
        }
        return SSF_TLSREC_TRUST_OK;
    }
    if (pr == SSF_PEM_ERR_SIZE) return SSF_TLSREC_TRUST_ERR_SIZE;
    /* No, is it malformed, or does it hold markers other than its own two? */
    if ((pr != SSF_PEM_BLOCK) || (_SSFTLSRecPemMarkers(&pem[start], pos - start) != 2u))
    {
        return SSF_TLSREC_TRUST_ERR_PEM;
    }
    if (!SSFPEMLabelIs(label, labelLen, "CERTIFICATE")) return SSF_TLSREC_TRUST_ERR_LABEL;
    return SSF_TLSREC_TRUST_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a trust store from a PEM certificate or bundle, or measures it with poolOpt NULL.      */
/* --------------------------------------------------------------------------------------------- */
SSFTLSRecTrustResult_t SSFTLSRecTrustFromPEM(const char *pem, size_t pemLen, uint8_t *poolOpt,
                                             size_t poolSize, const uint8_t **dersOpt,
                                             uint32_t *lensOpt, uint8_t maxCount,
                                             SSFTLSRecTrustStore_t *storeOutOpt,
                                             size_t *poolUsedOut, uint8_t *countOut)
{
    SSFTLSRecTrustResult_t r = SSF_TLSREC_TRUST_OK;
    uint8_t limit = (uint8_t)((poolOpt == NULL) ? 255u : maxCount);
    size_t pos = 0;
    size_t used = 0;
    uint8_t count = 0;

    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(poolUsedOut != NULL);
    SSF_REQUIRE(countOut != NULL);
    SSF_REQUIRE((poolOpt == NULL) ||
                ((dersOpt != NULL) && (lensOpt != NULL) && (storeOutOpt != NULL)));
    SSF_REQUIRE((poolOpt == NULL) || (((uintptr_t)&poolOpt[poolSize]) <= ((uintptr_t)pem)) ||
                (((uintptr_t)&pem[pemLen]) <= ((uintptr_t)poolOpt)));

    for (;;)
    {
        const char *label = NULL;
        size_t labelLen = 0;
        size_t derLen;
        size_t start = pos;
        SSFPEMResult_t pr;

        /* Measuring decodes nowhere, as ssfpem ignores derSize without a buffer */
        pr = SSFPEMDecodeNext(pem, pemLen, &pos, &label, &labelLen,
                              (poolOpt != NULL) ? &poolOpt[used] : NULL,
                              (poolOpt != NULL) ? (poolSize - used) : 0u, &derLen);
        r = _SSFTLSRecPemBlockResult(pr, pem, pemLen, start, pos, label, labelLen);
        /* Is it the end of the input, or a block that is not a certificate? */
        if ((pr == SSF_PEM_END) || (r != SSF_TLSREC_TRUST_OK)) break;
        if (count == limit) { r = SSF_TLSREC_TRUST_ERR_COUNT; break; }
        /* Is the certificate decoded into the pool, not just measured? */
        if (poolOpt != NULL)
        {
            /* Yes, it must be exactly one X.509 certificate */
            if (!_SSFTLSRecIsOneCert(&poolOpt[used], derLen))
            {
                r = SSF_TLSREC_TRUST_ERR_CERT;
                break;
            }
            dersOpt[count] = &poolOpt[used];
            lensOpt[count] = (uint32_t)derLen;
        }
        used += derLen;
        count++;
    }
    /* Was no certificate found? */
    if ((r == SSF_TLSREC_TRUST_OK) && (count == 0u)) r = SSF_TLSREC_TRUST_ERR_EMPTY;

    /* Fail closed: an error leaves an empty store, with count the block at fault */
    if (r != SSF_TLSREC_TRUST_OK) used = 0;
    *poolUsedOut = used;
    *countOut = count;
    /* Was a store built, not just measured? */
    if (poolOpt != NULL)
    {
        /* Yes, is it a good one? */
        if (r == SSF_TLSREC_TRUST_OK)
        {
            /* Yes */
            storeOutOpt->caDer = dersOpt;
            storeOutOpt->caDerLen = lensOpt;
            storeOutOpt->count = count;
        }
        else
        {
            /* No, it is left empty */
            storeOutOpt->caDer = NULL;
            storeOutOpt->caDerLen = NULL;
            storeOutOpt->count = 0;
        }
    }
    return r;
}
