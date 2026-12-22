/* RFC 8448 3 server flight re-signed for the RSA verify floor, shared by ssftlsc_ut.c and       */
/* ssfhttpc_ut.c. The trace's server key is 1024-bit RSA, below SSF_RSA_CONFIG_VERIFY_MIN_BITS:  */
/* this flight keeps the trace's EncryptedExtensions, then sends the RSA-2048 test certificate,  */
/* an rsa_pss_rsae_sha256 CertificateVerify by its key and the Finished, all over the trace's    */
/* ClientHello and ServerHello, so the trace's handshake keys still apply.                       */
#ifndef SSF_TLSC_UT_R8FLIGHT_H_INCLUDE
#define SSF_TLSC_UT_R8FLIGHT_H_INCLUDE

#include "ssfpkey.h"
#include "ssfrsa.h"
#include "ssfsha2.h"
#include "ssftls.h"
#include "ssftlsc_ut_client.h"
#include "ssftlsc_ut_rfc8448.h"

/* 1 if the build can sign the flight: RSA-2048 and RSA-PSS */
#define SSF_TLSC_UT_R8_FLIGHT ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1) && \
                               (SSF_RSA_CONFIG_ENABLE_2048 == 1))

/* The flight's messages: lengths, then offsets */
#define SSF_TLSC_UT_R8_EE_LEN (40u)
#define SSF_TLSC_UT_R8_CERT_LEN (13u + sizeof(_utClientRSA2048Cert))
#define SSF_TLSC_UT_R8_CV_LEN (8u + 256u)
#define SSF_TLSC_UT_R8_FIN_LEN (36u)
#define SSF_TLSC_UT_R8_FLIGHT_LEN (SSF_TLSC_UT_R8_EE_LEN + SSF_TLSC_UT_R8_CERT_LEN + \
                                   SSF_TLSC_UT_R8_CV_LEN + SSF_TLSC_UT_R8_FIN_LEN)
#define SSF_TLSC_UT_R8_CERT_AT (SSF_TLSC_UT_R8_EE_LEN)
#define SSF_TLSC_UT_R8_CV_AT (SSF_TLSC_UT_R8_CERT_AT + SSF_TLSC_UT_R8_CERT_LEN)
#define SSF_TLSC_UT_R8_FIN_AT (SSF_TLSC_UT_R8_CV_AT + SSF_TLSC_UT_R8_CV_LEN)
/* The flight's protected record: header, content type byte and tag around it */
#define SSF_TLSC_UT_R8_FLIGHT_RECORD_LEN (5u + SSF_TLSC_UT_R8_FLIGHT_LEN + 1u + \
                                          SSF_TLS_AEAD_TAG_SIZE)

#if SSF_TLSC_UT_R8_FLIGHT
/* EncryptedExtensions (RFC 8448 3: {server} construct an EncryptedExtensions handshake message) */
static const uint8_t _utR8EncryptedExt[SSF_TLSC_UT_R8_EE_LEN] = {
    0x08, 0x00, 0x00, 0x24, 0x00, 0x22, 0x00, 0x0a, 0x00, 0x14, 0x00, 0x12,
    0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01, 0x01,
    0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01,
    0x00, 0x00, 0x00, 0x00
};

/* The flight, built on first use by _UTR8BuildFlight() */
static uint8_t _utR8Flight[SSF_TLSC_UT_R8_FLIGHT_LEN];
static bool _utR8FlightBuilt;

/* --------------------------------------------------------------------------------------------- */
/* Recomputes the server Finished at f[finAt..] over the trace ClientHello, ServerHello, f.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTR8FixFinished(uint8_t *f, size_t finAt)
{
    static uint8_t th[2048];
    size_t n = 0;
    uint8_t h[32];

    SSF_REQUIRE(f != NULL);

    memcpy(&th[n], _utR8ClientHello, sizeof(_utR8ClientHello));
    n += sizeof(_utR8ClientHello);
    memcpy(&th[n], &_utR8ShRecord[5], (sizeof(_utR8ShRecord) - 5u));
    n += (sizeof(_utR8ShRecord) - 5u);
    SSF_ASSERT((n + finAt) <= sizeof(th));
    memcpy(&th[n], f, finAt); n += finAt;
    SSFSHA256(th, (uint32_t)n, h, sizeof(h));
    SSFTLSComputeFinished(SSF_HMAC_HASH_SHA256, _utR8SHsTraffic, 32u, h, 32u, &f[finAt + 4u], 32u);
}

/* --------------------------------------------------------------------------------------------- */
/* Builds _utR8Flight once: see SSF_TLSC_UT_R8_CERT_LEN.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _UTR8BuildFlight(void)
{
    static SSFPKey_t key;
    static uint8_t th[2048];
    static uint8_t content[64u + 34u + 32u];
    static uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
    const size_t certLen = sizeof(_utClientRSA2048Cert);
    uint8_t *f = _utR8Flight;
    uint8_t h[32];
    size_t sigLen = 0;
    size_t thLen = 0;
    size_t n;

    if (_utR8FlightBuilt) return;

    /* The trace's EncryptedExtensions, then the Certificate: empty context, one entry */
    memcpy(f, _utR8EncryptedExt, SSF_TLSC_UT_R8_EE_LEN);
    n = SSF_TLSC_UT_R8_EE_LEN;
    f[n++] = SSF_TLS_HS_CERTIFICATE;
    f[n++] = 0u;
    f[n++] = (uint8_t)((SSF_TLSC_UT_R8_CERT_LEN - 4u) >> 8);
    f[n++] = (uint8_t)((SSF_TLSC_UT_R8_CERT_LEN - 4u) & 0xFFu);
    f[n++] = 0u;
    f[n++] = 0u;
    f[n++] = (uint8_t)((certLen + 5u) >> 8);
    f[n++] = (uint8_t)(certLen + 5u);
    f[n++] = 0u;
    f[n++] = (uint8_t)(certLen >> 8);
    f[n++] = (uint8_t)certLen;
    memcpy(&f[n], _utClientRSA2048Cert, certLen);
    n += certLen;
    f[n++] = 0u;
    f[n++] = 0u;
    SSF_ASSERT(n == SSF_TLSC_UT_R8_CV_AT);

    /* The CertificateVerify, rsa_pss_rsae_sha256 over the transcript so far (RFC 8446 4.4.3) */
    memcpy(&th[thLen], _utR8ClientHello, sizeof(_utR8ClientHello));
    thLen += sizeof(_utR8ClientHello);
    memcpy(&th[thLen], &_utR8ShRecord[5], (sizeof(_utR8ShRecord) - 5u));
    thLen += (sizeof(_utR8ShRecord) - 5u);
    SSF_ASSERT((thLen + n) <= sizeof(th));
    memcpy(&th[thLen], f, n);
    thLen += n;
    memset(content, 0x20, 64u);
    memcpy(&content[64], "TLS 1.3, server CertificateVerify", 33u);
    content[97] = 0u;
    SSFSHA256(th, (uint32_t)thLen, &content[98], 32u);
    SSFSHA256(content, (uint32_t)sizeof(content), h, sizeof(h));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &key));
    SSF_ASSERT(SSFRSASignPSS(key.rsaDer, key.rsaDerLen, SSF_RSA_HASH_SHA256, h, sizeof(h), sig,
                             sizeof(sig), &sigLen));
    SSF_ASSERT(sigLen == 256u);
    f[n++] = SSF_TLS_HS_CERTIFICATE_VERIFY;
    f[n++] = 0u;
    f[n++] = (uint8_t)((SSF_TLSC_UT_R8_CV_LEN - 4u) >> 8);
    f[n++] = (uint8_t)((SSF_TLSC_UT_R8_CV_LEN - 4u) & 0xFFu);
    f[n++] = (uint8_t)(SSF_TLS_SIG_RSA_PSS_RSAE_SHA256 >> 8);
    f[n++] = (uint8_t)(SSF_TLS_SIG_RSA_PSS_RSAE_SHA256 & 0xFFu);
    f[n++] = (uint8_t)(sigLen >> 8);
    f[n++] = (uint8_t)sigLen;
    memcpy(&f[n], sig, sigLen);
    n += sigLen;
    SSF_ASSERT(n == SSF_TLSC_UT_R8_FIN_AT);

    /* The Finished over all of it */
    f[n++] = SSF_TLS_HS_FINISHED;
    f[n++] = 0u;
    f[n++] = 0u;
    f[n++] = 32u;
    SSF_ASSERT((n + 32u) == SSF_TLSC_UT_R8_FLIGHT_LEN);
    _UTR8FixFinished(f, SSF_TLSC_UT_R8_FIN_AT);
    _utR8FlightBuilt = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the flight as one record under the trace's server handshake key; returns its length.   */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTR8FlightRecord(uint8_t *out, size_t outSize)
{
    SSFTLSRecordState_t st;
    uint8_t key[16];
    uint8_t iv[SSF_TLS_IV_SIZE];
    size_t n = 0;

    SSF_REQUIRE(out != NULL);

    _UTR8BuildFlight();
    SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, _utR8SHsTraffic, 32u, key, sizeof(key), iv,
                            sizeof(iv));
    memset(&st, 0, sizeof(st));
    SSFTLSRecordStateInit(&st, SSF_TLS_CS_AES_128_GCM_SHA256, key, sizeof(key), iv, sizeof(iv));
    SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_HANDSHAKE, _utR8Flight,
                                   SSF_TLSC_UT_R8_FLIGHT_LEN, out, outSize, &n));
    SSFTLSRecordStateDeInit(&st);
    SSF_ASSERT(n == SSF_TLSC_UT_R8_FLIGHT_RECORD_LEN);
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks rec is the client Finished answering the flight, under the trace's client handshake    */
/* key: its verify_data covers the trace's ClientHello and ServerHello, then the flight.         */
/* --------------------------------------------------------------------------------------------- */
static void _UTR8CheckClientFinished(const uint8_t *rec, size_t recLen)
{
    static uint8_t th[2048];
    SSFTLSRecordState_t st;
    uint8_t key[16];
    uint8_t iv[SSF_TLS_IV_SIZE];
    uint8_t pt[64];
    uint8_t h[32];
    uint8_t vd[32];
    size_t ptLen = 0;
    size_t n = 0;
    uint8_t ct = 0;

    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(_utR8FlightBuilt);

    SSF_ASSERT(recLen > 5u);
    SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, _utR8CHsTraffic, 32u, key, sizeof(key), iv,
                            sizeof(iv));
    memset(&st, 0, sizeof(st));
    SSFTLSRecordStateInit(&st, SSF_TLS_CS_AES_128_GCM_SHA256, key, sizeof(key), iv, sizeof(iv));
    SSF_ASSERT(SSFTLSRecordDecrypt(&st, rec, &rec[5], (recLen - 5u), pt, sizeof(pt), &ptLen,
                                   &ct));
    SSFTLSRecordStateDeInit(&st);
    SSF_ASSERT((ct == SSF_TLS_CT_HANDSHAKE) && (ptLen == 36u));
    SSF_ASSERT((pt[0] == SSF_TLS_HS_FINISHED) && (pt[1] == 0u) && (pt[2] == 0u) &&
               (pt[3] == 32u));
    memcpy(&th[n], _utR8ClientHello, sizeof(_utR8ClientHello));
    n += sizeof(_utR8ClientHello);
    memcpy(&th[n], &_utR8ShRecord[5], (sizeof(_utR8ShRecord) - 5u));
    n += (sizeof(_utR8ShRecord) - 5u);
    SSF_ASSERT((n + SSF_TLSC_UT_R8_FLIGHT_LEN) <= sizeof(th));
    memcpy(&th[n], _utR8Flight, SSF_TLSC_UT_R8_FLIGHT_LEN);
    n += SSF_TLSC_UT_R8_FLIGHT_LEN;
    SSFSHA256(th, (uint32_t)n, h, sizeof(h));
    SSFTLSComputeFinished(SSF_HMAC_HASH_SHA256, _utR8CHsTraffic, 32u, h, 32u, vd, sizeof(vd));
    SSF_ASSERT(memcmp(&pt[4], vd, 32u) == 0);
}
#endif /* SSF_TLSC_UT_R8_FLIGHT */

#endif /* SSF_TLSC_UT_R8FLIGHT_H_INCLUDE */
