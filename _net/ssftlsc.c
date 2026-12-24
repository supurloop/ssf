/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsc.c                                                                                     */
/* Provides TLS 1.3 client handshake and encrypted transport implementation (RFC 8446).          */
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
#include <stddef.h>
#include <stdio.h>
#include "ssfassert.h"
#include "ssftlsc.h"
#include "ssfstr.h"
#include "ssfhkdf.h"
#include "ssfx25519.h"
#include "ssfmlkem.h"
#include "ssfecdsa.h"
#include "ssfrsa.h"
#include "ssfed25519.h"
#include "ssfmldsa.h"
#include "ssfx509.h"
#include "ssfasn1.h"
#include "ssfsha2.h"
#include "ssfprng.h"
#include "ssfrtc.h"
#include "ssfcrypt.h"
#include "ssfnet.h"
#include "ssfpem.h"

/* Max SNI hostname length (RFC 1035 DNS FQDN is 255 characters) */
#define SSF_TLSC_MAX_HOSTNAME_LEN (255u)

/* record_size_limit extension (RFC 8449 4): a TLSInnerPlaintext limit of 64..2^14+1 */
#define SSF_TLSC_EXT_RECORD_SIZE_LIMIT (28u)
#define SSF_TLSC_RSL_MIN (64u)
/* signature_algorithms_cert (RFC 8446 4.2.3): schemes for signatures in certificates */
#define SSF_TLSC_EXT_SIG_ALGS_CERT (50u)
/* cookie (RFC 8446 4.2.2): only in HelloRetryRequest and ClientHello2 */
#define SSF_TLSC_EXT_COOKIE (44u)
/* A warning: reported, the handshake goes on */
#define _SSF_TLSC_CERT_WARN(T, ...) \
    _SSF_TLS_TRACE(T, SSF_TLS_TRACE_WARN, SSF_TLS_TRACE_CERT, __VA_ARGS__)
/* An empty Certificate message: type, uint24 length 4, empty request context, empty list */
#define SSF_TLSC_EMPTY_CERT_LEN (8u)
#define SSF_TLSC_RSL_MAX (16384u + 1u)

/* The certificate chain limit is SSF_X509_CONFIG_MAX_CHAIN_DEPTH */
#ifdef SSF_TLS_CONFIG_MAX_CHAIN_DEPTH
#error SSF_TLS_CONFIG_MAX_CHAIN_DEPTH is not supported; ssftlsc uses SSF_X509_CONFIG_MAX_CHAIN_DEPTH.
#endif

/* The handshake scratch must hold the largest ClientHello, server key and client flight */
#if SSF_RSA_MAX_PUB_KEY_DER_SIZE > SSF_TLSC_CH_SIZE
#error SSF_TLSC_CH_SIZE is too small for the largest supported server RSA key.
#endif
#if (8u + SSF_RSA_MAX_SIG_SIZE + 4u + SSF_TLS_MAX_HASH_SIZE) > SSF_TLSC_CH_SIZE
#error SSF_TLSC_CH_SIZE is too small for an RSA CertificateVerify and Finished (mutual TLS).
#endif
#if (SSF_TLSC_CH1_MAX_NO_ALPN + 6u + SSF_TLS_CONFIG_MAX_ALPN_LEN) > SSF_TLSC_CH_SIZE
#error SSF_TLS_CONFIG_MAX_ALPN_LEN must be at most 217 for the ClientHello to fit.
#endif
/* Fixed part, ALPN, the longest ClientHello2 share and the promised cookie; an overestimate */
#if (SSF_TLSC_CONFIG_MAX_HRR_COOKIE != 0u) && \
    ((545u + SSF_TLSC_MLDSA_CH_EXTRA + 6u + SSF_TLS_CONFIG_MAX_ALPN_LEN + \
      SSF_TLSC_PQ_CH2_EXTRA + SSF_TLSC_COOKIE_CH2_EXTRA) > SSF_TLSC_CH_SIZE)
#error SSF_TLS_CONFIG_MAX_ALPN_LEN must be at most 217 with SSF_TLSC_CONFIG_MAX_HRR_COOKIE set.
#endif

/* Advertise, accept and use only the curves and RSA paddings compiled into this build */
#define _SSF_TLSC_P256 (SSF_EC_CONFIG_ENABLE_P256 == 1)
#define _SSF_TLSC_P384 (SSF_EC_CONFIG_ENABLE_P384 == 1)
/* Hybrid groups (RFC 10024): listed in supported_groups; the one with a ClientHello1 share */
#define _SSF_TLSC_XM (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 0u)
#define _SSF_TLSC_H256 (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u)
#define _SSF_TLSC_H384 (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u)
#define _SSF_TLSC_HYBRIDS (SSF_TLSC_PQ_NLISTED != 0u)
#define _SSF_TLSC_PQ_SHARE (SSF_TLSC_PQ_SHARE_LEN != 0u)
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u
#define _SSF_TLSC_PQ_SHARE_GROUP SSF_TLS_GROUP_X25519MLKEM768
#elif SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 2u
#define _SSF_TLSC_PQ_SHARE_GROUP SSF_TLS_GROUP_SECP256R1MLKEM768
#elif SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 2u
#define _SSF_TLSC_PQ_SHARE_GROUP SSF_TLS_GROUP_SECP384R1MLKEM1024
#endif
/* ClientHello1 with the hybrid share only (classical groups after an HRR) */
#define _SSF_TLSC_PQ_ONLY (SSF_TLSC_CONFIG_PQ_ONLY == 1u)
#define _SSF_TLSC_ECDSA_SIGN (SSF_ECDSA_CONFIG_ENABLE_SIGN == 1)
#define _SSF_TLSC_PSS ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1))
#define _SSF_TLSC_PKCS1 ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1))
/* ML-DSA authentication (draft-ietf-tls-mldsa-06): the sets built, and signing for mutual TLS */
#define _SSF_TLSC_MLDSA (SSF_TLSC_CONFIG_MLDSA != 0u)
#define _SSF_TLSC_MLDSA_SIGN (SSF_TLSC_CONFIG_MLDSA == 2u)
#define _SSF_TLSC_MLDSA44 (_SSF_TLSC_MLDSA && (SSF_MLDSA_CONFIG_ENABLE_44 == 1))
#define _SSF_TLSC_MLDSA65 (_SSF_TLSC_MLDSA && (SSF_MLDSA_CONFIG_ENABLE_65 == 1))
#define _SSF_TLSC_MLDSA87 (_SSF_TLSC_MLDSA && (SSF_MLDSA_CONFIG_ENABLE_87 == 1))
#if _SSF_TLSC_MLDSA
/* The sizes ssftlsc_opt.h and ssftlsc.h spell out are the module's */
typedef char _SSFTLSCMldsaPkSize_t[(SSF_TLSC_MLDSA_PK_SIZE == SSF_MLDSA_MAX_PK_SIZE) ? 1 : -1];
typedef char _SSFTLSCMldsaFlightSize_t[(SSF_TLSC_MLDSA_FLIGHT_SIZE ==
                                        (8u + SSF_MLDSA_MAX_SIG_SIZE + 4u +
                                         SSF_TLS_MAX_HASH_SIZE)) ? 1 : -1];
#endif

/* Secret scrubbing; unit-test builds report each wipe to _ssftlsrecScrubTestHook */
#define _SSF_TLSC_SCRUB_N(what, buf, len) SSFTLSRecScrub((what), (buf), (len))
#define _SSF_TLSC_SCRUB(buf) _SSF_TLSC_SCRUB_N(#buf, (buf), sizeof(buf))

/* Records the fatal alert for the first failure; _SSFTLSCFail sends it (RFC 8446 6). */
#define _SSF_TLSC_ALERT(s, desc) SSFTLSRecSetAlert(&(s)->rec, (desc))

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
/* Test hook state for _SSFTLSCInjectClientHelloForTest() */
static const uint8_t *_utInjectCH;
static size_t _utInjectCHLen;
static const uint8_t *_utInjectX25519;
static const uint8_t *_utInjectCH2;
static size_t _utInjectCH2Len;
static const uint8_t *_utInjectEC;
static const uint8_t *_utInjectSeed;
static const uint8_t *_utInjectHybridEc;

/* Test hook: flips a bit of the received server Finished verify_data */
bool _ssftlscUTCorruptServerFinished;
#endif

/* --------------------------------------------------------------------------------------------- */
/* Internal: binary encoding helpers (big-endian)                                                */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCPut16(uint8_t *bufOut, uint16_t v)
{ bufOut[0] = (uint8_t)(v >> 8); bufOut[1] = (uint8_t)v; return 2; }
static size_t _SSFTLSCPut24(uint8_t *bufOut, uint32_t v)
{ bufOut[0] = (uint8_t)(v >> 16); bufOut[1] = (uint8_t)(v >> 8); bufOut[2] = (uint8_t)v; return 3; }

static uint16_t _SSFTLSCGet16(const uint8_t *buf)
{ return (uint16_t)((((uint16_t)buf[0]) << 8) | ((uint16_t)buf[1])); }

/* --------------------------------------------------------------------------------------------- */
/* Internal: platform entropy                                                                    */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
/* Unit-test builds report each successful draw to this hook; false fails the draw */
bool (*_ssftlscEntropyTestHook)(const uint8_t *buf, size_t bufLen) = NULL;
#endif

static bool _SSFTLSCGetEntropy(uint8_t *bufOut, size_t bufLen)
{
    SSF_REQUIRE(bufOut != NULL);

    if (bufLen > 0xffffu) return false;
    if (!SSFPortGetEntropy(bufOut, (uint16_t)bufLen)) return false;
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
    /* Does a test hook fail the draw? */
    if ((_ssftlscEntropyTestHook != NULL) && (!_ssftlscEntropyTestHook(bufOut, bufLen)))
    { return false; }
#endif
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: writes public random bytes, never raw entropy, to bufOut; false if the draw fails.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCGetPublicRandom(uint8_t *bufOut, size_t bufLen)
{
    SSFPRNGContext_t prng;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    size_t n;

    SSF_REQUIRE(bufOut != NULL);

    if (!_SSFTLSCGetEntropy(seed, sizeof(seed))) return false;
    SSFPRNGInitContext(&prng, seed, sizeof(seed));
    _SSF_TLSC_SCRUB(seed);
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
/* Internal: true if hostStr[0..len) is an IPv6 literal: hex, ':' and '.', one ':' at least.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsIPv6Literal(const char *hostStr, size_t len)
{
    size_t i;
    bool hasColon = false;

    SSF_REQUIRE(hostStr != NULL);

    /* Hex digits, ':' and '.' (embedded IPv4) with at least one ':', then "%zone" */
    for (i = 0; (i < len) && (hostStr[i] != '%'); i++)
    {
        char c = hostStr[i];

        if (c == ':') { hasColon = true; continue; }
        /* Is it neither a hex digit nor a dot? */
        if (!(((c >= '0') && (c <= '9')) || ((c >= 'a') && (c <= 'f')) ||
              ((c >= 'A') && (c <= 'F')) || (c == '.')))
        { hasColon = false; break; }
    }
    return hasColon;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if hostStr[0..len) is four dot-separated decimal parts, each 0 to 255.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsIPv4Literal(const char *hostStr, size_t len)
{
    size_t i;
    uint32_t parts = 0;
    uint32_t digits = 0;
    uint32_t value = 0;

    SSF_REQUIRE(hostStr != NULL);

    /* Exactly four dot-separated decimal parts of 1-3 digits, each at most 255 */
    for (i = 0; i <= len; i++)
    {
        char c = (i < len) ? hostStr[i] : '.';

        /* Is it a digit? */
        if ((c >= '0') && (c <= '9'))
        {
            /* Yes, accumulate the part's value */
            if (++digits > 3u) return false;
            value = (value * 10u) + (uint32_t)(c - '0');
        }
        else if ((c == '.') && (digits > 0u) && (value <= 255u))
        {
            /* No, a dot ends a valid part */
            parts++;
            digits = 0;
            value = 0;
        }
        else
        {
            /* No, anything else is not an IPv4 literal */
            return false;
        }
    }
    return (parts == 4u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if hostStr is a literal IP address (no SNI may name it).               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsIPLiteral(const char *hostStr)
{
    size_t len = 0;

    SSF_REQUIRE(hostStr != NULL);

    /* Is it unterminated or empty? */
    if ((!SSFStrLen(hostStr, SSF_TLSC_MAX_HOST_SIZE, &len)) || (len == 0u)) return false;
    /* Is it an IPv6 literal? */
    if (_SSFTLSCIsIPv6Literal(hostStr, len)) return true;
    /* No, is it an IPv4 literal? */
    return _SSFTLSCIsIPv4Literal(hostStr, len);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if the ClientHello carries server_name: the host is no IP literal (RFC 6066 3).*/
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCSendsSni(const SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    return (s->host[0] != '\0') && (!_SSFTLSCIsIPLiteral(s->host));
}

#if _SSF_TLSC_MLDSA_SIGN
/* --------------------------------------------------------------------------------------------- */
/* Internal: true and the parameter set if scheme is the ML-DSA scheme of a set built.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCMldsaParam(uint16_t scheme, SSFMLDSAParam_t *paramOut)
{
    SSF_REQUIRE(paramOut != NULL);

    switch (scheme)
    {
#if _SSF_TLSC_MLDSA44
    case SSF_TLS_SIG_MLDSA44: *paramOut = SSF_MLDSA_PARAM_44; return true;
#endif
#if _SSF_TLSC_MLDSA65
    case SSF_TLS_SIG_MLDSA65: *paramOut = SSF_MLDSA_PARAM_65; return true;
#endif
#if _SSF_TLSC_MLDSA87
    case SSF_TLS_SIG_MLDSA87: *paramOut = SSF_MLDSA_PARAM_87; return true;
#endif
    default:                  return false;
    }
}
#endif /* _SSF_TLSC_MLDSA_SIGN */

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if a CertificateVerify scheme can be made with the leaf's key type.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCSchemeMatchesKey(uint16_t scheme, SSFTLSRecLeafKey_t key)
{
    /* Is it an ML-DSA scheme in a build that does not offer ML-DSA? */
    if (((scheme == SSF_TLS_SIG_MLDSA44) || (scheme == SSF_TLS_SIG_MLDSA65) ||
         (scheme == SSF_TLS_SIG_MLDSA87)) && (!_SSF_TLSC_MLDSA))
    {
        /* Yes */
        return false;
    }
    /* No */
    return SSFTLSRecSchemeMatchesKey(scheme, key);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if the client can sign a CertificateVerify with scheme and key type.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCSchemeCanSign(uint16_t scheme, SSFTLSRecLeafKey_t key)
{
    /* Is it an ECDSA scheme in a build without ECDSA signing? */
    if (((scheme == SSF_TLS_SIG_ECDSA_SECP256R1_SHA256) ||
         (scheme == SSF_TLS_SIG_ECDSA_SECP384R1_SHA384)) && (!_SSF_TLSC_ECDSA_SIGN))
    {
        /* Yes, the client can verify it but not produce it */
        return false;
    }
    /* Is it an ML-DSA scheme in a build without ML-DSA client signing? */
    if (((scheme == SSF_TLS_SIG_MLDSA44) || (scheme == SSF_TLS_SIG_MLDSA65) ||
         (scheme == SSF_TLS_SIG_MLDSA87)) && (!_SSF_TLSC_MLDSA_SIGN))
    {
        /* Yes, likewise */
        return false;
    }
    /* No */
    return _SSFTLSCSchemeMatchesKey(scheme, key);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: maps a private key type to the leaf key type its certificate carries.               */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSRecLeafKey_t _SSFTLSCPKeyLeafType(SSFPKeyType_t type)
{
    switch (type)
    {
    case SSF_PKEY_TYPE_RSA:     return SSF_TLSREC_LEAF_KEY_RSA;
    case SSF_PKEY_TYPE_P256:    return SSF_TLSREC_LEAF_KEY_P256;
    case SSF_PKEY_TYPE_P384:    return SSF_TLSREC_LEAF_KEY_P384;
    case SSF_PKEY_TYPE_ED25519: return SSF_TLSREC_LEAF_KEY_ED25519;
    case SSF_PKEY_TYPE_MLDSA44: return SSF_TLSREC_LEAF_KEY_MLDSA44;
    case SSF_PKEY_TYPE_MLDSA65: return SSF_TLSREC_LEAF_KEY_MLDSA65;
    case SSF_PKEY_TYPE_MLDSA87: return SSF_TLSREC_LEAF_KEY_MLDSA87;
    default:                    return SSF_TLSREC_LEAF_KEY_UNKNOWN;
    }
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
bool _SSFTLSCIsIPLiteralForTest(const char *hostStr) { return _SSFTLSCIsIPLiteral(hostStr); }
static bool _SSFTLSCSaveLeafKey(SSFTLSCSession_t *session, const uint8_t *der, uint32_t derLen);

uint8_t _SSFTLSCChainAlertForTest(SSFX509VerifyCode_t code) { return SSFTLSRecChainAlert(code); }
bool _SSFTLSCSaveLeafKeyForTest(SSFTLSCSession_t *session, const uint8_t *der, uint32_t derLen)
{
    return _SSFTLSCSaveLeafKey(session, der, derLen);
}

bool _SSFTLSCSchemeMatchesKeyForTest(uint16_t scheme, SSFTLSRecLeafKey_t key)
{
    return _SSFTLSCSchemeMatchesKey(scheme, key);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: bounded writer for building handshake messages; any write past cap clears ok.       */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint8_t *buf;
    size_t cap;
    size_t pos;
    bool ok;
} SSFTLSCWriter_t;

/* --------------------------------------------------------------------------------------------- */
/* Internal: appends bytes to a bounded writer                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCWBytes(SSFTLSCWriter_t *w, const void *data, size_t len)
{
    /* Has a write failed, or is there no room for this one? */
    if ((w->ok == false) || (len > (w->cap - w->pos))) { w->ok = false; return; }
    if (len > 0u) memcpy(&w->buf[w->pos], data, len);
    w->pos += len;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: appends a byte to a bounded writer                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCW8(SSFTLSCWriter_t *w, uint8_t v) { _SSFTLSCWBytes(w, &v, 1); }

/* --------------------------------------------------------------------------------------------- */
/* Internal: appends a big-endian uint16 to a bounded writer                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCW16(SSFTLSCWriter_t *w, uint16_t v)
{
    uint8_t b[2];

    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
    _SSFTLSCWBytes(w, b, sizeof(b));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the length of ALPN name, 1..255, or 0 if NULL, empty or longer (RFC 7301)   */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCAlpnLen(const char *nameOpt)
{
    size_t len;

    /* Is there no name, or one of more than 255 characters? */
    if ((nameOpt == NULL) || (!SSFStrLen(nameOpt, 256u, &len))) return 0;
    return len;
}

/* One key share for _SSFTLSCBuildClientHello(); pub NULL reserves len zero bytes at offset at */
typedef struct
{
    uint16_t group;
    const uint8_t *pub;
    uint16_t len;
    size_t at;                       /* Set by the builder: the key's offset in the ClientHello */
} SSFTLSCKeyShare_t;

/* --------------------------------------------------------------------------------------------- */
/* Internal: builds ClientHello1 or ClientHello2 into s->hsScratch.clientHello                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCBuildClientHello(SSFTLSCSession_t *s, const uint8_t random[32],
                                     const uint8_t *sid, uint8_t sidLen,
                                     SSFTLSCKeyShare_t *shares, uint8_t shareCount,
                                     const uint8_t *cookieExtOpt, uint16_t cookieExtLen)
{
    SSFTLSCWriter_t w;
    size_t extLenPos;
    size_t ksLen = 0;
    size_t hostLen = 0;
    uint8_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(random != NULL);
    SSF_REQUIRE((sid != NULL) || (sidLen == 0u));
    SSF_REQUIRE(sidLen <= 32u);
    SSF_REQUIRE((shares != NULL) || (shareCount == 0u));
    SSF_REQUIRE((cookieExtOpt != NULL) || (cookieExtLen == 0u));
    for (i = 0; i < shareCount; i++) ksLen += 4u + shares[i].len;
    (void)SSFStrLen(s->host, sizeof(s->host), &hostLen);     /* Validated by open() */

    w.buf = s->hsScratch.clientHello;
    w.cap = sizeof(s->hsScratch.clientHello);
    w.pos = 0;
    w.ok = true;

    _SSFTLSCW8(&w, SSF_TLS_HS_CLIENT_HELLO);
    _SSFTLSCW8(&w, 0); _SSFTLSCW16(&w, 0);                          /* Length, patched below */
    _SSFTLSCW16(&w, SSF_TLS_VERSION_12);                            /* legacy_version */
    _SSFTLSCWBytes(&w, random, 32);
    _SSFTLSCW8(&w, sidLen);
    _SSFTLSCWBytes(&w, sid, sidLen);
    /* cipher_suites in preference order (see _net/README.md) */
    _SSFTLSCW16(&w, 8);
    _SSFTLSCW16(&w, SSF_TLS_CS_CHACHA20_POLY1305_SHA256);
    _SSFTLSCW16(&w, SSF_TLS_CS_AES_128_GCM_SHA256);
    _SSFTLSCW16(&w, SSF_TLS_CS_AES_256_GCM_SHA384);
    _SSFTLSCW16(&w, SSF_TLS_CS_AES_128_CCM_SHA256);
    _SSFTLSCW8(&w, 1); _SSFTLSCW8(&w, 0);                           /* legacy_compression_methods */
    extLenPos = w.pos;
    _SSFTLSCW16(&w, 0);                                             /* Extensions length, patched */

    _SSFTLSCW16(&w, SSF_TLS_EXT_SUPPORTED_VERSIONS);                /* TLS 1.3 only */
    _SSFTLSCW16(&w, 3); _SSFTLSCW8(&w, 2); _SSFTLSCW16(&w, SSF_TLS_VERSION_13);

    /* Only groups and schemes this build can compute are offered (counts fixed at build time) */
#define _SSF_TLSC_NGROUPS (1u + SSF_TLSC_PQ_NLISTED + (_SSF_TLSC_P256 ? 1u : 0u) + \
                           (_SSF_TLSC_P384 ? 1u : 0u))
#define _SSF_TLSC_NSIGALGS ((_SSF_TLSC_P256 ? 1u : 0u) + (_SSF_TLSC_P384 ? 1u : 0u) + \
                            (_SSF_TLSC_PSS ? 2u : 0u) + (_SSF_TLSC_PKCS1 ? 3u : 0u) + 1u + \
                            (SSF_TLSC_MLDSA_CH_EXTRA / 2u))
    _SSFTLSCW16(&w, SSF_TLS_EXT_SUPPORTED_GROUPS);
    _SSFTLSCW16(&w, (uint16_t)(2u + (2u * _SSF_TLSC_NGROUPS)));
    _SSFTLSCW16(&w, (uint16_t)(2u * _SSF_TLSC_NGROUPS));
    /* The hybrid with the ClientHello1 share preferred, then the others (RFC 10024 order) */
#if _SSF_TLSC_PQ_SHARE
    _SSFTLSCW16(&w, _SSF_TLSC_PQ_SHARE_GROUP);
#endif
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 1u
    _SSFTLSCW16(&w, SSF_TLS_GROUP_X25519MLKEM768);
#endif
#if SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 1u
    _SSFTLSCW16(&w, SSF_TLS_GROUP_SECP256R1MLKEM768);
#endif
#if SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 1u
    _SSFTLSCW16(&w, SSF_TLS_GROUP_SECP384R1MLKEM1024);
#endif
    _SSFTLSCW16(&w, SSF_TLS_GROUP_X25519);
#if _SSF_TLSC_P256
    _SSFTLSCW16(&w, SSF_TLS_GROUP_SECP256R1);
#endif
#if _SSF_TLSC_P384
    _SSFTLSCW16(&w, SSF_TLS_GROUP_SECP384R1);
#endif

    _SSFTLSCW16(&w, SSF_TLS_EXT_SIGNATURE_ALGS);
    _SSFTLSCW16(&w, (uint16_t)(2u + (2u * _SSF_TLSC_NSIGALGS)));
    _SSFTLSCW16(&w, (uint16_t)(2u * _SSF_TLSC_NSIGALGS));
    /* ML-DSA first, smallest (cheapest to verify) set first */
#if _SSF_TLSC_MLDSA44
    _SSFTLSCW16(&w, SSF_TLS_SIG_MLDSA44);
#endif
#if _SSF_TLSC_MLDSA65
    _SSFTLSCW16(&w, SSF_TLS_SIG_MLDSA65);
#endif
#if _SSF_TLSC_MLDSA87
    _SSFTLSCW16(&w, SSF_TLS_SIG_MLDSA87);
#endif
#if _SSF_TLSC_P256
    _SSFTLSCW16(&w, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
#endif
#if _SSF_TLSC_P384
    _SSFTLSCW16(&w, SSF_TLS_SIG_ECDSA_SECP384R1_SHA384);
#endif
#if _SSF_TLSC_PSS
    _SSFTLSCW16(&w, SSF_TLS_SIG_RSA_PSS_RSAE_SHA256);
    _SSFTLSCW16(&w, SSF_TLS_SIG_RSA_PSS_RSAE_SHA384);
#endif
#if _SSF_TLSC_PKCS1
    /* rsa_pkcs1_*: certificate signatures only, never accepted in CertificateVerify */
    _SSFTLSCW16(&w, SSF_TLS_SIG_RSA_PKCS1_SHA256);
    _SSFTLSCW16(&w, SSF_TLS_SIG_RSA_PKCS1_SHA384);
    _SSFTLSCW16(&w, SSF_TLS_SIG_RSA_PKCS1_SHA512);
#endif
    _SSFTLSCW16(&w, SSF_TLS_SIG_ED25519);
#undef _SSF_TLSC_NGROUPS
#undef _SSF_TLSC_NSIGALGS

    _SSFTLSCW16(&w, SSF_TLS_EXT_KEY_SHARE);
    _SSFTLSCW16(&w, (uint16_t)(2u + ksLen)); _SSFTLSCW16(&w, (uint16_t)ksLen);
    for (i = 0; i < shareCount; i++)
    {
        _SSFTLSCW16(&w, shares[i].group);
        _SSFTLSCW16(&w, shares[i].len);
        shares[i].at = w.pos;
        /* Is the key written later by the caller? */
        if (shares[i].pub == NULL)
        {
            /* Yes, reserve it */
            if ((w.cap - w.pos) < shares[i].len) w.ok = false;
            else { memset(&w.buf[w.pos], 0, shares[i].len); w.pos += shares[i].len; }
        }
        else
        {
            /* No, write it now */
            _SSFTLSCWBytes(&w, shares[i].pub, shares[i].len);
        }
    }

    /* psk_dhe_ke, for servers that insist on it */
    _SSFTLSCW16(&w, SSF_TLS_EXT_PSK_KEY_EXCHANGE);
    _SSFTLSCW16(&w, 2); _SSFTLSCW8(&w, 1); _SSFTLSCW8(&w, 1);

    /* record_size_limit (RFC 8449 4): the receive buffer's TLSInnerPlaintext size, always sent */
    _SSFTLSCW16(&w, SSF_TLSC_EXT_RECORD_SIZE_LIMIT);
    _SSFTLSCW16(&w, 2); _SSFTLSCW16(&w, (uint16_t)(SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u));

    /* Is there a HelloRetryRequest cookie to echo unchanged (RFC 8446 4.2.2)? */
    if (cookieExtOpt != NULL)
    {
        _SSFTLSCW16(&w, 44u);
        _SSFTLSCW16(&w, cookieExtLen);
        _SSFTLSCWBytes(&w, cookieExtOpt, cookieExtLen);
    }

    /* Is the host a name, as server_name may not carry an IP literal (RFC 6066 3)? */
    if (_SSFTLSCSendsSni(s))
    {
        _SSFTLSCW16(&w, SSF_TLS_EXT_SERVER_NAME);
        _SSFTLSCW16(&w, (uint16_t)(5u + hostLen)); _SSFTLSCW16(&w, (uint16_t)(3u + hostLen));
        _SSFTLSCW8(&w, 0);
        _SSFTLSCW16(&w, (uint16_t)hostLen);
        _SSFTLSCWBytes(&w, s->host, hostLen);
    }

    /* Is ALPN set (RFC 7301 3.1), its list already bounded by SSFTLSCSetALPN()? */
    if (s->alpnCount != 0u)
    {
        size_t listLen = 0;

        for (i = 0; i < s->alpnCount; i++) listLen += 1u + _SSFTLSCAlpnLen(s->alpnProtos[i]);
        _SSFTLSCW16(&w, SSF_TLS_EXT_ALPN);
        _SSFTLSCW16(&w, (uint16_t)(2u + listLen)); _SSFTLSCW16(&w, (uint16_t)listLen);
        for (i = 0; i < s->alpnCount; i++)
        {
            size_t n = _SSFTLSCAlpnLen(s->alpnProtos[i]);

            _SSFTLSCW8(&w, (uint8_t)n);
            _SSFTLSCWBytes(&w, s->alpnProtos[i], n);
        }
    }

    /* Did it not fit the buffer, or are the extensions over their length field? */
    if ((w.ok == false) || (((w.pos - extLenPos) - 2u) > 0xffffu)) return false;
    _SSFTLSCPut16(&w.buf[extLenPos], (uint16_t)((w.pos - extLenPos) - 2u));
    _SSFTLSCPut24(&w.buf[1], (uint32_t)(w.pos - 4u));
    s->hsScratchLen = w.pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the exact key_exchange length for a group's key share, else 0.              */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFTLSCKeyShareLen(uint16_t group)
{
    if (group == SSF_TLS_GROUP_X25519) return 32u;
    if (group == SSF_TLS_GROUP_SECP256R1) return 65u;    /* Uncompressed SEC 1 point */
    if (group == SSF_TLS_GROUP_SECP384R1) return 97u;
#if _SSF_TLSC_XM
    if (group == SSF_TLS_GROUP_X25519MLKEM768) return (SSF_MLKEM_768_CT_SIZE + 32u);
#endif
#if _SSF_TLSC_H256
    if (group == SSF_TLS_GROUP_SECP256R1MLKEM768) return (65u + SSF_MLKEM_768_CT_SIZE);
#endif
#if _SSF_TLSC_H384
    if (group == SSF_TLS_GROUP_SECP384R1MLKEM1024) return (97u + SSF_MLKEM_1024_CT_SIZE);
#endif
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if the latest ClientHello carried a key share for group.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCKeyShareOffered(const SSFTLSCSession_t *s, uint16_t group)
{
    SSF_REQUIRE(s != NULL);

    if (s->hrrGroup != 0u) return (group == s->hrrGroup);
#if _SSF_TLSC_PQ_SHARE
    if (group == _SSF_TLSC_PQ_SHARE_GROUP) return true;
#endif
#if !_SSF_TLSC_PQ_ONLY
    if (group == SSF_TLS_GROUP_X25519) return true;
#if _SSF_TLSC_P384
    if (group == SSF_TLS_GROUP_SECP384R1) return true;
#endif
#endif
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if group is in the ClientHello supported_groups list.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCGroupSupported(uint16_t group)
{
    if (group == SSF_TLS_GROUP_X25519) return true;
#if _SSF_TLSC_XM
    if (group == SSF_TLS_GROUP_X25519MLKEM768) return true;
#endif
#if _SSF_TLSC_H256
    if (group == SSF_TLS_GROUP_SECP256R1MLKEM768) return true;
#endif
#if _SSF_TLSC_H384
    if (group == SSF_TLS_GROUP_SECP384R1MLKEM1024) return true;
#endif
#if _SSF_TLSC_P256
    if (group == SSF_TLS_GROUP_SECP256R1) return true;
#endif
#if _SSF_TLSC_P384
    if (group == SSF_TLS_GROUP_SECP384R1) return true;
#endif
    return false;
}

#if _SSF_TLSC_HYBRIDS
/* A hybrid group's parts (RFC 10024 4): X25519MLKEM768 has ML-KEM first, the others the point */
typedef struct
{
    SSFMLKEMParam_t kem;
    uint16_t ekSize;
    uint8_t ecSize;                  /* ECDH private key bytes, 0 = X25519MLKEM768 */
    SSFECCurve_t curve;
} SSFTLSCHybrid_t;

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true and the parts if group is a hybrid this build lists, else false.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCHybrid(uint16_t group, SSFTLSCHybrid_t *hyOut)
{
    SSF_REQUIRE(hyOut != NULL);

#if _SSF_TLSC_XM
    if (group == SSF_TLS_GROUP_X25519MLKEM768)
    {
        hyOut->kem = SSF_MLKEM_PARAM_768; hyOut->ekSize = SSF_MLKEM_768_EK_SIZE; hyOut->ecSize = 0u;
        hyOut->curve = SSF_EC_CURVE_P256;                                  /* Unused */
        return true;
    }
#endif
#if _SSF_TLSC_H256
    if (group == SSF_TLS_GROUP_SECP256R1MLKEM768)
    {
        hyOut->kem = SSF_MLKEM_PARAM_768; hyOut->ekSize = SSF_MLKEM_768_EK_SIZE;
        hyOut->ecSize = 32u; hyOut->curve = SSF_EC_CURVE_P256;
        return true;
    }
#endif
#if _SSF_TLSC_H384
    if (group == SSF_TLS_GROUP_SECP384R1MLKEM1024)
    {
        hyOut->kem = SSF_MLKEM_PARAM_1024; hyOut->ekSize = SSF_MLKEM_1024_EK_SIZE;
        hyOut->ecSize = 48u; hyOut->curve = SSF_EC_CURVE_P384;
        return true;
    }
#endif
    return false;
}

/* The ECDHE part's length in a share: X25519 32, else the uncompressed point */
#define _SSF_TLSC_HY_EC_LEN(hy) (((hy)->ecSize == 0u) ? 32u : ((2u * (hy)->ecSize) + 1u))

/* --------------------------------------------------------------------------------------------- */
/* Internal: writes a hybrid key_exchange (RFC 10024 4.1) to kxOut, its new keys to the others.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCHybridShare(const SSFTLSCHybrid_t *hy, uint8_t *kxOut, uint8_t *ecPrivOut,
                                const uint8_t *xPub, uint8_t *seedOut)
{
    uint8_t priv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    size_t pubLen = 0;
    bool ok;

    SSF_REQUIRE(hy != NULL);
    SSF_REQUIRE(kxOut != NULL);
    SSF_REQUIRE(seedOut != NULL);

    /* Is it X25519MLKEM768? */
    if (hy->ecSize == 0u)
    {
        /* Yes, ek then the X25519 public key given, whose private key the caller holds */
        SSF_REQUIRE(xPub != NULL);
        if (!SSFMLKEMKeyGen(hy->kem, kxOut, hy->ekSize, seedOut)) return false;
        memcpy(&kxOut[hy->ekSize], xPub, 32u);
        return true;
    }
    /* No, the ECDHE point then ek */
    SSF_REQUIRE(ecPrivOut != NULL);
    ok = SSFECDSAKeyGen(hy->curve, priv, sizeof(priv), kxOut, _SSF_TLSC_HY_EC_LEN(hy), &pubLen) &&
         (pubLen == _SSF_TLSC_HY_EC_LEN(hy));
    if (ok) memcpy(ecPrivOut, priv, hy->ecSize);
    _SSF_TLSC_SCRUB(priv);
    return (ok && SSFMLKEMKeyGen(hy->kem, &kxOut[_SSF_TLSC_HY_EC_LEN(hy)], hy->ekSize, seedOut));
}
#endif /* _SSF_TLSC_HYBRIDS */

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if group is a hybrid this build lists.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsHybrid(uint16_t group)
{
#if _SSF_TLSC_HYBRIDS
    SSFTLSCHybrid_t hy;

    return _SSFTLSCHybrid(group, &hy);
#else
    (void)group;
    return false;
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: false only if a ServerHello body's framing shows it did not negotiate TLS 1.3       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCShHasVersions(const uint8_t *body, size_t bodyLen)
{
    size_t pos = 2u + 32u;
    size_t extEnd;
    size_t eLen;

    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(bodyLen >= 35u);

    pos += ((1u + ((size_t)body[pos])) + 2u) + 1u;    /* session id, cipher suite, compression */
    if (pos == bodyLen) return false;                 /* No extension block */
    if ((pos + 2u) > bodyLen) return true;
    extEnd = (pos + 2u) + ((size_t)_SSFTLSCGet16(&body[pos]));
    if (extEnd != bodyLen) return true;
    for (pos += 2u; pos < extEnd; pos += (4u + eLen))
    {
        if ((extEnd - pos) < 4u) return true;
        if (_SSFTLSCGet16(&body[pos]) == SSF_TLS_EXT_SUPPORTED_VERSIONS) return true;
        eLen = (size_t)_SSFTLSCGet16(&body[pos + 2u]);
        if (eLen > ((extEnd - pos) - 4u)) return true; /* Overrun: malformed */
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if eType is one of the extensions this client recognizes in any message.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsKnownExt(uint16_t eType)
{
    static const uint16_t known[] = {
        SSF_TLS_EXT_SERVER_NAME, SSF_TLS_EXT_SUPPORTED_GROUPS, SSF_TLSC_EXT_RECORD_SIZE_LIMIT,
        SSF_TLS_EXT_ALPN, SSF_TLS_EXT_SUPPORTED_VERSIONS, SSF_TLS_EXT_KEY_SHARE,
        SSF_TLS_EXT_SIGNATURE_ALGS, SSF_TLS_EXT_PSK_KEY_EXCHANGE, SSF_TLSC_EXT_COOKIE,
        SSF_TLSC_EXT_SIG_ALGS_CERT
    };
    size_t i;

    for (i = 0; i < (sizeof(known) / sizeof(known[0])); i++)
    {
        if (known[i] == eType) return true;
    }
    return false;
}

#define _SSF_TLSC_SH_REJECT(s, what, alert) do { \
    SSF_TLS_TRACE_HS_ERROR(&(s)->rec.trace, "ServerHello rejected: %s%s", (what), \
                           isHrr ? " (HelloRetryRequest)" : ""); \
    _SSF_TLSC_ALERT((s), (alert)); \
    return false; } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Internal: refuses a ServerHello from TLS 1.2 or earlier, or with legacy_version not 0x0303.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCCheckSHVersion(SSFTLSCSession_t *s, const uint8_t *body, size_t bodyLen,
                                   bool isHrr)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(bodyLen >= (2u + 32u + 1u));
    (void)isHrr;                        /* Read only by _SSF_TLSC_SH_REJECT's trace */

    /* Did a server that does not know supported_versions answer with TLS 1.2 or earlier? */
    if (!_SSFTLSCShHasVersions(body, bodyLen))
    {
        /* Yes, does its random end with a downgrade sentinel (4.1.3)? */
        if ((memcmp(&body[2u + 24u], "DOWNGRD", 7u) == 0) && (body[2u + 31u] <= 1u))
        {
            /* Yes, a TLS 1.3 server's sign of an attacker's downgrade */
            _SSF_TLSC_SH_REJECT(s, "downgrade sentinel in ServerHello.random",
                                SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        }
        /* No */
        _SSF_TLSC_SH_REJECT(s, "the server negotiated TLS 1.2 or earlier; TLS 1.3 is required",
                            SSF_TLS_ALERT_PROTOCOL_VERSION);
    }
    /* Is legacy_version other than 0x0303, the value TLS 1.3 requires (RFC 9846 4.2.3)? */
    if ((body[0] != 0x03u) || (body[1] != 0x03u))
    {
        _SSF_TLSC_SH_REJECT(s, "legacy_version is not 0x0303", SSF_TLS_ALERT_PROTOCOL_VERSION);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: takes cipher suite cs: one this client runs, after an HRR the HRR's (4.1.4).        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeSuite(SSFTLSCSession_t *s, uint16_t cs, bool isHrr)
{
    SSF_REQUIRE(s != NULL);
    (void)isHrr;                        /* Read only by _SSF_TLSC_SH_REJECT's trace */

    switch (cs)
    {
    case SSF_TLS_CS_AES_128_GCM_SHA256:
        s->rec.hash = SSF_HMAC_HASH_SHA256; s->rec.hashLen = 32; s->rec.keyLen = 16; break;
    case SSF_TLS_CS_AES_256_GCM_SHA384:
        s->rec.hash = SSF_HMAC_HASH_SHA384; s->rec.hashLen = 48; s->rec.keyLen = 32; break;
    case SSF_TLS_CS_CHACHA20_POLY1305_SHA256:
        s->rec.hash = SSF_HMAC_HASH_SHA256; s->rec.hashLen = 32; s->rec.keyLen = 32; break;
    case SSF_TLS_CS_AES_128_CCM_SHA256:
        s->rec.hash = SSF_HMAC_HASH_SHA256; s->rec.hashLen = 32; s->rec.keyLen = 16; break;
    default:
        _SSF_TLSC_SH_REJECT(s, "cipher suite", SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    /* Is it other than the suite an HRR chose? */
    if ((s->hrrSuite != 0u) && (cs != s->hrrSuite))
    { _SSF_TLSC_SH_REJECT(s, "cipher suite changed after HRR", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
    s->rec.cipherSuite = cs;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads a ServerHello's fixed fields up to its extensions; *posOut is then there.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCParseSHHead(SSFTLSCSession_t *s, const uint8_t *body, size_t bodyLen,
                                bool isHrr, size_t *posOut)
{
    size_t pos;
    uint8_t sidLen;
    const uint8_t *chSid;
    uint8_t chSidLen;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(posOut != NULL);

    /* legacy_version (0x0303; the version is in supported_versions, 4.2.1) + random */
    if (bodyLen < (2u + 32u + 1u))
    { _SSF_TLSC_SH_REJECT(s, "too short", SSF_TLS_ALERT_DECODE_ERROR); }
    pos = 2u + 32u;
    if (!_SSFTLSCCheckSHVersion(s, body, bodyLen, isHrr)) return false;

    /* legacy_session_id_echo MUST equal the ClientHello legacy_session_id (4.1.3) */
    sidLen = body[pos++];
    chSidLen = s->hsScratch.clientHello[38];
    chSid = &s->hsScratch.clientHello[39];
    /* Is it longer than a session id may be, or than the message? */
    if ((sidLen > 32u) || ((pos + sidLen) > bodyLen))
    { _SSF_TLSC_SH_REJECT(s, "session id length", SSF_TLS_ALERT_DECODE_ERROR); }
    /* Is it not the one sent? */
    if ((sidLen != chSidLen) || (memcmp(&body[pos], chSid, sidLen) != 0))
    { _SSF_TLSC_SH_REJECT(s, "session id echo mismatch", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
    pos += sidLen;

    /* cipher_suite: one we can run; after an HRR, the one the HRR chose (4.1.4) */
    if ((((pos + 2u) + 1u) + 2u) > bodyLen)
    { _SSF_TLSC_SH_REJECT(s, "truncated", SSF_TLS_ALERT_DECODE_ERROR); }
    if (!_SSFTLSCTakeSuite(s, _SSFTLSCGet16(&body[pos]), isHrr)) return false;
    pos += 2;

    /* legacy_compression_method MUST be 0 (4.1.3) */
    if (body[pos++] != 0u)
    { _SSF_TLSC_SH_REJECT(s, "compression method", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
    *posOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads a ServerHello / HRR key_share at ext; false with the alert set if refused.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCParseSHKeyShare(SSFTLSCSession_t *s, const uint8_t *ext, uint16_t eLen,
                                    bool isHrr, bool *hasInOut, const uint8_t **serverPubKeyOutOpt,
                                    size_t *serverPubKeyLenOutOpt, uint16_t *serverGroupOut)
{
    uint16_t group;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(hasInOut != NULL);
    SSF_REQUIRE(serverGroupOut != NULL);

    if (*hasInOut)
    { _SSF_TLSC_SH_REJECT(s, "duplicate key_share", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
    *hasInOut = true;
    if (eLen < 2u) _SSF_TLSC_SH_REJECT(s, "key_share length", SSF_TLS_ALERT_DECODE_ERROR);
    group = _SSFTLSCGet16(ext);
    /* Is it a HelloRetryRequest? */
    if (isHrr)
    {
        /* Yes, selected_group only, supported and without a share already sent (4.2.8) */
        if (eLen != 2u)
        { _SSF_TLSC_SH_REJECT(s, "key_share length", SSF_TLS_ALERT_DECODE_ERROR); }
        if (!_SSFTLSCGroupSupported(group))
        { _SSF_TLSC_SH_REJECT(s, "group not offered", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
        if (_SSFTLSCKeyShareOffered(s, group))
        { _SSF_TLSC_SH_REJECT(s, "group already has a key share",
                              SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
    }
    else
    {
        /* No, one share for a group the ClientHello sent a share for (4.2.8) */
        uint16_t kLen;

        if (eLen < 4u)
        { _SSF_TLSC_SH_REJECT(s, "key_share length", SSF_TLS_ALERT_DECODE_ERROR); }
        kLen = _SSFTLSCGet16(&ext[2]);
        if (eLen != (4u + kLen))
        { _SSF_TLSC_SH_REJECT(s, "key_share length", SSF_TLS_ALERT_DECODE_ERROR); }
        if (!_SSFTLSCKeyShareOffered(s, group))
        { _SSF_TLSC_SH_REJECT(s, "group not offered", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
        if (kLen != _SSFTLSCKeyShareLen(group))
        { _SSF_TLSC_SH_REJECT(s, "key share size", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
        if (serverPubKeyOutOpt != NULL) *serverPubKeyOutOpt = &ext[4];
        if (serverPubKeyLenOutOpt != NULL) *serverPubKeyLenOutOpt = kLen;
    }
    *serverGroupOut = group;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads an HRR cookie at ext (4.2.2); false with the alert set if refused.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeCookie(SSFTLSCSession_t *s, const uint8_t *ext, uint16_t eLen,
                               bool isHrr, bool *hasInOut, const uint8_t **cookieOutOpt,
                               uint16_t *cookieLenOutOpt)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(hasInOut != NULL);
    (void)isHrr;                        /* Read only by _SSF_TLSC_SH_REJECT's trace */

    if (*hasInOut)
    { _SSF_TLSC_SH_REJECT(s, "duplicate cookie", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
    *hasInOut = true;
    /* Is it empty, or does its length not fill the extension? */
    if ((eLen < 3u) || (_SSFTLSCGet16(ext) != (uint16_t)(eLen - 2u)))
    { _SSF_TLSC_SH_REJECT(s, "cookie length", SSF_TLS_ALERT_DECODE_ERROR); }
    if (cookieOutOpt != NULL) *cookieOutOpt = ext;            /* Whole extension_data */
    if (cookieLenOutOpt != NULL) *cookieLenOutOpt = eLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads a ServerHello supported_versions at ext: exactly TLS 1.3 (4.2.1), once.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeSHVersion(SSFTLSCSession_t *s, const uint8_t *ext, uint16_t eLen,
                                  bool isHrr, bool *hasInOut)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(hasInOut != NULL);
    (void)isHrr;                        /* Read only by _SSF_TLSC_SH_REJECT's trace */

    if (*hasInOut)
    { _SSF_TLSC_SH_REJECT(s, "duplicate supported_versions", SSF_TLS_ALERT_ILLEGAL_PARAMETER); }
    *hasInOut = true;
    /* Is it anything but TLS 1.3? */
    if ((eLen != 2u) || (_SSFTLSCGet16(ext) != SSF_TLS_VERSION_13))
    {
        _SSF_TLSC_SH_REJECT(s, "supported_versions is not TLS 1.3",
                            SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true for an HRR with only a cookie, else refuses the missing key_share.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeNoKeyShare(SSFTLSCSession_t *s, bool isHrr, bool hasCookie)
{
    SSF_REQUIRE(s != NULL);

    /* Is it an HRR with only a cookie: ClientHello1's key shares stand (4.1.4, 4.2.2)? */
    if (isHrr && hasCookie) return true;
    /* No, an HRR that changes nothing (4.1.4), or a ServerHello without one (4.2.8) */
    _SSF_TLSC_SH_REJECT(s, "missing key_share", isHrr ? SSF_TLS_ALERT_ILLEGAL_PARAMETER :
                        SSF_TLS_ALERT_MISSING_EXTENSION);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: validates and parses a ServerHello or HelloRetryRequest body (RFC 8446 4.1.3-4.2)   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCParseServerHello(SSFTLSCSession_t *s, const uint8_t *body, size_t bodyLen,
                                     bool isHrr, const uint8_t **serverPubKeyOutOpt,
                                     size_t *serverPubKeyLenOutOpt, uint16_t *serverGroupOut,
                                     const uint8_t **cookieOutOpt,
                                     uint16_t *cookieLenOutOpt)
{
    size_t pos = 0;
    size_t extEnd;
    bool hasVersions = false;
    bool hasKeyShare = false;
    bool hasCookie = false;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(serverGroupOut != NULL);

    if (serverPubKeyOutOpt != NULL) *serverPubKeyOutOpt = NULL;
    if (serverPubKeyLenOutOpt != NULL) *serverPubKeyLenOutOpt = 0;
    if (cookieOutOpt != NULL) *cookieOutOpt = NULL;
    if (cookieLenOutOpt != NULL) *cookieLenOutOpt = 0;
    *serverGroupOut = 0;

    /* The fixed fields: version, random, session id echo, suite, compression */
    if (!_SSFTLSCParseSHHead(s, body, bodyLen, isHrr, &pos)) return false;

    /* extensions: the list must fill the rest of the body exactly */
    extEnd = (pos + 2u) + _SSFTLSCGet16(&body[pos]);
    pos += 2;
    if (extEnd != bodyLen) _SSF_TLSC_SH_REJECT(s, "extensions length", SSF_TLS_ALERT_DECODE_ERROR);

    while (pos < extEnd)
    {
        uint16_t eType;
        uint16_t eLen;

        if ((pos + 4u) > extEnd)
        { _SSF_TLSC_SH_REJECT(s, "extension header", SSF_TLS_ALERT_DECODE_ERROR); }
        eType = _SSFTLSCGet16(&body[pos]);
        eLen = _SSFTLSCGet16(&body[pos + 2u]);
        pos += 4;
        if (eLen > (extEnd - pos))
        { _SSF_TLSC_SH_REJECT(s, "extension length", SSF_TLS_ALERT_DECODE_ERROR); }

        /* Is it supported_versions? */
        if (eType == SSF_TLS_EXT_SUPPORTED_VERSIONS)
        {
            /* Yes, the selected version must be exactly TLS 1.3 (4.2.1) */
            if (!_SSFTLSCTakeSHVersion(s, &body[pos], eLen, isHrr, &hasVersions)) return false;
        }
        else if (eType == SSF_TLS_EXT_KEY_SHARE)
        {
            /* No, key_share */
            if (!_SSFTLSCParseSHKeyShare(s, &body[pos], eLen, isHrr, &hasKeyShare,
                                         serverPubKeyOutOpt, serverPubKeyLenOutOpt, serverGroupOut))
            { return false; }
        }
        else if (isHrr && (eType == SSF_TLSC_EXT_COOKIE))
        {
            /* No, an HRR cookie (4.2.2) */
            if (!_SSFTLSCTakeCookie(s, &body[pos], eLen, isHrr, &hasCookie, cookieOutOpt,
                                    cookieLenOutOpt))
            { return false; }
        }
        /* signature_algorithms_cert is not in this set: it falls to unsolicited below */
        else if (_SSFTLSCIsKnownExt(eType) && (eType != SSF_TLSC_EXT_SIG_ALGS_CERT))
        {
            /* No, recognized but not allowed in this message (4.2) */
            _SSF_TLSC_SH_REJECT(s, "extension not allowed here", SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        }
        else
        {
            /* No, unsolicited; pre_shared_key included as no PSK is offered (4.2) */
            _SSF_TLSC_SH_REJECT(s, "unsolicited extension", SSF_TLS_ALERT_UNSUPPORTED_EXT);
        }
        pos += eLen;
    }

    /* Is key_share missing? */
    if (!hasKeyShare)
    {
        /* Yes */
        return _SSFTLSCTakeNoKeyShare(s, isHrr, hasCookie);
    }
    return true;
}

#undef _SSF_TLSC_SH_REJECT

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
/* Test hook: replays a fixed RFC 8448 trace for the next ClientHello1; NULL clears              */
void _SSFTLSCInjectClientHelloForTest(const uint8_t *chOpt, size_t chLen,
                                      const uint8_t *x25519PrivOpt)
{
    SSF_REQUIRE(chLen <= SSF_TLSC_CH_SIZE);
    SSF_REQUIRE((chOpt == NULL) == (x25519PrivOpt == NULL));
    _utInjectCH = chOpt;
    _utInjectCHLen = chLen;
    _utInjectX25519 = x25519PrivOpt;
}

/* Test hook: sets the ML-KEM seed for the next injected ClientHello1 or 2; NULL clears          */
void _SSFTLSCInjectMlkemSeedForTest(const uint8_t *seedOpt)
{
    _utInjectSeed = seedOpt;
}

/* Test hook: sets the hybrid's ECDH key for the next injected ClientHello1; NULL clears         */
void _SSFTLSCInjectHybridEcForTest(const uint8_t *ecPrivOpt)
{
    _utInjectHybridEc = ecPrivOpt;
}

/* Test hook: replays a fixed HelloRetryRequest trace for the next ClientHello2; NULL clears     */
void _SSFTLSCInjectClientHello2ForTest(const uint8_t *ch2Opt, size_t ch2Len,
                                       const uint8_t *ecPrivOpt)
{
    SSF_REQUIRE(ch2Len <= SSF_TLSC_CH_SIZE);
    SSF_REQUIRE((ch2Opt == NULL) == (ecPrivOpt == NULL));
    _utInjectCH2 = ch2Opt;
    _utInjectCH2Len = ch2Len;
    _utInjectEC = ecPrivOpt;
}

/* Test hook: builds a ClientHello1, then parses body as a ServerHello or HelloRetryRequest      */
bool _SSFTLSCParseServerHelloExForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                       size_t bodyLen, bool isHrr, uint16_t hrrGroup,
                                       uint16_t hrrSuite, uint8_t *alertOut, uint16_t *groupOut,
                                       uint8_t *pubOut, size_t *pubLenOut,
                                       const uint8_t **cookieOut, uint16_t *cookieLenOut)
{
    static uint8_t p384Pub[97];
    const uint8_t *pub = NULL;
    uint8_t random[32];
    uint8_t sid[32];
    uint8_t x25519Pub[32];
    SSFTLSCKeyShare_t shares[2];
    bool ok;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(alertOut != NULL);
    SSF_REQUIRE(pubOut != NULL);
    SSF_REQUIRE(pubLenOut != NULL);

    memset(random, 0x11, sizeof(random));
    memset(sid, 0x22, sizeof(sid));
    memset(x25519Pub, 0x33, sizeof(x25519Pub));
    p384Pub[0] = 0x04u;
    shares[0].group = SSF_TLS_GROUP_X25519; shares[0].pub = x25519Pub; shares[0].len = 32u;
    shares[1].group = SSF_TLS_GROUP_SECP384R1; shares[1].pub = p384Pub; shares[1].len = 97u;
    ok = _SSFTLSCBuildClientHello(session, random, sid, (uint8_t)sizeof(sid), shares, 2u, NULL,
                                  0u);
    SSF_ASSERT(ok);
    session->hrrGroup = hrrGroup;
    session->hrrSuite = hrrSuite;
    session->rec.pendingAlert = 0;
    ok = _SSFTLSCParseServerHello(session, body, bodyLen, isHrr, &pub, pubLenOut, groupOut,
                                  cookieOut, cookieLenOut);
    /* Did it parse a ServerHello key share? */
    if ((ok) && (pub != NULL))
    {
        /* Yes, copy it out */
        memcpy(pubOut, pub, *pubLenOut);
    }
    *alertOut = ok ? 0u : session->rec.pendingAlert;
    return ok;
}

bool _SSFTLSCParseServerHelloForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                     size_t bodyLen, bool isHrr, uint8_t *alertOut)
{
    static uint8_t pub[SSF_TLSC_CH_SIZE];
    size_t pubLen;
    uint16_t group;
    const uint8_t *cookie;
    uint16_t cookieLen;

    return _SSFTLSCParseServerHelloExForTest(session, body, bodyLen, isHrr, 0u, 0u, alertOut,
                                             &group, pub, &pubLen, &cookie, &cookieLen);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: completes the key exchange and derives the handshake traffic keys.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCDeriveHandshakeKeys(SSFTLSCSession_t *s,
                                        const uint8_t *serverPubKey, size_t serverPubKeyLen,
                                        uint16_t serverGroup)
{
    uint8_t sharedSecret[80];        /* ECDH secret; hybrid ECDH || K, X25519MLKEM768 K || X25519 */
    size_t sharedLen = 0;
#if _SSF_TLSC_HYBRIDS
    SSFTLSCHybrid_t hy;
#endif
    uint8_t ecdhSecret[SSF_ECDH_MAX_SECRET_SIZE];
    uint8_t earlySecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t derivedSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t handshakeSecret[SSF_TLS_MAX_HASH_SIZE];
    uint8_t emptyHash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t transcriptHash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t zeroPSK[SSF_TLS_MAX_HASH_SIZE];
    uint8_t zeroIKM[SSF_TLS_MAX_HASH_SIZE];
    uint8_t key[SSF_TLS_MAX_KEY_SIZE];
    uint8_t iv[SSF_TLS_IV_SIZE];
    bool ok = false;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(serverPubKey != NULL);
    SSF_REQUIRE(serverPubKeyLen >= 32u);

#if _SSF_TLSC_HYBRIDS
    /* Is the server's group a hybrid? */
    if (_SSFTLSCHybrid(serverGroup, &hy))
    {
        /* Yes, its ECDHE part first, or for X25519MLKEM768 last, in share and secret (4.2, 4.3) */
        const size_t ecLen = _SSF_TLSC_HY_EC_LEN(&hy);
        const bool mlkemFirst = (hy.ecSize == 0u);
        const uint8_t *serverEc = mlkemFirst ? &serverPubKey[serverPubKeyLen - 32u] : serverPubKey;
        /* Its keys, laid out as at SSF_TLSC_EPH_SIZE for ClientHello1 or ClientHello2 */
        const bool isNewKey = (s->hrrGroup != 0u);
        const uint8_t *ecPriv = (isNewKey || mlkemFirst) ? s->ephemeralPrivKey :
                                                           &s->ephemeralPrivKey[80];
        const uint8_t *seed = &s->ephemeralPrivKey[isNewKey ? SSF_TLSC_PQ_HRR_SEED_AT :
                                                              SSF_TLSC_PQ_SEED_AT];
        size_t secretLen = 32u;

        if (!SSFMLKEMDecapsFromSeed(hy.kem, seed, mlkemFirst ? serverPubKey : &serverPubKey[ecLen],
                                    serverPubKeyLen - ecLen,
                                    &sharedSecret[mlkemFirst ? 0u : hy.ecSize]))
        {
            SSF_TLS_TRACE_CRYPTO_ERROR(&s->rec.trace, "ML-KEM decapsulation failed");
            _SSF_TLSC_ALERT(s, SSF_TLS_ALERT_INTERNAL_ERROR);
            goto done;
        }
        /* Is its ECDHE part X25519? An invalid share fails either way: illegal_parameter (4.3) */
        if (mlkemFirst)
        {
            /* Yes */
            if (!SSFX25519ComputeSecret(ecPriv, serverEc, &sharedSecret[SSF_MLKEM_SHARED_SIZE]))
            { goto done; }
        }
        else if ((!SSFECDHComputeSecret(hy.curve, ecPriv, hy.ecSize, serverEc, ecLen, ecdhSecret,
                                        sizeof(ecdhSecret), &secretLen)) ||
                 (secretLen != hy.ecSize))
        {
            /* No, and the NIST-curve ECDH failed */
            SSF_TLS_TRACE_CRYPTO_ERROR(&s->rec.trace, "ECDH compute secret failed (group=0x%04x)",
                                       serverGroup);
            goto done;
        }
        else
        {
            /* No, the NIST-curve secret goes before ML-KEM's */
            memcpy(sharedSecret, ecdhSecret, secretLen);
        }
        sharedLen = secretLen + SSF_MLKEM_SHARED_SIZE;
    }
    else
#endif
    /* Is the server's group X25519? */
    if (serverGroup == SSF_TLS_GROUP_X25519)
    {
        /* Yes, complete the X25519 key exchange */
        if (!SSFX25519ComputeSecret(s->ephemeralPrivKey, serverPubKey, sharedSecret)) goto done;
        sharedLen = 32;
    }
    else if ((serverGroup == SSF_TLS_GROUP_SECP256R1) || (serverGroup == SSF_TLS_GROUP_SECP384R1))
    {
        /* No, complete the ECDH key exchange; ClientHello1's P-384 key follows the X25519 key */
        SSFECCurve_t curve = (serverGroup == SSF_TLS_GROUP_SECP256R1) ?
                              SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384;
        const SSFECCurveParams_t *cp = SSFECGetCurveParams(curve);
        size_t secretLen;
        uint8_t *ecPriv = ((serverGroup == SSF_TLS_GROUP_SECP384R1) && (s->hrrGroup == 0u)) ?
                           &s->ephemeralPrivKey[32] : s->ephemeralPrivKey;

        if (!SSFECDHComputeSecret(curve, ecPriv, cp->bytes,
                                  serverPubKey, serverPubKeyLen,
                                  ecdhSecret, sizeof(ecdhSecret), &secretLen))
        {
            SSF_TLS_TRACE_CRYPTO_ERROR(&s->rec.trace, "ECDH compute secret failed (group=0x%04x)",
                                       serverGroup);
            goto done;
        }
        memcpy(sharedSecret, ecdhSecret, secretLen);
        sharedLen = secretLen;
    }
    else
    {
        /* No, unsupported group */
        SSF_TLS_TRACE_CRYPTO_ERROR(&s->rec.trace, "Unsupported key exchange group 0x%04x",
                                   serverGroup);
        goto done;
    }

    /* Hash("") for deriving the "derived" secret */
    {
        SSFTLSTranscript_t tmp = { 0 };

        SSFTLSTranscriptInit(&tmp, s->rec.hash);
        SSFTLSTranscriptHash(&tmp, emptyHash, sizeof(emptyHash));
        SSFTLSTranscriptDeInit(&tmp);
    }

    /* Early Secret = HKDF-Extract(0, 0), no PSK */
    memset(zeroPSK, 0, s->rec.hashLen);
    memset(zeroIKM, 0, s->rec.hashLen);
    SSFHKDFExtract(s->rec.hash, zeroIKM, s->rec.hashLen, zeroPSK, s->rec.hashLen,
                   earlySecret, sizeof(earlySecret));

    /* derived = Derive-Secret(early_secret, "derived", Hash("")) */
    SSFTLSDeriveSecret(s->rec.hash, earlySecret, s->rec.hashLen,
                       "derived", emptyHash, s->rec.hashLen,
                       derivedSecret, s->rec.hashLen);

    /* Handshake Secret = HKDF-Extract(derived, shared_secret) */
    SSFHKDFExtract(s->rec.hash, derivedSecret, s->rec.hashLen, sharedSecret, sharedLen,
                   handshakeSecret, sizeof(handshakeSecret));

    /* Transcript hash up to ServerHello */
    SSFTLSTranscriptHash(&s->rec.transcript, transcriptHash, sizeof(transcriptHash));
    /* Client/server handshake traffic secrets */
    SSFTLSDeriveSecret(s->rec.hash, handshakeSecret, s->rec.hashLen,
                       "c hs traffic", transcriptHash, s->rec.hashLen,
                       s->clientHsTrafficSecret, s->rec.hashLen);
    SSFTLSDeriveSecret(s->rec.hash, handshakeSecret, s->rec.hashLen,
                       "s hs traffic", transcriptHash, s->rec.hashLen,
                       s->serverHsTrafficSecret, s->rec.hashLen);

    /* Set up server handshake traffic keys for decryption */
    SSFTLSDeriveTrafficKeys(s->rec.hash, s->serverHsTrafficSecret, s->rec.hashLen,
                            key, s->rec.keyLen, iv, SSF_TLS_IV_SIZE);
    SSFTLSRecSetKeys(&s->rec, &s->rec.recvState, &s->rec.recvStateInited, key, iv);
    s->rec.recvEncrypted = true;

    /* Client handshake traffic keys protect all the client sends from here (RFC 8446 6, 7.3) */
    SSFTLSDeriveTrafficKeys(s->rec.hash, s->clientHsTrafficSecret, s->rec.hashLen,
                            key, s->rec.keyLen, iv, SSF_TLS_IV_SIZE);
    SSFTLSRecSetKeys(&s->rec, &s->rec.sendState, &s->rec.sendStateInited, key, iv);
    s->rec.sendEncrypted = true;

    /* Save handshake secret for later master secret derivation */
    memcpy(s->savedHandshakeSecret, handshakeSecret, s->rec.hashLen);
    ok = true;

done:
    /* The ephemeral private keys are spent and no key schedule intermediate outlives this */
    _SSF_TLSC_SCRUB_N("ephemeralPrivKey", s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey));
    _SSF_TLSC_SCRUB(sharedSecret);
    _SSF_TLSC_SCRUB(ecdhSecret);
    _SSF_TLSC_SCRUB(earlySecret);
    _SSF_TLSC_SCRUB(derivedSecret);
    _SSF_TLSC_SCRUB(handshakeSecret);
    _SSF_TLSC_SCRUB(key);
    _SSF_TLSC_SCRUB(iv);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: derives the application traffic keys from the master secret.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCDeriveAppKeys(SSFTLSCSession_t *s, const uint8_t *handshakeSecret)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(handshakeSecret != NULL);

    /* Server application keys receive now; client send keys follow the client Finished */
    SSFTLSRecDeriveAppSecrets(&s->rec, handshakeSecret);
    SSFTLSRecEnterAppRecvKeys(&s->rec);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the trace callback for a TLS client session.                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSCSetTrace(SSFTLSCSession_t *session, SSFTLSTraceFn_t traceFnOpt, void *traceCtxOpt)
{
    SSF_REQUIRE(session != NULL);

    session->rec.trace.fn = traceFnOpt;
    session->rec.trace.userCtx = traceCtxOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: crypto step that derives the handshake keys (ECDH + HKDF).                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCDeriveHSKeysWork(void *ctx)
{
    SSFTLSCCryptoWork_t *w = (SSFTLSCCryptoWork_t *)ctx;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(w->session != NULL);

    w->keyExchangeOk = _SSFTLSCDeriveHandshakeKeys(w->session,
                                                   w->session->hsScratch.serverShare,
                                                   (size_t)w->serverPubKeyLen, w->serverGroup);
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
/* Test hook: completes the key exchange for a server key share, as the crypto step does         */
bool _SSFTLSCDeriveHandshakeKeysForTest(SSFTLSCSession_t *session, const uint8_t *serverPubKey,
                                        size_t serverPubKeyLen, uint16_t serverGroup)
{
    return _SSFTLSCDeriveHandshakeKeys(session, serverPubKey, serverPubKeyLen, serverGroup);
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Internal: crypto step that verifies the server certificate chain.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCVerifyChainWork(void *ctx)
{
    SSFTLSCCryptoWork_t *w = (SSFTLSCCryptoWork_t *)ctx;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(w->session != NULL);

    SSF_REQUIRE(w->hostname != NULL);

    /* Is there a server name for the leaf to match? */
    if (w->hostname[0] != '\0')
    {
        /* Yes */
        w->chainVerifyOk = SSFX509VerifyChainEx(w->chainDerPtrs, w->chainDerLens, w->chainLen,
                                                w->session->trust.caDer,
                                                w->session->trust.caDerLen,
                                                w->session->trust.count,
                                                SSF_X509_PURPOSE_SERVER_AUTH, w->hostname,
                                                w->checkDates ? &w->nowUnixSec : NULL,
                                                &w->chainVerifyErr);
    }
    else
    {
        /* No, by opt-in only: the chain is verified for a server of any name */
        SSF_REQUIRE(w->session->allowNoServerName);
        w->chainVerifyOk = SSFX509VerifyChainEx(w->chainDerPtrs, w->chainDerLens, w->chainLen,
                                                w->session->trust.caDer,
                                                w->session->trust.caDerLen,
                                                w->session->trust.count,
                                                SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME, NULL,
                                                w->checkDates ? &w->nowUnixSec : NULL,
                                                &w->chainVerifyErr);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: crypto step that verifies the server CertificateVerify signature.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCVerifySigWork(void *ctx)
{
    SSFTLSCCryptoWork_t *w = (SSFTLSCCryptoWork_t *)ctx;

    SSF_REQUIRE(w != NULL);

    w->sigVerifyOk = SSFTLSRecVerifyCV(w->sigScheme, w->leafPubKey, (size_t)w->leafPubKeyLen,
                                       w->signContent, w->signContentLen, w->sigData,
                                       (size_t)w->sigDataLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: applies the validity policy; false if it needs a trusted time and there is none.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCValidityDecide(SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(s->validityPolicy < SSF_TLSC_VALIDITY_MAX);

    /* Are dates never checked? */
    if (s->validityPolicy == SSF_TLSC_VALIDITY_NEVER)
    {
        /* Yes, by opt-out only */
        s->cryptoWork.checkDates = false;
        _SSF_TLSC_CERT_WARN(&s->rec.trace, "Certificate validity periods NOT checked (validity "
                            "policy NEVER): expired certificates are accepted");
    }
    /* No, is there a trusted time to check them at? */
    else if (s->cryptoWork.nowValid)
    {
        /* Yes */
        s->cryptoWork.checkDates = true;
    }
    /* No, may they be skipped without one? */
    else if (s->validityPolicy == SSF_TLSC_VALIDITY_IF_TIME_KNOWN)
    {
        /* Yes, by opt-out only */
        s->cryptoWork.checkDates = false;
        _SSF_TLSC_CERT_WARN(&s->rec.trace, "No trusted time: certificate validity periods NOT "
                            "checked (validity policy IF_TIME_KNOWN)");
    }
    else
    {
        /* No, without a trusted time validity cannot be checked */
        s->cryptoWork.checkDates = false;
        SSF_TLS_TRACE_CERT_ERROR(&s->rec.trace,
                                 "No trusted time (RTC unreadable or before "
                                 "SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC): cannot "
                                 "check certificate validity");
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: SEND_CH substate 0: waits for the inner transport, then starts the transcript.      */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCInnerOpen(SSFTLSCSession_t *session)
{
    SSFNetIOResult_t ir;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->rec.inner != NULL);

    ir = session->rec.inner->pollOpen(session->rec.inner);

    /* Is the inner transport still connecting? Its own wait is passed on (TCP: WANT_WRITE) */
    if (ir == SSF_NET_IO_WANT_READ) return SSF_TLS_IO_WANT_READ;
    if (ir == SSF_NET_IO_WANT_WRITE) return SSF_TLS_IO_WANT_WRITE;
    /* Did the inner open fail? */
    if (ir != SSF_NET_IO_SUCCESS)
    {
        /* Yes */
        if (ir == SSF_NET_IO_CLOSED) session->rec.peerClosed = true;
        session->rec.ioFailed = true;
        SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Inner transport open failed");
        return SSF_TLS_IO_ERROR;
    }

    /* Connected: initialize the handshake transcript */
    SSFTLSTranscriptInit(&session->rec.transcript, SSF_HMAC_HASH_SHA256);
    session->rec.hash = SSF_HMAC_HASH_SHA256;
    session->rec.hashLen = 32;
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: builds ClientHello1 once: fresh random, session id and ephemeral keys.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCBuildCH1(SSFTLSCSession_t *session)
{
    uint8_t randomSid[64];
    uint8_t *random = &randomSid[0];
    uint8_t *sid = &randomSid[32];
    uint8_t x25519Pub[32];
#if _SSF_TLSC_P384 && (!_SSF_TLSC_PQ_ONLY)
    uint8_t ecPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t ecPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    size_t ecPubLen;
#endif
    SSFTLSCKeyShare_t shares[3];
    uint8_t shareCount = 0;

    SSF_REQUIRE(session != NULL);

    SSF_TLS_TRACE_HS_INFO(&session->rec.trace,
                          "Sending ClientHello to %.200s", session->host);
    /* Did a draw fail? The public values come through ssfprng, the private key is a raw draw */
    if ((!_SSFTLSCGetPublicRandom(randomSid, sizeof(randomSid))) ||
        (!_SSFTLSCGetEntropy(session->ephemeralPrivKey, 32)))
    { return false; }
    SSFX25519PubKeyFromPrivKey(session->ephemeralPrivKey, x25519Pub);

#if _SSF_TLSC_PQ_SHARE
    /* The hybrid share first; its key_exchange is written below */
    shares[shareCount].group = _SSF_TLSC_PQ_SHARE_GROUP;
    shares[shareCount].pub = NULL;
    shares[shareCount].len = (uint16_t)SSF_TLSC_PQ_SHARE_LEN;
    shareCount++;
#endif
#if !_SSF_TLSC_PQ_ONLY
    /* X25519, the same key (RFC 9954 3.2), and, when built, secp384r1 */
    shares[shareCount].group = SSF_TLS_GROUP_X25519;
    shares[shareCount].pub = x25519Pub;
    shares[shareCount].len = 32u;
    shareCount++;
#if _SSF_TLSC_P384
    if (!SSFECDSAKeyGen(SSF_EC_CURVE_P384, ecPriv, sizeof(ecPriv),
                        ecPub, sizeof(ecPub), &ecPubLen))
    { return false; }
    memcpy(&session->ephemeralPrivKey[32], ecPriv, 48);
    _SSF_TLSC_SCRUB(ecPriv);
    shares[shareCount].group = SSF_TLS_GROUP_SECP384R1;
    shares[shareCount].pub = ecPub;
    shares[shareCount].len = (uint16_t)ecPubLen;
    shareCount++;
#endif
#endif
    if (!_SSFTLSCBuildClientHello(session, random, sid, 32u, shares,
                                  shareCount, NULL, 0u))
    {
        SSF_TLS_TRACE_HS_ERROR(&session->rec.trace,
                               "ClientHello does not fit hsScratch.clientHello");
        return false;
    }
#if _SSF_TLSC_PQ_SHARE
    /* The hybrid's keys, laid out as at SSF_TLSC_EPH_SIZE; X25519MLKEM768 uses the X25519 key */
    {
        SSFTLSCHybrid_t hy;

        (void)_SSFTLSCHybrid(_SSF_TLSC_PQ_SHARE_GROUP, &hy);
        if (!_SSFTLSCHybridShare(&hy, &session->hsScratch.clientHello[shares[0].at],
                                 &session->ephemeralPrivKey[80], x25519Pub,
                                 &session->ephemeralPrivKey[SSF_TLSC_PQ_SEED_AT]))
        { return false; }
    }
#endif
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
    /* Is a fixed trace's ClientHello and key injected? */
    if (_utInjectCH != NULL)
    {
        memcpy(session->hsScratch.clientHello, _utInjectCH, _utInjectCHLen);
        session->hsScratchLen = _utInjectCHLen;
        memcpy(session->ephemeralPrivKey, _utInjectX25519, 32u);
#if _SSF_TLSC_PQ_SHARE
        /* Its hybrid seed and ECDH key too? */
        if (_utInjectSeed != NULL)
        {
            /* Yes */
            memcpy(&session->ephemeralPrivKey[SSF_TLSC_PQ_SEED_AT], _utInjectSeed,
                   SSF_MLKEM_SEED_SIZE);
        }
#if SSF_TLSC_PQ_SHARE_EC_SIZE != 0u
        if (_utInjectHybridEc != NULL)
        {
            memcpy(&session->ephemeralPrivKey[80], _utInjectHybridEc,
                   SSF_TLSC_PQ_SHARE_EC_SIZE);
        }
#endif
#endif
    }
#endif
    SSFTLSTranscriptUpdate(&session->rec.transcript, session->hsScratch.clientHello,
                           session->hsScratchLen);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if the ServerHello message buf[0..ptLen) is a HelloRetryRequest (4.1.4).       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsHrrRandom(const uint8_t *buf, size_t ptLen)
{
    SSF_REQUIRE(buf != NULL);

    return (ptLen >= 38u) && (memcmp(&buf[6], SSFTLSRecHrrRandom, 32) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: receives the ServerHello (or HRR) into *bufOut; after an HRR, a second is refused.  */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCRecvSH(SSFTLSCSession_t *session, bool isAfterHrr,
                                       uint8_t **bufOut, size_t *ptLenOut)
{
    const uint8_t *msg = NULL;
    size_t bodyLen = 0;
    uint8_t hsType = 0;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(ptLenOut != NULL);

    /* ServerHello or HelloRetryRequest; the transcript is updated by the caller */
    r = SSFTLSRecRecvHandshakeOnce(&session->rec, &msg, &bodyLen, &hsType, false);
    if (r != SSF_TLS_IO_SUCCESS) return r;
    /* Is it another message? */
    if (hsType != SSF_TLS_HS_SERVER_HELLO)
    {
        /* Yes */
        if (isAfterHrr) SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Not ServerHello after HRR");
        else SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Not ServerHello: type=%u", hsType);
        _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return SSF_TLS_IO_ERROR;
    }
    if (!SSFTLSRecHandshakeAtRecordEnd(&session->rec, "ServerHello"))
    {
        return SSF_TLS_IO_ERROR;
    }
    /* Is it a second HelloRetryRequest? */
    if (isAfterHrr && _SSFTLSCIsHrrRandom(msg, 4u + bodyLen))
    {
        /* Yes */
        SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Double HRR not supported");
        _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return SSF_TLS_IO_ERROR;
    }
    *bufOut = (uint8_t *)msg;                 /* In hsBuf: header + body */
    *ptLenOut = 4u + bodyLen;
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: restarts the transcript with ClientHello1's synthetic message_hash, then the HRR.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCHrrTranscript(SSFTLSCSession_t *session, SSFHMACHash_t hrrHash,
                                  const uint8_t *buf, size_t ptLen)
{
    uint8_t ch1Hash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t synthMsg[4 + SSF_TLS_MAX_HASH_SIZE];
    uint16_t hLen = (hrrHash == SSF_HMAC_HASH_SHA384) ? 48u : 32u;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(buf != NULL);

    /* Is the HRR's hash other than the SHA-256 the transcript started with? */
    if (hrrHash != SSF_HMAC_HASH_SHA256)
    {
        /* Yes, rehash ClientHello1 with it */
        SSFTLSTranscript_t tmpT = { 0 };

        SSFTLSTranscriptInit(&tmpT, hrrHash);
        SSFTLSTranscriptUpdate(&tmpT, session->hsScratch.clientHello,
                               session->hsScratchLen);
        SSFTLSTranscriptHash(&tmpT, ch1Hash, sizeof(ch1Hash));
        SSFTLSTranscriptDeInit(&tmpT);
    }
    else
    {
        /* No, the running transcript already holds ClientHello1's hash */
        SSFTLSTranscriptHash(&session->rec.transcript, ch1Hash, sizeof(ch1Hash));
    }

    synthMsg[0] = 254u;
    _SSFTLSCPut24(&synthMsg[1], hLen);
    memcpy(&synthMsg[4], ch1Hash, hLen);

    SSFTLSTranscriptDeInit(&session->rec.transcript);
    SSFTLSTranscriptInit(&session->rec.transcript, hrrHash);
    session->rec.hashLen = hLen;
    SSFTLSTranscriptUpdate(&session->rec.transcript, synthMsg, 4u + hLen);
    SSFTLSTranscriptUpdate(&session->rec.transcript, buf, ptLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: makes the HRR group's key and builds ClientHello2; false if that fails.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCBuildCH2(SSFTLSCSession_t *session, uint16_t hrrGroup,
                             const uint8_t *hrrCookieOpt, uint16_t hrrCookieLen)
{
    uint8_t ecPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t ecPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    size_t ecPubLen;
    size_t ecPrivLen;
    uint8_t random[32];
    uint8_t sid[32];
    uint8_t sidLen;
    SSFTLSCKeyShare_t share;
#if _SSF_TLSC_HYBRIDS
    SSFTLSCHybrid_t hy;
    const bool hybrid = _SSFTLSCHybrid(hrrGroup, &hy);
#else
    const bool hybrid = false;
#endif
    bool keyNow = true;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE((hrrCookieOpt != NULL) || (hrrCookieLen == 0u));

    sidLen = session->hsScratch.clientHello[38];
    SSF_ASSERT(sidLen <= sizeof(sid));

    /* Wipe ClientHello1's keys and ML-KEM seed: the HRR's group gets new ones */
    _SSF_TLSC_SCRUB_N("ephemeralPrivKey", session->ephemeralPrivKey,
                      sizeof(session->ephemeralPrivKey));
    memset(ecPriv, 0, sizeof(ecPriv));
#if _SSF_TLSC_HYBRIDS
    /* Is it a hybrid? */
    if (hybrid)
    {
        /* Yes, only X25519MLKEM768's X25519 key now, the rest once ClientHello2 is built */
        ecPrivLen = (hy.ecSize == 0u) ? 32u : hy.ecSize;
        ecPubLen = _SSF_TLSC_HY_EC_LEN(&hy) + hy.ekSize;
        keyNow = (hy.ecSize == 0u);
        /* Did a key needed now fail to generate? */
        if (keyNow && (!SSFX25519KeyGen(ecPriv, ecPub)))
        {
            SSF_TLS_TRACE_CRYPTO_ERROR(&session->rec.trace,
                                       "HRR: X25519 key gen failed");
            return false;
        }
    }
    else
#endif
#if _SSF_TLSC_PQ_ONLY
    /* No, is it X25519, after a ClientHello1 with the hybrid share only? */
    if (hrrGroup == SSF_TLS_GROUP_X25519)
    {
        /* Yes, a new X25519 key */
        if (!SSFX25519KeyGen(ecPriv, ecPub))
        {
            SSF_TLS_TRACE_CRYPTO_ERROR(&session->rec.trace,
                                       "HRR: X25519 key gen failed");
            return false;
        }
        ecPrivLen = 32u;
        ecPubLen = 32u;
    }
    else
#endif
    {
        /* No, a new ECDH key */
        SSFECCurve_t curve = (hrrGroup == SSF_TLS_GROUP_SECP256R1) ?
                              SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384;

        if (!SSFECDSAKeyGen(curve, ecPriv, sizeof(ecPriv),
                            ecPub, sizeof(ecPub), &ecPubLen))
        { SSF_TLS_TRACE_CRYPTO_ERROR(&session->rec.trace,
                                     "HRR: ECDH key gen failed");
          return false; }
        ecPrivLen = SSFECGetCurveParams(curve)->bytes;
    }

    /* The new key at [0]; a NIST-curve hybrid's comes with its share below */
    if (keyNow) memcpy(session->ephemeralPrivKey, ecPriv, ecPrivLen);
    _SSF_TLSC_SCRUB(ecPriv);

    /* Take ClientHello1's values first: hsScratch.clientHello is rebuilt */
    memcpy(random, &session->hsScratch.clientHello[6], sizeof(random));
    memcpy(sid, &session->hsScratch.clientHello[39], sidLen);
    share.group = hrrGroup;
    share.pub = hybrid ? NULL : ecPub;
    share.len = (uint16_t)ecPubLen;
    if (!_SSFTLSCBuildClientHello(session, random, sid, sidLen, &share, 1u,
                                  hrrCookieOpt, hrrCookieLen))
    {
        /* Never send ClientHello2 without the cookie */
        SSF_TLS_TRACE_HS_ERROR(&session->rec.trace,
                               "HRR: ClientHello2 does not fit (cookie %u bytes)",
                               hrrCookieLen);
        _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_INTERNAL_ERROR);
        return false;
    }
#if _SSF_TLSC_HYBRIDS
    /* Is it a hybrid whose key_exchange cannot be made in the reserved share (RFC 10024 4.1)? */
    if (hybrid &&
        (!_SSFTLSCHybridShare(&hy, &session->hsScratch.clientHello[share.at],
                              session->ephemeralPrivKey, ecPub,
                              &session->ephemeralPrivKey[SSF_TLSC_PQ_HRR_SEED_AT])))
    {
        SSF_TLS_TRACE_CRYPTO_ERROR(&session->rec.trace,
                                   "HRR: hybrid key gen failed");
        return false;
    }
#endif
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
    /* Is a fixed trace's ClientHello2 and key injected? */
    if (_utInjectCH2 != NULL)
    {
        memcpy(session->hsScratch.clientHello, _utInjectCH2, _utInjectCH2Len);
        session->hsScratchLen = _utInjectCH2Len;
        memcpy(session->ephemeralPrivKey, _utInjectEC, ecPrivLen);
#if _SSF_TLSC_HYBRIDS
        /* A hybrid's seed too? */
        if (hybrid && (_utInjectSeed != NULL))
        {
            /* Yes */
            memcpy(&session->ephemeralPrivKey[SSF_TLSC_PQ_HRR_SEED_AT],
                   _utInjectSeed, SSF_MLKEM_SEED_SIZE);
        }
#endif
    }
#endif
    SSFTLSTranscriptUpdate(&session->rec.transcript, session->hsScratch.clientHello,
                           session->hsScratchLen);

    SSF_TLS_TRACE_HS_INFO(&session->rec.trace,
                          "HRR: ClientHello2 built with group 0x%04x", hrrGroup);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: makes ClientHello2 of ClientHello1 and the cookie extension_data; false if too big. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCAddCookie(SSFTLSCSession_t *session, const uint8_t *cookieExt,
                              uint16_t cookieExtLen)
{
    uint8_t *ch;
    size_t len;
    size_t at;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(cookieExt != NULL);

    ch = session->hsScratch.clientHello;
    len = session->hsScratchLen;
    SSF_ASSERT(len <= sizeof(session->hsScratch.clientHello));

    /* No room for the extension's header and data? */
    if ((4u + (size_t)cookieExtLen) > (sizeof(session->hsScratch.clientHello) - len))
    {
        /* Yes; never send ClientHello2 without the cookie */
        SSF_TLS_TRACE_HS_ERROR(&session->rec.trace,
                               "HRR: ClientHello2 does not fit (cookie %u bytes)", cookieExtLen);
        _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_INTERNAL_ERROR);
        return false;
    }
    /* The last extension: no pre_shared_key is offered, which would have to be (4.2.11) */
    len += _SSFTLSCPut16(&ch[len], SSF_TLSC_EXT_COOKIE);
    len += _SSFTLSCPut16(&ch[len], cookieExtLen);
    memcpy(&ch[len], cookieExt, cookieExtLen);
    len += cookieExtLen;
    session->hsScratchLen = len;

    /* The message's length, then the extensions': past session id, suites and compression */
    (void)_SSFTLSCPut24(&ch[1], (uint32_t)(len - 4u));
    at = 39u + ch[38];
    at += 2u + (size_t)_SSFTLSCGet16(&ch[at]);
    at += 1u + (size_t)ch[at];
    (void)_SSFTLSCPut16(&ch[at], (uint16_t)((len - at) - 2u));

    SSFTLSTranscriptUpdate(&session->rec.transcript, ch, len);
    SSF_TLS_TRACE_HS_INFO(&session->rec.trace, "HRR: ClientHello2 is ClientHello1 and the cookie");
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: takes a HelloRetryRequest in buf: the transcript rewrite, then ClientHello2.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeHrr(SSFTLSCSession_t *session, const uint8_t *buf, size_t ptLen)
{
    uint16_t hrrGroup = 0;
    uint16_t hrrSuite;
    SSFHMACHash_t hrrHash;
    const uint8_t *hrrCookie = NULL;
    uint16_t hrrCookieLen = 0;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(ptLen >= 4u);

    SSF_TLS_TRACE_HS_INFO(&session->rec.trace, "HelloRetryRequest received");

    if (!_SSFTLSCParseServerHello(session, &buf[4], ptLen - 4u, true, NULL, NULL,
                                  &hrrGroup, &hrrCookie, &hrrCookieLen))
    { return false; }

    hrrSuite = session->rec.cipherSuite;
    hrrHash = session->rec.hash;
    session->hrrGroup = hrrGroup;
    session->hrrSuite = hrrSuite;
    SSF_TLS_TRACE_HS_INFO(&session->rec.trace, "HRR: suite=0x%04x group=0x%04x",
                          hrrSuite, hrrGroup);

    /* Synthetic message_hash transcript reinit (RFC 8446 4.4.1) */
    _SSFTLSCHrrTranscript(session, hrrHash, buf, ptLen);

    /* Is no group selected? Then there is a cookie, all that ClientHello2 adds (4.1.2) */
    if (hrrGroup == 0u) return _SSFTLSCAddCookie(session, hrrCookie, hrrCookieLen);

    /* No, is the selected group one to rebuild ClientHello2 for (4.1.2)? */
    if ((hrrGroup == SSF_TLS_GROUP_SECP256R1) ||
        (hrrGroup == SSF_TLS_GROUP_SECP384R1) ||
        (_SSF_TLSC_PQ_ONLY && (hrrGroup == SSF_TLS_GROUP_X25519)) ||
        _SSFTLSCIsHybrid(hrrGroup))
    {
        /* Yes, keep ClientHello1's random and session id, replace the key share */
        return _SSFTLSCBuildCH2(session, hrrGroup, hrrCookie, hrrCookieLen);
    }
    /* No, unsupported group */
    SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "HRR: unsupported group 0x%04x", hrrGroup);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: takes the ServerHello in buf: transcript, parse, SHA-384 rebuild, server share.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeSH(SSFTLSCSession_t *session, const uint8_t *buf, size_t ptLen,
                           bool isAfterHrr)
{
    const uint8_t *serverPubKey = NULL;
    size_t serverPubKeyLen = 0;
    uint16_t serverGroup = 0;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(ptLen >= 4u);

    SSFTLSTranscriptUpdate(&session->rec.transcript, buf, ptLen);

    if (!_SSFTLSCParseServerHello(session, &buf[4], ptLen - 4u, false,
                                  &serverPubKey, &serverPubKeyLen, &serverGroup,
                                  NULL, NULL))
    { return false; }
    /* Is it the ServerHello after a HelloRetryRequest? */
    if (isAfterHrr)
    {
        /* Yes, its transcript already runs on the HRR's hash */
        SSF_TLS_TRACE_HS_INFO(&session->rec.trace,
                              "ServerHello after HRR: suite=0x%04x group=0x%04x",
                              session->rec.cipherSuite, serverGroup);
    }
    else
    {
        /* No */
        SSF_TLS_TRACE_HS_INFO(&session->rec.trace,
                              "ServerHello: suite=0x%04x group=0x%04x keyLen=%zu",
                              session->rec.cipherSuite, serverGroup, serverPubKeyLen);

        /* Did the server choose a SHA-384 suite? */
        if (session->rec.hash == SSF_HMAC_HASH_SHA384)
        {
            /* Yes, rebuild the transcript with SHA-384 */
            SSF_TLS_TRACE_CRYPTO_INFO(&session->rec.trace,
                                      "Re-initializing transcript for SHA-384 (CH=%zu SH=%zu)",
                                      session->hsScratchLen, ptLen);
            if (session->hsScratchLen == 0)
            { SSF_TLS_TRACE_HS_ERROR(&session->rec.trace,
                                     "ERROR: ClientHello was not saved (too large for buffer)");
              return false; }
            SSFTLSTranscriptDeInit(&session->rec.transcript);
            SSFTLSTranscriptInit(&session->rec.transcript, SSF_HMAC_HASH_SHA384);
            SSFTLSTranscriptUpdate(&session->rec.transcript,
                                   session->hsScratch.clientHello, session->hsScratchLen);
            SSFTLSTranscriptUpdate(&session->rec.transcript, buf, ptLen);
        }
    }

    /* Keep the results for the key exchange step: the key share takes ClientHello1's place */
    SSF_ASSERT(serverPubKey != NULL);
    SSF_ASSERT(serverPubKeyLen <= sizeof(session->hsScratch.serverShare));
    session->cryptoWork.session = session;
    memcpy(session->hsScratch.serverShare, serverPubKey, serverPubKeyLen);
    session->hsScratchLen = serverPubKeyLen;
    session->cryptoWork.serverPubKeyLen = (uint16_t)serverPubKeyLen;
    session->cryptoWork.serverGroup = serverGroup;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: SEND_CH substates 2 and 3: sends ClientHello1, then change_cipher_spec; resumable.  */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCSendCH1(SSFTLSCSession_t *session)
{
    uint8_t ccs = 0x01u;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE((session->helperStep == 2) || (session->helperStep == 3));

    /* Is ClientHello1 still to be sent? */
    if (session->helperStep == 2)
    {
        /* Yes */
        r = SSFTLSRecSendPlainOnce(&session->rec, SSF_TLS_CT_HANDSHAKE,
                                   session->hsScratch.clientHello, session->hsScratchLen);
        if (r != SSF_TLS_IO_SUCCESS) return r;
        session->rec.helloSent = true;
        session->hsState = SSF_TLSC_HS_RECV_SH;
        session->helperStep = 3;
    }
    /* Then its change_cipher_spec */
    r = SSFTLSRecSendPlainOnce(&session->rec, SSF_TLS_CT_CHANGE_CIPHER, &ccs, 1);
    if (r != SSF_TLS_IO_SUCCESS) return r;
    session->helperStep = 4;
    return SSF_TLS_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: SEND_CH state; sends the ClientHello and receives the ServerHello, resumable        */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCHandleSendCH(SSFTLSCSession_t *session)
{
    uint8_t *buf;
    size_t ptLen;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->rec.inner != NULL);

    /* Is this the entry substate? */
    if (session->helperStep == 0)
    {
        /* Yes, wait for the inner transport opened by open() to connect */
        r = _SSFTLSCInnerOpen(session);
        if (r != SSF_TLS_IO_SUCCESS) return r;
        session->helperStep = 1;
    }

    for (;;)
    {
        switch (session->helperStep)
        {
        case 1:
            /* Build ClientHello1 once: fresh random, session id and ephemeral keys */
            if (!_SSFTLSCBuildCH1(session)) return SSF_TLS_IO_ERROR;
            session->helperStep = 2;
            /* fall through */
        case 2:
        case 3:
            /* ClientHello1, then change_cipher_spec */
            r = _SSFTLSCSendCH1(session);
            if (r != SSF_TLS_IO_SUCCESS) return r;
            /* fall through */
        case 4:
            /* ServerHello or HelloRetryRequest */
            r = _SSFTLSCRecvSH(session, false, &buf, &ptLen);
            if (r != SSF_TLS_IO_SUCCESS) return r;
            /* Is it a HelloRetryRequest (RFC 8446 4.1.4)? */
            if (_SSFTLSCIsHrrRandom(buf, ptLen))
            {
                /* Yes, all its non-idempotent work runs here, then case 10 */
                if (!_SSFTLSCTakeHrr(session, buf, ptLen)) return SSF_TLS_IO_ERROR;
                session->helperStep = 10;
                continue;
            }
            /* No, a ServerHello: parse it, rehash for SHA-384 if needed, stash for case 20 */
            if (!_SSFTLSCTakeSH(session, buf, ptLen, false)) return SSF_TLS_IO_ERROR;
            session->helperStep = 20;
            continue;
        case 10:
            /* HRR: send ClientHello2, built in case 4 */
            r = SSFTLSRecSendPlainOnce(&session->rec, SSF_TLS_CT_HANDSHAKE,
                                            session->hsScratch.clientHello, session->hsScratchLen);
            if (r != SSF_TLS_IO_SUCCESS) return r;
            session->helperStep = 11;
            /* fall through */
        case 11:
            /* HRR: receive the second ServerHello; a second HRR is rejected */
            r = _SSFTLSCRecvSH(session, true, &buf, &ptLen);
            if (r != SSF_TLS_IO_SUCCESS) return r;
            if (!_SSFTLSCTakeSH(session, buf, ptLen, true)) return SSF_TLS_IO_ERROR;
            session->helperStep = 20;
            continue;
        case 20:
            /* Done; the driver runs the ECDH + key schedule step next, in this pollOpen() call */
            session->helperStep = 0;
            return SSF_TLS_IO_SUCCESS;
        default:
            return SSF_TLS_IO_ERROR;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if ext[0..eLen) is a non-empty NamedGroupList filling it (4.2.7).              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsGroupList(const uint8_t *ext, uint16_t eLen)
{
    SSF_REQUIRE(ext != NULL);

    return (eLen >= 4u) && (_SSFTLSCGet16(ext) == (uint16_t)(eLen - 2u)) &&
           (((eLen - 2u) & 1u) == 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads an EE record_size_limit into *limitOut; false with *alertOut if refused.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeRsl(const uint8_t *ext, uint16_t eLen, bool *hasInOut,
                            uint16_t *limitOut, uint8_t *alertOut)
{
    uint16_t limit;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(hasInOut != NULL);
    SSF_REQUIRE(limitOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* A single uint16 (RFC 8449 4): below 64 is illegal, above 2^14+1 is capped */
    if (*hasInOut) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
    *hasInOut = true;
    if (eLen != 2u) return false;
    limit = _SSFTLSCGet16(ext);
    if (limit < SSF_TLSC_RSL_MIN)
    { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
    *limitOut = (limit > SSF_TLSC_RSL_MAX) ? (uint16_t)SSF_TLSC_RSL_MAX : limit;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads an EE ALPN choice into *chosenInOut (index + 1); false with *alertOut.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeAlpn(const uint8_t *ext, uint16_t eLen, const char *const *alpnOpt,
                             uint8_t alpnCount, uint8_t *chosenInOut, uint8_t *alertOut)
{
    uint8_t i;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE((alpnOpt != NULL) || (alpnCount == 0u));
    SSF_REQUIRE(chosenInOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    /* Only if offered: exactly one non-empty name the client offered (RFC 7301 3.1) */
    if (alpnCount == 0u) { *alertOut = SSF_TLS_ALERT_UNSUPPORTED_EXT; return false; }
    if (*chosenInOut != 0u) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
    /* Is it anything but one non-empty name filling the extension? */
    if ((eLen < 4u) || (_SSFTLSCGet16(ext) != (uint16_t)(eLen - 2u)) ||
        ((size_t)ext[2] != (size_t)(eLen - 3u)))
    { return false; }
    for (i = 0; i < alpnCount; i++)
    {
        /* Is it this name? */
        if ((_SSFTLSCAlpnLen(alpnOpt[i]) == (size_t)(eLen - 3u)) &&
            (memcmp(alpnOpt[i], &ext[3], (size_t)(eLen - 3u)) == 0))
        { *chosenInOut = (uint8_t)(i + 1u); }
    }
    if (*chosenInOut == 0u) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: validates an EncryptedExtensions body (RFC 8446 4.3.1, 4.2)                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCParseEncryptedExtensions(const uint8_t *body, size_t bodyLen, bool sniSent,
                                             uint8_t *alertOut, uint16_t *recordLimitOut,
                                             const char *const *alpnOpt, uint8_t alpnCount,
                                             uint8_t *alpnChosenOut)
{
    size_t pos = 2;
    size_t end;
    bool hasSni = false;
    bool hasGroups = false;
    bool hasRecordLimit = false;
    uint8_t chosen = 0;

    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(alertOut != NULL);
    SSF_REQUIRE(recordLimitOut != NULL);
    SSF_REQUIRE((alpnOpt != NULL) || (alpnCount == 0u));
    SSF_REQUIRE(alpnChosenOut != NULL);

    *alertOut = SSF_TLS_ALERT_DECODE_ERROR;
    *recordLimitOut = 0;
    *alpnChosenOut = 0;

    /* The message is exactly extensions<0..2^16-1> (4.3.1) */
    if (bodyLen < 2u) return false;
    end = 2u + ((size_t)_SSFTLSCGet16(&body[0]));
    if (end != bodyLen) return false;

    /* pos never passes end, so the differences below cannot wrap */
    while (pos < end)
    {
        uint16_t eType;
        uint16_t eLen;

        if ((end - pos) < 4u) return false;
        eType = _SSFTLSCGet16(&body[pos]);
        eLen = _SSFTLSCGet16(&body[pos + 2u]);
        pos += 4;
        if (eLen > (end - pos)) return false;

        switch (eType)
        {
        case SSF_TLS_EXT_SERVER_NAME:
            /* Only if SNI was sent (RFC 8446 4.2), with empty extension_data (RFC 6066 3) */
            if (!sniSent) { *alertOut = SSF_TLS_ALERT_UNSUPPORTED_EXT; return false; }
            if (hasSni) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
            hasSni = true;
            if (eLen != 0u) return false;
            break;
        case SSF_TLS_EXT_SUPPORTED_GROUPS:
            /* Informational server group preferences (4.2.7): a non-empty NamedGroupList */
            if (hasGroups) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }
            hasGroups = true;
            if (!_SSFTLSCIsGroupList(&body[pos], eLen)) return false;
            break;
        case SSF_TLSC_EXT_RECORD_SIZE_LIMIT:
            if (!_SSFTLSCTakeRsl(&body[pos], eLen, &hasRecordLimit, recordLimitOut, alertOut))
            { return false; }
            break;
        case SSF_TLS_EXT_ALPN:
            if (!_SSFTLSCTakeAlpn(&body[pos], eLen, alpnOpt, alpnCount, &chosen, alertOut))
            { return false; }
            break;
        default:
            /* Is it recognized, but not specified for EncryptedExtensions (4.2)? */
            if (_SSFTLSCIsKnownExt(eType))
            {
                /* Yes, illegal_parameter */
                *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
                return false;
            }
            /* No, not offered by the ClientHello: unsupported_extension (4.2) */
            *alertOut = SSF_TLS_ALERT_UNSUPPORTED_EXT;
            return false;
        }
        pos += eLen;
    }

    *alpnChosenOut = chosen;
    *alertOut = 0;
    return true;
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
bool _SSFTLSCParseEncryptedExtensionsForTest(const uint8_t *body, size_t bodyLen, bool sniSent,
                                             uint8_t *alertOut)
{
    uint16_t limit;
    uint8_t chosen;

    return _SSFTLSCParseEncryptedExtensions(body, bodyLen, sniSent, alertOut, &limit, NULL, 0u,
                                            &chosen);
}

bool _SSFTLSCParseEncryptedExtensionsAlpnForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                                 size_t bodyLen, uint8_t *alertOut)
{
    uint16_t limit;

    SSF_REQUIRE(session != NULL);

    return _SSFTLSCParseEncryptedExtensions(body, bodyLen, true, alertOut, &limit,
                                            session->alpnProtos, session->alpnCount,
                                            &session->alpnChosen);
}

bool _SSFTLSCParseEncryptedExtensionsRslForTest(const uint8_t *body, size_t bodyLen,
                                                uint8_t *alertOut, uint16_t *recordLimitOut)
{
    uint8_t chosen;

    return _SSFTLSCParseEncryptedExtensions(body, bodyLen, true, alertOut, recordLimitOut, NULL,
                                            0u, &chosen);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if ext[0..eLen) is a SignatureSchemeList<2..2^16-2> filling it (4.2.3).        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsSchemeList(const uint8_t *ext, uint16_t eLen)
{
    SSF_REQUIRE(ext != NULL);

    return (eLen >= 4u) && (_SSFTLSCGet16(ext) == (uint16_t)(eLen - 2u)) && ((eLen & 1u) == 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: first scheme in algs a key of keyType signs with, 0 if none; out of line (stack).   */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE uint16_t _SSFTLSCFirstSignable(const uint8_t *algs, size_t algsLen,
                                                   SSFPKeyType_t keyType)
{
    size_t k;

    SSF_REQUIRE(algs != NULL);

    for (k = 0; k < algsLen; k += 2u)
    {
        if (_SSFTLSCSchemeCanSign(_SSFTLSCGet16(&algs[k]), _SSFTLSCPKeyLeafType(keyType)))
        {
            return _SSFTLSCGet16(&algs[k]);
        }
    }
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: validates a CertificateRequest body (RFC 8446 4.3.2) and chooses the client scheme  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCParseCertificateRequest(const uint8_t *body, size_t bodyLen,
                                            SSFPKeyType_t keyType, uint16_t *schemeOut,
                                            const uint8_t **certAlgsOut, size_t *certAlgsLenOut,
                                            uint8_t *alertOut)
{
    size_t pos;
    size_t start;
    size_t end;
    size_t ctxLen;
    bool hasSigAlgs = false;
    uint16_t chosen = 0;
    const uint8_t *sigAlgs = NULL;
    size_t sigAlgsLen = 0;
    const uint8_t *certAlgs = NULL;
    size_t certAlgsLen = 0;

    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(schemeOut != NULL);
    SSF_REQUIRE(certAlgsOut != NULL);
    SSF_REQUIRE(certAlgsLenOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    *alertOut = SSF_TLS_ALERT_DECODE_ERROR;
    *schemeOut = 0;
    *certAlgsOut = NULL;
    *certAlgsLenOut = 0;

    /* certificate_request_context<0..2^8-1>, then extensions<2..2^16-1> filling the message */
    if (bodyLen < 1u) return false;
    ctxLen = body[0];
    if ((bodyLen - 1u) < (ctxLen + 2u)) return false;
    start = (1u + ctxLen) + 2u;
    end = start + ((size_t)_SSFTLSCGet16(&body[1u + ctxLen]));
    /* Do the extensions not fill the message, or are they too short to be a list? */
    if ((end != bodyLen) || ((end - start) < 2u)) return false;
    /* Is there a context, used only for post-handshake authentication the client never offers? */
    if (ctxLen != 0u) { *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER; return false; }

    /* pos never passes end, so the differences below cannot wrap */
    for (pos = start; pos < end; )
    {
        uint16_t eType;
        uint16_t eLen;

        if ((end - pos) < 4u) return false;
        eType = _SSFTLSCGet16(&body[pos]);
        eLen = _SSFTLSCGet16(&body[pos + 2u]);
        if (eLen > ((end - pos) - 4u)) return false;

        /* Is it a second one of a type used here (4.2)? Any other type is refused or ignored */
        if (((eType == SSF_TLS_EXT_SIGNATURE_ALGS) && hasSigAlgs) ||
            ((eType == SSF_TLSC_EXT_SIG_ALGS_CERT) && (certAlgs != NULL)))
        {
            /* Yes */
            *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
            return false;
        }

        switch (eType)
        {
        case SSF_TLS_EXT_SIGNATURE_ALGS:
        case SSF_TLSC_EXT_SIG_ALGS_CERT:
            /* SignatureSchemeList<2..2^16-2> filling the extension (4.2.3) */
            if (!_SSFTLSCIsSchemeList(&body[pos + 4u], eLen)) return false;
            /* Is it signature_algorithms_cert? */
            if (eType == SSF_TLSC_EXT_SIG_ALGS_CERT)
            {
                /* Yes, keep its list for the certificate signatures */
                certAlgs = &body[pos + 6u];
                certAlgsLen = (size_t)eLen - 2u;
                break;
            }
            hasSigAlgs = true;
            sigAlgs = &body[pos + 6u];
            sigAlgsLen = (size_t)eLen - 2u;
            /* The first one this key can sign with; a second list was refused above */
            chosen = _SSFTLSCFirstSignable(sigAlgs, sigAlgsLen, keyType);
            break;
        default:
            /* Is it recognized, but not specified for CertificateRequest (4.2)? */
            if (_SSFTLSCIsKnownExt(eType))
            {
                /* Yes, illegal_parameter */
                *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;
                return false;
            }
            /* No, any other, e.g. certificate_authorities or oid_filters, is ignored (4.3.2) */
            break;
        }
        pos += (4u + ((size_t)eLen));
    }

    /* signature_algorithms MUST be present (4.3.2); a missing one is missing_extension (9.2) */
    if (!hasSigAlgs) { *alertOut = SSF_TLS_ALERT_MISSING_EXTENSION; return false; }

    /* Only a request accepted whole yields a scheme and lists */
    *schemeOut = chosen;
    /* Was there a signature_algorithms_cert list? */
    if (certAlgs != NULL)
    {
        /* Yes, it governs the certificate signatures (4.2.3) */
        *certAlgsOut = certAlgs;
        *certAlgsLenOut = certAlgsLen;
    }
    else
    {
        /* No, signature_algorithms does */
        *certAlgsOut = sigAlgs;
        *certAlgsLenOut = sigAlgsLen;
    }
    *alertOut = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the length of the client Certificate message.                               */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCClientCertMsgLen(const SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    return SSFTLSRecCertMsgLen(s->clientChainLens, s->clientChainCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: copies bytes off..off+dstSize of the client Certificate message, read in place      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCClientCertMsgCopy(const SSFTLSCSession_t *s, size_t off, uint8_t *dstOut,
                                      size_t dstSize)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(dstOut != NULL);

    SSFTLSRecCertMsgCopy(s->clientChainDer, s->clientChainLens, s->clientChainCount, off,
                         dstOut, dstSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: sends a handshake message in records of the send limit; msg NULL is the Certificate */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCSendHandshakeOnce(SSFTLSCSession_t *s, const uint8_t *msgOpt,
                                                  size_t msgLen)
{
    size_t chunk;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(s != NULL);

    chunk = SSFTLSRecSendRecordMax(&s->rec);
    if (chunk > SSF_TLSC_HSBUF_SIZE) chunk = SSF_TLSC_HSBUF_SIZE;
    for (;;)
    {
        const uint8_t *piece = s->hsBuf;
        size_t n = 0;

        /* Is a new record to be cut? */
        if (!s->rec.io.sendPending)
        {
            /* Yes, stage the next piece in hsBuf, idle as the server's handshake has ended */
            if (s->certSendOff >= msgLen) return SSF_TLS_IO_SUCCESS;
            n = msgLen - s->certSendOff;
            if (n > chunk) n = chunk;
            /* Is the message in hsBuf itself (an ML-DSA flight)? */
            if (msgOpt == s->hsBuf)
            {
                /* Yes, send it from where it is */
                piece = &s->hsBuf[s->certSendOff];
            }
            else if (msgOpt != NULL)
            {
                /* No, stage a copy */
                memcpy(s->hsBuf, &msgOpt[s->certSendOff], n);
            }
            else
            {
                /* No, the Certificate message is generated from the chain as it is cut */
                _SSFTLSCClientCertMsgCopy(s, s->certSendOff, s->hsBuf, n);
                SSFTLSTranscriptUpdate(&s->rec.transcript, s->hsBuf, n);
            }
            s->certSendOff += (uint32_t)n;
            /* Until the last piece is cut, no other record may be sent (RFC 8446 5.1) */
            s->rec.hsSendMid = (s->certSendOff < msgLen);
        }
        r = SSFTLSRecSendEncOnce(&s->rec, SSF_TLS_CT_HANDSHAKE, piece, n);
        /* Is a staged Finished piece encrypted or failed, so it can be wiped? */
        if ((msgOpt != NULL) && (msgOpt != s->hsBuf) && (r != SSF_TLS_IO_WANT_WRITE))
        {
            _SSF_TLSC_SCRUB_N("clientFlightPiece", s->hsBuf, chunk);
        }
        if (r != SSF_TLS_IO_SUCCESS) return r;
    }
}

#if _SSF_TLSC_ECDSA_SIGN || _SSF_TLSC_PSS
/* --------------------------------------------------------------------------------------------- */
/* Internal: signs content's SHA-256 or SHA-384, as scheme says, with ECDSA or RSA-PSS key k.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCSignHashed(uint16_t scheme, const SSFPKey_t *k, const uint8_t *content,
                               size_t contentLen, uint8_t *sigOut, size_t sigSize,
                               size_t *sigLenOut)
{
    uint8_t h[SSF_SHA2_384_BYTE_SIZE];
    bool is256 = ((scheme == SSF_TLS_SIG_ECDSA_SECP256R1_SHA256) ||
                  (scheme == SSF_TLS_SIG_RSA_PSS_RSAE_SHA256));
    bool isEcdsa = ((scheme == SSF_TLS_SIG_ECDSA_SECP256R1_SHA256) ||
                    (scheme == SSF_TLS_SIG_ECDSA_SECP384R1_SHA384));
    size_t hLen = is256 ? SSF_SHA2_256_BYTE_SIZE : SSF_SHA2_384_BYTE_SIZE;

    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(content != NULL);
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigLenOut != NULL);

#if _SSF_TLSC_ECDSA_SIGN
    /* Is there no room for an ECDSA signature? */
    if (isEcdsa && (sigSize < SSF_ECDSA_MAX_SIG_SIZE)) return false;
#endif /* _SSF_TLSC_ECDSA_SIGN */
#if _SSF_TLSC_PSS
    /* Is there no room for an RSA signature? */
    if ((!isEcdsa) && (sigSize < SSF_RSA_MAX_SIG_SIZE)) return false;
#endif /* _SSF_TLSC_PSS */
    if (is256) SSFSHA256(content, (uint32_t)contentLen, h, sizeof(h));
    else SSFSHA384(content, (uint32_t)contentLen, h, sizeof(h));
#if _SSF_TLSC_ECDSA_SIGN
    /* Is it an ECDSA scheme? */
    if (isEcdsa)
    {
        /* Yes */
        return SSFECDSASign(is256 ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384, k->priv, k->privLen,
                            h, hLen, sigOut, sigSize, sigLenOut);
    }
#endif /* _SSF_TLSC_ECDSA_SIGN */
#if _SSF_TLSC_PSS
    return SSFRSASignPSS(k->rsaDer, k->rsaDerLen,
                         is256 ? SSF_RSA_HASH_SHA256 : SSF_RSA_HASH_SHA384, h, hLen, sigOut,
                         sigSize, sigLenOut);
#else
    return false;
#endif /* _SSF_TLSC_PSS */
}
#endif /* _SSF_TLSC_ECDSA_SIGN || _SSF_TLSC_PSS */

#if _SSF_TLSC_MLDSA_SIGN
/* --------------------------------------------------------------------------------------------- */
/* Internal: signs content with ML-DSA key k: pure, hedged, the empty context (draft 3.2).       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCSignMldsa(uint16_t scheme, const SSFPKey_t *k, const uint8_t *content,
                              size_t contentLen, uint8_t *sigOut, size_t sigSize, size_t *sigLenOut)
{
    SSFMLDSAParam_t p;
    size_t sigLen;

    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(content != NULL);
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigLenOut != NULL);

    if (!_SSFTLSCMldsaParam(scheme, &p)) return false;
    sigLen = (scheme == SSF_TLS_SIG_MLDSA44) ? SSF_MLDSA_44_SIG_SIZE :
             ((scheme == SSF_TLS_SIG_MLDSA65) ? SSF_MLDSA_65_SIG_SIZE : SSF_MLDSA_87_SIG_SIZE);
    if (sigSize < sigLen) return false;
    *sigLenOut = sigLen;
    /* Is the key held as its seed? */
    if (k->privLen == SSF_MLDSA_SEED_SIZE)
    {
        /* Yes */
        return SSFMLDSASignFromSeed(p, k->priv, content, contentLen, NULL, 0, sigOut, sigSize);
    }
    /* No, as its expanded key? */
    if (k->mldsaSk != NULL)
    {
        /* Yes */
        return SSFMLDSASign(p, k->mldsaSk, k->mldsaSkLen, content, contentLen, NULL, 0, sigOut,
                            sigSize);
    }
    /* Neither: not a key ssfpkey made */
    return false;
}
#endif /* _SSF_TLSC_MLDSA_SIGN */

/* --------------------------------------------------------------------------------------------- */
/* Internal: builds and signs the client CertificateVerify message in msgOut (RFC 8446 4.4.3)    */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSCSignClientCV(const SSFTLSCSession_t *s, uint16_t scheme,
                                              const uint8_t *th, size_t thLen, uint8_t *msgOut,
                                              size_t msgSize, size_t *msgLenOut)
{
    static const char ctx[] = "TLS 1.3, client CertificateVerify";
    uint8_t content[64u + sizeof(ctx) + SSF_TLS_MAX_HASH_SIZE];
    size_t contentLen;
    const SSFPKey_t *k;
    uint8_t *sig;
    size_t sigSize;
    size_t sigLen = 0;
    bool ok = false;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(th != NULL);
    SSF_REQUIRE(msgOut != NULL);
    SSF_REQUIRE(msgLenOut != NULL);

    k = s->clientKey;
    contentLen = (64u + sizeof(ctx)) + thLen;
    /* Is there no key that signs with scheme, or a hash or buffer size out of range? */
    if ((k == NULL) || (thLen > SSF_TLS_MAX_HASH_SIZE) || (msgSize < 8u) ||
        (!_SSFTLSCSchemeCanSign(scheme, _SSFTLSCPKeyLeafType(k->type)))) return false;
    sig = &msgOut[8];
    sigSize = msgSize - 8u;
    memset(content, 0x20, 64);
    memcpy(&content[64], ctx, sizeof(ctx));                   /* Includes the 0x00 separator */
    memcpy(&content[64u + sizeof(ctx)], th, thLen);

    switch (scheme)
    {
    case SSF_TLS_SIG_ED25519:
        if (sigSize < SSF_ED25519_SIG_SIZE) return false;
        ok = SSFEd25519Sign(k->priv, k->pub, content, contentLen, sig);
        sigLen = SSF_ED25519_SIG_SIZE;
        break;
#if _SSF_TLSC_ECDSA_SIGN
    case SSF_TLS_SIG_ECDSA_SECP256R1_SHA256:
    case SSF_TLS_SIG_ECDSA_SECP384R1_SHA384:
#endif /* _SSF_TLSC_ECDSA_SIGN */
#if _SSF_TLSC_PSS
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA256:
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA384:
#endif /* _SSF_TLSC_PSS */
#if _SSF_TLSC_ECDSA_SIGN || _SSF_TLSC_PSS
        ok = _SSFTLSCSignHashed(scheme, k, content, contentLen, sig, sigSize, &sigLen);
        break;
#endif /* _SSF_TLSC_ECDSA_SIGN || _SSF_TLSC_PSS */
#if _SSF_TLSC_MLDSA_SIGN
    case SSF_TLS_SIG_MLDSA44:
    case SSF_TLS_SIG_MLDSA65:
    case SSF_TLS_SIG_MLDSA87:
        ok = _SSFTLSCSignMldsa(scheme, k, content, contentLen, sig, sigSize, &sigLen);
        break;
#endif /* _SSF_TLSC_MLDSA_SIGN */
    default:
        return false;
    }
    /* Did signing fail, or is the signature over its length field? */
    if ((!ok) || (sigLen > 0xFFFFu)) return false;
    msgOut[0] = SSF_TLS_HS_CERTIFICATE_VERIFY;
    _SSFTLSCPut24(&msgOut[1], (uint32_t)(4u + sigLen));
    _SSFTLSCPut16(&msgOut[4], scheme);
    _SSFTLSCPut16(&msgOut[6], (uint16_t)sigLen);
    *msgLenOut = 8u + sigLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if scheme is in the scheme list algs[0..algsLen).                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCSchemeInList(uint16_t scheme, const uint8_t *algs, size_t algsLen)
{
    size_t k;

    SSF_REQUIRE((algs != NULL) || (algsLen == 0u));

    for (k = 0; (k + 1u) < algsLen; k += 2u)
    {
        if (_SSFTLSCGet16(&algs[k]) == scheme) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if cert's own signature by its issuer is one of the listed schemes.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCCertSigInList(const SSFX509Cert_t *cert, const uint8_t *algs, size_t algsLen)
{
    SSF_REQUIRE(cert != NULL);

    /* The ECDSA curve is the issuer's, unknown here; RSA-PSS is either rsae or pss (4.2.3) */
    switch (SSFX509SigAlg(cert, NULL))
    {
    case SSF_X509_SIG_ALG_ECDSA_SHA256:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_ECDSA_SECP256R1_SHA256, algs, algsLen);
    case SSF_X509_SIG_ALG_ECDSA_SHA384:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_ECDSA_SECP384R1_SHA384, algs, algsLen);
    case SSF_X509_SIG_ALG_ED25519:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_ED25519, algs, algsLen);
    case SSF_X509_SIG_ALG_RSA_PKCS1_SHA256:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_RSA_PKCS1_SHA256, algs, algsLen);
    case SSF_X509_SIG_ALG_RSA_PKCS1_SHA384:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_RSA_PKCS1_SHA384, algs, algsLen);
    case SSF_X509_SIG_ALG_RSA_PKCS1_SHA512:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_RSA_PKCS1_SHA512, algs, algsLen);
    case SSF_X509_SIG_ALG_RSA_PSS_SHA256:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_RSA_PSS_RSAE_SHA256, algs, algsLen) ||
               _SSFTLSCSchemeInList(0x0809u, algs, algsLen);
    case SSF_X509_SIG_ALG_RSA_PSS_SHA384:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_RSA_PSS_RSAE_SHA384, algs, algsLen) ||
               _SSFTLSCSchemeInList(0x080au, algs, algsLen);
#if _SSF_TLSC_MLDSA44
    case SSF_X509_SIG_ALG_MLDSA44:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_MLDSA44, algs, algsLen);
#endif
#if _SSF_TLSC_MLDSA65
    case SSF_X509_SIG_ALG_MLDSA65:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_MLDSA65, algs, algsLen);
#endif
#if _SSF_TLSC_MLDSA87
    case SSF_X509_SIG_ALG_MLDSA87:
        return _SSFTLSCSchemeInList(SSF_TLS_SIG_MLDSA87, algs, algsLen);
#endif
    default:
        return false;                                        /* Not a scheme the client knows */
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if each client chain certificate is signed with a scheme in algs (4.4.2.3)     */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSCClientChainAcceptable(SSFTLSCSession_t *s, const uint8_t *algs,
                                                       size_t algsLen, bool nowValid,
                                                       uint64_t now)
{
    SSFX509Cert_t cert;
    bool ok = true;
    uint8_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE((s->clientChainDer != NULL) || (s->clientChainCount == 0u));
    SSF_REQUIRE((s->clientChainLens != NULL) || (s->clientChainCount == 0u));

    for (i = 0; i < s->clientChainCount; i++)
    {
        /* Does the certificate fail to parse? */
        if (!SSFX509Parse(s->clientChainDer[i], s->clientChainLens[i], &cert))
        {
            /* Yes, warn and carry on */
            _SSF_TLSC_CERT_WARN(&s->rec.trace, "Client certificate %u does not parse", i);
            ok = false;
            continue;
        }
        /* Is it the leaf, whose likely server refusals are traced but never enforced? */
        if (i == 0u)
        {
            /* Yes, does its Key Usage exclude signing? */
            if (cert.hasKeyUsage && ((cert.keyUsageBits & SSF_X509_KU_DIGITAL_SIGNATURE) == 0u))
            {
                _SSF_TLSC_CERT_WARN(&s->rec.trace, "Client certificate Key Usage lacks "
                                    "digitalSignature: the server may refuse it");
            }
            /* Does its Extended Key Usage exclude client authentication? */
            if (cert.hasExtKeyUsage && (!cert.ekuClientAuth) && (!cert.ekuAnyPurpose))
            {
                _SSF_TLSC_CERT_WARN(&s->rec.trace, "Client certificate Extended Key Usage lacks "
                                    "clientAuth: the server may refuse it");
            }
            /* Is it expired or not yet valid, if the time is known? */
            if (nowValid && (!SSFX509IsValid(&cert, now)))
            {
                _SSF_TLSC_CERT_WARN(&s->rec.trace, "Client certificate is not valid at the "
                                    "current time: the server may refuse it");
            }
        }
        /* Is it a self-signed last certificate, exempt as a trust anchor is (4.4.2.2)? */
        if (((i + 1u) == s->clientChainCount) && (cert.subject.rawLen == cert.issuer.rawLen) &&
            (memcmp(cert.subject.raw, cert.issuer.raw, cert.subject.rawLen) == 0)) continue;
        if (!_SSFTLSCCertSigInList(&cert, algs, algsLen)) ok = false;
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: handles a CertificateRequest, choosing the client scheme, 0 for an empty one        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCChooseClientScheme(SSFTLSCSession_t *s, const uint8_t *body, size_t bodyLen,
                                       bool nowValid, uint64_t now, uint16_t *schemeOut,
                                       uint8_t *alertOut)
{
    const uint8_t *certAlgs;
    size_t certAlgsLen;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(schemeOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    if (!_SSFTLSCParseCertificateRequest(body, bodyLen,
                                         (s->clientChainCount != 0u) ? s->clientKey->type :
                                         SSF_PKEY_TYPE_NONE, schemeOut, &certAlgs, &certAlgsLen,
                                         alertOut)) return false;
    /* Is the chain signed with algorithms the server does not accept? */
    if ((s->clientChainCount != 0u) &&
        (!_SSFTLSCClientChainAcceptable(s, certAlgs, certAlgsLen, nowValid, now)) &&
        (*schemeOut != 0u))
    {
        /* Yes, send none */
        _SSF_TLSC_CERT_WARN(&s->rec.trace, "Client certificate chain is signed with an algorithm "
                            "the server does not accept: sending an empty Certificate");
        *schemeOut = 0;
    }
    return true;
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
bool _SSFTLSCParseCertificateRequestForTest(const uint8_t *body, size_t bodyLen,
                                            uint8_t *alertOut)
{
    uint16_t scheme;
    const uint8_t *algs;
    size_t algsLen;

    return _SSFTLSCParseCertificateRequest(body, bodyLen, SSF_PKEY_TYPE_NONE, &scheme, &algs,
                                           &algsLen, alertOut);
}

bool _SSFTLSCChooseClientSchemeForTest(const uint8_t *body, size_t bodyLen, SSFPKeyType_t keyType,
                                       uint16_t *schemeOut, uint8_t *alertOut)
{
    const uint8_t *algs;
    size_t algsLen;

    return _SSFTLSCParseCertificateRequest(body, bodyLen, keyType, schemeOut, &algs, &algsLen,
                                           alertOut);
}

bool _SSFTLSCChooseClientSchemeChainForTest(SSFTLSCSession_t *session, const uint8_t *body,
                                            size_t bodyLen, bool nowValid, uint64_t nowUnixSec,
                                            uint16_t *schemeOut, uint8_t *alertOut)
{
    return _SSFTLSCChooseClientScheme(session, body, bodyLen, nowValid, nowUnixSec, schemeOut,
                                      alertOut);
}

size_t _SSFTLSCClientCertMsgLenForTest(const SSFTLSCSession_t *session)
{
    return _SSFTLSCClientCertMsgLen(session);
}

void _SSFTLSCClientCertMsgCopyForTest(const SSFTLSCSession_t *session, size_t off, uint8_t *dstOut,
                                      size_t dstSize)
{
    _SSFTLSCClientCertMsgCopy(session, off, dstOut, dstSize);
}

bool _SSFTLSCSignClientCVForTest(SSFTLSCSession_t *session, uint16_t scheme,
                                 const uint8_t *transcriptHash, size_t hashLen, uint8_t *msgOut,
                                 size_t msgSize, size_t *msgLenOut)
{
    return _SSFTLSCSignClientCV(session, scheme, transcriptHash, hashLen, msgOut, msgSize,
                                msgLenOut);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
bool _SSFTLSCParseCertificateForTest(const uint8_t *body, size_t bodyLen,
                                     const uint8_t **dersOut, uint32_t *lensOut, uint8_t *countOut)
{
    uint8_t alert;
    uint8_t seen;

    return SSFTLSRecParseCertificate(body, bodyLen, dersOut, lensOut, countOut, &seen, &alert);
}

bool _SSFTLSCParseCertificateSeenForTest(const uint8_t *body, size_t bodyLen,
                                         const uint8_t **dersOut, uint32_t *lensOut,
                                         uint8_t *countOut, uint8_t *seenOut)
{
    uint8_t alert;

    return SSFTLSRecParseCertificate(body, bodyLen, dersOut, lensOut, countOut, seenOut, &alert);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: saves the leaf certificate's public key and its type; out of line (stack).          */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFTLSCSaveLeafKey(SSFTLSCSession_t *session, const uint8_t *der, uint32_t derLen)
{
    SSFX509Cert_t leaf;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(der != NULL);

    if (!SSFX509Parse(der, derLen, &leaf))
    {
        SSF_TLS_TRACE_CERT_ERROR(&session->rec.trace, "Failed to parse leaf certificate");
        return false;
    }
    /* Is the server's key empty (it parses, but nothing can verify with it)? */
    if (leaf.pubKeyLen == 0u)
    {
        SSF_TLS_TRACE_CERT_ERROR(&session->rec.trace, "Leaf public key empty");
        return false;
    }
    /* Is the server's key larger than any supported? */
    if (leaf.pubKeyLen > sizeof(session->hsScratch.leafPubKey))
    {
        SSF_TLS_TRACE_CERT_ERROR(&session->rec.trace, "Leaf public key too large");
        return false;
    }
    memcpy(session->hsScratch.leafPubKey, leaf.pubKey, leaf.pubKeyLen);
    session->hsScratchLen = leaf.pubKeyLen;
    session->leafKeyType = SSFTLSRecLeafKeyType(&leaf);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: takes EncryptedExtensions body buf[4..]: its checks, record limit and ALPN.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeEE(SSFTLSCSession_t *session, const uint8_t *buf, size_t bodyLen)
{
    uint8_t alert;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(buf != NULL);

    if (!_SSFTLSCParseEncryptedExtensions(&buf[4], bodyLen, _SSFTLSCSendsSni(session),
                                          &alert, &session->rec.peerRecordLimit,
                                          session->alpnProtos,
                                          session->alpnCount, &session->alpnChosen))
    {
        SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "EncryptedExtensions rejected");
        _SSF_TLSC_ALERT(session, alert);
        return false;
    }
    /* Did the server accept the record_size_limit? */
    if (session->rec.peerRecordLimit != 0u)
    {
        /* Yes */
        SSF_TLS_TRACE_HS_DEBUG(&session->rec.trace, "record_size_limit: server accepts %u",
                               session->rec.peerRecordLimit);
    }
    /* Was ALPN offered? */
    if (session->alpnCount != 0u)
    {
        /* Yes, trace the server's choice */
        SSF_TLS_TRACE_HS_DEBUG(&session->rec.trace, "ALPN: %s",
                               (session->alpnChosen != 0u) ?
                               session->alpnProtos[session->alpnChosen - 1u] :
                               "server chose none");
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: takes a first CertificateRequest body buf[4..]: the client scheme, if any.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeCR(SSFTLSCSession_t *session, const uint8_t *buf, size_t bodyLen)
{
    uint8_t alert;
    SSFPortTick_t unixSys = 0;
    uint64_t now = 0;
    bool nowValid = false;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(buf != NULL);

    /* Are there a client chain and trust anchors, so the time is needed? */
    if ((session->clientChainCount != 0u) && (session->trust.count > 0u))
    {
        /* Yes, read it for the client certificate's validity warning */
        nowValid = SSFRTCGetUnixNow(&unixSys);
        now = (uint64_t)(unixSys / SSF_TICKS_PER_SEC);
        if (now < SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC) nowValid = false;
    }
    if (!_SSFTLSCChooseClientScheme(session, &buf[4], bodyLen, nowValid, now,
                                    &session->clientScheme, &alert))
    {
        SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "CertificateRequest rejected");
        _SSF_TLSC_ALERT(session, alert);
        return false;
    }
    session->certRequested = true;
    /* Is a client certificate to be sent? */
    if (session->clientScheme != 0u)
    {
        /* Yes */
        SSF_TLS_TRACE_HS_INFO(&session->rec.trace,
                              "CertificateRequest received: sending the "
                              "client certificate, scheme 0x%04x", session->clientScheme);
    }
    else
    {
        SSF_TLS_TRACE_HS_INFO(&session->rec.trace, "CertificateRequest received: %s, "
                              "answering with an empty Certificate",
                              (session->clientChainCount != 0u) ?
                              "the client certificate fits no scheme the server lists" :
                              "no client certificate");
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: takes the Certificate body buf[4..]: the chain, the leaf key, verification set-up.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCTakeCert(SSFTLSCSession_t *session, const uint8_t *buf, size_t bodyLen)
{
    SSFTLSCCryptoWork_t *w;
    uint8_t alert;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(buf != NULL);

    w = &session->cryptoWork;

    /* Parse straight into the crypto step's chain */
    if (!SSFTLSRecParseCertificate(&buf[4], bodyLen, w->chainDerPtrs, w->chainDerLens,
                                  &w->chainLen, &w->chainSeen, &alert))
    {
        SSF_TLS_TRACE_CERT_ERROR(&session->rec.trace, "Certificate message malformed");
        _SSF_TLSC_ALERT(session, alert);
        return false;
    }
    SSF_TLS_TRACE_CERT_INFO(&session->rec.trace, "Certificate chain: %u of %u cert(s) kept",
                            w->chainLen, w->chainSeen);

    if (!_SSFTLSCSaveLeafKey(session, w->chainDerPtrs[0], w->chainDerLens[0]))
    {
        _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_BAD_CERTIFICATE);
        return false;
    }

    /* Are there trust anchors to verify the chain against? */
    if (session->trust.count > 0)
    {
        /* Yes, chain verification needs the time, valid only at or past the floor */
        uint64_t now;
        SSFPortTick_t unixSys = 0;
        bool nowValid;

        nowValid = SSFRTCGetUnixNow(&unixSys);
        now = (uint64_t)(unixSys / SSF_TICKS_PER_SEC);
        if (now < SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC) nowValid = false;

        session->cryptoWork.session = session;
        session->cryptoWork.hostname = session->hsHostname;
        session->cryptoWork.nowUnixSec = now;
        session->cryptoWork.nowValid = nowValid;
    }
    else
    {
        /* No, unauthenticated by opt-in only */
        session->cryptoWork.chainVerifyOk = false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: RECV_EE_CERT state; receives EncryptedExtensions and Certificate, resumable         */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCHandleRecvEECert(SSFTLSCSession_t *session)
{
    const uint8_t *buf = NULL;
    size_t bodyLen;
    uint8_t hsType;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(session != NULL);

    switch (session->helperStep)
    {
    case 0:
        SSF_TLS_TRACE_CRYPTO_INFO(&session->rec.trace, "Handshake keys derived");
        /* Servers may bundle several handshake messages per record */
        session->rec.bufLen = 0;
        session->rec.bufPos = 0;
        session->helperStep = 1;
        /* fall through */
    case 1:
        /* Receive EncryptedExtensions */
        r = SSFTLSRecRecvHandshakeOnce(&session->rec, &buf, &bodyLen, &hsType, true);
        if (r != SSF_TLS_IO_SUCCESS) return r;
        if (hsType != SSF_TLS_HS_ENCRYPTED_EXTENSIONS)
        { SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Expected EE, got type=%u", hsType);
          _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_UNEXPECTED_MSG); return SSF_TLS_IO_ERROR; }
        SSF_TLS_TRACE_HS_DEBUG(&session->rec.trace, "EncryptedExtensions received");
        if (!_SSFTLSCTakeEE(session, buf, bodyLen)) return SSF_TLS_IO_ERROR;
        session->helperStep = 2;
        /* fall through */
    case 2:
        /* Receive any CertificateRequest, then the Certificate */
        for (;;)
        {
            r = SSFTLSRecRecvHandshakeOnce(&session->rec, &buf, &bodyLen, &hsType, true);
            if (r != SSF_TLS_IO_SUCCESS) return r;
            /* Is it other than a first CertificateRequest, answered after Finished (4.3.2)? */
            if ((hsType != SSF_TLS_HS_CERTIFICATE_REQUEST) || session->certRequested) break;
            if (!_SSFTLSCTakeCR(session, buf, bodyLen)) return SSF_TLS_IO_ERROR;
        }
        if (hsType != SSF_TLS_HS_CERTIFICATE)
        { SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Expected Certificate, got type=%u", hsType);
          _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_UNEXPECTED_MSG); return SSF_TLS_IO_ERROR; }
        SSF_TLS_TRACE_HS_INFO(&session->rec.trace, "Certificate received (%zu bytes)", bodyLen);

        /* Parse the chain, save the leaf key and set up chain verification; no further I/O */
        if (!_SSFTLSCTakeCert(session, buf, bodyLen)) return SSF_TLS_IO_ERROR;
        session->helperStep = 0;
        return SSF_TLS_IO_SUCCESS;
    default:
        return SSF_TLS_IO_ERROR;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: parses a CertificateVerify body (RFC 8446 4.4.3)                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCParseCertificateVerify(const uint8_t *body, size_t bodyLen,
                                           uint16_t *schemeOut, uint16_t *sigLenOut,
                                           uint8_t *alertOut)
{
    uint16_t scheme;
    uint16_t sigLen;

    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(schemeOut != NULL);
    SSF_REQUIRE(sigLenOut != NULL);
    SSF_REQUIRE(alertOut != NULL);

    *schemeOut = 0;
    *sigLenOut = 0;

    /* The scheme and a non-empty signature, exactly filling the message */
    *alertOut = SSF_TLS_ALERT_DECODE_ERROR;
    if (bodyLen < 4) return false;
    scheme = _SSFTLSCGet16(&body[0]);
    sigLen = _SSFTLSCGet16(&body[2]);
    /* Is it empty, or does it not fill the message? */
    if ((sigLen == 0u) || ((4u + ((size_t)sigLen)) != bodyLen)) return false;
    *alertOut = SSF_TLS_ALERT_ILLEGAL_PARAMETER;

    /* Only offered handshake schemes; never rsa_pkcs1_* in CertificateVerify (4.2.3) */
    switch (scheme)
    {
    case SSF_TLS_SIG_ED25519:
    case SSF_TLS_SIG_ECDSA_SECP256R1_SHA256:
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA256:
    case SSF_TLS_SIG_ECDSA_SECP384R1_SHA384:
    case SSF_TLS_SIG_RSA_PSS_RSAE_SHA384:
#if _SSF_TLSC_MLDSA44
    case SSF_TLS_SIG_MLDSA44:
#endif
#if _SSF_TLSC_MLDSA65
    case SSF_TLS_SIG_MLDSA65:
#endif
#if _SSF_TLSC_MLDSA87
    case SSF_TLS_SIG_MLDSA87:
#endif
        break;
    default:
        return false;
    }
    *schemeOut = scheme;
    *sigLenOut = sigLen;
    *alertOut = 0;
    return true;
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
bool _SSFTLSCParseCertificateVerifyForTest(const uint8_t *body, size_t bodyLen,
                                           uint16_t *schemeOut, uint16_t *sigLenOut)
{
    uint8_t alert;

    return _SSFTLSCParseCertificateVerify(body, bodyLen, schemeOut, sigLenOut, &alert);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: RECV_CV state; receives the server CertificateVerify, resumable                     */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCHandleRecvCV(SSFTLSCSession_t *session)
{
    const uint8_t *buf = NULL;
    size_t bodyLen;
    uint8_t hsType;
    uint8_t cvTranscriptHash[SSF_TLS_MAX_HASH_SIZE];
    SSFTLSIOResult_t r;

    SSF_REQUIRE(session != NULL);

    switch (session->helperStep)
    {
    case 0:
        SSF_TLS_TRACE_CERT_INFO(&session->rec.trace, "Certificate chain verified");
        session->helperStep = 1;
        /* fall through */
    case 1:
        /* Snapshot the transcript before CertificateVerify; idempotent while it is unchanged */
        SSFTLSTranscriptHash(&session->rec.transcript, cvTranscriptHash, sizeof(cvTranscriptHash));
        SSF_TLS_TRACE_CRYPTO_DEBUG(&session->rec.trace, "CV transcript hash (len=%u)",
                                   session->rec.hashLen);

        r = SSFTLSRecRecvHandshakeOnce(&session->rec, &buf, &bodyLen, &hsType, true);
        if (r != SSF_TLS_IO_SUCCESS) return r;
        if (hsType != SSF_TLS_HS_CERTIFICATE_VERIFY)
        { SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Expected CertVerify, got type=%u", hsType);
          _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_UNEXPECTED_MSG); return SSF_TLS_IO_ERROR; }

        /* Parse and set up the VERIFY_SIG step; no further I/O */
        {
            const uint8_t *cvBody = &buf[4];
            uint16_t sigScheme;
            uint16_t sigDataLen;
            uint8_t signContent[64 + 33 + 1 + SSF_TLS_MAX_HASH_SIZE];
            size_t signContentLen = ((64u + 33u) + 1u) + session->rec.hashLen;
            const uint8_t *leafPubKey = session->hsScratch.leafPubKey;
            size_t leafPubKeyLen = session->hsScratchLen;
            uint8_t alert;

            if (!_SSFTLSCParseCertificateVerify(cvBody, bodyLen, &sigScheme, &sigDataLen,
                                                &alert))
            { SSF_TLS_TRACE_CRYPTO_ERROR(&session->rec.trace, "CertificateVerify rejected");
              _SSF_TLSC_ALERT(session, alert); return SSF_TLS_IO_ERROR; }
            if (!_SSFTLSCSchemeMatchesKey(sigScheme, session->leafKeyType))
            {
                SSF_TLS_TRACE_CRYPTO_ERROR(&session->rec.trace,
                                           "CertificateVerify scheme 0x%04x does not fit the "
                                           "leaf key", sigScheme);
                _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
                return SSF_TLS_IO_ERROR;
            }

            SSF_TLS_TRACE_CRYPTO_INFO(&session->rec.trace,
                                      "CertificateVerify: scheme=0x%04x sigLen=%u",
                                      sigScheme, sigDataLen);

            memset(signContent, 0x20, 64);
            memcpy(&signContent[64], "TLS 1.3, server CertificateVerify", 33);
            signContent[97] = 0x00;
            memcpy(&signContent[98], cvTranscriptHash, session->rec.hashLen);

            SSF_TLS_TRACE_CRYPTO_DEBUG(&session->rec.trace,
                                       "CV verify: scheme=0x%04x pubKeyLen=%zu",
                                       sigScheme, leafPubKeyLen);

            /* sigData points into hsBuf, which holds the message until the VERIFY_SIG step */
            {
                SSF_ASSERT(signContentLen <= sizeof(session->cryptoWork.signContent));
                session->cryptoWork.session = session;
                session->cryptoWork.sigScheme = sigScheme;
                memcpy(session->cryptoWork.signContent, signContent, signContentLen);
                session->cryptoWork.signContentLen = signContentLen;
                session->cryptoWork.sigData = &cvBody[4];
                session->cryptoWork.sigDataLen = (uint32_t)sigDataLen;
                session->cryptoWork.leafPubKey = leafPubKey;
                session->cryptoWork.leafPubKeyLen = (uint32_t)leafPubKeyLen;
            }
        }
        session->helperStep = 0;
        return SSF_TLS_IO_SUCCESS;
    default:
        return SSF_TLS_IO_ERROR;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: writes the client Finished over the transcript so far; returns its length.          */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCBuildClientFinished(SSFTLSCSession_t *s, uint8_t *finishedOut)
{
    uint8_t verifyData[SSF_TLS_MAX_HASH_SIZE];
    uint8_t thash[SSF_TLS_MAX_HASH_SIZE];

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(finishedOut != NULL);

    SSFTLSTranscriptHash(&s->rec.transcript, thash, sizeof(thash));
    SSFTLSComputeFinished(s->rec.hash, s->clientHsTrafficSecret, s->rec.hashLen,
                          thash, s->rec.hashLen, verifyData, s->rec.hashLen);
    finishedOut[0] = SSF_TLS_HS_FINISHED;
    _SSFTLSCPut24(&finishedOut[1], s->rec.hashLen);
    memcpy(&finishedOut[4], verifyData, s->rec.hashLen);
    _SSF_TLSC_SCRUB(verifyData);
    return (4u + ((size_t)s->rec.hashLen));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: switches sending to the client application traffic keys after the client Finished.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCEnterAppSendKeys(SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    SSFTLSRecEnterAppSendKeys(&s->rec);
    /* Handshake traffic secrets are spent; application secrets stay for KeyUpdate */
    _SSF_TLSC_SCRUB_N("clientHsTrafficSecret", s->clientHsTrafficSecret,
                      sizeof(s->clientHsTrafficSecret));
    _SSF_TLSC_SCRUB_N("serverHsTrafficSecret", s->serverHsTrafficSecret,
                      sizeof(s->serverHsTrafficSecret));
    SSF_TLS_TRACE_HS_INFO(&s->rec.trace, "Handshake complete, connected (suite=0x%04x)",
                          s->rec.cipherSuite);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the buffer the client CertificateVerify and Finished are built in, its size.*/
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_SSFTLSCClientFlight(SSFTLSCSession_t *s, size_t *sizeOut)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(sizeOut != NULL);

#if _SSF_TLSC_MLDSA_SIGN
    /* Is it an ML-DSA scheme, whose signature is too large for hsScratch? */
    if ((s->clientScheme == SSF_TLS_SIG_MLDSA44) || (s->clientScheme == SSF_TLS_SIG_MLDSA65) ||
        (s->clientScheme == SSF_TLS_SIG_MLDSA87))
    {
        /* Yes, use hsBuf, idle once the server Finished is taken and the Certificate sent */
        *sizeOut = SSF_TLSC_HSBUF_SIZE;
        return s->hsBuf;
    }
#endif
    *sizeOut = sizeof(s->hsScratch.clientFlight);
    return s->hsScratch.clientFlight;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: SIGN_CV crypto step; signs the CertificateVerify and appends the client Finished    */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFTLSCSignCVStep(SSFTLSCSession_t *s)
{
    uint8_t thash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t *flight;
    size_t flightSize;
    size_t cvLen;

    SSF_REQUIRE(s != NULL);

    flight = _SSFTLSCClientFlight(s, &flightSize);
    SSFTLSTranscriptHash(&s->rec.transcript, thash, sizeof(thash));
    if (!_SSFTLSCSignClientCV(s, s->clientScheme, thash, s->rec.hashLen, flight,
                              flightSize - (4u + SSF_TLS_MAX_HASH_SIZE), &cvLen))
    {
        SSF_TLS_TRACE_CRYPTO_ERROR(&s->rec.trace, "Client CertificateVerify signing failed");
        return false;
    }
    SSFTLSTranscriptUpdate(&s->rec.transcript, flight, cvLen);
    s->hsScratchLen = cvLen + _SSFTLSCBuildClientFinished(s, &flight[cvLen]);
    SSF_TLS_TRACE_CRYPTO_INFO(&s->rec.trace, "Client CertificateVerify signed (scheme 0x%04x)",
                              s->clientScheme);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: RECV_FIN_SEND_FIN state; verifies the server Finished, sends the client's.          */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSIOResult_t _SSFTLSCHandleRecvFinSendFin(SSFTLSCSession_t *session)
{
    const uint8_t *buf = NULL;
    size_t bodyLen;
    uint8_t hsType;
    uint8_t handshakeSecret[SSF_TLS_MAX_HASH_SIZE];
    /* [empty Certificate] Finished, the client's last flight sent as one record */
    uint8_t finishedMsg[SSF_TLSC_EMPTY_CERT_LEN + 4 + SSF_TLS_MAX_HASH_SIZE];
    size_t certLen;
    uint8_t finTranscriptHash[SSF_TLS_MAX_HASH_SIZE];
    uint8_t expectedVerifyData[SSF_TLS_MAX_HASH_SIZE];
    bool isFinishedOk;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(session != NULL);

    switch (session->helperStep)
    {
    case 0:
        SSF_TLS_TRACE_CRYPTO_INFO(&session->rec.trace, "CertificateVerify signature verified");
        session->helperStep = 1;
        /* fall through */
    case 1:
        /* Receive the server Finished; verify_data excludes it, so snapshot first (4.4.4) */
        SSFTLSTranscriptHash(&session->rec.transcript, finTranscriptHash,
                             sizeof(finTranscriptHash));
        r = SSFTLSRecRecvHandshakeOnce(&session->rec, &buf, &bodyLen, &hsType, true);
        if (r != SSF_TLS_IO_SUCCESS) return r;
        if (hsType != SSF_TLS_HS_FINISHED)
        { SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Expected Finished, got type=%u", hsType);
          _SSF_TLSC_ALERT(session, SSF_TLS_ALERT_UNEXPECTED_MSG); return SSF_TLS_IO_ERROR; }
        /* Bytes after Finished would be under the wrong keys */
        if (!SSFTLSRecHandshakeAtRecordEnd(&session->rec, "Server Finished"))
        { return SSF_TLS_IO_ERROR; }
        SSF_TLS_TRACE_HS_DEBUG(&session->rec.trace, "Server Finished received");
#if SSF_CONFIG_TLSC_UNIT_TEST == 1
        /* Is a corrupted server Finished being simulated? */
        if (_ssftlscUTCorruptServerFinished && (bodyLen > 0)) ((uint8_t *)buf)[4] ^= 0x01u;
#endif

        /* Compare verify_data in constant time; any mismatch terminates (RFC 8446 4.4.4) */
        SSFTLSComputeFinished(session->rec.hash, session->serverHsTrafficSecret,
                              session->rec.hashLen, finTranscriptHash, session->rec.hashLen,
                              expectedVerifyData, session->rec.hashLen);
        isFinishedOk = ((bodyLen == (size_t)session->rec.hashLen) &&
                        SSFCryptCTMemEq(expectedVerifyData, &buf[4], session->rec.hashLen));
        SSFCryptSecureZero(expectedVerifyData, sizeof(expectedVerifyData));
        /* Is the server Finished wrong? */
        if (!isFinishedOk)
        {
            SSF_TLS_TRACE_HS_ERROR(&session->rec.trace, "Server Finished verify_data mismatch");
            _SSF_TLSC_ALERT(session, (bodyLen == (size_t)session->rec.hashLen) ?
                            SSF_TLS_ALERT_DECRYPT_ERROR : SSF_TLS_ALERT_DECODE_ERROR);
            return SSF_TLS_IO_ERROR;
        }

        /* Derive the application traffic keys */
        memcpy(handshakeSecret, session->savedHandshakeSecret, session->rec.hashLen);

        SSF_TLS_TRACE_CRYPTO_INFO(&session->rec.trace, "Deriving application keys");
        isFinishedOk = _SSFTLSCDeriveAppKeys(session, handshakeSecret);
        /* The handshake secret is spent once the master secret is derived */
        _SSF_TLSC_SCRUB(handshakeSecret);
        _SSF_TLSC_SCRUB_N("savedHandshakeSecret", session->savedHandshakeSecret,
                          sizeof(session->savedHandshakeSecret));
        if (!isFinishedOk)
        { SSF_TLS_TRACE_CRYPTO_ERROR(&session->rec.trace, "DeriveAppKeys failed");
          return SSF_TLS_IO_ERROR; }

        /* Is there client authentication, sent by the SEND_CLIENT_CERT..SEND_CV_FIN states? */
        if (session->clientScheme != 0u)
        {
            /* Yes */
            session->helperStep = 0;
            return SSF_TLS_IO_SUCCESS;
        }

        /* No, an empty Certificate, covered by Finished, answers a request (4.4.2, 4.4.4) */
        certLen = session->certRequested ? SSF_TLSC_EMPTY_CERT_LEN : 0u;
        /* Was a certificate requested? */
        if (certLen != 0u)
        {
            /* Yes, build the empty Certificate */
            memset(finishedMsg, 0, SSF_TLSC_EMPTY_CERT_LEN);
            finishedMsg[0] = SSF_TLS_HS_CERTIFICATE;
            _SSFTLSCPut24(&finishedMsg[1], SSF_TLSC_EMPTY_CERT_LEN - 4u);
            SSFTLSTranscriptUpdate(&session->rec.transcript, finishedMsg, SSF_TLSC_EMPTY_CERT_LEN);
        }
        /* The client handshake send keys are already installed */
        (void)_SSFTLSCBuildClientFinished(session, &finishedMsg[certLen]);
        session->helperStep = 2;
        /* fall through */
    case 2:
        /* Send the client Finished; a resumed call sends the record already encrypted */
        certLen = session->certRequested ? SSF_TLSC_EMPTY_CERT_LEN : 0u;
        r = SSFTLSRecSendEncOnce(&session->rec, SSF_TLS_CT_HANDSHAKE,
                                      finishedMsg, certLen + 4u + session->rec.hashLen);
        _SSF_TLSC_SCRUB(finishedMsg);
        if (r != SSF_TLS_IO_SUCCESS) return r;
        _SSFTLSCEnterAppSendKeys(session);
        session->helperStep = 0;
        return SSF_TLS_IO_SUCCESS;
    default:
        return SSF_TLS_IO_ERROR;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Session lifecycle and the SSFNetTransport_t operations                                        */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_MAGIC               (0x544c5343ul)   /* 'TLSC' */

/* The transport is the session's first member, as _SSFTLSCSelf() needs */
typedef char _SSFTLSCTransportFirst_t[(offsetof(SSFTLSCSession_t, transport) == 0u) ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the session that owns transport t, its first member                         */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSCSession_t *_SSFTLSCSelf(SSFNetTransport_t *t)
{
    SSFTLSCSession_t *s;

    SSF_REQUIRE(t != NULL);
    s = (SSFTLSCSession_t *)(void *)t;
    SSF_REQUIRE(s->magic == SSF_TLSC_MAGIC);
    return s;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: points the record connection at this session's buffers and sets its limits.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCRecSetup(SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    s->rec.role = SSF_TLSREC_ROLE_CLIENT;
    s->rec.buf = s->hsBuf;
    s->rec.bufRoom = SSF_TLSC_HSBUF_SIZE;
    s->rec.io.sendBuf = s->sendRecordBuf;
    s->rec.io.sendBufSize = sizeof(s->sendRecordBuf);
    s->rec.maxRecvRecord = SSF_TLSC_CONFIG_MAX_RECV_RECORD;
    s->rec.maxSendRecord = SSF_TLSC_CONFIG_MAX_SEND_RECORD;
    s->rec.maxHandshakeMsg = SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG;
    s->rec.keyUpdateRecords = SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: wipes all per-connection state, keys included, and returns the session to IDLE      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCReset(SSFTLSCSession_t *s)
{
    SSFNetTransport_t transport;
    SSFNetTransport_t *inner;
    SSFTLSRecTrustStore_t trust;
    SSFTLSTraceCtx_t trace;
    bool allowUnauthenticated;
    bool allowNoServerName;
    SSFTLSCValidityPolicy_t validityPolicy;
    const uint8_t *const *clientChainDer;
    const uint32_t *clientChainLens;
    const SSFPKey_t *clientKey;
    uint8_t clientChainCount;
    const char *const *alpnProtos;
    uint8_t alpnCount;
    uint32_t magic;

    SSF_REQUIRE(s != NULL);

    /* Keep the configuration across the wipe */
    transport = s->transport;
    inner = s->rec.inner;
    trust = s->trust;
    trace = s->rec.trace;
    allowUnauthenticated = s->allowUnauthenticated;
    allowNoServerName = s->allowNoServerName;
    validityPolicy = s->validityPolicy;
    clientChainDer = s->clientChainDer;
    clientChainLens = s->clientChainLens;
    clientKey = s->clientKey;
    clientChainCount = s->clientChainCount;
    alpnProtos = s->alpnProtos;
    alpnCount = s->alpnCount;
    magic = s->magic;

    if (s->rec.sendStateInited) SSFTLSRecordStateDeInit(&s->rec.sendState);
    if (s->rec.recvStateInited) SSFTLSRecordStateDeInit(&s->rec.recvState);
    SSFCryptSecureZero(s, sizeof(*s));

    s->transport = transport;
    s->rec.inner = inner;
    s->trust = trust;
    s->rec.trace = trace;
    s->allowUnauthenticated = allowUnauthenticated;
    s->allowNoServerName = allowNoServerName;
    s->validityPolicy = validityPolicy;
    s->clientChainDer = clientChainDer;
    s->clientChainLens = clientChainLens;
    s->clientKey = clientKey;
    s->clientChainCount = clientChainCount;
    s->alpnProtos = alpnProtos;
    s->alpnCount = alpnCount;
    s->magic = magic;
    _SSFTLSCRecSetup(s);
    s->hsState = SSF_TLSC_HS_IDLE;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: wipes every secret and plaintext buffer and de-initializes the record states        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCWipeKeys(SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    SSFTLSRecWipe(&s->rec);
    _SSF_TLSC_SCRUB_N("ephemeralPrivKey", s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey));
    _SSF_TLSC_SCRUB_N("savedHandshakeSecret", s->savedHandshakeSecret,
                      sizeof(s->savedHandshakeSecret));
    _SSF_TLSC_SCRUB_N("clientHsTrafficSecret", s->clientHsTrafficSecret,
                      sizeof(s->clientHsTrafficSecret));
    _SSF_TLSC_SCRUB_N("serverHsTrafficSecret", s->serverHsTrafficSecret,
                      sizeof(s->serverHsTrafficSecret));
    _SSF_TLSC_SCRUB_N("cryptoWork", &s->cryptoWork, sizeof(s->cryptoWork));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: ends a failed connection; returns CLOSED if the peer closed, else ERROR             */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCFail(SSFTLSCSession_t *s)
{
    SSFNetIOResult_t nr;

    SSF_REQUIRE(s != NULL);

    nr = SSFTLSRecFail(&s->rec);
    _SSFTLSCWipeKeys(s);
    s->hsState = SSF_TLSC_HS_ERROR;
    s->helperStep = 0;
    return nr;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if step result r ends this call, with *resOut: a wait or the failure.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCIsStop(SSFTLSCSession_t *s, SSFTLSIOResult_t r, SSFNetIOResult_t *resOut)
{
    SSF_REQUIRE(s != NULL);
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
        *resOut = _SSFTLSCFail(s);
        return true;
    }
    /* No, it is done */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: VERIFY_CHAIN crypto step; false if the server's chain is refused, any alert set.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCVerifyChainStep(SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    /* Are there no trust anchors? */
    if (s->trust.count == 0u)
    {
        /* Yes, open() refused this without the opt-in; check again, never skip silently */
#if SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED == 1
        if (s->allowUnauthenticated == false) return false;
        SSF_TLS_TRACE_CERT_ERROR(&s->rec.trace,
                                 "Server NOT authenticated: no trust anchors, "
                                 "unauthenticated mode");
#else
        return false;
#endif
    }
    else if (!_SSFTLSCValidityDecide(s))
    {
        /* No, but the policy needs a trusted time and there is none */
        _SSF_TLSC_ALERT(s, SSF_TLS_ALERT_INTERNAL_ERROR);
        return false;
    }
    else
    {
        /* No, verify the chain */
        _SSFTLSCVerifyChainWork(&s->cryptoWork);
        /* Did verification fail? */
        if (!s->cryptoWork.chainVerifyOk)
        {
            /* Yes, explain the refusals a self-made certificate most often meets */
            SSF_TLS_TRACE_CERT_ERROR(&s->rec.trace,
                                     "Certificate chain verification failed: "
                                     "code %d, cert[%u]%s",
                                     (int)s->cryptoWork.chainVerifyErr.code,
                                     s->cryptoWork.chainVerifyErr.certIdx,
                                     (s->cryptoWork.chainVerifyErr.code ==
                                      SSF_X509_VERIFY_ERR_VERSION) ?
                                     " (an X.509 v1 or v2 certificate: v3 with a "
                                     "subjectAltName for the host is required)" :
                                     (s->cryptoWork.chainVerifyErr.code ==
                                      SSF_X509_VERIFY_ERR_HOSTNAME) ?
                                     " (no subjectAltName names the host; the Common "
                                     "Name is not used)" : "");
            /* Was the chain cut at the configured depth? */
            if (s->cryptoWork.chainSeen > s->cryptoWork.chainLen)
            {
                /* Yes */
                SSF_TLS_TRACE_CERT_ERROR(&s->rec.trace,
                                         "Certificate chain truncated: %u of "
                                         "%u certs kept "
                                         "(SSF_X509_CONFIG_MAX_CHAIN_DEPTH)",
                                         s->cryptoWork.chainLen, s->cryptoWork.chainSeen);
            }
            _SSF_TLSC_ALERT(s, SSFTLSRecChainAlert(s->cryptoWork.chainVerifyErr.code));
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: one step up to the server's CertificateVerify; false to return *resOut.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCStepServer(SSFTLSCSession_t *s, SSFNetIOResult_t *resOut)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(resOut != NULL);

    switch (s->hsState)
    {
    case SSF_TLSC_HS_SEND_CH:
    case SSF_TLSC_HS_RECV_SH:
        if (_SSFTLSCIsStop(s, _SSFTLSCHandleSendCH(s), resOut)) return false;
        s->helperStep = 0;
        s->hsState = SSF_TLSC_HS_DERIVE_HS_KEYS;
        break;

    case SSF_TLSC_HS_DERIVE_HS_KEYS:
        s->cryptoWork.session = s;
        _SSFTLSCDeriveHSKeysWork(&s->cryptoWork);
        /* Is the server's key share unusable? */
        if (!s->cryptoWork.keyExchangeOk)
        {
            SSF_TLS_TRACE_CRYPTO_ERROR(&s->rec.trace, "DeriveHandshakeKeys failed");
            _SSF_TLSC_ALERT(s, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
            *resOut = _SSFTLSCFail(s);
            return false;
        }
        s->hsState = SSF_TLSC_HS_RECV_EE_CERT;
        *resOut = SSF_NET_IO_WANT_WRITE;      /* The key exchange was this call's step */
        return false;

    case SSF_TLSC_HS_RECV_EE_CERT:
        if (_SSFTLSCIsStop(s, _SSFTLSCHandleRecvEECert(s), resOut)) return false;
        s->helperStep = 0;
        s->hsState = SSF_TLSC_HS_VERIFY_CHAIN;
        break;

    case SSF_TLSC_HS_VERIFY_CHAIN:
        /* Is the server's chain refused? */
        if (!_SSFTLSCVerifyChainStep(s))
        {
            /* Yes */
            *resOut = _SSFTLSCFail(s);
            return false;
        }
        s->hsState = SSF_TLSC_HS_RECV_CV;
        *resOut = SSF_NET_IO_WANT_WRITE;      /* The chain was this call's step */
        return false;

    case SSF_TLSC_HS_RECV_CV:
        if (_SSFTLSCIsStop(s, _SSFTLSCHandleRecvCV(s), resOut)) return false;
        s->helperStep = 0;
        s->hsState = SSF_TLSC_HS_VERIFY_SIG;
        break;

    case SSF_TLSC_HS_VERIFY_SIG:
        _SSFTLSCVerifySigWork(&s->cryptoWork);
        /* Is the CertificateVerify signature invalid (4.4.3)? */
        if (!s->cryptoWork.sigVerifyOk)
        {
            SSF_TLS_TRACE_CRYPTO_ERROR(&s->rec.trace, "CertificateVerify signature INVALID");
            _SSF_TLSC_ALERT(s, SSF_TLS_ALERT_DECRYPT_ERROR);
            *resOut = _SSFTLSCFail(s);
            return false;
        }
        s->hsState = SSF_TLSC_HS_RECV_FIN_SEND_FIN;
        *resOut = SSF_NET_IO_WANT_WRITE;      /* The signature was this call's step */
        return false;

    default:
        *resOut = SSF_NET_IO_ERROR;
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: one step from the server's Finished to the client's; false to return *resOut.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCStepClient(SSFTLSCSession_t *s, SSFNetIOResult_t *resOut)
{
    SSFTLSIOResult_t r;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(resOut != NULL);

    switch (s->hsState)
    {
    case SSF_TLSC_HS_RECV_FIN_SEND_FIN:
        if (_SSFTLSCIsStop(s, _SSFTLSCHandleRecvFinSendFin(s), resOut)) return false;
        s->helperStep = 0;
        /* Is there client authentication? */
        if (s->clientScheme != 0u)
        {
            /* Yes, send the client flight */
            s->certSendOff = 0;
            s->hsState = SSF_TLSC_HS_SEND_CLIENT_CERT;
            break;
        }
        /* No, hsBuf now holds application data */
        s->rec.bufLen = 0;
        s->rec.bufPos = 0;
        s->rec.connected = true;
        s->hsState = SSF_TLSC_HS_COMPLETE;
        *resOut = SSF_NET_IO_SUCCESS;
        return false;

    case SSF_TLSC_HS_SEND_CLIENT_CERT:
        r = _SSFTLSCSendHandshakeOnce(s, NULL, _SSFTLSCClientCertMsgLen(s));
        if (_SSFTLSCIsStop(s, r, resOut)) return false;
        s->hsState = SSF_TLSC_HS_SIGN_CV;
        break;

    case SSF_TLSC_HS_SIGN_CV:
        /* Did signing fail? */
        if (!_SSFTLSCSignCVStep(s))
        {
            /* Yes */
            _SSF_TLSC_ALERT(s, SSF_TLS_ALERT_INTERNAL_ERROR);
            *resOut = _SSFTLSCFail(s);
            return false;
        }
        s->certSendOff = 0;
        s->hsState = SSF_TLSC_HS_SEND_CV_FIN;
        *resOut = SSF_NET_IO_WANT_WRITE;      /* The signature was this call's step */
        return false;

    case SSF_TLSC_HS_SEND_CV_FIN:
    {
        size_t flightSize;
        uint8_t *flight = _SSFTLSCClientFlight(s, &flightSize);

        r = _SSFTLSCSendHandshakeOnce(s, flight, s->hsScratchLen);
        /* Is the Finished encrypted in sendRecordBuf, or the connection failing? */
        if (r != SSF_TLS_IO_WANT_WRITE)
        {
            /* Yes, wipe the flight before the result is acted on */
            _SSF_TLSC_SCRUB_N("clientFlight", flight, flightSize);
        }
        if (_SSFTLSCIsStop(s, r, resOut)) return false;
        _SSFTLSCEnterAppSendKeys(s);
        s->rec.bufLen = 0;
        s->rec.bufPos = 0;
        s->rec.connected = true;
        s->hsState = SSF_TLSC_HS_COMPLETE;
        *resOut = SSF_NET_IO_SUCCESS;
        return false;
    }

    default:
        *resOut = SSF_NET_IO_ERROR;
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: advances the handshake, running at most one public-key step per call.               */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCDrive(SSFTLSCSession_t *s)
{
    SSFNetIOResult_t res = SSF_NET_IO_ERROR;
    bool isMore = true;

    SSF_REQUIRE(s != NULL);

    if (s->hsState == SSF_TLSC_HS_COMPLETE) return SSF_NET_IO_SUCCESS;
    /* Did it fail? */
    if (s->hsState == SSF_TLSC_HS_ERROR)
    {
        /* Yes */
        return s->rec.peerClosed ? SSF_NET_IO_CLOSED : SSF_NET_IO_ERROR;
    }
    if (s->hsState == SSF_TLSC_HS_IDLE) return SSF_NET_IO_ERROR;      /* Not opened */

    while (isMore)
    {
        /* Is it a step up to the server's CertificateVerify? */
        if (s->hsState <= SSF_TLSC_HS_VERIFY_SIG)
        {
            /* Yes */
            isMore = _SSFTLSCStepServer(s, &res);
        }
        else
        {
            /* No, from the server's Finished on */
            isMore = _SSFTLSCStepClient(s, &res);
        }
    }
    return res;
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
SSFTLSIOResult_t _SSFTLSCSendHandshakeForTest(SSFTLSCSession_t *session, const uint8_t *msg,
                                              size_t msgLen)
{
    return _SSFTLSCSendHandshakeOnce(session, msg, msgLen);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the inner connection to hostStr:port was started and the handshake armed.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                         uint16_t port)
{
    SSFTLSCSession_t *s;
    size_t hostLen;

    SSF_REQUIRE(hostStr != NULL);
    SSF_REQUIRE(hostSize > 0);
    s = _SSFTLSCSelf(t);
    SSF_REQUIRE(s->hsState == SSF_TLSC_HS_IDLE);
    s->rec.helloSent = false;                         /* The last attempt's, even if refused */

    if (SSFStrLen(hostStr, hostSize, &hostLen) == false) return false;
    /* Is the server name empty without the opt-in? */
    if ((hostLen == 0) && (s->allowNoServerName == false))
    {
        /* Yes */
        SSF_TLS_TRACE_HS_ERROR(&s->rec.trace,
                               "Empty host refused (SSFTLSCSetNoServerName() opts in)");
        return false;
    }
    if (hostLen >= SSF_TLSC_MAX_HOST_SIZE) return false;
    if (port == 0) return false;
    /* Does it end in a dot that is not one absolute name's root: ".", or ".."? */
    if ((hostLen != 0u) && (hostStr[hostLen - 1u] == '.') &&
        ((hostLen == 1u) || (hostStr[hostLen - 2u] == '.')))
    {
        /* Yes */
        SSF_TLS_TRACE_HS_ERROR(&s->rec.trace, "Host '%s' refused: empty label", hostStr);
        return false;
    }
    /* Is it an IPv6 literal, which could never be verified on IPv4-only SSF? */
    if (memchr(hostStr, ':', hostLen) != NULL)
    {
        SSF_TLS_TRACE_HS_ERROR(&s->rec.trace, "IPv6 host '%s' refused: SSF is IPv4 only", hostStr);
        return false;
    }

    /* Fail closed: without trust anchors do not connect at all unless the caller opted in */
#if SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED == 1
    /* Are there no trust anchors and no opt-in? */
    if ((s->trust.count == 0u) && (s->allowUnauthenticated == false))
    {
        SSF_TLS_TRACE_CERT_ERROR(&s->rec.trace, "No trust anchors: refusing to connect "
                                 "(SSFTLSCSetUnauthenticated() opts in)");
        return false;
    }
#else
    /* Are there no trust anchors? */
    if (s->trust.count == 0u)
    {
        SSF_TLS_TRACE_CERT_ERROR(&s->rec.trace, "No trust anchors: refusing to connect");
        return false;
    }
#endif

    /* Is there no server name, so that no certificate name will be checked? */
    if (hostLen == 0)
    {
        /* Yes */
        _SSF_TLSC_CERT_WARN(&s->rec.trace, "No server name: SNI not sent, certificate names not "
                            "checked; any chain to a trust anchor is accepted");
    }

    _SSFTLSCReset(s);
    /* Connect to the host as given: a root dot keeps the resolver from adding a search domain */
    if (s->rec.inner->open(s->rec.inner, hostStr, hostLen + 1u, port) == false) return false;
    /* Is there a root dot, which SNI and the name check leave out (RFC 6066 3, RFC 6125 6.2.1)? */
    if ((hostLen != 0u) && (hostStr[hostLen - 1u] == '.')) hostLen--;
    memcpy(s->host, hostStr, hostLen);
    s->host[hostLen] = '\0';
    s->hsHostname = s->host;
    s->hsPort = port;

    s->rec.innerOpen = true;
    s->helperStep = 0;
    s->hsState = SSF_TLSC_HS_SEND_CH;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS once the handshake is complete, WANT_READ/WANT_WRITE while in progress.       */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCPollOpen(SSFNetTransport_t *t)
{
    return _SSFTLSCDrive(_SSFTLSCSelf(t));
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
bool _SSFTLSCPostHandshakeFeedForTest(SSFTLSCSession_t *session, const uint8_t *rec,
                                      size_t recLen, uint8_t *alertOut, uint8_t *keyUpdateOut)
{
    SSF_REQUIRE(session != NULL);

    return SSFTLSRecPostHandshakeFeed(&session->rec, rec, recLen, alertOut, keyUpdateOut);
}

void _SSFTLSCNextTrafficSecretForTest(const SSFTLSCSession_t *session, uint8_t *secretInOut)
{
    SSF_REQUIRE(session != NULL);

    SSFTLSRecNextTrafficSecret(&session->rec, secretInOut);
}

bool _SSFTLSCRecordTypeAllowedForTest(const SSFTLSCSession_t *session, uint8_t contentType)
{
    SSF_REQUIRE(session != NULL);

    return SSFTLSRecRecordTypeAllowed(&session->rec, contentType);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: answers the server's close_notify; CLOSED once answered, ERROR if bytes were lost   */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCCloseAnswer(SSFTLSCSession_t *s)
{
    SSFTLSIOResult_t r;

    SSF_REQUIRE(s != NULL);

    r = SSFTLSRecCloseAnswer(&s->rec);
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    return _SSFTLSCFail(s);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS with up to one record's worth of bytes accepted, else WANT_WRITE/CLOSED/ERROR */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                     size_t *sentOut)
{
    SSFTLSCSession_t *s;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen > 0);
    SSF_REQUIRE(sentOut != NULL);
    s = _SSFTLSCSelf(t);

    *sentOut = 0;
    if (s->rec.connected == false) return SSF_NET_IO_ERROR;
    /* Is the server's close_notify being answered? No new byte is taken */
    if (s->rec.peerCloseNotify) return _SSFTLSCCloseAnswer(s);
    if (s->rec.closeNotifySent) return SSF_NET_IO_ERROR;

    r = SSFTLSRecAppSend(&s->rec, buf, bufLen, sentOut);
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r != SSF_TLS_IO_SUCCESS) return _SSFTLSCFail(s);
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS with application bytes, else WANT_READ/WANT_WRITE/CLOSED/ERROR.               */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                     size_t *gotOut)
{
    SSFTLSCSession_t *s;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize > 0);
    SSF_REQUIRE(gotOut != NULL);
    s = _SSFTLSCSelf(t);

    *gotOut = 0;
    if (s->rec.connected == false) return SSF_NET_IO_ERROR;
    if (s->rec.peerCloseNotify) return _SSFTLSCCloseAnswer(s);

    r = SSFTLSRecAppRecv(&s->rec, bufOut, bufSize, gotOut);
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r == SSF_TLS_IO_SUCCESS) return SSF_NET_IO_SUCCESS;
    /* Did the server's close_notify end it, to be answered once our sent bytes are out? */
    if (s->rec.peerCloseNotify) return _SSFTLSCCloseAnswer(s);
    return _SSFTLSCFail(s);
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes sending: the partly written record, close_notify, then the inner shutdown().         */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCShutdown(SSFNetTransport_t *t)
{
    SSFTLSCSession_t *s;
    SSFTLSIOResult_t r;

    s = _SSFTLSCSelf(t);
    if (s->rec.connected == false) return SSF_NET_IO_ERROR;
    if (s->rec.peerCloseNotify) return _SSFTLSCCloseAnswer(s);

    r = SSFTLSRecShutdown(&s->rec);
    if (r == SSF_TLS_IO_SUCCESS) return SSF_NET_IO_SUCCESS;
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    return _SSFTLSCFail(s);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the connection without blocking: best-effort close_notify, inner close, key wipe.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCClose(SSFNetTransport_t *t)
{
    SSFTLSCSession_t *s;
    bool isHandshaking;
    bool isClientHelloSent;

    s = _SSFTLSCSelf(t);
    isClientHelloSent = s->rec.helloSent;
    isHandshaking = ((s->hsState != SSF_TLSC_HS_IDLE) && (s->hsState != SSF_TLSC_HS_COMPLETE) &&
                     (s->hsState != SSF_TLSC_HS_ERROR));

    SSFTLSRecClose(&s->rec, isHandshaking);
    _SSFTLSCReset(s);

    /* Kept for the app after close(), to tell how far a failed open got; open() clears it */
    s->rec.helloSent = isClientHelloSent;
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes a TLS client session over inner.                                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSCInit(SSFTLSCSession_t *session, SSFNetTransport_t *inner,
                 const SSFTLSRecTrustStore_t *trustStoreOpt)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic != SSF_TLSC_MAGIC);
    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(inner->open != NULL);
    SSF_REQUIRE(inner->pollOpen != NULL);
    SSF_REQUIRE(inner->send != NULL);
    SSF_REQUIRE(inner->recv != NULL);
    SSF_REQUIRE(inner->shutdown != NULL);
    SSF_REQUIRE(inner->close != NULL);

    memset(session, 0, sizeof(*session));
    session->transport.open = _SSFTLSCOpen;
    session->transport.pollOpen = _SSFTLSCPollOpen;
    session->transport.send = _SSFTLSCSend;
    session->transport.recv = _SSFTLSCRecv;
    session->transport.shutdown = _SSFTLSCShutdown;
    session->transport.close = _SSFTLSCClose;
    session->rec.inner = inner;
    _SSFTLSCRecSetup(session);
    SSF_REQUIRE((trustStoreOpt == NULL) || (trustStoreOpt->count == 0u) ||
                ((trustStoreOpt->caDer != NULL) && (trustStoreOpt->caDerLen != NULL)));
    if (trustStoreOpt != NULL) session->trust = *trustStoreOpt;
    session->hsState = SSF_TLSC_HS_IDLE;
    session->magic = SSF_TLSC_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Closes any connection and wipes the session.                                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSCDeInit(SSFTLSCSession_t *session)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);

    _SSFTLSCClose(&session->transport);
    SSFCryptSecureZero(session, sizeof(*session));
}

#if SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED == 1
/* --------------------------------------------------------------------------------------------- */
/* Opts in to, or out of, connecting without trust anchors.                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSCSetUnauthenticated(SSFTLSCSession_t *session, bool allow)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);
    SSF_REQUIRE((session->hsState == SSF_TLSC_HS_IDLE) ||
                (session->hsState == SSF_TLSC_HS_ERROR));        /* Not open, or failed */
    session->allowUnauthenticated = allow;
}
#endif /* SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED */

#if SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME == 1
/* --------------------------------------------------------------------------------------------- */
/* Opts in to, or out of, opening with an empty host and no server name check.                   */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSCSetNoServerName(SSFTLSCSession_t *session, bool allow)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);
    SSF_REQUIRE((session->hsState == SSF_TLSC_HS_IDLE) ||
                (session->hsState == SSF_TLSC_HS_ERROR));        /* Not open, or failed */
    session->allowNoServerName = allow;
}
#endif /* SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME */

#if SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
/* --------------------------------------------------------------------------------------------- */
/* Sets when the server chain's validity periods are checked; kept across connections.           */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSCSetValidityPolicy(SSFTLSCSession_t *session, SSFTLSCValidityPolicy_t policy)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);
    SSF_REQUIRE((session->hsState == SSF_TLSC_HS_IDLE) ||
                (session->hsState == SSF_TLSC_HS_ERROR));        /* Not open, or failed */
    SSF_REQUIRE(policy < SSF_TLSC_VALIDITY_MAX);
    session->validityPolicy = policy;
}
#endif /* SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if okmLen bytes of TLS-Exporter keying material were written to okmOut.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSCExportKeyingMaterial(SSFTLSCSession_t *session, const char *labelStr,
                                 const uint8_t *contextOpt, size_t contextLen, uint8_t *okmOut,
                                 size_t okmLen)
{
    size_t labelLen;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);
    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE(SSFStrLen(labelStr, SSF_TLSC_EXPORT_MAX_LABEL_LEN + 1u, &labelLen));
    SSF_REQUIRE((contextOpt != NULL) || (contextLen == 0u));
    SSF_REQUIRE(okmOut != NULL);
    SSF_REQUIRE((okmLen >= 1u) && (okmLen <= SSF_TLSC_EXPORT_MAX_OUT_LEN));

    /* Is the handshake not complete, so that there is no exporter secret? */
    if (session->hsState != SSF_TLSC_HS_COMPLETE)
    {
        /* Yes */
        return false;
    }
    SSFTLSRecExport(&session->rec, labelStr, contextOpt, contextLen, okmOut, okmLen);
    return true;
}

#if SSF_CONFIG_TLSC_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Runs the chain verification step on chainDer for session's server name and trust store.       */
/* --------------------------------------------------------------------------------------------- */
bool _SSFTLSCVerifyChainForTest(SSFTLSCSession_t *session, const uint8_t **chainDer,
                                const uint32_t *chainDerLen, uint8_t chainLen,
                                bool nowValid, uint64_t nowUnixSec, SSFX509VerifyErr_t *errOut)
{
    SSFTLSCCryptoWork_t *w;
    uint8_t i;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);
    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE((chainLen >= 1u) && (chainLen <= SSF_X509_CONFIG_MAX_CHAIN_DEPTH));
    SSF_REQUIRE(errOut != NULL);

    w = &session->cryptoWork;
    for (i = 0; i < chainLen; i++)
    {
        w->chainDerPtrs[i] = chainDer[i];
        w->chainDerLens[i] = chainDerLen[i];
    }
    w->chainLen = chainLen;
    w->session = session;
    w->hostname = session->hsHostname;
    w->nowUnixSec = nowUnixSec;
    w->nowValid = nowValid;
    /* Does the policy refuse to verify without a trusted time? */
    if (!_SSFTLSCValidityDecide(session))
    {
        /* Yes, reported as a failure with no chain error */
        errOut->code = SSF_X509_VERIFY_OK;
        errOut->certIdx = 0;
        return false;
    }
    _SSFTLSCVerifyChainWork(w);
    *errOut = w->chainVerifyErr;
    return w->chainVerifyOk;
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if this build can sign a CertificateVerify with a key of type.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCCanSignWithKey(SSFPKeyType_t type)
{
    switch (type)
    {
    case SSF_PKEY_TYPE_P256:    return (_SSF_TLSC_P256 && _SSF_TLSC_ECDSA_SIGN);
    case SSF_PKEY_TYPE_P384:    return (_SSF_TLSC_P384 && _SSF_TLSC_ECDSA_SIGN);
    case SSF_PKEY_TYPE_RSA:     return _SSF_TLSC_PSS;
    case SSF_PKEY_TYPE_ED25519: return true;
    case SSF_PKEY_TYPE_MLDSA44: return (_SSF_TLSC_MLDSA44 && _SSF_TLSC_MLDSA_SIGN);
    case SSF_PKEY_TYPE_MLDSA65: return (_SSF_TLSC_MLDSA65 && _SSF_TLSC_MLDSA_SIGN);
    case SSF_PKEY_TYPE_MLDSA87: return (_SSF_TLSC_MLDSA87 && _SSF_TLSC_MLDSA_SIGN);
    default:                    return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets, or clears, the client certificate and key; see _net/README.md.                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSCSetClientCert(SSFTLSCSession_t *session, const uint8_t *const *chainDerOpt,
                          const uint32_t *chainLensOpt, uint8_t chainCount,
                          const SSFPKey_t *keyOpt)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);
    SSF_REQUIRE((session->hsState == SSF_TLSC_HS_IDLE) ||
                (session->hsState == SSF_TLSC_HS_ERROR));        /* Not open, or failed */

    session->clientChainDer = NULL;
    session->clientChainLens = NULL;
    session->clientKey = NULL;
    session->clientChainCount = 0;
    /* Is the request to clear? */
    if ((chainDerOpt == NULL) && (chainLensOpt == NULL) && (chainCount == 0u) && (keyOpt == NULL))
    {
        /* Yes */
        return true;
    }
    /* Is only a part of a chain and key given? */
    if ((chainDerOpt == NULL) || (chainLensOpt == NULL) || (chainCount == 0u) ||
        (keyOpt == NULL) ||
        (keyOpt->type == SSF_PKEY_TYPE_NONE)) return false;

    if (!SSFTLSRecCertChainFits(chainDerOpt, chainLensOpt, chainCount)) return false;
    /* Is the key one this build cannot sign with (ECDSA or RSA-PSS signing compiled out)? */
    if (!_SSFTLSCCanSignWithKey(keyOpt->type))
    {
        /* Yes, refuse it now rather than send an empty Certificate at the handshake */
        SSF_TLS_TRACE_CERT_ERROR(&session->rec.trace, "Client key type cannot be signed with here");
        return false;
    }
    /* Does the leaf's public key differ from the key? */
    if (!SSFTLSRecCertMatchesKey(chainDerOpt[0], chainLensOpt[0], keyOpt))
    {
        SSF_TLS_TRACE_CERT_ERROR(&session->rec.trace, "Client certificate does not match its key");
        return false;
    }
    session->clientChainDer = chainDerOpt;
    session->clientChainLens = chainLensOpt;
    session->clientKey = keyOpt;
    session->clientChainCount = chainCount;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets, or clears, the ALPN protocol list; see _net/README.md.                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSCSetALPN(SSFTLSCSession_t *session, const char *const *protosOpt, uint8_t count)
{
    size_t total = 0;
    uint8_t i;

    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);
    SSF_REQUIRE((session->hsState == SSF_TLSC_HS_IDLE) ||
                (session->hsState == SSF_TLSC_HS_ERROR));        /* Not open, or failed */

    session->alpnProtos = NULL;
    session->alpnCount = 0;
    session->alpnChosen = 0;
    /* Is the request to clear? */
    if ((protosOpt == NULL) && (count == 0u)) return true;
    /* Is it only half a list? */
    if ((protosOpt == NULL) || (count == 0u)) return false;

    /* ProtocolName<1..2^8-1> (RFC 7301 3.1), the list within SSF_TLS_CONFIG_MAX_ALPN_LEN */
    for (i = 0; i < count; i++)
    {
        size_t n;

        n = _SSFTLSCAlpnLen(protosOpt[i]);

        if (n == 0u) return false;
        total += 1u + n;
        if (total > SSF_TLS_CONFIG_MAX_ALPN_LEN) return false;
    }
    session->alpnProtos = protosOpt;
    session->alpnCount = count;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the protocol the server chose with ALPN, or NULL; see _net/README.md.                 */
/* --------------------------------------------------------------------------------------------- */
const char *SSFTLSCGetALPN(const SSFTLSCSession_t *session)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);

    /* Is the handshake incomplete, as the choice precedes server authentication, or none made? */
    if ((session->hsState != SSF_TLSC_HS_COMPLETE) || (session->alpnChosen == 0u)) return NULL;
    return session->alpnProtos[session->alpnChosen - 1u];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the current handshake state.                                                          */
/* --------------------------------------------------------------------------------------------- */
SSFTLSCHandshakeState_t SSFTLSCGetHandshakeState(const SSFTLSCSession_t *session)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);

    return session->hsState;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the server's close_notify ended this connection.                              */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSCIsPeerCloseNotify(const SSFTLSCSession_t *session)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);

    return session->rec.peerCloseNotify;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the last open()'s ClientHello was fully sent; see ssftlsc.h.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSCIsClientHelloSent(const SSFTLSCSession_t *session)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(session->magic == SSF_TLSC_MAGIC);

    return session->rec.helloSent;
}
