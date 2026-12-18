/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx509_int.h                                                                                 */
/* Private declarations shared by the ssfx509*.c files; not part of the API.                     */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2020 Supurloop Software LLC                                                         */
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
#ifndef SSF_X509_INT_H_INCLUDE
#define SSF_X509_INT_H_INCLUDE

#include <stdint.h>
#include <stdbool.h>
#include "ssfx509.h"
#include "ssfasn1.h"
#include "ssfrsa.h"
#include "ssftls.h"

#ifdef __cplusplus
extern "C" {
#endif

/* RSA signature schemes this build verifies (each also needs an RSA key size enabled) */
#if (SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1)
#define _SSF_X509_RSA_PKCS1 (1u)
#else
#define _SSF_X509_RSA_PKCS1 (0u)
#endif
#if (SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1)
#define _SSF_X509_RSA_PSS (1u)
#else
#define _SSF_X509_RSA_PSS (0u)
#endif

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
/* Module-wide trace context for verification, defined in ssfx509.c */
extern SSFTLSTraceCtx_t _ssfx509TraceCtx;
#define _SSF_X509_TRACE_CTX (&_ssfx509TraceCtx)
#else
/* Tracing compiled out: the trace macros discard this NULL context */
#define _SSF_X509_TRACE_CTX ((SSFTLSTraceCtx_t *)NULL)
#endif

/* RFC 5280 Appendix A / RFC 1035 Sec. 2.3.4 upper bound on a dNSName */
#define _UB_DNS_NAME (253u)

/* Raw DER-encoded OID content bytes, defined in ssfx509.c */
extern const uint8_t _SSFX509OidEcPubKey[7u];
extern const uint8_t _SSFX509OidEcdsaSHA256[8u];
extern const uint8_t _SSFX509OidEcdsaSHA384[8u];
extern const uint8_t _SSFX509OidEd25519[3u];
extern const uint8_t _SSFX509OidHSSLMS[11u];
extern const uint8_t _SSFX509OidMLDSA44[9u];
extern const uint8_t _SSFX509OidMLDSA65[9u];
extern const uint8_t _SSFX509OidMLDSA87[9u];
extern const uint8_t _SSFX509OidP256[8u];
extern const uint8_t _SSFX509OidP384[5u];
extern const uint8_t _SSFX509OidRSAPKCS1SHA256[9u];
extern const uint8_t _SSFX509OidRSAPKCS1SHA384[9u];
extern const uint8_t _SSFX509OidRSAPKCS1SHA512[9u];
extern const uint8_t _SSFX509OidRSAPSS[9u];
extern const uint8_t _SSFX509OidSHA256[9u];
extern const uint8_t _SSFX509OidSHA384[9u];
extern const uint8_t _SSFX509OidSHA512[9u];
extern const uint8_t _SSFX509OidAKID[3u];
extern const uint8_t _SSFX509OidBasicConstraints[3u];
extern const uint8_t _SSFX509OidC[3u];
extern const uint8_t _SSFX509OidCN[3u];
extern const uint8_t _SSFX509OidEKU[3u];
extern const uint8_t _SSFX509OidEkuClientAuth[8u];
extern const uint8_t _SSFX509OidEkuCodeSigning[8u];
extern const uint8_t _SSFX509OidEkuServerAuth[8u];
extern const uint8_t _SSFX509OidKeyUsage[3u];
extern const uint8_t _SSFX509OidL[3u];
extern const uint8_t _SSFX509OidNameConstraints[3u];
extern const uint8_t _SSFX509OidO[3u];
extern const uint8_t _SSFX509OidOU[3u];
extern const uint8_t _SSFX509OidRSA[9u];
extern const uint8_t _SSFX509OidSAN[3u];
extern const uint8_t _SSFX509OidSKID[3u];
extern const uint8_t _SSFX509OidST[3u];

/* Returns true if raw OID a equals raw OID b, else false. */
bool _SSFX509OIDMatch(const uint8_t *a, uint32_t aLen, const uint8_t *b, uint32_t bLen);

/* Returns true if ch is in the ASN.1 PrintableString character set, else false. */
bool _SSFX509IsPrintableChar(char ch);

/* Returns true if a and b hold len equal bytes ignoring ASCII case; NUL is an ordinary byte. */
bool _SSFX509MemEqI(const uint8_t *a, const uint8_t *b, uint32_t len);

/* Returns true and the key if a SubjectPublicKeyInfo SEQUENCE is at *cursor, else false. */
bool _SSFX509ParseSPKI(const SSFASN1Cursor_t *cursor, SSFX509PubKey_t *keyOut,
                       SSFASN1Cursor_t *nextOut);

/* Returns true if oid is an id-slh-dsa-* OID, with its set in paramOutOpt if given. */
bool _SSFX509SLHDSAOid(const uint8_t *oid, uint32_t oidLen, SSFSLHDSAParam_t *paramOutOpt);

#if _SSF_X509_RSA_PSS == 1
/* Returns true if paramsOpt are supported RSASSA-PSS-params (RFC 4055 3.1), setting hash/salt. */
bool _SSFX509ParsePSSParams(const uint8_t *paramsOpt, uint32_t paramsLen,
                            SSFRSAHash_t *hashOut, uint32_t *saltLenOut);
#endif /* _SSF_X509_RSA_PSS == 1 */

#if (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1)
/* Returns true if RSAPublicKey der meets the size and exponent policy, defined in ssfx509sig.c. */
bool _SSFX509RSAKeyPolicyOK(const uint8_t *der, uint32_t derLen);
#endif /* (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1) */

#ifdef __cplusplus
}
#endif

#endif /* SSF_X509_INT_H_INCLUDE */
