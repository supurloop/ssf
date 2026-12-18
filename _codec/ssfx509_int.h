/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx509_int.h                                                                                 */
/* Private declarations shared by ssfx509.c and ssfx509enc.c; not part of the API.               */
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

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 5280 Appendix A / RFC 1035 Sec. 2.3.4 upper bound on a dNSName */
#define _UB_DNS_NAME (253u)

/* Raw DER-encoded OID content bytes, defined in ssfx509.c */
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

#ifdef __cplusplus
}
#endif

#endif /* SSF_X509_INT_H_INCLUDE */
