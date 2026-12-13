/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfport.h                                                                                     */
/* Provides port interface.                                                                      */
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
#ifndef SSF_PORT_H_INCLUDE
#define SSF_PORT_H_INCLUDE

/* Application option overrides: build with -DSSF_CONFIG_USER_FILE=\"app_ssf_opt.h\" to set */
/* any #ifndef-guarded option here and in _opt/ from a header outside the SSF tree.          */
#ifdef SSF_CONFIG_USER_FILE
#include SSF_CONFIG_USER_FILE
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN32
#include "Windows.h"
#else /* _WIN32 */
#include <time.h>
#endif /* _WIN32 */
#include <stdint.h>
#include <stdbool.h>
#include "ssfassert.h"

/* --------------------------------------------------------------------------------------------- */
/* Enable/disable unit tests                                                                     */
/* --------------------------------------------------------------------------------------------- */

/* Master default for every SSF_CONFIG_*_UNIT_TEST*, SSF_CONFIG_HAVE_OPENSSL and the MQTT test   */
/* broker below: set it to 0 in production builds (one knob); any per-module setting still wins */
#ifndef SSF_CONFIG_ENABLE_UNIT_TESTS
#define SSF_CONFIG_ENABLE_UNIT_TESTS (1u)
#endif
#if (SSF_CONFIG_ENABLE_UNIT_TESTS != 0u) && (SSF_CONFIG_ENABLE_UNIT_TESTS != 1u)
#error SSF_CONFIG_ENABLE_UNIT_TESTS must be 0 or 1
#endif

/* _codec */
#ifndef SSF_CONFIG_ASN1_UNIT_TEST
#define SSF_CONFIG_ASN1_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_BASE64_UNIT_TEST
#define SSF_CONFIG_BASE64_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_BASE64URL_UNIT_TEST
#define SSF_CONFIG_BASE64URL_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_DEC_UNIT_TEST
#define SSF_CONFIG_DEC_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_GOBJ_UNIT_TEST
#define SSF_CONFIG_GOBJ_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_HEX_UNIT_TEST
#define SSF_CONFIG_HEX_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_INI_UNIT_TEST
#define SSF_CONFIG_INI_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_JSON_UNIT_TEST
#define SSF_CONFIG_JSON_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_MATCH_UNIT_TEST
#define SSF_CONFIG_MATCH_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_STR_UNIT_TEST
#define SSF_CONFIG_STR_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_TLV_UNIT_TEST
#define SSF_CONFIG_TLV_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_UBJSON_UNIT_TEST
#define SSF_CONFIG_UBJSON_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_X509_UNIT_TEST
#define SSF_CONFIG_X509_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_PEM_UNIT_TEST
#define SSF_CONFIG_PEM_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_PKEY_UNIT_TEST
#define SSF_CONFIG_PKEY_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_UTF8_UNIT_TEST
#define SSF_CONFIG_UTF8_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_URI_UNIT_TEST
#define SSF_CONFIG_URI_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* 1 when libcrypto is linked for unit test cross-validation; -D on the command line overrides */
#ifndef SSF_CONFIG_HAVE_OPENSSL
#define SSF_CONFIG_HAVE_OPENSSL      (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _crypto */
#ifndef SSF_CONFIG_AES_UNIT_TEST
#define SSF_CONFIG_AES_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_AESCCM_UNIT_TEST
#define SSF_CONFIG_AESCCM_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_AESCMAC_UNIT_TEST
#define SSF_CONFIG_AESCMAC_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_AESSIV_UNIT_TEST
#define SSF_CONFIG_AESSIV_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_AESCTR_UNIT_TEST
#define SSF_CONFIG_AESCTR_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_AESGCM_UNIT_TEST
#define SSF_CONFIG_AESGCM_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_BN_UNIT_TEST
#define SSF_CONFIG_BN_UNIT_TEST      (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_BN_MICROBENCH
#define SSF_CONFIG_BN_MICROBENCH     (1u) /* 1 to run MontMul/MontSquare perf harness */
#endif
#ifndef SSF_CONFIG_CCP_UNIT_TEST
#define SSF_CONFIG_CCP_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS) /* ChaCha20-Poly1305 AEAD */
#endif
#ifndef SSF_CONFIG_CHACHA20_UNIT_TEST
#define SSF_CONFIG_CHACHA20_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_CMS_UNIT_TEST
#define SSF_CONFIG_CMS_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_CRYPT_UNIT_TEST
#define SSF_CONFIG_CRYPT_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_CRYPT_CT_TIMING_TEST
#define SSF_CONFIG_CRYPT_CT_TIMING_TEST (1u) /* 1 to run SSFCryptCTMemEq wall-clock CT check */
#endif
#ifndef SSF_CONFIG_EC_UNIT_TEST
#define SSF_CONFIG_EC_UNIT_TEST      (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_EC_MICROBENCH
#define SSF_CONFIG_EC_MICROBENCH     (1u) /* 1 to run [k]G perf harness in ssfec_ut */
#endif
#ifndef SSF_CONFIG_ECDSA_UNIT_TEST
#define SSF_CONFIG_ECDSA_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

#ifndef SSF_CONFIG_ED25519_UNIT_TEST
#define SSF_CONFIG_ED25519_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_FE25519_UNIT_TEST
#define SSF_CONFIG_FE25519_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_HKDF_UNIT_TEST
#define SSF_CONFIG_HKDF_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_HMAC_UNIT_TEST
#define SSF_CONFIG_HMAC_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_POLY1305_UNIT_TEST
#define SSF_CONFIG_POLY1305_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_PRNG_UNIT_TEST
#define SSF_CONFIG_PRNG_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_RSA_UNIT_TEST
#define SSF_CONFIG_RSA_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_SHA1_UNIT_TEST
#define SSF_CONFIG_SHA1_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_SHA2_UNIT_TEST
#define SSF_CONFIG_SHA2_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_SHA3_UNIT_TEST
#define SSF_CONFIG_SHA3_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_MLKEM_UNIT_TEST
#define SSF_CONFIG_MLKEM_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_MLDSA_UNIT_TEST
#define SSF_CONFIG_MLDSA_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_LMS_UNIT_TEST
#define SSF_CONFIG_LMS_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_SLHDSA_UNIT_TEST
#define SSF_CONFIG_SLHDSA_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_TLS_UNIT_TEST
#define SSF_CONFIG_TLS_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_X25519_UNIT_TEST
#define SSF_CONFIG_X25519_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _ecc */
#ifndef SSF_CONFIG_RS_UNIT_TEST
#define SSF_CONFIG_RS_UNIT_TEST      (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _edc */
#ifndef SSF_CONFIG_CRC16_UNIT_TEST
#define SSF_CONFIG_CRC16_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_CRC32_UNIT_TEST
#define SSF_CONFIG_CRC32_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_FCSUM_UNIT_TEST
#define SSF_CONFIG_FCSUM_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _fsm */
#ifndef SSF_CONFIG_SM_UNIT_TEST
#define SSF_CONFIG_SM_UNIT_TEST      (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _storage */
#ifndef SSF_CONFIG_CFG_UNIT_TEST
#define SSF_CONFIG_CFG_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_FS_UNIT_TEST
#define SSF_CONFIG_FS_UNIT_TEST      (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_FSSIM_UNIT_TEST
#define SSF_CONFIG_FSSIM_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_FSR_UNIT_TEST
#define SSF_CONFIG_FSR_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_NANDSIM_UNIT_TEST
#define SSF_CONFIG_NANDSIM_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_NAND_UNIT_TEST
#define SSF_CONFIG_NAND_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _debug */
#ifndef SSF_CONFIG_TRACE_UNIT_TEST
#define SSF_CONFIG_TRACE_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _struct */
#ifndef SSF_CONFIG_BFIFO_UNIT_TEST
#define SSF_CONFIG_BFIFO_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_HEAP_UNIT_TEST
#define SSF_CONFIG_HEAP_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_LL_UNIT_TEST
#define SSF_CONFIG_LL_UNIT_TEST      (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_MPOOL_UNIT_TEST
#define SSF_CONFIG_MPOOL_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_SLL_UNIT_TEST
#define SSF_CONFIG_SLL_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _time */
#ifndef SSF_CONFIG_DTIME_UNIT_TEST
#define SSF_CONFIG_DTIME_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_ISO8601_UNIT_TEST
#define SSF_CONFIG_ISO8601_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_RTC_UNIT_TEST
#define SSF_CONFIG_RTC_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _ui */
#ifndef SSF_CONFIG_ARGV_UNIT_TEST
#define SSF_CONFIG_ARGV_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_CLI_UNIT_TEST
#define SSF_CONFIG_CLI_UNIT_TEST     (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_VTED_UNIT_TEST
#define SSF_CONFIG_VTED_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _osal */
#ifndef SSF_CONFIG_LPTASK_UNIT_TEST
#define SSF_CONFIG_LPTASK_UNIT_TEST  (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* _net */
#ifndef SSF_CONFIG_AWSPROV_UNIT_TEST
#define SSF_CONFIG_AWSPROV_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_HTTPHDR_UNIT_TEST
#define SSF_CONFIG_HTTPHDR_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_HTTPC_UNIT_TEST
#define SSF_CONFIG_HTTPC_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_HTTPD_UNIT_TEST
#define SSF_CONFIG_HTTPD_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_MQTTPKT_UNIT_TEST
#define SSF_CONFIG_MQTTPKT_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_MQTTC_UNIT_TEST
#define SSF_CONFIG_MQTTC_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_NETSOCK_UNIT_TEST
#define SSF_CONFIG_NETSOCK_UNIT_TEST (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_NETWS_UNIT_TEST
#define SSF_CONFIG_NETWS_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_SNTPC_UNIT_TEST
#define SSF_CONFIG_SNTPC_UNIT_TEST   (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_TLSC_UNIT_TEST
#define SSF_CONFIG_TLSC_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
#ifndef SSF_CONFIG_TLSD_UNIT_TEST
#define SSF_CONFIG_TLSD_UNIT_TEST    (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif
/* 1 also runs a round trip against a public broker; needs internet access */
#ifndef SSF_CONFIG_MQTTC_UNIT_TEST_BROKER
#define SSF_CONFIG_MQTTC_UNIT_TEST_BROKER (SSF_CONFIG_ENABLE_UNIT_TESTS)
#endif

/* If any unit test is enabled then enable unit test mode */
#if /* _codec */ \
    (SSF_CONFIG_ASN1_UNIT_TEST == 1) || \
    (SSF_CONFIG_BASE64_UNIT_TEST == 1) || \
    (SSF_CONFIG_BASE64URL_UNIT_TEST == 1) || \
    (SSF_CONFIG_DEC_UNIT_TEST == 1) || \
    (SSF_CONFIG_GOBJ_UNIT_TEST == 1) || \
    (SSF_CONFIG_HEX_UNIT_TEST == 1) || \
    (SSF_CONFIG_INI_UNIT_TEST == 1) || \
    (SSF_CONFIG_JSON_UNIT_TEST == 1) || \
    (SSF_CONFIG_MATCH_UNIT_TEST == 1) || \
    (SSF_CONFIG_STR_UNIT_TEST == 1) || \
    (SSF_CONFIG_TLV_UNIT_TEST == 1) || \
    (SSF_CONFIG_UBJSON_UNIT_TEST == 1) || \
    (SSF_CONFIG_X509_UNIT_TEST == 1) || \
    (SSF_CONFIG_PEM_UNIT_TEST == 1) || \
    (SSF_CONFIG_PKEY_UNIT_TEST == 1) || \
    (SSF_CONFIG_UTF8_UNIT_TEST == 1) || \
    (SSF_CONFIG_URI_UNIT_TEST == 1) || \
    /* _crypto */ \
    (SSF_CONFIG_AES_UNIT_TEST == 1) || \
    (SSF_CONFIG_AESCCM_UNIT_TEST == 1) || \
    (SSF_CONFIG_AESCMAC_UNIT_TEST == 1) || \
    (SSF_CONFIG_AESSIV_UNIT_TEST == 1) || \
    (SSF_CONFIG_AESCTR_UNIT_TEST == 1) || \
    (SSF_CONFIG_AESGCM_UNIT_TEST == 1) || \
    (SSF_CONFIG_BN_UNIT_TEST == 1) || \
    (SSF_CONFIG_CCP_UNIT_TEST == 1) || \
    (SSF_CONFIG_CHACHA20_UNIT_TEST == 1) || \
    (SSF_CONFIG_CMS_UNIT_TEST == 1) || \
    (SSF_CONFIG_CRYPT_UNIT_TEST == 1) || \
    (SSF_CONFIG_EC_UNIT_TEST == 1) || \
    (SSF_CONFIG_ECDSA_UNIT_TEST == 1) || \
    (SSF_CONFIG_ED25519_UNIT_TEST == 1) || \
    (SSF_CONFIG_FE25519_UNIT_TEST == 1) || \
    (SSF_CONFIG_HKDF_UNIT_TEST == 1) || \
    (SSF_CONFIG_HMAC_UNIT_TEST == 1) || \
    (SSF_CONFIG_POLY1305_UNIT_TEST == 1) || \
    (SSF_CONFIG_PRNG_UNIT_TEST == 1) || \
    (SSF_CONFIG_RSA_UNIT_TEST == 1) || \
    (SSF_CONFIG_SHA1_UNIT_TEST == 1) || \
    (SSF_CONFIG_SHA2_UNIT_TEST == 1) || \
    (SSF_CONFIG_SHA3_UNIT_TEST == 1) || \
    (SSF_CONFIG_MLKEM_UNIT_TEST == 1) || \
    (SSF_CONFIG_MLDSA_UNIT_TEST == 1) || \
    (SSF_CONFIG_LMS_UNIT_TEST == 1) || \
    (SSF_CONFIG_SLHDSA_UNIT_TEST == 1) || \
    (SSF_CONFIG_TLS_UNIT_TEST == 1) || \
    (SSF_CONFIG_X25519_UNIT_TEST == 1) || \
    /* _ecc */ \
    (SSF_CONFIG_RS_UNIT_TEST == 1) || \
    /* _edc */ \
    (SSF_CONFIG_CRC16_UNIT_TEST == 1) || \
    (SSF_CONFIG_CRC32_UNIT_TEST == 1) || \
    (SSF_CONFIG_FCSUM_UNIT_TEST == 1) || \
    /* _fsm */ \
    (SSF_CONFIG_SM_UNIT_TEST == 1) || \
    /* _net */ \
    (SSF_CONFIG_AWSPROV_UNIT_TEST == 1) || \
    (SSF_CONFIG_HTTPHDR_UNIT_TEST == 1) || \
    (SSF_CONFIG_HTTPC_UNIT_TEST == 1) || \
    (SSF_CONFIG_HTTPD_UNIT_TEST == 1) || \
    (SSF_CONFIG_MQTTPKT_UNIT_TEST == 1) || \
    (SSF_CONFIG_MQTTC_UNIT_TEST == 1) || \
    (SSF_CONFIG_NETSOCK_UNIT_TEST == 1) || \
    (SSF_CONFIG_NETWS_UNIT_TEST == 1) || \
    (SSF_CONFIG_SNTPC_UNIT_TEST == 1) || \
    (SSF_CONFIG_TLSC_UNIT_TEST == 1) || \
    (SSF_CONFIG_TLSD_UNIT_TEST == 1) || \
    /* _storage */ \
    (SSF_CONFIG_CFG_UNIT_TEST == 1) || \
    (SSF_CONFIG_FS_UNIT_TEST == 1) || \
    (SSF_CONFIG_FSSIM_UNIT_TEST == 1) || \
    (SSF_CONFIG_FSR_UNIT_TEST == 1) || \
    (SSF_CONFIG_NANDSIM_UNIT_TEST == 1) || \
    (SSF_CONFIG_NAND_UNIT_TEST == 1) || \
    /* _debug */ \
    (SSF_CONFIG_TRACE_UNIT_TEST == 1) || \
    /* _struct */ \
    (SSF_CONFIG_BFIFO_UNIT_TEST == 1) || \
    (SSF_CONFIG_HEAP_UNIT_TEST == 1) || \
    (SSF_CONFIG_LL_UNIT_TEST == 1) || \
    (SSF_CONFIG_MPOOL_UNIT_TEST == 1) || \
    (SSF_CONFIG_SLL_UNIT_TEST == 1) || \
    /* _time */ \
    (SSF_CONFIG_DTIME_UNIT_TEST == 1) || \
    (SSF_CONFIG_ISO8601_UNIT_TEST == 1) || \
    (SSF_CONFIG_RTC_UNIT_TEST == 1) || \
    /* _ui */ \
    (SSF_CONFIG_ARGV_UNIT_TEST == 1) || \
    (SSF_CONFIG_CLI_UNIT_TEST == 1) || \
    (SSF_CONFIG_VTED_UNIT_TEST == 1) || \
    /* _osal */ \
    (SSF_CONFIG_LPTASK_UNIT_TEST == 1)
#define SSF_CONFIG_UNIT_TEST (1u)
#else
#define SSF_CONFIG_UNIT_TEST (0u)
#endif

/* 1 enables diagnostic stdout from unit tests; -D on the command line overrides */
#ifndef SSF_CONFIG_UT_VERBOSE
#define SSF_CONFIG_UT_VERBOSE (0u)
#endif

#if SSF_CONFIG_UT_VERBOSE == 1
#include <stdio.h>
#define SSF_UT_PRINTF(...) printf(__VA_ARGS__)
#else
/* Type-check and reference the arguments without generating any runtime code */
#include <stdio.h>
#define SSF_UT_PRINTF(...) ((void)sizeof(printf(__VA_ARGS__)))
#endif

/* --------------------------------------------------------------------------------------------- */
/* Platform specific tick configuration                                                          */
/* --------------------------------------------------------------------------------------------- */

/* Define SSFPortTick_t as unsigned 64-bit integer */
typedef uint64_t SSFPortTick_t;

/* Define the number of system ticks per second */
#ifndef SSF_TICKS_PER_SEC
#define SSF_TICKS_PER_SEC (1000ull)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Platform specific heap configuration                                                          */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_MALLOC
#define SSF_MALLOC malloc
#endif
#ifndef SSF_FREE
#define SSF_FREE free
#endif

/* --------------------------------------------------------------------------------------------- */
/* Platform specific byte swapping macros                                                        */
/* --------------------------------------------------------------------------------------------- */
/* Use platform byte order macros when available, else define them for the target endianness */
#ifdef __APPLE__
#include <arpa/inet.h>
#endif
/* 1 to define htons() and friends here, 0 when the platform provides them */
#ifndef SSF_CONFIG_BYTE_ORDER_MACROS
#ifdef __APPLE__
#define SSF_CONFIG_BYTE_ORDER_MACROS (0u)
#else
#define SSF_CONFIG_BYTE_ORDER_MACROS (1u)
#endif
#endif
/* 1 for a little endian target, 0 for big endian */
#ifndef SSF_CONFIG_LITTLE_ENDIAN
/* Does the compiler report a big endian target? */
#if !defined(__APPLE__) && defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
/* Yes, big endian */
#define SSF_CONFIG_LITTLE_ENDIAN (0u)
#else
/* No, assume little endian */
#define SSF_CONFIG_LITTLE_ENDIAN (1u)
#endif
#endif

#if SSF_CONFIG_BYTE_ORDER_MACROS == 1
#if SSF_CONFIG_LITTLE_ENDIAN == 0
    #define htons(x) (x)
    #define ntohs(x) htons(x)

    #define htonl(x) (x)
    #define ntohl(x) htonl(x)

    #define htonll(x) (x)
    #define ntohll(x) htonll(x)
#else /* SSF_CONFIG_LITTLE_ENDIAN */
    #define htons(x) ((((x) & 0xff00u) >> 8) | \
                      (((x) & 0x00ffu) << 8))
    #define ntohs(x) htons(x)

    #define htonl(x) ((((x) & 0xff000000u) >> 24) | \
                      (((x) & 0x00ff0000u) >> 8) | \
                      (((x) & 0x0000ff00u) << 8) | \
                      (((x) & 0x000000ffu) << 24))
    #define ntohl(x) htonl(x)

    #define htonll(x) (((((uint64_t)(x)) & 0xff00000000000000ull) >> 56) | \
                       ((((uint64_t)(x)) & 0x00ff000000000000ull) >> 40) | \
                       ((((uint64_t)(x)) & 0x0000ff0000000000ull) >> 24) | \
                       ((((uint64_t)(x)) & 0x000000ff00000000ull) >> 8) | \
                       ((((uint64_t)(x)) & 0x00000000ff000000ull) << 8) | \
                       ((((uint64_t)(x)) & 0x0000000000ff0000ull) << 24) | \
                       ((((uint64_t)(x)) & 0x000000000000ff00ull) << 40) | \
                       ((((uint64_t)(x)) & 0x00000000000000ffull) << 56))
    #define ntohll(x) htonll(x)
#endif /* SSF_CONFIG_LITTLE_ENDIAN */
#endif /* SSF_CONFIG_BYTE_ORDER_MACROS */

/* 1 enables thread synchronization, 0 disables it; -D on the command line overrides */
#ifndef SSF_CONFIG_ENABLE_THREAD_SUPPORT
#define SSF_CONFIG_ENABLE_THREAD_SUPPORT (1u)
#endif

/* Port: to supply another mutex, define SSF_MUTEX_DECLARATION and also SSFMutex_t,         */
/* SSF_MUTEX_INIT, SSF_MUTEX_DEINIT, SSF_MUTEX_ACQUIRE and SSF_MUTEX_RELEASE (recursive).    */
#if (SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1) && !defined(SSF_MUTEX_DECLARATION)
#ifdef _WIN32
typedef HANDLE SSFMutex_t;
#define SSF_MUTEX_DECLARATION(mutex) HANDLE mutex
#define SSF_MUTEX_INIT(mutex) do { \
    mutex = CreateMutex(NULL, FALSE, NULL); \
    SSF_ASSERT(mutex != NULL); \
} while (0)
#define SSF_MUTEX_DEINIT(mutex) do { \
    SSF_ASSERT(mutex != NULL); \
    CloseHandle(mutex); \
    mutex = NULL; \
} while (0)
#define SSF_MUTEX_ACQUIRE(mutex) do { \
    DWORD _ssfMxW = WaitForSingleObject(mutex, INFINITE); \
    SSF_ASSERT(_ssfMxW == WAIT_OBJECT_0); \
} while (0)
#define SSF_MUTEX_RELEASE(mutex) do { \
    BOOL _ssfMxOk = ReleaseMutex(mutex); \
    SSF_ASSERT(_ssfMxOk); \
} while (0)
#else /* _WIN32 */
#include <pthread.h>
#include <errno.h>
#include <stdbool.h>

typedef pthread_mutex_t SSFMutex_t;
#define SSF_MUTEX_DECLARATION(mutex) pthread_mutex_t mutex
/* The attribute object is only needed during init; it is destroyed before returning */
#define SSF_MUTEX_INIT(mutex) do { \
    pthread_mutexattr_t _ssfMxAttr; \
    int _ssfMxRc = pthread_mutexattr_init(&_ssfMxAttr); \
    SSF_ASSERT(_ssfMxRc == 0); \
    _ssfMxRc = pthread_mutexattr_settype(&_ssfMxAttr, PTHREAD_MUTEX_RECURSIVE); \
    SSF_ASSERT(_ssfMxRc == 0); \
    _ssfMxRc = pthread_mutex_init(&(mutex), &_ssfMxAttr); \
    SSF_ASSERT(_ssfMxRc == 0); \
    _ssfMxRc = pthread_mutexattr_destroy(&_ssfMxAttr); \
    SSF_ASSERT(_ssfMxRc == 0); \
} while (0)
#define SSF_MUTEX_DEINIT(mutex) do { \
    int _ssfMxRc = pthread_mutex_destroy(&(mutex)); \
    SSF_ASSERT(_ssfMxRc == 0); \
} while (0)
#define SSF_MUTEX_ACQUIRE(mutex) do { \
    int _ssfMxRc = pthread_mutex_lock(&(mutex)); \
    SSF_ASSERT(_ssfMxRc == 0); \
} while (0)
#define SSF_MUTEX_RELEASE(mutex) do { \
    int _ssfMxRc = pthread_mutex_unlock(&(mutex)); \
    SSF_ASSERT(_ssfMxRc == 0); \
} while (0)
#endif /* _WIN32 */
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT && !SSF_MUTEX_DECLARATION */

/* --------------------------------------------------------------------------------------------- */
/* Portable function attributes                                                                  */
/* --------------------------------------------------------------------------------------------- */

/* Force a function to have its own stack frame and call site */
#if defined(__GNUC__) || defined(__clang__)
#define SSF_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define SSF_NOINLINE __declspec(noinline)
#else
#define SSF_NOINLINE
#endif

/* Force the compiler to materialize p and fence memory operations across this point */
#if defined(__GNUC__) || defined(__clang__)
#define SSF_OPTIMIZER_BARRIER(p) __asm__ __volatile__("" : : "r"(p) : "memory")
#elif defined(_MSC_VER)
#include <intrin.h>
#pragma intrinsic(_ReadWriteBarrier)
#define SSF_OPTIMIZER_BARRIER(p) \
    do { _ReadWriteBarrier(); (void)(*(volatile uint8_t *)(p)); } while (0)
#else
/* No fence on other compilers: SecureZero and the constant-time code rely on volatile alone. */
#define SSF_OPTIMIZER_BARRIER(p) ((void)(p))
#endif

/* Hide an integer value (at most register width) from the optimizer, so it cannot prove a   */
/* constant-time mask is 0 or all ones and turn a masked select into a branch. Cores with no  */
/* conditional move (ARMv6-M, v8-M Baseline) do that otherwise. Emits no instruction.         */
#if defined(__GNUC__) || defined(__clang__)
#define SSF_CT_VALUE_BARRIER(x) __asm__("" : "+r"(x))
#else
/* Copies through a 32-bit volatile; a wider operand would be truncated, so it fails to build. */
#define SSF_CT_VALUE_BARRIER(x) \
    do { (void)sizeof(char[(sizeof(x) <= 4u) ? 1 : -1]); \
         { volatile uint32_t _ssfCtV = (uint32_t)(x); (x) = _ssfCtV; } } while (0)
#endif

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
#if defined(_WIN32)
__declspec(noreturn)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noreturn))
#endif
void SSFPortAssert(const char *fileStr, unsigned int line);

#if defined(SSFPortGetTick64)
/* Supplied as a macro by SSF_CONFIG_USER_FILE */
#elif defined(_WIN32)
#define SSFPortGetTick64() GetTickCount64()
#else /* _WIN32 */
SSFPortTick_t SSFPortGetTick64(void);
#endif /* _WIN32 */

/* Returns true if bufLen bytes of entropy were copied into bufOut, else false */
bool SSFPortGetEntropy(uint8_t *bufOut, uint16_t bufLen);

#include "ssf.h"
#include "ssfoptions.h"

#ifdef __cplusplus
}
#endif

#endif /* SSF_PORT_H_INCLUDE */
