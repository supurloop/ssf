/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsha3_ut.c                                                                                  */
/* Provides unit test for the SHA-3 interface                                                    */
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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ssfassert.h"
#include "ssfsha3.h"
#include "ssfprng.h"

#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_SHA3_UNIT_TEST == 1)
#define SSF_SHA3_OSSL_VERIFY 1
#include <openssl/evp.h>
#else
#define SSF_SHA3_OSSL_VERIFY 0
#endif

#if SSF_CONFIG_SHA3_UNIT_TEST == 1
#if SSF_SHA3_CONFIG_ENABLE == 1

/* 1 runs the NIST CAVP files of that kind; 0 leaves them out (smaller, faster test image). */
#ifndef SSF_SHA3_UT_CAVS_SHORTMSG
#define SSF_SHA3_UT_CAVS_SHORTMSG (1u)
#endif
#ifndef SSF_SHA3_UT_CAVS_LONGMSG
#define SSF_SHA3_UT_CAVS_LONGMSG (1u)
#endif
#ifndef SSF_SHA3_UT_CAVS_MONTE
#define SSF_SHA3_UT_CAVS_MONTE (1u)
#endif
#ifndef SSF_SHA3_UT_CAVS_VARIABLEOUT
#define SSF_SHA3_UT_CAVS_VARIABLEOUT (1u)
#endif

#include "cavs_sha3_kat.h"
#include "cavs_sha3_boundary.h"
#include "cavs_shake_boundary.h"
#if SSF_SHA3_UT_CAVS_SHORTMSG == 1
#include "cavs_sha3_224_short.h"
#include "cavs_sha3_256_short.h"
#include "cavs_sha3_384_short.h"
#include "cavs_sha3_512_short.h"
#include "cavs_shake_128_short.h"
#include "cavs_shake_256_short.h"
#endif
#if SSF_SHA3_UT_CAVS_LONGMSG == 1
#include "cavs_sha3_224_long.h"
#include "cavs_sha3_256_long.h"
#include "cavs_sha3_384_long.h"
#include "cavs_sha3_512_long.h"
#include "cavs_shake_128_long.h"
#include "cavs_shake_256_long.h"
#endif
#if SSF_SHA3_UT_CAVS_MONTE == 1
#include "cavs_sha3_224_monte.h"
#include "cavs_sha3_256_monte.h"
#include "cavs_sha3_384_monte.h"
#include "cavs_sha3_512_monte.h"
#include "cavs_shake_128_monte.h"
#include "cavs_shake_256_monte.h"
#endif
#if SSF_SHA3_UT_CAVS_VARIABLEOUT == 1
#include "cavs_shake_128_varout.h"
#include "cavs_shake_256_varout.h"
#endif

/* Largest SHAKE output any test asks for: 3 * rate + 7 bytes of the boundary table. */
#define SSF_SHA3_UT_SHAKE_MAX_OUT ((3u * SSF_SHAKE128_RATE_BYTE_SIZE) + 7u)

/* --------------------------------------------------------------------------------------------- */
/* Published known-answer data.                                                                  */
/* --------------------------------------------------------------------------------------------- */
/* NIST FIPS 202 example values, SHA3-256 of the 0-bit message (SHA3-256_Msg0.pdf): state after */
/* round 0 and after the full permutation of the padded block. */
static const uint8_t _nistSHA3_256Msg0Round0[SSF_SHA3_STATE_BYTE_SIZE] = {
    0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u,
    0x07u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u,
    0x00u, 0x60u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0xC0u, 0x00u, 0x00u, 0xD0u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xD0u, 0x00u, 0x00u,
    0x00u, 0x00u, 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x0Cu, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x0Cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Cu, 0x0Cu, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x18u, 0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x40u, 0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x20u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x18u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x20u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
};

static const uint8_t _nistSHA3_256Msg0Final[SSF_SHA3_STATE_BYTE_SIZE] = {
    0xA7u, 0xFFu, 0xC6u, 0xF8u, 0xBFu, 0x1Eu, 0xD7u, 0x66u, 0x51u, 0xC1u, 0x47u, 0x56u,
    0xA0u, 0x61u, 0xD6u, 0x62u, 0xF5u, 0x80u, 0xFFu, 0x4Du, 0xE4u, 0x3Bu, 0x49u, 0xFAu,
    0x82u, 0xD8u, 0x0Au, 0x4Bu, 0x80u, 0xF8u, 0x43u, 0x4Au, 0x52u, 0x66u, 0xBEu, 0xB7u,
    0x34u, 0x6Bu, 0xF3u, 0xE2u, 0x66u, 0x95u, 0xCCu, 0xCAu, 0x21u, 0x59u, 0x87u, 0xFFu,
    0x89u, 0xBAu, 0xB3u, 0x76u, 0x57u, 0x7Bu, 0xD9u, 0x80u, 0x3Bu, 0x31u, 0x6Au, 0xFCu,
    0x55u, 0xBDu, 0xDEu, 0x28u, 0xCCu, 0x8Eu, 0xE4u, 0xF1u, 0x19u, 0x3Du, 0xACu, 0x03u,
    0xE9u, 0x34u, 0xE4u, 0xC1u, 0xECu, 0x3Au, 0x19u, 0x78u, 0x79u, 0x1Eu, 0xE8u, 0xAFu,
    0x23u, 0xA9u, 0x87u, 0xC2u, 0x33u, 0x1Fu, 0x60u, 0x01u, 0xE3u, 0x4Au, 0x68u, 0x21u,
    0x5Fu, 0xE7u, 0x09u, 0x9Eu, 0x46u, 0x7Eu, 0x2Eu, 0x28u, 0xB8u, 0xB6u, 0x82u, 0xC2u,
    0xD2u, 0x1Eu, 0x7Du, 0xD1u, 0x4Eu, 0x43u, 0xAFu, 0xADu, 0xD2u, 0xE0u, 0x50u, 0xF0u,
    0xB0u, 0x89u, 0xA9u, 0x6Au, 0xFBu, 0xF6u, 0x75u, 0x53u, 0x1Eu, 0xF1u, 0xFAu, 0x32u,
    0x60u, 0xB9u, 0xC6u, 0xC2u, 0xB2u, 0xA1u, 0x55u, 0xF0u, 0xD3u, 0x4Du, 0x68u, 0x63u,
    0xB2u, 0xC2u, 0x8Eu, 0x98u, 0x8Bu, 0x39u, 0x08u, 0xD9u, 0x26u, 0xD3u, 0x0Bu, 0x3Eu,
    0x90u, 0x10u, 0x3Fu, 0x91u, 0x17u, 0x98u, 0x47u, 0x4Du, 0x66u, 0x34u, 0xFCu, 0x33u,
    0x58u, 0xDEu, 0x8Fu, 0x07u, 0x1Au, 0x5Cu, 0x71u, 0x2Bu, 0x79u, 0x97u, 0x36u, 0x51u,
    0x92u, 0x7Cu, 0x0Bu, 0x14u, 0x5Eu, 0xEBu, 0xBDu, 0xAAu, 0xA7u, 0x43u, 0x73u, 0x85u,
    0xE5u, 0x70u, 0x7Bu, 0xFBu, 0x0Eu, 0x6Eu, 0x13u, 0x92u
};

/* NIST FIPS 202 example values for the 0-bit message: digests, and the first 32 output bytes */
/* of SHAKE128 and SHAKE256 (SHA3-224/384/512_Msg0.pdf, SHAKE128/256_Msg0.pdf). */
static const uint8_t _nistSHA3_224Msg0[SSF_SHA3_224_BYTE_SIZE] = {
    0x6Bu, 0x4Eu, 0x03u, 0x42u, 0x36u, 0x67u, 0xDBu, 0xB7u, 0x3Bu, 0x6Eu, 0x15u, 0x45u,
    0x4Fu, 0x0Eu, 0xB1u, 0xABu, 0xD4u, 0x59u, 0x7Fu, 0x9Au, 0x1Bu, 0x07u, 0x8Eu, 0x3Fu,
    0x5Bu, 0x5Au, 0x6Bu, 0xC7u
};
static const uint8_t _nistSHA3_384Msg0[SSF_SHA3_384_BYTE_SIZE] = {
    0x0Cu, 0x63u, 0xA7u, 0x5Bu, 0x84u, 0x5Eu, 0x4Fu, 0x7Du, 0x01u, 0x10u, 0x7Du, 0x85u,
    0x2Eu, 0x4Cu, 0x24u, 0x85u, 0xC5u, 0x1Au, 0x50u, 0xAAu, 0xAAu, 0x94u, 0xFCu, 0x61u,
    0x99u, 0x5Eu, 0x71u, 0xBBu, 0xEEu, 0x98u, 0x3Au, 0x2Au, 0xC3u, 0x71u, 0x38u, 0x31u,
    0x26u, 0x4Au, 0xDBu, 0x47u, 0xFBu, 0x6Bu, 0xD1u, 0xE0u, 0x58u, 0xD5u, 0xF0u, 0x04u
};
static const uint8_t _nistSHA3_512Msg0[SSF_SHA3_512_BYTE_SIZE] = {
    0xA6u, 0x9Fu, 0x73u, 0xCCu, 0xA2u, 0x3Au, 0x9Au, 0xC5u, 0xC8u, 0xB5u, 0x67u, 0xDCu,
    0x18u, 0x5Au, 0x75u, 0x6Eu, 0x97u, 0xC9u, 0x82u, 0x16u, 0x4Fu, 0xE2u, 0x58u, 0x59u,
    0xE0u, 0xD1u, 0xDCu, 0xC1u, 0x47u, 0x5Cu, 0x80u, 0xA6u, 0x15u, 0xB2u, 0x12u, 0x3Au,
    0xF1u, 0xF5u, 0xF9u, 0x4Cu, 0x11u, 0xE3u, 0xE9u, 0x40u, 0x2Cu, 0x3Au, 0xC5u, 0x58u,
    0xF5u, 0x00u, 0x19u, 0x9Du, 0x95u, 0xB6u, 0xD3u, 0xE3u, 0x01u, 0x75u, 0x85u, 0x86u,
    0x28u, 0x1Du, 0xCDu, 0x26u
};
static const uint8_t _nistSHAKE128Msg0[32] = {
    0x7Fu, 0x9Cu, 0x2Bu, 0xA4u, 0xE8u, 0x8Fu, 0x82u, 0x7Du, 0x61u, 0x60u, 0x45u, 0x50u,
    0x76u, 0x05u, 0x85u, 0x3Eu, 0xD7u, 0x3Bu, 0x80u, 0x93u, 0xF6u, 0xEFu, 0xBCu, 0x88u,
    0xEBu, 0x1Au, 0x6Eu, 0xACu, 0xFAu, 0x66u, 0xEFu, 0x26u
};
static const uint8_t _nistSHAKE256Msg0[32] = {
    0x46u, 0xB9u, 0xDDu, 0x2Bu, 0x0Bu, 0xA8u, 0x8Du, 0x13u, 0x23u, 0x3Bu, 0x3Fu, 0xEBu,
    0x74u, 0x3Eu, 0xEBu, 0x24u, 0x3Fu, 0xCDu, 0x52u, 0xEAu, 0x62u, 0xB8u, 0x1Bu, 0x82u,
    0xB5u, 0x0Cu, 0x27u, 0x64u, 0x6Eu, 0xD5u, 0x76u, 0x2Fu
};

/* NIST FIPS 202 example values, SHAKE128 of the 0-bit message, 4096 output bits */
/* (SHAKE128_Msg0.pdf): crosses three permutations at rate 168. */
static const uint8_t _nistSHAKE128Msg0Long[512] = {
    0x7Fu, 0x9Cu, 0x2Bu, 0xA4u, 0xE8u, 0x8Fu, 0x82u, 0x7Du, 0x61u, 0x60u, 0x45u, 0x50u,
    0x76u, 0x05u, 0x85u, 0x3Eu, 0xD7u, 0x3Bu, 0x80u, 0x93u, 0xF6u, 0xEFu, 0xBCu, 0x88u,
    0xEBu, 0x1Au, 0x6Eu, 0xACu, 0xFAu, 0x66u, 0xEFu, 0x26u, 0x3Cu, 0xB1u, 0xEEu, 0xA9u,
    0x88u, 0x00u, 0x4Bu, 0x93u, 0x10u, 0x3Cu, 0xFBu, 0x0Au, 0xEEu, 0xFDu, 0x2Au, 0x68u,
    0x6Eu, 0x01u, 0xFAu, 0x4Au, 0x58u, 0xE8u, 0xA3u, 0x63u, 0x9Cu, 0xA8u, 0xA1u, 0xE3u,
    0xF9u, 0xAEu, 0x57u, 0xE2u, 0x35u, 0xB8u, 0xCCu, 0x87u, 0x3Cu, 0x23u, 0xDCu, 0x62u,
    0xB8u, 0xD2u, 0x60u, 0x16u, 0x9Au, 0xFAu, 0x2Fu, 0x75u, 0xABu, 0x91u, 0x6Au, 0x58u,
    0xD9u, 0x74u, 0x91u, 0x88u, 0x35u, 0xD2u, 0x5Eu, 0x6Au, 0x43u, 0x50u, 0x85u, 0xB2u,
    0xBAu, 0xDFu, 0xD6u, 0xDFu, 0xAAu, 0xC3u, 0x59u, 0xA5u, 0xEFu, 0xBBu, 0x7Bu, 0xCCu,
    0x4Bu, 0x59u, 0xD5u, 0x38u, 0xDFu, 0x9Au, 0x04u, 0x30u, 0x2Eu, 0x10u, 0xC8u, 0xBCu,
    0x1Cu, 0xBFu, 0x1Au, 0x0Bu, 0x3Au, 0x51u, 0x20u, 0xEAu, 0x17u, 0xCDu, 0xA7u, 0xCFu,
    0xADu, 0x76u, 0x5Fu, 0x56u, 0x23u, 0x47u, 0x4Du, 0x36u, 0x8Cu, 0xCCu, 0xA8u, 0xAFu,
    0x00u, 0x07u, 0xCDu, 0x9Fu, 0x5Eu, 0x4Cu, 0x84u, 0x9Fu, 0x16u, 0x7Au, 0x58u, 0x0Bu,
    0x14u, 0xAAu, 0xBDu, 0xEFu, 0xAEu, 0xE7u, 0xEEu, 0xF4u, 0x7Cu, 0xB0u, 0xFCu, 0xA9u,
    0x76u, 0x7Bu, 0xE1u, 0xFDu, 0xA6u, 0x94u, 0x19u, 0xDFu, 0xB9u, 0x27u, 0xE9u, 0xDFu,
    0x07u, 0x34u, 0x8Bu, 0x19u, 0x66u, 0x91u, 0xABu, 0xAEu, 0xB5u, 0x80u, 0xB3u, 0x2Du,
    0xEFu, 0x58u, 0x53u, 0x8Bu, 0x8Du, 0x23u, 0xF8u, 0x77u, 0x32u, 0xEAu, 0x63u, 0xB0u,
    0x2Bu, 0x4Fu, 0xA0u, 0xF4u, 0x87u, 0x33u, 0x60u, 0xE2u, 0x84u, 0x19u, 0x28u, 0xCDu,
    0x60u, 0xDDu, 0x4Cu, 0xEEu, 0x8Cu, 0xC0u, 0xD4u, 0xC9u, 0x22u, 0xA9u, 0x61u, 0x88u,
    0xD0u, 0x32u, 0x67u, 0x5Cu, 0x8Au, 0xC8u, 0x50u, 0x93u, 0x3Cu, 0x7Au, 0xFFu, 0x15u,
    0x33u, 0xB9u, 0x4Cu, 0x83u, 0x4Au, 0xDBu, 0xB6u, 0x9Cu, 0x61u, 0x15u, 0xBAu, 0xD4u,
    0x69u, 0x2Du, 0x86u, 0x19u, 0xF9u, 0x0Bu, 0x0Cu, 0xDFu, 0x8Au, 0x7Bu, 0x9Cu, 0x26u,
    0x40u, 0x29u, 0xACu, 0x18u, 0x5Bu, 0x70u, 0xB8u, 0x3Fu, 0x28u, 0x01u, 0xF2u, 0xF4u,
    0xB3u, 0xF7u, 0x0Cu, 0x59u, 0x3Eu, 0xA3u, 0xAEu, 0xEBu, 0x61u, 0x3Au, 0x7Fu, 0x1Bu,
    0x1Du, 0xE3u, 0x3Fu, 0xD7u, 0x50u, 0x81u, 0xF5u, 0x92u, 0x30u, 0x5Fu, 0x2Eu, 0x45u,
    0x26u, 0xEDu, 0xC0u, 0x96u, 0x31u, 0xB1u, 0x09u, 0x58u, 0xF4u, 0x64u, 0xD8u, 0x89u,
    0xF3u, 0x1Bu, 0xA0u, 0x10u, 0x25u, 0x0Fu, 0xDAu, 0x7Fu, 0x13u, 0x68u, 0xECu, 0x29u,
    0x67u, 0xFCu, 0x84u, 0xEFu, 0x2Au, 0xE9u, 0xAFu, 0xF2u, 0x68u, 0xE0u, 0xB1u, 0x70u,
    0x0Au, 0xFFu, 0xC6u, 0x82u, 0x0Bu, 0x52u, 0x3Au, 0x3Du, 0x91u, 0x71u, 0x35u, 0xF2u,
    0xDFu, 0xF2u, 0xEEu, 0x06u, 0xBFu, 0xE7u, 0x2Bu, 0x31u, 0x24u, 0x72u, 0x1Du, 0x4Au,
    0x26u, 0xC0u, 0x4Eu, 0x53u, 0xA7u, 0x5Eu, 0x30u, 0xE7u, 0x3Au, 0x7Au, 0x9Cu, 0x4Au,
    0x95u, 0xD9u, 0x1Cu, 0x55u, 0xD4u, 0x95u, 0xE9u, 0xF5u, 0x1Du, 0xD0u, 0xB5u, 0xE9u,
    0xD8u, 0x3Cu, 0x6Du, 0x5Eu, 0x8Cu, 0xE8u, 0x03u, 0xAAu, 0x62u, 0xB8u, 0xD6u, 0x54u,
    0xDBu, 0x53u, 0xD0u, 0x9Bu, 0x8Du, 0xCFu, 0xF2u, 0x73u, 0xCDu, 0xFEu, 0xB5u, 0x73u,
    0xFAu, 0xD8u, 0xBCu, 0xD4u, 0x55u, 0x78u, 0xBEu, 0xC2u, 0xE7u, 0x70u, 0xD0u, 0x1Eu,
    0xFDu, 0xE8u, 0x6Eu, 0x72u, 0x1Au, 0x3Fu, 0x7Cu, 0x6Cu, 0xCEu, 0x27u, 0x5Du, 0xABu,
    0xE6u, 0xE2u, 0x14u, 0x3Fu, 0x1Au, 0xF1u, 0x8Du, 0xA7u, 0xEFu, 0xDDu, 0xC4u, 0xC7u,
    0xB7u, 0x0Bu, 0x5Eu, 0x34u, 0x5Du, 0xB9u, 0x3Cu, 0xC9u, 0x36u, 0xBEu, 0xA3u, 0x23u,
    0x49u, 0x1Cu, 0xCBu, 0x38u, 0xA3u, 0x88u, 0xF5u, 0x46u, 0xA9u, 0xFFu, 0x00u, 0xDDu,
    0x4Eu, 0x13u, 0x00u, 0xB9u, 0xB2u, 0x15u, 0x3Du, 0x20u, 0x41u, 0xD2u, 0x05u, 0xB4u,
    0x43u, 0xE4u, 0x1Bu, 0x45u, 0xA6u, 0x53u, 0xF2u, 0xA5u, 0xC4u, 0x49u, 0x2Cu, 0x1Au,
    0xDDu, 0x54u, 0x45u, 0x12u, 0xDDu, 0xA2u, 0x52u, 0x98u, 0x33u, 0x46u, 0x2Bu, 0x71u,
    0xA4u, 0x1Au, 0x45u, 0xBEu, 0x97u, 0x29u, 0x0Bu, 0x6Fu,
};

/* Keccak team, KeccakF-1600-IntermediateValues.txt: the all-zero state permuted once, then */
/* that output permuted again; lanes in index order x + 5y. */
static const uint64_t _keccakZeroOnce[SSF_SHA3_STATE_LANES] = {
    0xF1258F7940E1DDE7ull, 0x84D5CCF933C0478Aull, 0xD598261EA65AA9EEull,
    0xBD1547306F80494Dull, 0x8B284E056253D057ull, 0xFF97A42D7F8E6FD4ull,
    0x90FEE5A0A44647C4ull, 0x8C5BDA0CD6192E76ull, 0xAD30A6F71B19059Cull,
    0x30935AB7D08FFC64ull, 0xEB5AA93F2317D635ull, 0xA9A6E6260D712103ull,
    0x81A57C16DBCF555Full, 0x43B831CD0347C826ull, 0x01F22F1A11A5569Full,
    0x05E5635A21D9AE61ull, 0x64BEFEF28CC970F2ull, 0x613670957BC46611ull,
    0xB87C5A554FD00ECBull, 0x8C3EE88A1CCF32C8ull, 0x940C7922AE3A2614ull,
    0x1841F924A2C509E4ull, 0x16F53526E70465C2ull, 0x75F644E97F30A13Bull,
    0xEAF1FF7B5CECA249ull
};
static const uint64_t _keccakZeroTwice[SSF_SHA3_STATE_LANES] = {
    0x2D5C954DF96ECB3Cull, 0x6A332CD07057B56Dull, 0x093D8D1270D76B6Cull,
    0x8A20D9B25569D094ull, 0x4F9C4F99E5E7F156ull, 0xF957B9A2DA65FB38ull,
    0x85773DAE1275AF0Dull, 0xFAF4F247C3D810F7ull, 0x1F1B9EE6F79A8759ull,
    0xE4FECC0FEE98B425ull, 0x68CE61B6B9CE68A1ull, 0xDEEA66C4BA8F974Full,
    0x33C43D836EAFB1F5ull, 0xE00654042719DBD9ull, 0x7CF8A9F009831265ull,
    0xFD5449A6BF174743ull, 0x97DDAD33D8994B40ull, 0x48EAD5FC5D0BE774ull,
    0xE3B8C8EE55B7B03Cull, 0x91A0226E649E42E9ull, 0x900E3129E7BADD7Bull,
    0x202A9EC5FAA3CCE8ull, 0x5B3402464E1C3DB6ull, 0x609F4E62A44C1059ull,
    0x20D06CD26A8FBF5Cull
};

/* --------------------------------------------------------------------------------------------- */
/* Test-local helpers.                                                                           */
/* --------------------------------------------------------------------------------------------- */
/* Converts 200 bytes to 25 lanes, little-endian per lane (FIPS 202 Appendix B.1). */
static void _UTBytesToLanes(const uint8_t *in, uint64_t *lanes)
{
    uint32_t i;
    uint32_t j;

    for (i = 0; i < SSF_SHA3_STATE_LANES; i++)
    {
        lanes[i] = 0;
        for (j = 0; j < 8u; j++)
        {
            lanes[i] |= ((uint64_t)in[(i * 8u) + j]) << (8u * j);
        }
    }
}

/* Converts 25 lanes to 200 bytes, little-endian per lane. */
static void _UTLanesToBytes(const uint64_t *lanes, uint8_t *out)
{
    uint32_t i;
    uint32_t j;

    for (i = 0; i < SSF_SHA3_STATE_LANES; i++)
    {
        for (j = 0; j < 8u; j++)
        {
            out[(i * 8u) + j] = (uint8_t)(lanes[i] >> (8u * j));
        }
    }
}

/* FIPS 202 Algorithm 5: the round-constant bit rc(t). */
static uint8_t _UTRc(uint32_t t)
{
    uint8_t r[9];
    uint32_t i;
    uint32_t k;

    if ((t % 255u) == 0u) return 1u;
    memset(r, 0, sizeof(r));
    r[0] = 1u;
    for (i = 1; i <= (t % 255u); i++)
    {
        for (k = 8u; k > 0u; k--) r[k] = r[k - 1u];
        r[0] = 0u;
        r[0] ^= r[8];
        r[4] ^= r[8];
        r[5] ^= r[8];
        r[6] ^= r[8];
    }
    return r[0];
}

/* FIPS 202 Algorithm 6, step 2-3: the lane constant RC for round ir. */
static uint64_t _UTRoundConstant(uint32_t ir)
{
    uint64_t rc = 0;
    uint32_t j;

    for (j = 0; j <= 6u; j++)
    {
        rc |= ((uint64_t)_UTRc(j + (7u * ir))) << ((1u << j) - 1u);
    }
    return rc;
}

/* Returns bit z of lane (x, y) of a 5x5 state. */
static uint8_t _UTBit(uint64_t a[5][5], uint32_t x, uint32_t y, uint32_t z)
{
    return (uint8_t)((a[x][y] >> z) & 1u);
}

/* One round of FIPS 202 section 3.3, step by step on bits, as written in Algorithms 1-4, 6. */
static void _UTOracleRound(uint64_t a[5][5], uint32_t ir)
{
    uint64_t b[5][5];
    uint8_t c[5][64];
    uint8_t d[5][64];
    uint32_t x;
    uint32_t y;
    uint32_t z;
    uint32_t t;
    uint32_t nx;

    /* Algorithm 1, theta */
    for (x = 0; x < 5u; x++)
    {
        for (z = 0; z < 64u; z++)
        {
            c[x][z] = (uint8_t)(_UTBit(a, x, 0, z) ^ _UTBit(a, x, 1, z) ^ _UTBit(a, x, 2, z) ^
                                _UTBit(a, x, 3, z) ^ _UTBit(a, x, 4, z));
        }
    }
    for (x = 0; x < 5u; x++)
    {
        for (z = 0; z < 64u; z++)
        {
            d[x][z] = (uint8_t)(c[(x + 4u) % 5u][z] ^ c[(x + 1u) % 5u][(z + 63u) % 64u]);
        }
    }
    for (x = 0; x < 5u; x++)
    {
        for (y = 0; y < 5u; y++)
        {
            b[x][y] = 0;
            for (z = 0; z < 64u; z++)
            {
                b[x][y] |= ((uint64_t)(_UTBit(a, x, y, z) ^ d[x][z])) << z;
            }
        }
    }
    memcpy(a, b, sizeof(b));

    /* Algorithm 2, rho */
    b[0][0] = a[0][0];
    x = 1u;
    y = 0u;
    for (t = 0; t < 24u; t++)
    {
        b[x][y] = 0;
        for (z = 0; z < 64u; z++)
        {
            b[x][y] |= ((uint64_t)_UTBit(a, x, y,
                        (uint32_t)((z + (64u * 64u) - (((t + 1u) * (t + 2u)) / 2u)) % 64u))) << z;
        }
        nx = y;
        y = ((2u * x) + (3u * y)) % 5u;
        x = nx;
    }
    memcpy(a, b, sizeof(b));

    /* Algorithm 3, pi */
    for (x = 0; x < 5u; x++)
    {
        for (y = 0; y < 5u; y++)
        {
            b[x][y] = a[(x + (3u * y)) % 5u][x];
        }
    }
    memcpy(a, b, sizeof(b));

    /* Algorithm 4, chi */
    for (x = 0; x < 5u; x++)
    {
        for (y = 0; y < 5u; y++)
        {
            b[x][y] = 0;
            for (z = 0; z < 64u; z++)
            {
                b[x][y] |= ((uint64_t)(_UTBit(a, x, y, z) ^
                           ((_UTBit(a, (x + 1u) % 5u, y, z) ^ 1u) &
                            _UTBit(a, (x + 2u) % 5u, y, z)))) << z;
            }
        }
    }
    memcpy(a, b, sizeof(b));

    /* Algorithm 6, iota */
    a[0][0] ^= _UTRoundConstant(ir);
}

/* Lanes in index order x + 5y to and from the oracle's a[x][y]. */
static void _UTLanesToXY(const uint64_t *lanes, uint64_t a[5][5])
{
    uint32_t x;
    uint32_t y;

    for (x = 0; x < 5u; x++)
    {
        for (y = 0; y < 5u; y++) a[x][y] = lanes[x + (5u * y)];
    }
}

static void _UTXYToLanes(uint64_t a[5][5], uint64_t *lanes)
{
    uint32_t x;
    uint32_t y;

    for (x = 0; x < 5u; x++)
    {
        for (y = 0; y < 5u; y++) lanes[x + (5u * y)] = a[x][y];
    }
}

/* Fills a buffer from the PRNG in chunks of at most SSF_PRNG_RANDOM_MAX_SIZE bytes. */
static void _UTRandom(SSFPRNGContext_t *prng, uint8_t *out, size_t outSize)
{
    size_t n;

    while (outSize > 0u)
    {
        n = (outSize < SSF_PRNG_RANDOM_MAX_SIZE) ? outSize : SSF_PRNG_RANDOM_MAX_SIZE;
        SSFPRNGGetRandom(prng, out, n);
        out += n;
        outSize -= n;
    }
}

/* Counts set bits. */
static uint32_t _UTPopCount64(uint64_t v)
{
    uint32_t n = 0;

    while (v != 0u)
    {
        v &= v - 1u;
        n++;
    }
    return n;
}

static uint32_t _scrubCalls;
static uint32_t _scrubDirty;
static size_t _scrubLen;
static uint32_t _scrubCtxCalls;

/* Scrub hook: counts calls and flags any nonzero byte. */
static void _UTScrubCheck(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t i;

    _scrubCalls++;
    _scrubLen = len;
    if (len == sizeof(SSFSHA3Context_t)) _scrubCtxCalls++;
    for (i = 0; i < len; i++)
    {
        if (p[i] != 0u) _scrubDirty++;
    }
}

/* Pads an empty message into one block (FIPS 202 B.2), permutes, compares the leading bytes. */
static void _UTEmptyMessage(uint8_t domain, uint32_t rate, const uint8_t *expected,
                            uint32_t expectedLen)
{
    uint8_t bytes[SSF_SHA3_STATE_BYTE_SIZE];
    uint64_t lanes[SSF_SHA3_STATE_LANES];

    memset(bytes, 0, sizeof(bytes));
    bytes[0] = domain;
    bytes[rate - 1u] ^= 0x80u;
    _UTBytesToLanes(bytes, lanes);
    SSFSHA3KeccakF1600(lanes);
    _UTLanesToBytes(lanes, bytes);
    SSF_ASSERT(memcmp(bytes, expected, expectedLen) == 0);
}

/* Permutes a 200-byte state through the public permutation. */
static void _UTRefPermute(uint8_t *bytes)
{
    uint64_t lanes[SSF_SHA3_STATE_LANES];

    _UTBytesToLanes(bytes, lanes);
    SSFSHA3KeccakF1600(lanes);
    _UTLanesToBytes(lanes, bytes);
}

/* Reference sponge on a byte-wise state, one byte at a time (FIPS 202 Algorithm 8 and B.2). */
static void _UTRefSponge(uint32_t rate, uint8_t domain, const uint8_t *msg, size_t msgLen,
                         uint8_t *out, size_t outLen)
{
    uint8_t bytes[SSF_SHA3_STATE_BYTE_SIZE];
    uint32_t pos = 0;
    size_t i;

    SSF_ASSERT((rate >= 8u) && (rate <= SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE));
    memset(bytes, 0, sizeof(bytes));
    for (i = 0; i < msgLen; i++)
    {
        bytes[pos] ^= msg[i];
        pos++;
        if (pos == rate)
        {
            _UTRefPermute(bytes);
            pos = 0;
        }
    }
    bytes[pos] ^= domain;
    bytes[rate - 1u] ^= 0x80u;
    _UTRefPermute(bytes);
    pos = 0;
    for (i = 0; i < outLen; i++)
    {
        if (pos == rate)
        {
            _UTRefPermute(bytes);
            pos = 0;
        }
        out[i] = bytes[pos];
        pos++;
    }
}

/* SHA-3 sizes in the order 224, 256, 384, 512, with their rates in bytes. */
static const uint16_t _utBits[4] = { 224u, 256u, 384u, 512u };
static const size_t _utRates[4] =
{
    SSF_SHA3_224_RATE_BYTE_SIZE, SSF_SHA3_256_RATE_BYTE_SIZE, SSF_SHA3_384_RATE_BYTE_SIZE,
    SSF_SHA3_512_RATE_BYTE_SIZE
};

/* Returns a pseudo-random chunk size from 1 to 256. */
static size_t _UTChunk(SSFPRNGContext_t *prng)
{
    uint8_t b;

    SSFPRNGGetRandom(prng, &b, 1);
    return ((size_t)b) + 1u;
}

/* Hashes msg incrementally in pseudo-random chunk sizes. */
static void _UTHashChunked(const uint8_t *msg, size_t msgLen, uint8_t *out, size_t outSize,
                           uint16_t bits, SSFPRNGContext_t *prng)
{
    SSFSHA3Context_t ctx;
    size_t n;

    SSFSHA3Begin(&ctx, bits);
    while (msgLen > 0u)
    {
        n = _UTChunk(prng);
        if (n > msgLen) n = msgLen;
        SSFSHA3Update(&ctx, msg, n);
        msg += n;
        msgLen -= n;
    }
    SSFSHA3End(&ctx, out, outSize);
}

/* Joins a vector's message parts into one buffer. */
static void _UTJoin(const uint8_t *const *parts, size_t msgLen, uint8_t *buf, size_t bufSize)
{
    size_t left = msgLen;
    size_t n;
    size_t k = 0;

    SSF_ASSERT(left <= bufSize);
    while (left > 0u)
    {
        n = (left < SSF_CAVS_SHA3_PART_SIZE) ? left : SSF_CAVS_SHA3_PART_SIZE;
        memcpy(&buf[msgLen - left], parts[k], n);
        left -= n;
        k++;
    }
}

/* Checks a table of messages one-shot and, when prngOpt is given, in random chunks. */
static void _UTCheckMsgs(const SSFCAVSSHA3Msg_t *t, size_t n, uint16_t bits,
                         SSFPRNGContext_t *prngOpt)
{
    static uint8_t msg[SSF_CAVS_SHA3_MAX_MSG_SIZE];
    uint8_t out[SSF_SHA3_512_BYTE_SIZE];
    size_t i;
    size_t j;
    size_t mdLen = bits / 8u;

    for (i = 0; i < n; i++)
    {
        _UTJoin(t[i].parts, t[i].msgLen, msg, sizeof(msg));
        memset(out, 0xA5, sizeof(out));
        SSFSHA3(msg, t[i].msgLen, out, sizeof(out), bits);
        SSF_ASSERT(memcmp(out, t[i].md, mdLen) == 0);
        /* Only the digest bytes are written, even though outSize is larger */
        for (j = mdLen; j < sizeof(out); j++) SSF_ASSERT(out[j] == 0xA5u);
        if (prngOpt != NULL)
        {
            memset(out, 0xA5, sizeof(out));
            _UTHashChunked(msg, t[i].msgLen, out, sizeof(out), bits, prngOpt);
            SSF_ASSERT(memcmp(out, t[i].md, mdLen) == 0);
            for (j = mdLen; j < sizeof(out); j++) SSF_ASSERT(out[j] == 0xA5u);
        }
    }
}

#if SSF_SHA3_UT_CAVS_MONTE == 1
/* Runs the SHA3VS section 6.2.3 Monte Carlo test and checks every checkpoint. */
static void _UTMonte(const SSFCAVSSHA3Monte_t *m, uint16_t bits)
{
    uint8_t md[SSF_SHA3_512_BYTE_SIZE];
    uint8_t next[SSF_SHA3_512_BYTE_SIZE];
    size_t mdLen = bits / 8u;
    uint32_t i;
    uint32_t j;

    memcpy(md, m->seed, mdLen);
    for (j = 0; j < m->count; j++)
    {
        for (i = 0; i < 1000u; i++)
        {
            SSFSHA3(md, mdLen, next, sizeof(next), bits);
            memcpy(md, next, mdLen);
        }
        SSF_ASSERT(memcmp(md, m->md[j], mdLen) == 0);
    }
}
#endif /* SSF_SHA3_UT_CAVS_MONTE */

/* Starts SHAKE128 or SHAKE256 through the incremental macros. */
static void _UTShakeBegin(SSFSHA3Context_t *ctx, uint16_t bits)
{
    if (bits == 128u) SSFSHAKE128Begin(ctx);
    else SSFSHAKE256Begin(ctx);
}

/* SHAKE through the macros: absorbs in random chunks, squeezes in random pieces (some 0). */
static void _UTShakeChunked(const uint8_t *msg, size_t msgLen, uint8_t *out, size_t outLen,
                            uint16_t bits, SSFPRNGContext_t *prng)
{
    SSFSHA3Context_t ctx;
    size_t n;

    _UTShakeBegin(&ctx, bits);
    while (msgLen > 0u)
    {
        n = _UTChunk(prng);
        if (n > msgLen) n = msgLen;
        SSFSHAKEAbsorb(&ctx, msg, n);
        msg += n;
        msgLen -= n;
    }
    while (outLen > 0u)
    {
        n = _UTChunk(prng) - 1u;
        if (n > outLen) n = outLen;
        SSFSHAKESqueeze(&ctx, out, n);
        out += n;
        outLen -= n;
    }
    SSFSHAKEDeInit(&ctx);
}

/* Checks a table of SHAKE vectors one-shot and, when prngOpt is given, incrementally. */
static void _UTCheckShake(const SSFCAVSSHAKEMsg_t *t, size_t n, uint16_t bits,
                          SSFPRNGContext_t *prngOpt)
{
    static uint8_t msg[SSF_CAVS_SHA3_MAX_MSG_SIZE];
    static uint8_t out[SSF_SHA3_UT_SHAKE_MAX_OUT + 1u];
    size_t i;

    for (i = 0; i < n; i++)
    {
        SSF_ASSERT(t[i].outLen < sizeof(out));
        _UTJoin(t[i].parts, t[i].msgLen, msg, sizeof(msg));
        memset(out, 0xA5, sizeof(out));
        SSFSHA3Shake(msg, t[i].msgLen, out, t[i].outLen, bits);
        SSF_ASSERT(memcmp(out, t[i].out, t[i].outLen) == 0);
        SSF_ASSERT(out[t[i].outLen] == 0xA5u);
        if (prngOpt != NULL)
        {
            memset(out, 0xA5, sizeof(out));
            _UTShakeChunked(msg, t[i].msgLen, out, t[i].outLen, bits, prngOpt);
            SSF_ASSERT(memcmp(out, t[i].out, t[i].outLen) == 0);
            SSF_ASSERT(out[t[i].outLen] == 0xA5u);
        }
    }
}

#if SSF_SHA3_UT_CAVS_MONTE == 1
/* Runs the SHA3VS section 6.3.3 SHAKE Monte Carlo test and checks every checkpoint. */
static void _UTShakeMonte(const SSFCAVSSHAKEMonte_t *m, uint16_t bits)
{
    uint8_t msg[16];
    uint8_t out[256];
    size_t outLen = m->maxOutLen;
    size_t lastLen = 0;
    uint32_t range = (m->maxOutLen - m->minOutLen) + 1u;
    uint32_t i;
    uint32_t j;

    SSF_ASSERT(m->seedLen == sizeof(msg));
    SSF_ASSERT(m->maxOutLen <= sizeof(out));
    memcpy(out, m->seed, sizeof(msg));
    lastLen = sizeof(msg);
    for (j = 0; j < m->count; j++)
    {
        for (i = 0; i < 1000u; i++)
        {
            /* The message is the leftmost 16 bytes of the previous output, zero-padded */
            memset(msg, 0, sizeof(msg));
            memcpy(msg, out, (lastLen < sizeof(msg)) ? lastLen : sizeof(msg));
            SSFSHA3Shake(msg, sizeof(msg), out, outLen, bits);
            lastLen = outLen;
            outLen = m->minOutLen +
                     ((((uint32_t)out[outLen - 2u]) << 8) | out[outLen - 1u]) % range;
        }
        SSF_ASSERT(lastLen == m->outLen[j]);
        SSF_ASSERT(memcmp(out, m->out[j], lastLen) == 0);
    }
}
#endif /* SSF_SHA3_UT_CAVS_MONTE */

#if SSF_SHA3_OSSL_VERIFY == 1
/* Computes SHAKE with OpenSSL as a black-box oracle; outLen 0 is not asked for. */
static void _UTOSSLShake(uint16_t bits, const uint8_t *in, size_t inLen, uint8_t *out,
                         size_t outLen)
{
    EVP_MD_CTX *ctx;

    ctx = EVP_MD_CTX_new();
    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT(EVP_DigestInit_ex(ctx, (bits == 128u) ? EVP_shake128() : EVP_shake256(),
                                 NULL) == 1);
    SSF_ASSERT(EVP_DigestUpdate(ctx, in, inLen) == 1);
    SSF_ASSERT(EVP_DigestFinalXOF(ctx, out, outLen) == 1);
    EVP_MD_CTX_free(ctx);
}

/* Hashes with OpenSSL as a black-box oracle. */
static void _UTOSSLSHA3(uint16_t bits, const uint8_t *in, size_t inLen, uint8_t *out)
{
    EVP_MD_CTX *ctx;
    const EVP_MD *md;
    unsigned int outLen = 0;

    md = (bits == 224u) ? EVP_sha3_224() : (bits == 256u) ? EVP_sha3_256() :
         (bits == 384u) ? EVP_sha3_384() : EVP_sha3_512();
    ctx = EVP_MD_CTX_new();
    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT(EVP_DigestInit_ex(ctx, md, NULL) == 1);
    SSF_ASSERT(EVP_DigestUpdate(ctx, in, inLen) == 1);
    SSF_ASSERT(EVP_DigestFinal_ex(ctx, out, &outLen) == 1);
    SSF_ASSERT(outLen == (unsigned int)(bits / 8u));
    EVP_MD_CTX_free(ctx);
}
#endif /* SSF_SHA3_OSSL_VERIFY */

/* Contract checks, kept out of SSFSHA3UnitTest so setjmp does not clobber its locals. */
static void _UTDBC(void)
{
    static SSFSHA3Context_t ctx;
    static uint8_t out[SSF_SHA3_512_BYTE_SIZE];
    static const uint8_t msg[4] = { 1u, 2u, 3u, 4u };
    static uint64_t lanes[SSF_SHA3_STATE_LANES];

    SSF_ASSERT_TEST(SSFSHA3KeccakF1600(NULL));
    SSF_ASSERT_TEST(_SSFSHA3UTRoundForm(NULL, 0, 1u));
    SSF_ASSERT_TEST(_SSFSHA3UTRoundForm(lanes, 24u, 1u));
    SSF_ASSERT_TEST(_SSFSHA3UTRoundForm(lanes, 0, 2u));
    SSF_ASSERT_TEST(_SSFSHA3UTKeccakF1600Form(NULL, 1u));
    SSF_ASSERT_TEST(_SSFSHA3UTKeccakF1600Form(lanes, 2u));

    /* One-shot */
    /* (NULL, 0) is the empty message, as in Update (HASH-09) */
    {
        uint8_t e[64];

        SSFSHA3(NULL, 0, out, sizeof(out), 256);
        SSFSHA3((const uint8_t *)"", 0, e, sizeof(e), 256);
        SSF_ASSERT(memcmp(out, e, 32u) == 0);
        SSFSHA3Shake(NULL, 0, out, 32u, 128);
        SSFSHA3Shake((const uint8_t *)"", 0, e, 32u, 128);
        SSF_ASSERT(memcmp(out, e, 32u) == 0);
    }
    SSF_ASSERT_TEST(SSFSHA3(NULL, 1, out, sizeof(out), 256));
    SSF_ASSERT_TEST(SSFSHA3(msg, sizeof(msg), NULL, sizeof(out), 256));
    SSF_ASSERT_TEST(SSFSHA3(msg, sizeof(msg), out, SSF_SHA3_256_BYTE_SIZE - 1u, 256));
    SSF_ASSERT_TEST(SSFSHA3(msg, sizeof(msg), out, sizeof(out), 0));
    SSF_ASSERT_TEST(SSFSHA3(msg, sizeof(msg), out, sizeof(out), 255));
    SSF_ASSERT_TEST(SSFSHA3(msg, sizeof(msg), out, sizeof(out), 1024));

    /* Hash Begin / Update / End */
    SSF_ASSERT_TEST(SSFSHA3Begin(NULL, 256));
    SSF_ASSERT_TEST(SSFSHA3Begin(&ctx, 0));
    SSF_ASSERT_TEST(SSFSHA3Begin(&ctx, 1024));
    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT_TEST(SSFSHA3Update(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3End(&ctx, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA3Update(NULL, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3End(NULL, out, sizeof(out)));
    SSFSHA3_256Begin(&ctx);
    SSFSHA3_256Update(&ctx, NULL, 0);
    SSF_ASSERT_TEST(SSFSHA3_256Update(&ctx, NULL, 1));
    SSF_ASSERT_TEST(SSFSHA3_256End(&ctx, NULL, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA3_256End(&ctx, out, SSF_SHA3_256_BYTE_SIZE - 1u));
    SSFSHA3_224Begin(&ctx);
    SSF_ASSERT_TEST(SSFSHA3_224End(&ctx, out, SSF_SHA3_224_BYTE_SIZE - 1u));
    SSFSHA3_512Begin(&ctx);
    SSFSHA3_512End(&ctx, out, sizeof(out));
    SSF_ASSERT_TEST(SSFSHA3_512Update(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3_512End(&ctx, out, sizeof(out)));

    /* Sponge */
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(NULL, 136, 0x06u));
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(&ctx, 0, 0x06u));
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(&ctx, 7, 0x06u));
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(&ctx, 9, 0x06u));
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(&ctx, 193, 0x06u));
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(&ctx, 200, 0x06u));
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(&ctx, 136, 0x00u));
    SSF_ASSERT_TEST(SSFSHA3SpongeBegin(&ctx, 136, 0x80u));
    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT_TEST(SSFSHA3SpongeAbsorb(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA3SpongeDeInit(&ctx));
    SSF_ASSERT_TEST(SSFSHA3SpongeAbsorb(NULL, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3SpongeSqueeze(NULL, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA3SpongeDeInit(NULL));
    SSFSHA3SpongeBegin(&ctx, 8, 0x01u);
    SSFSHA3SpongeDeInit(&ctx);
    SSFSHA3SpongeBegin(&ctx, SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE, 0x7Fu);
    SSFSHA3SpongeAbsorb(&ctx, NULL, 0);
    SSF_ASSERT_TEST(SSFSHA3SpongeAbsorb(&ctx, NULL, 1));
    SSF_ASSERT_TEST(SSFSHA3SpongeSqueeze(&ctx, NULL, 1));
    SSFSHA3SpongeSqueeze(&ctx, NULL, 0);
    SSF_ASSERT_TEST(SSFSHA3SpongeAbsorb(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3Update(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3End(&ctx, out, sizeof(out)));
    SSFSHA3SpongeDeInit(&ctx);
    SSF_ASSERT_TEST(SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA3SpongeDeInit(&ctx));

    /* The hash layer's context is not finished by the sponge layer, and the reverse */
    SSFSHA3SpongeBegin(&ctx, SSF_SHA3_256_RATE_BYTE_SIZE, 0x06u);
    SSF_ASSERT_TEST(SSFSHA3Update(&ctx, msg, sizeof(msg)));
    SSFSHA3SpongeDeInit(&ctx);
    SSFSHA3_256Begin(&ctx);
    SSF_ASSERT_TEST(SSFSHA3SpongeAbsorb(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHAKEAbsorb(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHAKESqueeze(&ctx, out, sizeof(out)));
    SSFSHA3SpongeDeInit(&ctx);

    /* SHAKE one-shot (U16: as SSFSHA3) */
    SSF_ASSERT_TEST(SSFSHA3Shake(NULL, 1, out, 1, 128));
    SSF_ASSERT_TEST(SSFSHA3Shake(msg, sizeof(msg), NULL, 1, 128));
    SSF_ASSERT_TEST(SSFSHA3Shake(msg, sizeof(msg), NULL, 0, 128));
    SSF_ASSERT_TEST(SSFSHA3Shake(msg, sizeof(msg), out, 0, 128));
    SSF_ASSERT_TEST(SSFSHA3Shake(msg, sizeof(msg), out, 1, 0));
    SSF_ASSERT_TEST(SSFSHA3Shake(msg, sizeof(msg), out, 1, 127));
    SSF_ASSERT_TEST(SSFSHA3Shake(msg, sizeof(msg), out, 1, 224));
    SSF_ASSERT_TEST(SSFSHA3Shake(msg, sizeof(msg), out, 1, 512));
    SSFSHAKE128(msg, 0, out, 1);
    SSFSHAKE256(msg, sizeof(msg), out, 1);

    /* SHAKE macros keep the sponge rules */
    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT_TEST(SSFSHAKEAbsorb(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHAKESqueeze(&ctx, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHAKEDeInit(&ctx));
    SSFSHAKE256Begin(&ctx);
    SSFSHAKEAbsorb(&ctx, NULL, 0);
    SSF_ASSERT_TEST(SSFSHAKEAbsorb(&ctx, NULL, 1));
    SSF_ASSERT_TEST(SSFSHA3Update(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHA3End(&ctx, out, sizeof(out)));
    SSFSHAKESqueeze(&ctx, NULL, 0);
    SSF_ASSERT_TEST(SSFSHAKESqueeze(&ctx, NULL, 1));
    SSF_ASSERT_TEST(SSFSHAKEAbsorb(&ctx, msg, sizeof(msg)));
    SSFSHAKEDeInit(&ctx);
    SSF_ASSERT_TEST(SSFSHAKESqueeze(&ctx, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHAKEAbsorb(&ctx, msg, sizeof(msg)));
    SSF_ASSERT_TEST(SSFSHAKEDeInit(&ctx));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test.                                                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3UnitTest(void)
{
    /* ---- T1: constant tables equal values computed by FIPS 202 Algorithms 2, 3, 5, 6 ---- */
    {
        const uint64_t *rc;
        const uint8_t *rho;
        const uint8_t *pi;
        uint32_t ir;
        uint32_t t;
        uint32_t x;
        uint32_t y;
        uint32_t nx;
        uint32_t sx;
        uint32_t sy;
        uint32_t src;

        _SSFSHA3UTGetTables(&rc, &rho, &pi);
        for (ir = 0; ir < 24u; ir++)
        {
            SSF_ASSERT(rc[ir] == _UTRoundConstant(ir));
        }

        /* Walk the rho order from (1, 0); each step is also pi's destination map. */
        x = 1u;
        y = 0u;
        src = 1u;
        for (t = 0; t < 24u; t++)
        {
            SSF_ASSERT(rho[t] == (((t + 1u) * (t + 2u)) / 2u) % 64u);
            SSF_ASSERT((rho[t] >= 1u) && (rho[t] <= 63u));

            /* The compact round rotates on 32-bit halves by rho mod 32, which must not be 0 */
            SSF_ASSERT((rho[t] % 32u) != 0u);
            nx = y;
            y = ((2u * x) + (3u * y)) % 5u;
            x = nx;
            SSF_ASSERT(pi[t] == (x + (5u * y)));

            /* Algorithm 3: lane (x, y) of the result comes from ((x + 3y) mod 5, x). */
            sx = (x + (3u * y)) % 5u;
            sy = x;
            SSF_ASSERT((sx + (5u * sy)) == src);
            src = pi[t];
        }
        SSF_ASSERT(pi[23] == 1u);
    }

    /* ---- T2: each round and the whole permutation, in both forms, equal the spec oracle ---- */
    {
        SSFPRNGContext_t prng;
        uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];
        uint64_t lanes[SSF_SHA3_STATE_LANES];
        uint64_t check[SSF_SHA3_STATE_LANES];
        uint64_t a[5][5];
        uint32_t ir;
        uint32_t n;
        uint8_t fast;

        memset(&prng, 0, sizeof(prng));
        memset(entropy, 0x3A, sizeof(entropy));
        SSFPRNGInitContext(&prng, entropy, sizeof(entropy));
        for (fast = 0; fast <= 1u; fast++)
        {
            for (ir = 0; ir < 24u; ir++)
            {
                for (n = 0; n < 1000u; n++)
                {
                    _UTRandom(&prng, (uint8_t *)lanes, sizeof(lanes));
                    _UTLanesToXY(lanes, a);
                    _UTOracleRound(a, ir);
                    _UTXYToLanes(a, check);
                    _SSFSHA3UTRoundForm(lanes, (uint8_t)ir, fast);
                    SSF_ASSERT(memcmp(lanes, check, sizeof(lanes)) == 0);
                }
            }
            for (n = 0; n < 100u; n++)
            {
                _UTRandom(&prng, (uint8_t *)lanes, sizeof(lanes));
                _UTLanesToXY(lanes, a);
                for (ir = 0; ir < 24u; ir++) _UTOracleRound(a, ir);
                _UTXYToLanes(a, check);
                _SSFSHA3UTKeccakF1600Form(lanes, fast);
                SSF_ASSERT(memcmp(lanes, check, sizeof(lanes)) == 0);
            }
        }

        /* The configured round seam and the public permutation */
        for (n = 0; n < 100u; n++)
        {
            _UTRandom(&prng, (uint8_t *)lanes, sizeof(lanes));
            _UTLanesToXY(lanes, a);
            _UTOracleRound(a, n % 24u);
            _UTXYToLanes(a, check);
            _SSFSHA3UTRound(lanes, (uint8_t)(n % 24u));
            SSF_ASSERT(memcmp(lanes, check, sizeof(lanes)) == 0);
            _UTRandom(&prng, (uint8_t *)lanes, sizeof(lanes));
            _UTLanesToXY(lanes, a);
            for (ir = 0; ir < 24u; ir++) _UTOracleRound(a, ir);
            _UTXYToLanes(a, check);
            SSFSHA3KeccakF1600(lanes);
            SSF_ASSERT(memcmp(lanes, check, sizeof(lanes)) == 0);
        }
        SSFPRNGDeInitContext(&prng);
    }

    /* ---- T26: the compact and fused permutations agree; the public one is the configured ---- */
    {
        SSFPRNGContext_t prng;
        uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];
        uint64_t s0[SSF_SHA3_STATE_LANES];
        uint64_t s1[SSF_SHA3_STATE_LANES];
        uint64_t sp[SSF_SHA3_STATE_LANES];
        uint32_t n;

        memset(&prng, 0, sizeof(prng));
        memset(entropy, 0x6E, sizeof(entropy));
        SSFPRNGInitContext(&prng, entropy, sizeof(entropy));
        for (n = 0; n < 10002u; n++)
        {
            /* Is this one of the two fixed states? */
            if (n < 2u)
            {
                /* Yes, all zero, then all ones */
                memset(s0, (n == 0u) ? 0x00 : 0xFF, sizeof(s0));
            }
            else
            {
                /* No, random */
                _UTRandom(&prng, (uint8_t *)s0, sizeof(s0));
            }
            memcpy(s1, s0, sizeof(s1));
            memcpy(sp, s0, sizeof(sp));
            _SSFSHA3UTKeccakF1600Form(s0, 0);
            _SSFSHA3UTKeccakF1600Form(s1, 1u);
            SSFSHA3KeccakF1600(sp);
            SSF_ASSERT(memcmp(s0, s1, sizeof(s0)) == 0);
            SSF_ASSERT(memcmp(sp, s0, sizeof(sp)) == 0);
        }
        SSFPRNGDeInitContext(&prng);
    }

    /* ---- T3: published known answers ---- */
    {
        uint8_t bytes[SSF_SHA3_STATE_BYTE_SIZE];
        uint64_t lanes[SSF_SHA3_STATE_LANES];

        /* NIST SHA3-256 0-bit message: padded block, after round 0, after the permutation */
        memset(bytes, 0, sizeof(bytes));
        bytes[0] = 0x06u;
        bytes[SSF_SHA3_256_RATE_BYTE_SIZE - 1u] = 0x80u;
        _UTBytesToLanes(bytes, lanes);
        _SSFSHA3UTRound(lanes, 0);
        _UTLanesToBytes(lanes, bytes);
        SSF_ASSERT(memcmp(bytes, _nistSHA3_256Msg0Round0, sizeof(bytes)) == 0);

        memset(bytes, 0, sizeof(bytes));
        bytes[0] = 0x06u;
        bytes[SSF_SHA3_256_RATE_BYTE_SIZE - 1u] = 0x80u;
        _UTBytesToLanes(bytes, lanes);
        SSFSHA3KeccakF1600(lanes);
        _UTLanesToBytes(lanes, bytes);
        SSF_ASSERT(memcmp(bytes, _nistSHA3_256Msg0Final, sizeof(bytes)) == 0);

        /* NIST 0-bit message digests and XOF outputs, one block each */
        _UTEmptyMessage(0x06u, SSF_SHA3_224_RATE_BYTE_SIZE, _nistSHA3_224Msg0,
                        sizeof(_nistSHA3_224Msg0));
        _UTEmptyMessage(0x06u, SSF_SHA3_384_RATE_BYTE_SIZE, _nistSHA3_384Msg0,
                        sizeof(_nistSHA3_384Msg0));
        _UTEmptyMessage(0x06u, SSF_SHA3_512_RATE_BYTE_SIZE, _nistSHA3_512Msg0,
                        sizeof(_nistSHA3_512Msg0));
        _UTEmptyMessage(0x1Fu, SSF_SHAKE128_RATE_BYTE_SIZE, _nistSHAKE128Msg0,
                        sizeof(_nistSHAKE128Msg0));
        _UTEmptyMessage(0x1Fu, SSF_SHAKE256_RATE_BYTE_SIZE, _nistSHAKE256Msg0,
                        sizeof(_nistSHAKE256Msg0));

        /* Keccak team: all-zero state permuted once and twice */
        memset(lanes, 0, sizeof(lanes));
        SSFSHA3KeccakF1600(lanes);
        SSF_ASSERT(memcmp(lanes, _keccakZeroOnce, sizeof(lanes)) == 0);
        SSFSHA3KeccakF1600(lanes);
        SSF_ASSERT(memcmp(lanes, _keccakZeroTwice, sizeof(lanes)) == 0);
    }

    /* ---- T4, T14, T23: contract checks ---- */
    _UTDBC();

    /* ---- T5: temporaries are wiped once per permutation; output unaffected by the hook ---- */
    {
        uint64_t lanes[SSF_SHA3_STATE_LANES];

        memset(lanes, 0, sizeof(lanes));
        _scrubCalls = 0;
        _scrubDirty = 0;
        _scrubLen = 0;
        _ssfsha3ScrubTestHook = _UTScrubCheck;
        SSFSHA3KeccakF1600(lanes);
        SSFSHA3KeccakF1600(lanes);
        _ssfsha3ScrubTestHook = NULL;
        SSF_ASSERT(_scrubCalls == 2u);
        SSF_ASSERT(_scrubDirty == 0u);
        SSF_ASSERT(_scrubLen == ((SSF_SHA3_CONFIG_FAST_PERMUTATION == 1u) ?
                                 (25u * sizeof(uint64_t)) : (8u * sizeof(uint64_t))));
        SSF_ASSERT(memcmp(lanes, _keccakZeroTwice, sizeof(lanes)) == 0);
    }

    /* ---- T27: each form wipes its temporaries (the fused form's second state) once ---- */
    {
        uint64_t lanes[SSF_SHA3_STATE_LANES];
        uint8_t fast;

        for (fast = 0; fast <= 1u; fast++)
        {
            memset(lanes, 0, sizeof(lanes));
            _scrubCalls = 0;
            _scrubDirty = 0;
            _scrubLen = 0;
            _ssfsha3ScrubTestHook = _UTScrubCheck;
            _SSFSHA3UTKeccakF1600Form(lanes, fast);
            _ssfsha3ScrubTestHook = NULL;
            SSF_ASSERT(_scrubCalls == 1u);
            SSF_ASSERT(_scrubDirty == 0u);
            SSF_ASSERT(_scrubLen == ((fast == 1u) ? (25u * sizeof(uint64_t)) :
                                     (8u * sizeof(uint64_t))));
            SSF_ASSERT(memcmp(lanes, _keccakZeroOnce, sizeof(lanes)) == 0);
        }
    }

    /* ---- T6: deterministic, and a one-bit input change flips about half the output bits ---- */
    {
        uint64_t s1[SSF_SHA3_STATE_LANES];
        uint64_t s2[SSF_SHA3_STATE_LANES];
        uint32_t i;
        uint32_t diff = 0;

        memcpy(s1, _keccakZeroOnce, sizeof(s1));
        memcpy(s2, _keccakZeroOnce, sizeof(s2));
        SSFSHA3KeccakF1600(s1);
        SSFSHA3KeccakF1600(s2);
        SSF_ASSERT(memcmp(s1, s2, sizeof(s1)) == 0);

        memcpy(s2, _keccakZeroOnce, sizeof(s2));
        s2[12] ^= 0x0000000100000000ull;
        SSFSHA3KeccakF1600(s2);
        for (i = 0; i < SSF_SHA3_STATE_LANES; i++) diff += _UTPopCount64(s1[i] ^ s2[i]);
        SSF_ASSERT((diff > 700u) && (diff < 900u));
    }

    /* ---- T7: NIST CAVP ShortMsg and LongMsg, every vector; LongMsg also in random chunks ---- */
    {
        SSFPRNGContext_t prng;
        uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];

        memset(&prng, 0, sizeof(prng));
        memset(entropy, 0x5C, sizeof(entropy));
        SSFPRNGInitContext(&prng, entropy, sizeof(entropy));
#if SSF_SHA3_UT_CAVS_SHORTMSG == 1
        _UTCheckMsgs(_cavsSHA3_224Short, SSF_CAVS_SHA3_224_SHORT_N, 224, NULL);
        _UTCheckMsgs(_cavsSHA3_256Short, SSF_CAVS_SHA3_256_SHORT_N, 256, NULL);
        _UTCheckMsgs(_cavsSHA3_384Short, SSF_CAVS_SHA3_384_SHORT_N, 384, NULL);
        _UTCheckMsgs(_cavsSHA3_512Short, SSF_CAVS_SHA3_512_SHORT_N, 512, NULL);
#endif
#if SSF_SHA3_UT_CAVS_LONGMSG == 1
        _UTCheckMsgs(_cavsSHA3_224Long, SSF_CAVS_SHA3_224_LONG_N, 224, &prng);
        _UTCheckMsgs(_cavsSHA3_256Long, SSF_CAVS_SHA3_256_LONG_N, 256, &prng);
        _UTCheckMsgs(_cavsSHA3_384Long, SSF_CAVS_SHA3_384_LONG_N, 384, &prng);
        _UTCheckMsgs(_cavsSHA3_512Long, SSF_CAVS_SHA3_512_LONG_N, 512, &prng);
#endif

        /* ---- T9: block-boundary lengths (hashlib oracle table), one-shot and in chunks ---- */
        _UTCheckMsgs(_cavsSHA3_224Boundary, SSF_CAVS_SHA3_224_BOUNDARY_N, 224, &prng);
        _UTCheckMsgs(_cavsSHA3_256Boundary, SSF_CAVS_SHA3_256_BOUNDARY_N, 256, &prng);
        _UTCheckMsgs(_cavsSHA3_384Boundary, SSF_CAVS_SHA3_384_BOUNDARY_N, 384, &prng);
        _UTCheckMsgs(_cavsSHA3_512Boundary, SSF_CAVS_SHA3_512_BOUNDARY_N, 512, &prng);
        SSFPRNGDeInitContext(&prng);
    }

#if SSF_SHA3_UT_CAVS_MONTE == 1
    /* ---- T8: NIST CAVP Monte Carlo (SHA3VS 6.2.3) ---- */
    _UTMonte(&_cavsSHA3_224Monte, 224);
    _UTMonte(&_cavsSHA3_256Monte, 256);
    _UTMonte(&_cavsSHA3_384Monte, 384);
    _UTMonte(&_cavsSHA3_512Monte, 512);
#endif

    /* ---- T10: every split point and byte-at-a-time equal the one-shot digest ---- */
    {
        SSFSHA3Context_t ctx;
        uint8_t ref[SSF_SHA3_512_BYTE_SIZE];
        uint8_t out[SSF_SHA3_512_BYTE_SIZE];
        const uint8_t *msg = _cavsSHA3BoundaryMsg;
        size_t len;
        size_t split;
        size_t v;
        size_t i;

        for (v = 0; v < 4u; v++)
        {
            len = (2u * _utRates[v]) + 3u;
            SSFSHA3(msg, len, ref, sizeof(ref), _utBits[v]);
            for (split = 0; split <= len; split++)
            {
                SSFSHA3Begin(&ctx, _utBits[v]);
                SSFSHA3Update(&ctx, msg, split);
                SSFSHA3Update(&ctx, &msg[split], len - split);
                SSFSHA3End(&ctx, out, sizeof(out));
                SSF_ASSERT(memcmp(out, ref, _utBits[v] / 8u) == 0);
            }
            SSFSHA3Begin(&ctx, _utBits[v]);
            for (i = 0; i < len; i++) SSFSHA3Update(&ctx, &msg[i], 1);
            SSFSHA3End(&ctx, out, sizeof(out));
            SSF_ASSERT(memcmp(out, ref, _utBits[v] / 8u) == 0);
        }
    }

    /* ---- T11: unaligned input and output buffers give the same digests ---- */
    {
        uint64_t inBuf[64];
        uint64_t outBuf[10];
        uint8_t ref[SSF_SHA3_512_BYTE_SIZE];
        uint8_t *in;
        uint8_t *out;
        size_t len = (3u * SSF_SHA3_384_RATE_BYTE_SIZE) + 7u;
        size_t off;
        size_t v;

        for (v = 0; v < 4u; v++)
        {
            SSFSHA3(_cavsSHA3BoundaryMsg, len, ref, sizeof(ref), _utBits[v]);
            for (off = 1; off < 8u; off++)
            {
                in = &((uint8_t *)inBuf)[off];
                out = &((uint8_t *)outBuf)[off];
                memcpy(in, _cavsSHA3BoundaryMsg, len);
                SSFSHA3(in, len, out, SSF_SHA3_512_BYTE_SIZE, _utBits[v]);
                SSF_ASSERT(memcmp(out, ref, _utBits[v] / 8u) == 0);
            }
        }
    }

    /* ---- T12: sponge layer; multi-block squeeze against NIST SHAKE128 of the empty msg ---- */
    {
        SSFSHA3Context_t ctx;
        uint8_t ref[SSF_SHA3_256_BYTE_SIZE];
        uint8_t out[sizeof(_nistSHAKE128Msg0Long)];
        static const size_t pieces[5] = { 1u, 7u, 168u, 169u, 167u };
        size_t i;
        size_t at;

        SSFSHA3_256(_cavsSHA3BoundaryMsg, 200, ref, sizeof(ref));
        SSFSHA3SpongeBegin(&ctx, SSF_SHA3_256_RATE_BYTE_SIZE, 0x06u);
        SSFSHA3SpongeAbsorb(&ctx, _cavsSHA3BoundaryMsg, 200);
        SSFSHA3SpongeSqueeze(&ctx, out, sizeof(ref));
        SSF_ASSERT(memcmp(out, ref, sizeof(ref)) == 0);
        SSFSHA3SpongeDeInit(&ctx);

        memset(out, 0, sizeof(out));
        SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, 0x1Fu);
        SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out));
        SSF_ASSERT(memcmp(out, _nistSHAKE128Msg0Long, sizeof(out)) == 0);
        SSFSHA3SpongeDeInit(&ctx);

        memset(out, 0, sizeof(out));
        SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, 0x1Fu);
        SSFSHA3SpongeAbsorb(&ctx, NULL, 0);
        at = 0;
        for (i = 0; i < 5u; i++)
        {
            SSFSHA3SpongeSqueeze(&ctx, &out[at], pieces[i]);
            at += pieces[i];
            SSFSHA3SpongeSqueeze(&ctx, NULL, 0);
        }
        SSF_ASSERT(at == sizeof(out));
        SSF_ASSERT(memcmp(out, _nistSHAKE128Msg0Long, sizeof(out)) == 0);
        SSFSHA3SpongeDeInit(&ctx);
    }

    /* ---- T13: contexts copied mid-absorb and mid-squeeze continue independently ---- */
    {
        SSFSHA3Context_t ctx;
        SSFSHA3Context_t copy;
        uint8_t ref[SSF_SHA3_256_BYTE_SIZE];
        uint8_t out[SSF_SHA3_256_BYTE_SIZE];
        uint8_t tail1[412];
        uint8_t tail2[412];
        const uint8_t *msg = _cavsSHA3BoundaryMsg;

        SSFSHA3_256Begin(&ctx);
        SSFSHA3_256Update(&ctx, msg, 50);
        copy = ctx;
        SSFSHA3_256Update(&ctx, &msg[50], 100);
        SSFSHA3_256End(&ctx, out, sizeof(out));
        SSFSHA3_256(msg, 150, ref, sizeof(ref));
        SSF_ASSERT(memcmp(out, ref, sizeof(ref)) == 0);
        SSFSHA3_256Update(&copy, &msg[50], 20);
        SSFSHA3_256End(&copy, out, sizeof(out));
        SSFSHA3_256(msg, 70, ref, sizeof(ref));
        SSF_ASSERT(memcmp(out, ref, sizeof(ref)) == 0);

        SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, 0x1Fu);
        SSFSHA3SpongeSqueeze(&ctx, tail1, 100);
        copy = ctx;
        SSFSHA3SpongeSqueeze(&ctx, tail1, sizeof(tail1));
        SSFSHA3SpongeSqueeze(&copy, tail2, sizeof(tail2));
        SSF_ASSERT(memcmp(tail1, &_nistSHAKE128Msg0Long[100], sizeof(tail1)) == 0);
        SSF_ASSERT(memcmp(tail2, &_nistSHAKE128Msg0Long[100], sizeof(tail2)) == 0);
        SSFSHA3SpongeDeInit(&ctx);
        SSFSHA3SpongeDeInit(&copy);
    }

    /* ---- T15: End and DeInit wipe the whole context; one-shot leaves no context residue ---- */
    {
        SSFSHA3Context_t ctx;
        SSFSHA3Context_t zero;
        uint8_t out[SSF_SHA3_512_BYTE_SIZE];

        memset(&zero, 0, sizeof(zero));
        _scrubCalls = 0;
        _scrubDirty = 0;
        _scrubCtxCalls = 0;
        _ssfsha3ScrubTestHook = _UTScrubCheck;

        SSFSHA3_384Begin(&ctx);
        SSFSHA3_384Update(&ctx, _cavsSHA3BoundaryMsg, 300);
        SSFSHA3_384End(&ctx, out, sizeof(out));
        SSF_ASSERT(memcmp(&ctx, &zero, sizeof(ctx)) == 0);
        SSF_ASSERT(_scrubCtxCalls == 1u);

        SSFSHA3SpongeBegin(&ctx, SSF_SHAKE256_RATE_BYTE_SIZE, 0x1Fu);
        SSFSHA3SpongeAbsorb(&ctx, _cavsSHA3BoundaryMsg, 10);
        SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out));
        SSFSHA3SpongeDeInit(&ctx);
        SSF_ASSERT(memcmp(&ctx, &zero, sizeof(ctx)) == 0);
        SSF_ASSERT(_scrubCtxCalls == 2u);

        SSFSHA3_512(_cavsSHA3BoundaryMsg, 10, out, sizeof(out));
        SSF_ASSERT(_scrubCtxCalls == 3u);

        _ssfsha3ScrubTestHook = NULL;
        SSF_ASSERT(_scrubDirty == 0u);
    }

#if SSF_SHA3_OSSL_VERIFY == 1
    /* ---- T16: every length 0 .. 3 * rate + 9 against OpenSSL, one-shot and in chunks ---- */
    {
        SSFPRNGContext_t prng;
        uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];
        uint8_t msg[(3u * SSF_SHA3_224_RATE_BYTE_SIZE) + 10u];
        uint8_t ossl[SSF_SHA3_512_BYTE_SIZE];
        uint8_t out[SSF_SHA3_512_BYTE_SIZE];
        size_t len;
        size_t v;

        memset(&prng, 0, sizeof(prng));
        memset(entropy, 0xA7, sizeof(entropy));
        SSFPRNGInitContext(&prng, entropy, sizeof(entropy));
        for (v = 0; v < 4u; v++)
        {
            for (len = 0; len <= ((3u * _utRates[v]) + 9u); len++)
            {
                _UTRandom(&prng, msg, sizeof(msg));
                _UTOSSLSHA3(_utBits[v], msg, len, ossl);
                SSFSHA3(msg, len, out, sizeof(out), _utBits[v]);
                SSF_ASSERT(memcmp(out, ossl, _utBits[v] / 8u) == 0);
                _UTHashChunked(msg, len, out, sizeof(out), _utBits[v], &prng);
                SSF_ASSERT(memcmp(out, ossl, _utBits[v] / 8u) == 0);
            }
        }
        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_SHA3_OSSL_VERIFY */

    /* ---- T17, T19: NIST CAVP SHAKE files and the SHAKE boundary table ---- */
    {
        SSFPRNGContext_t prng;
        uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];

        memset(&prng, 0, sizeof(prng));
        memset(entropy, 0x6E, sizeof(entropy));
        SSFPRNGInitContext(&prng, entropy, sizeof(entropy));
#if SSF_SHA3_UT_CAVS_SHORTMSG == 1
        _UTCheckShake(_cavsSHAKE128Short, SSF_CAVS_SHAKE128_SHORT_N, 128, NULL);
        _UTCheckShake(_cavsSHAKE256Short, SSF_CAVS_SHAKE256_SHORT_N, 256, NULL);
#endif
#if SSF_SHA3_UT_CAVS_LONGMSG == 1
        _UTCheckShake(_cavsSHAKE128Long, SSF_CAVS_SHAKE128_LONG_N, 128, &prng);
        _UTCheckShake(_cavsSHAKE256Long, SSF_CAVS_SHAKE256_LONG_N, 256, &prng);
#endif
#if SSF_SHA3_UT_CAVS_VARIABLEOUT == 1
        _UTCheckShake(_cavsSHAKE128VarOut, SSF_CAVS_SHAKE128_VAROUT_N, 128, &prng);
        _UTCheckShake(_cavsSHAKE256VarOut, SSF_CAVS_SHAKE256_VAROUT_N, 256, &prng);
#endif
        _UTCheckShake(_cavsSHAKE128Boundary, SSF_CAVS_SHAKE128_BOUNDARY_N, 128, &prng);
        _UTCheckShake(_cavsSHAKE256Boundary, SSF_CAVS_SHAKE256_BOUNDARY_N, 256, &prng);
        SSFPRNGDeInitContext(&prng);
    }

#if SSF_SHA3_UT_CAVS_MONTE == 1
    /* ---- T18: NIST CAVP SHAKE Monte Carlo (SHA3VS 6.3.3) ---- */
    _UTShakeMonte(&_cavsSHAKE128Monte, 128);
    _UTShakeMonte(&_cavsSHAKE256Monte, 256);
#endif

    /* ---- T20: every two-squeeze split, byte-at-a-time, and the prefix property ---- */
    {
        static const uint16_t bitsList[2] = { 128u, 256u };
        static const size_t rates[2] = { SSF_SHAKE128_RATE_BYTE_SIZE,
                                         SSF_SHAKE256_RATE_BYTE_SIZE };
        SSFSHA3Context_t ctx;
        uint8_t ref[SSF_SHA3_UT_SHAKE_MAX_OUT];
        uint8_t out[SSF_SHA3_UT_SHAKE_MAX_OUT];
        const uint8_t *msg = _cavsSHA3BoundaryMsg;
        size_t total;
        size_t first;
        size_t v;
        size_t i;

        for (v = 0; v < 2u; v++)
        {
            total = (3u * rates[v]) + 5u;
            SSFSHA3Shake(msg, 33, ref, total, bitsList[v]);
            for (first = 0; first <= total; first++)
            {
                memset(out, 0, sizeof(out));
                _UTShakeBegin(&ctx, bitsList[v]);
                SSFSHAKEAbsorb(&ctx, msg, 33);
                SSFSHAKESqueeze(&ctx, out, first);
                SSFSHAKESqueeze(&ctx, &out[first], total - first);
                SSFSHAKEDeInit(&ctx);
                SSF_ASSERT(memcmp(out, ref, total) == 0);
            }
            memset(out, 0, sizeof(out));
            _UTShakeBegin(&ctx, bitsList[v]);
            SSFSHAKEAbsorb(&ctx, msg, 33);
            for (i = 0; i < total; i++) SSFSHAKESqueeze(&ctx, &out[i], 1);
            SSFSHAKEDeInit(&ctx);
            SSF_ASSERT(memcmp(out, ref, total) == 0);
            for (i = 1; i <= ((2u * rates[v]) + 1u); i++)
            {
                memset(out, 0, sizeof(out));
                SSFSHA3Shake(msg, 33, out, i, bitsList[v]);
                SSF_ASSERT(memcmp(out, ref, i) == 0);
                SSF_ASSERT(out[i] == 0u);
            }
        }
    }

    /* ---- T21: one-shot equals the macro sequence; unaligned buffers agree ---- */
    {
        SSFSHA3Context_t ctx;
        uint64_t inBuf[32];
        uint64_t outBuf[40];
        uint8_t ref[300];
        uint8_t out[300];
        uint8_t *uin;
        uint8_t *uout;
        size_t off;

        SSFSHAKE128(_cavsSHA3BoundaryMsg, 200, ref, sizeof(ref));
        SSFSHAKE128Begin(&ctx);
        SSFSHAKEAbsorb(&ctx, _cavsSHA3BoundaryMsg, 200);
        SSFSHAKESqueeze(&ctx, out, sizeof(out));
        SSFSHAKEDeInit(&ctx);
        SSF_ASSERT(memcmp(out, ref, sizeof(ref)) == 0);
        SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE);
        SSFSHA3SpongeAbsorb(&ctx, _cavsSHA3BoundaryMsg, 200);
        SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out));
        SSFSHA3SpongeDeInit(&ctx);
        SSF_ASSERT(memcmp(out, ref, sizeof(ref)) == 0);
        for (off = 1; off < 8u; off++)
        {
            uin = &((uint8_t *)inBuf)[off];
            uout = &((uint8_t *)outBuf)[off];
            memcpy(uin, _cavsSHA3BoundaryMsg, 200);
            SSFSHAKE128(uin, 200, uout, sizeof(ref));
            SSF_ASSERT(memcmp(uout, ref, sizeof(ref)) == 0);
        }

        SSFSHAKE256(_cavsSHA3BoundaryMsg, 200, ref, sizeof(ref));
        SSFSHAKE256Begin(&ctx);
        SSFSHAKEAbsorb(&ctx, _cavsSHA3BoundaryMsg, 200);
        SSFSHAKESqueeze(&ctx, out, sizeof(out));
        SSFSHAKEDeInit(&ctx);
        SSF_ASSERT(memcmp(out, ref, sizeof(ref)) == 0);
        for (off = 1; off < 8u; off++)
        {
            uin = &((uint8_t *)inBuf)[off];
            uout = &((uint8_t *)outBuf)[off];
            memcpy(uin, _cavsSHA3BoundaryMsg, 200);
            SSFSHAKE256(uin, 200, uout, sizeof(ref));
            SSF_ASSERT(memcmp(uout, ref, sizeof(ref)) == 0);
        }
    }

    /* ---- T22: SHAKE contexts copied mid-absorb and mid-squeeze continue independently ---- */
    {
        SSFSHA3Context_t ctx;
        SSFSHA3Context_t copy;
        uint8_t ref[400];
        uint8_t out[400];
        const uint8_t *msg = _cavsSHA3BoundaryMsg;

        SSFSHAKE256Begin(&ctx);
        SSFSHAKEAbsorb(&ctx, msg, 100);
        copy = ctx;
        SSFSHAKEAbsorb(&ctx, &msg[100], 50);
        SSFSHAKESqueeze(&ctx, out, 150);
        SSFSHAKE256(msg, 150, ref, 150);
        SSF_ASSERT(memcmp(out, ref, 150) == 0);
        SSFSHAKEAbsorb(&copy, &msg[100], 7);
        SSFSHAKESqueeze(&copy, out, 150);
        SSFSHAKE256(msg, 107, ref, 150);
        SSF_ASSERT(memcmp(out, ref, 150) == 0);
        SSFSHAKEDeInit(&copy);

        SSFSHAKE256(msg, 150, ref, sizeof(ref));
        copy = ctx;
        SSFSHAKESqueeze(&ctx, out, 250);
        SSFSHAKESqueeze(&copy, &out[250], 250 - 150);
        SSF_ASSERT(memcmp(out, &ref[150], 250) == 0);
        SSF_ASSERT(memcmp(&out[250], &ref[150], 100) == 0);
        SSFSHAKEDeInit(&ctx);
        SSFSHAKEDeInit(&copy);
    }

    /* ---- T24: SHAKE DeInit and the one-shot wipe their contexts ---- */
    {
        SSFSHA3Context_t ctx;
        SSFSHA3Context_t zero;
        uint8_t out[200];

        memset(&zero, 0, sizeof(zero));
        _scrubCalls = 0;
        _scrubDirty = 0;
        _scrubCtxCalls = 0;
        _ssfsha3ScrubTestHook = _UTScrubCheck;

        SSFSHAKE128Begin(&ctx);
        SSFSHAKEAbsorb(&ctx, _cavsSHA3BoundaryMsg, 300);
        SSFSHAKESqueeze(&ctx, out, sizeof(out));
        SSFSHAKEDeInit(&ctx);
        SSF_ASSERT(memcmp(&ctx, &zero, sizeof(ctx)) == 0);
        SSF_ASSERT(_scrubCtxCalls == 1u);

        SSFSHAKE256(_cavsSHA3BoundaryMsg, 10, out, sizeof(out));
        SSF_ASSERT(_scrubCtxCalls == 2u);

        _ssfsha3ScrubTestHook = NULL;
        SSF_ASSERT(_scrubDirty == 0u);
    }

    /* ---- T28: three-piece absorb and squeeze splits at small and large rates equal a ---- */
    /* ---- byte-at-a-time reference sponge                                             ---- */
    {
        static const uint8_t rates[6] = { 8u, 16u, 72u, 136u, 168u, 192u };
        static const uint8_t domains[6] = { 0x01u, 0x7Fu, 0x06u, 0x1Fu, 0x1Fu, 0x04u };
        static uint8_t msg[3u * 192u];
        static uint8_t ref[sizeof(msg)];
        static uint8_t out[sizeof(msg) + 1u];
        SSFSHA3Context_t ctx;
        uint32_t r;
        uint32_t k;
        size_t len;
        size_t p;
        size_t n;
        size_t i;

        for (i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)((i * 167u) + 13u);
        for (r = 0; r < sizeof(rates); r++)
        {
            /* Total length: ending inside a lane, then ending on a block boundary */
            for (k = 0; k < 2u; k++)
            {
                len = (k == 0u) ? ((2u * (size_t)rates[r]) + 19u) : (3u * (size_t)rates[r]);
                _UTRefSponge(rates[r], domains[r], msg, len, ref, len);

                /* First piece p bytes: through one block, a lane and one byte into the next */
                for (p = 0; p <= ((size_t)rates[r] + 9u); p++)
                {
                    /* Second piece n bytes: short ones, then those around one block */
                    for (n = 0; n <= ((size_t)rates[r] + 9u); n++)
                    {
                        if ((n > 24u) && ((n + 9u) < rates[r])) continue;
                        if ((p + n) > len) continue;
                        SSFSHA3SpongeBegin(&ctx, rates[r], domains[r]);
                        SSFSHA3SpongeAbsorb(&ctx, msg, p);
                        SSFSHA3SpongeAbsorb(&ctx, &msg[p], n);
                        SSFSHA3SpongeAbsorb(&ctx, &msg[p + n], len - p - n);
                        memset(out, 0xA5, sizeof(out));
                        SSFSHA3SpongeSqueeze(&ctx, out, p);
                        SSFSHA3SpongeSqueeze(&ctx, &out[p], n);
                        SSFSHA3SpongeSqueeze(&ctx, &out[p + n], len - p - n);
                        SSFSHA3SpongeDeInit(&ctx);
                        SSF_ASSERT(memcmp(out, ref, len) == 0);
                        SSF_ASSERT(out[len] == 0xA5u);
                    }
                }
            }
        }
    }

#if SSF_SHA3_OSSL_VERIFY == 1
    /* ---- T25: SHAKE against OpenSSL: lengths across blocks, and squeezing in pieces ---- */
    {
        static const uint16_t bitsList[2] = { 128u, 256u };
        static const size_t rates[2] = { SSF_SHAKE128_RATE_BYTE_SIZE,
                                         SSF_SHAKE256_RATE_BYTE_SIZE };
        SSFPRNGContext_t prng;
        uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];
        uint8_t msg[(3u * SSF_SHAKE128_RATE_BYTE_SIZE) + 10u];
        uint8_t ossl[(2u * SSF_SHAKE128_RATE_BYTE_SIZE) + 3u];
        uint8_t out[(2u * SSF_SHAKE128_RATE_BYTE_SIZE) + 3u];
        size_t outLens[6];
        size_t len;
        size_t k;
        size_t v;
        size_t at;
        size_t n;
        EVP_MD_CTX *octx;

        memset(&prng, 0, sizeof(prng));
        memset(entropy, 0xB3, sizeof(entropy));
        SSFPRNGInitContext(&prng, entropy, sizeof(entropy));
        for (v = 0; v < 2u; v++)
        {
            outLens[0] = 1u;
            outLens[1] = bitsList[v] / 8u;
            outLens[2] = rates[v] - 1u;
            outLens[3] = rates[v];
            outLens[4] = rates[v] + 1u;
            outLens[5] = (2u * rates[v]) + 3u;
            for (len = 0; len <= ((3u * rates[v]) + 9u); len++)
            {
                _UTRandom(&prng, msg, sizeof(msg));
                for (k = 0; k < 6u; k++)
                {
                    _UTOSSLShake(bitsList[v], msg, len, ossl, outLens[k]);
                    SSFSHA3Shake(msg, len, out, outLens[k], bitsList[v]);
                    SSF_ASSERT(memcmp(out, ossl, outLens[k]) == 0);
                }
                _UTShakeChunked(msg, len, out, outLens[5], bitsList[v], &prng);
                SSF_ASSERT(memcmp(out, ossl, outLens[5]) == 0);

                /* OpenSSL squeezing in random pieces against the one-shot */
                octx = EVP_MD_CTX_new();
                SSF_ASSERT(octx != NULL);
                SSF_ASSERT(EVP_DigestInit_ex(octx, (bitsList[v] == 128u) ? EVP_shake128() :
                                             EVP_shake256(), NULL) == 1);
                SSF_ASSERT(EVP_DigestUpdate(octx, msg, len) == 1);
                at = 0;
                while (at < outLens[5])
                {
                    n = _UTChunk(&prng);
                    if (n > (outLens[5] - at)) n = outLens[5] - at;
                    SSF_ASSERT(EVP_DigestSqueeze(octx, &ossl[at], n) == 1);
                    at += n;
                }
                EVP_MD_CTX_free(octx);
                SSF_ASSERT(memcmp(out, ossl, outLens[5]) == 0);
            }
        }
        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_SHA3_OSSL_VERIFY */
}

#else /* SSF_SHA3_CONFIG_ENABLE */
void SSFSHA3UnitTest(void)
{
}
#endif /* SSF_SHA3_CONFIG_ENABLE */
#endif /* SSF_CONFIG_SHA3_UNIT_TEST */
