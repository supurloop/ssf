/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaessiv_ut.c                                                                                */
/* Provides unit tests for the ssfaessiv AES-SIV module.                                         */
/*                                                                                               */
/* Vectors: RFC 5297 Appendix A.1, A.2; 384/512-bit keys from a black-box oracle (A11).          */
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
#include "ssfassert.h"
#include "ssfaessiv.h"
#include "ssfcrypt.h"

/* Cross-validate against OpenSSL when libcrypto is linked, else the fixed vectors cover it. */
#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_AESSIV_UNIT_TEST == 1)
#define SSF_AESSIV_OSSL_VERIFY 1
#else
#define SSF_AESSIV_OSSL_VERIFY 0
#endif

#if SSF_AESSIV_OSSL_VERIFY == 1
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

#if SSF_CONFIG_AESSIV_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Vectors.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    size_t keyLen;
    size_t ptLen;
    size_t adCount;
    const uint8_t *vc;   /* Expected V || C. */
} _SIVFixed_t;

/* RFC 5297 A.1: deterministic, 1 AD component, 14-byte plaintext (pad path). */
static const uint8_t _a1Key[32] = {
    0xffu, 0xfeu, 0xfdu, 0xfcu, 0xfbu, 0xfau, 0xf9u, 0xf8u,
    0xf7u, 0xf6u, 0xf5u, 0xf4u, 0xf3u, 0xf2u, 0xf1u, 0xf0u,
    0xf0u, 0xf1u, 0xf2u, 0xf3u, 0xf4u, 0xf5u, 0xf6u, 0xf7u,
    0xf8u, 0xf9u, 0xfau, 0xfbu, 0xfcu, 0xfdu, 0xfeu, 0xffu
};

static const uint8_t _a1Ad[24] = {
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
    0x18u, 0x19u, 0x1au, 0x1bu, 0x1cu, 0x1du, 0x1eu, 0x1fu,
    0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u
};

static const uint8_t _a1Pt[14] = {
    0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u,
    0x99u, 0xaau, 0xbbu, 0xccu, 0xddu, 0xeeu
};

static const uint8_t _a1V[16] = {
    0x85u, 0x63u, 0x2du, 0x07u, 0xc6u, 0xe8u, 0xf3u, 0x7fu,
    0x95u, 0x0au, 0xcdu, 0x32u, 0x0au, 0x2eu, 0xccu, 0x93u
};

static const uint8_t _a1Ctr[16] = {
    0x85u, 0x63u, 0x2du, 0x07u, 0xc6u, 0xe8u, 0xf3u, 0x7fu,
    0x15u, 0x0au, 0xcdu, 0x32u, 0x0au, 0x2eu, 0xccu, 0x93u
};

static const uint8_t _a1Ct[14] = {
    0x40u, 0xc0u, 0x2bu, 0x96u, 0x90u, 0xc4u, 0xdcu, 0x04u,
    0xdau, 0xefu, 0x7fu, 0x6au, 0xfeu, 0x5cu
};

/* RFC 5297 A.2: nonce-based, AD1, AD2, nonce as the third component, 47-byte plaintext. */
static const uint8_t _a2Key[32] = {
    0x7fu, 0x7eu, 0x7du, 0x7cu, 0x7bu, 0x7au, 0x79u, 0x78u,
    0x77u, 0x76u, 0x75u, 0x74u, 0x73u, 0x72u, 0x71u, 0x70u,
    0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
    0x48u, 0x49u, 0x4au, 0x4bu, 0x4cu, 0x4du, 0x4eu, 0x4fu
};

static const uint8_t _a2Ad1[40] = {
    0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u,
    0x88u, 0x99u, 0xaau, 0xbbu, 0xccu, 0xddu, 0xeeu, 0xffu,
    0xdeu, 0xadu, 0xdau, 0xdau, 0xdeu, 0xadu, 0xdau, 0xdau,
    0xffu, 0xeeu, 0xddu, 0xccu, 0xbbu, 0xaau, 0x99u, 0x88u,
    0x77u, 0x66u, 0x55u, 0x44u, 0x33u, 0x22u, 0x11u, 0x00u
};

static const uint8_t _a2Ad2[10] = {
    0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u,
    0x90u, 0xa0u
};

static const uint8_t _a2Nonce[16] = {
    0x09u, 0xf9u, 0x11u, 0x02u, 0x9du, 0x74u, 0xe3u, 0x5bu,
    0xd8u, 0x41u, 0x56u, 0xc5u, 0x63u, 0x56u, 0x88u, 0xc0u
};

static const uint8_t _a2Pt[47] = {
    0x74u, 0x68u, 0x69u, 0x73u, 0x20u, 0x69u, 0x73u, 0x20u,
    0x73u, 0x6fu, 0x6du, 0x65u, 0x20u, 0x70u, 0x6cu, 0x61u,
    0x69u, 0x6eu, 0x74u, 0x65u, 0x78u, 0x74u, 0x20u, 0x74u,
    0x6fu, 0x20u, 0x65u, 0x6eu, 0x63u, 0x72u, 0x79u, 0x70u,
    0x74u, 0x20u, 0x75u, 0x73u, 0x69u, 0x6eu, 0x67u, 0x20u,
    0x53u, 0x49u, 0x56u, 0x2du, 0x41u, 0x45u, 0x53u
};

static const uint8_t _a2V[16] = {
    0x7bu, 0xdbu, 0x6eu, 0x3bu, 0x43u, 0x26u, 0x67u, 0xebu,
    0x06u, 0xf4u, 0xd1u, 0x4bu, 0xffu, 0x2fu, 0xbdu, 0x0fu
};

static const uint8_t _a2Ctr[16] = {
    0x7bu, 0xdbu, 0x6eu, 0x3bu, 0x43u, 0x26u, 0x67u, 0xebu,
    0x06u, 0xf4u, 0xd1u, 0x4bu, 0x7fu, 0x2fu, 0xbdu, 0x0fu
};

static const uint8_t _a2Ct[47] = {
    0xcbu, 0x90u, 0x0fu, 0x2fu, 0xddu, 0xbeu, 0x40u, 0x43u,
    0x26u, 0x60u, 0x19u, 0x65u, 0xc8u, 0x89u, 0xbfu, 0x17u,
    0xdbu, 0xa7u, 0x7cu, 0xebu, 0x09u, 0x4fu, 0xa6u, 0x63u,
    0xb7u, 0xa3u, 0xf7u, 0x48u, 0xbau, 0x8au, 0xf8u, 0x29u,
    0xeau, 0x64u, 0xadu, 0x54u, 0x4au, 0x27u, 0x2eu, 0x9cu,
    0x48u, 0x5bu, 0x62u, 0xa3u, 0xfdu, 0x5cu, 0x0du
};

/* A11: 384- and 512-bit keys. Inputs come from _FillKey / _FillPt / _FillAd; expected V || C   */
/* generated with Python cryptography AESSIV, used only as a black-box oracle.                  */
static const uint8_t _x0[16] = {
    0xd5u, 0x84u, 0x0fu, 0x74u, 0x3du, 0x1cu, 0xfdu, 0x27u,
    0x95u, 0x66u, 0xf5u, 0xe1u, 0xdcu, 0xf4u, 0x72u, 0xabu
};

static const uint8_t _x1[31] = {
    0xfbu, 0xc3u, 0xa5u, 0xafu, 0x06u, 0xa8u, 0x45u, 0xdbu,
    0x36u, 0x42u, 0xe0u, 0xc7u, 0xfcu, 0xd4u, 0x89u, 0xd2u,
    0x7fu, 0xb3u, 0x9eu, 0x39u, 0x41u, 0x75u, 0x84u, 0xeau,
    0x5cu, 0x91u, 0x98u, 0x2au, 0xc1u, 0x6du, 0x50u
};

static const uint8_t _x2[32] = {
    0xd9u, 0x84u, 0x5eu, 0xf3u, 0xb9u, 0x8au, 0xb5u, 0x37u,
    0x37u, 0x7cu, 0x2eu, 0xecu, 0x1fu, 0x7eu, 0xfau, 0x2eu,
    0x73u, 0x5au, 0xecu, 0x23u, 0x7fu, 0x83u, 0x0eu, 0x57u,
    0x47u, 0xa5u, 0x7eu, 0xd7u, 0x85u, 0xceu, 0x4du, 0x3eu
};

static const uint8_t _x3[63] = {
    0x01u, 0x2bu, 0xb4u, 0x42u, 0xb4u, 0x38u, 0x35u, 0x53u,
    0x75u, 0x09u, 0x46u, 0xd7u, 0x36u, 0xf8u, 0xf0u, 0x2du,
    0x31u, 0xe1u, 0xe7u, 0xebu, 0x22u, 0x1cu, 0xf9u, 0xfcu,
    0xa7u, 0x9eu, 0x48u, 0x9eu, 0x5au, 0x51u, 0x77u, 0x8du,
    0xf5u, 0xbbu, 0x57u, 0x74u, 0x79u, 0x9cu, 0x6au, 0x5fu,
    0xacu, 0x4bu, 0x3du, 0xcbu, 0x7cu, 0x9bu, 0xa1u, 0xa1u,
    0x35u, 0xabu, 0xd2u, 0x35u, 0x79u, 0xcau, 0x21u, 0xfdu,
    0xecu, 0x55u, 0x32u, 0xdcu, 0xb1u, 0x35u, 0x36u
};

static const uint8_t _x4[116] = {
    0x05u, 0x46u, 0x49u, 0xfau, 0x5bu, 0x52u, 0x58u, 0xa2u,
    0x2cu, 0x06u, 0xd7u, 0x70u, 0x8bu, 0x13u, 0x87u, 0x9eu,
    0x46u, 0x2du, 0xc9u, 0x0du, 0xeeu, 0x6bu, 0xeeu, 0xaau,
    0xd3u, 0x99u, 0x48u, 0x2bu, 0x16u, 0xabu, 0x0eu, 0x6eu,
    0x0du, 0x90u, 0x3bu, 0xebu, 0x20u, 0xf0u, 0xbau, 0xf7u,
    0x6cu, 0xe3u, 0xf8u, 0x8cu, 0xdcu, 0x48u, 0xf1u, 0xd0u,
    0xd2u, 0xf6u, 0xd8u, 0x5fu, 0x8cu, 0xbau, 0xbau, 0x5au,
    0x01u, 0xb2u, 0x2bu, 0x64u, 0xc5u, 0x61u, 0x73u, 0x9cu,
    0xfcu, 0xb4u, 0x30u, 0xecu, 0x4fu, 0xfcu, 0xa4u, 0xa4u,
    0x40u, 0x01u, 0xc2u, 0x1cu, 0x75u, 0xcau, 0x88u, 0xeau,
    0x47u, 0x14u, 0xedu, 0xa1u, 0xc9u, 0x21u, 0xafu, 0x36u,
    0x05u, 0xefu, 0xa7u, 0x92u, 0x68u, 0xbeu, 0x71u, 0x34u,
    0x35u, 0x0bu, 0x46u, 0xf1u, 0xd0u, 0xaeu, 0x33u, 0xfcu,
    0x48u, 0x56u, 0xadu, 0x33u, 0x7cu, 0x2cu, 0xc8u, 0x85u,
    0x5cu, 0x68u, 0xd3u, 0x40u
};

static const uint8_t _x5[16] = {
    0xe7u, 0x1eu, 0x35u, 0x2bu, 0xd5u, 0xe0u, 0x18u, 0xc6u,
    0x79u, 0x07u, 0x15u, 0xc0u, 0xe3u, 0xf2u, 0x46u, 0x83u
};

static const uint8_t _x6[31] = {
    0x3bu, 0x0au, 0xa4u, 0xe4u, 0xf5u, 0x6au, 0x89u, 0x95u,
    0xc2u, 0xb4u, 0x9cu, 0xb3u, 0xe3u, 0x20u, 0x70u, 0x3au,
    0xa8u, 0x7fu, 0x30u, 0xffu, 0x37u, 0x22u, 0x79u, 0xb8u,
    0xedu, 0x5du, 0x0cu, 0x12u, 0xeau, 0xcfu, 0xbbu
};

static const uint8_t _x7[32] = {
    0x10u, 0x09u, 0xb0u, 0xb0u, 0x7au, 0x74u, 0x6eu, 0x7du,
    0x58u, 0x8cu, 0x04u, 0x4bu, 0x1cu, 0x97u, 0x1eu, 0x95u,
    0x2fu, 0xa0u, 0x01u, 0x3au, 0x19u, 0xd9u, 0x84u, 0x49u,
    0x47u, 0xa2u, 0x23u, 0x31u, 0x9du, 0x7eu, 0x47u, 0xcdu
};

static const uint8_t _x8[63] = {
    0x7au, 0x6du, 0x34u, 0xb6u, 0x3du, 0x58u, 0x80u, 0xfau,
    0xfau, 0x47u, 0x13u, 0x9du, 0xf1u, 0x24u, 0xb1u, 0xd8u,
    0xb6u, 0x01u, 0x17u, 0x47u, 0x32u, 0x2du, 0xbeu, 0xfcu,
    0x9eu, 0xceu, 0x4au, 0x4cu, 0xeeu, 0xbfu, 0x9bu, 0x08u,
    0x34u, 0xa4u, 0xa8u, 0x12u, 0x23u, 0x36u, 0x18u, 0x32u,
    0x43u, 0x9bu, 0x22u, 0x0eu, 0xf7u, 0xf9u, 0x66u, 0xaeu,
    0x11u, 0xa0u, 0x24u, 0x44u, 0x43u, 0xc3u, 0x50u, 0x79u,
    0xfau, 0x6cu, 0x2bu, 0x67u, 0x69u, 0xf2u, 0xacu
};

static const uint8_t _x9[116] = {
    0x06u, 0xfau, 0x60u, 0x3du, 0xffu, 0x5eu, 0x24u, 0x13u,
    0xfcu, 0x13u, 0x58u, 0x51u, 0x58u, 0xd7u, 0xe7u, 0xe5u,
    0x2du, 0x40u, 0xb1u, 0x0au, 0x39u, 0x7au, 0x78u, 0x91u,
    0x8eu, 0x7du, 0xb5u, 0x2cu, 0x3bu, 0x2au, 0x15u, 0xdfu,
    0xd6u, 0x1cu, 0x73u, 0xddu, 0x5du, 0x14u, 0xe1u, 0xabu,
    0x2cu, 0x4du, 0x23u, 0x14u, 0x0du, 0xdbu, 0x02u, 0xf3u,
    0x45u, 0x39u, 0x5eu, 0xa6u, 0x95u, 0xbcu, 0xf8u, 0xefu,
    0xc8u, 0x88u, 0x5fu, 0x97u, 0x9cu, 0x21u, 0xd1u, 0xddu,
    0x61u, 0xa4u, 0x5au, 0x55u, 0x68u, 0xdbu, 0x15u, 0x79u,
    0xd8u, 0x97u, 0x84u, 0xbfu, 0x58u, 0x71u, 0x0fu, 0x36u,
    0xbeu, 0x8cu, 0xdfu, 0x80u, 0xcbu, 0x17u, 0x3bu, 0xffu,
    0xd2u, 0x33u, 0xe3u, 0x8du, 0x57u, 0x51u, 0x22u, 0x5au,
    0x76u, 0x29u, 0xe0u, 0xafu, 0x07u, 0x85u, 0x15u, 0x0eu,
    0x1bu, 0x18u, 0x14u, 0x17u, 0x58u, 0x14u, 0x90u, 0x0bu,
    0x01u, 0x98u, 0x61u, 0xaeu
};

static const _SIVFixed_t _fixed[] = {
    { 48u, 0u, 0u, _x0 },
    { 48u, 15u, 1u, _x1 },
    { 48u, 16u, 3u, _x2 },
    { 48u, 47u, 1u, _x3 },
    { 48u, 100u, 3u, _x4 },
    { 64u, 0u, 0u, _x5 },
    { 64u, 15u, 1u, _x6 },
    { 64u, 16u, 3u, _x7 },
    { 64u, 47u, 1u, _x8 },
    { 64u, 100u, 3u, _x9 }
};

/* AD component lengths used with formula-generated inputs, by component count. */
static const size_t _adLens1[1] = { 20u };
static const size_t _adLens3[3] = { 5u, 16u, 33u };

/* --------------------------------------------------------------------------------------------- */
/* Helpers.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _FillKey(uint8_t *k, size_t n, size_t ks)
{
    size_t i;
    for (i = 0; i < n; i++) k[i] = (uint8_t)((i * 7u) + ks);
}

static void _FillPt(uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) p[i] = (uint8_t)((i * 13u) + 1u);
}

/* Fills adBuf with adCount (0, 1 or 3) formula components and points ad[] at them. */
static void _FillAd(SSFAESSIVAD_t *ad, uint8_t *adBuf, size_t adCount)
{
    const size_t *lens = (adCount == 1u) ? _adLens1 : _adLens3;
    size_t off = 0;
    size_t j;
    size_t i;

    for (j = 0; j < adCount; j++)
    {
        for (i = 0; i < lens[j]; i++) adBuf[off + i] = (uint8_t)((i * 5u) + 0x40u + j);
        ad[j].data = &adBuf[off];
        ad[j].dataLen = lens[j];
        off += lens[j];
    }
}

static bool _IsZero(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    size_t i;
    for (i = 0; i < n; i++) { if (b[i] != 0u) return false; }
    return true;
}

static uint32_t _scrubCalls;
static uint32_t _scrubDirty;

static void _ScrubCheck(const void *buf, size_t len)
{
    _scrubCalls++;
    if (!_IsZero(buf, len)) _scrubDirty++;
}

/* RFC A.1 / A.2 as one table so tests can loop over both. */
typedef struct
{
    const uint8_t *key;
    const SSFAESSIVAD_t *ad;
    size_t adCount;
    const uint8_t *pt;
    size_t ptLen;
    const uint8_t *v;
    const uint8_t *ctr;
    const uint8_t *ct;
} _SIVRFC_t;

static const SSFAESSIVAD_t _a1AdList[1] = { { _a1Ad, sizeof(_a1Ad) } };
static const SSFAESSIVAD_t _a2AdList[3] = {
    { _a2Ad1, sizeof(_a2Ad1) }, { _a2Ad2, sizeof(_a2Ad2) }, { _a2Nonce, sizeof(_a2Nonce) }
};
static const _SIVRFC_t _rfc[2] = {
    { _a1Key, _a1AdList, 1u, _a1Pt, sizeof(_a1Pt), _a1V, _a1Ctr, _a1Ct },
    { _a2Key, _a2AdList, 3u, _a2Pt, sizeof(_a2Pt), _a2V, _a2Ctr, _a2Ct }
};

/* Decrypt must fail with pt[0 .. ctLen) zeroized, both separate and in place. */
static void _ExpectReject(const uint8_t *key, const SSFAESSIVAD_t *ad, size_t adCount,
                          const uint8_t *ct, size_t ctLen, const uint8_t *v)
{
    uint8_t pt[128];
    uint8_t io[128];

    SSF_ASSERT(ctLen <= sizeof(pt));
    memset(pt, 0xa5u, sizeof(pt));
    SSF_ASSERT(SSFAESSIVDecrypt(key, 32u, ad, adCount, ct, ctLen, v, pt, sizeof(pt)) == false);
    SSF_ASSERT(_IsZero(pt, ctLen));
    SSF_ASSERT((ctLen == sizeof(pt)) || (pt[ctLen] == 0xa5u));

    memcpy(io, ct, ctLen);
    SSF_ASSERT(SSFAESSIVDecrypt(key, 32u, ad, adCount, io, ctLen, v, io, sizeof(io)) == false);
    SSF_ASSERT(_IsZero(io, ctLen));
}

#if SSF_AESSIV_OSSL_VERIFY == 1
/* --------------------------------------------------------------------------------------------- */
/* OpenSSL cross-check (black-box oracle only).                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _OSSLSIVEncrypt(const uint8_t *key, size_t keyLen, const SSFAESSIVAD_t *ad,
                            size_t adCount, const uint8_t *pt, size_t ptLen, uint8_t v[16],
                            uint8_t *ct)
{
    const char *name = (keyLen == 32u) ? "AES-128-SIV" :
                       ((keyLen == 48u) ? "AES-192-SIV" : "AES-256-SIV");
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    uint8_t dummy[1];
    int outL = 0;
    size_t j;

    SSF_ASSERT(cipher != NULL);
    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT(EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL) == 1);
    for (j = 0; j < adCount; j++)
    {
        SSF_ASSERT(EVP_EncryptUpdate(ctx, NULL, &outL, ad[j].data, (int)ad[j].dataLen) == 1);
    }
    SSF_ASSERT(EVP_EncryptUpdate(ctx, (ptLen > 0u) ? ct : dummy, &outL,
                                 (ptLen > 0u) ? pt : dummy, (int)ptLen) == 1);
    SSF_ASSERT(EVP_EncryptFinal_ex(ctx, dummy, &outL) == 1);
    SSF_ASSERT(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, v) == 1);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
}

/* Random key sizes, AD counts and lengths: Encrypt, Tag and Decrypt agree with OpenSSL. */
static void _VerifyAESSIVAgainstOpenSSLRandom(void)
{
    static const size_t keyLens[3] = { 32u, 48u, 64u };
    uint8_t key[64];
    uint8_t adBuf[4][40];
    SSFAESSIVAD_t ad[4];
    uint8_t pt[300];
    uint8_t ct[300];
    uint8_t out[300];
    uint8_t vS[16];
    uint8_t vO[16];
    uint8_t ctO[300];
    uint8_t r[8];
    uint32_t iter;

    for (iter = 0; iter < 600u; iter++)
    {
        size_t keyLen = keyLens[iter % 3u];
        size_t adCount;
        size_t ptLen;
        size_t j;

        SSF_ASSERT(RAND_bytes(r, sizeof(r)) == 1);
        SSF_ASSERT(RAND_bytes(key, (int)keyLen) == 1);
        SSF_ASSERT(RAND_bytes(pt, sizeof(pt)) == 1);
        adCount = r[0] % 5u;
        ptLen = (size_t)((((uint32_t)r[1] << 8) | r[2]) % (sizeof(pt) + 1u));
        for (j = 0; j < adCount; j++)
        {
            SSF_ASSERT(RAND_bytes(adBuf[j], sizeof(adBuf[j])) == 1);
            ad[j].data = adBuf[j];
            ad[j].dataLen = 1u + (r[3 + j] % sizeof(adBuf[j]));
        }

        _OSSLSIVEncrypt(key, keyLen, ad, adCount, pt, ptLen, vO, ctO);
        SSFAESSIVEncrypt(key, keyLen, ad, adCount, pt, ptLen, vS, ct, sizeof(ct));
        SSF_ASSERT(memcmp(vS, vO, 16u) == 0);
        SSF_ASSERT(memcmp(ct, ctO, ptLen) == 0);
        SSFAESSIVTag(key, keyLen, ad, adCount, pt, ptLen, vS);
        SSF_ASSERT(memcmp(vS, vO, 16u) == 0);
        SSF_ASSERT(SSFAESSIVDecrypt(key, keyLen, ad, adCount, ctO, ptLen, vO, out, sizeof(out)));
        SSF_ASSERT(memcmp(out, pt, ptLen) == 0);
    }
}
#endif /* SSF_AESSIV_OSSL_VERIFY */

/* --------------------------------------------------------------------------------------------- */
/* Unit test entry.                                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFAESSIVUnitTest(void)
{
    static const size_t keyLens[3] = { 32u, 48u, 64u };
    size_t ri;

    /* T1: RFC 5297 A.1 and A.2: Tag, Encrypt, Decrypt, and the CTR start value Q. */
    for (ri = 0; ri < 2u; ri++)
    {
        const _SIVRFC_t *t = &_rfc[ri];
        SSFAESSIVCTRContext_t cctx = {0};
        uint8_t v[16];
        uint8_t ct[64];
        uint8_t pt[64];

        memset(v, 0, sizeof(v));
        SSFAESSIVTag(t->key, 32u, t->ad, t->adCount, t->pt, t->ptLen, v);
        SSF_ASSERT(memcmp(v, t->v, 16u) == 0);

        memset(v, 0, sizeof(v));
        memset(ct, 0xa5u, sizeof(ct));
        SSFAESSIVEncrypt(t->key, 32u, t->ad, t->adCount, t->pt, t->ptLen, v, ct, sizeof(ct));
        SSF_ASSERT(memcmp(v, t->v, 16u) == 0);
        SSF_ASSERT(memcmp(ct, t->ct, t->ptLen) == 0);
        SSF_ASSERT(ct[t->ptLen] == 0xa5u);

        memset(pt, 0xa5u, sizeof(pt));
        SSF_ASSERT(SSFAESSIVDecrypt(t->key, 32u, t->ad, t->adCount, t->ct, t->ptLen, t->v, pt,
                                    sizeof(pt)) == true);
        SSF_ASSERT(memcmp(pt, t->pt, t->ptLen) == 0);
        SSF_ASSERT(pt[t->ptLen] == 0xa5u);

        SSFAESSIVCTRBegin(&cctx, t->key, 32u, t->v);
        SSF_ASSERT(memcmp(cctx.ctr.counter, t->ctr, 16u) == 0);
        SSFAESSIVCTRDeInit(&cctx);
    }

    /* T2: in place, both directions. */
    for (ri = 0; ri < 2u; ri++)
    {
        const _SIVRFC_t *t = &_rfc[ri];
        uint8_t io[64];
        uint8_t v[16];

        memcpy(io, t->pt, t->ptLen);
        SSFAESSIVEncrypt(t->key, 32u, t->ad, t->adCount, io, t->ptLen, v, io, sizeof(io));
        SSF_ASSERT(memcmp(v, t->v, 16u) == 0);
        SSF_ASSERT(memcmp(io, t->ct, t->ptLen) == 0);
        SSF_ASSERT(SSFAESSIVDecrypt(t->key, 32u, t->ad, t->adCount, io, t->ptLen, v, io,
                                    sizeof(io)) == true);
        SSF_ASSERT(memcmp(io, t->pt, t->ptLen) == 0);
    }

    /* T3: tamper. Every single-bit flip of V, C and each AD component is rejected and zeroizes. */
    for (ri = 0; ri < 2u; ri++)
    {
        const _SIVRFC_t *t = &_rfc[ri];
        uint8_t v[16];
        uint8_t ct[64];
        uint8_t adBuf[3][64];
        SSFAESSIVAD_t ad[4];
        size_t bit;
        size_t j;

        memcpy(ct, t->ct, t->ptLen);
        for (bit = 0; bit < 128u; bit++)
        {
            memcpy(v, t->v, 16u);
            v[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
            _ExpectReject(t->key, t->ad, t->adCount, ct, t->ptLen, v);
        }
        for (bit = 0; bit < (t->ptLen * 8u); bit++)
        {
            memcpy(ct, t->ct, t->ptLen);
            ct[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
            _ExpectReject(t->key, t->ad, t->adCount, ct, t->ptLen, t->v);
        }
        for (j = 0; j < t->adCount; j++)
        {
            size_t k;

            for (k = 0; k < t->adCount; k++)
            {
                memcpy(adBuf[k], t->ad[k].data, t->ad[k].dataLen);
                ad[k].data = adBuf[k];
                ad[k].dataLen = t->ad[k].dataLen;
            }
            for (bit = 0; bit < (t->ad[j].dataLen * 8u); bit++)
            {
                adBuf[j][bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
                _ExpectReject(t->key, ad, t->adCount, t->ct, t->ptLen, t->v);
                adBuf[j][bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
            }
        }

        /* Last component dropped; an extra empty component appended. */
        _ExpectReject(t->key, t->ad, t->adCount - 1u, t->ct, t->ptLen, t->v);
        memcpy(ad, t->ad, t->adCount * sizeof(SSFAESSIVAD_t));
        ad[t->adCount].data = NULL;
        ad[t->adCount].dataLen = 0u;
        _ExpectReject(t->key, ad, t->adCount + 1u, t->ct, t->ptLen, t->v);
    }
    {
        /* A.2 with two components swapped. */
        SSFAESSIVAD_t ad[3] = { { _a2Ad2, sizeof(_a2Ad2) }, { _a2Ad1, sizeof(_a2Ad1) },
                                { _a2Nonce, sizeof(_a2Nonce) } };
        _ExpectReject(_a2Key, ad, 3u, _a2Ct, sizeof(_a2Ct), _a2V);
    }

    /* T4: lengths around the 16-byte xorend threshold, AD counts 0 / 1 / 3, all key sizes. */
    {
        static const size_t lens[] = { 0u, 1u, 15u, 16u, 17u, 31u, 32u, 33u, 47u, 64u, 100u };
        static const size_t adCounts[3] = { 0u, 1u, 3u };
        uint8_t key[64];
        uint8_t adBuf[64];
        SSFAESSIVAD_t ad[3];
        uint8_t pt[100];
        uint8_t ct[100];
        uint8_t out[100];
        uint8_t v[16];
        uint8_t v2[16];
        size_t ki;
        size_t li;
        size_t ai;

        _FillPt(pt, sizeof(pt));
        for (ki = 0; ki < 3u; ki++)
        {
            _FillKey(key, keyLens[ki], 3u);
            for (ai = 0; ai < 3u; ai++)
            {
                _FillAd(ad, adBuf, adCounts[ai]);
                for (li = 0; li < (sizeof(lens) / sizeof(lens[0])); li++)
                {
                    size_t n = lens[li];

                    SSFAESSIVEncrypt(key, keyLens[ki], ad, adCounts[ai], pt, n, v, ct,
                                     sizeof(ct));
                    SSFAESSIVTag(key, keyLens[ki], ad, adCounts[ai], pt, n, v2);
                    SSF_ASSERT(memcmp(v, v2, 16u) == 0);
                    memset(out, 0xa5u, sizeof(out));
                    SSF_ASSERT(SSFAESSIVDecrypt(key, keyLens[ki], ad, adCounts[ai], ct, n, v,
                                                out, sizeof(out)) == true);
                    SSF_ASSERT(memcmp(out, pt, n) == 0);
                }
            }
        }
    }

    /* T5: fixed 384- / 512-bit key vectors (A11). */
    for (ri = 0; ri < (sizeof(_fixed) / sizeof(_fixed[0])); ri++)
    {
        const _SIVFixed_t *f = &_fixed[ri];
        uint8_t key[64];
        uint8_t adBuf[64];
        SSFAESSIVAD_t ad[3];
        uint8_t pt[100];
        uint8_t ct[100];
        uint8_t v[16];

        _FillKey(key, f->keyLen, f->keyLen);
        _FillPt(pt, f->ptLen);
        _FillAd(ad, adBuf, f->adCount);
        SSFAESSIVEncrypt(key, f->keyLen, ad, f->adCount, pt, f->ptLen, v, ct, sizeof(ct));
        SSF_ASSERT(memcmp(v, f->vc, 16u) == 0);
        SSF_ASSERT(memcmp(ct, f->vc + 16, f->ptLen) == 0);
        SSFAESSIVTag(key, f->keyLen, ad, f->adCount, pt, f->ptLen, v);
        SSF_ASSERT(memcmp(v, f->vc, 16u) == 0);
        memset(pt, 0, sizeof(pt));
        SSF_ASSERT(SSFAESSIVDecrypt(key, f->keyLen, ad, f->adCount, f->vc + 16, f->ptLen, f->vc,
                                    pt, sizeof(pt)) == true);
        _FillPt(ct, f->ptLen);
        SSF_ASSERT(memcmp(pt, ct, f->ptLen) == 0);
    }

    /* T6: streaming from a known V (C5) equals one-shot Encrypt. */
    {
        uint8_t v[16];
        uint8_t ct[300];
        size_t s;

        /* Every single split point of the A.2 plaintext, then byte by byte. */
        SSFAESSIVTag(_a2Key, 32u, _a2AdList, 3u, _a2Pt, sizeof(_a2Pt), v);
        for (s = 0; s <= sizeof(_a2Pt); s++)
        {
            SSFAESSIVCTRContext_t cctx = {0};

            SSFAESSIVCTRBegin(&cctx, _a2Key, 32u, v);
            SSFAESSIVCTRCrypt(&cctx, _a2Pt, ct, s);
            SSFAESSIVCTRCrypt(&cctx, _a2Pt + s, ct + s, sizeof(_a2Pt) - s);
            SSFAESSIVCTRDeInit(&cctx);
            SSF_ASSERT(_IsZero(&cctx, sizeof(cctx)));
            SSF_ASSERT(memcmp(ct, _a2Ct, sizeof(_a2Ct)) == 0);
        }
        {
            SSFAESSIVCTRContext_t cctx = {0};

            SSFAESSIVCTRBegin(&cctx, _a2Key, 32u, v);
            SSFAESSIVCTRCrypt(&cctx, NULL, NULL, 0u);
            for (s = 0; s < sizeof(_a2Pt); s++) SSFAESSIVCTRCrypt(&cctx, &_a2Pt[s], &ct[s], 1u);
            SSFAESSIVCTRDeInit(&cctx);
            SSF_ASSERT(memcmp(ct, _a2Ct, sizeof(_a2Ct)) == 0);
        }

        /* 300-byte plaintext in 64-byte chunks (the file system's stack buffer), all key sizes. */
        for (ri = 0; ri < 3u; ri++)
        {
            SSFAESSIVCTRContext_t cctx = {0};
            uint8_t key[64];
            uint8_t adBuf[64];
            SSFAESSIVAD_t ad[1];
            uint8_t pt[300];
            uint8_t ref[300];
            uint8_t chunk[64];
            uint8_t vRef[16];

            _FillKey(key, keyLens[ri], 9u);
            _FillPt(pt, sizeof(pt));
            _FillAd(ad, adBuf, 1u);
            SSFAESSIVEncrypt(key, keyLens[ri], ad, 1u, pt, sizeof(pt), vRef, ref, sizeof(ref));
            SSFAESSIVTag(key, keyLens[ri], ad, 1u, pt, sizeof(pt), v);
            SSF_ASSERT(memcmp(v, vRef, 16u) == 0);
            SSFAESSIVCTRBegin(&cctx, key, keyLens[ri], v);
            for (s = 0; s < sizeof(pt); s += sizeof(chunk))
            {
                size_t n = sizeof(pt) - s;

                if (n > sizeof(chunk)) n = sizeof(chunk);
                SSFAESSIVCTRCrypt(&cctx, &pt[s], chunk, n);
                SSF_ASSERT(memcmp(chunk, &ref[s], n) == 0);
            }
            SSFAESSIVCTRDeInit(&cctx);
        }
    }

    /* T7: edge cases. */
    {
        static uint8_t one[1] = { 0x5au };
        static SSFAESSIVAD_t many[SSF_AESSIV_MAX_AD];
        SSFAESSIVAD_t adEmpty[1] = { { NULL, 0u } };
        uint8_t v[16];
        uint8_t v2[16];
        uint8_t ct[16];
        uint8_t out[16];
        size_t j;

        /* No AD (ad NULL), empty plaintext with NULL pointers. */
        SSFAESSIVEncrypt(_a1Key, 32u, NULL, 0u, NULL, 0u, v, NULL, 0u);
        SSFAESSIVTag(_a1Key, 32u, NULL, 0u, NULL, 0u, v2);
        SSF_ASSERT(memcmp(v, v2, 16u) == 0);
        SSF_ASSERT(SSFAESSIVDecrypt(_a1Key, 32u, NULL, 0u, NULL, 0u, v, NULL, 0u) == true);
        v[0] ^= 1u;
        SSF_ASSERT(SSFAESSIVDecrypt(_a1Key, 32u, NULL, 0u, NULL, 0u, v, NULL, 0u) == false);

        /* One empty AD component differs from no AD. */
        SSFAESSIVTag(_a1Key, 32u, adEmpty, 1u, _a1Pt, sizeof(_a1Pt), v);
        SSFAESSIVTag(_a1Key, 32u, NULL, 0u, _a1Pt, sizeof(_a1Pt), v2);
        SSF_ASSERT(memcmp(v, v2, 16u) != 0);

        /* The maximum AD count is accepted and round trips. */
        for (j = 0; j < SSF_AESSIV_MAX_AD; j++) { many[j].data = one; many[j].dataLen = 1u; }
        SSFAESSIVEncrypt(_a1Key, 32u, many, SSF_AESSIV_MAX_AD, _a1Pt, sizeof(_a1Pt), v, ct,
                         sizeof(ct));
        SSF_ASSERT(SSFAESSIVDecrypt(_a1Key, 32u, many, SSF_AESSIV_MAX_AD, ct, sizeof(_a1Pt), v,
                                    out, sizeof(out)) == true);
        SSF_ASSERT(memcmp(out, _a1Pt, sizeof(_a1Pt)) == 0);
    }

    /* T8: secret locals are wiped on every path. */
    {
        uint8_t v[16];
        uint8_t buf[64];
        uint32_t calls;

        _scrubCalls = 0u;
        _scrubDirty = 0u;
        _SSFAESSIVScrubTestHook = _ScrubCheck;
        SSFAESSIVTag(_a2Key, 32u, _a2AdList, 3u, _a2Pt, sizeof(_a2Pt), v);
        SSF_ASSERT(_scrubCalls > 0u);
        calls = _scrubCalls;
        SSFAESSIVTag(_a1Key, 32u, _a1AdList, 1u, _a1Pt, sizeof(_a1Pt), v);
        SSF_ASSERT(_scrubCalls > calls);
        calls = _scrubCalls;
        SSFAESSIVEncrypt(_a2Key, 32u, _a2AdList, 3u, _a2Pt, sizeof(_a2Pt), v, buf, sizeof(buf));
        SSF_ASSERT(_scrubCalls > calls);
        calls = _scrubCalls;
        SSF_ASSERT(SSFAESSIVDecrypt(_a2Key, 32u, _a2AdList, 3u, _a2Ct, sizeof(_a2Ct), _a2V, buf,
                                    sizeof(buf)) == true);
        SSF_ASSERT(_scrubCalls > calls);
        calls = _scrubCalls;
        memcpy(v, _a2V, 16u);
        v[15] ^= 1u;
        SSF_ASSERT(SSFAESSIVDecrypt(_a2Key, 32u, _a2AdList, 3u, _a2Ct, sizeof(_a2Ct), v, buf,
                                    sizeof(buf)) == false);
        SSF_ASSERT(_scrubCalls > calls);
        _SSFAESSIVScrubTestHook = NULL;
        SSF_ASSERT(_scrubDirty == 0u);
    }

    /* T9: DBC. */
    {
        SSFAESSIVCTRContext_t cctx = {0};
        SSFAESSIVAD_t badAd[1] = { { NULL, 1u } };
        static SSFAESSIVAD_t many[SSF_AESSIV_MAX_AD + 1u];
        uint8_t key[64] = {0};
        uint8_t v[16] = {0};
        uint8_t pt[16] = {0};
        uint8_t ct[16] = {0};

        SSF_ASSERT_TEST(SSFAESSIVEncrypt(NULL, 32u, NULL, 0u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 0u, NULL, 0u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 16u, NULL, 0u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 24u, NULL, 0u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 31u, NULL, 0u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 33u, NULL, 0u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 65u, NULL, 0u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 32u, NULL, 1u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 32u, badAd, 1u, pt, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 32u, many, SSF_AESSIV_MAX_AD + 1u, pt, 16u, v, ct,
                                         16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 32u, NULL, 0u, NULL, 16u, v, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 32u, NULL, 0u, pt, 16u, NULL, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 32u, NULL, 0u, pt, 16u, v, NULL, 16u));
        SSF_ASSERT_TEST(SSFAESSIVEncrypt(key, 32u, NULL, 0u, pt, 16u, v, ct, 15u));

        SSF_ASSERT_TEST(SSFAESSIVDecrypt(NULL, 32u, NULL, 0u, ct, 16u, v, pt, 16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 31u, NULL, 0u, ct, 16u, v, pt, 16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 32u, NULL, 1u, ct, 16u, v, pt, 16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 32u, badAd, 1u, ct, 16u, v, pt, 16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 32u, many, SSF_AESSIV_MAX_AD + 1u, ct, 16u, v, pt,
                                         16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 32u, NULL, 0u, NULL, 16u, v, pt, 16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 32u, NULL, 0u, ct, 16u, NULL, pt, 16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 32u, NULL, 0u, ct, 16u, v, NULL, 16u));
        SSF_ASSERT_TEST(SSFAESSIVDecrypt(key, 32u, NULL, 0u, ct, 16u, v, pt, 15u));

        SSF_ASSERT_TEST(SSFAESSIVTag(NULL, 32u, NULL, 0u, pt, 16u, v));
        SSF_ASSERT_TEST(SSFAESSIVTag(key, 33u, NULL, 0u, pt, 16u, v));
        SSF_ASSERT_TEST(SSFAESSIVTag(key, 32u, NULL, 1u, pt, 16u, v));
        SSF_ASSERT_TEST(SSFAESSIVTag(key, 32u, badAd, 1u, pt, 16u, v));
        SSF_ASSERT_TEST(SSFAESSIVTag(key, 32u, many, SSF_AESSIV_MAX_AD + 1u, pt, 16u, v));
        SSF_ASSERT_TEST(SSFAESSIVTag(key, 32u, NULL, 0u, NULL, 16u, v));
        SSF_ASSERT_TEST(SSFAESSIVTag(key, 32u, NULL, 0u, pt, 16u, NULL));

        SSF_ASSERT_TEST(SSFAESSIVCTRBegin(NULL, key, 32u, v));
        SSF_ASSERT_TEST(SSFAESSIVCTRBegin(&cctx, NULL, 32u, v));
        SSF_ASSERT_TEST(SSFAESSIVCTRBegin(&cctx, key, 16u, v));
        SSF_ASSERT_TEST(SSFAESSIVCTRBegin(&cctx, key, 32u, NULL));
        memset(&cctx, 0, sizeof(cctx));
        SSF_ASSERT_TEST(SSFAESSIVCTRCrypt(&cctx, pt, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVCTRDeInit(&cctx));
        SSFAESSIVCTRBegin(&cctx, key, 32u, v);
        SSF_ASSERT_TEST(SSFAESSIVCTRBegin(&cctx, key, 32u, v));
        SSF_ASSERT_TEST(SSFAESSIVCTRCrypt(NULL, pt, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVCTRCrypt(&cctx, NULL, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVCTRCrypt(&cctx, pt, NULL, 16u));
        SSF_ASSERT_TEST(SSFAESSIVCTRDeInit(NULL));
        SSFAESSIVCTRDeInit(&cctx);
        SSF_ASSERT_TEST(SSFAESSIVCTRCrypt(&cctx, pt, ct, 16u));
        SSF_ASSERT_TEST(SSFAESSIVCTRDeInit(&cctx));
    }

#if SSF_AESSIV_OSSL_VERIFY == 1
    _VerifyAESSIVAgainstOpenSSLRandom();
#endif
}
#endif /* SSF_CONFIG_AESSIV_UNIT_TEST */
