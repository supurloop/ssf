/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssflms_ut.c                                                                                   */
/* Provides unit test for the LMS / HSS interface                                                */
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
#include <string.h>
#include "ssfassert.h"
#include "ssflms.h"

#if SSF_CONFIG_LMS_UNIT_TEST == 1
#if SSF_LMS_ENABLE
#include "ssflms_ut_rfc9858.h"
#include "ssflms_ut_acvp.h"
#include "ssflms_ut_oracle.h"
#include "ssflms_ut_oneleaf.h"

static uint8_t _utChunk[1000];
static uint8_t _utCopy[16384];
static uint8_t _utKey[SSF_LMS_HSS_M32_PUB_SIZE];

/* --------------------------------------------------------------------------------------------- */
/* Returns a copy of in[0..len) at the END of _utCopy: a read past the input leaves the array,   */
/* which the ASan build of the suite reports (wip/lms_audit.txt A03).                            */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_UTAtEnd(const uint8_t *in, size_t len)
{
    SSF_ASSERT(len <= sizeof(_utCopy));

    if (len > 0u) memcpy(&_utCopy[sizeof(_utCopy) - len], in, len);
    return &_utCopy[sizeof(_utCopy) - len];
}

/* --------------------------------------------------------------------------------------------- */
/* The same for a public key, at the end of _utKey.                                              */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_UTKeyAtEnd(const uint8_t *in, size_t len)
{
    SSF_ASSERT(len <= sizeof(_utKey));

    if (len > 0u) memcpy(&_utKey[sizeof(_utKey) - len], in, len);
    return &_utKey[sizeof(_utKey) - len];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hash family 0..3 (SHA-256 M32, M24, SHAKE M32, M24) is enabled in this build. */
/* --------------------------------------------------------------------------------------------- */
static bool _UTFamilyOn(uint8_t family)
{
    static const bool on[4] = { SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1,
                                SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1,
                                SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1,
                                SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1 };

    SSF_ASSERT(family < 4u);

    return on[family];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns byte i of the generated oracle message (gen_lms_oracle.py).                           */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTGenByte(size_t i)
{
    return (uint8_t)((i * 167u) + (i >> 9) + 7u);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies via the streaming calls in chunks of 1, 7, 64, 1000 B; msg NULL: generated message */
/* --------------------------------------------------------------------------------------------- */
static bool _UTStream(bool hss, const uint8_t *pub, size_t pubLen, const uint8_t *sig,
                      size_t sigLen, const uint8_t *msg, size_t msgLen)
{
    static const size_t sizes[] = { 1u, 7u, 64u, 1000u };
    SSFLMSContext_t ctx;
    size_t at = 0;
    size_t i = 0;
    size_t n;
    size_t k;

    memset(&ctx, 0, sizeof(ctx));
    /* The Begin result is not needed here: End repeats a false Begin */
    if (hss) { (void)SSFLMSVerifyBegin(&ctx, pub, pubLen, sig, sigLen); }
    else { (void)SSFLMSVerifyTreeBegin(&ctx, pub, pubLen, sig, sigLen); }
    while (at < msgLen)
    {
        n = sizes[i % (sizeof(sizes) / sizeof(sizes[0]))];
        if (n > (msgLen - at)) n = msgLen - at;
        if (msg == NULL)
        {
            for (k = 0; k < n; k++) _utChunk[k] = _UTGenByte(at + k);
            SSFLMSVerifyUpdate(&ctx, _utChunk, n);
        }
        else { SSFLMSVerifyUpdate(&ctx, &msg[at], n); }
        at += n;
        i++;
    }
    return SSFLMSVerifyEnd(&ctx);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies one-shot, as HSS or as a bare LMS tree.                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _UTOneShot(bool hss, const uint8_t *pub, size_t pubLen, const uint8_t *sig,
                       size_t sigLen, const uint8_t *msg, size_t msgLen)
{
    if (hss) return SSFLMSVerify(pub, pubLen, sig, sigLen, msg, msgLen);
    return SSFLMSVerifyTree(pub, pubLen, sig, sigLen, msg, msgLen);
}

#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1
#include "ssflms_ut_rfc8554.h"

/* Layout of the Appendix F signatures (RFC 8554 Algorithm 6a, section 6.3) */
#define _UT_N (32u)
#define _UT_L0 (4u)                                      /* Level 0 LMS signature, after Nspk */
#define _UT_TC1_PUB1 (_UT_L0 + sizeof(_utRfc8554Tc1L0Sig)) /* pub[1] inside the HSS signature */
#define _UT_TC1_L1 (_UT_TC1_PUB1 + sizeof(_utRfc8554Tc1L1Pub))  /* Level 1 LMS signature */
#define _UT_TC2_PUB1 (_UT_L0 + sizeof(_utRfc8554Tc2L0Sig))
#define _UT_TC2_L1 (_UT_TC2_PUB1 + sizeof(_utRfc8554Tc2L1Pub))
/* Inside one LMS signature: q, LM-OTS type, C, y[0..p-1], LMS type, path[0..h-1] */
#define _UT_Q (0u)
#define _UT_OTS_TYPE (4u)
#define _UT_C (8u)
#define _UT_Y0 (_UT_C + _UT_N)
#define _UT_LMS_TYPE(p) (_UT_Y0 + ((p) * _UT_N))
#define _UT_PATH0(p) (_UT_LMS_TYPE(p) + 4u)
#define _UT_P_W8 (34u)
#define _UT_P_W4 (67u)
#define _UT_H5 (5u)
/* Inside one LMS public key: LMS type, LM-OTS type, I, T[1] */
#define _UT_PUB_I (8u)
#define _UT_PUB_T (24u)

#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
static uint8_t _utPub[sizeof(_utRfc8554Tc1Pub) + 1u];
static uint8_t _utSig[sizeof(_utRfc8554Tc2Sig) + 1u];
static uint8_t _utMsg[sizeof(_utRfc8554Tc1Msg) + 1u];

/* --------------------------------------------------------------------------------------------- */
/* Writes a big-endian u32 at buf.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _UTPut32(uint8_t *buf, uint32_t v)
{
    SSF_REQUIRE(buf != NULL);

    buf[0] = (uint8_t)(v >> 24); buf[1] = (uint8_t)(v >> 16);
    buf[2] = (uint8_t)(v >> 8); buf[3] = (uint8_t)v;
}

/* --------------------------------------------------------------------------------------------- */
/* Loads Test Case 1 into the working copies.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _UTLoadTc1(void)
{
    memcpy(_utPub, _utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub));
    memcpy(_utSig, _utRfc8554Tc1Sig, sizeof(_utRfc8554Tc1Sig));
    memcpy(_utMsg, _utRfc8554Tc1Msg, sizeof(_utRfc8554Tc1Msg));
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies the working copies as Test Case 1 (sizes as published).                              */
/* --------------------------------------------------------------------------------------------- */
static bool _UTTc1(void)
{
    bool r = SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig, sizeof(_utRfc8554Tc1Sig),
                          _utMsg, sizeof(_utRfc8554Tc1Msg));

    /* Streaming must agree */
    SSF_ASSERT(_UTStream(true, _utPub, sizeof(_utRfc8554Tc1Pub), _utSig,
                         sizeof(_utRfc8554Tc1Sig), _utMsg, sizeof(_utRfc8554Tc1Msg)) == r);
    return r;
}

#endif /* SSF_LMS_CONFIG_MAX_LEVELS >= 2u */

/* --------------------------------------------------------------------------------------------- */
/* T1: the Appendix F test cases, whole and level by level.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTRfc8554(void)
{
#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub), _utRfc8554Tc1Sig,
                            sizeof(_utRfc8554Tc1Sig), _utRfc8554Tc1Msg, sizeof(_utRfc8554Tc1Msg)));
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc2Pub, sizeof(_utRfc8554Tc2Pub), _utRfc8554Tc2Sig,
                            sizeof(_utRfc8554Tc2Sig), _utRfc8554Tc2Msg, sizeof(_utRfc8554Tc2Msg)));
#else
    /* L = 2 is above the configured maximum */
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub), _utRfc8554Tc1Sig,
                            sizeof(_utRfc8554Tc1Sig), _utRfc8554Tc1Msg,
                            sizeof(_utRfc8554Tc1Msg)) == false);
#endif
    /* Each level on its own: level 0 signs pub[1], level 1 the message */
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc1L0Pub, sizeof(_utRfc8554Tc1L0Pub), _utRfc8554Tc1L0Sig,
                                sizeof(_utRfc8554Tc1L0Sig), _utRfc8554Tc1L1Pub,
                                sizeof(_utRfc8554Tc1L1Pub)));
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc1L1Pub, sizeof(_utRfc8554Tc1L1Pub), _utRfc8554Tc1L1Sig,
                                sizeof(_utRfc8554Tc1L1Sig), _utRfc8554Tc1Msg,
                                sizeof(_utRfc8554Tc1Msg)));
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc2L0Pub, sizeof(_utRfc8554Tc2L0Pub), _utRfc8554Tc2L0Sig,
                                sizeof(_utRfc8554Tc2L0Sig), _utRfc8554Tc2L1Pub,
                                sizeof(_utRfc8554Tc2L1Pub)));
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc2L1Pub, sizeof(_utRfc8554Tc2L1Pub), _utRfc8554Tc2L1Sig,
                                sizeof(_utRfc8554Tc2L1Sig), _utRfc8554Tc2Msg,
                                sizeof(_utRfc8554Tc2Msg)));
    /* The two forms are not interchangeable */
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub), _utRfc8554Tc1Sig,
                                sizeof(_utRfc8554Tc1Sig), _utRfc8554Tc1Msg,
                                sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc1L1Pub, sizeof(_utRfc8554Tc1L1Pub), _utRfc8554Tc1L1Sig,
                            sizeof(_utRfc8554Tc1L1Sig), _utRfc8554Tc1Msg,
                            sizeof(_utRfc8554Tc1Msg)) == false);
}

#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
/* --------------------------------------------------------------------------------------------- */
/* T2: the rejection rules (wip/lms_plan.txt 1.3), each on an otherwise valid Test Case 1.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTReject(void)
{
    /* Unknown codes, and codes of other families (RFC 9858) */
    static const uint32_t badLms[] = { 0u, 4u, 10u, 0x18u, 0x19u, 0xDDDDDDDDul, 0xFFFFFFFFul };
    static const uint32_t badOts[] = { 0u, 5u, 0x10u, 0x11u, 0xDDDDDDDDul, 0xFFFFFFFFul };
    static const uint32_t badL[] = { 0u, 1u, 3u, 8u, 9u, 0xFFFFFFFFul };
    static const uint32_t badNspk[] = { 0u, 2u, 7u, 8u, 0xFFFFFFFFul };
    size_t i;
    size_t lv;
    size_t at;

    _UTLoadTc1();
    SSF_ASSERT(_UTTc1());

    /* L and Nspk: L != Nspk + 1, L outside 1..8 */
    for (i = 0; i < (sizeof(badL) / sizeof(badL[0])); i++)
    {
        _UTLoadTc1(); _UTPut32(&_utPub[0], badL[i]); SSF_ASSERT(_UTTc1() == false);
    }
    for (i = 0; i < (sizeof(badNspk) / sizeof(badNspk[0])); i++)
    {
        _UTLoadTc1(); _UTPut32(&_utSig[0], badNspk[i]); SSF_ASSERT(_UTTc1() == false);
    }

    /* Typecodes: the key's, each level's signature, the inner public key's */
    for (i = 0; i < (sizeof(badLms) / sizeof(badLms[0])); i++)
    {
        _UTLoadTc1(); _UTPut32(&_utPub[4], badLms[i]); SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _UTPut32(&_utSig[_UT_L0 + _UT_LMS_TYPE(_UT_P_W8)], badLms[i]);
        SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _UTPut32(&_utSig[_UT_TC1_L1 + _UT_LMS_TYPE(_UT_P_W8)], badLms[i]);
        SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _UTPut32(&_utSig[_UT_TC1_PUB1], badLms[i]); SSF_ASSERT(_UTTc1() == false);
    }
    for (i = 0; i < (sizeof(badOts) / sizeof(badOts[0])); i++)
    {
        _UTLoadTc1(); _UTPut32(&_utPub[8], badOts[i]); SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _UTPut32(&_utSig[_UT_L0 + _UT_OTS_TYPE], badOts[i]);
        SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _UTPut32(&_utSig[_UT_TC1_L1 + _UT_OTS_TYPE], badOts[i]);
        SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _UTPut32(&_utSig[_UT_TC1_PUB1 + 4u], badOts[i]);
        SSF_ASSERT(_UTTc1() == false);
    }
    /* Known typecodes that differ from the key's: another height, another width */
    _UTLoadTc1(); _UTPut32(&_utPub[4], SSF_LMS_SHA256_M32_H10); SSF_ASSERT(_UTTc1() == false);
    _UTLoadTc1(); _UTPut32(&_utPub[8], SSF_LMOTS_SHA256_N32_W4); SSF_ASSERT(_UTTc1() == false);
    _UTLoadTc1(); _UTPut32(&_utSig[_UT_L0 + _UT_OTS_TYPE], SSF_LMOTS_SHA256_N32_W4);
    SSF_ASSERT(_UTTc1() == false);
    _UTLoadTc1(); _UTPut32(&_utSig[_UT_L0 + _UT_LMS_TYPE(_UT_P_W8)], SSF_LMS_SHA256_M32_H10);
    SSF_ASSERT(_UTTc1() == false);

    /* q: at and past 2^h at each level; in range but not the signer's leaf */
    for (lv = 0; lv < 2u; lv++)
    {
        at = (lv == 0u) ? _UT_L0 : _UT_TC1_L1;
        _UTLoadTc1(); _UTPut32(&_utSig[at + _UT_Q], 1ul << _UT_H5); SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _UTPut32(&_utSig[at + _UT_Q], 0xFFFFFFFFul); SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _utSig[at + _UT_Q + 3u] ^= 0x01u; SSF_ASSERT(_UTTc1() == false);
    }

    /* Lengths: the key and the HSS signature one byte short and one long */
    _UTLoadTc1();
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub) - 1u, _utSig,
                            sizeof(_utRfc8554Tc1Sig), _utMsg, sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub) + 1u, _utSig,
                            sizeof(_utRfc8554Tc1Sig), _utMsg, sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig,
                            sizeof(_utRfc8554Tc1Sig) - 1u, _utMsg,
                            sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig,
                            sizeof(_utRfc8554Tc1Sig) + 1u, _utMsg,
                            sizeof(_utRfc8554Tc1Msg)) == false);        /* Trailing byte */
    for (i = 0; i < 12u; i++)
    {
        SSF_ASSERT(SSFLMSVerify(_utPub, i, _utSig, sizeof(_utRfc8554Tc1Sig), _utMsg,
                                sizeof(_utRfc8554Tc1Msg)) == false);
        SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig, i, _utMsg,
                                sizeof(_utRfc8554Tc1Msg)) == false);
    }
    /* Cut inside: level 0's y and path, the inner public key, level 1's signature */
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig, _UT_L0 + _UT_Y0 + 40u,
                            _utMsg, sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig,
                            _UT_L0 + _UT_PATH0(_UT_P_W8) + 40u, _utMsg,
                            sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig, _UT_TC1_PUB1 + 30u, _utMsg,
                            sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig, _UT_TC1_L1 + 600u, _utMsg,
                            sizeof(_utRfc8554Tc1Msg)) == false);
    /* A single tree one byte short and one long, key and signature */
    memcpy(_utSig, _utRfc8554Tc1L1Sig, sizeof(_utRfc8554Tc1L1Sig));
    _utSig[sizeof(_utRfc8554Tc1L1Sig)] = 0u;
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc1L1Pub, sizeof(_utRfc8554Tc1L1Pub), _utSig,
                                sizeof(_utRfc8554Tc1L1Sig) - 1u, _utRfc8554Tc1Msg,
                                sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc1L1Pub, sizeof(_utRfc8554Tc1L1Pub), _utSig,
                                sizeof(_utRfc8554Tc1L1Sig) + 1u, _utRfc8554Tc1Msg,
                                sizeof(_utRfc8554Tc1Msg)) == false);
    memcpy(_utPub, _utRfc8554Tc1L1Pub, sizeof(_utRfc8554Tc1L1Pub));
    _utPub[sizeof(_utRfc8554Tc1L1Pub)] = 0u;
    SSF_ASSERT(SSFLMSVerifyTree(_utPub, sizeof(_utRfc8554Tc1L1Pub) - 1u, _utRfc8554Tc1L1Sig,
                                sizeof(_utRfc8554Tc1L1Sig), _utRfc8554Tc1Msg,
                                sizeof(_utRfc8554Tc1Msg)) == false);
    SSF_ASSERT(SSFLMSVerifyTree(_utPub, sizeof(_utRfc8554Tc1L1Pub) + 1u, _utRfc8554Tc1L1Sig,
                                sizeof(_utRfc8554Tc1L1Sig), _utRfc8554Tc1Msg,
                                sizeof(_utRfc8554Tc1Msg)) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* T3: one bit flipped in each field class, and in a spread of signature bytes.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTFlip(void)
{
    static const size_t sigAt[] = {
        _UT_L0 + _UT_C, _UT_L0 + _UT_C + _UT_N - 1u,                             /* C */
        _UT_L0 + _UT_Y0, _UT_L0 + _UT_LMS_TYPE(_UT_P_W8) - 1u,                   /* y[0], y[p-1] */
        _UT_L0 + _UT_PATH0(_UT_P_W8),                                            /* path[0] */
        _UT_TC1_PUB1 - 1u,                                                       /* path[h-1] */
        _UT_TC1_PUB1 + _UT_PUB_I, _UT_TC1_PUB1 + _UT_PUB_T + _UT_N - 1u,         /* pub[1] I, T */
        _UT_TC1_L1 + _UT_C, _UT_TC1_L1 + _UT_Y0 + 5u,
        sizeof(_utRfc8554Tc1Sig) - 1u                                            /* Last byte */
    };
    size_t i;

    for (i = 0; i < (sizeof(sigAt) / sizeof(sigAt[0])); i++)
    {
        _UTLoadTc1(); _utSig[sigAt[i]] ^= 0x01u; SSF_ASSERT(_UTTc1() == false);
        _UTLoadTc1(); _utSig[sigAt[i]] ^= 0x80u; SSF_ASSERT(_UTTc1() == false);
    }
    /* Every byte of the public key and of the message */
    for (i = 0; i < sizeof(_utRfc8554Tc1Pub); i++)
    {
        _UTLoadTc1(); _utPub[i] ^= 0x01u; SSF_ASSERT(_UTTc1() == false);
    }
    for (i = 0; i < sizeof(_utRfc8554Tc1Msg); i += 7u)
    {
        _UTLoadTc1(); _utMsg[i] ^= 0x01u; SSF_ASSERT(_UTTc1() == false);
    }
    _UTLoadTc1(); _utMsg[sizeof(_utRfc8554Tc1Msg) - 1u] ^= 0x01u; SSF_ASSERT(_UTTc1() == false);
    /* A spread of signature bytes: every 13th */
    for (i = 0; i < sizeof(_utRfc8554Tc1Sig); i += 13u)
    {
        _UTLoadTc1(); _utSig[i] ^= 0x10u; SSF_ASSERT(_UTTc1() == false);
    }
}
#endif /* SSF_LMS_CONFIG_MAX_LEVELS >= 2u */

/* --------------------------------------------------------------------------------------------- */
/* T4: edge forms and DBC.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTEdges(void)
{
    uint8_t one = 0;

    /* Empty and other messages */
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub), _utRfc8554Tc1Sig,
                            sizeof(_utRfc8554Tc1Sig), NULL, 0) == false);
    SSF_ASSERT(SSFLMSVerifyTree(_utRfc8554Tc1L1Pub, sizeof(_utRfc8554Tc1L1Pub), _utRfc8554Tc1L1Sig,
                                sizeof(_utRfc8554Tc1L1Sig), NULL, 0) == false);
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub), _utRfc8554Tc1Sig,
                            sizeof(_utRfc8554Tc1Sig), _utRfc8554Tc2Msg,
                            sizeof(_utRfc8554Tc2Msg)) == false);
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub), _utRfc8554Tc1Sig,
                            sizeof(_utRfc8554Tc1Sig), _utRfc8554Tc1Msg,
                            sizeof(_utRfc8554Tc1Msg) - 1u) == false);
    /* One test case's signature under the other's key */
    SSF_ASSERT(SSFLMSVerify(_utRfc8554Tc2Pub, sizeof(_utRfc8554Tc2Pub), _utRfc8554Tc1Sig,
                            sizeof(_utRfc8554Tc1Sig), _utRfc8554Tc1Msg,
                            sizeof(_utRfc8554Tc1Msg)) == false);

    /* Programming errors */
    SSF_ASSERT_TEST(SSFLMSVerify(NULL, 1u, &one, 1u, NULL, 0));
    SSF_ASSERT_TEST(SSFLMSVerify(&one, 1u, NULL, 1u, NULL, 0));
    SSF_ASSERT_TEST(SSFLMSVerify(&one, 1u, &one, 1u, NULL, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyTree(NULL, 1u, &one, 1u, NULL, 0));
    SSF_ASSERT_TEST(SSFLMSVerifyTree(&one, 1u, NULL, 1u, NULL, 0));
    SSF_ASSERT_TEST(SSFLMSVerifyTree(&one, 1u, &one, 1u, NULL, 1u));
}
#endif /* SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1 */

#if (SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1) || (SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1) || \
    (SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1)
/* --------------------------------------------------------------------------------------------- */
/* Checks one L = 1 RFC 9858 case: HSS and bare, one-shot and streamed, and a shorter message.   */
/* --------------------------------------------------------------------------------------------- */
static void _UTRfc9858Case(const uint8_t *pub, size_t pubLen, const uint8_t *msg, size_t msgLen,
                           const uint8_t *sig, size_t sigLen)
{
    SSF_ASSERT(SSFLMSVerify(pub, pubLen, sig, sigLen, msg, msgLen));
    SSF_ASSERT(_UTStream(true, pub, pubLen, sig, sigLen, msg, msgLen));
    SSF_ASSERT(SSFLMSVerifyTree(&pub[4], pubLen - 4u, &sig[4], sigLen - 4u, msg, msgLen));
    SSF_ASSERT(_UTStream(false, &pub[4], pubLen - 4u, &sig[4], sigLen - 4u, msg, msgLen));
    SSF_ASSERT(SSFLMSVerify(pub, pubLen, sig, sigLen, msg, msgLen - 1u) == false);
    SSF_ASSERT(_UTStream(true, pub, pubLen, sig, sigLen, msg, msgLen - 1u) == false);
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* T5: RFC 9858 Appendix A.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTRfc9858(void)
{
#if SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1
    _UTRfc9858Case(_utRfc9858A1Pub, sizeof(_utRfc9858A1Pub), _utRfc9858A1Msg,
                   sizeof(_utRfc9858A1Msg), _utRfc9858A1Sig, sizeof(_utRfc9858A1Sig));
    _UTRfc9858Case(_utRfc9858A4Pub, sizeof(_utRfc9858A4Pub), _utRfc9858A4Msg,
                   sizeof(_utRfc9858A4Msg), _utRfc9858A4Sig, sizeof(_utRfc9858A4Sig));
#endif
#if SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1
    _UTRfc9858Case(_utRfc9858A2Pub, sizeof(_utRfc9858A2Pub), _utRfc9858A2Msg,
                   sizeof(_utRfc9858A2Msg), _utRfc9858A2Sig, sizeof(_utRfc9858A2Sig));
#endif
#if SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1
    _UTRfc9858Case(_utRfc9858A3Pub, sizeof(_utRfc9858A3Pub), _utRfc9858A3Msg,
                   sizeof(_utRfc9858A3Msg), _utRfc9858A3Sig, sizeof(_utRfc9858A3Sig));
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* T6: NIST ACVP LMS sigVer, both revisions.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTAcvp(void)
{
    const SSFLMSUTAcvp_t *c;

    for (c = _utAcvpLms; c->pub != NULL; c++)
    {
        SSF_ASSERT(SSFLMSVerifyTree(c->pub, c->pubLen, c->sig, c->sigLen, c->msg, c->msgLen) ==
                   c->pass);
        SSF_ASSERT(_UTStream(false, c->pub, c->pubLen, c->sig, c->sigLen, c->msg, c->msgLen) ==
                   c->pass);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the expected verdict of an oracle case in this build (levels above the maximum fail). */
/* --------------------------------------------------------------------------------------------- */
static bool _UTExpected(const SSFLMSUTOracle_t *c)
{
    return c->pass &&
           ((c->hss == false) || (((uint32_t)c->sig[3] + 1u) <= SSF_LMS_CONFIG_MAX_LEVELS));
}

/* --------------------------------------------------------------------------------------------- */
/* T7, T8: oracle signatures, each also with a signature or message byte changed; family rules.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTOracle(void)
{
    const SSFLMSUTOracle_t *c;
    uint8_t msg[64];

    for (c = _utOracle; c->pub != NULL; c++)
    {
        /* The generated message is only streamed (it is not stored) */
        if (c->msg != NULL)
        {
            SSF_ASSERT(_UTOneShot(c->hss, c->pub, c->pubLen, c->sig, c->sigLen, c->msg,
                                  c->msgLen) == _UTExpected(c));
        }
        SSF_ASSERT(_UTStream(c->hss, c->pub, c->pubLen, c->sig, c->sigLen, c->msg, c->msgLen) ==
                   _UTExpected(c));
        if (_UTExpected(c) == false) continue;

        SSF_ASSERT(c->sigLen <= sizeof(_utCopy));
        memcpy(_utCopy, c->sig, c->sigLen);
        _utCopy[c->sigLen / 2u] ^= 0x04u;
        SSF_ASSERT(_UTStream(c->hss, c->pub, c->pubLen, _utCopy, c->sigLen, c->msg, c->msgLen) ==
                   false);
        if ((c->msg != NULL) && (c->msgLen > 0u))
        {
            SSF_ASSERT(c->msgLen <= sizeof(msg));
            memcpy(msg, c->msg, c->msgLen);
            msg[c->msgLen - 1u] ^= 0x80u;
            SSF_ASSERT(_UTOneShot(c->hss, c->pub, c->pubLen, c->sig, c->sigLen, msg,
                                  c->msgLen) == false);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first oracle HSS case that verifies here with at least levels levels.            */
/* --------------------------------------------------------------------------------------------- */
static const SSFLMSUTOracle_t *_UTFindOracle(uint32_t levels, bool needMsg)
{
    const SSFLMSUTOracle_t *c;

    for (c = _utOracle; c->pub != NULL; c++)
    {
        if (_UTExpected(c) && c->hss && ((c->msg != NULL) || (needMsg == false)) &&
            ((((uint32_t)c->sig[3]) + 1u) >= levels)) return c;
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* T9: the streaming lifecycle.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTStream(void)
{
    SSFLMSContext_t ctx;
    SSFLMSContext_t zero;
    const SSFLMSUTOracle_t *c = _UTFindOracle(1u, true);
    uint8_t one = 0;

    memset(&zero, 0, sizeof(zero));
    SSF_ASSERT(c != NULL);

    /* A valid signature: Begin true, End true and the context wiped; a second Begin works */
    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen));
    SSFLMSVerifyUpdate(&ctx, c->msg, c->msgLen);
    SSF_ASSERT(SSFLMSVerifyEnd(&ctx));
    SSF_ASSERT(memcmp(&ctx, &zero, sizeof(ctx)) == 0);
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen));
    SSFLMSVerifyUpdate(&ctx, c->msg, c->msgLen);
    SSF_ASSERT(SSFLMSVerifyEnd(&ctx));

    /* A false Begin is sticky: Update is ignored and End is false */
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen - 1u) == false);
    SSFLMSVerifyUpdate(&ctx, c->msg, c->msgLen);
    SSF_ASSERT(SSFLMSVerifyEnd(&ctx) == false);
    SSF_ASSERT(memcmp(&ctx, &zero, sizeof(ctx)) == 0);

    /* After a false Begin a new Begin may follow without End or DeInit */
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen - 1u) == false);
    SSF_ASSERT(SSFLMSVerifyTreeBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen) == false);
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen));
    SSFLMSVerifyUpdate(&ctx, c->msg, c->msgLen);
    SSF_ASSERT(SSFLMSVerifyEnd(&ctx));

    /* DeInit abandons a stream and wipes the context */
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen));
    SSFLMSVerifyUpdate(&ctx, c->msg, 1u);
    SSFLMSVerifyDeInit(&ctx);
    SSF_ASSERT(memcmp(&ctx, &zero, sizeof(ctx)) == 0);

#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
    /* A bad upper level fails at Begin, before any message byte (U05) */
    c = _UTFindOracle(2u, false);
    SSF_ASSERT(c != NULL);
    SSF_ASSERT(c->sigLen <= sizeof(_utCopy));
    memcpy(_utCopy, c->sig, c->sigLen);
    _utCopy[4u + 8u + 3u] ^= 0x01u;                    /* Level 0's C */
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, _utCopy, c->sigLen) == false);
    SSF_ASSERT(SSFLMSVerifyEnd(&ctx) == false);
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen));
    SSF_ASSERT(SSFLMSVerifyEnd(&ctx) == false);         /* No message: the last level fails */
#endif

    /* Programming errors; first those with the context in use, so c is not read after a longjmp */
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, c->pub, c->pubLen, c->sig, c->sigLen));
    SSF_ASSERT_TEST(SSFLMSVerifyBegin(&ctx, &one, 1u, &one, 1u));       /* Context in use */
    SSF_ASSERT_TEST(SSFLMSVerifyTreeBegin(&ctx, &one, 1u, &one, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyUpdate(&ctx, NULL, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyUpdate(NULL, &one, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyEnd(NULL));
    SSF_ASSERT_TEST(SSFLMSVerifyDeInit(NULL));
    SSFLMSVerifyDeInit(&ctx);
    SSF_ASSERT_TEST(SSFLMSVerifyUpdate(&ctx, &one, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyEnd(&ctx));
    SSF_ASSERT_TEST(SSFLMSVerifyDeInit(&ctx));
    SSF_ASSERT_TEST(SSFLMSVerifyBegin(NULL, &one, 1u, &one, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyBegin(&ctx, NULL, 1u, &one, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyBegin(&ctx, &one, 1u, NULL, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyTreeBegin(NULL, &one, 1u, &one, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyTreeBegin(&ctx, NULL, 1u, &one, 1u));
    SSF_ASSERT_TEST(SSFLMSVerifyTreeBegin(&ctx, &one, 1u, NULL, 1u));
    SSF_ASSERT_TEST(SSFLMSVerify(NULL, 1u, &one, 1u, NULL, 0));
    SSF_ASSERT_TEST(SSFLMSVerifyTree(&one, 1u, &one, 1u, NULL, 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* T10: the size macros.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTSizes(void)
{
    const SSFLMSUTOracle_t *c;

    SSF_ASSERT(SSF_LMS_TREE_PUB_SIZE(32u) == 56u);
    SSF_ASSERT(SSF_LMS_TREE_PUB_SIZE(24u) == 48u);
    SSF_ASSERT(SSF_LMS_TREE_SIG_SIZE(32u, 34u, 32u, 5u) == 1292u);
#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1
    SSF_ASSERT(SSF_LMS_TREE_SIG_SIZE(32u, 34u, 32u, 5u) == sizeof(_utRfc8554Tc1L1Sig));
    SSF_ASSERT(SSF_LMS_TREE_SIG_SIZE(32u, 67u, 32u, 10u) == sizeof(_utRfc8554Tc2L0Sig));
#endif
#if SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1
    SSF_ASSERT(SSF_LMS_TREE_SIG_SIZE(24u, 26u, 24u, 5u) == (sizeof(_utRfc9858A1Sig) - 4u));
    SSF_ASSERT(SSF_LMS_TREE_SIG_SIZE(24u, 51u, 24u, 20u) == (sizeof(_utRfc9858A4Sig) - 4u));
#endif
#if (SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1) || (SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1)
    SSF_ASSERT(SSF_LMS_TREE_SIG_SIZE_MAX == 9324u);
    SSF_ASSERT(SSF_LMS_HSS_PUB_SIZE_MAX == 60u);
    SSF_ASSERT(SSF_LMS_HSS_SIG_SIZE_MAX ==
               (4u + ((SSF_LMS_CONFIG_MAX_LEVELS - 1u) * (9324u + 56u)) + 9324u));
#else
    SSF_ASSERT(SSF_LMS_TREE_SIG_SIZE_MAX == 5436u);
    SSF_ASSERT(SSF_LMS_HSS_PUB_SIZE_MAX == 52u);
    SSF_ASSERT(SSF_LMS_HSS_SIG_SIZE_MAX ==
               (4u + ((SSF_LMS_CONFIG_MAX_LEVELS - 1u) * (5436u + 48u)) + 5436u));
#endif
    /* Every signature this build accepts fits the maxima */
    for (c = _utOracle; c->pub != NULL; c++)
    {
        if (_UTExpected(c) == false) continue;
        SSF_ASSERT(c->pubLen <= SSF_LMS_HSS_PUB_SIZE_MAX);
        SSF_ASSERT(c->sigLen <= SSF_LMS_HSS_SIG_SIZE_MAX);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* T11: one-leaf vectors of every family, H5 and H25: each verifies exactly when its family is   */
/* enabled (wip/lms_audit.txt A02, A04).                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTOneLeaf(void)
{
    const SSFLMSUTOneLeaf_t *c;
    uint8_t hssPub[SSF_LMS_HSS_M32_PUB_SIZE];
    uint8_t *sig;
    size_t i;
    bool on;

    for (i = 0; i < (sizeof(_utOneLeaf) / sizeof(_utOneLeaf[0])); i++)
    {
        c = &_utOneLeaf[i];
        on = _UTFamilyOn(c->family);

        /* As a bare tree, one-shot and streamed, key and signature at the end of their buffers */
        sig = _UTAtEnd(c->sig, c->sigLen);
        SSF_ASSERT(_UTOneShot(false, _UTKeyAtEnd(c->pub, c->pubLen), c->pubLen, sig, c->sigLen,
                              _utOneLeafMsg, sizeof(_utOneLeafMsg)) == on);
        SSF_ASSERT(_UTStream(false, c->pub, c->pubLen, sig, c->sigLen, _utOneLeafMsg,
                             sizeof(_utOneLeafMsg)) == on);
        /* As an HSS key of one level */
        memset(hssPub, 0, 4u); hssPub[3] = 1u;
        memcpy(&hssPub[4], c->pub, c->pubLen);
        sig = _UTAtEnd(c->sig, c->sigLen) - 4u;
        memset(sig, 0, 4u);
        SSF_ASSERT(_UTOneShot(true, hssPub, 4u + c->pubLen, sig, 4u + c->sigLen, _utOneLeafMsg,
                              sizeof(_utOneLeafMsg)) == on);
        if (on == false) continue;

        /* Another message; q changed inside the tree and to the first value outside it */
        sig = _UTAtEnd(c->sig, c->sigLen);
        SSF_ASSERT(_UTOneShot(false, c->pub, c->pubLen, sig, c->sigLen, _utOneLeafMsg,
                              sizeof(_utOneLeafMsg) - 1u) == false);
        sig[3] ^= 0x01u;
        SSF_ASSERT(_UTOneShot(false, c->pub, c->pubLen, sig, c->sigLen, _utOneLeafMsg,
                              sizeof(_utOneLeafMsg)) == false);
        sig[0] = (uint8_t)((1ul << c->h) >> 24); sig[1] = (uint8_t)((1ul << c->h) >> 16);
        sig[2] = (uint8_t)((1ul << c->h) >> 8); sig[3] = (uint8_t)(1ul << c->h);
        SSF_ASSERT(_UTOneShot(false, c->pub, c->pubLen, sig, c->sigLen, _utOneLeafMsg,
                              sizeof(_utOneLeafMsg)) == false);
        /* The last path node changed: the top of the tree is checked */
        sig = _UTAtEnd(c->sig, c->sigLen);
        sig[c->sigLen - 1u] ^= 0x80u;
        SSF_ASSERT(_UTOneShot(false, c->pub, c->pubLen, sig, c->sigLen, _utOneLeafMsg,
                              sizeof(_utOneLeafMsg)) == false);
    }
}

#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
/* --------------------------------------------------------------------------------------------- */
/* Streams msg after Begin, changing the buffers in between as "how" says; returns End's result. */
/* --------------------------------------------------------------------------------------------- */
static bool _UTBindCase(const SSFLMSUTBind_t *b, uint8_t how, const uint8_t *msg, size_t msgLen)
{
    SSFLMSContext_t ctx;
    uint8_t *sig = _UTAtEnd(b->sig, b->sigLen);
    uint8_t *key = &sig[b->swapOff];            /* The last level's public key, inside sig */

    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT(SSFLMSVerifyBegin(&ctx, b->pub, b->pubLen, sig, b->sigLen));
    switch (how)
    {
    case 0u: break;                                                     /* Unchanged */
    case 1u: memcpy(key, b->swap, b->swapLen); break;                   /* Attacker's key, sig */
    case 2u: memcpy(key, b->swap, b->swapLen);                          /* Changed and restored */
             memcpy(sig, b->sig, b->sigLen); break;
    case 3u: key[3] = 0x77u; break;                                     /* Unknown LMS type */
    case 4u: key[3] = (uint8_t)(9u + (5u * b->family)); break;          /* H5 becomes H25 */
    case 5u: key[7] = (uint8_t)(1u + (4u * b->family)); break;          /* W8 becomes W1 */
    case 6u: key[7] = 0u; break;                                        /* Unknown LM-OTS type */
    case 7u: sig[b->sigLen - 1u] ^= 0x01u; break;                       /* Last path byte */
    case 8u: key[8] ^= 0x01u; break;                                    /* I */
    default: SSF_ASSERT(false); break;
    }
    SSFLMSVerifyUpdate(&ctx, msg, msgLen);
    return SSFLMSVerifyEnd(&ctx);
}
#endif /* SSF_LMS_CONFIG_MAX_LEVELS >= 2u */

/* --------------------------------------------------------------------------------------------- */
/* T12: the key or signature memory changed between Begin and End: End judges by the key Begin   */
/* saw, never accepts another message, and reads nothing outside what Begin checked              */
/* (wip/lms_audit.txt A01).                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTBind(void)
{
    SSFLMSContext_t ctx;
    const SSFLMSUTOneLeaf_t *c;
    uint8_t *sig;
    uint8_t *key;
    size_t i;
    uint8_t how;
#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
    const SSFLMSUTBind_t *b;

    for (i = 0; i < (sizeof(_utBind) / sizeof(_utBind[0])); i++)
    {
        b = &_utBind[i];
        /* Is the family enabled? */
        if (_UTFamilyOn(b->family) == false)
        {
            /* No, the key is refused */
            SSF_ASSERT(SSFLMSVerify(b->pub, b->pubLen, b->sig, b->sigLen, _utBindGood,
                                    sizeof(_utBindGood)) == false);
            continue;
        }
        /* One-shot: the genuine message only; the attacker's bytes in place are refused */
        SSF_ASSERT(SSFLMSVerify(b->pub, b->pubLen, b->sig, b->sigLen, _utBindGood,
                                sizeof(_utBindGood)));
        SSF_ASSERT(SSFLMSVerify(b->pub, b->pubLen, b->sig, b->sigLen, _utBindEvil,
                                sizeof(_utBindEvil)) == false);
        sig = _UTAtEnd(b->sig, b->sigLen);
        memcpy(&sig[b->swapOff], b->swap, b->swapLen);
        SSF_ASSERT(SSFLMSVerify(b->pub, b->pubLen, sig, b->sigLen, _utBindEvil,
                                sizeof(_utBindEvil)) == false);
        /* The attacker's key and signature do verify the attacker's message on their own */
        SSF_ASSERT(SSFLMSVerifyTree(b->swap, SSF_LMS_TREE_PUB_SIZE((b->family & 1u) ? 24u : 32u),
                                    &b->swap[SSF_LMS_TREE_PUB_SIZE((b->family & 1u) ? 24u : 32u)],
                                    b->swapLen -
                                    SSF_LMS_TREE_PUB_SIZE((b->family & 1u) ? 24u : 32u),
                                    _utBindEvil, sizeof(_utBindEvil)));

        /* Streamed: End checks against the key Begin saw. The attacker's message fails       */
        /* whatever is written over the key and signature afterwards; the genuine one fails    */
        /* only when the signature itself is changed (how 1 and 7)                             */
        for (how = 0u; how <= 8u; how++)
        {
            SSF_ASSERT(_UTBindCase(b, how, _utBindEvil, sizeof(_utBindEvil)) == false);
            SSF_ASSERT(_UTBindCase(b, how, _utBindGood, sizeof(_utBindGood)) ==
                       ((how != 1u) && (how != 7u)));
        }
    }
#endif /* SSF_LMS_CONFIG_MAX_LEVELS >= 2u */

    /* A bare tree: the key is the caller's pub, not needed after Begin; changed or cleared */
    for (i = 0; i < (sizeof(_utOneLeaf) / sizeof(_utOneLeaf[0])); i++)
    {
        c = &_utOneLeaf[i];
        if ((_UTFamilyOn(c->family) == false) || (c->h != 5u)) continue;

        for (how = 0u; how <= 4u; how++)
        {
            sig = _UTAtEnd(c->sig, c->sigLen);
            key = _UTKeyAtEnd(c->pub, c->pubLen);
            memset(&ctx, 0, sizeof(ctx));
            SSF_ASSERT(SSFLMSVerifyTreeBegin(&ctx, key, c->pubLen, sig, c->sigLen));
            if (how == 1u) key[3] = 0x77u;                              /* Unknown LMS type */
            if (how == 2u) key[3] = (uint8_t)(9u + (5u * c->family));   /* H5 becomes H25 */
            if (how == 3u) key[7] = (uint8_t)(1u + (4u * c->family));   /* W8 becomes W1 */
            if (how == 4u) memset(key, 0, c->pubLen);
            SSFLMSVerifyUpdate(&ctx, _utOneLeafMsg, sizeof(_utOneLeafMsg));
            SSF_ASSERT(SSFLMSVerifyEnd(&ctx));
            /* The signature changed after Begin: false */
            memset(&ctx, 0, sizeof(ctx));
            key = _UTKeyAtEnd(c->pub, c->pubLen);
            SSF_ASSERT(SSFLMSVerifyTreeBegin(&ctx, key, c->pubLen, sig, c->sigLen));
            /* q, or a path byte (C is not read again: Begin has hashed it) */
            if (how == 0u) { sig[3] ^= 0x01u; }
            else { sig[c->sigLen - how] ^= 0x10u; }
            SSFLMSVerifyUpdate(&ctx, _utOneLeafMsg, sizeof(_utOneLeafMsg));
            SSF_ASSERT(SSFLMSVerifyEnd(&ctx) == false);
        }
    }
}

#if (SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1) && (SSF_LMS_CONFIG_MAX_LEVELS >= 2u)
/* --------------------------------------------------------------------------------------------- */
/* Returns true if length n is one this test tries: the first bytes, around each field boundary  */
/* in marks[], and a spread in between.                                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _UTShortPick(size_t n, const size_t *marks, size_t marksLen)
{
    size_t i;

    if ((n < 24u) || ((n % 131u) == 0u)) return true;
    for (i = 0; i < marksLen; i++)
    {
        if (((n + 10u) >= marks[i]) && (n <= (marks[i] + 10u))) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* T13: keys and signatures cut short, each at the END of its buffer so that the ASan build sees */
/* a read past it (wip/lms_audit.txt A03).                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTShort(void)
{
    /* In the HSS signature: level 0's LMS type, the inner key, level 1 and its LMS type */
    static const size_t hssMarks[] = { _UT_L0 + _UT_LMS_TYPE(_UT_P_W8), _UT_TC1_PUB1, _UT_TC1_L1,
                                       _UT_TC1_L1 + _UT_LMS_TYPE(_UT_P_W8) };
    static const size_t treeMarks[] = { _UT_LMS_TYPE(_UT_P_W8) };
    size_t n;

    for (n = 0; n < sizeof(_utRfc8554Tc1Sig); n++)
    {
        if (_UTShortPick(n, hssMarks, sizeof(hssMarks) / sizeof(hssMarks[0])) == false) continue;
        SSF_ASSERT(_UTOneShot(true, _utRfc8554Tc1Pub, sizeof(_utRfc8554Tc1Pub),
                              _UTAtEnd(_utRfc8554Tc1Sig, n), n, _utRfc8554Tc1Msg,
                              sizeof(_utRfc8554Tc1Msg)) == false);
    }
    for (n = 0; n < sizeof(_utRfc8554Tc1Pub); n++)
    {
        SSF_ASSERT(_UTOneShot(true, _UTKeyAtEnd(_utRfc8554Tc1Pub, n), n, _utRfc8554Tc1Sig,
                              sizeof(_utRfc8554Tc1Sig), _utRfc8554Tc1Msg,
                              sizeof(_utRfc8554Tc1Msg)) == false);
    }
    for (n = 0; n < sizeof(_utRfc8554Tc1L1Sig); n++)
    {
        if (_UTShortPick(n, treeMarks, sizeof(treeMarks) / sizeof(treeMarks[0])) == false) continue;
        SSF_ASSERT(_UTOneShot(false, _utRfc8554Tc1L1Pub, sizeof(_utRfc8554Tc1L1Pub),
                              _UTAtEnd(_utRfc8554Tc1L1Sig, n), n, _utRfc8554Tc1Msg,
                              sizeof(_utRfc8554Tc1Msg)) == false);
    }
    for (n = 0; n < sizeof(_utRfc8554Tc1L1Pub); n++)
    {
        SSF_ASSERT(_UTOneShot(false, _UTKeyAtEnd(_utRfc8554Tc1L1Pub, n), n, _utRfc8554Tc1L1Sig,
                              sizeof(_utRfc8554Tc1L1Sig), _utRfc8554Tc1Msg,
                              sizeof(_utRfc8554Tc1Msg)) == false);
    }
}
#endif /* SHA-256 M32 and two levels */
#endif /* SSF_LMS_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssflms unit test.                                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFLMSUnitTest(void)
{
#if SSF_LMS_ENABLE
#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1
    _SSFLMSUTRfc8554();
#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
    _SSFLMSUTReject();
    _SSFLMSUTFlip();
#endif
    _SSFLMSUTEdges();
#endif /* SSF_LMS_CONFIG_ENABLE_SHA256_M32 */
    _SSFLMSUTRfc9858();
    _SSFLMSUTAcvp();
    _SSFLMSUTOracle();
    _SSFLMSUTStream();
    _SSFLMSUTSizes();
    _SSFLMSUTOneLeaf();
    _SSFLMSUTBind();
#if (SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1) && (SSF_LMS_CONFIG_MAX_LEVELS >= 2u)
    _SSFLMSUTShort();
#endif
#endif /* SSF_LMS_ENABLE */
}
#endif /* SSF_CONFIG_LMS_UNIT_TEST */
