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
    return SSFLMSVerify(_utPub, sizeof(_utRfc8554Tc1Pub), _utSig, sizeof(_utRfc8554Tc1Sig), _utMsg,
                        sizeof(_utRfc8554Tc1Msg));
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
/* T2: the rejection rules (lms_plan.txt 1.3), each on an otherwise valid Test Case 1.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSUTReject(void)
{
    static const uint32_t badLms[] = { 0u, 4u, 10u, 0x18u, 0xDDDDDDDDul, 0xFFFFFFFFul };
    static const uint32_t badOts[] = { 0u, 5u, 0x10u, 0xDDDDDDDDul, 0xFFFFFFFFul };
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
#endif /* SSF_LMS_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssflms unit test.                                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFLMSUnitTest(void)
{
#if SSF_LMS_ENABLE
    _SSFLMSUTRfc8554();
#if SSF_LMS_CONFIG_MAX_LEVELS >= 2u
    _SSFLMSUTReject();
    _SSFLMSUTFlip();
#endif
    _SSFLMSUTEdges();
#endif /* SSF_LMS_ENABLE */
}
#endif /* SSF_CONFIG_LMS_UNIT_TEST */
