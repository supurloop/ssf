/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* mldsa_cost.c                                                                                  */
/* Cost of an ML-DSA handshake in the TLS client (ssftlsc), for mldsa-cost.sh: replays one of    */
/* the unit test's ML-DSA handshake traces (unittest/_net/ssftlsc_ut_mldsa.h), with the client  */
/* key set as its seed or with no client key, calling a marker function before each pollOpen(). */
/* mldsa-cost.sh runs it under qemu-arm with one trace line per instruction and counts the lines */
/* after each marker: the instructions of each pollOpen() call, known by the state it starts in. */
/*                                                                                               */
/*   mldsa_cost 44 | 65 | 87 [nokey]                                                             */
/*                                                                                               */
/* The unit test file is included, not linked: the replay function is static there.              */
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
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS    */
/* OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF               */
/* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE    */
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,     */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <string.h>

/* One marker function per handshake state: mldsa-cost.sh finds their addresses with nm. Each   */
/* stores its own number, so no two have the same code and none is folded into another.       */
#define MC_MARKS 32u
volatile unsigned mldsaCostState;
#define MC_MARK(n) __attribute__((noinline)) void MldsaCostMark##n(void) { mldsaCostState = (n); }
MC_MARK(0) MC_MARK(1) MC_MARK(2) MC_MARK(3) MC_MARK(4) MC_MARK(5) MC_MARK(6) MC_MARK(7)
MC_MARK(8) MC_MARK(9) MC_MARK(10) MC_MARK(11) MC_MARK(12) MC_MARK(13) MC_MARK(14) MC_MARK(15)
MC_MARK(16) MC_MARK(17) MC_MARK(18) MC_MARK(19) MC_MARK(20) MC_MARK(21) MC_MARK(22) MC_MARK(23)
MC_MARK(24) MC_MARK(25) MC_MARK(26) MC_MARK(27) MC_MARK(28) MC_MARK(29) MC_MARK(30) MC_MARK(31)
#define MC_REF(n) MldsaCostMark##n
static void (*const _mcMarks[MC_MARKS])(void) = {
    MC_REF(0), MC_REF(1), MC_REF(2), MC_REF(3), MC_REF(4), MC_REF(5), MC_REF(6), MC_REF(7),
    MC_REF(8), MC_REF(9), MC_REF(10), MC_REF(11), MC_REF(12), MC_REF(13), MC_REF(14), MC_REF(15),
    MC_REF(16), MC_REF(17), MC_REF(18), MC_REF(19), MC_REF(20), MC_REF(21), MC_REF(22), MC_REF(23),
    MC_REF(24), MC_REF(25), MC_REF(26), MC_REF(27), MC_REF(28), MC_REF(29), MC_REF(30), MC_REF(31)
};
static void _MCMark(unsigned state)
{
    _mcMarks[(state < (MC_MARKS - 1u)) ? state : (MC_MARKS - 1u)]();
}
/* The end of the measured part */
__attribute__((noinline)) void MldsaCostEnd(void) { mldsaCostState = 0xFFFFu; }

#define SSF_TLSC_UT_MLDSA_POLL_HOOK(state) _MCMark((unsigned)(state))
#include "../../_net/ssftlsc_ut.c"

#if (SSF_TLSC_CONFIG_MLDSA != 2u) || (SSF_MLDSA_CONFIG_ENABLE_44 != 1) || \
    (SSF_MLDSA_CONFIG_ENABLE_65 != 1) || (SSF_MLDSA_CONFIG_ENABLE_87 != 1) || _UT_TLSC_PQ_ONLY
#error mldsa_cost.c needs all three ML-DSA sets, SSF_TLSC_CONFIG_MLDSA 2 and an X25519 share.
#endif

int main(int argc, char **argv)
{
    static const SSFTLSCUTMldsaTrace_t t44 =
        SSF_TLSC_UT_MLDSA_TRACE(44, 44, SSF_TLS_CS_AES_128_GCM_SHA256, 32u);
    static const SSFTLSCUTMldsaTrace_t t65 =
        SSF_TLSC_UT_MLDSA_TRACE(65, 65, SSF_TLS_CS_AES_256_GCM_SHA384, 48u);
    static const SSFTLSCUTMldsaTrace_t t87 =
        SSF_TLSC_UT_MLDSA_TRACE(87, 87, SSF_TLS_CS_AES_128_GCM_SHA256, 32u);
    const SSFTLSCUTMldsaTrace_t *tr = NULL;
    uint8_t keyForm = SSF_TLSC_UT_ML_SEED;
    uint8_t alert;

    if ((argc == 3) && (strcmp(argv[2], "nokey") == 0))
    {
        keyForm = SSF_TLSC_UT_ML_NO_KEY;
        argc = 2;
    }
    if (argc == 2)
    {
        if (strcmp(argv[1], "44") == 0) tr = &t44;
        else if (strcmp(argv[1], "65") == 0) tr = &t65;
        else if (strcmp(argv[1], "87") == 0) tr = &t87;
    }
    if (tr == NULL) { printf("usage: mldsa_cost 44|65|87 [nokey]\n"); return 2; }
    /* The marker numbers of the calls, for the script: a crypto step runs in the call that */
    /* completes the message that triggers it                                               */
    printf("states sh=%d cert=%d cv=%d fin=%d\n", (int)SSF_TLSC_HS_RECV_SH,
           (int)SSF_TLSC_HS_RECV_EE_CERT, (int)SSF_TLSC_HS_RECV_CV,
           (int)SSF_TLSC_HS_RECV_FIN_SEND_FIN);
    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(SSF_TLSC_UT_ML_NOW));
    alert = _UTMlReplay(tr, SSF_TLSC_UT_ML_INTACT, 0u, keyForm, 0u);
    MldsaCostEnd();
    SSFRTCDeInit();
    printf("mldsa_cost %s alert=%u\n", argv[1], alert);
    return (alert == 0u) ? 0 : 1;
}
