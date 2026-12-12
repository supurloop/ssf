/* libFuzzer harness: ssflms (LMS / HSS verification, RFC 8554 and RFC 9858) against its own
 * contract.
 *
 * Random bytes are never a valid signature, so the harness starts from the published test
 * vectors (RFC 8554 Appendix F test cases 1 and 2 as HSS, their two levels as bare LMS trees,
 * and the RFC 9858 SHA-256/192, SHAKE/192 and SHAKE/256 vectors for the enabled families) and
 * lets the fuzzer damage them. Every buffer handed to the module is a heap block of exactly its
 * length, so ASan sees any read past the end.
 *
 * Every byte of an LMS or HSS public key, signature and message feeds a hash the verifier
 * recomputes, so the oracle is exact: a verification passes if and only if nothing changed.
 *
 * Input: byte 0 bit 0 picks the mode, the other bits the vector (modulo the vectors present);
 * byte 1 is where the stream cuts the message; the rest is the mode's data.
 *
 *   0  Patches. Records of 4 bytes (target, offset low, offset high, xor value) change bytes of
 *      the public key (target 0), signature (1) or message (2, 3).
 *   1  Raw. The data, at any length, is the signature (byte 1 even) or the public key (odd)
 *      with the other parts genuine.
 *
 * Each case is verified one-shot and by Begin / Update / End with the message cut in two; the
 * two must agree with each other and with the oracle. Any disagreement aborts. Only
 * contract-legal arguments are passed, so a failed SSF_REQUIRE is a finding too.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#include "ssfport.h"
#include "ssflms.h"
#include "ssflms_ut_rfc8554.h"
#include "ssflms_ut_rfc9858.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "fuzz_lms: %s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); abort(); } } while (0)

typedef struct
{
    bool tree;                  /* Bare LMS (VerifyTree) rather than HSS */
    const uint8_t *pub;
    size_t pubLen;
    const uint8_t *sig;
    size_t sigLen;
    const uint8_t *msg;
    size_t msgLen;
} FZVec_t;

#define FZ_VEC(t, p, s, m) { (t), (p), sizeof(p), (s), sizeof(s), (m), sizeof(m) }

static const FZVec_t _vecs[] =
{
#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1
    FZ_VEC(false, _utRfc8554Tc1Pub, _utRfc8554Tc1Sig, _utRfc8554Tc1Msg),
    FZ_VEC(false, _utRfc8554Tc2Pub, _utRfc8554Tc2Sig, _utRfc8554Tc2Msg),
    FZ_VEC(true, _utRfc8554Tc1L0Pub, _utRfc8554Tc1L0Sig, _utRfc8554Tc1L1Pub),
    FZ_VEC(true, _utRfc8554Tc1L1Pub, _utRfc8554Tc1L1Sig, _utRfc8554Tc1Msg),
#endif
#if SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1
    FZ_VEC(false, _utRfc9858A1Pub, _utRfc9858A1Sig, _utRfc9858A1Msg),
#endif
#if SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1
    FZ_VEC(false, _utRfc9858A2Pub, _utRfc9858A2Sig, _utRfc9858A2Msg),
#endif
#if SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1
    FZ_VEC(false, _utRfc9858A3Pub, _utRfc9858A3Sig, _utRfc9858A3Msg),
#endif
};
#define FZ_VECS (sizeof(_vecs) / sizeof(_vecs[0]))

/* A heap copy of exactly len bytes (one byte when len is 0, never read) */
static uint8_t *_Dup(const uint8_t *src, size_t len)
{
    uint8_t *p = (uint8_t *)malloc((len != 0u) ? len : 1u);

    CHECK(p != NULL);
    if (len != 0u) memcpy(p, src, len);
    return p;
}

/* The one-shot and stream verdicts, which must agree */
static bool _Verify(const FZVec_t *v, const uint8_t *pub, size_t pubLen, const uint8_t *sig,
                    size_t sigLen, const uint8_t *msg, size_t msgLen, size_t cut)
{
    SSFLMSContext_t ctx;
    bool oneShot;
    bool stream;

    if (cut > msgLen) cut = msgLen;
    oneShot = v->tree ? SSFLMSVerifyTree(pub, pubLen, sig, sigLen, msg, msgLen) :
                        SSFLMSVerify(pub, pubLen, sig, sigLen, msg, msgLen);

    memset(&ctx, 0, sizeof(ctx));
    if (v->tree) (void)SSFLMSVerifyTreeBegin(&ctx, pub, pubLen, sig, sigLen);
    else (void)SSFLMSVerifyBegin(&ctx, pub, pubLen, sig, sigLen);
    SSFLMSVerifyUpdate(&ctx, msg, cut);
    SSFLMSVerifyUpdate(&ctx, &msg[cut], msgLen - cut);
    stream = SSFLMSVerifyEnd(&ctx);

    CHECK(oneShot == stream);
    return oneShot;
}

static void _Patches(const FZVec_t *v, uint8_t cut, const uint8_t *d, size_t n)
{
    uint8_t *pub = _Dup(v->pub, v->pubLen);
    uint8_t *sig = _Dup(v->sig, v->sigLen);
    uint8_t *msg = _Dup(v->msg, v->msgLen);
    bool same;
    size_t i;

    for (i = 0; (i + 4u) <= n; i += 4u)
    {
        size_t off = (size_t)d[i + 1u] | ((size_t)d[i + 2u] << 8);

        switch (d[i] & 3u)
        {
        case 0u: pub[off % v->pubLen] ^= d[i + 3u]; break;
        case 1u: sig[off % v->sigLen] ^= d[i + 3u]; break;
        default: msg[off % v->msgLen] ^= d[i + 3u]; break;
        }
    }
    same = (memcmp(pub, v->pub, v->pubLen) == 0) && (memcmp(sig, v->sig, v->sigLen) == 0) &&
           (memcmp(msg, v->msg, v->msgLen) == 0);
    CHECK(_Verify(v, pub, v->pubLen, sig, v->sigLen, msg, v->msgLen, cut) == same);
    free(pub);
    free(sig);
    free(msg);
}

static void _Raw(const FZVec_t *v, uint8_t flag, const uint8_t *d, size_t n)
{
    uint8_t *in = _Dup(d, n);
    uint8_t *msg = _Dup(v->msg, v->msgLen);
    bool same;

    if ((flag & 1u) == 0u)
    {
        same = (n == v->sigLen) && (memcmp(in, v->sig, n) == 0);
        CHECK(_Verify(v, v->pub, v->pubLen, in, n, msg, v->msgLen, flag) == same);
    }
    else
    {
        same = (n == v->pubLen) && (memcmp(in, v->pub, n) == 0);
        CHECK(_Verify(v, in, n, v->sig, v->sigLen, msg, v->msgLen, flag) == same);
    }
    free(in);
    free(msg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const FZVec_t *v;

    if ((FZ_VECS == 0u) || (size < 2u)) return 0;
    v = &_vecs[(data[0] >> 1) % FZ_VECS];
    if ((data[0] & 1u) == 0u) _Patches(v, data[1], &data[2], size - 2u);
    else _Raw(v, data[1], &data[2], size - 2u);
    return 0;
}
