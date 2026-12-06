/* libFuzzer harness: ssfmldsa (ML-DSA, FIPS 204) against OpenSSL and against its own contract.
 *
 * Random bytes are never a valid signature, so the harness starts from a valid key pair and
 * signature for each enabled parameter set (made once from a fixed seed) and lets the fuzzer
 * damage them. Every buffer handed to the module is a heap block of exactly its length, so
 * ASan sees any read past the end.
 *
 * Input: byte 0 bits 0..1 pick the mode, the other bits the parameter set (modulo the enabled
 * sets); byte 1 is a mode flag; the rest is the mode's data.
 *
 *   0  Patches. Records of 4 bytes (target, offset low, offset high, xor value) change bytes of
 *      the public key (target 0), signature (1), message (2) or context string (3). The result
 *      is verified by SSFMLDSAVerify, by Begin / Update / End with the message cut at a point
 *      byte 1 picks, by MuEnd + SSFMLDSAVerifyMu, and by OpenSSL: all four must agree, and no
 *      patch at all must verify.
 *   1  Raw. The data, at any length, is given as the signature (byte 1 even) or as the public
 *      key (byte 1 odd) with the other part valid; SSF and OpenSSL must agree.
 *   2  Signing. Data: a 32-byte seed, then a context string of byte 1 bytes, then the message.
 *      The keys from the seed must equal OpenSSL's, pass SSFMLDSACheckSecretKey, the
 *      deterministic signature must equal OpenSSL's byte for byte, SSFMLDSASignFromSeed's
 *      hedged signature must verify, and OpenSSL must verify it too.
 *   3  Secret key. Records of 3 bytes (offset low, offset high, xor value) change bytes of the
 *      expanded secret key. SSFMLDSACheckSecretKey must accept it exactly when nothing outside
 *      the K field (bytes 32..63) changed. A signing call that refuses must leave a zero
 *      signature; one made with an accepted key must verify.
 *
 * Needs SSF_CONFIG_HAVE_OPENSSL 1, OpenSSL 3.5 or later, and SSF_MLDSA_CONFIG_ENABLE_SIGN 1.
 * Any disagreement aborts. Only contract-legal arguments are passed, so a failed SSF_REQUIRE is
 * a finding too.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include "ssfport.h"
#include "ssfmldsa.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "fuzz_mldsa: %s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); abort(); } } while (0)

#define FZ_MSG_SIZE (48u)
#define FZ_CTX_SIZE (8u)

typedef struct
{
    SSFMLDSAParam_t p;
    const char *name;
    size_t pkSize;
    size_t skSize;
    size_t sigSize;
    uint8_t pk[SSF_MLDSA_MAX_PK_SIZE];
    uint8_t sk[SSF_MLDSA_MAX_SK_SIZE];
    uint8_t sig[SSF_MLDSA_MAX_SIG_SIZE];    /* Over _msg with the context string _ctx */
    EVP_SIGNATURE *alg;
} FZSet_t;

static FZSet_t _sets[] =
{
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    { SSF_MLDSA_PARAM_44, "ML-DSA-44", SSF_MLDSA_44_PK_SIZE, SSF_MLDSA_44_SK_SIZE,
      SSF_MLDSA_44_SIG_SIZE, { 0 }, { 0 }, { 0 }, NULL },
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    { SSF_MLDSA_PARAM_65, "ML-DSA-65", SSF_MLDSA_65_PK_SIZE, SSF_MLDSA_65_SK_SIZE,
      SSF_MLDSA_65_SIG_SIZE, { 0 }, { 0 }, { 0 }, NULL },
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    { SSF_MLDSA_PARAM_87, "ML-DSA-87", SSF_MLDSA_87_PK_SIZE, SSF_MLDSA_87_SK_SIZE,
      SSF_MLDSA_87_SIG_SIZE, { 0 }, { 0 }, { 0 }, NULL },
#endif
};
#define FZ_SETS (sizeof(_sets) / sizeof(_sets[0]))

static uint8_t _msg[FZ_MSG_SIZE];
static uint8_t _ctx[FZ_CTX_SIZE];

/* A heap copy of exactly len bytes (one byte when len is 0, never read) */
static uint8_t *_Dup(const uint8_t *src, size_t len)
{
    uint8_t *p = (uint8_t *)malloc((len != 0u) ? len : 1u);

    CHECK(p != NULL);
    if (len != 0u) memcpy(p, src, len);
    return p;
}

/* OpenSSL's verdict; a public key OpenSSL will not load is a rejection */
static bool _OSSLVerify(const FZSet_t *s, const uint8_t *pk, size_t pkLen, const uint8_t *msg,
                        size_t msgLen, const uint8_t *ctx, size_t ctxLen, const uint8_t *sig,
                        size_t sigLen)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, s->name, NULL);
    EVP_PKEY_CTX *vctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    bool ok = false;

    CHECK((kctx != NULL) && (EVP_PKEY_fromdata_init(kctx) == 1));
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pk, pkLen);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1)
    {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                      (void *)ctx, ctxLen);
        vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        CHECK((vctx != NULL) && (EVP_PKEY_verify_message_init(vctx, s->alg, params) == 1));
        ok = (EVP_PKEY_verify(vctx, sig, sigLen, msg, msgLen) == 1);
        EVP_PKEY_CTX_free(vctx);
    }
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    return ok;
}

/* SSF's verdict by all three interfaces, which must agree */
static bool _SSFVerify(const FZSet_t *s, const uint8_t *pk, size_t pkLen, const uint8_t *msg,
                       size_t msgLen, const uint8_t *ctx, size_t ctxLen, const uint8_t *sig,
                       size_t sigLen, size_t cut)
{
    SSFMLDSAContext_t context;
    uint8_t mu[SSF_MLDSA_MU_SIZE];
    bool oneShot;
    bool stream;
    bool viaMu;

    if (cut > msgLen) cut = msgLen;
    oneShot = SSFMLDSAVerify(s->p, pk, pkLen, msg, msgLen, ctx, ctxLen, sig, sigLen);

    SSFMLDSAVerifyBegin(&context, s->p, pk, pkLen, ctx, ctxLen);
    SSFMLDSAUpdate(&context, msg, cut);
    SSFMLDSAUpdate(&context, &msg[cut], msgLen - cut);
    stream = SSFMLDSAVerifyEnd(&context, pk, pkLen, sig, sigLen);

    SSFMLDSAVerifyBegin(&context, s->p, pk, pkLen, ctx, ctxLen);
    SSFMLDSAUpdate(&context, msg, msgLen);
    SSFMLDSAMuEnd(&context, mu);
    viaMu = SSFMLDSAVerifyMu(s->p, pk, pkLen, mu, sig, sigLen);

    CHECK(oneShot == stream);
    CHECK(oneShot == viaMu);
    return oneShot;
}

static void _Patches(const FZSet_t *s, uint8_t flag, const uint8_t *d, size_t n)
{
    uint8_t *pk = _Dup(s->pk, s->pkSize);
    uint8_t *sig = _Dup(s->sig, s->sigSize);
    uint8_t *msg = _Dup(_msg, sizeof(_msg));
    uint8_t *ctx = _Dup(_ctx, sizeof(_ctx));
    bool changed = false;
    bool ssf;
    size_t i;

    for (i = 0; (i + 4u) <= n; i += 4u)
    {
        size_t off = (size_t)d[i + 1u] | ((size_t)d[i + 2u] << 8);

        switch (d[i] & 3u)
        {
        case 0u: pk[off % s->pkSize] ^= d[i + 3u]; break;
        case 1u: sig[off % s->sigSize] ^= d[i + 3u]; break;
        case 2u: msg[off % sizeof(_msg)] ^= d[i + 3u]; break;
        default: ctx[off % sizeof(_ctx)] ^= d[i + 3u]; break;
        }
    }
    changed = (memcmp(pk, s->pk, s->pkSize) != 0) || (memcmp(sig, s->sig, s->sigSize) != 0) ||
              (memcmp(msg, _msg, sizeof(_msg)) != 0) || (memcmp(ctx, _ctx, sizeof(_ctx)) != 0);

    ssf = _SSFVerify(s, pk, s->pkSize, msg, sizeof(_msg), ctx, sizeof(_ctx), sig, s->sigSize,
                     flag);
    CHECK(ssf == _OSSLVerify(s, pk, s->pkSize, msg, sizeof(_msg), ctx, sizeof(_ctx), sig,
                             s->sigSize));
    if (!changed) CHECK(ssf);
    free(pk);
    free(sig);
    free(msg);
    free(ctx);
}

static void _Raw(const FZSet_t *s, uint8_t flag, const uint8_t *d, size_t n)
{
    uint8_t *in = _Dup(d, n);
    bool ssf;
    bool ossl;

    if ((flag & 1u) == 0u)
    {
        ssf = _SSFVerify(s, s->pk, s->pkSize, _msg, sizeof(_msg), _ctx, sizeof(_ctx), in, n, 7u);
        ossl = _OSSLVerify(s, s->pk, s->pkSize, _msg, sizeof(_msg), _ctx, sizeof(_ctx), in, n);
    }
    else
    {
        ssf = _SSFVerify(s, in, n, _msg, sizeof(_msg), _ctx, sizeof(_ctx), s->sig, s->sigSize,
                         7u);
        ossl = _OSSLVerify(s, in, n, _msg, sizeof(_msg), _ctx, sizeof(_ctx), s->sig,
                           s->sigSize);
        CHECK(SSFMLDSACheckPublicKey(s->p, in, n) == (n == s->pkSize));
    }
    CHECK(ssf == ossl);
    free(in);
}

static void _Sign(const FZSet_t *s, uint8_t flag, const uint8_t *d, size_t n)
{
    uint8_t seed[SSF_MLDSA_SEED_SIZE] = { 0 };
    uint8_t *pk = (uint8_t *)malloc(s->pkSize);
    uint8_t *sk = (uint8_t *)malloc(s->skSize);
    uint8_t *sig = (uint8_t *)malloc(s->sigSize);
    uint8_t *ref = (uint8_t *)malloc(s->skSize + s->sigSize);
    uint8_t *ctx;
    uint8_t *msg;
    size_t ctxLen = flag;
    size_t msgLen;
    size_t len;
    int det = 1;
    EVP_PKEY_CTX *kctx;
    EVP_PKEY_CTX *sctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[3];

    CHECK((pk != NULL) && (sk != NULL) && (sig != NULL) && (ref != NULL));
    len = (n < sizeof(seed)) ? n : sizeof(seed);
    memcpy(seed, d, len);
    d += len;
    n -= len;
    if (ctxLen > n) ctxLen = n;
    ctx = _Dup(d, ctxLen);
    msgLen = n - ctxLen;
    msg = _Dup(&d[ctxLen], msgLen);

    SSFMLDSAExpandKey(s->p, seed, pk, s->pkSize, sk, s->skSize);
    CHECK(SSFMLDSACheckSecretKey(s->p, sk, s->skSize));

    /* OpenSSL's keys from the same seed */
    kctx = EVP_PKEY_CTX_new_from_name(NULL, s->name, NULL);
    CHECK((kctx != NULL) && (EVP_PKEY_fromdata_init(kctx) == 1));
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed,
                                                  sizeof(seed));
    params[1] = OSSL_PARAM_construct_end();
    CHECK(EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1);
    EVP_PKEY_CTX_free(kctx);
    CHECK(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, ref, s->pkSize,
                                          &len) == 1);
    CHECK((len == s->pkSize) && (memcmp(ref, pk, len) == 0));
    CHECK(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, ref, s->skSize,
                                          &len) == 1);
    CHECK((len == s->skSize) && (memcmp(ref, sk, len) == 0));

    /* Deterministic signatures are identical */
    CHECK(SSFMLDSASignDeterministic(s->p, sk, s->skSize, msg, msgLen, ctx, ctxLen, sig,
                                    s->sigSize));
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx,
                                                  ctxLen);
    params[1] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    params[2] = OSSL_PARAM_construct_end();
    sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    CHECK((sctx != NULL) && (EVP_PKEY_sign_message_init(sctx, s->alg, params) == 1));
    len = s->sigSize;
    CHECK(EVP_PKEY_sign(sctx, ref, &len, msg, msgLen) == 1);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    CHECK((len == s->sigSize) && (memcmp(ref, sig, len) == 0));
    CHECK(_SSFVerify(s, pk, s->pkSize, msg, msgLen, ctx, ctxLen, sig, s->sigSize, msgLen / 2u));

    /* A hedged signature from the seed verifies on both sides */
    CHECK(SSFMLDSASignFromSeed(s->p, seed, msg, msgLen, ctx, ctxLen, sig, s->sigSize));
    CHECK(SSFMLDSAVerify(s->p, pk, s->pkSize, msg, msgLen, ctx, ctxLen, sig, s->sigSize));
    CHECK(_OSSLVerify(s, pk, s->pkSize, msg, msgLen, ctx, ctxLen, sig, s->sigSize));

    free(pk);
    free(sk);
    free(sig);
    free(ref);
    free(ctx);
    free(msg);
}

static void _SecretKey(const FZSet_t *s, const uint8_t *d, size_t n)
{
    uint8_t *sk = _Dup(s->sk, s->skSize);
    uint8_t *sig = (uint8_t *)malloc(s->sigSize);
    bool same;
    bool ok;
    bool signedOk;
    size_t i;

    CHECK(sig != NULL);
    for (i = 0; (i + 3u) <= n; i += 3u)
    {
        sk[((size_t)d[i] | ((size_t)d[i + 1u] << 8)) % s->skSize] ^= d[i + 2u];
    }
    /* Layout: rho (32), K (32), tr (64), s1, s2, t0. Every value of K is a valid key. */
    same = (memcmp(sk, s->sk, 32u) == 0) &&
           (memcmp(&sk[64], &s->sk[64], s->skSize - 64u) == 0);

    ok = SSFMLDSACheckSecretKey(s->p, sk, s->skSize);
    CHECK(ok == same);

    memset(sig, 0xA5, s->sigSize);
    signedOk = SSFMLDSASignDeterministic(s->p, sk, s->skSize, _msg, sizeof(_msg), _ctx,
                                         sizeof(_ctx), sig, s->sigSize);
    if (!signedOk)
    {
        for (i = 0; i < s->sigSize; i++) CHECK(sig[i] == 0u);
        CHECK(!ok);
    }
    if (ok)
    {
        CHECK(signedOk);
        CHECK(SSFMLDSAVerify(s->p, s->pk, s->pkSize, _msg, sizeof(_msg), _ctx, sizeof(_ctx),
                             sig, s->sigSize));
    }
    free(sk);
    free(sig);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    uint8_t seed[SSF_MLDSA_SEED_SIZE];
    size_t i;

    (void)argc;
    (void)argv;
    for (i = 0; i < sizeof(_msg); i++) _msg[i] = (uint8_t)(i * 7u + 1u);
    for (i = 0; i < sizeof(_ctx); i++) _ctx[i] = (uint8_t)(0xC0u + i);
    for (i = 0; i < FZ_SETS; i++)
    {
        FZSet_t *s = &_sets[i];

        memset(seed, (int)(0x30u + i), sizeof(seed));
        s->alg = EVP_SIGNATURE_fetch(NULL, s->name, NULL);
        CHECK(s->alg != NULL);
        SSFMLDSAExpandKey(s->p, seed, s->pk, s->pkSize, s->sk, s->skSize);
        CHECK(SSFMLDSASignDeterministic(s->p, s->sk, s->skSize, _msg, sizeof(_msg), _ctx,
                                        sizeof(_ctx), s->sig, s->sigSize));
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const FZSet_t *s;

    if (size < 2u) return 0;
    s = &_sets[(data[0] >> 2) % FZ_SETS];
    switch (data[0] & 3u)
    {
    case 0u: _Patches(s, data[1], &data[2], size - 2u); break;
    case 1u: _Raw(s, data[1], &data[2], size - 2u); break;
    case 2u: _Sign(s, data[1], &data[2], size - 2u); break;
    default: _SecretKey(s, &data[2], size - 2u); break;
    }
    return 0;
}
