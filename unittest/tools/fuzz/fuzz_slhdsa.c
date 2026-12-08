/* libFuzzer harness: ssfslhdsa (SLH-DSA verification, FIPS 205) against OpenSSL and against its
 * own contract.
 *
 * Random bytes are never a valid signature, and ssfslhdsa does not sign, so the harness has
 * OpenSSL make a key pair (from a fixed seed) and a deterministic signature for each enabled
 * parameter set once, and lets the fuzzer damage them. Every buffer handed to the module is a
 * heap block of exactly its length, so ASan sees any read past the end.
 *
 * Input: byte 0 modulo 3 picks the mode, byte 0 divided by 3 the parameter set (modulo the
 * enabled sets); byte 1 is a mode flag; the rest is the mode's data.
 *
 *   0  Patches. Records of 4 bytes (target, offset low, offset high, xor value) change bytes of
 *      the public key (target 0), signature (1), message (2) or context string (3). The result
 *      is verified by SSFSLHDSAVerify, by Begin / Update / End with the message cut at a point
 *      byte 1 picks, and by OpenSSL: all three must agree, and no patch at all must verify.
 *   1  Raw. The data, at any length, is given as the signature (byte 1 even) or as the public
 *      key (byte 1 odd) with the other part valid; SSF and OpenSSL must agree, and
 *      SSFSLHDSACheckPublicKey must accept exactly the right length.
 *   2  Stream. The data bytes are the lengths of the Update chunks (the last chunk takes what
 *      is left). Byte 1 bit 0 gives End a public key with one byte changed and bit 1 a
 *      signature whose R differs from the one given to Begin (bits 2..7 pick the byte). End
 *      must accept exactly when neither changed.
 *
 * Needs SSF_CONFIG_HAVE_OPENSSL 1 and OpenSSL 3.5 or later. Any disagreement aborts. Only
 * contract-legal arguments are passed, so a failed SSF_REQUIRE is a finding too.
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
#include "ssfslhdsa.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "fuzz_slhdsa: %s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); abort(); } } while (0)

#define FZ_MSG_SIZE (48u)
#define FZ_CTX_SIZE (8u)

typedef struct
{
    SSFSLHDSAParam_t p;
    const char *name;
    size_t n;
    size_t pkSize;
    size_t sigSize;
    uint8_t pk[SSF_SLHDSA_PK_SIZE_MAX];
    uint8_t sig[SSF_SLHDSA_SIG_SIZE_MAX];   /* Over _msg with the context string _ctx */
    EVP_SIGNATURE *alg;
} FZSet_t;

#define FZ_SET(p, name, n, pk, sig) { p, name, n, pk, sig, { 0 }, { 0 }, NULL }

static FZSet_t _sets[] =
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    FZ_SET(SSF_SLHDSA_PARAM_SHA2_128S, "SLH-DSA-SHA2-128s", 16u, SSF_SLHDSA_SHA2_128S_PK_SIZE,
           SSF_SLHDSA_SHA2_128S_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHA2_128F, "SLH-DSA-SHA2-128f", 16u, SSF_SLHDSA_SHA2_128F_PK_SIZE,
           SSF_SLHDSA_SHA2_128F_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHA2_192S, "SLH-DSA-SHA2-192s", 24u, SSF_SLHDSA_SHA2_192S_PK_SIZE,
           SSF_SLHDSA_SHA2_192S_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHA2_192F, "SLH-DSA-SHA2-192f", 24u, SSF_SLHDSA_SHA2_192F_PK_SIZE,
           SSF_SLHDSA_SHA2_192F_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHA2_256S, "SLH-DSA-SHA2-256s", 32u, SSF_SLHDSA_SHA2_256S_PK_SIZE,
           SSF_SLHDSA_SHA2_256S_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHA2_256F, "SLH-DSA-SHA2-256f", 32u, SSF_SLHDSA_SHA2_256F_PK_SIZE,
           SSF_SLHDSA_SHA2_256F_SIG_SIZE),
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    FZ_SET(SSF_SLHDSA_PARAM_SHAKE_128S, "SLH-DSA-SHAKE-128s", 16u,
           SSF_SLHDSA_SHAKE_128S_PK_SIZE, SSF_SLHDSA_SHAKE_128S_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHAKE_128F, "SLH-DSA-SHAKE-128f", 16u,
           SSF_SLHDSA_SHAKE_128F_PK_SIZE, SSF_SLHDSA_SHAKE_128F_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHAKE_192S, "SLH-DSA-SHAKE-192s", 24u,
           SSF_SLHDSA_SHAKE_192S_PK_SIZE, SSF_SLHDSA_SHAKE_192S_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHAKE_192F, "SLH-DSA-SHAKE-192f", 24u,
           SSF_SLHDSA_SHAKE_192F_PK_SIZE, SSF_SLHDSA_SHAKE_192F_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHAKE_256S, "SLH-DSA-SHAKE-256s", 32u,
           SSF_SLHDSA_SHAKE_256S_PK_SIZE, SSF_SLHDSA_SHAKE_256S_SIG_SIZE),
    FZ_SET(SSF_SLHDSA_PARAM_SHAKE_256F, "SLH-DSA-SHAKE-256f", 32u,
           SSF_SLHDSA_SHAKE_256F_PK_SIZE, SSF_SLHDSA_SHAKE_256F_SIG_SIZE),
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

/* SSF's verdict by the one-shot call and by the stream with the message cut at cut, which */
/* must agree                                                                               */
static bool _SSFVerify(const FZSet_t *s, const uint8_t *pk, size_t pkLen, const uint8_t *msg,
                       size_t msgLen, const uint8_t *ctx, size_t ctxLen, const uint8_t *sig,
                       size_t sigLen, size_t cut)
{
    SSFSLHDSAContext_t context;
    bool oneShot;
    bool stream = false;

    memset(&context, 0, sizeof(context));
    if (cut > msgLen) cut = msgLen;
    oneShot = SSFSLHDSAVerify(s->p, pk, pkLen, msg, msgLen, ctx, ctxLen, sig, sigLen);
    /* Did Begin take the lengths? */
    if (SSFSLHDSAVerifyBegin(&context, s->p, pk, pkLen, ctx, ctxLen, sig, sigLen))
    {
        /* Yes, the message in two parts */
        SSFSLHDSAVerifyUpdate(&context, msg, cut);
        SSFSLHDSAVerifyUpdate(&context, &msg[cut], msgLen - cut);
        stream = SSFSLHDSAVerifyEnd(&context, pk, pkLen, sig, sigLen);
    }
    CHECK(oneShot == stream);
    return oneShot;
}

static void _Patches(const FZSet_t *s, uint8_t flag, const uint8_t *d, size_t n)
{
    uint8_t *pk = _Dup(s->pk, s->pkSize);
    uint8_t *sig = _Dup(s->sig, s->sigSize);
    uint8_t *msg = _Dup(_msg, sizeof(_msg));
    uint8_t *ctx = _Dup(_ctx, sizeof(_ctx));
    bool changed;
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
        CHECK(SSFSLHDSACheckPublicKey(s->p, in, n) == (n == s->pkSize));
    }
    CHECK(ssf == ossl);
    free(in);
}

static void _Stream(const FZSet_t *s, uint8_t flag, const uint8_t *d, size_t n)
{
    SSFSLHDSAContext_t context;
    uint8_t *pk = _Dup(s->pk, s->pkSize);
    uint8_t *sig = _Dup(s->sig, s->sigSize);
    uint8_t *msg = _Dup(_msg, sizeof(_msg));
    size_t at = 0;
    size_t i;
    size_t take;

    memset(&context, 0, sizeof(context));
    CHECK(SSFSLHDSAVerifyBegin(&context, s->p, pk, s->pkSize, _ctx, sizeof(_ctx), sig,
                               s->sigSize));
    for (i = 0; i < n; i++)
    {
        take = d[i];
        if (take > (sizeof(_msg) - at)) take = sizeof(_msg) - at;
        SSFSLHDSAVerifyUpdate(&context, &msg[at], take);
        at += take;
    }
    SSFSLHDSAVerifyUpdate(&context, &msg[at], sizeof(_msg) - at);
    /* The key and R handed to End may differ from Begin's; End must notice */
    if ((flag & 1u) != 0u) pk[(flag >> 2) % s->pkSize] ^= 0x01u;
    if ((flag & 2u) != 0u) sig[(flag >> 2) % s->n] ^= 0x80u;
    CHECK(SSFSLHDSAVerifyEnd(&context, pk, s->pkSize, sig, s->sigSize) == ((flag & 3u) == 0u));
    free(pk);
    free(sig);
    free(msg);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    uint8_t seed[3u * 32u];
    EVP_PKEY_CTX *kctx;
    EVP_PKEY_CTX *sctx;
    EVP_PKEY *pkey;
    OSSL_PARAM params[3];
    size_t len;
    size_t i;
    int det = 1;

    (void)argc;
    (void)argv;
    for (i = 0; i < sizeof(_msg); i++) _msg[i] = (uint8_t)(i * 7u + 1u);
    for (i = 0; i < sizeof(_ctx); i++) _ctx[i] = (uint8_t)(0xC0u + i);
    for (i = 0; i < FZ_SETS; i++)
    {
        FZSet_t *s = &_sets[i];

        /* The key pair from SK.seed || SK.prf || PK.seed (3n bytes) */
        memset(seed, (int)(0x30u + i), sizeof(seed));
        s->alg = EVP_SIGNATURE_fetch(NULL, s->name, NULL);
        CHECK(s->alg != NULL);
        kctx = EVP_PKEY_CTX_new_from_name(NULL, s->name, NULL);
        pkey = NULL;
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, seed,
                                                      3u * s->n);
        params[1] = OSSL_PARAM_construct_end();
        CHECK((kctx != NULL) && (EVP_PKEY_keygen_init(kctx) == 1) &&
              (EVP_PKEY_CTX_set_params(kctx, params) == 1) &&
              (EVP_PKEY_generate(kctx, &pkey) == 1));
        EVP_PKEY_CTX_free(kctx);
        CHECK(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, s->pk,
                                              sizeof(s->pk), &len) == 1);
        CHECK(len == s->pkSize);
        /* A deterministic signature over _msg with the context string _ctx */
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, _ctx,
                                                      sizeof(_ctx));
        params[1] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
        params[2] = OSSL_PARAM_construct_end();
        sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        CHECK((sctx != NULL) && (EVP_PKEY_sign_message_init(sctx, s->alg, params) == 1));
        len = s->sigSize;
        CHECK((EVP_PKEY_sign(sctx, s->sig, &len, _msg, sizeof(_msg)) == 1) &&
              (len == s->sigSize));
        EVP_PKEY_CTX_free(sctx);
        EVP_PKEY_free(pkey);
        CHECK(SSFSLHDSAVerify(s->p, s->pk, s->pkSize, _msg, sizeof(_msg), _ctx, sizeof(_ctx),
                              s->sig, s->sigSize));
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const FZSet_t *s;

    if ((size < 2u) || (FZ_SETS == 0u)) return 0;
    s = &_sets[(data[0] / 3u) % FZ_SETS];
    switch (data[0] % 3u)
    {
    case 0u: _Patches(s, data[1], &data[2], size - 2u); break;
    case 1u: _Raw(s, data[1], &data[2], size - 2u); break;
    default: _Stream(s, data[1], &data[2], size - 2u); break;
    }
    return 0;
}
