/* libFuzzer harness: ssfmlkem (ML-KEM, FIPS 203) decapsulation and key checks against OpenSSL
 * and against references written from the standard.
 *
 * Random bytes are rarely a well-formed key, so the harness starts from a key pair per enabled
 * parameter set, expanded from a fixed seed by SSF and by OpenSSL (the two must be equal), and
 * an OpenSSL encapsulation to it made with a fixed m (ikme). The fuzzer damages them. Every
 * buffer handed to the module is a heap block of exactly its length, so ASan sees any read past
 * the end.
 *
 * Input: byte 0 bits 0..1 pick the mode, the other bits the parameter set (modulo the enabled
 * sets); the rest is the mode's data.
 *
 *   0  Ciphertext patches. Records of 3 bytes (offset low, offset high, xor value) change the
 *      ciphertext. SSFMLKEMDecaps, SSFMLKEMDecapsFromSeed and OpenSSL must return the same
 *      key; it is the encapsulated key exactly when nothing changed (implicit rejection
 *      otherwise, FIPS 203 6.3).
 *   1  Raw ciphertext of any length. At the set's length both SSF calls succeed and match
 *      OpenSSL; at any other length both refuse with a zero key.
 *   2  Encapsulation-key patches. SSFMLKEMCheckEncapsKey, SSFMLKEMEncaps and OpenSSL's import
 *      must all follow the FIPS 203 7.2 modulus check written out here (every 12-bit
 *      coefficient below q); a refused Encaps leaves zero outputs.
 *   3  Decapsulation-key patches. SSFMLKEMCheckDecapsKey and SSFMLKEMDecaps must accept the key
 *      exactly when the bytes the 7.3 hash check covers (ek and H(ek)) are unchanged; an
 *      accepted key decapsulates like OpenSSL does with the same key when OpenSSL imports it
 *      (it also refuses an s that no longer matches ek, which 7.3 does not ask for, so only an
 *      unchanged s must import), and a change to z alone leaves the genuine key.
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
#include "ssfmlkem.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "fuzz_mlkem: %s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); abort(); } } while (0)

#define FZ_MAX_EK (SSF_MLKEM_1024_EK_SIZE)
#define FZ_MAX_DK (SSF_MLKEM_1024_DK_SIZE)
#define FZ_MAX_CT (SSF_MLKEM_1024_CT_SIZE)

typedef struct
{
    SSFMLKEMParam_t p;
    const char *name;
    size_t k;
    size_t ekSize;
    size_t dkSize;
    size_t ctSize;
    uint8_t seed[SSF_MLKEM_SEED_SIZE];
    uint8_t ek[FZ_MAX_EK];
    uint8_t dk[FZ_MAX_DK];
    uint8_t ct[FZ_MAX_CT];                  /* OpenSSL's encapsulation to ek */
    uint8_t key[SSF_MLKEM_SHARED_SIZE];     /* Its shared secret */
} FZSet_t;

static FZSet_t _sets[] =
{
#if SSF_MLKEM_CONFIG_ENABLE_512 == 1
    { SSF_MLKEM_PARAM_512, "ML-KEM-512", 2u, SSF_MLKEM_512_EK_SIZE, SSF_MLKEM_512_DK_SIZE,
      SSF_MLKEM_512_CT_SIZE, { 0 }, { 0 }, { 0 }, { 0 }, { 0 } },
#endif
#if SSF_MLKEM_CONFIG_ENABLE_768 == 1
    { SSF_MLKEM_PARAM_768, "ML-KEM-768", 3u, SSF_MLKEM_768_EK_SIZE, SSF_MLKEM_768_DK_SIZE,
      SSF_MLKEM_768_CT_SIZE, { 0 }, { 0 }, { 0 }, { 0 }, { 0 } },
#endif
#if SSF_MLKEM_CONFIG_ENABLE_1024 == 1
    { SSF_MLKEM_PARAM_1024, "ML-KEM-1024", 4u, SSF_MLKEM_1024_EK_SIZE, SSF_MLKEM_1024_DK_SIZE,
      SSF_MLKEM_1024_CT_SIZE, { 0 }, { 0 }, { 0 }, { 0 }, { 0 } },
#endif
};
#define FZ_SETS (sizeof(_sets) / sizeof(_sets[0]))

/* A heap copy of exactly len bytes (one byte when len is 0, never read) */
static uint8_t *_Dup(const uint8_t *src, size_t len)
{
    uint8_t *p = (uint8_t *)malloc((len != 0u) ? len : 1u);

    CHECK(p != NULL);
    if (len != 0u) memcpy(p, src, len);
    return p;
}

static bool _IsZero(const uint8_t *b, size_t len)
{
    uint8_t acc = 0;
    size_t i;

    for (i = 0; i < len; i++) acc |= b[i];
    return acc == 0u;
}

/* An OpenSSL key from one parameter (seed, pub or priv); NULL if OpenSSL refuses it */
static EVP_PKEY *_OSSLKey(const FZSet_t *s, const char *param, const uint8_t *b, size_t len,
                          int selection)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, s->name, NULL);
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];

    CHECK((kctx != NULL) && (EVP_PKEY_fromdata_init(kctx) == 1));
    params[0] = OSSL_PARAM_construct_octet_string(param, (void *)b, len);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(kctx, &pkey, selection, params) != 1) pkey = NULL;
    EVP_PKEY_CTX_free(kctx);
    return pkey;
}

/* OpenSSL's decapsulation of c (exactly cLen bytes); false if it refuses */
static bool _OSSLDecaps(EVP_PKEY *pkey, const uint8_t *c, size_t cLen,
                        uint8_t keyOut[SSF_MLKEM_SHARED_SIZE])
{
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    size_t keyLen = SSF_MLKEM_SHARED_SIZE;
    bool ok;

    CHECK((dctx != NULL) && (EVP_PKEY_decapsulate_init(dctx, NULL) == 1));
    ok = (EVP_PKEY_decapsulate(dctx, keyOut, &keyLen, c, cLen) == 1);
    EVP_PKEY_CTX_free(dctx);
    if (ok) CHECK(keyLen == SSF_MLKEM_SHARED_SIZE);
    return ok;
}

/* FIPS 203 7.2: every 12-bit coefficient of the first 384k bytes (of ek, or of s) is below q */
static bool _RefCoeffsOk(const FZSet_t *s, const uint8_t *b12)
{
    size_t i;

    for (i = 0; i < (384u * s->k); i += 3u)
    {
        uint16_t a = (uint16_t)(b12[i] | ((b12[i + 1u] & 0x0Fu) << 8));
        uint16_t b = (uint16_t)((b12[i + 1u] >> 4) | (b12[i + 2u] << 4));

        if ((a >= SSF_MLKEM_Q) || (b >= SSF_MLKEM_Q)) return false;
    }
    return true;
}

static void _Setup(void)
{
    static bool done = false;
    size_t i;
    size_t j;

    if (done) return;
    done = true;
    for (i = 0; i < FZ_SETS; i++)
    {
        FZSet_t *s = &_sets[i];
        EVP_PKEY *pkey;
        EVP_PKEY_CTX *ectx;
        OSSL_PARAM params[2];
        uint8_t m[32];
        uint8_t osslEk[FZ_MAX_EK];
        size_t len;

        for (j = 0; j < sizeof(s->seed); j++) s->seed[j] = (uint8_t)(0x5Au + (j * 7u) + i);
        for (j = 0; j < sizeof(m); j++) m[j] = (uint8_t)(0xA5u ^ (j * 3u) ^ i);
        SSFMLKEMExpandKey(s->p, s->seed, s->ek, s->ekSize, s->dk, s->dkSize);

        /* OpenSSL expands the same seed to the same encapsulation key */
        pkey = _OSSLKey(s, OSSL_PKEY_PARAM_ML_KEM_SEED, s->seed, sizeof(s->seed),
                        EVP_PKEY_KEYPAIR);
        CHECK(pkey != NULL);
        len = sizeof(osslEk);
        CHECK(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, osslEk,
                                              sizeof(osslEk), &len) == 1);
        CHECK((len == s->ekSize) && (memcmp(osslEk, s->ek, len) == 0));

        /* A deterministic encapsulation to it */
        ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m, sizeof(m));
        params[1] = OSSL_PARAM_construct_end();
        CHECK((ectx != NULL) && (EVP_PKEY_encapsulate_init(ectx, params) == 1));
        len = s->ctSize;
        j = sizeof(s->key);
        CHECK(EVP_PKEY_encapsulate(ectx, s->ct, &len, s->key, &j) == 1);
        CHECK((len == s->ctSize) && (j == sizeof(s->key)));
        EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(pkey);
    }
}

/* SSF's two decapsulation calls, which must agree; returns the verdict */
static bool _SSFDecaps(const FZSet_t *s, const uint8_t *dk, const uint8_t *c, size_t cLen,
                       uint8_t keyOut[SSF_MLKEM_SHARED_SIZE])
{
    uint8_t *seed = _Dup(s->seed, sizeof(s->seed));
    uint8_t fromSeed[SSF_MLKEM_SHARED_SIZE];
    bool ok;
    bool okSeed;

    memset(keyOut, 0xEE, SSF_MLKEM_SHARED_SIZE);
    memset(fromSeed, 0xEE, sizeof(fromSeed));
    ok = SSFMLKEMDecaps(s->p, dk, s->dkSize, c, cLen, keyOut);
    okSeed = SSFMLKEMDecapsFromSeed(s->p, seed, c, cLen, fromSeed);
    if (!ok) CHECK(_IsZero(keyOut, SSF_MLKEM_SHARED_SIZE));
    if (!okSeed) CHECK(_IsZero(fromSeed, sizeof(fromSeed)));
    /* The seed's expanded key is the genuine one, so only a changed dk may split the two */
    if (memcmp(dk, s->dk, s->dkSize) == 0)
    {
        CHECK(ok == okSeed);
        CHECK(memcmp(keyOut, fromSeed, sizeof(fromSeed)) == 0);
    }
    free(seed);
    return ok;
}

static void _CtPatches(const FZSet_t *s, const uint8_t *d, size_t n)
{
    uint8_t *dk = _Dup(s->dk, s->dkSize);
    uint8_t *c = _Dup(s->ct, s->ctSize);
    uint8_t key[SSF_MLKEM_SHARED_SIZE];
    uint8_t ossl[SSF_MLKEM_SHARED_SIZE];
    EVP_PKEY *pkey;
    size_t i;

    for (i = 0; (i + 3u) <= n; i += 3u)
    {
        c[((size_t)d[i] | ((size_t)d[i + 1u] << 8)) % s->ctSize] ^= d[i + 2u];
    }
    CHECK(_SSFDecaps(s, dk, c, s->ctSize, key));
    pkey = _OSSLKey(s, OSSL_PKEY_PARAM_ML_KEM_SEED, s->seed, sizeof(s->seed), EVP_PKEY_KEYPAIR);
    CHECK(pkey != NULL);
    CHECK(_OSSLDecaps(pkey, c, s->ctSize, ossl));
    CHECK(memcmp(key, ossl, sizeof(key)) == 0);
    CHECK((memcmp(c, s->ct, s->ctSize) == 0) == (memcmp(key, s->key, sizeof(key)) == 0));
    EVP_PKEY_free(pkey);
    free(dk);
    free(c);
}

static void _CtRaw(const FZSet_t *s, const uint8_t *d, size_t n)
{
    uint8_t *dk = _Dup(s->dk, s->dkSize);
    uint8_t *c = _Dup(d, n);
    uint8_t key[SSF_MLKEM_SHARED_SIZE];
    uint8_t ossl[SSF_MLKEM_SHARED_SIZE];
    EVP_PKEY *pkey;
    bool ok;

    ok = _SSFDecaps(s, dk, c, n, key);
    CHECK(ok == (n == s->ctSize));
    if (ok)
    {
        pkey = _OSSLKey(s, OSSL_PKEY_PARAM_ML_KEM_SEED, s->seed, sizeof(s->seed),
                        EVP_PKEY_KEYPAIR);
        CHECK(pkey != NULL);
        CHECK(_OSSLDecaps(pkey, c, n, ossl));
        CHECK(memcmp(key, ossl, sizeof(key)) == 0);
        EVP_PKEY_free(pkey);
    }
    free(dk);
    free(c);
}

static void _EkPatches(const FZSet_t *s, const uint8_t *d, size_t n)
{
    uint8_t *ek = _Dup(s->ek, s->ekSize);
    uint8_t ct[FZ_MAX_CT];
    uint8_t key[SSF_MLKEM_SHARED_SIZE];
    EVP_PKEY *pkey;
    bool ref;
    bool ok;
    size_t i;

    for (i = 0; (i + 3u) <= n; i += 3u)
    {
        ek[((size_t)d[i] | ((size_t)d[i + 1u] << 8)) % s->ekSize] ^= d[i + 2u];
    }
    ref = _RefCoeffsOk(s, ek);
    CHECK(SSFMLKEMCheckEncapsKey(s->p, ek, s->ekSize) == ref);
    pkey = _OSSLKey(s, OSSL_PKEY_PARAM_PUB_KEY, ek, s->ekSize, EVP_PKEY_PUBLIC_KEY);
    CHECK((pkey != NULL) == ref);
    EVP_PKEY_free(pkey);

    memset(ct, 0xEE, sizeof(ct));
    memset(key, 0xEE, sizeof(key));
    ok = SSFMLKEMEncaps(s->p, ek, s->ekSize, ct, s->ctSize, key);
    CHECK(ok == ref);
    if (!ok) CHECK(_IsZero(ct, s->ctSize) && _IsZero(key, sizeof(key)));
    free(ek);
}

static void _DkPatches(const FZSet_t *s, const uint8_t *d, size_t n)
{
    uint8_t *dk = _Dup(s->dk, s->dkSize);
    uint8_t *c = _Dup(s->ct, s->ctSize);
    uint8_t key[SSF_MLKEM_SHARED_SIZE];
    uint8_t ossl[SSF_MLKEM_SHARED_SIZE];
    const size_t ekAt = 384u * s->k;              /* dk = s || ek || H(ek) || z */
    const size_t zAt = (768u * s->k) + 64u;
    EVP_PKEY *pkey;
    bool ref;
    size_t i;

    for (i = 0; (i + 3u) <= n; i += 3u)
    {
        dk[((size_t)d[i] | ((size_t)d[i + 1u] << 8)) % s->dkSize] ^= d[i + 2u];
    }
    ref = (memcmp(&dk[ekAt], &s->dk[ekAt], zAt - ekAt) == 0);
    CHECK(SSFMLKEMCheckDecapsKey(s->p, dk, s->dkSize) == ref);
    CHECK(_SSFDecaps(s, dk, c, s->ctSize, key) == ref);
    if (ref)
    {
        /* OpenSSL also refuses, on import, an s that no longer matches ek (beyond 7.3) */
        pkey = _OSSLKey(s, OSSL_PKEY_PARAM_PRIV_KEY, dk, s->dkSize, EVP_PKEY_KEYPAIR);
        if (memcmp(dk, s->dk, ekAt) == 0) CHECK(pkey != NULL);
        if (pkey != NULL)
        {
            CHECK(_OSSLDecaps(pkey, c, s->ctSize, ossl));
            CHECK(memcmp(key, ossl, sizeof(key)) == 0);
            EVP_PKEY_free(pkey);
        }
        /* z is used only on rejection, and the genuine ciphertext is not rejected */
        if (memcmp(dk, s->dk, zAt) == 0) CHECK(memcmp(key, s->key, sizeof(key)) == 0);
    }
    free(dk);
    free(c);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const FZSet_t *s;

    if ((FZ_SETS == 0u) || (size < 1u)) return 0;
    _Setup();
    s = &_sets[(data[0] >> 2) % FZ_SETS];
    switch (data[0] & 3u)
    {
    case 0u: _CtPatches(s, &data[1], size - 1u); break;
    case 1u: _CtRaw(s, &data[1], size - 1u); break;
    case 2u: _EkPatches(s, &data[1], size - 1u); break;
    default: _DkPatches(s, &data[1], size - 1u); break;
    }
    return 0;
}
