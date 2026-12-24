/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfrsa_ut.c                                                                                   */
/* Provides unit tests for the ssfrsa RSA module.                                                */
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
#include "ssfassert.h"
#include "ssfrsa.h"
#include "ssfsha2.h"

/* Cross-check against OpenSSL when SSF_CONFIG_HAVE_OPENSSL is 1 (host builds link -lcrypto). */
#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_RSA_UNIT_TEST == 1)
#define SSF_RSA_OSSL_VERIFY 1
#else
#define SSF_RSA_OSSL_VERIFY 0
#endif

#if SSF_RSA_OSSL_VERIFY == 1
/* d2i_RSA*Key are deprecated in OpenSSL 3.x but still work; silence the warning here only. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#endif

#if SSF_CONFIG_RSA_UNIT_TEST == 1

/* The helpers below serve the RSA tests only, which need at least one key size */
#if SSF_RSA_ANY_ENABLED == 1

/* --------------------------------------------------------------------------------------------- */
/* Hygiene test scaffolding: noinline 16 KiB pollute/scan frames that overlay a freed frame.     */
/* --------------------------------------------------------------------------------------------- */
#define _SSFRSA_UT_HYGIENE_PROBE_BYTES (16u * 1024u)

/* Suppress C6262 (large stack frame): the probe buffer intentionally overlays a freed frame. */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6262)
#endif
/* Fills a probe-sized stack frame with v. */
SSF_NOINLINE
static void _SSFRSAUTPolluteStack(uint8_t v)
{
    volatile uint8_t buf[_SSFRSA_UT_HYGIENE_PROBE_BYTES];
    size_t i;

    for (i = 0u; i < sizeof(buf); i++) buf[i] = v;
}
#ifdef _WIN32
#pragma warning(pop)
#endif

/* Reading uninitialized stack is the test: silence -Wuninitialized and MSVC C6001 here. */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#if !defined(__clang__)
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#endif
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable: 6001)
#pragma warning(disable: 6262)
#endif
/* Returns the number of times needle occurs in the residue of a probe-sized stack frame. */
SSF_NOINLINE
static int _SSFRSAUTScanStack(const uint8_t *needle, size_t needleLen)
{
    volatile uint8_t buf[_SSFRSA_UT_HYGIENE_PROBE_BYTES];
    int found = 0;
    size_t i;
    size_t j;

    SSF_REQUIRE(needle != NULL);
    SSF_REQUIRE(needleLen > 0u);
    SSF_REQUIRE(needleLen <= _SSFRSA_UT_HYGIENE_PROBE_BYTES);

    /* Read residue without writing first -- buf was just allocated atop the freed callee frame. */
    for (i = 0u; (i + needleLen) <= sizeof(buf); i++)
    {
        bool match = true;
        for (j = 0u; j < needleLen; j++)
        {
            if (buf[i + j] != needle[j]) { match = false; break; }
        }
        if (match) found++;
    }
    /* Force the array to be allocated even with aggressive optimisation. */
    buf[0] = (uint8_t)found;
    return found;
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

/* Returns a pointer to p's magnitude in an emitted 2048-bit PKCS#1 RSAPrivateKey, else NULL. */
static const uint8_t *_SSFRSAUTLocatePMag(const uint8_t *priv, size_t privLen)
{
    const uint8_t *cur;
    size_t dHeader;
    size_t dMag;

    SSF_REQUIRE(priv != NULL);

    if (privLen < 268u) return NULL;
    cur = priv + 273u; /* d INTEGER tag */
    if (cur[0] != 0x02u) return NULL;
    /* Is d's length in two-byte long form? */
    if (cur[1] == 0x82u)
    {
        /* Yes, the next two bytes are the length */
        dHeader = 4u;
        dMag = (((size_t)cur[2]) << 8) | cur[3];
    }
    /* Is d's length in one-byte long form? */
    else if (cur[1] == 0x81u)
    {
        /* Yes, the next byte is the length */
        dHeader = 3u;
        dMag = cur[2];
    }
    else
    {
        /* No, the byte is the length */
        dHeader = 2u;
        dMag = cur[1];
    }
    cur += (dHeader + dMag); /* now at p INTEGER */
    if (cur[0] != 0x02u) return NULL;
    if (cur[1] == 0x81u) cur += 3u;
    else                 cur += 2u;
    if (cur[0] == 0x00u) cur++; /* skip strict-DER sign byte */
    return cur;
}

/* Returns true if p > q in an emitted 2048-bit PKCS#1 RSAPrivateKey (key generation's order). */
static bool _SSFRSAUTPIsAboveQ(const uint8_t *priv, size_t privLen)
{
    const uint8_t *pMag;
    const uint8_t *qInt;

    SSF_REQUIRE(priv != NULL);

    pMag = _SSFRSAUTLocatePMag(priv, privLen);
    if (pMag == NULL) return false;

    /* Both primes have their top bit set: each is 02 81 81 00 then a 128-byte magnitude */
    qInt = &pMag[128];
    if ((qInt[0] != 0x02u) || (qInt[1] != 0x81u) || (qInt[2] != 0x81u) || (qInt[3] != 0x00u))
    {
        return false;
    }
    return (memcmp(pMag, &qInt[4], 128u) > 0);
}

#if SSF_RSA_OSSL_VERIFY == 1
/* --------------------------------------------------------------------------------------------- */
/* OpenSSL cross-check helpers and driver (keygen DER, PKCS#1 v1.5 and PSS interop).             */
/* --------------------------------------------------------------------------------------------- */

/* Decode an SSF-emitted PKCS#1 RSAPrivateKey DER into an EVP_PKEY suitable for OpenSSL ops. */
static EVP_PKEY *_OSSLLoadPrivKey(const uint8_t *der, size_t derLen)
{
    const uint8_t *p = der;
    RSA *rsa;
    EVP_PKEY *pkey = NULL;

    SSF_REQUIRE(der != NULL);

    rsa = d2i_RSAPrivateKey(NULL, &p, (long)derLen);
    if (rsa == NULL) return NULL;
    pkey = EVP_PKEY_new();
    if (pkey == NULL) { RSA_free(rsa); return NULL; }
    if (EVP_PKEY_assign_RSA(pkey, rsa) != 1)
    {
        RSA_free(rsa);
        EVP_PKEY_free(pkey);
        return NULL;
    }
    /* assign_RSA takes ownership of rsa on success -- don't free rsa here. */
    return pkey;
}

/* BN-07: asserts d is exactly 65537^(-1) mod lcm(p - 1, q - 1), checked with OpenSSL's BN. */
static void _OSSLCheckDIsInvModLambda(const uint8_t *der, size_t derLen)
{
    const uint8_t *p = der;
    RSA *rsa;
    const BIGNUM *n = NULL;
    const BIGNUM *e = NULL;
    const BIGNUM *d = NULL;
    const BIGNUM *bp = NULL;
    const BIGNUM *bq = NULL;
    BN_CTX *ctx;
    BIGNUM *pm1;
    BIGNUM *qm1;
    BIGNUM *g;
    BIGNUM *lam;
    BIGNUM *want;

    SSF_REQUIRE(der != NULL);

    rsa = d2i_RSAPrivateKey(NULL, &p, (long)derLen);
    ctx = BN_CTX_new();
    pm1 = BN_new();
    qm1 = BN_new();
    g = BN_new();
    lam = BN_new();
    want = BN_new();
    SSF_ASSERT((rsa != NULL) && (ctx != NULL) && (pm1 != NULL) && (qm1 != NULL) && (g != NULL) &&
               (lam != NULL) && (want != NULL));
    RSA_get0_key(rsa, &n, &e, &d);
    RSA_get0_factors(rsa, &bp, &bq);
    SSF_ASSERT(BN_is_word(e, 65537u) == 1);
    SSF_ASSERT((BN_sub(pm1, bp, BN_value_one()) == 1) && (BN_sub(qm1, bq, BN_value_one()) == 1));
    SSF_ASSERT(BN_gcd(g, pm1, qm1, ctx) == 1);
    SSF_ASSERT(BN_mul(lam, pm1, qm1, ctx) == 1);
    SSF_ASSERT(BN_div(lam, NULL, lam, g, ctx) == 1);
    SSF_ASSERT(BN_mod_inverse(want, e, lam, ctx) != NULL);
    SSF_ASSERT(BN_cmp(d, want) == 0);
    BN_free(want);
    BN_free(lam);
    BN_free(g);
    BN_free(qm1);
    BN_free(pm1);
    BN_CTX_free(ctx);
    RSA_free(rsa);
}

/* Decode a PKCS#1 RSAPublicKey DER into an EVP_PKEY suitable for OpenSSL ops. */
static EVP_PKEY *_OSSLLoadPubKey(const uint8_t *der, size_t derLen)
{
    const uint8_t *p = der;
    RSA *rsa;
    EVP_PKEY *pkey = NULL;

    SSF_REQUIRE(der != NULL);

    rsa = d2i_RSAPublicKey(NULL, &p, (long)derLen);
    if (rsa == NULL) return NULL;
    pkey = EVP_PKEY_new();
    if (pkey == NULL) { RSA_free(rsa); return NULL; }
    if (EVP_PKEY_assign_RSA(pkey, rsa) != 1)
    {
        RSA_free(rsa);
        EVP_PKEY_free(pkey);
        return NULL;
    }
    return pkey;
}

/* Returns true if OpenSSL verifies the PKCS#1 v1.5 signature sig over msg, else false. */
static bool _OSSLVerifyPKCS1(EVP_PKEY *pkey, const EVP_MD *md,
                             const uint8_t *msg, size_t msgLen,
                             const uint8_t *sig, size_t sigLen)
{
    EVP_MD_CTX *ctx;
    bool ok = false;

    SSF_REQUIRE(pkey != NULL);
    SSF_REQUIRE(md != NULL);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(sig != NULL);

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) return false;
    if (EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey) == 1)
    {
        if (EVP_DigestVerify(ctx, sig, sigLen, msg, msgLen) == 1) ok = true;
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* Returns true if OpenSSL makes a PKCS#1 v1.5 signature of msg into sig, else false. */
static bool _OSSLSignPKCS1(EVP_PKEY *pkey, const EVP_MD *md,
                           const uint8_t *msg, size_t msgLen,
                           uint8_t *sig, size_t *sigLen)
{
    EVP_MD_CTX *ctx;
    bool ok = false;

    SSF_REQUIRE(pkey != NULL);
    SSF_REQUIRE(md != NULL);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(sigLen != NULL);

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) return false;
    if (EVP_DigestSignInit(ctx, NULL, md, NULL, pkey) == 1)
    {
        if (EVP_DigestSign(ctx, sig, sigLen, msg, msgLen) == 1) ok = true;
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* Returns true if OpenSSL verifies the PSS signature sig over msg, else false. */
static bool _OSSLVerifyPSS(EVP_PKEY *pkey, const EVP_MD *md, int saltLen,
                           const uint8_t *msg, size_t msgLen,
                           const uint8_t *sig, size_t sigLen)
{
    EVP_MD_CTX *ctx;
    EVP_PKEY_CTX *pctx = NULL;
    bool ok = false;

    SSF_REQUIRE(pkey != NULL);
    SSF_REQUIRE(md != NULL);
    SSF_REQUIRE(saltLen >= 0);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(sig != NULL);

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) return false;
    /* Is the PSS verify context set up? */
    if ((EVP_DigestVerifyInit(ctx, &pctx, md, NULL, pkey) == 1) &&
        (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0) &&
        (EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltLen) > 0) &&
        (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) > 0))
    {
        /* Yes, verify the signature */
        if (EVP_DigestVerify(ctx, sig, sigLen, msg, msgLen) == 1) ok = true;
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* Returns true if OpenSSL makes a PSS signature of msg into sig, else false. */
static bool _OSSLSignPSS(EVP_PKEY *pkey, const EVP_MD *md, int saltLen,
                         const uint8_t *msg, size_t msgLen,
                         uint8_t *sig, size_t *sigLen)
{
    EVP_MD_CTX *ctx;
    EVP_PKEY_CTX *pctx = NULL;
    bool ok = false;

    SSF_REQUIRE(pkey != NULL);
    SSF_REQUIRE(md != NULL);
    SSF_REQUIRE(saltLen >= 0);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(sigLen != NULL);

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) return false;
    /* Is the PSS sign context set up? */
    if ((EVP_DigestSignInit(ctx, &pctx, md, NULL, pkey) == 1) &&
        (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0) &&
        (EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltLen) > 0) &&
        (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) > 0))
    {
        /* Yes, make the signature */
        if (EVP_DigestSign(ctx, sig, sigLen, msg, msgLen) == 1) ok = true;
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
/* Run all five PKCS#1 v1.5 / PSS round-trips for one (key, hash) pair. */
static void _SSFRSAVerifyHashAtKey(const uint8_t *priv, size_t privLen,
                                   const uint8_t *pub,  size_t pubLen,
                                   EVP_PKEY *pkey,      EVP_PKEY *pkeyPub,
                                   SSFRSAHash_t ssfHash, const EVP_MD *md, size_t hLen,
                                   const uint8_t *msg, size_t msgLen)
{
    uint8_t hashVal[64];
    uint8_t sigSSF[SSF_RSA_MAX_SIG_SIZE];
    uint8_t sigOSSL[SSF_RSA_MAX_SIG_SIZE];
    size_t sigSSFLen;
    size_t sigOSSLLen;

    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(pkey != NULL);
    SSF_REQUIRE(pkeyPub != NULL);
    SSF_REQUIRE(md != NULL);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(hLen <= sizeof(hashVal));

    /* Compute the message hash with SSF -- fed to SSFRSA's hashed-input API. */
    switch (ssfHash)
    {
    case SSF_RSA_HASH_SHA256: SSFSHA256(msg, (uint32_t)msgLen, hashVal, (uint32_t)hLen); break;
    case SSF_RSA_HASH_SHA384: SSFSHA384(msg, (uint32_t)msgLen, hashVal, (uint32_t)hLen); break;
    case SSF_RSA_HASH_SHA512: SSFSHA512(msg, (uint32_t)msgLen, hashVal, (uint32_t)hLen); break;
    default: SSF_ASSERT(false); return;
    }

#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
    /* ---- PKCS#1 v1.5 round-trip: SSF sign, OpenSSL verify ---- */
    SSF_ASSERT(SSFRSASignPKCS1(priv, privLen, ssfHash, hashVal, hLen,
                               sigSSF, sizeof(sigSSF), &sigSSFLen) == true);
    SSF_ASSERT(_OSSLVerifyPKCS1(pkeyPub, md, msg, msgLen, sigSSF, sigSSFLen));

    /* OpenSSL sign, SSF verify, plus byte-exact match (PKCS#1 v1.5 is deterministic). */
    sigOSSLLen = sizeof(sigOSSL);
    SSF_ASSERT(_OSSLSignPKCS1(pkey, md, msg, msgLen, sigOSSL, &sigOSSLLen));
    SSF_ASSERT(sigOSSLLen == sigSSFLen);
    SSF_ASSERT(memcmp(sigSSF, sigOSSL, sigSSFLen) == 0);
    SSF_ASSERT(SSFRSAVerifyPKCS1(pub, pubLen, ssfHash, hashVal, hLen,
                                 sigOSSL, sigOSSLLen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
    /* ---- PSS round-trip: randomized, so only cross-verify both directions ---- */
    SSF_ASSERT(SSFRSASignPSS(priv, privLen, ssfHash, hashVal, hLen,
                             sigSSF, sizeof(sigSSF), &sigSSFLen) == true);
    SSF_ASSERT(_OSSLVerifyPSS(pkeyPub, md, (int)hLen, msg, msgLen, sigSSF, sigSSFLen));

    sigOSSLLen = sizeof(sigOSSL);
    SSF_ASSERT(_OSSLSignPSS(pkey, md, (int)hLen, msg, msgLen, sigOSSL, &sigOSSLLen));
    SSF_ASSERT(SSFRSAVerifyPSS(pub, pubLen, ssfHash, hashVal, hLen, hLen,
                               sigOSSL, sigOSSLLen) == true);

    /* Tampered-signature negative: flip a byte; both verifiers must reject. */
    sigOSSL[sigOSSLLen / 2u] ^= 0x01u;
    SSF_ASSERT(_OSSLVerifyPSS(pkeyPub, md, (int)hLen, msg, msgLen,
                              sigOSSL, sigOSSLLen) == false);
    SSF_ASSERT(SSFRSAVerifyPSS(pub, pubLen, ssfHash, hashVal, hLen, hLen,
                               sigOSSL, sigOSSLLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
}

/* Drive cross-checks at one key size with the supplied hash menu. */
static void _SSFRSACrossCheckAtSize(uint16_t bits,
                                    const SSFRSAHash_t *hashes,
                                    const size_t *hLens,
                                    const EVP_MD *(*const mdFns[])(void),
                                    size_t nHashes)
{
    static const uint8_t msg[] = "ssfrsa OpenSSL cross-check message";
    uint8_t priv[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
    uint8_t pub[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
    size_t privLen;
    size_t pubLen;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY *pkeyPub = NULL;
    size_t i;

    SSF_REQUIRE(hashes != NULL);
    SSF_REQUIRE(hLens != NULL);
    SSF_REQUIRE(mdFns != NULL);
    SSF_REQUIRE(nHashes > 0u);

    /* Generate with SSF; OpenSSL loading the DER checks strict DER and the n=p*q / CRT values. */
    SSF_ASSERT(SSFRSAKeyGen(bits, priv, sizeof(priv), &privLen,
                             pub, sizeof(pub), &pubLen) == true);

    /* Both validators accept a fresh key at every size (the only 3072 / 4096 coverage). */
    SSF_ASSERT(SSFRSAPubKeyIsValid(pub, pubLen) == true);
    SSF_ASSERT(SSFRSAPrivKeyIsValid(priv, privLen) == true);

    pkey = _OSSLLoadPrivKey(priv, privLen);
    SSF_ASSERT(pkey != NULL);
    pkeyPub = _OSSLLoadPubKey(pub, pubLen);
    SSF_ASSERT(pkeyPub != NULL);
    SSF_ASSERT((uint16_t)EVP_PKEY_bits(pkey) == bits);
    _OSSLCheckDIsInvModLambda(priv, privLen);
    SSF_ASSERT((uint16_t)EVP_PKEY_bits(pkeyPub) == bits);

    for (i = 0; i < nHashes; i++)
    {
        _SSFRSAVerifyHashAtKey(priv, privLen, pub, pubLen, pkey, pkeyPub,
                               hashes[i], mdFns[i](), hLens[i],
                               msg, sizeof(msg) - 1u);
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkeyPub);
}

#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
/* PSS sign with OpenSSL on the foreign key fixtures, verify with SSF. */
static void _SSFRSACrossCheckForeignPSS(const uint8_t *foreignPriv, size_t foreignPrivLen,
                                        const uint8_t *foreignPub,  size_t foreignPubLen)
{
    static const uint8_t msg[] = "PSS interop on foreign key";
    EVP_PKEY *pkey;
    EVP_PKEY *pkeyPub;
    uint8_t hashVal[32];
    uint8_t sigOSSL[SSF_RSA_MAX_SIG_SIZE];
    size_t sigOSSLLen = sizeof(sigOSSL);

    SSF_REQUIRE(foreignPriv != NULL);
    SSF_REQUIRE(foreignPub != NULL);

    pkey = _OSSLLoadPrivKey(foreignPriv, foreignPrivLen);
    pkeyPub = _OSSLLoadPubKey(foreignPub, foreignPubLen);
    SSF_ASSERT(pkey != NULL);
    SSF_ASSERT(pkeyPub != NULL);

    SSFSHA256(msg, sizeof(msg) - 1u, hashVal, sizeof(hashVal));

    /* OpenSSL signs PSS-SHA256 with sLen=32, MGF1=SHA256 -- same profile SSF emits. */
    SSF_ASSERT(_OSSLSignPSS(pkey, EVP_sha256(), 32, msg, sizeof(msg) - 1u,
                            sigOSSL, &sigOSSLLen));
    SSF_ASSERT(SSFRSAVerifyPSS(foreignPub, foreignPubLen, SSF_RSA_HASH_SHA256,
                               hashVal, sizeof(hashVal), sizeof(hashVal),
                               sigOSSL, sigOSSLLen) == true);

    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkeyPub);
}
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */

/* Accessor wrappers so the EVP_MD_get_*() functions can be passed by pointer. */
static const EVP_MD *_OSSLSha256(void) { return EVP_sha256(); }
static const EVP_MD *_OSSLSha384(void) { return EVP_sha384(); }
static const EVP_MD *_OSSLSha512(void) { return EVP_sha512(); }

/* Runs the OpenSSL cross-checks: foreign-key PSS interop and keygen at every enabled size. */
static void _SSFRSAVerifyAgainstOpenSSL(const uint8_t *foreignPriv, size_t foreignPrivLen,
                                        const uint8_t *foreignPub,  size_t foreignPubLen)
{
    /* Hash menus per NIST SP 800-57 Sec. 5.6.2 (security strength matched to key size). */
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    static const SSFRSAHash_t h2048[] = { SSF_RSA_HASH_SHA256 };
    static const size_t       l2048[] = { 32u };
    static const EVP_MD *(*const m2048[])(void) = { _OSSLSha256 };
#endif

#if SSF_RSA_CONFIG_ENABLE_3072 == 1
    static const SSFRSAHash_t h3072[] = { SSF_RSA_HASH_SHA256, SSF_RSA_HASH_SHA384 };
    static const size_t       l3072[] = { 32u, 48u };
    static const EVP_MD *(*const m3072[])(void) = { _OSSLSha256, _OSSLSha384 };
#endif

#if SSF_RSA_CONFIG_ENABLE_4096 == 1
    static const SSFRSAHash_t h4096[] = { SSF_RSA_HASH_SHA256, SSF_RSA_HASH_SHA384,
                                          SSF_RSA_HASH_SHA512 };
    static const size_t       l4096[] = { 32u, 48u, 64u };
    static const EVP_MD *(*const m4096[])(void) = { _OSSLSha256, _OSSLSha384, _OSSLSha512 };
#endif

    SSF_REQUIRE(foreignPriv != NULL);
    SSF_REQUIRE(foreignPub != NULL);

    SSF_UT_PRINTF("\n--- ssfrsa OpenSSL cross-check ---\n");

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
    SSF_UT_PRINTF("  foreign-key PSS round-trip (sign-OSSL / verify-SSF)... ");
    fflush(stdout);
    _SSFRSACrossCheckForeignPSS(foreignPriv, foreignPrivLen, foreignPub, foreignPubLen);
    SSF_UT_PRINTF("OK\n");
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1

#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    SSF_UT_PRINTF("  RSA-2048 keygen + PKCS1v15(byte-match) + PSS(round-trip) @ SHA-256... ");
    fflush(stdout);
    _SSFRSACrossCheckAtSize(2048u, h2048, l2048, m2048, sizeof(h2048) / sizeof(h2048[0]));
    SSF_UT_PRINTF("OK\n");
#endif

#if SSF_RSA_CONFIG_ENABLE_3072 == 1
    SSF_UT_PRINTF("  RSA-3072 keygen + PKCS1v15(byte-match) + PSS(round-trip) @ SHA-256/384... ");
    fflush(stdout);
    _SSFRSACrossCheckAtSize(3072u, h3072, l3072, m3072, sizeof(h3072) / sizeof(h3072[0]));
    SSF_UT_PRINTF("OK\n");
#endif

#if SSF_RSA_CONFIG_ENABLE_4096 == 1
    SSF_UT_PRINTF("  RSA-4096 keygen + PKCS1v15(byte-match) + PSS(round-trip) @ "
                  "SHA-256/384/512... ");
    fflush(stdout);
    _SSFRSACrossCheckAtSize(4096u, h4096, l4096, m4096, sizeof(h4096) / sizeof(h4096[0]));
    SSF_UT_PRINTF("OK\n");
#endif
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

    SSF_UT_PRINTF("--- end OpenSSL cross-check ---\n");
}

#pragma GCC diagnostic pop /* -Wdeprecated-declarations restored */
#endif /* SSF_RSA_OSSL_VERIFY */

/* Suppress C6262 (large stack frame): the test entry point holds many RSA-sized buffers. */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6262)
#endif
#if (SSF_RSA_CONFIG_ENABLE_KEYGEN == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1) && \
    (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1)
/* State captured by the RSA private-op blinding hook (see the blinding test below). */
typedef struct
{
    bool firedR;      /* first call seen (r, rInv) */
    bool fired;       /* second call seen (blinds, cIn, cBlind) */
    bool rInRange;    /* message blind r in [1, n-1] */
    bool rInvOk;      /* r * rInv == 1 mod n */
    bool baseBlinded; /* cBlind != cIn */
    bool expBlindsNZ; /* both exponent blinds non-zero */
    bool cBlindOk;    /* cBlind == cIn * r^65537 mod n */
    uint16_t len;     /* limbs in r and cIn */
    SSFBNLimb_t r[SSF_BN_MAX_MOD_LIMBS];   /* r, as the first call gave it */
    SSFBNLimb_t cIn[SSF_BN_MAX_MOD_LIMBS]; /* cIn, as the second call gave it */
} _SSFRSABlindAudit_t;

/* Blinding hook: records in ctx whether the private op's blinds are well formed. Called with */
/* r and rInv first (the other bignums NULL), then with the exponent blinds, cIn and cBlind.    */
static void _SSFRSABlindHook(void *ctx, const SSFBN_t *r, const SSFBN_t *rInv,
                             const SSFBN_t *expBlindP, const SSFBN_t *expBlindQ,
                             const SSFBN_t *cIn, const SSFBN_t *cBlind, const SSFBN_t *n)
{
    _SSFRSABlindAudit_t *a = (_SSFRSABlindAudit_t *)ctx;
    SSFBN_DEFINE(chk, SSF_BN_MAX_LIMBS);

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(n != NULL);

    /* Is this the first call? */
    if (r != NULL)
    {
        /* Yes, check r and its inverse */
        SSF_REQUIRE(rInv != NULL);
        SSF_REQUIRE((expBlindP == NULL) && (expBlindQ == NULL));
        SSF_REQUIRE((cIn == NULL) && (cBlind == NULL));
        SSF_REQUIRE(a->fired == false);

        a->firedR = true;
        a->rInRange = (SSFBNIsZero(r) == false) && (SSFBNCmp(r, n) < 0);
        SSFBNModMul(&chk, r, rInv, n); /* r * rInv mod n must be 1 */
        a->rInvOk = (SSFBNCmpUint32(&chk, 1u) == 0);
        SSFBNZeroize(&chk);
        SSF_REQUIRE((r->len == n->len) && (r->len <= SSF_BN_MAX_MOD_LIMBS));
        a->len = r->len;
        memcpy(a->r, r->limbs, (size_t)r->len * sizeof(SSFBNLimb_t));
    }
    else
    {
        /* No, check the exponent blinds and the blinded base */
        SSF_REQUIRE(rInv == NULL);
        SSF_REQUIRE(expBlindP != NULL);
        SSF_REQUIRE(expBlindQ != NULL);
        SSF_REQUIRE(cIn != NULL);
        SSF_REQUIRE(cBlind != NULL);
        SSF_REQUIRE(a->firedR == true);

        a->fired = true;
        a->baseBlinded = (SSFBNCmp(cBlind, cIn) != 0); /* the base was actually blinded */

        /* cIn is still whole when the hook sees it (kept for the caller to check against */
        /* the signature), and cBlind is cIn * r^e mod n; the test key has e = 65537       */
        SSF_REQUIRE((cIn->len == a->len) && (cBlind->len == a->len));
        memcpy(a->cIn, cIn->limbs, (size_t)cIn->len * sizeof(SSFBNLimb_t));
        {
            SSFBN_DEFINE(rr, SSF_BN_MAX_MOD_LIMBS);
            SSFBN_DEFINE(ee, SSF_BN_MAX_MOD_LIMBS);

            SSFBNSetZero(&rr, a->len);
            memcpy(rr.limbs, a->r, (size_t)a->len * sizeof(SSFBNLimb_t));
            SSFBNSetUint32(&ee, 65537u, a->len);
            SSFBNModExp(&chk, &rr, &ee, n);
            SSFBNModMul(&chk, &chk, cIn, n);
            a->cBlindOk = (SSFBNCmp(&chk, cBlind) == 0);
        }
        a->expBlindsNZ = (SSFBNIsZero(expBlindP) == false) && (SSFBNIsZero(expBlindQ) == false);
    }
}
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN && SSF_RSA_CONFIG_ENABLE_2048 && PKCS1_V15 */

#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1) && \
    (SSF_RSA_CONFIG_ENABLE_PSS == 1)
/* RSA-2048 RSAPublicKey (270 bytes) for an OpenSSL PSS SHA-256 saltLength 20 signature. */
static const uint8_t _pssSalt20Pub[] = {
    0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xcd, 0x6a, 0xff,
    0x4d, 0x7c, 0xba, 0xe3, 0x6e, 0xb0, 0xf1, 0xb0, 0x40, 0xc2, 0xfa, 0xcb,
    0xc8, 0x5a, 0xdb, 0xe0, 0xa3, 0x35, 0xea, 0x27, 0xa9, 0xc9, 0x1d, 0x57,
    0xed, 0x6c, 0x6d, 0x0a, 0xfa, 0xff, 0x7d, 0xe3, 0x72, 0x72, 0xeb, 0x85,
    0xa5, 0x21, 0xa0, 0xea, 0xc1, 0x13, 0x33, 0x84, 0x23, 0xda, 0xd0, 0x9e,
    0xb2, 0x1b, 0x46, 0x13, 0xd8, 0x84, 0x26, 0xab, 0x0d, 0x5b, 0xa4, 0x4b,
    0x4f, 0x8d, 0xc9, 0x02, 0x51, 0x6c, 0x0b, 0xf9, 0xad, 0x46, 0x97, 0x22,
    0x1e, 0x61, 0x14, 0x03, 0x3a, 0x3d, 0xb9, 0x54, 0x61, 0xe4, 0x8f, 0xff,
    0x47, 0x1d, 0x84, 0x5d, 0x90, 0xe1, 0x45, 0xa9, 0x58, 0xea, 0xcf, 0xbe,
    0x2c, 0x67, 0x91, 0x33, 0x10, 0x56, 0xa0, 0xd3, 0x89, 0x0d, 0x69, 0x95,
    0xff, 0xe3, 0x40, 0x61, 0x6d, 0xf5, 0xd8, 0x59, 0xcb, 0x6f, 0xd6, 0xbe,
    0xd6, 0x41, 0x35, 0xf1, 0x0e, 0x52, 0x97, 0xc4, 0x4d, 0x8f, 0xa0, 0x0c,
    0xcd, 0xdf, 0xd8, 0x09, 0x08, 0x32, 0xdb, 0xfc, 0xfd, 0xfa, 0x52, 0x49,
    0x70, 0xf0, 0xc3, 0xdc, 0xe5, 0xf0, 0x98, 0x95, 0x4f, 0x66, 0x64, 0xa8,
    0x10, 0xcc, 0xb4, 0xf1, 0xae, 0x13, 0x31, 0x8e, 0x13, 0xd6, 0x15, 0xe3,
    0x33, 0x18, 0xc4, 0xb5, 0x85, 0x1d, 0x51, 0x00, 0xe0, 0x5a, 0xc8, 0xfb,
    0x5c, 0xf9, 0xfb, 0x6f, 0x60, 0x19, 0xa0, 0x23, 0xc7, 0x68, 0xbf, 0x7b,
    0xe9, 0x7a, 0xdf, 0xb1, 0x6d, 0x27, 0x29, 0xa0, 0xfa, 0x4b, 0x91, 0x1f,
    0x55, 0x90, 0xb8, 0x03, 0x1d, 0x3a, 0x62, 0xaa, 0x3d, 0xac, 0x60, 0x38,
    0x6d, 0xa0, 0x61, 0x03, 0xc2, 0x4d, 0x17, 0x5e, 0x34, 0x45, 0xaa, 0xc1,
    0x49, 0x21, 0x50, 0x53, 0x81, 0x8d, 0xf1, 0x94, 0x58, 0xcf, 0x2c, 0xb6,
    0x64, 0x34, 0xd8, 0x1d, 0x79, 0x27, 0x2a, 0x90, 0x6d, 0xfd, 0xf6, 0x08,
    0x97, 0x02, 0x03, 0x01, 0x00, 0x01
};

/* SHA-256 of the signed message */
static const uint8_t _pssSalt20Hash[] = {
    0x0e, 0xba, 0x02, 0xdb, 0x5d, 0x99, 0xfa, 0xe8, 0xf9, 0x73, 0xd1, 0x53,
    0xd0, 0x26, 0xce, 0x89, 0xcf, 0x2a, 0x67, 0x00, 0xce, 0xd8, 0x36, 0x81,
    0xb8, 0x00, 0xaf, 0x72, 0xf9, 0x79, 0xc7, 0xdc
};

/* RSASSA-PSS signature, saltLength 20, 256 bytes */
static const uint8_t _pssSalt20Sig[] = {
    0x87, 0xdf, 0x9e, 0x18, 0xcc, 0x8f, 0x69, 0x2f, 0x97, 0x14, 0x99, 0xb2,
    0x28, 0xd6, 0x81, 0xe3, 0x3e, 0xce, 0xf4, 0x1c, 0x98, 0x79, 0x2a, 0xa6,
    0x9e, 0x02, 0xd1, 0x56, 0xcd, 0x3f, 0x4e, 0x61, 0x94, 0xfb, 0x7b, 0x57,
    0xc4, 0x2b, 0x17, 0xc8, 0xda, 0xf2, 0x9e, 0x2a, 0x83, 0xff, 0x61, 0x16,
    0xe9, 0xfc, 0x85, 0x88, 0xc1, 0x35, 0x29, 0x83, 0x6f, 0xe0, 0xfd, 0xf8,
    0x80, 0x5d, 0x33, 0xdf, 0xd8, 0x91, 0x70, 0xb2, 0x89, 0x62, 0x5a, 0xfb,
    0x8e, 0x13, 0x2c, 0xb6, 0xee, 0x2a, 0x8c, 0x1a, 0xc7, 0xf3, 0x91, 0xf8,
    0x7c, 0x92, 0x8f, 0x14, 0x6f, 0x9b, 0x6d, 0x64, 0xa8, 0xcd, 0x0c, 0x44,
    0xba, 0x52, 0x85, 0x51, 0xb6, 0x83, 0xa3, 0x71, 0x89, 0x9a, 0x7b, 0xdb,
    0x93, 0x12, 0xd1, 0x93, 0xbc, 0x44, 0xe3, 0x37, 0xeb, 0xde, 0xee, 0xb7,
    0x9a, 0x43, 0x7b, 0x3c, 0x4e, 0xc3, 0x30, 0x34, 0xc3, 0xb6, 0x27, 0xd1,
    0xa9, 0x56, 0xa3, 0xa1, 0xe3, 0x7f, 0x28, 0x1c, 0xcc, 0x86, 0x08, 0x85,
    0x55, 0xbc, 0x83, 0x13, 0x8a, 0x18, 0x6d, 0x43, 0xbf, 0x3b, 0x0d, 0xd0,
    0x2c, 0x3e, 0xa3, 0x1c, 0x6e, 0x07, 0x98, 0x35, 0xed, 0xa9, 0x5f, 0xba,
    0x75, 0x23, 0xbd, 0xc9, 0x0d, 0xd8, 0xc6, 0x10, 0x1d, 0xb5, 0x44, 0x98,
    0x20, 0xf7, 0x30, 0x13, 0x7b, 0x46, 0xee, 0x49, 0xc7, 0xc4, 0x7b, 0xcb,
    0x2a, 0x83, 0x6e, 0x3d, 0x9b, 0xe0, 0xa3, 0x67, 0xb0, 0xef, 0x94, 0x7c,
    0xdf, 0x98, 0x15, 0x5c, 0x6b, 0xc1, 0x29, 0x67, 0xb4, 0x79, 0x2d, 0xb9,
    0xfc, 0xe2, 0x74, 0xdf, 0x70, 0x22, 0x7e, 0x8d, 0x71, 0xcf, 0xa4, 0xdb,
    0xb7, 0xdc, 0xff, 0xee, 0x66, 0x78, 0x85, 0x39, 0x2c, 0xfe, 0x4c, 0x46,
    0xef, 0x32, 0x85, 0x55, 0x6d, 0x26, 0x2b, 0xa3, 0xfc, 0xab, 0xd2, 0xef,
    0x0e, 0x89, 0xd0, 0x7e
};
#endif /* PKCS1_V15 && 2048 && PSS */

/* --------------------------------------------------------------------------------------------- */
/* UT helper: emit a DER INTEGER of mag magnitude bytes (msb, 0xFF fill, lsb) at der[*pos].      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTPutIntTLV(uint8_t *der, uint32_t *pos, uint32_t mag, uint8_t msb,
                               uint8_t lsb)
{
    uint32_t i;
    uint32_t len = mag;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE(mag >= 2u);

    /* Is the magnitude's top bit set? */
    if ((msb & 0x80u) != 0u)
    {
        /* Yes, DER needs a leading 0x00 so the INTEGER stays positive. */
        len++;
    }
    der[(*pos)++] = 0x02u;
    der[(*pos)++] = 0x82u;
    der[(*pos)++] = (uint8_t)(len >> 8);
    der[(*pos)++] = (uint8_t)(len & 0xFFu);
    if ((msb & 0x80u) != 0u) { der[(*pos)++] = 0x00u; }
    der[(*pos)++] = msb;
    for (i = 1u; i < (mag - 1u); i++) { der[(*pos)++] = 0xFFu; }
    der[(*pos)++] = lsb;
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: close a hand-built SEQUENCE whose 0x30 0x82 hi lo header starts at der[0].         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTCloseSeq(uint8_t *der, uint32_t pos)
{
    uint32_t content;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(pos >= 4u);

    content = pos - 4u;
    der[0] = 0x30u;
    der[1] = 0x82u;
    der[2] = (uint8_t)(content >> 8);
    der[3] = (uint8_t)(content & 0xFFu);
}

#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1)
/* --------------------------------------------------------------------------------------------- */
/* UT helper: add 1 to the last byte of INTEGER number idx in a DER SEQUENCE (AUDIT RSA-12).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTBumpInt(uint8_t *der, size_t derLen, uint8_t idx)
{
    size_t pos;
    size_t len;
    uint8_t i;
    uint8_t k;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(derLen > 4u);
    SSF_REQUIRE(der[0] == 0x30u);

    pos = ((der[1] & 0x80u) != 0u) ? (2u + (size_t)(der[1] & 0x7Fu)) : 2u;
    for (i = 0; ; i++)
    {
        SSF_REQUIRE((pos + 2u) < derLen);
        SSF_REQUIRE(der[pos] == 0x02u);
        pos++;
        /* Is the length in long form? */
        if ((der[pos] & 0x80u) != 0u)
        {
            /* Yes, read the k length bytes */
            k = (uint8_t)(der[pos] & 0x7Fu);
            pos++;
            len = 0u;
            while (k > 0u) { len = (len << 8) | der[pos]; pos++; k--; }
        }
        else
        {
            /* No, the byte is the length */
            len = der[pos];
            pos++;
        }
        SSF_REQUIRE((pos + len) <= derLen);
        /* Is this the INTEGER to bump? */
        if (i == idx)
        {
            /* Yes, increment its last byte (never 0xFF, so the length is unchanged) */
            SSF_REQUIRE(der[(pos + len) - 1u] != 0xFFu);
            der[(pos + len) - 1u]++;
            return;
        }
        pos += len;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: returns the content of INTEGER number idx in a DER SEQUENCE, leading zeros removed. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTGetInt(const uint8_t *der, size_t derLen, uint8_t idx, const uint8_t **val,
                            size_t *valLen)
{
    size_t pos;
    size_t len;
    uint8_t i;
    uint8_t k;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(val != NULL);
    SSF_REQUIRE(valLen != NULL);
    SSF_REQUIRE(derLen > 4u);
    SSF_REQUIRE(der[0] == 0x30u);

    pos = ((der[1] & 0x80u) != 0u) ? (2u + (size_t)(der[1] & 0x7Fu)) : 2u;
    for (i = 0; ; i++)
    {
        SSF_REQUIRE((pos + 2u) < derLen);
        SSF_REQUIRE(der[pos] == 0x02u);
        pos++;
        /* Is the length in long form? */
        if ((der[pos] & 0x80u) != 0u)
        {
            /* Yes, read the k length bytes */
            k = (uint8_t)(der[pos] & 0x7Fu);
            pos++;
            len = 0u;
            while (k > 0u) { len = (len << 8) | der[pos]; pos++; k--; }
        }
        else
        {
            /* No, the byte is the length */
            len = der[pos];
            pos++;
        }
        SSF_REQUIRE((pos + len) <= derLen);
        /* Is this the INTEGER asked for? */
        if (i == idx)
        {
            /* Yes, return it without its leading zero bytes */
            while ((len > 1u) && (der[pos] == 0u)) { pos++; len--; }
            *val = &der[pos];
            *valLen = len;
            return;
        }
        pos += len;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: sig = em^d mod n for an RSAPrivateKey DER (raw private op); false if em >= n.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAUTRawSign(const uint8_t *priv, size_t privLen, const uint8_t *em, size_t emLen,
                             uint8_t *sig)
{
    SSFBN_DEFINE(n, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(d, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(m, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(s, SSF_BN_MAX_MOD_LIMBS);
    const uint8_t *val;
    size_t valLen;
    uint16_t limbs;

    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(em != NULL);
    SSF_REQUIRE(sig != NULL);

    _SSFRSAUTGetInt(priv, privLen, 1u, &val, &valLen);
    limbs = (uint16_t)SSF_BN_BITS_TO_LIMBS(valLen * 8u);
    SSF_ASSERT(SSFBNFromBytes(&n, val, valLen, limbs));
    _SSFRSAUTGetInt(priv, privLen, 3u, &val, &valLen);
    SSF_ASSERT(SSFBNFromBytes(&d, val, valLen, limbs));
    SSF_ASSERT(SSFBNFromBytes(&m, em, emLen, limbs));
    if (SSFBNCmp(&m, &n) >= 0) return false;
    SSFBNModExp(&s, &m, &d, &n);
    SSF_ASSERT(SSFBNToBytes(&s, sig, emLen));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: em = sig^65537 mod n for an RSAPrivateKey DER (raw public operation).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTRawPublic(const uint8_t *priv, size_t privLen, const uint8_t *sig,
                               size_t sigLen, uint8_t *em)
{
    SSFBN_DEFINE(n, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(e, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(s, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(m, SSF_BN_MAX_MOD_LIMBS);
    const uint8_t *val;
    size_t valLen;
    uint16_t limbs;

    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(em != NULL);

    _SSFRSAUTGetInt(priv, privLen, 1u, &val, &valLen);
    limbs = (uint16_t)SSF_BN_BITS_TO_LIMBS(valLen * 8u);
    SSF_ASSERT(SSFBNFromBytes(&n, val, valLen, limbs));
    SSF_ASSERT(SSFBNFromBytes(&s, sig, sigLen, limbs));
    SSFBNSetUint32(&e, 65537u, limbs);
    SSFBNModExp(&m, &s, &e, &n);
    SSF_ASSERT(SSFBNToBytes(&m, em, sigLen));
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: lead zeros || 00 || bt || psLen FF || [00] || di || h; any tail is filled 0x5A.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTEmShape(uint8_t *em, size_t emLen, size_t lead, uint8_t bt, size_t psLen,
                             bool sep, const uint8_t *di, size_t diLen, const uint8_t *h,
                             size_t hLen)
{
    size_t pos = 0u;

    SSF_REQUIRE(em != NULL);
    SSF_REQUIRE(di != NULL);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE((((lead + 2u) + psLen) + ((diLen + hLen) + 1u)) <= (emLen + 1u));

    memset(em, 0x5A, emLen);
    memset(em, 0, lead);
    pos = lead;
    em[pos++] = 0x00u;
    em[pos++] = bt;
    memset(&em[pos], 0xFF, psLen);
    pos += psLen;
    if (sep) em[pos++] = 0x00u;
    memcpy(&em[pos], di, diLen);
    pos += diLen;
    memcpy(&em[pos], h, hLen);
    pos += hLen;
    SSF_ASSERT(pos <= emLen);
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: appends bn as a minimal non-negative DER INTEGER at out[*pos].                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTPutBnInt(uint8_t *out, size_t outSize, uint32_t *pos, const SSFBN_t *bn)
{
    static uint8_t mag[SSF_BN_MAX_BYTES];
    size_t n;
    size_t i = 0u;
    size_t total;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE(bn != NULL);

    n = (size_t)bn->len * sizeof(SSFBNLimb_t);
    SSF_ASSERT(SSFBNToBytes(bn, mag, n));
    while ((i < (n - 1u)) && (mag[i] == 0u)) i++;
    total = (n - i) + (((mag[i] & 0x80u) != 0u) ? 1u : 0u);
    SSF_REQUIRE((((size_t)*pos + total) + 4u) <= outSize);

    out[(*pos)++] = 0x02u;
    /* Does the length need the long form? */
    if (total >= 256u)
    {
        /* Yes, two length bytes */
        out[(*pos)++] = 0x82u;
        out[(*pos)++] = (uint8_t)(total >> 8);
        out[(*pos)++] = (uint8_t)(total & 0xFFu);
    }
    else if (total >= 128u)
    {
        /* Yes, one length byte */
        out[(*pos)++] = 0x81u;
        out[(*pos)++] = (uint8_t)total;
    }
    else
    {
        /* No, the short form */
        out[(*pos)++] = (uint8_t)total;
    }
    if ((mag[i] & 0x80u) != 0u) out[(*pos)++] = 0x00u;
    memcpy(&out[*pos], &mag[i], n - i);
    *pos += (uint32_t)(n - i);
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: builds the key pair with priv's n, p, q and public exponent e; false if no d.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAUTRekey(const uint8_t *priv, size_t privLen, const SSFBN_t *e,
                           uint8_t *privOut, size_t privOutSize, size_t *privOutLen,
                           uint8_t *pubOut, size_t pubOutSize, size_t *pubOutLen)
{
    SSFBN_DEFINE(n, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(pp, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(qq, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(qInv, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(pm1, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(qm1, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(phi, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(eW, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(d, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(dp, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(dq, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(zero, 1u);
    const uint8_t *val;
    size_t valLen;
    uint32_t pos;
    uint16_t nl;
    uint16_t hl;

    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(privOut != NULL);
    SSF_REQUIRE(privOutLen != NULL);
    SSF_REQUIRE(pubOut != NULL);
    SSF_REQUIRE(pubOutLen != NULL);

    _SSFRSAUTGetInt(priv, privLen, 1u, &val, &valLen);
    nl = (uint16_t)SSF_BN_BITS_TO_LIMBS(valLen * 8u);
    hl = (uint16_t)(nl / 2u);
    SSF_ASSERT(SSFBNFromBytes(&n, val, valLen, nl));
    _SSFRSAUTGetInt(priv, privLen, 4u, &val, &valLen);
    SSF_ASSERT(SSFBNFromBytes(&pp, val, valLen, hl));
    _SSFRSAUTGetInt(priv, privLen, 5u, &val, &valLen);
    SSF_ASSERT(SSFBNFromBytes(&qq, val, valLen, hl));
    _SSFRSAUTGetInt(priv, privLen, 8u, &val, &valLen);
    SSF_ASSERT(SSFBNFromBytes(&qInv, val, valLen, hl));

    /* d = e^-1 mod (p - 1)(q - 1), dp = d mod (p - 1), dq = d mod (q - 1) */
    (void)SSFBNSubUint32(&pm1, &pp, 1u);
    (void)SSFBNSubUint32(&qm1, &qq, 1u);
    SSFBNMul(&phi, &pm1, &qm1);
    SSFBNSetZero(&eW, nl);
    memcpy(eW.limbs, e->limbs, (size_t)e->len * sizeof(SSFBNLimb_t));
    if (!SSFBNModInvExt(&d, &eW, &phi)) return false;
    SSFBNMod(&dp, &d, &pm1);
    SSFBNMod(&dq, &d, &qm1);

    /* RSAPrivateKey: version 0, n, e, d, p, q, dp, dq, qInv */
    SSFBNSetZero(&zero, 1u);
    pos = 4u;
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &zero);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &n);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, e);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &d);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &pp);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &qq);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &dp);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &dq);
    _SSFRSAUTPutBnInt(privOut, privOutSize, &pos, &qInv);
    _SSFRSAUTCloseSeq(privOut, pos);
    *privOutLen = pos;

    /* RSAPublicKey: n, e */
    pos = 4u;
    _SSFRSAUTPutBnInt(pubOut, pubOutSize, &pos, &n);
    _SSFRSAUTPutBnInt(pubOut, pubOutSize, &pos, e);
    _SSFRSAUTCloseSeq(pubOut, pos);
    *pubOutLen = pos;
    return true;
}

/* DigestInfo prefixes written out again here, apart from the ones the module holds */
static const uint8_t _utDi256[] = {
    0x30u, 0x31u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u,
    0x02u, 0x01u, 0x05u, 0x00u, 0x04u, 0x20u
};
static const uint8_t _utDi384[] = {
    0x30u, 0x41u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u,
    0x02u, 0x02u, 0x05u, 0x00u, 0x04u, 0x30u
};
static const uint8_t _utDi512[] = {
    0x30u, 0x51u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u,
    0x02u, 0x03u, 0x05u, 0x00u, 0x04u, 0x40u
};
static const uint8_t _utDi256NoNull[] = {
    0x30u, 0x2Fu, 0x30u, 0x0Bu, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u,
    0x02u, 0x01u, 0x04u, 0x20u
};

/* --------------------------------------------------------------------------------------------- */
/* UT helper: copy a 30 82 LL LL DER SEQUENCE with INTEGER number idx replaced by the TLV repl.  */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFRSAUTReplaceInt(const uint8_t *der, size_t derLen, uint8_t idx,
                                  const uint8_t *repl, size_t replLen, uint8_t *out,
                                  size_t outSize)
{
    size_t pos = 4u;
    size_t start;
    size_t len;
    uint32_t outPos = 4u;
    uint8_t i;
    uint8_t k;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(repl != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(derLen > 4u);
    SSF_REQUIRE(outSize >= 4u);
    SSF_REQUIRE((der[0] == 0x30u) && (der[1] == 0x82u));

    for (i = 0; pos < derLen; i++)
    {
        start = pos;
        SSF_REQUIRE(der[pos] == 0x02u);
        pos++;
        /* Is the length in long form? */
        if ((der[pos] & 0x80u) != 0u)
        {
            /* Yes, read the k length bytes */
            k = (uint8_t)(der[pos] & 0x7Fu);
            pos++;
            len = 0u;
            while (k > 0u) { len = (len << 8) | der[pos]; pos++; k--; }
        }
        else
        {
            /* No, the byte is the length */
            len = der[pos];
            pos++;
        }
        pos += len;
        SSF_REQUIRE(pos <= derLen);
        /* Is this the INTEGER to replace? */
        if (i == idx)
        {
            /* Yes, write the replacement TLV */
            SSF_REQUIRE(((size_t)outPos + replLen) <= outSize);
            memcpy(&out[outPos], repl, replLen);
            outPos += (uint32_t)replLen;
        }
        else
        {
            /* No, copy it unchanged */
            SSF_REQUIRE(((size_t)outPos + (pos - start)) <= outSize);
            memcpy(&out[outPos], &der[start], pos - start);
            outPos += (uint32_t)(pos - start);
        }
    }
    SSF_REQUIRE(i > idx);
    _SSFRSAUTCloseSeq(out, outPos);
    return outPos;
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: copy a 30 82 LL LL DER SEQUENCE with INTEGER number idx replaced by 0 (SAFE-06).   */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFRSAUTZeroInt(const uint8_t *der, size_t derLen, uint8_t idx, uint8_t *out,
                               size_t outSize)
{
    static const uint8_t zeroInt[] = { 0x02u, 0x01u, 0x00u };

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(outSize >= derLen);

    return _SSFRSAUTReplaceInt(der, derLen, idx, zeroInt, sizeof(zeroInt), out, outSize);
}
#endif /* PKCS1_V15 && 2048 */

/* --------------------------------------------------------------------------------------------- */
/* UT helper: append INTEGER of mag (< 127) bytes msb, 0xFF.., lsb in short-form DER (RSA-11).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTPutShortIntTLV(uint8_t *der, uint32_t *pos, uint32_t mag, uint8_t msb,
                                    uint8_t lsb)
{
    uint32_t i;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE(mag >= 2u);
    SSF_REQUIRE(mag < 127u);
    SSF_REQUIRE((msb & 0x80u) == 0u);

    der[(*pos)++] = 0x02u;
    der[(*pos)++] = (uint8_t)mag;
    der[(*pos)++] = msb;
    for (i = 1u; i < (mag - 1u); i++) { der[(*pos)++] = 0xFFu; }
    der[(*pos)++] = lsb;
}

/* --------------------------------------------------------------------------------------------- */
/* UT helper: emit a DER INTEGER of 128..255 magnitude bytes (minimal 0x81 length form).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAUTPutMidIntTLV(uint8_t *der, uint32_t *pos, uint32_t mag, uint8_t msb,
                                  uint8_t lsb)
{
    uint32_t i;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE((mag >= 128u) && (mag <= 255u));
    SSF_REQUIRE((msb & 0x80u) == 0u);

    der[(*pos)++] = 0x02u;
    der[(*pos)++] = 0x81u;
    der[(*pos)++] = (uint8_t)mag;
    der[(*pos)++] = msb;
    for (i = 1u; i < (mag - 1u); i++) { der[(*pos)++] = 0xFFu; }
    der[(*pos)++] = lsb;
}

/* --------------------------------------------------------------------------------------------- */
/* AUDIT RSA-12: scrub-hook callback; counts calls and any buffer that is not all zero.          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _scrubCalls;
static uint32_t _scrubDirty;
static uint32_t _hookSeq;       /* Counts scrub-hook and stack-scrub-hook calls together */
static uint32_t _scrubSeq;      /* _hookSeq at the last scrub-hook call */
static uint32_t _stackScrubSeq; /* _hookSeq at the last stack-scrub-hook call */
static void _ScrubCheck(const void *buf, size_t bufSize)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    SSF_REQUIRE(buf != NULL);

    _scrubCalls++;
    _hookSeq++;
    _scrubSeq = _hookSeq;
    for (i = 0; i < bufSize; i++)
    {
        if (b[i] != 0u)
        {
            _scrubDirty++;
            break;
        }
    }
}

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
/* --------------------------------------------------------------------------------------------- */
/* RSA-09 fault: flips the low bit of qInv (the DER's last field, so its last byte) before the  */
/* pairwise consistency test.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _pctHookCalls;
static void _PCTCorruptQInv(uint8_t *privDer, size_t privDerLen)
{
    SSF_REQUIRE(privDer != NULL);
    SSF_REQUIRE(privDerLen > 0u);

    _pctHookCalls++;
    privDer[privDerLen - 1u] ^= 0x01u;
}
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

/* --------------------------------------------------------------------------------------------- */
/* SAFE-05: stack-scrub hook callback; counts calls, keeps the size, counts non-zero buffers.    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _stackScrubCalls;
static size_t _stackScrubLen;
static uint32_t _stackScrubSizes;
static uint32_t _stackScrubDirty;
static void _StackScrubCheck(const void *buf, size_t bufSize)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    SSF_REQUIRE(buf != NULL);

    /* First call, or a size different from the last call? */
    if ((_stackScrubCalls == 0u) || (bufSize != _stackScrubLen))
    {
        /* Yes, count a distinct size */
        _stackScrubSizes++;
    }
    _stackScrubCalls++;
    _hookSeq++;
    _stackScrubSeq = _hookSeq;
    _stackScrubLen = bufSize;
    for (i = 0; i < bufSize; i++)
    {
        if (b[i] != 0u)
        {
            _stackScrubDirty++;
            break;
        }
    }
}

/* Paints the stack below the caller, deeper than any scrub reaches, with a non-zero pattern. */
SSF_NOINLINE
static void _StackScrubPaint(void)
{
    volatile uint8_t paint[(2u * SSF_RSA_SIGN_STACK_SCRUB_BYTES) + 16384u];
    size_t i;

    for (i = 0; i < sizeof(paint); i++) paint[i] = 0xA5u;
}

/* Clears the stack-scrub hook counters. */
static void _StackScrubReset(void)
{
    _stackScrubCalls = 0u;
    _stackScrubLen = 0u;
    _stackScrubSizes = 0u;
    _stackScrubDirty = 0u;
}
/* --------------------------------------------------------------------------------------------- */
/* Returns true if lowercase hex text decodes into out, length to outLen, else false.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAUTHexToBytes(const char *hex, uint8_t *out, size_t outSize, size_t *outLen)
{
    size_t n = 0;
    uint8_t nib[2];
    uint8_t j;

    SSF_REQUIRE(hex != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(outLen != NULL);

    while (hex[0] != '\0')
    {
        for (j = 0; j < 2u; j++)
        {
            char c = hex[j];

            if ((c >= '0') && (c <= '9')) nib[j] = (uint8_t)(c - '0');
            else if ((c >= 'a') && (c <= 'f')) nib[j] = (uint8_t)((c - 'a') + 10);
            else return false;
        }
        if (n >= outSize) return false;
        out[n] = (uint8_t)((nib[0] << 4) | nib[1]);
        n++;
        hex += 2;
    }
    *outLen = n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if this build enables RSA keys of keyBits bits, else false.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAUTWpKeyBitsEnabled(uint16_t keyBits)
{
    switch (keyBits)
    {
    case 2048u: return (SSF_RSA_CONFIG_ENABLE_2048 == 1);
    case 3072u: return (SSF_RSA_CONFIG_ENABLE_3072 == 1);
    case 4096u: return (SSF_RSA_CONFIG_ENABLE_4096 == 1);
    default: return false;
    }
}
#endif /* SSF_RSA_ANY_ENABLED == 1 */

void SSFRSAUnitTest(void)
{
#if SSF_RSA_ANY_ENABLED == 0
    /* No RSA size is enabled: print "skipped" so main.c stays linkable for pure-ECC builds. */
    SSF_UT_PRINTF("(skipped: no SSF_RSA_CONFIG_ENABLE_2048 / 3072 / 4096 enabled)\n");
    return;
#else

    /* ---- SAFE-05: stack-scrub sizes, measured (Cortex-M4 GCC -Os) for k = 4, no margin ---- */
    /* Derived sizes match the static call-graph depth per RSA cap; re-measure if a frame changes */
#if (SSF_BN_MODEXP_WIN_K == 4u) && (SSF_RSA_CONFIG_STACK_SCRUB_MARGIN == 0u)
#if SSF_BN_MAX_MOD_LIMBS == 128u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 7864u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 7184u);
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_DERIVE == 5720u);
#endif
#elif SSF_BN_MAX_MOD_LIMBS == 96u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 6032u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 5520u);
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_DERIVE == 4376u);
#endif
#elif SSF_BN_MAX_MOD_LIMBS == 64u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 4200u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 3856u);
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_DERIVE == 3032u);
#endif
#endif /* SSF_BN_MAX_MOD_LIMBS */
#endif /* k = 4, no margin */

    /* The same at k = 5, where the exponentiation and Miller-Rabin terms set both sizes, and  */
    /* at k = 3, where the two inverse terms do: together with k = 4 they pin every term       */
#if (SSF_BN_MODEXP_WIN_K == 5u) && (SSF_RSA_CONFIG_STACK_SCRUB_MARGIN == 0u)
#if SSF_BN_MAX_MOD_LIMBS == 128u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 11984u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 11416u);
#endif
#elif SSF_BN_MAX_MOD_LIMBS == 96u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 9168u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 8728u);
#endif
#elif SSF_BN_MAX_MOD_LIMBS == 64u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 6352u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 6040u);
#endif
#endif /* SSF_BN_MAX_MOD_LIMBS */
#endif /* k = 5, no margin */
#if (SSF_BN_MODEXP_WIN_K == 3u) && (SSF_RSA_CONFIG_STACK_SCRUB_MARGIN == 0u)
#if SSF_BN_MAX_MOD_LIMBS == 128u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 7864u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 6112u);
#endif
#elif SSF_BN_MAX_MOD_LIMBS == 96u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 6032u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 4664u);
#endif
#elif SSF_BN_MAX_MOD_LIMBS == 64u
    SSF_ASSERT(SSF_RSA_SIGN_STACK_SCRUB_BYTES == 4200u);
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES == 3216u);
#endif
#endif /* SSF_BN_MAX_MOD_LIMBS */
#endif /* k = 3, no margin */

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    /* The keygen scrub covers each of its three chains at every window size; the derive stage */
    /* is the deepest of them for k < 4, so build with k = 1 to 3 for this to pin its term      */
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES >= (SSF_RSA_KEYGEN_STACK_SCRUB_MR +
                                                    SSF_RSA_CONFIG_STACK_SCRUB_MARGIN));
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES >= (SSF_RSA_KEYGEN_STACK_SCRUB_INV +
                                                    SSF_RSA_CONFIG_STACK_SCRUB_MARGIN));
    SSF_ASSERT(SSF_RSA_KEYGEN_STACK_SCRUB_BYTES >= (SSF_RSA_KEYGEN_STACK_SCRUB_DERIVE +
                                                    SSF_RSA_CONFIG_STACK_SCRUB_MARGIN));
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

    /* ---- SAFE-05: a failed sign still scrubs, once, at the sign size ---- */
    {
        static const uint8_t badDer[] = { 0x30u, 0x00u };
        uint8_t hash[32];
        uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        size_t sigLen;

        memset(hash, 0x5Au, sizeof(hash));
        _ssfrsaStackScrubTestHook = _StackScrubCheck;
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        _StackScrubReset();
        _StackScrubPaint();
        SSF_ASSERT(SSFRSASignPKCS1(badDer, sizeof(badDer), SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), sig, sizeof(sig), &sigLen) == false);
        SSF_ASSERT(_stackScrubCalls == 1u);
        SSF_ASSERT(_stackScrubLen == SSF_RSA_SIGN_STACK_SCRUB_BYTES);
        SSF_ASSERT(_stackScrubDirty == 0u);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        _StackScrubReset();
        _StackScrubPaint();
        SSF_ASSERT(SSFRSASignPSS(badDer, sizeof(badDer), SSF_RSA_HASH_SHA256,
                                 hash, sizeof(hash), sig, sizeof(sig), &sigLen) == false);
        SSF_ASSERT(_stackScrubCalls == 1u);
        SSF_ASSERT(_stackScrubLen == SSF_RSA_SIGN_STACK_SCRUB_BYTES);
        SSF_ASSERT(_stackScrubDirty == 0u);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
        _ssfrsaStackScrubTestHook = NULL;
    }

    /* ---- (Hardening) DER pubkey with n wider than SSF_BN_MAX_BYTES returns false ---- */
    {
        static uint8_t der[SSF_BN_MAX_BYTES + 32u];
        const uint32_t nMag = (uint32_t)SSF_BN_MAX_BYTES + 8u; /* exceeds the max BN byte width */
        const uint32_t content = (4u + nMag) + 5u;             /* INTEGER n TLV + INTEGER e TLV */
        uint32_t p = 0u;
        uint32_t i;

        der[p++] = 0x30u; /* SEQUENCE */
        der[p++] = 0x82u; /* 2-byte long-form length */
        der[p++] = (uint8_t)(content >> 8);
        der[p++] = (uint8_t)(content & 0xFFu);
        der[p++] = 0x02u; /* INTEGER n */
        der[p++] = 0x82u;
        der[p++] = (uint8_t)(nMag >> 8);
        der[p++] = (uint8_t)(nMag & 0xFFu);
        der[p++] = 0x7Fu; /* MSB: nonzero + positive (no leading-zero trim) */
        for (i = 1u; i < nMag; i++) { der[p++] = 0xFFu; }
        der[p++] = 0x02u; /* INTEGER e = 65537 */
        der[p++] = 0x03u;
        der[p++] = 0x01u; der[p++] = 0x00u; der[p++] = 0x01u;

        SSF_ASSERT((size_t)p <= sizeof(der));
        SSF_ASSERT(SSFRSAPubKeyIsValid(der, (size_t)p) == false);
    }

    /* ---- BN-07: keygen's d = 65537^(-1) mod lambda equals SSFBNModInvExt, rare carries ---- */
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    {
        SSFBN_DEFINE(lam, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(e, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(dRef, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(t, SSF_BN_MAX_LIMBS);
        uint32_t x = 0x85EBCA6Bu;
        uint32_t r;
        uint32_t it;
        uint16_t n;
        uint16_t k;

        for (it = 0u; it < 600u; it++)
        {
            /* Widths 2..8 and max; random, tiny top limb (borrows), lambda == -1 mod 65537 */
            n = (uint16_t)((it < 540u) ? (2u + (it % 7u)) : SSF_BN_MAX_MOD_LIMBS);
            for (k = 0u; k < n; k++)
            {
                x ^= (x << 13);
                x ^= (x >> 17);
                x ^= (x << 5);
                lam.limbs[k] = x;
            }
            lam.len = n;
            lam.limbs[0] &= ~1u;
            if ((it % 3u) == 1u) lam.limbs[n - 1u] = 1u + (x & 3u);
            if (lam.limbs[n - 1u] == 0u) lam.limbs[n - 1u] = 1u;
            r = SSFBNModUint32(&lam, 65537u);
            /* Is this the lambda == -1 mod 65537 shape? */
            if ((it % 3u) == 2u)
            {
                /* Yes, raise lambda to the next value == 65536 mod 65537, keeping it even */
                (void)SSFBNAddUint32(&lam, &lam, ((65536u + 65537u) - r) % 65537u);
                if ((lam.limbs[0] & 1u) != 0u) (void)SSFBNAddUint32(&lam, &lam, 65537u);
                SSF_ASSERT(SSFBNModUint32(&lam, 65537u) == 65536u);
            }
            if (SSFBNModUint32(&lam, 65537u) == 0u) continue; /* keygen's FIPS check excludes it */
            SSFBNSetUint32(&e, 65537u, n);
            SSF_ASSERT(SSFBNModInvExt(&dRef, &e, &lam) == true);
            _SSFRSAInvE65537Test(&d, &lam, &t, n);
            SSF_ASSERT((d.len == n) && (SSFBNCmp(&d, &dRef) == 0));
        }

        /* lambda = (d * 65537) - 1 where dividing by 65537 borrows below the top limb, so k = 1 */
        {
            static const uint32_t borrowLam[4][5] = {
                { 0x96CD407Au, 0x00003DB8u, 0x19CF53C1u, 0xF2797383u, 0x24F48292u },
                { 0x050F28C0u, 0x00009804u, 0x0A6A4EB5u, 0u, 0u },
                { 0x9AFFB9E1u, 0x000058E8u, 0x8CA7389Fu, 0x69F3B6C7u, 0x5B50EABAu },
                { 0xFB3001B9u, 0x8D16EEC8u, 0x2E370F5Eu, 0x0000B59Du, 0x66666766u } };
            static const uint16_t borrowLen[4] = { 5u, 3u, 5u, 5u };

            for (it = 0u; it < 4u; it++)
            {
                n = borrowLen[it];
                for (k = 0u; k < n; k++) lam.limbs[k] = borrowLam[it][k];
                lam.len = n;
                SSF_ASSERT(SSFBNModUint32(&lam, 65537u) == 65536u);
                SSFBNSetUint32(&e, 65537u, n);
                SSF_ASSERT(SSFBNModInvExt(&dRef, &e, &lam) == true);
                _SSFRSAInvE65537Test(&d, &lam, &t, n);
                SSF_ASSERT((d.len == n) && (SSFBNCmp(&d, &dRef) == 0));
            }
        }
    }
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

    /* ---- AUDIT RSA-12: KeyGen wipes the private-key DER scratch buffer ---- */
#if (SSF_RSA_CONFIG_ENABLE_KEYGEN == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1)
    {
        static uint8_t privDer[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
        static uint8_t pubDer[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        size_t privLen;
        size_t pubLen;

        _scrubCalls = 0u;
        _scrubDirty = 0u;
        _hookSeq = 0u;
        _scrubSeq = 0u;
        _stackScrubSeq = 0u;
        _ssfrsaScrubTestHook = _ScrubCheck;
        _StackScrubReset();
        _ssfrsaStackScrubTestHook = _StackScrubCheck;
        SSF_ASSERT(SSFRSAKeyGen(2048u, privDer, sizeof(privDer), &privLen, pubDer, sizeof(pubDer),
                                &pubLen) == true);
        SSF_ASSERT(_SSFRSAUTPIsAboveQ(privDer, privLen) == true);
        _ssfrsaScrubTestHook = NULL;
        _ssfrsaStackScrubTestHook = NULL;
        /* The encode stage's DER scratch wipe, then the pairwise consistency test's private */
        /* operation wipes its three buffers (RSA-09)                                         */
        SSF_ASSERT(_scrubCalls == 4u);
        SSF_ASSERT(_scrubDirty == 0u);
        /* SAFE-05: the key-generation core scrubs on its way out at the keygen size: that   */
        /* covers the derive step's freed frame and the prime search and q^-1 below it. The  */
        /* consistency test then scrubs below its own frame at the sign size (RSA-09)        */
        SSF_ASSERT(_stackScrubCalls == 2u);
        SSF_ASSERT(_stackScrubSizes == 2u);
        SSF_ASSERT(_stackScrubLen == SSF_RSA_SIGN_STACK_SCRUB_BYTES);
        SSF_ASSERT(_stackScrubDirty == 0u);
        /* The consistency test's stack scrub runs last, after its private operation's wipes */
        SSF_ASSERT(_scrubSeq == 5u);
        SSF_ASSERT(_stackScrubSeq == 6u);

        /* BN-02: PrivKeyIsValid scrubs the stack its checks (ModExp, Gcd, DivMod) ran in, */
        /* on success and on a malformed key alike                                          */
        _StackScrubReset();
        _ssfrsaStackScrubTestHook = _StackScrubCheck;
        SSF_ASSERT(SSFRSAPrivKeyIsValid(privDer, privLen) == true);
        SSF_ASSERT(_stackScrubCalls == 1u);
        SSF_ASSERT(_stackScrubLen == SSF_RSA_SIGN_STACK_SCRUB_BYTES);
        SSF_ASSERT(_stackScrubDirty == 0u);
        {
            static const uint8_t badDer[] = { 0x30u, 0x00u };

            _StackScrubReset();
            SSF_ASSERT(SSFRSAPrivKeyIsValid(badDer, sizeof(badDer)) == false);
            SSF_ASSERT(_stackScrubCalls == 1u);
            SSF_ASSERT(_stackScrubDirty == 0u);
        }
        _ssfrsaStackScrubTestHook = NULL;

        /* RSA-09: KeyGen's pairwise consistency test catches a key whose CRT values do not */
        /* invert e (here qInv corrupted after encoding): false, both outputs wiped           */
        {
            size_t k;

            _pctHookCalls = 0u;
            _ssfrsaKeyGenPCTTestHook = _PCTCorruptQInv;
            privLen = 0x5A5Au;
            pubLen = 0x5A5Au;
            SSF_ASSERT(SSFRSAKeyGen(2048u, privDer, sizeof(privDer), &privLen, pubDer,
                                    sizeof(pubDer), &pubLen) == false);
            _ssfrsaKeyGenPCTTestHook = NULL;
            SSF_ASSERT(_pctHookCalls == 1u);
            SSF_ASSERT((privLen == 0u) && (pubLen == 0u));
            for (k = 0; k < sizeof(privDer); k++) SSF_ASSERT(privDer[k] == 0u);
            for (k = 0; k < sizeof(pubDer); k++) SSF_ASSERT(pubDer[k] == 0u);

            /* Without the fault the same call succeeds and the hook is not needed */
            SSF_ASSERT(SSFRSAKeyGen(2048u, privDer, sizeof(privDer), &privLen, pubDer,
                                    sizeof(pubDer), &pubLen) == true);
            SSF_ASSERT(SSFRSAPrivKeyIsValid(privDer, privLen) == true);
        }

#if (SIZE_MAX > 0xFFFFFFFFu)
        /* RSA-12: a length over 4 GiB is refused, not truncated to the 32-bit cursor (which */
        /* here would land on the real length and accept); the bytes past it are not read   */
        SSF_ASSERT(SSFRSAPrivKeyIsValid(privDer, privLen + ((size_t)1u << 32)) == false);
        SSF_ASSERT(SSFRSAPubKeyIsValid(pubDer, pubLen + ((size_t)1u << 32)) == false);

        /* KeyGen takes an output size over 4 GiB, here with small low 32 bits, as large enough */
        SSF_ASSERT(SSFRSAKeyGen(2048u, privDer, ((size_t)1u << 32) + 800u, &privLen, pubDer,
                                ((size_t)1u << 32) + 10u, &pubLen) == true);
        SSF_ASSERT(SSFRSAPrivKeyIsValid(privDer, privLen) == true);
        SSF_ASSERT(SSFRSAPubKeyIsValid(pubDer, pubLen) == true);
#endif /* SIZE_MAX */
    }
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN && SSF_RSA_CONFIG_ENABLE_2048 */

    /* ---- AUDIT RSA-11: CRT primes narrower than half the modulus are refused, not trapped ---- */
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    {
        static uint8_t der[4u + 3u + (3u * 260u) + (5u * 20u)];
        static uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        uint8_t hash[32];
        size_t sigLen = 0u;
        uint32_t p = 4u;
        uint32_t i;

        memset(hash, 0x5A, sizeof(hash));
        der[p++] = 0x02u; der[p++] = 0x01u; der[p++] = 0x00u;
        _SSFRSAUTPutIntTLV(der, &p, 256u, 0xC5u, 0x01u);
        _SSFRSAUTPutShortIntTLV(der, &p, 3u, 0x01u, 0x01u);
        _SSFRSAUTPutIntTLV(der, &p, 256u, 0x41u, 0x01u);
        for (i = 0; i < 5u; i++) { _SSFRSAUTPutShortIntTLV(der, &p, 16u, 0x41u, 0x03u); }
        _SSFRSAUTCloseSeq(der, p);
        SSF_ASSERT((size_t)p <= sizeof(der));

        SSF_ASSERT(SSFRSAPrivKeyIsValid(der, (size_t)p) == false);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSASignPKCS1(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                   sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSASignPSS(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                 sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */

    /* ---- COV-1: PrivKeyIsValid refuses d = 0, d = 1 and q = 1 (each odd/width-legal) ---- */
    /* p = 1 is unreachable: p is pinned to half the modulus width, which is range-checked */
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    {
        static uint8_t der[1400u];
        uint32_t p;
        uint32_t i;
        uint8_t which;

        for (which = 0u; which < 3u; which++)
        {
            p = 4u;
            der[p++] = 0x02u; der[p++] = 0x01u; der[p++] = 0x00u;  /* version 0 */
            _SSFRSAUTPutIntTLV(der, &p, 256u, 0xC5u, 0x01u);       /* n: 2048 bits, odd */
            _SSFRSAUTPutShortIntTLV(der, &p, 3u, 0x01u, 0x01u);    /* e = 0x01FF01 */
            /* Is this a bad d case? */
            if (which < 2u)
            {
                /* Yes, d = 0 or d = 1 */
                der[p++] = 0x02u;
                der[p++] = 0x01u;
                der[p++] = which;
            }
            else
            {
                /* No, d is wide and odd */
                _SSFRSAUTPutIntTLV(der, &p, 256u, 0x41u, 0x01u);
            }
            _SSFRSAUTPutMidIntTLV(der, &p, 128u, 0x45u, 0x01u);    /* p: half width, odd */
            /* Is this the bad q case? */
            if (which == 2u)
            {
                /* Yes, q = 1 */
                der[p++] = 0x02u;
                der[p++] = 0x01u;
                der[p++] = 0x01u;
            }
            else
            {
                /* No, q is half width and odd */
                _SSFRSAUTPutMidIntTLV(der, &p, 128u, 0x43u, 0x01u);
            }
            for (i = 0; i < 3u; i++) { _SSFRSAUTPutMidIntTLV(der, &p, 128u, 0x41u, 0x03u); }
            _SSFRSAUTCloseSeq(der, p);
            SSF_ASSERT((size_t)p <= sizeof(der));

            SSF_ASSERT(SSFRSAPrivKeyIsValid(der, (size_t)p) == false);
        }
    }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */

    /* ---- The private key decoder refuses an even, zero, negative or too-wide modulus ---- */
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    {
        static uint8_t der[4u + 3u + (2u * (SSF_RSA_MAX_KEY_BYTES + 6u)) + 10u + (5u * 300u)];
        static uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        uint8_t hash[32];
        size_t sigLen = 0u;
        uint32_t nMag;
        uint32_t hMag;
        uint32_t p;
        uint32_t i;
        uint8_t which;

        memset(hash, 0x5A, sizeof(hash));
        for (which = 0u; which < 4u; which++)
        {
            /* An even 2048-bit modulus, an odd one a byte wider than the largest key, zero, or */
            /* a negative one */
            nMag = (which == 1u) ? (SSF_RSA_MAX_KEY_BYTES + 1u) : 256u;
            hMag = (nMag + 1u) / 2u;
            p = 4u;
            der[p++] = 0x02u; der[p++] = 0x01u; der[p++] = 0x00u;  /* version 0 */
            if (which >= 2u)
            {
                /* n = 0: no magnitude bytes left once its one zero byte is stripped; n = -123 */
                der[p++] = 0x02u; der[p++] = 0x01u; der[p++] = (which == 2u) ? 0x00u : 0x85u;
            }
            else
            {
                _SSFRSAUTPutIntTLV(der, &p, nMag, 0x45u, (which == 0u) ? 0x00u : 0x01u);
            }
            _SSFRSAUTPutShortIntTLV(der, &p, 3u, 0x01u, 0x01u);    /* e = 0x01FF01 */
            _SSFRSAUTPutIntTLV(der, &p, nMag, 0x41u, 0x01u);       /* d */
            for (i = 0; i < 5u; i++)
            {
                /* p and q odd at half width; dp, dq, qInv within it */
                _SSFRSAUTPutIntTLV(der, &p, hMag, 0x43u, 0x01u);
            }
            _SSFRSAUTCloseSeq(der, p);
            SSF_ASSERT((size_t)p <= sizeof(der));

            SSF_ASSERT(SSFRSAPrivKeyIsValid(der, (size_t)p) == false);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
            SSF_ASSERT(SSFRSASignPKCS1(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                       sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                     sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
        }
    }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */

    /* ---- AUDIT RSA-6: PSS verify checks the byte dropped when bitLen(n) = 1 mod 8 ---- */
#if (SSF_RSA_CONFIG_ENABLE_PSS == 1) && (SSF_RSA_MAX_KEY_BYTES >= 257u)
    {
        static const uint8_t rsa6Pub[270] = {
            0x30u, 0x82u, 0x01u, 0x0Au, 0x02u, 0x82u, 0x01u, 0x01u, 0x01u, 0x31u, 0xEBu, 0x6Eu,
            0x93u, 0xE4u, 0x64u, 0xC0u, 0x9Du, 0x3Bu, 0xE0u, 0x23u, 0xBCu, 0x17u, 0x58u, 0xD0u,
            0xCAu, 0xF7u, 0x7Fu, 0x5Eu, 0xFBu, 0x24u, 0x04u, 0xD8u, 0x41u, 0x7Cu, 0xF3u, 0xD1u,
            0x84u, 0x12u, 0x39u, 0x45u, 0x20u, 0x52u, 0x3Du, 0xAFu, 0x3Au, 0x3Eu, 0xD1u, 0xDDu,
            0xD0u, 0x37u, 0xA2u, 0xE2u, 0x84u, 0x85u, 0x49u, 0x51u, 0x94u, 0xEAu, 0x0Eu, 0x41u,
            0xDFu, 0xA3u, 0xE5u, 0x83u, 0x5Au, 0x14u, 0xD1u, 0xF8u, 0xA9u, 0x10u, 0x5Du, 0xB6u,
            0x98u, 0xAAu, 0x05u, 0xD8u, 0xC0u, 0xDDu, 0x0Au, 0x0Eu, 0x5Au, 0x9Eu, 0xE9u, 0x77u,
            0x78u, 0x8Bu, 0x12u, 0x6Au, 0xE4u, 0x36u, 0x6Bu, 0xC9u, 0x20u, 0x70u, 0x0Cu, 0x71u,
            0x00u, 0x97u, 0x22u, 0xDCu, 0x75u, 0x7Cu, 0x3Bu, 0x93u, 0x93u, 0xB4u, 0x47u, 0xD1u,
            0x1Cu, 0xFDu, 0x88u, 0x55u, 0x74u, 0x24u, 0xA7u, 0x8Bu, 0xEDu, 0xDCu, 0xB7u, 0xF2u,
            0xCBu, 0xF4u, 0xE3u, 0xA7u, 0x6Au, 0x7Eu, 0x64u, 0x58u, 0x8Fu, 0x8Eu, 0x14u, 0x20u,
            0xFEu, 0xAFu, 0x0Du, 0xA2u, 0xC7u, 0x8Bu, 0xBEu, 0x5Bu, 0xE9u, 0x45u, 0xA8u, 0xBEu,
            0x61u, 0xABu, 0x2Fu, 0x27u, 0xB6u, 0xD0u, 0xEEu, 0xEDu, 0xE6u, 0x4Eu, 0x70u, 0x4Eu,
            0xDCu, 0x4Eu, 0x85u, 0x76u, 0xBDu, 0xC9u, 0x53u, 0x40u, 0x28u, 0xF8u, 0x9Eu, 0x8Cu,
            0x33u, 0x36u, 0x0Du, 0x16u, 0xA6u, 0x31u, 0x29u, 0x3Cu, 0x30u, 0xB0u, 0xDDu, 0x93u,
            0xB4u, 0xD6u, 0xC4u, 0xB2u, 0x7Fu, 0x69u, 0x47u, 0x6Eu, 0x83u, 0x80u, 0xCFu, 0xDCu,
            0x84u, 0xC7u, 0x50u, 0x27u, 0xD1u, 0x0Fu, 0xD2u, 0x32u, 0x1Du, 0xC2u, 0x5Au, 0xE4u,
            0xACu, 0x29u, 0x48u, 0xC7u, 0x0Du, 0xD5u, 0x49u, 0x59u, 0x9Cu, 0x5Bu, 0x3Eu, 0x15u,
            0xC6u, 0xC9u, 0x23u, 0x0Eu, 0xC6u, 0x80u, 0x98u, 0xEFu, 0x84u, 0x29u, 0xEFu, 0x68u,
            0xE2u, 0x3Bu, 0xC7u, 0x3Eu, 0x00u, 0x2Eu, 0xD5u, 0x27u, 0x22u, 0x6Bu, 0xE5u, 0xAFu,
            0xC1u, 0xD8u, 0x11u, 0xC7u, 0x79u, 0x50u, 0x39u, 0x45u, 0x08u, 0xDAu, 0xF6u, 0x0Du,
            0xD9u, 0x4Du, 0x5Du, 0x1Du, 0x7Cu, 0x0Du, 0xACu, 0xE4u, 0x78u, 0x57u, 0xF7u, 0xB0u,
            0xB9u, 0x02u, 0x03u, 0x01u, 0x00u, 0x01u
        };
        static const uint8_t rsa6Hash[32] = {
            0xA0u, 0xA1u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u, 0xA7u, 0xA8u, 0xA9u, 0xAAu, 0xABu,
            0xACu, 0xADu, 0xAEu, 0xAFu, 0xB0u, 0xB1u, 0xB2u, 0xB3u, 0xB4u, 0xB5u, 0xB6u, 0xB7u,
            0xB8u, 0xB9u, 0xBAu, 0xBBu, 0xBCu, 0xBDu, 0xBEu, 0xBFu
        };
        /* Vectors from a Python RSA/PSS model; OpenSSL verifies SigGood and rejects SigHigh */
        static const uint8_t rsa6SigGood[257] = {
            0x00u, 0xA4u, 0x8Eu, 0xA9u, 0xABu, 0x6Eu, 0xAEu, 0xF3u, 0x15u, 0x38u, 0xE4u, 0x51u,
            0xADu, 0xB0u, 0x7Cu, 0x64u, 0xD2u, 0x4Bu, 0x68u, 0xFBu, 0xDCu, 0x09u, 0xE3u, 0x00u,
            0x74u, 0xC8u, 0x39u, 0xF0u, 0x92u, 0x17u, 0x06u, 0xA1u, 0x2Eu, 0xD7u, 0xACu, 0x25u,
            0xB4u, 0xEEu, 0xDDu, 0x7Eu, 0x56u, 0xB2u, 0x05u, 0x45u, 0x08u, 0xD9u, 0x73u, 0xFEu,
            0xF9u, 0x7Du, 0x22u, 0x4Du, 0xB7u, 0x7Eu, 0xE4u, 0x4Bu, 0x30u, 0x81u, 0x43u, 0xC8u,
            0xD8u, 0xF7u, 0x69u, 0x53u, 0xBFu, 0xF0u, 0x3Du, 0x66u, 0x34u, 0x1Cu, 0x5Cu, 0x0Bu,
            0x32u, 0xD9u, 0xBDu, 0x7Au, 0xB1u, 0x7Du, 0x12u, 0x99u, 0xECu, 0xEDu, 0x88u, 0x8Du,
            0x33u, 0x09u, 0x0Cu, 0x86u, 0x46u, 0xD0u, 0x09u, 0x79u, 0x3Bu, 0x12u, 0xFDu, 0x65u,
            0x24u, 0x10u, 0x60u, 0x8Au, 0xDAu, 0x4Au, 0x9Fu, 0xB2u, 0xD2u, 0xDDu, 0x50u, 0x38u,
            0xB4u, 0xF3u, 0xFDu, 0x09u, 0xE3u, 0xECu, 0x58u, 0xE0u, 0xFEu, 0x28u, 0x2Fu, 0xDFu,
            0x37u, 0xB9u, 0x9Bu, 0xF8u, 0xD0u, 0xDAu, 0x40u, 0x28u, 0xC9u, 0x70u, 0xD6u, 0xB1u,
            0x44u, 0x68u, 0x0Cu, 0xD3u, 0xB3u, 0xFFu, 0x42u, 0x79u, 0x1Fu, 0x5Au, 0xA9u, 0x5Au,
            0x40u, 0x65u, 0xBBu, 0x9Cu, 0xB2u, 0x56u, 0x30u, 0xB2u, 0xF1u, 0x42u, 0x9Bu, 0xF7u,
            0xDFu, 0x9Eu, 0x8Eu, 0xC1u, 0xB8u, 0xE0u, 0x13u, 0x35u, 0x42u, 0xBDu, 0xE1u, 0x43u,
            0x54u, 0xF2u, 0x6Fu, 0x5Du, 0x49u, 0x7Cu, 0x31u, 0x49u, 0x19u, 0xFFu, 0x48u, 0x46u,
            0xA6u, 0x2Fu, 0x33u, 0xFFu, 0xABu, 0x2Bu, 0x38u, 0xB5u, 0xF8u, 0xABu, 0x81u, 0x5Bu,
            0x3Bu, 0xBCu, 0x5Du, 0x14u, 0xFDu, 0xAEu, 0x16u, 0xC6u, 0x5Fu, 0x48u, 0xBFu, 0xFFu,
            0x38u, 0x78u, 0xB3u, 0x74u, 0x46u, 0xADu, 0x8Cu, 0x01u, 0x1Fu, 0xD4u, 0x51u, 0xDBu,
            0xEDu, 0x92u, 0x5Fu, 0xC0u, 0xEEu, 0xFAu, 0x42u, 0x10u, 0x6Eu, 0x3Eu, 0xCAu, 0xD4u,
            0x9Eu, 0x43u, 0x2Bu, 0x8Fu, 0xBAu, 0xB0u, 0x3Au, 0x4Au, 0x1Cu, 0xEAu, 0x9Eu, 0x5Eu,
            0x40u, 0x16u, 0x15u, 0xD6u, 0xBBu, 0x88u, 0x00u, 0xBEu, 0xC5u, 0x11u, 0xCCu, 0xA1u,
            0x0Fu, 0x88u, 0x70u, 0x5Eu, 0x40u
        };
        static const uint8_t rsa6SigHigh[257] = {
            0x00u, 0x56u, 0xB5u, 0xB1u, 0x34u, 0x77u, 0x81u, 0xEEu, 0x76u, 0x51u, 0x68u, 0x99u,
            0x3Au, 0xEDu, 0x0Cu, 0x8Bu, 0x5Fu, 0x7Eu, 0x37u, 0xC4u, 0x8Fu, 0x05u, 0xA1u, 0xF6u,
            0xCBu, 0x99u, 0x35u, 0x1Eu, 0x52u, 0xCFu, 0xE6u, 0xC5u, 0x39u, 0x75u, 0x64u, 0x6Fu,
            0xDFu, 0x77u, 0x69u, 0x9Cu, 0x8Bu, 0x70u, 0x6Bu, 0x1Eu, 0x6Bu, 0x40u, 0xD0u, 0x12u,
            0x6Bu, 0xEDu, 0x3Eu, 0xD8u, 0x51u, 0xA5u, 0x75u, 0x63u, 0x28u, 0x0Cu, 0xBBu, 0x58u,
            0x94u, 0x8Du, 0x07u, 0x67u, 0xADu, 0xCAu, 0x4Fu, 0xB9u, 0x1Bu, 0xFDu, 0x09u, 0xB7u,
            0xC4u, 0x35u, 0x6Au, 0x4Fu, 0x86u, 0x3Du, 0x5Du, 0xDCu, 0xDAu, 0x25u, 0xF9u, 0xA1u,
            0x03u, 0xCBu, 0xD1u, 0x00u, 0x87u, 0xFFu, 0x8Eu, 0x43u, 0x52u, 0x95u, 0xFFu, 0x5Bu,
            0x1Cu, 0x72u, 0x7Eu, 0xF7u, 0xF4u, 0x91u, 0x29u, 0x92u, 0x95u, 0x2Du, 0x47u, 0x5Fu,
            0x86u, 0x3Cu, 0x1Fu, 0x86u, 0x53u, 0x5Au, 0x5Cu, 0x11u, 0x19u, 0x73u, 0xBCu, 0x38u,
            0x59u, 0x44u, 0x02u, 0x8Bu, 0xDDu, 0x7Bu, 0x5Fu, 0xAAu, 0x4Bu, 0xB4u, 0x02u, 0xDFu,
            0x6Bu, 0x6Fu, 0xA0u, 0x5Cu, 0x58u, 0x81u, 0xB4u, 0xDCu, 0x84u, 0x4Au, 0xC6u, 0xA2u,
            0x92u, 0xD2u, 0xB0u, 0xE8u, 0x8Bu, 0x3Du, 0x70u, 0xA9u, 0xE7u, 0x1Au, 0xF1u, 0x87u,
            0x7Eu, 0xDDu, 0x13u, 0x47u, 0xD6u, 0xFDu, 0xC5u, 0x3Fu, 0xB9u, 0x71u, 0x60u, 0x1Du,
            0x19u, 0x14u, 0x7Fu, 0xE6u, 0x3Du, 0x0Du, 0xFAu, 0xCBu, 0x22u, 0x04u, 0xE4u, 0x80u,
            0x83u, 0x23u, 0xB0u, 0xCDu, 0x6Eu, 0x98u, 0x39u, 0xAEu, 0x33u, 0x45u, 0xBFu, 0x53u,
            0x14u, 0x27u, 0x23u, 0xCAu, 0xCDu, 0xBBu, 0x55u, 0x60u, 0xD6u, 0xC1u, 0xB5u, 0x34u,
            0xA2u, 0xD0u, 0x2Du, 0xB2u, 0x01u, 0x46u, 0x49u, 0xF2u, 0x7Bu, 0xD2u, 0x48u, 0xD9u,
            0xB5u, 0x99u, 0xFEu, 0x51u, 0xB0u, 0x28u, 0x26u, 0xF0u, 0x93u, 0xA9u, 0x74u, 0xC7u,
            0x03u, 0xADu, 0x13u, 0x21u, 0x36u, 0xFCu, 0xEDu, 0xEAu, 0x24u, 0x08u, 0xEDu, 0x9Bu,
            0x41u, 0x0Eu, 0x6Fu, 0x1Bu, 0xB2u, 0x81u, 0x75u, 0x4Bu, 0x40u, 0xCDu, 0x79u, 0x21u,
            0xD5u, 0x72u, 0x53u, 0x9Bu, 0x0Bu
        };

        SSF_ASSERT(SSFRSAVerifyPSS(rsa6Pub, sizeof(rsa6Pub), SSF_RSA_HASH_SHA256, rsa6Hash,
                                   sizeof(rsa6Hash), 32u, rsa6SigGood,
                                   sizeof(rsa6SigGood)) == true);
        SSF_ASSERT(SSFRSAVerifyPSS(rsa6Pub, sizeof(rsa6Pub), SSF_RSA_HASH_SHA256, rsa6Hash,
                                   sizeof(rsa6Hash), 32u, rsa6SigHigh,
                                   sizeof(rsa6SigHigh)) == false);
    }
#endif /* SSF_RSA_CONFIG_ENABLE_PSS && SSF_RSA_MAX_KEY_BYTES >= 257 */

    /* ---- COV-7: PSS verify when bitLen(n) = 1 mod 8 (emLen = keyBytes - 1, EM left-padded) -- */
    /* 2049-bit key (p 1025 bits, q 1024 bits) built offline, checked with openssl rsa -check */
#if (SSF_RSA_CONFIG_ENABLE_PSS == 1) && (SSF_RSA_MAX_KEY_BYTES >= 257u)
    {
        static const uint8_t rsa2049Priv[1192] = {
            0x30u, 0x82u, 0x04u, 0xA4u, 0x02u, 0x01u, 0x00u, 0x02u, 0x82u, 0x01u, 0x01u, 0x01u,
            0xBBu, 0xFCu, 0x8Fu, 0xE3u, 0x49u, 0x35u, 0x3Au, 0x3Du, 0xF9u, 0x7Cu, 0x05u, 0x37u,
            0x9Bu, 0x8Bu, 0x98u, 0x48u, 0xB2u, 0x4Au, 0x3Bu, 0x5Fu, 0x01u, 0xA2u, 0x90u, 0x10u,
            0x7Fu, 0x35u, 0x3Au, 0x3Bu, 0x8Cu, 0xB7u, 0x14u, 0x84u, 0x99u, 0xE8u, 0x73u, 0x02u,
            0x53u, 0x81u, 0xC4u, 0xC6u, 0xBFu, 0x73u, 0x51u, 0x09u, 0x64u, 0x9Du, 0x81u, 0xA5u,
            0x79u, 0x97u, 0xA5u, 0x90u, 0x6Eu, 0x88u, 0x6Cu, 0x3Cu, 0x31u, 0xCAu, 0x42u, 0xE5u,
            0xDCu, 0xE3u, 0x8Fu, 0xD0u, 0x04u, 0x82u, 0xF1u, 0x6Bu, 0x25u, 0xEEu, 0x62u, 0x23u,
            0x06u, 0x8Eu, 0x08u, 0xEDu, 0x9Bu, 0xEAu, 0xF4u, 0x3Bu, 0x5Fu, 0x29u, 0x83u, 0x93u,
            0x33u, 0x2Du, 0x65u, 0x3Du, 0x48u, 0xC1u, 0x37u, 0x29u, 0x2Au, 0x0Bu, 0xE6u, 0x3Fu,
            0x3Cu, 0x1Au, 0x34u, 0x3Cu, 0x35u, 0x76u, 0x1Eu, 0x96u, 0x8Fu, 0x4Au, 0x12u, 0x5Du,
            0xE5u, 0x9Du, 0xF2u, 0x9Du, 0x04u, 0xD5u, 0x0Bu, 0xD8u, 0x86u, 0x89u, 0xA6u, 0xBBu,
            0x51u, 0x81u, 0x9Eu, 0xEDu, 0xA6u, 0xE6u, 0x80u, 0x9Fu, 0x02u, 0x0Eu, 0x60u, 0x50u,
            0xF2u, 0x7Au, 0xC1u, 0x84u, 0x3Cu, 0xD5u, 0x0Au, 0x4Au, 0x82u, 0x9Au, 0x15u, 0xD1u,
            0x67u, 0x1Bu, 0xE8u, 0x4Du, 0xB9u, 0xCFu, 0x05u, 0x62u, 0x6Du, 0x44u, 0x54u, 0x3Au,
            0xB6u, 0x95u, 0xFBu, 0xCAu, 0x2Cu, 0xE0u, 0xDAu, 0x9Cu, 0x76u, 0x1Cu, 0x78u, 0x22u,
            0xF8u, 0x6Bu, 0xC9u, 0x86u, 0x18u, 0xF0u, 0xD2u, 0xABu, 0xB0u, 0xAAu, 0xFDu, 0x69u,
            0xB9u, 0x49u, 0xDFu, 0x40u, 0x6Bu, 0x30u, 0x37u, 0x9Au, 0x84u, 0x2Au, 0xF9u, 0x10u,
            0xF7u, 0x8Fu, 0xBFu, 0x03u, 0xE5u, 0x33u, 0x3Bu, 0xB3u, 0xA8u, 0xA8u, 0xBDu, 0x68u,
            0x30u, 0x79u, 0xCAu, 0x1Au, 0xB3u, 0x1Du, 0x28u, 0x4Au, 0x98u, 0xA7u, 0xD1u, 0x26u,
            0x37u, 0x84u, 0x7Cu, 0x8Au, 0x0Bu, 0x1Au, 0x6Cu, 0x61u, 0xE7u, 0xEEu, 0x06u, 0xAEu,
            0xE8u, 0x14u, 0x12u, 0x33u, 0x46u, 0x10u, 0x7Cu, 0x82u, 0x84u, 0xAEu, 0xA7u, 0xE9u,
            0x33u, 0x2Bu, 0xE8u, 0xA8u, 0x68u, 0xC8u, 0x48u, 0x10u, 0xD4u, 0x5Bu, 0xCBu, 0xF1u,
            0xA7u, 0x8Au, 0x5Bu, 0x53u, 0x02u, 0x03u, 0x01u, 0x00u, 0x01u, 0x02u, 0x82u, 0x01u,
            0x01u, 0x00u, 0xC8u, 0xFEu, 0xD4u, 0x90u, 0xFBu, 0xA2u, 0x6Au, 0x24u, 0x86u, 0x5Eu,
            0x5Bu, 0xEAu, 0x49u, 0xB3u, 0x8Fu, 0x94u, 0x51u, 0x8Au, 0x83u, 0x88u, 0x46u, 0x30u,
            0x36u, 0xF2u, 0x10u, 0xF4u, 0xA2u, 0xD1u, 0x34u, 0xA9u, 0xE9u, 0x53u, 0x02u, 0x6Eu,
            0x16u, 0x2Au, 0xD6u, 0x6Du, 0x28u, 0x0Du, 0x25u, 0xBCu, 0xE9u, 0xD1u, 0xCBu, 0xC7u,
            0xF6u, 0x5Au, 0x58u, 0x4Au, 0x8Bu, 0xBCu, 0x70u, 0x1Du, 0xB8u, 0x8Au, 0x23u, 0xACu,
            0x42u, 0x4Eu, 0xD7u, 0x89u, 0xF9u, 0xA0u, 0x1Du, 0x7Au, 0xBEu, 0x1Au, 0x58u, 0xC8u,
            0xABu, 0x8Au, 0xD9u, 0xBBu, 0xD1u, 0x54u, 0xE8u, 0x42u, 0x1Cu, 0xA1u, 0x08u, 0x3Au,
            0xBEu, 0x03u, 0x14u, 0xA7u, 0x17u, 0x6Fu, 0x00u, 0x11u, 0xE0u, 0x8Bu, 0xF5u, 0x29u,
            0xFFu, 0xE9u, 0x5Eu, 0xA7u, 0x2Au, 0x40u, 0x9Bu, 0x9Fu, 0x46u, 0xC7u, 0xB8u, 0x44u,
            0xBBu, 0x3Du, 0xE0u, 0xE6u, 0x79u, 0x60u, 0x16u, 0x40u, 0xF0u, 0xA4u, 0xECu, 0x7Bu,
            0x42u, 0x8Du, 0x08u, 0xA0u, 0x1Au, 0xB7u, 0xD1u, 0xD8u, 0x06u, 0x1Fu, 0x34u, 0x28u,
            0x90u, 0x09u, 0xEBu, 0x8Eu, 0xE5u, 0x3Fu, 0xFCu, 0xDFu, 0x17u, 0x7Eu, 0xD7u, 0xCEu,
            0x4Fu, 0x1Fu, 0xBDu, 0x32u, 0x53u, 0x8Au, 0x3Cu, 0x28u, 0xC7u, 0x5Du, 0x66u, 0x88u,
            0x81u, 0x31u, 0x19u, 0x52u, 0xA1u, 0xD5u, 0xB5u, 0x9Fu, 0xC5u, 0xB8u, 0x5Du, 0x23u,
            0xA2u, 0xE3u, 0x64u, 0x5Bu, 0x17u, 0xB6u, 0x71u, 0x3Bu, 0xBFu, 0xD9u, 0x65u, 0xA6u,
            0x39u, 0x16u, 0xAEu, 0xD4u, 0xCDu, 0x15u, 0x17u, 0x98u, 0xE7u, 0x18u, 0x69u, 0x69u,
            0x5Du, 0x6Au, 0x27u, 0x3Eu, 0xCCu, 0x33u, 0xAEu, 0x27u, 0x23u, 0x97u, 0x52u, 0x81u,
            0x6Du, 0xDAu, 0x15u, 0x43u, 0x4Bu, 0xC4u, 0x10u, 0x43u, 0xF0u, 0x35u, 0x65u, 0xABu,
            0x64u, 0xE7u, 0x44u, 0x2Cu, 0x63u, 0x84u, 0xF6u, 0x57u, 0x01u, 0xBDu, 0xB4u, 0x9Au,
            0x7Eu, 0x12u, 0xD0u, 0x6Bu, 0x25u, 0x81u, 0x46u, 0x72u, 0xD8u, 0xE1u, 0xAEu, 0x12u,
            0xE1u, 0x50u, 0xDEu, 0xB1u, 0x66u, 0xAEu, 0x31u, 0x44u, 0x6Cu, 0xA3u, 0xAEu, 0x85u,
            0x6Eu, 0xF3u, 0x15u, 0x8Du, 0x3Au, 0x31u, 0x02u, 0x81u, 0x81u, 0x01u, 0xD4u, 0x4Au,
            0x78u, 0x1Eu, 0xBBu, 0x11u, 0x61u, 0x24u, 0x8Au, 0x0Bu, 0xBCu, 0x74u, 0x69u, 0x37u,
            0x0Du, 0x92u, 0x62u, 0x06u, 0xEEu, 0x23u, 0xAAu, 0x87u, 0x14u, 0x45u, 0x2Fu, 0x97u,
            0x66u, 0x50u, 0xD0u, 0xFFu, 0xB6u, 0x31u, 0x2Fu, 0x70u, 0xEEu, 0xBAu, 0xF8u, 0x09u,
            0x74u, 0x80u, 0xD0u, 0x9Cu, 0x93u, 0xF1u, 0xF6u, 0x2Au, 0x4Bu, 0xD0u, 0xF5u, 0x7Cu,
            0xB9u, 0xD4u, 0xB4u, 0x15u, 0x57u, 0x55u, 0xCDu, 0x3Bu, 0x0Cu, 0xC4u, 0xD8u, 0x61u,
            0xB8u, 0x1Cu, 0x15u, 0x64u, 0x5Bu, 0x26u, 0x09u, 0xF1u, 0x94u, 0x54u, 0x7Cu, 0x28u,
            0xEEu, 0xB8u, 0x98u, 0x03u, 0xF7u, 0x88u, 0x41u, 0x7Au, 0x60u, 0xDEu, 0x21u, 0x19u,
            0x03u, 0xD6u, 0x9Du, 0xD9u, 0x10u, 0x33u, 0x75u, 0xE8u, 0x9Cu, 0xE9u, 0x6Cu, 0x1Eu,
            0xC2u, 0xDDu, 0x2Fu, 0xE0u, 0x11u, 0xBFu, 0x81u, 0x9Au, 0xF6u, 0x6Fu, 0x28u, 0x44u,
            0x1Cu, 0x6Eu, 0xCBu, 0x0Cu, 0xF8u, 0xB1u, 0xF9u, 0x7Cu, 0xFEu, 0x2Cu, 0x09u, 0xBDu,
            0x63u, 0x16u, 0x3Eu, 0xD2u, 0x6Bu, 0xD9u, 0x02u, 0x81u, 0x81u, 0x00u, 0xF2u, 0xB6u,
            0xADu, 0x82u, 0x63u, 0x3Cu, 0xCFu, 0xCDu, 0xC1u, 0x19u, 0xB3u, 0x9Au, 0x11u, 0x5Eu,
            0x9Fu, 0xA6u, 0x91u, 0x71u, 0x16u, 0xCEu, 0x62u, 0x54u, 0x9Fu, 0x0Bu, 0xF3u, 0x41u,
            0x55u, 0x7Au, 0x0Cu, 0x9Fu, 0xF3u, 0xA4u, 0x0Eu, 0x72u, 0xD1u, 0x4Fu, 0xF9u, 0x34u,
            0x16u, 0x4Eu, 0x29u, 0xCAu, 0x2Fu, 0xD8u, 0x3Du, 0xC7u, 0xF9u, 0xC4u, 0x9Au, 0x72u,
            0x84u, 0x99u, 0x53u, 0xA0u, 0x32u, 0xD2u, 0xA1u, 0xE8u, 0xDBu, 0x68u, 0x01u, 0xB1u,
            0x9Au, 0xBBu, 0x64u, 0xFCu, 0xB4u, 0xB4u, 0x07u, 0xE9u, 0x22u, 0xC8u, 0x1Fu, 0x32u,
            0x39u, 0xA1u, 0xD7u, 0x36u, 0x59u, 0xCDu, 0xD1u, 0x0Au, 0xA2u, 0xF7u, 0x1Au, 0x4Du,
            0x6Bu, 0x2Cu, 0x44u, 0x08u, 0xCDu, 0xC9u, 0x2Du, 0xF8u, 0xBFu, 0xCDu, 0xBFu, 0x72u,
            0x6Eu, 0xECu, 0xBBu, 0x32u, 0x94u, 0x26u, 0xDEu, 0xCDu, 0x0Au, 0x44u, 0xD4u, 0x2Au,
            0xB2u, 0xEEu, 0x12u, 0x78u, 0xBFu, 0xA1u, 0x0Cu, 0x16u, 0x25u, 0x74u, 0x5Au, 0x06u,
            0x27u, 0xB0u, 0x9Du, 0xA6u, 0xE1u, 0x0Bu, 0x02u, 0x81u, 0x81u, 0x00u, 0xFFu, 0xC1u,
            0xC0u, 0x43u, 0x00u, 0x66u, 0x28u, 0x88u, 0xFDu, 0x40u, 0x15u, 0xA7u, 0xFAu, 0x82u,
            0xCFu, 0xCDu, 0xBFu, 0xEEu, 0x0Bu, 0x07u, 0xBDu, 0xADu, 0xD2u, 0x9Bu, 0x4Au, 0xB7u,
            0xC4u, 0x70u, 0xA5u, 0x04u, 0xD3u, 0xABu, 0x9Fu, 0x3Eu, 0x6Du, 0x93u, 0xFDu, 0xBDu,
            0xA4u, 0x3Cu, 0x6Au, 0x32u, 0xE9u, 0xF6u, 0x3Fu, 0x3Cu, 0xB0u, 0x75u, 0xAAu, 0x6Du,
            0x79u, 0x4Cu, 0xBBu, 0x21u, 0xE0u, 0xB6u, 0x02u, 0xC5u, 0x9Au, 0x5Eu, 0xB3u, 0xD3u,
            0x02u, 0xEBu, 0x8Bu, 0x9Fu, 0x68u, 0xCCu, 0xA8u, 0xA7u, 0xA1u, 0x1Cu, 0x57u, 0x47u,
            0x3Fu, 0xC1u, 0xDFu, 0x7Cu, 0x63u, 0x27u, 0xAEu, 0xA3u, 0x38u, 0xDEu, 0x78u, 0x73u,
            0x22u, 0x0Eu, 0x87u, 0xDDu, 0x32u, 0x24u, 0xF8u, 0xE3u, 0x97u, 0x37u, 0x41u, 0x0Eu,
            0xB7u, 0xDCu, 0x77u, 0xB6u, 0x47u, 0xDBu, 0x30u, 0xDCu, 0xC2u, 0x74u, 0xC9u, 0x28u,
            0x11u, 0xE3u, 0x4Cu, 0xD0u, 0x83u, 0xCFu, 0x27u, 0xF4u, 0x65u, 0x19u, 0x06u, 0x24u,
            0xC2u, 0x46u, 0x36u, 0xFFu, 0x53u, 0x59u, 0x02u, 0x81u, 0x80u, 0x54u, 0x4Eu, 0x37u,
            0xBEu, 0x8Eu, 0x91u, 0xD4u, 0xECu, 0x77u, 0x22u, 0x62u, 0x4Cu, 0x25u, 0xB4u, 0x64u,
            0x68u, 0x0Bu, 0x24u, 0xE8u, 0xF3u, 0x0Fu, 0x1Cu, 0xADu, 0x92u, 0x0Du, 0x10u, 0xA8u,
            0x8Cu, 0x18u, 0x4Eu, 0x86u, 0xE6u, 0x79u, 0x4Eu, 0x50u, 0x7Eu, 0x22u, 0xE5u, 0x80u,
            0xC9u, 0xEDu, 0xA2u, 0x19u, 0x34u, 0x57u, 0x61u, 0x5Au, 0xD4u, 0x7Bu, 0x81u, 0x43u,
            0xA5u, 0xAEu, 0x72u, 0x7Au, 0xB4u, 0xC7u, 0x20u, 0x86u, 0xF5u, 0x7Du, 0x81u, 0x1Fu,
            0x69u, 0xF0u, 0x0Eu, 0x07u, 0x06u, 0x71u, 0xA8u, 0xFDu, 0x37u, 0xDDu, 0xFEu, 0x28u,
            0x1Eu, 0x9Bu, 0x0Eu, 0x79u, 0xEBu, 0x0Fu, 0xADu, 0x4Eu, 0x25u, 0xDEu, 0xB0u, 0xFDu,
            0x85u, 0x06u, 0xACu, 0xB8u, 0x2Eu, 0x25u, 0x15u, 0xBEu, 0x29u, 0xCDu, 0x52u, 0x06u,
            0x4Du, 0x9Cu, 0x48u, 0x59u, 0x45u, 0x97u, 0x26u, 0x49u, 0x66u, 0xD6u, 0xFBu, 0x6Du,
            0xE3u, 0x5Bu, 0xEFu, 0x2Du, 0x40u, 0xD7u, 0x5Du, 0xE9u, 0xECu, 0x9Cu, 0x48u, 0x7Fu,
            0x08u, 0xCDu, 0xF9u, 0xE5u, 0x39u, 0x02u, 0x81u, 0x80u, 0x67u, 0x02u, 0xBFu, 0xC6u,
            0xDCu, 0xA8u, 0x37u, 0x01u, 0x44u, 0xC8u, 0x8Au, 0xD5u, 0xE5u, 0xFCu, 0xD8u, 0x26u,
            0xC1u, 0xDBu, 0x60u, 0x65u, 0x28u, 0x1Au, 0x01u, 0x0Au, 0x26u, 0x90u, 0xCFu, 0x2Bu,
            0xBBu, 0xA5u, 0x53u, 0xEAu, 0xFDu, 0xC9u, 0x79u, 0x21u, 0x10u, 0xA8u, 0x7Fu, 0xB3u,
            0x84u, 0xF1u, 0x92u, 0xC2u, 0x72u, 0xCEu, 0x18u, 0x01u, 0xB0u, 0x1Du, 0x39u, 0x92u,
            0x4Bu, 0xB6u, 0x2Au, 0xCBu, 0x3Cu, 0xDBu, 0x5Au, 0xA2u, 0x3Bu, 0x4Eu, 0x4Du, 0xAEu,
            0x25u, 0x30u, 0x9Du, 0x9Du, 0xDAu, 0x4Cu, 0xA1u, 0xAEu, 0x30u, 0x0Bu, 0xDFu, 0xD6u,
            0xADu, 0xA9u, 0x87u, 0x0Bu, 0x0Du, 0x91u, 0xB8u, 0x39u, 0x0Eu, 0xDFu, 0xE0u, 0xFCu,
            0x2Au, 0xA6u, 0xE3u, 0xA7u, 0x48u, 0x49u, 0xB4u, 0xD5u, 0x5Au, 0x6Du, 0x64u, 0x76u,
            0x19u, 0x59u, 0x76u, 0xECu, 0x2Du, 0x55u, 0x71u, 0x7Bu, 0x6Cu, 0xA7u, 0xB9u, 0x3Du,
            0xD5u, 0x97u, 0x1Bu, 0xBFu, 0x45u, 0x8Fu, 0x16u, 0xF3u, 0x06u, 0x26u, 0xB4u, 0xFAu,
            0x72u, 0x4Au, 0xD0u, 0x63u
        };
        static const uint8_t rsa2049Pub[270] = {
            0x30u, 0x82u, 0x01u, 0x0Au, 0x02u, 0x82u, 0x01u, 0x01u, 0x01u, 0xBBu, 0xFCu, 0x8Fu,
            0xE3u, 0x49u, 0x35u, 0x3Au, 0x3Du, 0xF9u, 0x7Cu, 0x05u, 0x37u, 0x9Bu, 0x8Bu, 0x98u,
            0x48u, 0xB2u, 0x4Au, 0x3Bu, 0x5Fu, 0x01u, 0xA2u, 0x90u, 0x10u, 0x7Fu, 0x35u, 0x3Au,
            0x3Bu, 0x8Cu, 0xB7u, 0x14u, 0x84u, 0x99u, 0xE8u, 0x73u, 0x02u, 0x53u, 0x81u, 0xC4u,
            0xC6u, 0xBFu, 0x73u, 0x51u, 0x09u, 0x64u, 0x9Du, 0x81u, 0xA5u, 0x79u, 0x97u, 0xA5u,
            0x90u, 0x6Eu, 0x88u, 0x6Cu, 0x3Cu, 0x31u, 0xCAu, 0x42u, 0xE5u, 0xDCu, 0xE3u, 0x8Fu,
            0xD0u, 0x04u, 0x82u, 0xF1u, 0x6Bu, 0x25u, 0xEEu, 0x62u, 0x23u, 0x06u, 0x8Eu, 0x08u,
            0xEDu, 0x9Bu, 0xEAu, 0xF4u, 0x3Bu, 0x5Fu, 0x29u, 0x83u, 0x93u, 0x33u, 0x2Du, 0x65u,
            0x3Du, 0x48u, 0xC1u, 0x37u, 0x29u, 0x2Au, 0x0Bu, 0xE6u, 0x3Fu, 0x3Cu, 0x1Au, 0x34u,
            0x3Cu, 0x35u, 0x76u, 0x1Eu, 0x96u, 0x8Fu, 0x4Au, 0x12u, 0x5Du, 0xE5u, 0x9Du, 0xF2u,
            0x9Du, 0x04u, 0xD5u, 0x0Bu, 0xD8u, 0x86u, 0x89u, 0xA6u, 0xBBu, 0x51u, 0x81u, 0x9Eu,
            0xEDu, 0xA6u, 0xE6u, 0x80u, 0x9Fu, 0x02u, 0x0Eu, 0x60u, 0x50u, 0xF2u, 0x7Au, 0xC1u,
            0x84u, 0x3Cu, 0xD5u, 0x0Au, 0x4Au, 0x82u, 0x9Au, 0x15u, 0xD1u, 0x67u, 0x1Bu, 0xE8u,
            0x4Du, 0xB9u, 0xCFu, 0x05u, 0x62u, 0x6Du, 0x44u, 0x54u, 0x3Au, 0xB6u, 0x95u, 0xFBu,
            0xCAu, 0x2Cu, 0xE0u, 0xDAu, 0x9Cu, 0x76u, 0x1Cu, 0x78u, 0x22u, 0xF8u, 0x6Bu, 0xC9u,
            0x86u, 0x18u, 0xF0u, 0xD2u, 0xABu, 0xB0u, 0xAAu, 0xFDu, 0x69u, 0xB9u, 0x49u, 0xDFu,
            0x40u, 0x6Bu, 0x30u, 0x37u, 0x9Au, 0x84u, 0x2Au, 0xF9u, 0x10u, 0xF7u, 0x8Fu, 0xBFu,
            0x03u, 0xE5u, 0x33u, 0x3Bu, 0xB3u, 0xA8u, 0xA8u, 0xBDu, 0x68u, 0x30u, 0x79u, 0xCAu,
            0x1Au, 0xB3u, 0x1Du, 0x28u, 0x4Au, 0x98u, 0xA7u, 0xD1u, 0x26u, 0x37u, 0x84u, 0x7Cu,
            0x8Au, 0x0Bu, 0x1Au, 0x6Cu, 0x61u, 0xE7u, 0xEEu, 0x06u, 0xAEu, 0xE8u, 0x14u, 0x12u,
            0x33u, 0x46u, 0x10u, 0x7Cu, 0x82u, 0x84u, 0xAEu, 0xA7u, 0xE9u, 0x33u, 0x2Bu, 0xE8u,
            0xA8u, 0x68u, 0xC8u, 0x48u, 0x10u, 0xD4u, 0x5Bu, 0xCBu, 0xF1u, 0xA7u, 0x8Au, 0x5Bu,
            0x53u, 0x02u, 0x03u, 0x01u, 0x00u, 0x01u
        };
        /* PSS over "COV-7 2049-bit PSS", SHA-256, salt 32: made by openssl dgst -sign */
        static const uint8_t rsa2049PssSig[257] = {
            0x00u, 0xA9u, 0x88u, 0x53u, 0x3Fu, 0x64u, 0xB7u, 0xCDu, 0x99u, 0xBCu, 0x67u, 0x08u,
            0x34u, 0x30u, 0x3Au, 0xA2u, 0x76u, 0x3Bu, 0x22u, 0xF5u, 0xB6u, 0xB0u, 0xFCu, 0x3Cu,
            0x00u, 0x19u, 0xCCu, 0xABu, 0x3Eu, 0xA0u, 0xCAu, 0x19u, 0x83u, 0x87u, 0x79u, 0xCEu,
            0x86u, 0xABu, 0x49u, 0xF8u, 0xAEu, 0x7Cu, 0x0Au, 0xD2u, 0x75u, 0x28u, 0xD8u, 0x19u,
            0xA5u, 0xC0u, 0x5Fu, 0xD7u, 0xA7u, 0xA6u, 0x5Fu, 0x0Au, 0x2Eu, 0xC1u, 0x27u, 0x70u,
            0xD5u, 0xEBu, 0xEDu, 0xB3u, 0xA3u, 0x39u, 0x51u, 0x82u, 0x85u, 0xA3u, 0xBCu, 0x95u,
            0xC8u, 0xBAu, 0x8Cu, 0xEEu, 0x84u, 0x61u, 0xD7u, 0xB6u, 0x35u, 0x4Eu, 0x4Cu, 0x9Eu,
            0xE7u, 0xC1u, 0x81u, 0x85u, 0x3Au, 0xE4u, 0xF2u, 0x2Au, 0x5Eu, 0xA3u, 0x45u, 0x88u,
            0x59u, 0xADu, 0xF6u, 0xFBu, 0xA4u, 0x4Au, 0x06u, 0x6Au, 0x8Du, 0x51u, 0x6Au, 0x25u,
            0x37u, 0x25u, 0x00u, 0xEDu, 0xA5u, 0x14u, 0x46u, 0xFCu, 0x86u, 0x7Fu, 0x9Bu, 0xAEu,
            0xBDu, 0x03u, 0x66u, 0x19u, 0x04u, 0xA6u, 0x3Eu, 0x75u, 0xF7u, 0x92u, 0x1Bu, 0x35u,
            0x14u, 0x86u, 0x79u, 0x97u, 0xCBu, 0xC6u, 0xFCu, 0x03u, 0x2Au, 0x9Fu, 0x74u, 0x4Fu,
            0x43u, 0x4Fu, 0x1Bu, 0xE9u, 0xA8u, 0xD4u, 0xEFu, 0x91u, 0x29u, 0x7Bu, 0x0Du, 0xF0u,
            0xDFu, 0x6Bu, 0x2Cu, 0xB7u, 0x27u, 0x6Du, 0x3Du, 0xE7u, 0x5Au, 0xEAu, 0x2Du, 0xB4u,
            0x60u, 0xC8u, 0x4Cu, 0xF1u, 0xD7u, 0x15u, 0xBDu, 0x9Fu, 0x11u, 0xEBu, 0xEEu, 0xDDu,
            0x5Au, 0x0Cu, 0x69u, 0x84u, 0x40u, 0x85u, 0x34u, 0x3Au, 0x01u, 0xBEu, 0x50u, 0x66u,
            0x60u, 0x63u, 0xDBu, 0x0Eu, 0x8Du, 0x56u, 0xFCu, 0xBCu, 0xB8u, 0x71u, 0x5Cu, 0x88u,
            0x35u, 0xF6u, 0x7Au, 0x47u, 0xBFu, 0x8Fu, 0x7Du, 0x26u, 0xB6u, 0x9Cu, 0x3Au, 0xE9u,
            0x77u, 0x9Au, 0x22u, 0x26u, 0x33u, 0x03u, 0xCCu, 0x20u, 0x98u, 0x58u, 0xDEu, 0xD8u,
            0x0Au, 0x22u, 0xFCu, 0x25u, 0xCCu, 0x24u, 0xB3u, 0xEBu, 0x4Au, 0xB0u, 0x50u, 0xA3u,
            0xC7u, 0x5Eu, 0x67u, 0x4Cu, 0x61u, 0xF3u, 0xAEu, 0xCBu, 0xADu, 0x3Eu, 0x39u, 0x14u,
            0xAFu, 0x52u, 0xF1u, 0x2Bu, 0x42u
        };
        uint8_t hash[32];
        static uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
        size_t sigLen = 0x5A5Au;

        SSFSHA256((const uint8_t *)"COV-7 2049-bit PSS", 18u, hash, sizeof(hash));
        /* RSA-02: sign refuses a key size the build does not enable; verify still takes it */
        SSF_ASSERT(SSFRSASignPSS(rsa2049Priv, sizeof(rsa2049Priv), SSF_RSA_HASH_SHA256, hash,
                                 sizeof(hash), sig, sizeof(sig), &sigLen) == false);
        SSF_ASSERT(sigLen == 0x5A5Au);
        memcpy(sig, rsa2049PssSig, sizeof(rsa2049PssSig));
        sigLen = sizeof(rsa2049PssSig);
        SSF_ASSERT(SSFRSAVerifyPSS(rsa2049Pub, sizeof(rsa2049Pub), SSF_RSA_HASH_SHA256, hash,
                                   sizeof(hash), sizeof(hash), sig, sigLen) == true);
        sig[100] ^= 0x01u;
        SSF_ASSERT(SSFRSAVerifyPSS(rsa2049Pub, sizeof(rsa2049Pub), SSF_RSA_HASH_SHA256, hash,
                                   sizeof(hash), sizeof(hash), sig, sigLen) == false);

#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSASignPKCS1(rsa2049Priv, sizeof(rsa2049Priv), SSF_RSA_HASH_SHA256, hash,
                                   sizeof(hash), sig, sizeof(sig), &sigLen) == false);
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
        {
            /* T6: 257 bytes is not a whole number of limbs; raw-signed right and wrong EMs */
            static uint8_t em[257];
            static uint8_t sigR[257];
            const size_t ps = (sizeof(em) - 3u) - (sizeof(_utDi256) + sizeof(hash));

            _SSFRSAUTEmShape(em, sizeof(em), 0u, 0x01u, ps, true, _utDi256, sizeof(_utDi256),
                             hash, sizeof(hash));
            SSF_ASSERT(_SSFRSAUTRawSign(rsa2049Priv, sizeof(rsa2049Priv), em, sizeof(em), sigR));
            SSF_ASSERT(SSFRSAVerifyPKCS1(rsa2049Pub, sizeof(rsa2049Pub), SSF_RSA_HASH_SHA256,
                                         hash, sizeof(hash), sigR, sizeof(sigR)) == true);
            em[0] = 0x01u;
            SSF_ASSERT(_SSFRSAUTRawSign(rsa2049Priv, sizeof(rsa2049Priv), em, sizeof(em), sigR));
            SSF_ASSERT(SSFRSAVerifyPKCS1(rsa2049Pub, sizeof(rsa2049Pub), SSF_RSA_HASH_SHA256,
                                         hash, sizeof(hash), sigR, sizeof(sigR)) == false);
            em[0] = 0x00u;
            em[1] = 0x00u;
            SSF_ASSERT(_SSFRSAUTRawSign(rsa2049Priv, sizeof(rsa2049Priv), em, sizeof(em), sigR));
            SSF_ASSERT(SSFRSAVerifyPKCS1(rsa2049Pub, sizeof(rsa2049Pub), SSF_RSA_HASH_SHA256,
                                         hash, sizeof(hash), sigR, sizeof(sigR)) == false);
            em[1] = 0x01u;
            em[256] ^= 0x01u;
            SSF_ASSERT(_SSFRSAUTRawSign(rsa2049Priv, sizeof(rsa2049Priv), em, sizeof(em), sigR));
            SSF_ASSERT(SSFRSAVerifyPKCS1(rsa2049Pub, sizeof(rsa2049Pub), SSF_RSA_HASH_SHA256,
                                         hash, sizeof(hash), sigR, sizeof(sigR)) == false);
        }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
    }
#endif /* SSF_RSA_CONFIG_ENABLE_PSS && SSF_RSA_MAX_KEY_BYTES >= 257 */

    /* ---- (Hardening, AUDIT RSA-1/RSA-2/RSA-3/RSA-4) decoders bound every RSA integer ---- */
#if (SSF_RSA_MAX_KEY_BYTES + 16u) <= SSF_BN_MAX_BYTES
    {
        static uint8_t der[SSF_RSA_MAX_KEY_BYTES + 64u];
        static uint8_t sig[SSF_RSA_MAX_KEY_BYTES + 16u];
        uint8_t hash[32];
        const uint32_t nMag = (uint32_t)SSF_RSA_MAX_KEY_BYTES + 16u;
        uint32_t p = 4u;

        memset(hash, 0xA5, sizeof(hash));
        memset(sig, 0x01, sizeof(sig));
        sig[0] = 0x00u; /* s < n */

        /* Odd modulus 16 bytes above the configured maximum; e = 65537. */
        _SSFRSAUTPutIntTLV(der, &p, nMag, 0x7Fu, 0xFFu);
        _SSFRSAUTPutIntTLV(der, &p, 3u, 0x01u, 0x01u);
        _SSFRSAUTCloseSeq(der, p);
        SSF_ASSERT((size_t)p <= sizeof(der));

        SSF_ASSERT(SSFRSAPubKeyIsValid(der, (size_t)p) == false);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSAVerifyPKCS1(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                     sig, (size_t)nMag) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSAVerifyPSS(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                   sizeof(hash), sig, (size_t)nMag) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }

    {
        static uint8_t der[SSF_RSA_MAX_KEY_BYTES + 64u];
        static uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        uint8_t hash[32];
        const uint32_t nMag = (uint32_t)SSF_RSA_MAX_KEY_BYTES;
        uint32_t p = 4u;

        memset(hash, 0xA5, sizeof(hash));
        memset(sig, 0x01, sizeof(sig));
        sig[0] = 0x00u; /* s < n */

        /* Even modulus of exactly the maximum size; e = 65537. */
        _SSFRSAUTPutIntTLV(der, &p, nMag, 0xFFu, 0xFEu);
        _SSFRSAUTPutIntTLV(der, &p, 3u, 0x01u, 0x01u);
        _SSFRSAUTCloseSeq(der, p);
        SSF_ASSERT((size_t)p <= sizeof(der));

        SSF_ASSERT(SSFRSAPubKeyIsValid(der, (size_t)p) == false);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSAVerifyPKCS1(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                     sig, (size_t)nMag) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSAVerifyPSS(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                   sizeof(hash), sig, (size_t)nMag) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }

    {
        /* Private key whose modulus is 16 bytes above the configured maximum (RSA-4). */
        static uint8_t der[(3u * (SSF_RSA_MAX_KEY_BYTES + 32u)) + (5u * (SSF_RSA_MAX_KEY_BYTES)) +
                           64u];
        static uint8_t sig[SSF_RSA_MAX_KEY_BYTES + 16u];
        uint8_t hash[32];
        const uint32_t nMag = (uint32_t)SSF_RSA_MAX_KEY_BYTES + 16u;
        const uint32_t hMag = nMag / 2u;
        size_t sigLen = 0u;
        uint32_t p = 4u;
        uint32_t i;

        memset(hash, 0xA5, sizeof(hash));

        der[p++] = 0x02u; der[p++] = 0x01u; der[p++] = 0x00u; /* version 0 */
        _SSFRSAUTPutIntTLV(der, &p, nMag, 0x7Fu, 0xFFu);     /* n (odd) */
        _SSFRSAUTPutIntTLV(der, &p, 3u, 0x01u, 0x01u);       /* e = 65537 */
        _SSFRSAUTPutIntTLV(der, &p, nMag, 0x01u, 0xFFu);     /* d (odd) */
        for (i = 0; i < 5u; i++) { _SSFRSAUTPutIntTLV(der, &p, hMag, 0x7Fu, 0xFFu); }
        _SSFRSAUTCloseSeq(der, p);
        SSF_ASSERT((size_t)p <= sizeof(der));

        SSF_ASSERT(SSFRSAPrivKeyIsValid(der, (size_t)p) == false);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSASignPKCS1(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                   sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSASignPSS(der, (size_t)p, SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                                 sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }
#endif /* (SSF_RSA_MAX_KEY_BYTES + 16u) <= SSF_BN_MAX_BYTES */

#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    {
        /* Valid-looking 2048-bit n and e with p and q each a full 1024 bytes wide (RSA-3). */
        static uint8_t der[(3u * 300u) + (5u * 1040u) + 64u];
        uint32_t p = 4u;
        uint32_t i;

        der[p++] = 0x02u; der[p++] = 0x01u; der[p++] = 0x00u; /* version 0 */
        _SSFRSAUTPutIntTLV(der, &p, 256u, 0x80u, 0xFFu);     /* n: exactly 2048 bits, odd */
        _SSFRSAUTPutIntTLV(der, &p, 3u, 0x01u, 0x01u);       /* e = 65537 */
        _SSFRSAUTPutIntTLV(der, &p, 256u, 0x01u, 0xFFu);     /* d (odd) */
        for (i = 0; i < 5u; i++) { _SSFRSAUTPutIntTLV(der, &p, 1024u, 0x7Fu, 0xFFu); }
        _SSFRSAUTCloseSeq(der, p);
        SSF_ASSERT((size_t)p <= sizeof(der));

        SSF_ASSERT(SSFRSAPrivKeyIsValid(der, (size_t)p) == false);
    }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */

    /* ---- ssfbn enhancement: GCD ---- */
    {
        SSFBN_DEFINE(a, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(b, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(r, SSF_BN_MAX_LIMBS);

        /* gcd(12, 8) = 4 */
        SSFBNSetUint32(&a, 12u, 4);
        SSFBNSetUint32(&b, 8u, 4);
        SSFBNGcd(&r, &a, &b);
        SSF_ASSERT(r.limbs[0] == 4u);

        /* gcd(17, 13) = 1 (both prime) */
        SSFBNSetUint32(&a, 17u, 4);
        SSFBNSetUint32(&b, 13u, 4);
        SSFBNGcd(&r, &a, &b);
        SSF_ASSERT(r.limbs[0] == 1u);

        /* gcd(0, 5) = 5 */
        SSFBNSetUint32(&a, 0u, 4);
        SSFBNSetUint32(&b, 5u, 4);
        SSFBNGcd(&r, &a, &b);
        SSF_ASSERT(r.limbs[0] == 5u);
    }

    /* ---- ssfbn enhancement: ModInvExt (composite modulus) ---- */
    {
        SSFBN_DEFINE(a, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(m, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(r, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(check, SSF_BN_MAX_LIMBS);

        /* 3^(-1) mod 10 = 7: composite modulus, so ExtGCD rather than Fermat */
        SSFBNSetUint32(&a, 3u, 4);
        SSFBNSetUint32(&m, 10u, 4);
        SSF_ASSERT(SSFBNModInvExt(&r, &a, &m) == true);
        SSFBNModMul(&check, &a, &r, &m);
        SSF_ASSERT(SSFBNIsOne(&check));

        /* 65537^(-1) mod 100 -- e inverse mod a composite */
        SSFBNSetUint32(&a, 65537u, 4);
        SSFBNSetUint32(&m, 100u, 4);
        /* gcd(65537, 100) = 1 since 65537 is prime and doesn't divide 100 */
        SSF_ASSERT(SSFBNModInvExt(&r, &a, &m) == true);
        SSFBNModMul(&check, &a, &r, &m);
        SSF_ASSERT(SSFBNIsOne(&check));

        /* No inverse: gcd(4, 10) = 2 != 1 */
        SSFBNSetUint32(&a, 4u, 4);
        SSFBNSetUint32(&m, 10u, 4);
        SSF_ASSERT(SSFBNModInvExt(&r, &a, &m) == false);
    }

    /* ---- RSA public key validation ---- */
    {
        /* Malformed DER is rejected */
        uint8_t badDer[] = { 0x30, 0x00 }; /* empty SEQUENCE */
        SSF_ASSERT(SSFRSAPubKeyIsValid(badDer, sizeof(badDer)) == false);

        /* Reject: well-formed DER but n is tiny (8-bit), far below any supported key size. */
        {
            static const uint8_t pubTinyN[] = {
                0x30u, 0x08u,
                0x02u, 0x01u, 0x03u,                      /* n = 3 */
                0x02u, 0x03u, 0x01u, 0x00u, 0x01u         /* e = 65537 */
            };
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubTinyN, sizeof(pubTinyN)) == false);
        }
    }

    /* ---- All key-consuming public APIs reject malformed DER on the decode boundary ---- */
    {
        static const uint8_t badDer[] = { 0x30u, 0x00u }; /* empty SEQUENCE -- parser bails */
        uint8_t hash[32];
        uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        size_t sigLen;

        SSFSHA256((const uint8_t *)"sample", 6, hash, sizeof(hash));

        SSF_ASSERT(SSFRSAPrivKeyIsValid(badDer, sizeof(badDer)) == false);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSASignPKCS1(badDer, sizeof(badDer), SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSASignPSS(badDer, sizeof(badDer), SSF_RSA_HASH_SHA256,
                                 hash, sizeof(hash), sig, sizeof(sig), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
        /* Verify-side: decode bails before any sig byte is read, so sig contents don't matter */
        memset(sig, 0, 256);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSAVerifyPKCS1(badDer, sizeof(badDer), SSF_RSA_HASH_SHA256,
                                     hash, sizeof(hash), sig, 256) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSAVerifyPSS(badDer, sizeof(badDer), SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), sizeof(hash), sig, 256) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
    }

#if (SSF_RSA_CONFIG_ENABLE_KEYGEN == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1)
    /* ---- Sign / Verify reject signature-length and buffer-size mismatches ---- */
    {
        uint8_t hash[32];
        uint8_t pubKeyDer[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        uint8_t privKeyDer[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
        size_t pubKeyDerLen;
        size_t privKeyDerLen;
        uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        uint8_t sigFF[256];
        size_t sigLen;
        uint8_t tinyBuf[8];

        SSFSHA256((const uint8_t *)"sample", 6, hash, sizeof(hash));
        SSF_ASSERT(SSFRSAKeyGen(2048u,
                                privKeyDer, sizeof(privKeyDer), &privKeyDerLen,
                                pubKeyDer,  sizeof(pubKeyDer),  &pubKeyDerLen) == true);
        SSF_ASSERT(_SSFRSAUTPIsAboveQ(privKeyDer, privKeyDerLen) == true);

        /* SignPKCS1 / SignPSS reject when the output buffer cannot hold a keyBytes-sized sig. */
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), tinyBuf, sizeof(tinyBuf), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSASignPSS(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256,
                                 hash, sizeof(hash), tinyBuf, sizeof(tinyBuf), &sigLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

        /* Produce one valid sig so we can mangle its length on the verify side. */
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), sig, sizeof(sig), &sigLen) == true);
#else
        SSF_ASSERT(SSFRSASignPSS(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256,
                                 hash, sizeof(hash), sig, sizeof(sig), &sigLen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */

        /* VerifyPKCS1 / VerifyPSS reject when sigLen != keyBytes (256 for RSA-2048). */
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256,
                                     hash, sizeof(hash), sig, sigLen - 1u) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSAVerifyPSS(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), sizeof(hash), sig, sigLen - 1u) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

        /* An all-0xFF 256-byte sig exceeds any 2048-bit n, so _SSFRSAPublicOp rejects m >= n */
        memset(sigFF, 0xFFu, sizeof(sigFF));
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256,
                                     hash, sizeof(hash), sigFF, sizeof(sigFF)) == false);
#else
        SSF_ASSERT(SSFRSAVerifyPSS(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), sizeof(hash), sigFF, sizeof(sigFF)) ==
                   false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */
    }
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN && SSF_RSA_CONFIG_ENABLE_2048 */

#if (SSF_RSA_CONFIG_ENABLE_KEYGEN == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1) && \
    (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1)
    /* ---- (Hardening) RSA private op applies message + exponent blinding ---- */
    {
        _SSFRSABlindAudit_t audit;
        uint8_t hash[32];
        uint8_t privKeyDer[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
        uint8_t pubKeyDer[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        size_t privLen;
        size_t pubLen;
        uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        uint8_t sig2[SSF_RSA_MAX_KEY_BYTES];
        size_t sigLen;
        size_t sig2Len;
        int iter;

        SSFSHA256((const uint8_t *)"blind-me", 8, hash, sizeof(hash));
        SSF_ASSERT(SSFRSAKeyGen(2048u, privKeyDer, sizeof(privKeyDer), &privLen,
                                pubKeyDer, sizeof(pubKeyDer), &pubLen) == true);
        SSF_ASSERT(_SSFRSAUTPIsAboveQ(privKeyDer, privLen) == true);

        memset(&audit, 0, sizeof(audit));
        _ssfrsaSignBlindTestHookCtx = &audit;
        _ssfrsaSignBlindTestHook = _SSFRSABlindHook;
        SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privLen, SSF_RSA_HASH_SHA256,
                                   hash, sizeof(hash), sig, sizeof(sig), &sigLen) == true);
        _ssfrsaSignBlindTestHook = NULL;
        _ssfrsaSignBlindTestHookCtx = NULL;

        /* Blinding was engaged and internally consistent. */
        SSF_ASSERT(audit.firedR == true);
        SSF_ASSERT(audit.fired == true);
        SSF_ASSERT(audit.rInRange == true);
        SSF_ASSERT(audit.rInvOk == true);
        SSF_ASSERT(audit.baseBlinded == true);
        SSF_ASSERT(audit.expBlindsNZ == true);
        SSF_ASSERT(audit.cBlindOk == true);

        /* The private operation wipes its three working buffers (they hold c^d * r, the */
        /* CRT halves and the blinded exponents on the way), when it succeeds and when   */
        /* its result check fails (a wrong dp)                                            */
        {
            uint8_t badKey[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
            const uint8_t *dpVal;
            size_t dpLen;

            _scrubCalls = 0u;
            _scrubDirty = 0u;
            _ssfrsaScrubTestHook = _ScrubCheck;
            SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privLen, SSF_RSA_HASH_SHA256,
                                       hash, sizeof(hash), sig2, sizeof(sig2), &sig2Len) == true);
            SSF_ASSERT(_scrubCalls == 3u);
            memcpy(badKey, privKeyDer, privLen);
            _SSFRSAUTGetInt(badKey, privLen, 6u, &dpVal, &dpLen);
            badKey[(size_t)(dpVal - badKey) + (dpLen - 1u)] ^= 0x02u; /* any dp: no carry */
            SSF_ASSERT(SSFRSASignPKCS1(badKey, privLen, SSF_RSA_HASH_SHA256,
                                       hash, sizeof(hash), sig2, sizeof(sig2), &sig2Len) == false);
            SSF_ASSERT(_scrubCalls == 6u);
            _ssfrsaScrubTestHook = NULL;
            SSF_ASSERT(_scrubDirty == 0u);
        }

        /* The c the hook was shown is the encoded message: sig^e mod n gives it back */
        {
            uint8_t em[SSF_RSA_MAX_KEY_BYTES];
            uint8_t cInBytes[SSF_RSA_MAX_KEY_BYTES];
            SSFBN_t cInBn;

            cInBn.limbs = audit.cIn;
            cInBn.len = audit.len;
            cInBn.cap = (uint16_t)SSF_BN_MAX_MOD_LIMBS;
            _SSFRSAUTRawPublic(privKeyDer, privLen, sig, sigLen, em);
            SSF_ASSERT(SSFBNToBytes(&cInBn, cInBytes, sigLen));
            SSF_ASSERT(memcmp(em, cInBytes, sigLen) == 0);
        }

        /* Signature is valid, and repeated signing (fresh blinds each call) is correct + stable. */
        SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubLen, SSF_RSA_HASH_SHA256,
                                     hash, sizeof(hash), sig, sigLen) == true);
        for (iter = 0; iter < 8; iter++)
        {
            SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privLen, SSF_RSA_HASH_SHA256,
                                       hash, sizeof(hash), sig2, sizeof(sig2), &sig2Len) == true);
            SSF_ASSERT(sig2Len == sigLen);
            SSF_ASSERT(memcmp(sig, sig2, sigLen) == 0);
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubLen, SSF_RSA_HASH_SHA256,
                                         hash, sizeof(hash), sig2, sig2Len) == true);
        }
    }
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN && SSF_RSA_CONFIG_ENABLE_2048 && PKCS1_V15 */

    /* ---- FIPS 186-5 A.1.3 step 5.4: |p - q| > 2^(halfBits - 100) (anti-Fermat) ---- */
    {
        SSFBN_DEFINE(p, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(q, SSF_BN_MAX_LIMBS);

        /* Reject: p and q identical except for low bits -- |p-q| < 2^(1024-100)=2^924. */
        SSFBNSetZero(&p, SSF_BN_MAX_LIMBS);
        SSFBNSetBit(&p, 1023u);
        SSFBNCopy(&q, &p);
        (void)SSFBNAddUint32(&q, &q, 5u);
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&p, &q, 1024u) == false);

        /* Accept: p and q differ by 2^925 -- well above the 2^924 threshold. */
        SSFBNSetZero(&p, SSF_BN_MAX_LIMBS);
        SSFBNSetBit(&p, 1023u);
        SSFBNCopy(&q, &p);
        SSFBNSetBit(&q, 925u);
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&p, &q, 1024u) == true);

        /* Accept regardless of argument order (symmetric in |p - q|). */
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&q, &p, 1024u) == true);

        /* RSA-08: the bound is strict, so |p - q| == 2^924 exactly is refused, +1 accepted. */
        SSFBNSetZero(&p, SSF_BN_MAX_LIMBS);
        SSFBNSetBit(&p, 1023u);
        SSFBNCopy(&q, &p);
        SSFBNSetBit(&q, 924u);
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&p, &q, 1024u) == false);
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&q, &p, 1024u) == false);
        (void)SSFBNAddUint32(&q, &q, 1u);
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&p, &q, 1024u) == true);
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&q, &p, 1024u) == true);
        /* 2^924 plus a bit in a higher limb than the low one also counts as greater */
        SSFBNSetZero(&q, SSF_BN_MAX_LIMBS);
        SSFBNSetBit(&q, 1023u);
        SSFBNSetBit(&q, 924u);
        SSFBNSetBit(&q, 900u);
        SSF_ASSERT(SSFRSAFipsPrimeDistanceOK(&p, &q, 1024u) == true);
    }

    /* ---- FIPS 186-5 A.1.1: d > 2^(nlen/2) (anti-Wiener) ---- */
    {
        SSFBN_DEFINE(d, SSF_BN_MAX_LIMBS);

        /* Reject: d = 2^1023 has bitLen 1024 -- equal to halfBits, not strictly greater. */
        SSFBNSetZero(&d, SSF_BN_MAX_LIMBS);
        SSFBNSetBit(&d, 1023u);
        SSF_ASSERT(SSFRSAFipsDLowerBoundOK(&d, 1024u) == false);

        /* Reject: d = 1 -- bitLen 1, far below halfBits=1024. */
        SSFBNSetUint32(&d, 1u, SSF_BN_MAX_LIMBS);
        SSF_ASSERT(SSFRSAFipsDLowerBoundOK(&d, 1024u) == false);

        /* RSA-08: reject d = 2^1024 exactly (the bound is strict); accept 2^1024 + 1. */
        SSFBNSetZero(&d, SSF_BN_MAX_LIMBS);
        SSFBNSetBit(&d, 1024u);
        SSF_ASSERT(SSFRSAFipsDLowerBoundOK(&d, 1024u) == false);
        (void)SSFBNAddUint32(&d, &d, 1u);
        SSF_ASSERT(SSFRSAFipsDLowerBoundOK(&d, 1024u) == true);

        /* Accept: typical CRT-derived d at near full key width. */
        SSFBNSetZero(&d, SSF_BN_MAX_LIMBS);
        SSFBNSetBit(&d, 2047u);
        SSF_ASSERT(SSFRSAFipsDLowerBoundOK(&d, 1024u) == true);
    }

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    /* ---- T33: keygen's e coprime check (x mod 65537 != 0) agrees with the gcd check ---- */
    {
        static const uint16_t lens[] = { 1u, 2u, 3u, 5u, 16u, 31u, 32u, 33u, 64u };
        SSFBN_DEFINE(e, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(x, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(m, SSF_BN_MAX_LIMBS);
        uint32_t rnd = 0x9E3779B9u;
        uint16_t li;
        uint16_t n;
        uint16_t k;
        uint8_t pat;
        uint8_t adj;
        bool want;

        SSFBNSetUint32(&e, 65537u, SSF_BN_MAX_LIMBS);
        for (li = 0; li < (uint16_t)(sizeof(lens) / sizeof(lens[0])); li++)
        {
            n = lens[li];
            if (((uint32_t)n + 1u) > (uint32_t)SSF_BN_MAX_LIMBS) continue;

            /* Values: zero, all ones (2^32 - 1 is a multiple of 65537), one limb of 65537, */
            /* random, and random multiples of 65537; each also one below and one above     */
            for (pat = 0u; pat < 8u; pat++)
            {
                x.len = n;
                for (k = 0u; k < n; k++)
                {
                    rnd ^= rnd << 13; rnd ^= rnd >> 17; rnd ^= rnd << 5;
                    x.limbs[k] = (pat == 0u) ? 0u : (pat == 1u) ? 0xFFFFFFFFu :
                                 (pat == 2u) ? ((k == (uint16_t)(n - 1u)) ? 65537u : 0u) : rnd;
                }
                /* A multiple of 65537 that still fits n limbs? */
                if (pat >= 5u)
                {
                    /* Yes, clear the top 17 bits first so the product cannot carry out */
                    x.limbs[n - 1u] &= 0x00007FFFu;
                    SSFBNCopy(&m, &x);
                    SSFBNMulUint32(&x, &m, 65537u);
                    x.len = n;
                }
                for (adj = 0u; adj < 3u; adj++)
                {
                    SSFBNCopy(&m, &x);
                    if (adj == 1u) (void)SSFBNAddUint32(&m, &m, 1u);
                    if (adj == 2u) (void)SSFBNSubUint32(&m, &m, 1u);
                    want = SSFRSAFipsECoprimeOK(&e, &m, &m);
                    SSF_ASSERT(_SSFRSAECoprime65537Test(&m) == want);
                }
            }
        }
        /* 5 + (2^32 - 5): the running sum plus a limb passes 2^32. It is 1 mod 65537; a sum */
        /* that wraps at 32 bits makes it 0                                                   */
        x.len = 2u;
        x.limbs[0] = 5u;
        x.limbs[1] = 0xFFFFFFFBu;
        SSF_ASSERT(SSFRSAFipsECoprimeOK(&e, &x, &x) == true);
        SSF_ASSERT(_SSFRSAECoprime65537Test(&x) == true);
        SSF_ASSERT_TEST(_SSFRSAECoprime65537Test(NULL));
    }

#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    /* ---- T33: the derive stage refuses p or q with 65537 dividing p - 1 or q - 1 ---- */
    /* It returns before any other work, so the values need not be prime.               */
    {
        SSFBN_DEFINE(bad, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(bad2, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(good, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(t, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(dp, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(dq, SSF_BN_MAX_LIMBS);
        uint32_t rnd = 0x7F4A7C15u;
        uint16_t k;

        /* bad = 65537 * t + 1 and bad2 = 65537 * (t + 2) + 1, 32 limbs each, odd */
        t.len = 32u;
        for (k = 0u; k < 32u; k++)
        {
            rnd ^= rnd << 13; rnd ^= rnd >> 17; rnd ^= rnd << 5;
            t.limbs[k] = rnd;
        }
        t.limbs[31] = (t.limbs[31] & 0x00003FFFu) | 0x00002000u;
        t.limbs[0] &= ~(SSFBNLimb_t)1u;
        SSFBNMulUint32(&bad, &t, 65537u);
        bad.len = 32u;
        (void)SSFBNAddUint32(&bad, &bad, 1u);
        (void)SSFBNAddUint32(&t, &t, 2u);
        SSFBNMulUint32(&bad2, &t, 65537u);
        bad2.len = 32u;
        (void)SSFBNAddUint32(&bad2, &bad2, 1u);
        SSFBNCopy(&t, &bad);
        (void)SSFBNSubUint32(&t, &t, 1u);
        SSF_ASSERT(_SSFRSAECoprime65537Test(&t) == false);

        /* good: odd, 32 limbs, good - 1 not a multiple of 65537 */
        SSFBNCopy(&good, &bad);
        (void)SSFBNAddUint32(&good, &good, 2u);
        SSFBNCopy(&t, &good);
        (void)SSFBNSubUint32(&t, &t, 1u);
        SSF_ASSERT(_SSFRSAECoprime65537Test(&t) == true);

        SSF_ASSERT(_SSFRSAKeyGenDeriveTest(64u, &bad, &good, &d, &dp, &dq) == false);
        SSF_ASSERT(_SSFRSAKeyGenDeriveTest(64u, &good, &bad, &d, &dp, &dq) == false);
        SSF_ASSERT(_SSFRSAKeyGenDeriveTest(64u, &bad, &bad2, &d, &dp, &dq) == false);
    }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

    /* ---- gcd(e, p-1) == 1 && gcd(e, q-1) == 1 (d = e^(-1) mod lambda(n) exists) ---- */
    {
        SSFBN_DEFINE(e, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(pm1, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(qm1, SSF_BN_MAX_LIMBS);

        SSFBNSetUint32(&e, 65537u, SSF_BN_MAX_LIMBS);

        /* Accept: pm1=4, qm1=4 -- gcd with 65537 (prime) is 1. */
        SSFBNSetUint32(&pm1, 4u, SSF_BN_MAX_LIMBS);
        SSFBNSetUint32(&qm1, 4u, SSF_BN_MAX_LIMBS);
        SSF_ASSERT(SSFRSAFipsECoprimeOK(&e, &pm1, &qm1) == true);

        /* Reject: pm1 = 65537 -- gcd(65537, 65537) = 65537. */
        SSFBNSetUint32(&pm1, 65537u, SSF_BN_MAX_LIMBS);
        SSFBNSetUint32(&qm1, 4u, SSF_BN_MAX_LIMBS);
        SSF_ASSERT(SSFRSAFipsECoprimeOK(&e, &pm1, &qm1) == false);

        /* Reject: qm1 = 2*65537 -- qm1-side gcd is 65537. */
        SSFBNSetUint32(&pm1, 4u, SSF_BN_MAX_LIMBS);
        SSFBNSetUint32(&qm1, 131074u, SSF_BN_MAX_LIMBS);
        SSF_ASSERT(SSFRSAFipsECoprimeOK(&e, &pm1, &qm1) == false);
    }

#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1)
    /* ---- DER interop: openssl genrsa -traditional 2048 key, dgst -sha256 sig of msg ---- */
    {
        static const uint8_t foreignPriv[] = {
            0x30, 0x82, 0x04, 0xa4, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00,
            0xdd, 0xf3, 0xf8, 0x95, 0x64, 0x87, 0x4f, 0x11, 0x92, 0x71, 0x64, 0x08,
            0x9d, 0x39, 0x54, 0x76, 0x00, 0x58, 0x64, 0x40, 0xe1, 0x02, 0x23, 0x88,
            0xa3, 0x30, 0x0b, 0xf9, 0x7f, 0x34, 0xe5, 0xf8, 0x31, 0x33, 0x05, 0xb6,
            0x88, 0x6d, 0x8d, 0x14, 0x2d, 0x77, 0x5a, 0x95, 0xd5, 0x67, 0x38, 0x85,
            0x3b, 0xaf, 0x46, 0x13, 0x96, 0x98, 0x58, 0x19, 0xf4, 0x27, 0xfb, 0x7a,
            0xf5, 0xb7, 0x5c, 0xec, 0x32, 0xae, 0xd7, 0x7c, 0x71, 0xe7, 0x86, 0x9e,
            0x1e, 0x00, 0xd4, 0x7c, 0xa8, 0xed, 0x6b, 0x3b, 0x3d, 0x59, 0x0f, 0xaf,
            0x44, 0xed, 0x82, 0x13, 0xd2, 0xd0, 0x5d, 0x68, 0x02, 0xea, 0x25, 0xc8,
            0xfe, 0xa2, 0x90, 0x38, 0x3e, 0x1e, 0xa5, 0x30, 0x6d, 0x9d, 0x81, 0x21,
            0xf2, 0x64, 0xf9, 0xe6, 0xe8, 0x9d, 0x24, 0x90, 0x1e, 0x56, 0x41, 0x5a,
            0xd2, 0x82, 0x35, 0xb4, 0xab, 0x53, 0x12, 0x08, 0x76, 0xcc, 0xe0, 0xc7,
            0xd5, 0xa0, 0x1a, 0xda, 0x81, 0x8f, 0x76, 0x7f, 0x51, 0x53, 0x24, 0x13,
            0x21, 0x82, 0x0b, 0xca, 0xa3, 0x79, 0x26, 0x43, 0x60, 0xb9, 0x55, 0xba,
            0xe1, 0xd6, 0x64, 0x92, 0x2c, 0xb4, 0x3e, 0xa7, 0x9d, 0x89, 0xaf, 0xc4,
            0xfa, 0x33, 0x87, 0xc0, 0xf0, 0x58, 0x26, 0x8d, 0x40, 0xab, 0x8d, 0xc5,
            0x52, 0xb0, 0xd5, 0x17, 0x14, 0x76, 0xaa, 0x10, 0x26, 0xb7, 0xca, 0x09,
            0x18, 0x2b, 0x4b, 0x4c, 0xfe, 0x52, 0xa3, 0x45, 0xcb, 0xde, 0x6a, 0x2e,
            0x21, 0x14, 0x44, 0x57, 0xfc, 0x7c, 0x30, 0x1f, 0x46, 0x08, 0x4e, 0x43,
            0xde, 0xa6, 0x89, 0x00, 0x02, 0xec, 0x80, 0xad, 0xff, 0x79, 0xf5, 0xf1,
            0x0f, 0xd2, 0x77, 0xe5, 0xbe, 0x7e, 0x71, 0xfd, 0xcc, 0x5c, 0x37, 0x9a,
            0xf0, 0xf5, 0xa1, 0x8e, 0x63, 0x5a, 0x60, 0x2e, 0x26, 0xf7, 0x5d, 0xd0,
            0x0a, 0xe2, 0xcc, 0x6f, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x82, 0x01,
            0x00, 0x34, 0x7d, 0x7d, 0x3d, 0x7f, 0x6f, 0xcc, 0x90, 0x40, 0x4c, 0xd6,
            0xb6, 0x7e, 0xd0, 0x4f, 0x1c, 0x35, 0x0a, 0xb2, 0x72, 0xf1, 0x83, 0xba,
            0xf9, 0x96, 0x76, 0x47, 0x6e, 0xb2, 0xd9, 0xc4, 0xc5, 0x44, 0x85, 0x67,
            0x85, 0x7a, 0x90, 0x45, 0xfc, 0x0e, 0xa0, 0x9a, 0x68, 0xb2, 0xf6, 0x5d,
            0x54, 0x8c, 0xff, 0xef, 0x97, 0xb4, 0x56, 0xc5, 0x07, 0x26, 0x49, 0xca,
            0x5c, 0x92, 0xfd, 0xd1, 0x58, 0xfe, 0xc7, 0x80, 0xa8, 0xaa, 0x9b, 0x71,
            0xa7, 0xb5, 0x3a, 0xc7, 0x05, 0xd0, 0x41, 0x8d, 0xc9, 0x8d, 0xc1, 0xa1,
            0x46, 0xf7, 0x0b, 0x20, 0x67, 0x25, 0xc5, 0x27, 0x41, 0xf0, 0xe6, 0x85,
            0x17, 0x1a, 0xb9, 0x41, 0x58, 0x3b, 0xc0, 0xad, 0x9a, 0x5d, 0x62, 0x11,
            0x67, 0x00, 0xd7, 0x46, 0x8e, 0x88, 0x56, 0x99, 0x8e, 0x07, 0xce, 0xa8,
            0x58, 0x1d, 0x4e, 0xb3, 0xfa, 0xcd, 0x45, 0xb1, 0x0e, 0xa4, 0x8c, 0x1c,
            0xb2, 0xc6, 0xe5, 0xa2, 0x55, 0xf7, 0x06, 0xa2, 0x81, 0xc5, 0x1a, 0x2d,
            0x05, 0xfb, 0x2a, 0x4f, 0x62, 0xa8, 0xef, 0xac, 0x4e, 0xf9, 0x53, 0x6c,
            0x98, 0x04, 0x34, 0xb8, 0x2c, 0xb2, 0x4b, 0xc9, 0xb1, 0x82, 0x33, 0xab,
            0xdf, 0xf4, 0xa3, 0xd2, 0x9c, 0xf7, 0x7c, 0x31, 0x88, 0x62, 0xb0, 0x39,
            0x90, 0x30, 0x1f, 0xe6, 0x3d, 0x08, 0xaa, 0x4b, 0x44, 0x23, 0xbf, 0x9d,
            0x06, 0xd3, 0xb7, 0x11, 0x52, 0xe8, 0x5f, 0x7e, 0xb1, 0xc8, 0x72, 0x01,
            0xbb, 0x83, 0x0f, 0xc8, 0x4b, 0x79, 0xf1, 0xe2, 0x4d, 0xc1, 0xd4, 0xad,
            0x54, 0x41, 0x14, 0x25, 0x01, 0x2f, 0x6b, 0xb3, 0xb6, 0xf9, 0x82, 0xb1,
            0x97, 0x53, 0x76, 0x7b, 0x92, 0xe7, 0xeb, 0x47, 0x4e, 0xac, 0x08, 0x61,
            0x0f, 0x66, 0x8d, 0x4d, 0xb4, 0x78, 0x99, 0x09, 0x5b, 0x54, 0x5f, 0x6c,
            0xfc, 0x7b, 0x76, 0x04, 0x51, 0x02, 0x81, 0x81, 0x00, 0xf7, 0xfc, 0xe0,
            0x30, 0x12, 0xf9, 0x9a, 0xd3, 0xa0, 0xfa, 0x53, 0xed, 0x6f, 0x0a, 0x70,
            0x3c, 0x21, 0x12, 0xaa, 0xa1, 0x9a, 0xc3, 0xc8, 0x5e, 0x6f, 0x66, 0x2d,
            0xdb, 0xe4, 0x9d, 0x3a, 0x5a, 0xa6, 0x33, 0x20, 0x7c, 0xbc, 0x10, 0x81,
            0xfc, 0xc5, 0x95, 0xa5, 0xaa, 0x25, 0xcd, 0x53, 0xff, 0x74, 0xaf, 0x3f,
            0x1d, 0x14, 0xd5, 0xaf, 0x7f, 0x3c, 0x2e, 0xec, 0x94, 0x78, 0x4a, 0x4c,
            0x6f, 0x66, 0x46, 0x47, 0xb9, 0x78, 0x64, 0x10, 0x24, 0x1d, 0x44, 0xeb,
            0x62, 0x53, 0x9f, 0x18, 0xde, 0x2d, 0x58, 0x16, 0xee, 0x7d, 0xcb, 0xf7,
            0x8a, 0x6b, 0x30, 0xb7, 0xc8, 0xa1, 0xad, 0x95, 0xa0, 0x82, 0x83, 0xc7,
            0xfc, 0xdb, 0x9a, 0x44, 0x92, 0x74, 0x01, 0xcb, 0xfe, 0x7c, 0xb2, 0xa0,
            0x51, 0xf4, 0xaa, 0x4b, 0x21, 0xb8, 0x5d, 0x24, 0x67, 0x3a, 0x2b, 0x5c,
            0x3b, 0xbc, 0xcb, 0xfd, 0x69, 0x02, 0x81, 0x81, 0x00, 0xe5, 0x1f, 0xc2,
            0x81, 0xaa, 0xc2, 0x7e, 0x2e, 0xfd, 0xd7, 0x53, 0xc0, 0x5a, 0x6e, 0x53,
            0x9b, 0xab, 0x37, 0xd2, 0xb7, 0x6c, 0x66, 0x97, 0x9c, 0x78, 0xa4, 0xc4,
            0xbe, 0x7c, 0x93, 0x42, 0x8a, 0x33, 0xe4, 0xd5, 0x12, 0xf2, 0xf6, 0x4b,
            0x9a, 0x0c, 0x49, 0x10, 0x2c, 0xec, 0x2f, 0x66, 0x46, 0x2c, 0xb3, 0x3f,
            0x5f, 0x39, 0x69, 0x56, 0x5e, 0x99, 0x0c, 0x08, 0x19, 0xc4, 0x66, 0x4f,
            0x32, 0x40, 0x81, 0x7b, 0x0f, 0xe2, 0xd9, 0xdc, 0x6e, 0x27, 0x82, 0x49,
            0x23, 0xc2, 0x91, 0x68, 0x89, 0x1d, 0xdb, 0x23, 0x49, 0xda, 0x61, 0x84,
            0x2e, 0x4d, 0xad, 0xc6, 0xb0, 0x7e, 0x51, 0x61, 0xd5, 0x4a, 0xfc, 0x70,
            0x16, 0xa4, 0x35, 0x92, 0xda, 0xb9, 0x4c, 0x37, 0x5d, 0xaf, 0x50, 0x0c,
            0xb9, 0xda, 0x9a, 0xa6, 0x1f, 0xa8, 0xe6, 0x4e, 0xf2, 0x8d, 0x26, 0x5d,
            0xa5, 0xce, 0x4d, 0xc8, 0x17, 0x02, 0x81, 0x81, 0x00, 0xc8, 0x5f, 0xe1,
            0x5d, 0xb6, 0xd7, 0x4c, 0x4c, 0xd7, 0x73, 0xad, 0x40, 0xda, 0x4a, 0x1a,
            0xe9, 0xda, 0xe7, 0x54, 0x4c, 0x03, 0xdb, 0x52, 0x19, 0x4b, 0xf5, 0xc9,
            0xf4, 0x35, 0x42, 0xfd, 0x95, 0xa5, 0x59, 0x06, 0x55, 0x03, 0x38, 0x6b,
            0x6f, 0xac, 0xce, 0xff, 0xee, 0xfd, 0x60, 0x6d, 0x10, 0xaa, 0x5d, 0xb7,
            0xa7, 0x6d, 0xe0, 0x43, 0x4f, 0x91, 0x77, 0x70, 0xdd, 0x7e, 0x5c, 0xba,
            0x6a, 0x00, 0xbf, 0xa4, 0xd0, 0xae, 0x00, 0x5c, 0x32, 0x72, 0x1b, 0xef,
            0xfd, 0xa1, 0x07, 0x9a, 0x76, 0x5b, 0x39, 0x24, 0x3e, 0x4c, 0x12, 0xf4,
            0xcf, 0x39, 0x51, 0x42, 0x0e, 0xb0, 0xe4, 0xab, 0x53, 0xe8, 0x61, 0x46,
            0xc4, 0x7f, 0x44, 0xa5, 0x47, 0x98, 0xc8, 0xa2, 0xe5, 0xdc, 0x28, 0x10,
            0xf6, 0x67, 0xb4, 0xf9, 0xc4, 0x23, 0x4d, 0xcf, 0x4e, 0x41, 0x68, 0x2b,
            0xbc, 0x71, 0x0e, 0x7a, 0x91, 0x02, 0x81, 0x80, 0x2a, 0xfa, 0x43, 0x1c,
            0xd9, 0x6f, 0xf4, 0x05, 0x52, 0x7e, 0x02, 0x6a, 0xb1, 0x4b, 0xc2, 0x89,
            0x0f, 0x9b, 0xbf, 0xfd, 0xc1, 0xea, 0x98, 0x83, 0xb4, 0x29, 0x8b, 0xf2,
            0x03, 0x22, 0x08, 0x38, 0x2e, 0x35, 0xbd, 0x35, 0xf9, 0xb6, 0xf3, 0x45,
            0x69, 0x0a, 0x87, 0x6b, 0x35, 0xbe, 0x4a, 0x5b, 0xdd, 0x64, 0x9d, 0xfd,
            0x79, 0xa2, 0x65, 0x9e, 0x06, 0xed, 0x37, 0xd3, 0xc5, 0x80, 0x3f, 0x58,
            0xb8, 0xba, 0xd0, 0xdf, 0x90, 0xf8, 0xb6, 0x9d, 0x3e, 0xf1, 0xf4, 0x50,
            0x2d, 0xdd, 0xe2, 0x92, 0xdd, 0xb3, 0xce, 0x31, 0xbb, 0x31, 0xd1, 0x7e,
            0x71, 0xf9, 0xa7, 0xac, 0x51, 0x75, 0x68, 0x79, 0x7e, 0xc0, 0x4d, 0x32,
            0x22, 0x09, 0x1e, 0x8b, 0xc2, 0x78, 0x26, 0x66, 0x7f, 0x4c, 0xef, 0xa6,
            0x28, 0xf8, 0x1b, 0x33, 0x13, 0x16, 0x68, 0x36, 0x9c, 0xfd, 0x56, 0x51,
            0x94, 0x9a, 0x08, 0x6f, 0x02, 0x81, 0x81, 0x00, 0xe6, 0x71, 0x1e, 0x34,
            0xa6, 0xda, 0x93, 0x04, 0x44, 0x4c, 0x09, 0xac, 0x03, 0x8c, 0xba, 0xe5,
            0x68, 0x3e, 0xf2, 0xca, 0xd1, 0xe5, 0x2c, 0xd9, 0x4d, 0xe5, 0x08, 0x43,
            0x33, 0x4b, 0x72, 0xcb, 0x21, 0x0d, 0xf0, 0x42, 0x1c, 0xd9, 0x92, 0x0e,
            0x72, 0x73, 0x26, 0x5c, 0x7c, 0x83, 0x81, 0x0b, 0xfc, 0x58, 0xa4, 0xaa,
            0x21, 0x4e, 0x80, 0xcc, 0x2f, 0x11, 0x65, 0x62, 0x46, 0xc6, 0x6c, 0x71,
            0x15, 0x3c, 0x82, 0x40, 0x90, 0xda, 0x85, 0x32, 0xbe, 0xb6, 0xc6, 0x3b,
            0x5f, 0x4b, 0x66, 0xd5, 0x7a, 0x38, 0x9a, 0x8e, 0xcd, 0xb3, 0x81, 0xf2,
            0x44, 0x62, 0x97, 0x2c, 0x2b, 0x83, 0x1c, 0xcb, 0x00, 0x99, 0x81, 0xf3,
            0x3d, 0x9b, 0xfe, 0xa8, 0xfc, 0x23, 0xb3, 0x87, 0x82, 0x5a, 0xb8, 0x6d,
            0xcd, 0x49, 0xb1, 0x5d, 0x12, 0x0e, 0x0b, 0xe1, 0xf0, 0x10, 0x9c, 0x2e,
            0x84, 0x9b, 0x7c, 0x8b
        };
        static const uint8_t foreignPub[] = {
            0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xdd, 0xf3, 0xf8,
            0x95, 0x64, 0x87, 0x4f, 0x11, 0x92, 0x71, 0x64, 0x08, 0x9d, 0x39, 0x54,
            0x76, 0x00, 0x58, 0x64, 0x40, 0xe1, 0x02, 0x23, 0x88, 0xa3, 0x30, 0x0b,
            0xf9, 0x7f, 0x34, 0xe5, 0xf8, 0x31, 0x33, 0x05, 0xb6, 0x88, 0x6d, 0x8d,
            0x14, 0x2d, 0x77, 0x5a, 0x95, 0xd5, 0x67, 0x38, 0x85, 0x3b, 0xaf, 0x46,
            0x13, 0x96, 0x98, 0x58, 0x19, 0xf4, 0x27, 0xfb, 0x7a, 0xf5, 0xb7, 0x5c,
            0xec, 0x32, 0xae, 0xd7, 0x7c, 0x71, 0xe7, 0x86, 0x9e, 0x1e, 0x00, 0xd4,
            0x7c, 0xa8, 0xed, 0x6b, 0x3b, 0x3d, 0x59, 0x0f, 0xaf, 0x44, 0xed, 0x82,
            0x13, 0xd2, 0xd0, 0x5d, 0x68, 0x02, 0xea, 0x25, 0xc8, 0xfe, 0xa2, 0x90,
            0x38, 0x3e, 0x1e, 0xa5, 0x30, 0x6d, 0x9d, 0x81, 0x21, 0xf2, 0x64, 0xf9,
            0xe6, 0xe8, 0x9d, 0x24, 0x90, 0x1e, 0x56, 0x41, 0x5a, 0xd2, 0x82, 0x35,
            0xb4, 0xab, 0x53, 0x12, 0x08, 0x76, 0xcc, 0xe0, 0xc7, 0xd5, 0xa0, 0x1a,
            0xda, 0x81, 0x8f, 0x76, 0x7f, 0x51, 0x53, 0x24, 0x13, 0x21, 0x82, 0x0b,
            0xca, 0xa3, 0x79, 0x26, 0x43, 0x60, 0xb9, 0x55, 0xba, 0xe1, 0xd6, 0x64,
            0x92, 0x2c, 0xb4, 0x3e, 0xa7, 0x9d, 0x89, 0xaf, 0xc4, 0xfa, 0x33, 0x87,
            0xc0, 0xf0, 0x58, 0x26, 0x8d, 0x40, 0xab, 0x8d, 0xc5, 0x52, 0xb0, 0xd5,
            0x17, 0x14, 0x76, 0xaa, 0x10, 0x26, 0xb7, 0xca, 0x09, 0x18, 0x2b, 0x4b,
            0x4c, 0xfe, 0x52, 0xa3, 0x45, 0xcb, 0xde, 0x6a, 0x2e, 0x21, 0x14, 0x44,
            0x57, 0xfc, 0x7c, 0x30, 0x1f, 0x46, 0x08, 0x4e, 0x43, 0xde, 0xa6, 0x89,
            0x00, 0x02, 0xec, 0x80, 0xad, 0xff, 0x79, 0xf5, 0xf1, 0x0f, 0xd2, 0x77,
            0xe5, 0xbe, 0x7e, 0x71, 0xfd, 0xcc, 0x5c, 0x37, 0x9a, 0xf0, 0xf5, 0xa1,
            0x8e, 0x63, 0x5a, 0x60, 0x2e, 0x26, 0xf7, 0x5d, 0xd0, 0x0a, 0xe2, 0xcc,
            0x6f, 0x02, 0x03, 0x01, 0x00, 0x01
        };
        static const uint8_t foreignSig[] = {
            0x02, 0xae, 0x60, 0x29, 0xd3, 0x28, 0x7f, 0x79, 0xa9, 0xc0, 0xa8, 0x22,
            0x2c, 0x0c, 0x24, 0xaa, 0x04, 0x37, 0x59, 0xec, 0x7b, 0x5f, 0x01, 0x34,
            0xf3, 0xca, 0xd7, 0x1e, 0xf4, 0x9c, 0x67, 0x89, 0x6c, 0xff, 0x05, 0x41,
            0x4d, 0x30, 0xbe, 0x02, 0x77, 0xd1, 0x8a, 0xf1, 0x14, 0x35, 0x07, 0xdc,
            0xdb, 0x31, 0x7a, 0x88, 0xf5, 0x90, 0x54, 0x4a, 0x09, 0x84, 0x66, 0x50,
            0x82, 0x1c, 0x99, 0xd7, 0x92, 0x5e, 0x0d, 0x4d, 0x55, 0x27, 0x08, 0x7a,
            0x4b, 0x25, 0x36, 0xdc, 0x90, 0x07, 0x0e, 0xb6, 0x91, 0x1b, 0x27, 0x1e,
            0xe6, 0x3d, 0xe5, 0xcd, 0x39, 0x6a, 0x63, 0xa6, 0x32, 0x1a, 0x93, 0xc0,
            0x93, 0x4b, 0xfb, 0x69, 0xb6, 0xae, 0x23, 0xd3, 0xfb, 0x96, 0xb7, 0xd7,
            0xda, 0x63, 0x98, 0x65, 0x26, 0x0e, 0x04, 0x23, 0x1c, 0x5a, 0xd7, 0x28,
            0xe3, 0xb5, 0x64, 0x6e, 0x99, 0x22, 0x9e, 0x9f, 0xf9, 0x5a, 0x21, 0x1c,
            0x13, 0x5e, 0x78, 0x3b, 0x7d, 0x03, 0xd0, 0xb7, 0xba, 0x69, 0x86, 0x14,
            0x8c, 0xbd, 0x84, 0x5b, 0xcc, 0x61, 0x7e, 0xe4, 0xf4, 0x11, 0x47, 0xc5,
            0x7e, 0x70, 0x42, 0x24, 0xec, 0xf5, 0xc1, 0xbf, 0x76, 0x01, 0xec, 0x35,
            0x17, 0xf0, 0x68, 0x15, 0xcd, 0xf6, 0x76, 0xcd, 0xbc, 0xed, 0xf6, 0xf9,
            0xcb, 0x75, 0xd4, 0x98, 0x74, 0x19, 0x69, 0x7c, 0x99, 0xcc, 0x51, 0xb7,
            0x35, 0x66, 0x2d, 0x63, 0xf8, 0xe8, 0xa6, 0x47, 0x83, 0xa3, 0x81, 0xc3,
            0x3b, 0x05, 0xa3, 0xc2, 0xca, 0x6c, 0xf1, 0x9f, 0x4c, 0xca, 0x04, 0xd7,
            0x7f, 0x65, 0x57, 0xf1, 0x0f, 0x99, 0x1c, 0x7f, 0xcc, 0x0a, 0x9c, 0x57,
            0x35, 0x70, 0xf0, 0xec, 0xa3, 0x49, 0xd8, 0x02, 0xfb, 0x29, 0x4b, 0x38,
            0x60, 0xf0, 0x6e, 0x8f, 0x9d, 0x8d, 0x0b, 0x91, 0x23, 0xc7, 0x49, 0xce,
            0xd1, 0x40, 0x6f, 0x2f
        };
        uint8_t hashVal[32];
        uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
        size_t sigLen;

        /* Public-key validity check on a foreign-format DER must succeed. */
        SSF_ASSERT(SSFRSAPubKeyIsValid(foreignPub, sizeof(foreignPub)) == true);

        /* Verify the openssl PKCS#1 v1.5 signature with the foreign-format public key. */
        SSFSHA256((const uint8_t *)"interop test", 12, hashVal, sizeof(hashVal));
        SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub),
                   SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                   foreignSig, sizeof(foreignSig)) == true);

        /* Deterministic sign matches openssl's sig; SAFE-05: it scrubs once, at the sign size */
        _StackScrubReset();
        _ssfrsaStackScrubTestHook = _StackScrubCheck;
        SSF_ASSERT(SSFRSASignPKCS1(foreignPriv, sizeof(foreignPriv),
                   SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                   sig, sizeof(sig), &sigLen) == true);
        _ssfrsaStackScrubTestHook = NULL;
        SSF_ASSERT(_stackScrubCalls == 1u);
        SSF_ASSERT(_stackScrubLen == SSF_RSA_SIGN_STACK_SCRUB_BYTES);
        SSF_ASSERT(_stackScrubDirty == 0u);
        SSF_ASSERT(sigLen == sizeof(foreignSig));
        SSF_ASSERT(memcmp(sig, foreignSig, sigLen) == 0);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        _StackScrubReset();
        _ssfrsaStackScrubTestHook = _StackScrubCheck;
        SSF_ASSERT(SSFRSASignPSS(foreignPriv, sizeof(foreignPriv),
                   SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                   sig, sizeof(sig), &sigLen) == true);
        _ssfrsaStackScrubTestHook = NULL;
        SSF_ASSERT(_stackScrubCalls == 1u);
        SSF_ASSERT(_stackScrubLen == SSF_RSA_SIGN_STACK_SCRUB_BYTES);
        SSF_ASSERT(_stackScrubDirty == 0u);
        SSF_ASSERT(SSFRSAVerifyPSS(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                   hashVal, sizeof(hashVal), sizeof(hashVal), sig, sigLen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

        /* ---- SAFE-06: an even p or q (or q = 0) makes signing return false, not assert ---- */
        {
            static uint8_t bad[sizeof(foreignPriv)];
            size_t badLen;
            uint8_t c;

            /* Cases: 0 = p + 1 (even), 1 = q + 1 (even), 2 = p and q + 1, 3 = q = 0 */
            for (c = 0u; c < 4u; c++)
            {
                /* Is this an even p or q case? */
                if (c < 3u)
                {
                    /* Yes, bump p and/or q by one */
                    memcpy(bad, foreignPriv, sizeof(bad));
                    badLen = sizeof(bad);
                    if (c != 1u) _SSFRSAUTBumpInt(bad, badLen, 4u);
                    if (c != 0u) _SSFRSAUTBumpInt(bad, badLen, 5u);
                }
                else
                {
                    /* No, rebuild the DER with q = 0 */
                    badLen = _SSFRSAUTZeroInt(foreignPriv, sizeof(foreignPriv), 5u, bad,
                                              sizeof(bad));
                    SSF_ASSERT(badLen < sizeof(foreignPriv));
                }
                sigLen = 0u;
                SSF_ASSERT(SSFRSASignPKCS1(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sig, sizeof(sig), &sigLen) == false);
                SSF_ASSERT(sigLen == 0u);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                SSF_ASSERT(SSFRSASignPSS(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sig, sizeof(sig), &sigLen) == false);
                SSF_ASSERT(sigLen == 0u);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
                SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, badLen) == false);
            }

            /* The rebuilt-DER helper is a faithful copy when it replaces an INTEGER already 0 */
            badLen = _SSFRSAUTZeroInt(foreignPriv, sizeof(foreignPriv), 0u, bad, sizeof(bad));
            SSF_ASSERT(badLen == sizeof(foreignPriv));
            SSF_ASSERT(memcmp(bad, foreignPriv, badLen) == 0);
            SSF_ASSERT(SSFRSASignPKCS1(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sig, sizeof(sig), &sigLen) == true);
        }

        /* ---- Stricter SSFRSAPubKeyIsValid: small public exponent (e = 3) ---- */
        {
            uint8_t pubE3[sizeof(foreignPub) - 2u];
            memcpy(pubE3, foreignPub, sizeof(foreignPub) - 5u);
            SSF_ASSERT(pubE3[1] == 0x82u);
            SSF_ASSERT(pubE3[2] == 0x01u);
            SSF_ASSERT(pubE3[3] == 0x0au);
            pubE3[3] = 0x08u; /* new length 264 = 266 - 2 */
            pubE3[(sizeof(foreignPub) - 5u) + 0u] = 0x02u; /* INTEGER tag */
            pubE3[(sizeof(foreignPub) - 5u) + 1u] = 0x01u; /* length 1 */
            pubE3[(sizeof(foreignPub) - 5u) + 2u] = 0x03u; /* e = 3 */
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubE3, sizeof(pubE3)) == false);
        }

        /* ---- SSFRSAPrivKeyIsValid: positive case (foreign-format key) ---- */
        SSF_ASSERT(SSFRSAPrivKeyIsValid(foreignPriv, sizeof(foreignPriv)) == true);

        /* ---- AUDIT RSA-12: IsValid wipes private fields and checks e * dp, e * dq == 1 ---- */
        {
            uint8_t bad[sizeof(foreignPriv)];

            _scrubCalls = 0u;
            _scrubDirty = 0u;
            _ssfrsaScrubTestHook = _ScrubCheck;
            SSF_ASSERT(SSFRSAPrivKeyIsValid(foreignPriv, sizeof(foreignPriv)) == true);
            SSF_ASSERT(_scrubCalls == 11u);
            memcpy(bad, foreignPriv, sizeof(bad));
            bad[100] ^= 0x01u;
            SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, sizeof(bad)) == false);
            SSF_ASSERT(_scrubCalls == 22u);
            _ssfrsaScrubTestHook = NULL;
            SSF_ASSERT(_scrubDirty == 0u);

            memcpy(bad, foreignPriv, sizeof(bad));
            _SSFRSAUTBumpInt(bad, sizeof(bad), 3u);
            _SSFRSAUTBumpInt(bad, sizeof(bad), 6u);
            _SSFRSAUTBumpInt(bad, sizeof(bad), 7u);
            SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, sizeof(bad)) == false);
        }

        /* ---- SSFRSAPrivKeyIsValid: tampered components must reject ---- */
        {
            /* Flip a byte inside n's magnitude (offsets 12..267); afterwards n != p*q. */
            uint8_t bad[sizeof(foreignPriv)];
            memcpy(bad, foreignPriv, sizeof(bad));
            bad[100] ^= 0x01u;
            SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, sizeof(bad)) == false);
        }
        {
            /* Flip a byte inside dp's magnitude (~801..928); afterwards dp != d mod (p-1). */
            uint8_t bad[sizeof(foreignPriv)];
            memcpy(bad, foreignPriv, sizeof(bad));
            bad[805] ^= 0x01u;
            SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, sizeof(bad)) == false);
        }
        {
            /* Flip the trailing byte (last byte of qInv). After tampering, qInv*q mod p != 1. */
            uint8_t bad[sizeof(foreignPriv)];
            memcpy(bad, foreignPriv, sizeof(bad));
            bad[sizeof(bad) - 1u] ^= 0x01u;
            SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, sizeof(bad)) == false);
        }

        /* ---- Sign-time fault detection: verify-after-sign ---- */
        {
            uint8_t bad[sizeof(foreignPriv)];
            uint8_t hashFault[32];
            uint8_t sigFault[SSF_RSA_MAX_SIG_SIZE];
            size_t sigFaultLen;
            memcpy(bad, foreignPriv, sizeof(bad));
            bad[805] ^= 0x01u; /* corrupt dp */
            SSFSHA256((const uint8_t *)"fault test", 10, hashFault, sizeof(hashFault));
            SSF_ASSERT(SSFRSASignPKCS1(bad, sizeof(bad),
                       SSF_RSA_HASH_SHA256, hashFault, sizeof(hashFault),
                       sigFault, sizeof(sigFault), &sigFaultLen) == false);
        }

        /* ---- T3 / T4: CRT buffers reused, d not imported, EM built in the sig buffer ---- */
        {
            static const uint8_t shortDer[] = { 0x30u, 0x00u };
            static uint8_t bad[sizeof(foreignPriv) + 8u];
            static uint8_t wideD[4u + 257u];
            uint8_t sigT[SSF_RSA_MAX_SIG_SIZE + 8u];
            const size_t keyBytes = sizeof(foreignSig);
            size_t sigTLen;
            size_t badLen;
            size_t i;
            uint8_t idx;

            /* A wrong d that is still in range: the CRT does not use d, the signature is right */
            memcpy(bad, foreignPriv, sizeof(foreignPriv));
            _SSFRSAUTBumpInt(bad, sizeof(foreignPriv), 3u);
            sigTLen = 0u;
            SSF_ASSERT(SSFRSASignPKCS1(bad, sizeof(foreignPriv), SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == true);
            SSF_ASSERT(sigTLen == keyBytes);
            SSF_ASSERT(memcmp(sigT, foreignSig, keyBytes) == 0);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(bad, sizeof(foreignPriv), SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == true);
            SSF_ASSERT(SSFRSAVerifyPSS(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sizeof(hashVal), sigT, sigTLen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

            /* hashVal may lie inside the sig buffer (EM is built there before signing) */
            memcpy(sigT, hashVal, sizeof(hashVal));
            SSF_ASSERT(SSFRSASignPKCS1(foreignPriv, sizeof(foreignPriv), SSF_RSA_HASH_SHA256,
                       sigT, sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == true);
            SSF_ASSERT(sigTLen == keyBytes);
            SSF_ASSERT(memcmp(sigT, foreignSig, keyBytes) == 0);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            memcpy(&sigT[keyBytes - sizeof(hashVal)], hashVal, sizeof(hashVal));
            SSF_ASSERT(SSFRSASignPSS(foreignPriv, sizeof(foreignPriv), SSF_RSA_HASH_SHA256,
                       &sigT[keyBytes - sizeof(hashVal)], sizeof(hashVal), sigT, sizeof(sigT),
                       &sigTLen) == true);
            SSF_ASSERT(SSFRSAVerifyPSS(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sizeof(hashVal), sigT, sigTLen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

            /* A d one byte wider than n is refused before sig is written */
            wideD[0] = 0x02u; wideD[1] = 0x82u; wideD[2] = 0x01u; wideD[3] = 0x01u;
            wideD[4] = 0x01u;
            memset(&wideD[5], 0x55, sizeof(wideD) - 5u);
            badLen = _SSFRSAUTReplaceInt(foreignPriv, sizeof(foreignPriv), 3u, wideD,
                                         sizeof(wideD), bad, sizeof(bad));
            memset(sigT, 0xA5, sizeof(sigT));
            sigTLen = 0x5A5Au;
            SSF_ASSERT(SSFRSASignPKCS1(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            SSF_ASSERT(sigTLen == 0x5A5Au);
            for (i = 0; i < sizeof(sigT); i++) SSF_ASSERT(sigT[i] == 0xA5u);

            /* Failures before EM is built leave sig alone: bad DER, sig buffer one byte short */
            SSF_ASSERT(SSFRSASignPKCS1(shortDer, sizeof(shortDer), SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
            SSF_ASSERT(SSFRSASignPKCS1(foreignPriv, sizeof(foreignPriv), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sigT, keyBytes - 1u, &sigTLen) == false);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(shortDer, sizeof(shortDer), SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
            SSF_ASSERT(SSFRSASignPSS(foreignPriv, sizeof(foreignPriv), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sigT, keyBytes - 1u, &sigTLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            SSF_ASSERT(sigTLen == 0x5A5Au);
            for (i = 0; i < sizeof(sigT); i++) SSF_ASSERT(sigT[i] == 0xA5u);

            /* A fault in any CRT field (INTEGER 4..8: p, q, dp, dq, qInv) fails verify-after- */
            /* sign; EM was built in sig by then, so sig[0 .. keyBytes) is wiped, no more       */
            for (idx = 4u; idx <= 8u; idx++)
            {
                memcpy(bad, foreignPriv, sizeof(foreignPriv));
                _SSFRSAUTBumpInt(bad, sizeof(foreignPriv), idx);
                /* Is this p or q? */
                if (idx <= 5u)
                {
                    /* Yes, bump again so it stays odd (an even prime is refused at decode) */
                    _SSFRSAUTBumpInt(bad, sizeof(foreignPriv), idx);
                }
                memset(sigT, 0xA5, sizeof(sigT));
                SSF_ASSERT(SSFRSASignPKCS1(bad, sizeof(foreignPriv), SSF_RSA_HASH_SHA256,
                           hashVal, sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
                SSF_ASSERT(sigTLen == 0x5A5Au);
                for (i = 0; i < keyBytes; i++) SSF_ASSERT(sigT[i] == 0u);
                for (; i < sizeof(sigT); i++) SSF_ASSERT(sigT[i] == 0xA5u);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                memset(sigT, 0xA5, sizeof(sigT));
                SSF_ASSERT(SSFRSASignPSS(bad, sizeof(foreignPriv), SSF_RSA_HASH_SHA256,
                           hashVal, sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
                SSF_ASSERT(sigTLen == 0x5A5Au);
                for (i = 0; i < keyBytes; i++) SSF_ASSERT(sigT[i] == 0u);
                for (; i < sizeof(sigT); i++) SSF_ASSERT(sigT[i] == 0xA5u);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            }
        }

        /* ---- T21: sign reads dp, dq and qInv from the key DER where each is used ---- */
        {
            static uint8_t bad[sizeof(foreignPriv) + 8u];
            static uint8_t keyAndSig[sizeof(foreignPriv)];
            static uint8_t wide[3u + 129u];
            uint8_t sigT[SSF_RSA_MAX_SIG_SIZE + 8u];
            uint8_t needle[16];
            const size_t keyBytes = sizeof(foreignSig);
            const uint8_t *val;
            size_t valLen;
            size_t sigTLen;
            size_t badLen;
            size_t off;
            size_t i;
            uint8_t idx;

            /* A dp, dq or qInv (INTEGER 6..8) one byte wider than a prime is refused before */
            /* sig is written                                                                */
            wide[0] = 0x02u; wide[1] = 0x81u; wide[2] = 0x81u;
            wide[3] = 0x01u;
            memset(&wide[4], 0x55, sizeof(wide) - 4u);
            for (idx = 6u; idx <= 8u; idx++)
            {
                badLen = _SSFRSAUTReplaceInt(foreignPriv, sizeof(foreignPriv), idx, wide,
                                             sizeof(wide), bad, sizeof(bad));
                memset(sigT, 0xA5, sizeof(sigT));
                sigTLen = 0x5A5Au;
                SSF_ASSERT(SSFRSASignPKCS1(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                SSF_ASSERT(SSFRSASignPSS(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
                SSF_ASSERT(sigTLen == 0x5A5Au);
                for (i = 0; i < sizeof(sigT); i++) SSF_ASSERT(sigT[i] == 0xA5u);
            }

            /* A dp, dq or qInv of zero (an empty magnitude) gives no signature; EM is wiped */
            for (idx = 6u; idx <= 8u; idx++)
            {
                badLen = _SSFRSAUTZeroInt(foreignPriv, sizeof(foreignPriv), idx, bad,
                                          sizeof(bad));
                memset(sigT, 0xA5, sizeof(sigT));
                sigTLen = 0x5A5Au;
                SSF_ASSERT(SSFRSASignPKCS1(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
                SSF_ASSERT(sigTLen == 0x5A5Au);
                for (i = 0; i < keyBytes; i++) SSF_ASSERT(sigT[i] == 0u);
                for (; i < sizeof(sigT); i++) SSF_ASSERT(sigT[i] == 0xA5u);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                memset(sigT, 0xA5, sizeof(sigT));
                SSF_ASSERT(SSFRSASignPSS(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sigT, sizeof(sigT), &sigTLen) == false);
                SSF_ASSERT(sigTLen == 0x5A5Au);
                for (i = 0; i < keyBytes; i++) SSF_ASSERT(sigT[i] == 0u);
                for (; i < sizeof(sigT); i++) SSF_ASSERT(sigT[i] == 0xA5u);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            }

            /* A sig buffer laid over the key DER's dp, dq and qInv fields is a caller bug */
            /* that traps (RSA-13), before the key is read                                */
            _SSFRSAUTGetInt(foreignPriv, sizeof(foreignPriv), 6u, &val, &valLen);
            off = (size_t)(val - foreignPriv);
            SSF_ASSERT((sizeof(keyAndSig) - off) >= keyBytes);
            memcpy(keyAndSig, foreignPriv, sizeof(keyAndSig));
            SSF_ASSERT_TEST(SSFRSASignPKCS1(keyAndSig, sizeof(keyAndSig), SSF_RSA_HASH_SHA256,
                            hashVal, sizeof(hashVal), &keyAndSig[off], sizeof(keyAndSig) - off,
                            &sigTLen));
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT_TEST(SSFRSASignPSS(keyAndSig, sizeof(keyAndSig), SSF_RSA_HASH_SHA256,
                            hashVal, sizeof(hashVal), &keyAndSig[off], sizeof(keyAndSig) - off,
                            &sigTLen));
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

            /* A sign leaves no CRT field (INTEGER 4..8) on the stack: the low 16 bytes of */
            /* each, byte-reversed as they lie in limbs, are not found afterwards          */
            for (idx = 4u; idx <= 8u; idx++)
            {
                _SSFRSAUTGetInt(foreignPriv, sizeof(foreignPriv), idx, &val, &valLen);
                SSF_ASSERT(valLen >= sizeof(needle));
                for (i = 0; i < sizeof(needle); i++) needle[i] = val[(valLen - 1u) - i];
                _SSFRSAUTPolluteStack(0xCCu);
                SSF_ASSERT(SSFRSASignPKCS1(foreignPriv, sizeof(foreignPriv),
                           SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sigT, sizeof(sigT),
                           &sigTLen) == true);
                SSF_ASSERT(_SSFRSAUTScanStack(needle, sizeof(needle)) == 0);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                _SSFRSAUTPolluteStack(0xCCu);
                SSF_ASSERT(SSFRSASignPSS(foreignPriv, sizeof(foreignPriv),
                           SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sigT, sizeof(sigT),
                           &sigTLen) == true);
                SSF_ASSERT(_SSFRSAUTScanStack(needle, sizeof(needle)) == 0);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            }
        }

        /* ---- T21 audit: a key whose q is larger than its p (PKCS#1 does not order them) ---- */
        {
            /* 2048-bit key, q about 1.8 p, built offline, checked with openssl rsa -check */
        static const uint8_t rsaPltQPriv[1192] = {
            0x30u, 0x82u, 0x04u, 0xA4u, 0x02u, 0x01u, 0x00u, 0x02u, 0x82u, 0x01u, 0x01u, 0x00u,
            0x8Bu, 0x64u, 0x5Au, 0x1Cu, 0xACu, 0x08u, 0x31u, 0x26u, 0xE9u, 0x78u, 0xD4u, 0xFDu,
            0xF3u, 0xB6u, 0x45u, 0xA9u, 0xBDu, 0x81u, 0x17u, 0xADu, 0x15u, 0x90u, 0x0Fu, 0x44u,
            0xB6u, 0x61u, 0xCFu, 0x2Eu, 0x91u, 0x81u, 0x41u, 0x5Au, 0xF3u, 0x30u, 0xAFu, 0x22u,
            0xA5u, 0xFCu, 0x58u, 0xC1u, 0xB5u, 0xDBu, 0xDDu, 0xB0u, 0x05u, 0x6Bu, 0x9Bu, 0xFBu,
            0x10u, 0x4Fu, 0x91u, 0xF1u, 0x5Au, 0xD8u, 0xAAu, 0xB9u, 0x2Au, 0xD0u, 0x30u, 0xBEu,
            0x0Eu, 0x45u, 0x83u, 0xA3u, 0x6Bu, 0x36u, 0x19u, 0x1Fu, 0xA4u, 0xF5u, 0x53u, 0x4Cu,
            0x35u, 0xF6u, 0x55u, 0x07u, 0x86u, 0x83u, 0x39u, 0x2Cu, 0x23u, 0xBAu, 0x21u, 0xD6u,
            0x1Eu, 0x1Au, 0x10u, 0xE4u, 0x49u, 0x23u, 0xFAu, 0xFCu, 0x25u, 0x56u, 0x16u, 0xEDu,
            0x1Au, 0xC3u, 0x75u, 0xB6u, 0x44u, 0xACu, 0xE5u, 0x13u, 0x6Bu, 0x0Eu, 0x7Eu, 0x39u,
            0x9Bu, 0xFFu, 0x77u, 0xC5u, 0xD7u, 0x94u, 0x42u, 0xB4u, 0x19u, 0xA1u, 0xE2u, 0x3Du,
            0xDFu, 0x3Bu, 0x8Bu, 0x51u, 0x4Au, 0xB8u, 0x8Du, 0x5Du, 0x78u, 0x84u, 0xE5u, 0x3Cu,
            0xDFu, 0x78u, 0xC1u, 0x67u, 0x29u, 0xACu, 0x3Fu, 0xAAu, 0x3Au, 0xBFu, 0x6Bu, 0xBFu,
            0xD1u, 0xECu, 0xB2u, 0x9Eu, 0x91u, 0x0Cu, 0x27u, 0x6Bu, 0xF7u, 0x15u, 0x8Bu, 0xA4u,
            0x06u, 0x4Eu, 0x61u, 0x71u, 0x2Cu, 0xB6u, 0xD9u, 0x06u, 0x6Eu, 0x68u, 0x8Cu, 0xCBu,
            0x7Fu, 0x35u, 0x90u, 0xA9u, 0x33u, 0x07u, 0x7Fu, 0x63u, 0x69u, 0x34u, 0x3Eu, 0x20u,
            0xB8u, 0xE3u, 0xF1u, 0x90u, 0x3Cu, 0x1Du, 0xA2u, 0xD2u, 0x55u, 0x1Fu, 0xA4u, 0x1Bu,
            0xE9u, 0x0Du, 0x96u, 0xCFu, 0x71u, 0x51u, 0xC8u, 0xDEu, 0x17u, 0xBDu, 0x7Cu, 0x1Fu,
            0x88u, 0x2Au, 0xDEu, 0xE9u, 0xB5u, 0x64u, 0xDCu, 0xA2u, 0xCCu, 0xC3u, 0x1Eu, 0x0Au,
            0x82u, 0x6Eu, 0x11u, 0x4Du, 0xDCu, 0xBEu, 0x05u, 0x18u, 0x71u, 0x7Eu, 0x6Cu, 0xCAu,
            0x27u, 0x26u, 0x11u, 0x1Du, 0x40u, 0xDDu, 0x3Au, 0xEFu, 0x32u, 0xCCu, 0xB6u, 0x95u,
            0x1Fu, 0xE5u, 0x65u, 0x41u, 0x7Eu, 0x61u, 0x86u, 0xA3u, 0x35u, 0x54u, 0x6Eu, 0xA3u,
            0xCDu, 0x77u, 0x17u, 0x85u, 0x02u, 0x03u, 0x01u, 0x00u, 0x01u, 0x02u, 0x82u, 0x01u,
            0x01u, 0x00u, 0x88u, 0xBEu, 0x75u, 0xB8u, 0x52u, 0xFBu, 0xE6u, 0x5Cu, 0x2Au, 0x06u,
            0x23u, 0xCCu, 0xCDu, 0xDDu, 0x2Eu, 0x12u, 0x0Au, 0x9Au, 0x2Du, 0xC3u, 0xDAu, 0xB7u,
            0x6Cu, 0x83u, 0x17u, 0xF8u, 0x73u, 0xEBu, 0x57u, 0x4Au, 0xD9u, 0xF6u, 0x83u, 0x44u,
            0x6Bu, 0x4Bu, 0x2Eu, 0x52u, 0x94u, 0x2Fu, 0xD4u, 0x5Cu, 0x50u, 0xEAu, 0x71u, 0x26u,
            0xD3u, 0xEAu, 0x44u, 0x62u, 0x0Au, 0xE6u, 0x1Fu, 0x1Du, 0x16u, 0xBEu, 0x78u, 0x45u,
            0xACu, 0xCBu, 0x85u, 0xECu, 0xA3u, 0xEBu, 0x19u, 0x2Eu, 0x05u, 0x0Fu, 0x8Au, 0x20u,
            0x31u, 0x0Bu, 0x3Eu, 0x94u, 0xDDu, 0x6Du, 0x78u, 0x84u, 0x1Au, 0xFEu, 0x36u, 0x3Eu,
            0x4Fu, 0x1Bu, 0x62u, 0x84u, 0x67u, 0xB5u, 0xCCu, 0x1Au, 0xC4u, 0x09u, 0xC0u, 0x06u,
            0xE8u, 0x8Eu, 0xCAu, 0x06u, 0x9Du, 0xDFu, 0xA5u, 0x17u, 0x87u, 0xD2u, 0xB8u, 0xDFu,
            0x8Au, 0xECu, 0xB1u, 0x20u, 0xB9u, 0x3Bu, 0x18u, 0xF5u, 0x95u, 0x4Au, 0x61u, 0x2Au,
            0xF2u, 0x6Bu, 0x88u, 0x27u, 0x3Du, 0xD1u, 0x0Du, 0xE0u, 0x66u, 0xACu, 0x9Cu, 0xE0u,
            0xF4u, 0x7Du, 0x7Cu, 0x4Cu, 0x0Eu, 0xA1u, 0x35u, 0x41u, 0xA8u, 0x1Bu, 0x85u, 0x59u,
            0xF1u, 0x50u, 0x2Au, 0x5Bu, 0x6Fu, 0xC2u, 0x37u, 0x9Au, 0x66u, 0xD5u, 0xA4u, 0xE8u,
            0x5Du, 0x03u, 0x26u, 0xFDu, 0x2Bu, 0xEEu, 0x19u, 0xC1u, 0x35u, 0xC3u, 0xC8u, 0x43u,
            0x21u, 0x76u, 0x6Fu, 0x1Eu, 0x74u, 0xDFu, 0x41u, 0xC0u, 0xBEu, 0xE8u, 0xC7u, 0x33u,
            0x8Au, 0xC9u, 0x7Au, 0xFDu, 0xB9u, 0x9Cu, 0x51u, 0xAFu, 0x82u, 0x9Eu, 0x25u, 0x72u,
            0x67u, 0x6Au, 0x8Bu, 0xF3u, 0x16u, 0x23u, 0x06u, 0x09u, 0x8Cu, 0x31u, 0x43u, 0x83u,
            0x52u, 0x9Cu, 0x0Fu, 0x1Eu, 0xBFu, 0x07u, 0x52u, 0xBAu, 0x0Du, 0x24u, 0xD9u, 0x8Cu,
            0x93u, 0x9Du, 0x5Fu, 0x0Au, 0xE8u, 0x66u, 0x20u, 0x2Au, 0x59u, 0xADu, 0x02u, 0x36u,
            0xA7u, 0x8Au, 0x64u, 0xEFu, 0x48u, 0xA6u, 0x3Fu, 0x45u, 0xAEu, 0x4Bu, 0xE9u, 0x91u,
            0x35u, 0x1Eu, 0xCCu, 0xACu, 0x2Fu, 0x14u, 0x92u, 0x51u, 0x3Eu, 0xB6u, 0xCDu, 0x31u,
            0x0Au, 0xBCu, 0xBDu, 0x17u, 0xB8u, 0x31u, 0x02u, 0x81u, 0x81u, 0x00u, 0x8Cu, 0xCCu,
            0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu,
            0xCCu, 0xD8u, 0xB3u, 0x38u, 0xDBu, 0x64u, 0xE6u, 0x0Fu, 0x5Bu, 0x57u, 0x01u, 0x92u,
            0xD1u, 0x6Cu, 0x76u, 0x66u, 0x4Du, 0xE4u, 0xCDu, 0x2Fu, 0xFFu, 0x23u, 0xAFu, 0x2Cu,
            0xB3u, 0xEAu, 0x1Cu, 0xAFu, 0x91u, 0xADu, 0xF8u, 0x2Bu, 0x7Au, 0x7Au, 0x79u, 0xB6u,
            0x3Du, 0xC9u, 0x9Au, 0xA8u, 0x70u, 0xE3u, 0x70u, 0x63u, 0x2Cu, 0xF0u, 0xABu, 0xFAu,
            0x28u, 0xD2u, 0x75u, 0x09u, 0x21u, 0x3Au, 0x89u, 0x19u, 0xE0u, 0xA9u, 0xA3u, 0x96u,
            0x0Bu, 0xCEu, 0x76u, 0xBEu, 0x52u, 0xFDu, 0x86u, 0x91u, 0x59u, 0x7Cu, 0xE3u, 0xEDu,
            0x4Cu, 0xDBu, 0x19u, 0x74u, 0xF6u, 0x51u, 0xC9u, 0x7Du, 0x0Fu, 0xA6u, 0x26u, 0x33u,
            0xB8u, 0x11u, 0xADu, 0x93u, 0x44u, 0x11u, 0x21u, 0xDEu, 0x0Au, 0x8Fu, 0xDBu, 0x67u,
            0x5Au, 0xC2u, 0xC4u, 0x34u, 0xD3u, 0x1Cu, 0x62u, 0x51u, 0xD4u, 0x79u, 0xF0u, 0x6Bu,
            0xB9u, 0xF1u, 0x8Fu, 0x8Du, 0x32u, 0x03u, 0x02u, 0x81u, 0x81u, 0x00u, 0xFDu, 0x70u,
            0xA3u, 0xD7u, 0x0Au, 0x3Du, 0x70u, 0xA3u, 0xD7u, 0x0Au, 0x3Du, 0x70u, 0xA3u, 0xD7u,
            0x0Au, 0x36u, 0x78u, 0xA1u, 0x3Au, 0xABu, 0x3Fu, 0x8Eu, 0x1Fu, 0xD7u, 0xF1u, 0x44u,
            0x17u, 0xEFu, 0x75u, 0x87u, 0x93u, 0xB3u, 0xD9u, 0xADu, 0x1Cu, 0x48u, 0x67u, 0x31u,
            0x1Au, 0xF4u, 0xE8u, 0xD1u, 0xB2u, 0xDBu, 0x9Au, 0x8Du, 0x04u, 0x58u, 0xACu, 0x5Bu,
            0x72u, 0x70u, 0x8Cu, 0x05u, 0xCFu, 0x28u, 0x1Fu, 0xBAu, 0xD3u, 0x5Au, 0x36u, 0xE5u,
            0xC0u, 0xBEu, 0x03u, 0x0Du, 0xE5u, 0x59u, 0xEDu, 0x70u, 0xB6u, 0x01u, 0xB5u, 0xDEu,
            0x2Eu, 0x34u, 0x6Cu, 0x80u, 0x51u, 0xDBu, 0xF6u, 0x3Fu, 0x32u, 0x8Fu, 0x66u, 0xC4u,
            0x57u, 0x18u, 0x2Du, 0x6Bu, 0x6Fu, 0x1Bu, 0xD5u, 0x02u, 0x01u, 0xB2u, 0x77u, 0x3Cu,
            0x96u, 0x5Bu, 0xE3u, 0x2Eu, 0x4Fu, 0x22u, 0xBCu, 0xFAu, 0xF6u, 0x43u, 0x5Fu, 0xA0u,
            0x3Bu, 0x37u, 0xEBu, 0x6Cu, 0x09u, 0x5Bu, 0xA7u, 0xB8u, 0x89u, 0x98u, 0x17u, 0x88u,
            0x5Cu, 0x98u, 0x58u, 0x3Du, 0x5Du, 0xD7u, 0x02u, 0x81u, 0x80u, 0x04u, 0x5Bu, 0xEEu,
            0xD7u, 0x44u, 0x5Bu, 0xEEu, 0xD7u, 0x44u, 0x5Bu, 0xEEu, 0xD7u, 0x44u, 0x5Bu, 0xEEu,
            0xD7u, 0xA2u, 0xACu, 0xD6u, 0xF6u, 0x07u, 0xBDu, 0x5Fu, 0xF9u, 0x90u, 0x9Du, 0xE8u,
            0x07u, 0xF0u, 0x9Eu, 0x78u, 0x38u, 0xE6u, 0x35u, 0x5Fu, 0x33u, 0xCEu, 0x9Fu, 0x96u,
            0xAEu, 0x5Fu, 0xD6u, 0xFBu, 0xAEu, 0xA4u, 0x29u, 0x4Cu, 0x70u, 0x70u, 0x46u, 0x39u,
            0x21u, 0x7Du, 0xBDu, 0x4Bu, 0x49u, 0x6Fu, 0x58u, 0x52u, 0xB2u, 0xDCu, 0xD0u, 0x30u,
            0xE5u, 0x5Bu, 0x24u, 0x3Eu, 0x38u, 0x1Eu, 0xB8u, 0x83u, 0x61u, 0x1Du, 0x24u, 0x6Fu,
            0x17u, 0x24u, 0x4Bu, 0xFEu, 0x2Bu, 0xC5u, 0x37u, 0xC8u, 0xCAu, 0x7Au, 0x10u, 0x05u,
            0xBAu, 0x1Eu, 0xCEu, 0xA5u, 0x35u, 0xA1u, 0x04u, 0x53u, 0x30u, 0xB4u, 0xACu, 0x13u,
            0x3Du, 0xD0u, 0xDEu, 0xE7u, 0x53u, 0x94u, 0x75u, 0xD8u, 0x63u, 0xDDu, 0xCAu, 0x14u,
            0x60u, 0x45u, 0x4Cu, 0xD1u, 0x60u, 0x66u, 0x96u, 0xDBu, 0xFAu, 0x2Eu, 0x7Cu, 0x57u,
            0x54u, 0x68u, 0x3Au, 0x59u, 0xDBu, 0x02u, 0x81u, 0x81u, 0x00u, 0xF1u, 0xF3u, 0x65u,
            0x16u, 0xD8u, 0x59u, 0xCBu, 0x7Du, 0x3Eu, 0xC0u, 0x31u, 0xE3u, 0xA5u, 0x26u, 0x98u,
            0x43u, 0x64u, 0x6Au, 0x57u, 0xBEu, 0x41u, 0x10u, 0x87u, 0xE9u, 0xFAu, 0x15u, 0x0Du,
            0xDCu, 0xB7u, 0x91u, 0x55u, 0x3Au, 0xEFu, 0xE6u, 0xCAu, 0x07u, 0x7Du, 0x2Cu, 0x6Eu,
            0x15u, 0xBDu, 0x66u, 0xE4u, 0x9Fu, 0xAEu, 0x2Eu, 0x4Eu, 0x25u, 0xF1u, 0x75u, 0xE4u,
            0x0Cu, 0xFAu, 0x40u, 0x59u, 0x82u, 0x6Eu, 0xB8u, 0x47u, 0x29u, 0xEBu, 0x1Au, 0xF0u,
            0x24u, 0xF6u, 0x79u, 0x7Fu, 0xA9u, 0x98u, 0x7Au, 0x6Fu, 0xE7u, 0xB6u, 0x1Eu, 0x84u,
            0x71u, 0xDBu, 0xDBu, 0xADu, 0x4Au, 0x97u, 0x0Du, 0xC2u, 0x51u, 0x10u, 0xC5u, 0x04u,
            0x78u, 0xBAu, 0x73u, 0xC4u, 0x41u, 0x07u, 0xDBu, 0xC0u, 0x8Fu, 0x06u, 0x32u, 0x3Bu,
            0x41u, 0x41u, 0xE3u, 0x65u, 0xFDu, 0x3Du, 0xF9u, 0x40u, 0xBDu, 0x15u, 0x3Fu, 0xBDu,
            0x09u, 0x27u, 0xA1u, 0x9Eu, 0x55u, 0x78u, 0x0Bu, 0x3Eu, 0xA0u, 0x8Au, 0x66u, 0xCEu,
            0x2Fu, 0x4Au, 0x9Eu, 0x5Bu, 0x45u, 0x02u, 0x81u, 0x80u, 0x11u, 0xB2u, 0x6Cu, 0x61u,
            0x47u, 0xB4u, 0x8Bu, 0x92u, 0x16u, 0xEDu, 0x2Cu, 0x12u, 0x7Bu, 0x14u, 0x28u, 0x2Au,
            0x4Fu, 0x22u, 0x02u, 0xF7u, 0x24u, 0x84u, 0xB0u, 0xCFu, 0x7Cu, 0x5Bu, 0x07u, 0x10u,
            0x8Bu, 0xFDu, 0x36u, 0x43u, 0x2Eu, 0x7Du, 0xDEu, 0x1Bu, 0x81u, 0x01u, 0x18u, 0xE3u,
            0x5Fu, 0x24u, 0xB5u, 0x24u, 0xE9u, 0x5Au, 0xB8u, 0x6Au, 0xF3u, 0x65u, 0x8Bu, 0x1Bu,
            0x40u, 0xE8u, 0x3Bu, 0x65u, 0x10u, 0x35u, 0xADu, 0xCDu, 0xBFu, 0xD9u, 0x7Au, 0x0Fu,
            0x7Au, 0x6Fu, 0x27u, 0x3Du, 0xCAu, 0x72u, 0x53u, 0x52u, 0x25u, 0x7Bu, 0x33u, 0x2Cu,
            0x3Du, 0x85u, 0xFBu, 0xD1u, 0x23u, 0xDDu, 0x58u, 0x89u, 0xB9u, 0xAEu, 0x38u, 0x62u,
            0xC6u, 0x15u, 0xF6u, 0x2Du, 0xACu, 0xFDu, 0x1Du, 0x88u, 0x08u, 0x01u, 0xCEu, 0x64u,
            0xEEu, 0x00u, 0x68u, 0x9Du, 0x91u, 0x9Du, 0x5Fu, 0xB8u, 0x65u, 0xB5u, 0x06u, 0x0Cu,
            0x50u, 0xEFu, 0xF0u, 0x1Cu, 0x03u, 0x69u, 0x26u, 0x64u, 0xE4u, 0x22u, 0xF7u, 0xCEu,
            0xE6u, 0xDEu, 0x60u, 0x55u
        };
        static const uint8_t rsaPltQPub[270] = {
            0x30u, 0x82u, 0x01u, 0x0Au, 0x02u, 0x82u, 0x01u, 0x01u, 0x00u, 0x8Bu, 0x64u, 0x5Au,
            0x1Cu, 0xACu, 0x08u, 0x31u, 0x26u, 0xE9u, 0x78u, 0xD4u, 0xFDu, 0xF3u, 0xB6u, 0x45u,
            0xA9u, 0xBDu, 0x81u, 0x17u, 0xADu, 0x15u, 0x90u, 0x0Fu, 0x44u, 0xB6u, 0x61u, 0xCFu,
            0x2Eu, 0x91u, 0x81u, 0x41u, 0x5Au, 0xF3u, 0x30u, 0xAFu, 0x22u, 0xA5u, 0xFCu, 0x58u,
            0xC1u, 0xB5u, 0xDBu, 0xDDu, 0xB0u, 0x05u, 0x6Bu, 0x9Bu, 0xFBu, 0x10u, 0x4Fu, 0x91u,
            0xF1u, 0x5Au, 0xD8u, 0xAAu, 0xB9u, 0x2Au, 0xD0u, 0x30u, 0xBEu, 0x0Eu, 0x45u, 0x83u,
            0xA3u, 0x6Bu, 0x36u, 0x19u, 0x1Fu, 0xA4u, 0xF5u, 0x53u, 0x4Cu, 0x35u, 0xF6u, 0x55u,
            0x07u, 0x86u, 0x83u, 0x39u, 0x2Cu, 0x23u, 0xBAu, 0x21u, 0xD6u, 0x1Eu, 0x1Au, 0x10u,
            0xE4u, 0x49u, 0x23u, 0xFAu, 0xFCu, 0x25u, 0x56u, 0x16u, 0xEDu, 0x1Au, 0xC3u, 0x75u,
            0xB6u, 0x44u, 0xACu, 0xE5u, 0x13u, 0x6Bu, 0x0Eu, 0x7Eu, 0x39u, 0x9Bu, 0xFFu, 0x77u,
            0xC5u, 0xD7u, 0x94u, 0x42u, 0xB4u, 0x19u, 0xA1u, 0xE2u, 0x3Du, 0xDFu, 0x3Bu, 0x8Bu,
            0x51u, 0x4Au, 0xB8u, 0x8Du, 0x5Du, 0x78u, 0x84u, 0xE5u, 0x3Cu, 0xDFu, 0x78u, 0xC1u,
            0x67u, 0x29u, 0xACu, 0x3Fu, 0xAAu, 0x3Au, 0xBFu, 0x6Bu, 0xBFu, 0xD1u, 0xECu, 0xB2u,
            0x9Eu, 0x91u, 0x0Cu, 0x27u, 0x6Bu, 0xF7u, 0x15u, 0x8Bu, 0xA4u, 0x06u, 0x4Eu, 0x61u,
            0x71u, 0x2Cu, 0xB6u, 0xD9u, 0x06u, 0x6Eu, 0x68u, 0x8Cu, 0xCBu, 0x7Fu, 0x35u, 0x90u,
            0xA9u, 0x33u, 0x07u, 0x7Fu, 0x63u, 0x69u, 0x34u, 0x3Eu, 0x20u, 0xB8u, 0xE3u, 0xF1u,
            0x90u, 0x3Cu, 0x1Du, 0xA2u, 0xD2u, 0x55u, 0x1Fu, 0xA4u, 0x1Bu, 0xE9u, 0x0Du, 0x96u,
            0xCFu, 0x71u, 0x51u, 0xC8u, 0xDEu, 0x17u, 0xBDu, 0x7Cu, 0x1Fu, 0x88u, 0x2Au, 0xDEu,
            0xE9u, 0xB5u, 0x64u, 0xDCu, 0xA2u, 0xCCu, 0xC3u, 0x1Eu, 0x0Au, 0x82u, 0x6Eu, 0x11u,
            0x4Du, 0xDCu, 0xBEu, 0x05u, 0x18u, 0x71u, 0x7Eu, 0x6Cu, 0xCAu, 0x27u, 0x26u, 0x11u,
            0x1Du, 0x40u, 0xDDu, 0x3Au, 0xEFu, 0x32u, 0xCCu, 0xB6u, 0x95u, 0x1Fu, 0xE5u, 0x65u,
            0x41u, 0x7Eu, 0x61u, 0x86u, 0xA3u, 0x35u, 0x54u, 0x6Eu, 0xA3u, 0xCDu, 0x77u, 0x17u,
            0x85u, 0x02u, 0x03u, 0x01u, 0x00u, 0x01u
        };
            static uint8_t bad[sizeof(rsaPltQPriv) + 8u];
            static uint8_t keyAndSig[sizeof(rsaPltQPriv) + SSF_RSA_MAX_SIG_SIZE];
            static uint8_t tlv[8u + 132u];
            SSFBN_DEFINE(pB, SSF_BN_MAX_MOD_LIMBS);
            SSFBN_DEFINE(qInvB, SSF_BN_MAX_MOD_LIMBS);
            uint8_t sigA[SSF_RSA_MAX_SIG_SIZE];
            uint8_t sigB[SSF_RSA_MAX_SIG_SIZE];
            const uint8_t *val;
            size_t valLen;
            size_t sigALen;
            size_t sigBLen;
            size_t badLen;
            size_t off;
            uint32_t tlvLen;
            uint16_t it;

            SSF_ASSERT(SSFRSAPrivKeyIsValid(rsaPltQPriv, sizeof(rsaPltQPriv)) == true);

            /* m2 can exceed p here: every sign must still succeed, with the one right value */
            SSF_ASSERT(SSFRSASignPKCS1(rsaPltQPriv, sizeof(rsaPltQPriv), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sigA, sizeof(sigA), &sigALen) == true);
            SSF_ASSERT(SSFRSAVerifyPKCS1(rsaPltQPub, sizeof(rsaPltQPub), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sigA, sigALen) == true);
            for (it = 0u; it < 64u; it++)
            {
                SSF_ASSERT(SSFRSASignPKCS1(rsaPltQPriv, sizeof(rsaPltQPriv),
                           SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sigB, sizeof(sigB),
                           &sigBLen) == true);
                SSF_ASSERT((sigBLen == sigALen) && (memcmp(sigA, sigB, sigALen) == 0));
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                SSF_ASSERT(SSFRSASignPSS(rsaPltQPriv, sizeof(rsaPltQPriv), SSF_RSA_HASH_SHA256,
                           hashVal, sizeof(hashVal), sigB, sizeof(sigB), &sigBLen) == true);
                SSF_ASSERT(SSFRSAVerifyPSS(rsaPltQPub, sizeof(rsaPltQPub), SSF_RSA_HASH_SHA256,
                           hashVal, sizeof(hashVal), sizeof(hashVal), sigB, sigBLen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            }

            /* qInv + p is the same residue mod p and still fits a prime's width: the key */
            /* signs to the same value (with q > p as well this used to assert), but the   */
            /* validator refuses it, since PKCS#1 has qInv below p                         */
            _SSFRSAUTGetInt(rsaPltQPriv, sizeof(rsaPltQPriv), 4u, &val, &valLen);
            SSF_ASSERT(SSFBNFromBytes(&pB, val, valLen, 32u));
            _SSFRSAUTGetInt(rsaPltQPriv, sizeof(rsaPltQPriv), 8u, &val, &valLen);
            SSF_ASSERT(SSFBNFromBytes(&qInvB, val, valLen, 32u));
            SSF_ASSERT(SSFBNAdd(&qInvB, &qInvB, &pB) == 0u);
            tlvLen = 0u;
            _SSFRSAUTPutBnInt(tlv, sizeof(tlv), &tlvLen, &qInvB);
            badLen = _SSFRSAUTReplaceInt(rsaPltQPriv, sizeof(rsaPltQPriv), 8u, tlv, tlvLen, bad,
                                         sizeof(bad));
            SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, badLen) == false);
            for (it = 0u; it < 16u; it++)
            {
                SSF_ASSERT(SSFRSASignPKCS1(bad, badLen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sigB, sizeof(sigB), &sigBLen) == true);
                SSF_ASSERT((sigBLen == sigALen) && (memcmp(sigA, sigB, sigALen) == 0));
            }

            /* R4-02: d + k * lcm(p - 1, q - 1) passes every congruence but is not below n */
            /* (RFC 8017 3.2)                                                              */
            {
                static const uint8_t dBig[256] = {
                0xCEu, 0x70u, 0xA2u, 0xC6u, 0xA8u, 0xFFu, 0xFEu, 0xEFu, 0x9Eu, 0xC2u, 0x8Eu, 0x4Bu,
                0xC7u, 0xB8u, 0x50u, 0xE6u, 0xE9u, 0x5Au, 0xB9u, 0x9Au, 0x65u, 0x7Fu, 0x74u, 0x25u,
                0x73u, 0x29u, 0x5Bu, 0x82u, 0xA0u, 0x0Bu, 0x7Au, 0xA3u, 0xFCu, 0xDCu, 0xC2u, 0xDCu,
                0x81u, 0x50u, 0xC0u, 0x90u, 0xAFu, 0x4Au, 0x3Fu, 0xC2u, 0x73u, 0xDCu, 0xA1u, 0xE7u,
                0xCCu, 0x89u, 0xD3u, 0xDEu, 0xCCu, 0x89u, 0x6Cu, 0x1Bu, 0x0Du, 0xADu, 0xC5u, 0x2Au,
                0x8Du, 0x0Fu, 0x65u, 0xBCu, 0xCEu, 0xC9u, 0x11u, 0x9Fu, 0x5Cu, 0x9Au, 0xDAu, 0xB1u,
                0x59u, 0x90u, 0x07u, 0xF1u, 0x3Bu, 0xC5u, 0xB7u, 0x94u, 0x48u, 0x1Bu, 0x60u, 0x06u,
                0x71u, 0x91u, 0x70u, 0x27u, 0xF0u, 0xACu, 0xC1u, 0x87u, 0xD2u, 0xB1u, 0xF4u, 0x05u,
                0x57u, 0x68u, 0x58u, 0xBAu, 0xC7u, 0x6Du, 0xFAu, 0x5Cu, 0x6Eu, 0x66u, 0xCAu, 0x09u,
                0x7Fu, 0x20u, 0x75u, 0x1Eu, 0x04u, 0xBFu, 0xB6u, 0xA4u, 0x6Du, 0xFBu, 0xE3u, 0x8Au,
                0x77u, 0xC5u, 0x03u, 0x79u, 0xB3u, 0x3Cu, 0xADu, 0x5Au, 0x94u, 0x04u, 0xAEu, 0xCAu,
                0x00u, 0x83u, 0x50u, 0x9Cu, 0x78u, 0x2Cu, 0x42u, 0xD1u, 0xEAu, 0x67u, 0xBBu, 0xA8u,
                0x7Du, 0x64u, 0xBEu, 0x09u, 0x6Du, 0x51u, 0xBCu, 0xF4u, 0x27u, 0x07u, 0xAEu, 0x27u,
                0x34u, 0x2Du, 0x6Bu, 0xDAu, 0x5Cu, 0xAEu, 0x14u, 0x90u, 0xF4u, 0x48u, 0x80u, 0x6Cu,
                0xABu, 0xF8u, 0x9Au, 0xEFu, 0x11u, 0xE8u, 0x3Fu, 0x30u, 0xE8u, 0xC4u, 0xD1u, 0xBCu,
                0xC4u, 0x18u, 0x92u, 0x5Eu, 0xA7u, 0xAFu, 0x53u, 0xE1u, 0xDEu, 0x92u, 0x44u, 0xB0u,
                0x44u, 0x6Eu, 0x5Eu, 0x40u, 0x83u, 0x6Du, 0x25u, 0x4Au, 0xA2u, 0xA7u, 0xF3u, 0xAAu,
                0x61u, 0x94u, 0xDCu, 0x0Fu, 0x6Fu, 0x04u, 0x35u, 0x70u, 0x1Au, 0x95u, 0x50u, 0xA8u,
                0xFCu, 0xD1u, 0xBEu, 0x56u, 0x3Fu, 0x49u, 0xD3u, 0x8Cu, 0xECu, 0x3Du, 0xB6u, 0xB8u,
                0xB0u, 0x21u, 0x87u, 0x9Au, 0xF0u, 0x47u, 0xCBu, 0x59u, 0xE5u, 0x73u, 0xC5u, 0x6Cu,
                0x04u, 0xCEu, 0x73u, 0x79u, 0x4Cu, 0x7Cu, 0xD2u, 0xFFu, 0x63u, 0xE1u, 0x36u, 0xC9u,
                0xAFu, 0xEDu, 0xFCu, 0x07u
                };

                memcpy(bad, rsaPltQPriv, sizeof(rsaPltQPriv));
                SSF_ASSERT((bad[273] == 0x02u) && (bad[276] == 0x01u) && (bad[277] == 0x00u));
                memcpy(&bad[278], dBig, sizeof(dBig));
                SSF_ASSERT(SSFRSAPrivKeyIsValid(bad, sizeof(rsaPltQPriv)) == false);
            }

            /* A sig buffer over qInv (the DER's last field) traps (RSA-13) */
            _SSFRSAUTGetInt(rsaPltQPriv, sizeof(rsaPltQPriv), 8u, &val, &valLen);
            off = (size_t)(val - rsaPltQPriv) - 2u;
            memset(keyAndSig, 0xA5, sizeof(keyAndSig));
            memcpy(keyAndSig, rsaPltQPriv, sizeof(rsaPltQPriv));
            SSF_ASSERT_TEST(SSFRSASignPKCS1(keyAndSig, sizeof(rsaPltQPriv), SSF_RSA_HASH_SHA256,
                            hashVal, sizeof(hashVal), &keyAndSig[off], sizeof(keyAndSig) - off,
                            &sigBLen));
        }

        /* ---- T6: verify rejects correctly signed wrong encodings (raw private op on EM) ---- */
        {
            static uint8_t em[sizeof(foreignSig)];
            static uint8_t em2[sizeof(foreignSig)];
            static uint8_t sigR[sizeof(foreignSig)];
            uint8_t hash48[48];
            uint8_t hash64[64];
            uint8_t sigH[SSF_RSA_MAX_SIG_SIZE];
            const size_t kb = sizeof(foreignSig);
            const size_t ps = (sizeof(foreignSig) - 3u) - (sizeof(_utDi256) + sizeof(hashVal));
            size_t sigHLen;
            size_t i;
            uint8_t c;

            memset(hash48, 0x48, sizeof(hash48));
            memset(hash64, 0x64, sizeof(hash64));

            /* The helper's signature of the right EM is the key's known signature */
            _SSFRSAUTEmShape(em, kb, 0u, 0x01u, ps, true, _utDi256, sizeof(_utDi256), hashVal,
                             sizeof(hashVal));
            SSF_ASSERT(_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em, kb, sigR));
            SSF_ASSERT(memcmp(sigR, foreignSig, kb) == 0);
            SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sigR, kb) == true);

            /* Every EM byte matters: flip bit 0, then bit 7, of each one in turn */
            for (c = 0u; c < 2u; c++)
            {
                for (i = 0; i < kb; i++)
                {
                    memcpy(em2, em, kb);
                    em2[i] ^= (uint8_t)((c == 0u) ? 0x01u : 0x80u);
                    SSF_ASSERT(_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em2, kb, sigR));
                    SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub),
                               SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sigR, kb) ==
                               false);
                }
            }

            /* Forgery shapes, each correctly signed, each refused */
            for (c = 0u; c < 8u; c++)
            {
                switch (c)
                {
                case 0u:
                    /* 8 bytes of PS, then garbage after the hash */
                    _SSFRSAUTEmShape(em2, kb, 0u, 0x01u, 8u, true, _utDi256, sizeof(_utDi256),
                                     hashVal, sizeof(hashVal));
                    break;
                case 1u:
                    /* PS one byte short, one trailing byte */
                    _SSFRSAUTEmShape(em2, kb, 0u, 0x01u, ps - 1u, true, _utDi256,
                                     sizeof(_utDi256), hashVal, sizeof(hashVal));
                    break;
                case 2u:
                    /* Leading zeros and only 7 bytes of PS */
                    _SSFRSAUTEmShape(em2, kb, ps - 7u, 0x01u, 7u, true, _utDi256,
                                     sizeof(_utDi256), hashVal, sizeof(hashVal));
                    break;
                case 3u:
                    /* No 0x00 separator after PS */
                    _SSFRSAUTEmShape(em2, kb, 0u, 0x01u, ps + 1u, false, _utDi256,
                                     sizeof(_utDi256), hashVal, sizeof(hashVal));
                    break;
                case 4u:
                    /* DigestInfo without the NULL parameters */
                    _SSFRSAUTEmShape(em2, kb, 0u, 0x01u, ps + 2u, true, _utDi256NoNull,
                                     sizeof(_utDi256NoNull), hashVal, sizeof(hashVal));
                    break;
                case 5u:
                    /* SHA-384 DigestInfo around a 32-byte hash */
                    _SSFRSAUTEmShape(em2, kb, 0u, 0x01u, ps, true, _utDi384, sizeof(_utDi384),
                                     hashVal, sizeof(hashVal));
                    break;
                case 6u:
                    /* Block type 2 */
                    _SSFRSAUTEmShape(em2, kb, 0u, 0x02u, ps, true, _utDi256, sizeof(_utDi256),
                                     hashVal, sizeof(hashVal));
                    break;
                default:
                    /* Block type 0 */
                    _SSFRSAUTEmShape(em2, kb, 0u, 0x00u, ps, true, _utDi256, sizeof(_utDi256),
                                     hashVal, sizeof(hashVal));
                    break;
                }
                SSF_ASSERT(_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em2, kb, sigR));
                SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                           hashVal, sizeof(hashVal), sigR, kb) == false);
            }

            /* A signature made for one hash algorithm does not verify under another */
            SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA384,
                       hash48, sizeof(hash48), foreignSig, kb) == false);
            SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA512,
                       hash64, sizeof(hash64), foreignSig, kb) == false);
            SSF_ASSERT(SSFRSASignPKCS1(foreignPriv, sizeof(foreignPriv), SSF_RSA_HASH_SHA384,
                       hash48, sizeof(hash48), sigH, sizeof(sigH), &sigHLen) == true);
            SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA384,
                       hash48, sizeof(hash48), sigH, sigHLen) == true);
            SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                       hash48, 32u, sigH, sigHLen) == false);
            SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA512,
                       hash64, sizeof(hash64), sigH, sigHLen) == false);
            _SSFRSAUTEmShape(em2, kb, 0u, 0x01u, (kb - 3u) - (sizeof(_utDi384) + sizeof(hash48)),
                             true, _utDi384, sizeof(_utDi384), hash48, sizeof(hash48));
            SSF_ASSERT(_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em2, kb, sigR));
            SSF_ASSERT(memcmp(sigR, sigH, kb) == 0);
            SSF_ASSERT(SSFRSASignPKCS1(foreignPriv, sizeof(foreignPriv), SSF_RSA_HASH_SHA512,
                       hash64, sizeof(hash64), sigH, sizeof(sigH), &sigHLen) == true);
            _SSFRSAUTEmShape(em2, kb, 0u, 0x01u, (kb - 3u) - (sizeof(_utDi512) + sizeof(hash64)),
                             true, _utDi512, sizeof(_utDi512), hash64, sizeof(hash64));
            SSF_ASSERT(_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em2, kb, sigR));
            SSF_ASSERT(memcmp(sigR, sigH, kb) == 0);
            SSF_ASSERT(SSFRSAVerifyPKCS1(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA512,
                       hash64, sizeof(hash64), sigH, sigHLen) == true);

            /* The module's EM builder against the reference shape: each hash, several lengths */
            {
                static const size_t lens[] = { 256u, 257u, 384u, 512u };
                static uint8_t emA[SSF_RSA_MAX_KEY_BYTES + 1u];
                static uint8_t emB[SSF_RSA_MAX_KEY_BYTES + 1u];
                size_t k;

                for (k = 0; k < (sizeof(lens) / sizeof(lens[0])); k++)
                {
                    /* Is this length within the configured maximum? */
                    if (lens[k] > (size_t)SSF_RSA_MAX_KEY_BYTES) continue;
                    memset(emA, 0xA5, sizeof(emA));
                    SSF_ASSERT(_SSFRSAEmsaPkcs1EncodeTest(SSF_RSA_HASH_SHA256, hashVal,
                               sizeof(hashVal), emA, lens[k]) == true);
                    _SSFRSAUTEmShape(emB, lens[k], 0u, 0x01u,
                                     (lens[k] - 3u) - (sizeof(_utDi256) + sizeof(hashVal)), true,
                                     _utDi256, sizeof(_utDi256), hashVal, sizeof(hashVal));
                    SSF_ASSERT(memcmp(emA, emB, lens[k]) == 0);
                    SSF_ASSERT(emA[lens[k]] == 0xA5u);
                    SSF_ASSERT(_SSFRSAEmsaPkcs1EncodeTest(SSF_RSA_HASH_SHA384, hash48,
                               sizeof(hash48), emA, lens[k]) == true);
                    _SSFRSAUTEmShape(emB, lens[k], 0u, 0x01u,
                                     (lens[k] - 3u) - (sizeof(_utDi384) + sizeof(hash48)), true,
                                     _utDi384, sizeof(_utDi384), hash48, sizeof(hash48));
                    SSF_ASSERT(memcmp(emA, emB, lens[k]) == 0);
                    SSF_ASSERT(_SSFRSAEmsaPkcs1EncodeTest(SSF_RSA_HASH_SHA512, hash64,
                               sizeof(hash64), emA, lens[k]) == true);
                    _SSFRSAUTEmShape(emB, lens[k], 0u, 0x01u,
                                     (lens[k] - 3u) - (sizeof(_utDi512) + sizeof(hash64)), true,
                                     _utDi512, sizeof(_utDi512), hash64, sizeof(hash64));
                    SSF_ASSERT(memcmp(emA, emB, lens[k]) == 0);
                }

                /* PS needs 8 bytes: one byte less room is refused, exactly enough is taken */
                memset(emA, 0xA5, sizeof(emA));
                SSF_ASSERT(_SSFRSAEmsaPkcs1EncodeTest(SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), emA, sizeof(_utDi256) + sizeof(hashVal) + 10u) ==
                           false);
                SSF_ASSERT(emA[0] == 0xA5u);
                SSF_ASSERT(_SSFRSAEmsaPkcs1EncodeTest(SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), emA, sizeof(_utDi256) + sizeof(hashVal) + 11u) ==
                           true);

                /* hashVal inside the output buffer */
                memcpy(emA, hashVal, sizeof(hashVal));
                SSF_ASSERT(_SSFRSAEmsaPkcs1EncodeTest(SSF_RSA_HASH_SHA256, emA, sizeof(hashVal),
                           emA, kb) == true);
                SSF_ASSERT(memcmp(emA, em, kb) == 0);
            }

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            /* PSS: recover EM from a good signature, then every EM byte matters there too */
            /* The salt is random: sign until EM's first byte leaves EM below n (first byte */
            /* 0xDD) even with its top bit set, which the last check here needs              */
            for (c = 0u; c < 200u; c++)
            {
                SSF_ASSERT(SSFRSASignPSS(foreignPriv, sizeof(foreignPriv), SSF_RSA_HASH_SHA256,
                           hashVal, sizeof(hashVal), sigH, sizeof(sigH), &sigHLen) == true);
                SSF_ASSERT(sigHLen == kb);
                _SSFRSAUTRawPublic(foreignPriv, sizeof(foreignPriv), sigH, kb, em);
                if (em[0] < 0x5Du) break;
            }
            SSF_ASSERT(c < 200u);
            SSF_ASSERT(_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em, kb, sigR));
            SSF_ASSERT(memcmp(sigR, sigH, kb) == 0);
            SSF_ASSERT(SSFRSAVerifyPSS(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sizeof(hashVal), sigR, kb) == true);
            for (i = 0; i < kb; i++)
            {
                memcpy(em2, em, kb);
                em2[i] ^= (uint8_t)(((i & 1u) == 0u) ? 0x01u : 0x80u);
                /* Is the changed EM still below n (it always is past the first byte)? */
                if (_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em2, kb, sigR))
                {
                    /* Yes, it is a signature of a wrong encoding */
                    SSF_ASSERT(SSFRSAVerifyPSS(foreignPub, sizeof(foreignPub),
                               SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sizeof(hashVal),
                               sigR, kb) == false);
                }
            }
            /* The top bit of EM must be clear (emBits = 2047) */
            memcpy(em2, em, kb);
            em2[0] ^= 0x80u;
            SSF_ASSERT(_SSFRSAUTRawSign(foreignPriv, sizeof(foreignPriv), em2, kb, sigR));
            SSF_ASSERT(SSFRSAVerifyPSS(foreignPub, sizeof(foreignPub), SSF_RSA_HASH_SHA256,
                       hashVal, sizeof(hashVal), sizeof(hashVal), sigR, kb) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
        }

        /* ---- T7: the public exponent is held in 256 bits; a wider one is refused ---- */
        {
            static uint8_t privE[sizeof(foreignPriv) + 96u];
            static uint8_t pubE[sizeof(foreignPub) + 48u];
            static uint8_t em[sizeof(foreignSig)];
            static uint8_t sigR[sizeof(foreignSig)];
            SSFBN_DEFINE(eBig, 9u);
            uint8_t sigE[SSF_RSA_MAX_SIG_SIZE];
            const size_t kb = sizeof(foreignSig);
            size_t privELen;
            size_t pubELen;
            size_t sigELen;
            size_t i;

            _SSFRSAUTEmShape(em, kb, 0u, 0x01u,
                             (kb - 3u) - (sizeof(_utDi256) + sizeof(hashVal)), true, _utDi256,
                             sizeof(_utDi256), hashVal, sizeof(hashVal));

            /* A 256-bit exponent (the P-256 prime) is the widest accepted, everywhere */
            SSFBNCopy(&eBig, &SSFBNNistP256);
            SSF_ASSERT(_SSFRSAUTRekey(foreignPriv, sizeof(foreignPriv), &eBig, privE,
                                      sizeof(privE), &privELen, pubE, sizeof(pubE), &pubELen));
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubE, pubELen) == true);
            SSF_ASSERT(SSFRSAPrivKeyIsValid(privE, privELen) == true);
            /* RSA-04: the same exponent on the largest enabled key still fits the constant */
            SSF_ASSERT((pubELen + (SSF_RSA_MAX_KEY_BYTES - kb)) <= SSF_RSA_MAX_PUB_KEY_DER_SIZE);
            SSF_ASSERT(_SSFRSAUTRawSign(privE, privELen, em, kb, sigR));
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubE, pubELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigR, kb) == true);
            SSF_ASSERT(SSFRSASignPKCS1(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == true);
            SSF_ASSERT((sigELen == kb) && (memcmp(sigE, sigR, kb) == 0));
            sigE[7] ^= 0x04u;
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubE, pubELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigE, sigELen) == false);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == true);
            SSF_ASSERT(SSFRSAVerifyPSS(pubE, pubELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sizeof(hashVal), sigE, sigELen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

            /* A 257-bit exponent (2^256 + 1) is refused everywhere, even with a signature */
            /* that is correct for it                                                      */
            SSFBNSetZero(&eBig, 9u);
            eBig.limbs[0] = 1u;
            eBig.limbs[8] = 1u;
            SSF_ASSERT(_SSFRSAUTRekey(foreignPriv, sizeof(foreignPriv), &eBig, privE,
                                      sizeof(privE), &privELen, pubE, sizeof(pubE), &pubELen));
            SSF_ASSERT(_SSFRSAUTRawSign(privE, privELen, em, kb, sigR));
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubE, pubELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigR, kb) == false);
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubE, pubELen) == false);
            SSF_ASSERT(SSFRSAPrivKeyIsValid(privE, privELen) == false);
            memset(sigE, 0xA5, sizeof(sigE));
            sigELen = 0x5A5Au;
            SSF_ASSERT(SSFRSASignPKCS1(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == false);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == false);
            SSF_ASSERT(SSFRSAVerifyPSS(pubE, pubELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sizeof(hashVal), sigR, kb) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            SSF_ASSERT(sigELen == 0x5A5Au);
            for (i = 0; i < sizeof(sigE); i++) SSF_ASSERT(sigE[i] == 0xA5u);

            /* RSA-02: e = 1 (d = 1) would "sign" by returning EM; sign refuses it, as verify */
            SSFBNSetZero(&eBig, 9u);
            eBig.limbs[0] = 1u;
            SSF_ASSERT(_SSFRSAUTRekey(foreignPriv, sizeof(foreignPriv), &eBig, privE,
                                      sizeof(privE), &privELen, pubE, sizeof(pubE), &pubELen));
            SSF_ASSERT(SSFRSASignPKCS1(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == false);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                       sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

            /* RSA-02: an even e (65536 spliced over 65537) is refused by sign too */
            {
                static const uint8_t eEven[] = { 0x02u, 0x03u, 0x01u, 0x00u, 0x00u };

                privELen = _SSFRSAUTReplaceInt(foreignPriv, sizeof(foreignPriv), 2u, eEven,
                                               sizeof(eEven), privE, sizeof(privE));
                SSF_ASSERT(privELen > 0u);
                SSF_ASSERT(SSFRSASignPKCS1(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == false);
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                SSF_ASSERT(SSFRSASignPSS(privE, privELen, SSF_RSA_HASH_SHA256, hashVal,
                           sizeof(hashVal), sigE, sizeof(sigE), &sigELen) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */
            }
        }

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        /* ---- PSS saltLength is caller-specified: OpenSSL vector signed with saltLength 20 ---- */
        {
            SSF_ASSERT(SSFRSAVerifyPSS(_pssSalt20Pub, sizeof(_pssSalt20Pub), SSF_RSA_HASH_SHA256,
                                       _pssSalt20Hash, sizeof(_pssSalt20Hash), 20u,
                                       _pssSalt20Sig, sizeof(_pssSalt20Sig)) == true);
            /* The hash-length salt SSF itself emits is not this signature's salt */
            SSF_ASSERT(SSFRSAVerifyPSS(_pssSalt20Pub, sizeof(_pssSalt20Pub), SSF_RSA_HASH_SHA256,
                                       _pssSalt20Hash, sizeof(_pssSalt20Hash), 32u,
                                       _pssSalt20Sig, sizeof(_pssSalt20Sig)) == false);
            SSF_ASSERT(SSFRSAVerifyPSS(_pssSalt20Pub, sizeof(_pssSalt20Pub), SSF_RSA_HASH_SHA256,
                                       _pssSalt20Hash, sizeof(_pssSalt20Hash), 19u,
                                       _pssSalt20Sig, sizeof(_pssSalt20Sig)) == false);
            SSF_ASSERT(SSFRSAVerifyPSS(_pssSalt20Pub, sizeof(_pssSalt20Pub), SSF_RSA_HASH_SHA256,
                                       _pssSalt20Hash, sizeof(_pssSalt20Hash), 0u,
                                       _pssSalt20Sig, sizeof(_pssSalt20Sig)) == false);
        }
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */

#if SSF_RSA_OSSL_VERIFY == 1
        /* OpenSSL cross-check (PKCS#1 v1.5 byte match, PSS both ways, all hash sizes). */
        _SSFRSAVerifyAgainstOpenSSL(foreignPriv, sizeof(foreignPriv),
                                    foreignPub,  sizeof(foreignPub));
#endif

        /* ---- AUDIT RSA-7: key decoders reject bytes after e / qInv and after the SEQUENCE ---- */
        {
            static uint8_t pubX[sizeof(foreignPub) + 3u];
            static uint8_t privX[sizeof(foreignPriv) + 3u];
            uint16_t seqLen;

            /* Trailing byte after the public-key SEQUENCE. */
            memcpy(pubX, foreignPub, sizeof(foreignPub));
            pubX[sizeof(foreignPub)] = 0x00u;
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubX, sizeof(foreignPub) + 1u) == false);
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubX, sizeof(foreignPub) + 1u, SSF_RSA_HASH_SHA256,
                                         hashVal, sizeof(hashVal), foreignSig,
                                         sizeof(foreignSig)) == false);

            /* Extra INTEGER inside the public-key SEQUENCE after e. */
            seqLen = (uint16_t)(((uint16_t)foreignPub[2] << 8) | foreignPub[3]);
            seqLen = (uint16_t)(seqLen + 3u);
            pubX[2] = (uint8_t)(seqLen >> 8);
            pubX[3] = (uint8_t)(seqLen & 0xFFu);
            pubX[sizeof(foreignPub)] = 0x02u;
            pubX[sizeof(foreignPub) + 1u] = 0x01u;
            pubX[sizeof(foreignPub) + 2u] = 0x00u;
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubX, sizeof(pubX)) == false);
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubX, sizeof(pubX), SSF_RSA_HASH_SHA256, hashVal,
                                         sizeof(hashVal), foreignSig,
                                         sizeof(foreignSig)) == false);

            /* Trailing byte after the private-key SEQUENCE. */
            memcpy(privX, foreignPriv, sizeof(foreignPriv));
            privX[sizeof(foreignPriv)] = 0x00u;
            SSF_ASSERT(SSFRSAPrivKeyIsValid(privX, sizeof(foreignPriv) + 1u) == false);
            SSF_ASSERT(SSFRSASignPKCS1(privX, sizeof(foreignPriv) + 1u, SSF_RSA_HASH_SHA256,
                                       hashVal, sizeof(hashVal), sig, sizeof(sig),
                                       &sigLen) == false);

            /* Extra INTEGER inside the private-key SEQUENCE after qInv. */
            seqLen = (uint16_t)(((uint16_t)foreignPriv[2] << 8) | foreignPriv[3]);
            seqLen = (uint16_t)(seqLen + 3u);
            privX[2] = (uint8_t)(seqLen >> 8);
            privX[3] = (uint8_t)(seqLen & 0xFFu);
            privX[sizeof(foreignPriv)] = 0x02u;
            privX[sizeof(foreignPriv) + 1u] = 0x01u;
            privX[sizeof(foreignPriv) + 2u] = 0x00u;
            SSF_ASSERT(SSFRSAPrivKeyIsValid(privX, sizeof(privX)) == false);
            SSF_ASSERT(SSFRSASignPKCS1(privX, sizeof(privX), SSF_RSA_HASH_SHA256, hashVal,
                                       sizeof(hashVal), sig, sizeof(sig), &sigLen) == false);
        }

        /* ---- AUDIT ASN1-3: negative or padded modulus is refused, not read as magnitude ---- */
        {
            static uint8_t pubNeg[sizeof(foreignPub) - 1u];
            static uint8_t pubPad[sizeof(foreignPub) + 1u];
            const uint32_t eAt = 9u + 256u;

            SSF_ASSERT((foreignPub[4] == 0x02u) && (foreignPub[5] == 0x82u));
            SSF_ASSERT((foreignPub[6] == 0x01u) && (foreignPub[7] == 0x01u));
            SSF_ASSERT((foreignPub[8] == 0x00u) && ((foreignPub[9] & 0x80u) != 0u));

            /* foreignPub is 30 82 01 0A 02 82 01 01 00 <n> <e>; drop the 0x00 sign byte */
            memcpy(pubNeg, foreignPub, 8u);
            pubNeg[3] = (uint8_t)(foreignPub[3] - 1u);
            pubNeg[7] = 0x00u;
            memcpy(&pubNeg[8], &foreignPub[9], sizeof(foreignPub) - 9u);
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubNeg, sizeof(pubNeg)) == false);

            /* Add a second 0x00 before n (padded INTEGER) */
            memcpy(pubPad, foreignPub, 9u);
            pubPad[3] = (uint8_t)(foreignPub[3] + 1u);
            pubPad[7] = 0x02u;
            pubPad[9] = 0x00u;
            memcpy(&pubPad[10], &foreignPub[9], sizeof(foreignPub) - 9u);
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubPad, sizeof(pubPad)) == false);
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubPad, sizeof(pubPad), SSF_RSA_HASH_SHA256, hashVal,
                                         sizeof(hashVal), foreignSig,
                                         sizeof(foreignSig)) == false);
            SSF_ASSERT(foreignPub[eAt] == 0x02u);
        }
    }
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 && SSF_RSA_CONFIG_ENABLE_2048 */

#if (SSF_RSA_CONFIG_ENABLE_KEYGEN == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1)
    /* ---- RSA-2048 key generation + PKCS#1 v1.5 sign + verify roundtrip ---- */
    {
        uint8_t privKeyDer[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
        size_t privKeyDerLen;
        uint8_t pubKeyDer[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        size_t pubKeyDerLen;

        /* Pre-fill the stack with a sentinel so secrets left in keygen's frame can be found. */
        _SSFRSAUTPolluteStack(0xCCu);

        /* Generate 2048-bit key pair */
        SSF_ASSERT(SSFRSAKeyGen(2048,
                   privKeyDer, sizeof(privKeyDer), &privKeyDerLen,
                   pubKeyDer, sizeof(pubKeyDer), &pubKeyDerLen) == true);
        SSF_ASSERT(_SSFRSAUTPIsAboveQ(privKeyDer, privKeyDerLen) == true);
        SSF_ASSERT(privKeyDerLen > 0u);
        SSF_ASSERT(pubKeyDerLen > 0u);

        /* Hygiene: top 16 bytes of p (= top of pm1), byte-reversed as in limbs, must be gone. */
        {
            const uint8_t *pTop = _SSFRSAUTLocatePMag(privKeyDer, privKeyDerLen);
            uint8_t needle[16];
            size_t i;
            SSF_ASSERT(pTop != NULL);
            for (i = 0u; i < sizeof(needle); i++) needle[i] = pTop[15u - i];
            SSF_ASSERT(_SSFRSAUTScanStack(needle, sizeof(needle)) == 0);
        }

        /* Validate the generated keys (FIPS post-conditions and CRT consistency). */
        SSF_ASSERT(SSFRSAPubKeyIsValid(pubKeyDer, pubKeyDerLen) == true);
        SSF_ASSERT(SSFRSAPrivKeyIsValid(privKeyDer, privKeyDerLen) == true);

        /* RSAPublicKey n must lead with a 0x00 sign byte (bit 2047 set; X.690 Sec. 8.3.2). */
        {
            /* Outer SEQUENCE: tag 0x30, long-form length (0x82, 2 length bytes). */
            SSF_ASSERT(pubKeyDer[0] == 0x30u);
            SSF_ASSERT(pubKeyDer[1] == 0x82u);
            /* INTEGER n at offset 4: tag 0x02, long-form length 0x82 0x01 0x01 (= 257). */
            SSF_ASSERT(pubKeyDer[4] == 0x02u);
            SSF_ASSERT(pubKeyDer[5] == 0x82u);
            SSF_ASSERT(pubKeyDer[6] == 0x01u);
            SSF_ASSERT(pubKeyDer[7] == 0x01u);
            /* The leading sign byte is 0x00; the next byte (start of magnitude) has bit 7 set. */
            SSF_ASSERT(pubKeyDer[8] == 0x00u);
            SSF_ASSERT((pubKeyDer[9] & 0x80u) != 0u);
            /* The private key carries the same n: version (3 bytes) then INTEGER n, whose  */
            /* 256-byte magnitude starts at offset 12                                      */
            SSF_ASSERT(privKeyDer[7] == 0x02u);
            SSF_ASSERT(privKeyDer[11] == 0x00u);
            SSF_ASSERT(memcmp(&privKeyDer[12], &pubKeyDer[9], 256u) == 0);
        }

#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        /* PKCS#1 v1.5 sign + verify */
        {
            uint8_t hashVal[32];
            uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
            size_t sigLen;

            SSFSHA256((const uint8_t *)"test message", 12, hashVal, sizeof(hashVal));

            SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privKeyDerLen,
                       SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                       sig, sizeof(sig), &sigLen) == true);
            SSF_ASSERT(sigLen == 256u);

            /* Verify */
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen,
                       SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                       sig, sigLen) == true);

            /* Wrong hash fails */
            hashVal[0] ^= 0x01u;
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen,
                       SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                       sig, sigLen) == false);
            hashVal[0] ^= 0x01u;

            /* Corrupted signature fails */
            sig[0] ^= 0x01u;
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen,
                       SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                       sig, sigLen) == false);
            sig[0] ^= 0x01u;

            /* Deterministic: same input = same signature (PKCS#1 v1.5 is deterministic) */
            {
                uint8_t sig2[SSF_RSA_MAX_SIG_SIZE];
                size_t sig2Len;
                SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privKeyDerLen,
                           SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                           sig2, sizeof(sig2), &sig2Len) == true);
                SSF_ASSERT(sigLen == sig2Len);
                SSF_ASSERT(memcmp(sig, sig2, sigLen) == 0);
            }
        }
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        /* RSA-PSS sign + verify */
        {
            uint8_t hashVal[32];
            uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
            size_t sigLen;

            SSFSHA256((const uint8_t *)"pss test", 8, hashVal, sizeof(hashVal));

            SSF_ASSERT(SSFRSASignPSS(privKeyDer, privKeyDerLen,
                       SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                       sig, sizeof(sig), &sigLen) == true);
            SSF_ASSERT(sigLen == 256u);

            /* Verify */
            SSF_ASSERT(SSFRSAVerifyPSS(pubKeyDer, pubKeyDerLen,
                       SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sizeof(hashVal),
                       sig, sigLen) == true);

            /* Wrong hash fails */
            hashVal[0] ^= 0x01u;
            SSF_ASSERT(SSFRSAVerifyPSS(pubKeyDer, pubKeyDerLen,
                       SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sizeof(hashVal),
                       sig, sigLen) == false);
            hashVal[0] ^= 0x01u;

            /* PSS is randomized: two signatures of the same hash should differ */
            {
                uint8_t sig2[SSF_RSA_MAX_SIG_SIZE];
                size_t sig2Len;
                SSF_ASSERT(SSFRSASignPSS(privKeyDer, privKeyDerLen,
                           SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal),
                           sig2, sizeof(sig2), &sig2Len) == true);
                /* Both should verify */
                SSF_ASSERT(SSFRSAVerifyPSS(pubKeyDer, pubKeyDerLen,
                           SSF_RSA_HASH_SHA256, hashVal, sizeof(hashVal), sizeof(hashVal),
                           sig2, sig2Len) == true);
                /* But should be different (with overwhelming probability) */
                SSF_ASSERT(memcmp(sig, sig2, sigLen) != 0);
            }
        }
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN && SSF_RSA_CONFIG_ENABLE_2048 */

    /* ---- Design-by-Contract: precondition violations must trigger SSFPortAssert ---- */
    {
        /* Reusable valid SSFBN. Length 64 limbs (2048 bits) is a representative working width. */
        SSFBN_DEFINE(bn, SSF_BN_MAX_LIMBS);
        SSFBNSetUint32(&bn, 5u, 64u);

        /* SSFBN_t with NULL limbs: only the explicit ->limbs != NULL REQUIRE should trip. */
        SSFBN_t bnNullLimbs;
        bnNullLimbs.limbs = NULL;
        bnNullLimbs.len = 64u;
        bnNullLimbs.cap = 0u;

        static uint8_t dbcDerBuf[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
        static uint8_t dbcPubBuf[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        static uint8_t dbcSigBuf[SSF_RSA_MAX_SIG_SIZE];
        uint8_t dbcHashBuf[64];
        size_t dbcLenA;
        size_t dbcLenB;
        memset(dbcHashBuf, 0, sizeof(dbcHashBuf));

        /* ---- SSFRSAFipsPrimeDistanceOK ---- */
        SSF_ASSERT_TEST(SSFRSAFipsPrimeDistanceOK(NULL, &bn, 1024u));
        SSF_ASSERT_TEST(SSFRSAFipsPrimeDistanceOK(&bn, NULL, 1024u));
        SSF_ASSERT_TEST(SSFRSAFipsPrimeDistanceOK(&bnNullLimbs, &bn, 1024u));
        SSF_ASSERT_TEST(SSFRSAFipsPrimeDistanceOK(&bn, &bnNullLimbs, 1024u));
        SSF_ASSERT_TEST(SSFRSAFipsPrimeDistanceOK(&bn, &bn, 100u));
        SSF_ASSERT_TEST(SSFRSAFipsPrimeDistanceOK(&bn, &bn, 0u));

        /* ---- SSFRSAFipsDLowerBoundOK ---- */
        SSF_ASSERT_TEST(SSFRSAFipsDLowerBoundOK(NULL, 1024u));
        SSF_ASSERT_TEST(SSFRSAFipsDLowerBoundOK(&bnNullLimbs, 1024u));
        SSF_ASSERT_TEST(SSFRSAFipsDLowerBoundOK(&bn, 0u));

        /* ---- SSFRSAFipsECoprimeOK ---- */
        SSF_ASSERT_TEST(SSFRSAFipsECoprimeOK(NULL, &bn, &bn));
        SSF_ASSERT_TEST(SSFRSAFipsECoprimeOK(&bn, NULL, &bn));
        SSF_ASSERT_TEST(SSFRSAFipsECoprimeOK(&bn, &bn, NULL));
        SSF_ASSERT_TEST(SSFRSAFipsECoprimeOK(&bnNullLimbs, &bn, &bn));
        SSF_ASSERT_TEST(SSFRSAFipsECoprimeOK(&bn, &bnNullLimbs, &bn));
        SSF_ASSERT_TEST(SSFRSAFipsECoprimeOK(&bn, &bn, &bnNullLimbs));

        /* ---- SSFRSAPubKeyIsValid ---- */
        SSF_ASSERT_TEST(SSFRSAPubKeyIsValid(NULL, 16u));
        /* An empty key is DER like any other: false, not a contract failure */
        SSF_ASSERT(SSFRSAPubKeyIsValid(dbcPubBuf, 0u) == false);

        /* ---- SSFRSAPrivKeyIsValid ---- */
        SSF_ASSERT_TEST(SSFRSAPrivKeyIsValid(NULL, 16u));
        SSF_ASSERT(SSFRSAPrivKeyIsValid(dbcDerBuf, 0u) == false);

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
        /* Use the smallest enabled size so the bits check does not mask the tested REQUIRE. */
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
#define _SSFRSA_UT_DBC_BITS 2048u
#elif SSF_RSA_CONFIG_ENABLE_3072 == 1
#define _SSFRSA_UT_DBC_BITS 3072u
#else
#define _SSFRSA_UT_DBC_BITS 4096u
#endif
        /* ---- SSFRSAKeyGen ---- */
        SSF_ASSERT_TEST(SSFRSAKeyGen(_SSFRSA_UT_DBC_BITS, NULL, sizeof(dbcDerBuf), &dbcLenA,
                                     dbcPubBuf, sizeof(dbcPubBuf), &dbcLenB));
        SSF_ASSERT_TEST(SSFRSAKeyGen(_SSFRSA_UT_DBC_BITS, dbcDerBuf, sizeof(dbcDerBuf), NULL,
                                     dbcPubBuf, sizeof(dbcPubBuf), &dbcLenB));
        SSF_ASSERT_TEST(SSFRSAKeyGen(_SSFRSA_UT_DBC_BITS, dbcDerBuf, sizeof(dbcDerBuf), &dbcLenA,
                                     NULL, sizeof(dbcPubBuf), &dbcLenB));
        SSF_ASSERT_TEST(SSFRSAKeyGen(_SSFRSA_UT_DBC_BITS, dbcDerBuf, sizeof(dbcDerBuf), &dbcLenA,
                                     dbcPubBuf, sizeof(dbcPubBuf), NULL));
        SSF_ASSERT_TEST(SSFRSAKeyGen(1024u, dbcDerBuf, sizeof(dbcDerBuf), &dbcLenA,
                                     dbcPubBuf, sizeof(dbcPubBuf), &dbcLenB));
        SSF_ASSERT_TEST(SSFRSAKeyGen(5120u, dbcDerBuf, sizeof(dbcDerBuf), &dbcLenA,
                                     dbcPubBuf, sizeof(dbcPubBuf), &dbcLenB));
        /* Output-buffer size is documented as >= SSF_RSA_MAX_*_DER_SIZE; must be a precondition. */
        SSF_ASSERT_TEST(SSFRSAKeyGen(_SSFRSA_UT_DBC_BITS, dbcDerBuf,
                                     SSF_RSA_MAX_PRIV_KEY_DER_SIZE - 1u,
                                     &dbcLenA, dbcPubBuf, sizeof(dbcPubBuf), &dbcLenB));
        SSF_ASSERT_TEST(SSFRSAKeyGen(_SSFRSA_UT_DBC_BITS, dbcDerBuf, sizeof(dbcDerBuf), &dbcLenA,
                                     dbcPubBuf, SSF_RSA_MAX_PUB_KEY_DER_SIZE - 1u, &dbcLenB));
#undef _SSFRSA_UT_DBC_BITS
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        /* ---- SSFRSASignPKCS1 ---- */
        SSF_ASSERT_TEST(SSFRSASignPKCS1(NULL, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                        dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPKCS1(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, NULL, 32u,
                                        dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPKCS1(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                        NULL, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPKCS1(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                        dbcSigBuf, sizeof(dbcSigBuf), NULL));
        memset(dbcSigBuf, 0x5a, sizeof(dbcSigBuf));
        dbcLenA = 0x5a5au;
        SSF_ASSERT(SSFRSASignPKCS1(dbcDerBuf, 0u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u, dbcSigBuf,
                                   sizeof(dbcSigBuf), &dbcLenA) == false);
        SSF_ASSERT((dbcLenA == 0x5a5au) && (dbcSigBuf[0] == 0x5au) &&
                   (dbcSigBuf[sizeof(dbcSigBuf) - 1u] == 0x5au));
        SSF_ASSERT_TEST(SSFRSASignPKCS1(dbcDerBuf, 16u, SSF_RSA_HASH_MIN, dbcHashBuf, 32u,
                                        dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPKCS1(dbcDerBuf, 16u, SSF_RSA_HASH_MAX, dbcHashBuf, 32u,
                                        dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPKCS1(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 31u,
                                        dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        /* RSA-13: sigOut overlapping privKeyDer (either side) traps */
        SSF_ASSERT_TEST(SSFRSASignPKCS1(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                        &dbcDerBuf[15], 16u, &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPKCS1(&dbcDerBuf[15], 16u, SSF_RSA_HASH_SHA256, dbcHashBuf,
                                        32u, dbcDerBuf, 16u, &dbcLenA));

        /* ---- SSFRSAVerifyPKCS1 ---- */
        SSF_ASSERT_TEST(SSFRSAVerifyPKCS1(NULL, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                          dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPKCS1(dbcPubBuf, 16u, SSF_RSA_HASH_SHA256, NULL, 32u,
                                          dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPKCS1(dbcPubBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                          NULL, 256u));
        SSF_ASSERT(SSFRSAVerifyPKCS1(dbcPubBuf, 0u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                     dbcSigBuf, 256u) == false);
        SSF_ASSERT_TEST(SSFRSAVerifyPKCS1(dbcPubBuf, 16u, SSF_RSA_HASH_MIN, dbcHashBuf, 32u,
                                          dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPKCS1(dbcPubBuf, 16u, SSF_RSA_HASH_MAX, dbcHashBuf, 32u,
                                          dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPKCS1(dbcPubBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 31u,
                                          dbcSigBuf, 256u));
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        /* ---- SSFRSASignPSS ---- */
        SSF_ASSERT_TEST(SSFRSASignPSS(NULL, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                      dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPSS(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, NULL, 32u,
                                      dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPSS(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                      NULL, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPSS(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                      dbcSigBuf, sizeof(dbcSigBuf), NULL));
        memset(dbcSigBuf, 0x5a, sizeof(dbcSigBuf));
        dbcLenA = 0x5a5au;
        SSF_ASSERT(SSFRSASignPSS(dbcDerBuf, 0u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u, dbcSigBuf,
                                 sizeof(dbcSigBuf), &dbcLenA) == false);
        SSF_ASSERT((dbcLenA == 0x5a5au) && (dbcSigBuf[0] == 0x5au) &&
                   (dbcSigBuf[sizeof(dbcSigBuf) - 1u] == 0x5au));
        SSF_ASSERT_TEST(SSFRSASignPSS(dbcDerBuf, 16u, SSF_RSA_HASH_MIN, dbcHashBuf, 32u,
                                      dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPSS(dbcDerBuf, 16u, SSF_RSA_HASH_MAX, dbcHashBuf, 32u,
                                      dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPSS(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 31u,
                                      dbcSigBuf, sizeof(dbcSigBuf), &dbcLenA));
        /* RSA-13: sigOut overlapping privKeyDer (either side) traps */
        SSF_ASSERT_TEST(SSFRSASignPSS(dbcDerBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                      &dbcDerBuf[15], 16u, &dbcLenA));
        SSF_ASSERT_TEST(SSFRSASignPSS(&dbcDerBuf[15], 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u,
                                      dbcDerBuf, 16u, &dbcLenA));

        /* ---- SSFRSAVerifyPSS ---- */
        SSF_ASSERT_TEST(SSFRSAVerifyPSS(NULL, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u, 32u,
                                        dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPSS(dbcPubBuf, 16u, SSF_RSA_HASH_SHA256, NULL, 32u, 32u,
                                        dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPSS(dbcPubBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u, 32u,
                                        NULL, 256u));
        SSF_ASSERT(SSFRSAVerifyPSS(dbcPubBuf, 0u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u, 32u,
                                   dbcSigBuf, 256u) == false);
        SSF_ASSERT_TEST(SSFRSAVerifyPSS(dbcPubBuf, 16u, SSF_RSA_HASH_MIN, dbcHashBuf, 32u, 32u,
                                        dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPSS(dbcPubBuf, 16u, SSF_RSA_HASH_MAX, dbcHashBuf, 32u, 32u,
                                        dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPSS(dbcPubBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 31u, 32u,
                                        dbcSigBuf, 256u));
        SSF_ASSERT_TEST(SSFRSAVerifyPSS(dbcPubBuf, 16u, SSF_RSA_HASH_SHA256, dbcHashBuf, 32u, 33u,
                                        dbcSigBuf, 256u));
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
    /* ---- OPTIMIZE RSA-STK: every enabled key size runs end to end without OpenSSL ---- */
    {
        static const uint16_t sizes[] = {
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
            2048u,
#endif
#if SSF_RSA_CONFIG_ENABLE_3072 == 1
            3072u,
#endif
#if SSF_RSA_CONFIG_ENABLE_4096 == 1
            4096u,
#endif
        };
        static uint8_t privKeyDer[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
        static uint8_t pubKeyDer[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        uint8_t hash[32];
        uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
        size_t privKeyDerLen;
        size_t pubKeyDerLen;
        size_t sigLen;
        uint16_t si;

        SSFSHA256((const uint8_t *)"every size", 10, hash, sizeof(hash));
        for (si = 0u; si < (uint16_t)(sizeof(sizes) / sizeof(sizes[0])); si++)
        {
            SSF_ASSERT(SSFRSAKeyGen(sizes[si], privKeyDer, sizeof(privKeyDer), &privKeyDerLen,
                                    pubKeyDer, sizeof(pubKeyDer), &pubKeyDerLen) == true);
            SSF_ASSERT(SSFRSAPrivKeyIsValid(privKeyDer, privKeyDerLen) == true);
            SSF_ASSERT(SSFRSAPubKeyIsValid(pubKeyDer, pubKeyDerLen) == true);
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
            SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                       sizeof(hash), sig, sizeof(sig), &sigLen) == true);
            SSF_ASSERT(sigLen == ((size_t)sizes[si] / 8u));
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                         sizeof(hash), sig, sigLen) == true);
            hash[0] ^= 1u;
            SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                         sizeof(hash), sig, sigLen) == false);
            hash[0] ^= 1u;
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
            SSF_ASSERT(SSFRSASignPSS(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                     sizeof(hash), sig, sizeof(sig), &sigLen) == true);
            SSF_ASSERT(SSFRSAVerifyPSS(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                       sizeof(hash), sizeof(hash), sig, sigLen) == true);
            hash[0] ^= 1u;
            SSF_ASSERT(SSFRSAVerifyPSS(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                       sizeof(hash), sizeof(hash), sig, sigLen) == false);
            hash[0] ^= 1u;
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
        }
    }
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

#if (SSF_CONFIG_BN_UNIT_TEST == 1) && (SSF_RSA_CONFIG_ENABLE_2048 == 1) && \
    (SSF_RSA_CONFIG_ENABLE_KEYGEN == 1)
    /* ---- OPTIMIZE BN-O4 / BN-O5: RSA signing never takes the slow ModMulCT / ModInvExt ---- */
    {
        static uint8_t privKeyDer[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
        static uint8_t pubKeyDer[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        uint8_t hash[32];
        uint8_t sig[SSF_RSA_MAX_KEY_BYTES];
        size_t privKeyDerLen;
        size_t pubKeyDerLen;
        size_t sigLen;
        uint32_t signs;

        SSFSHA256((const uint8_t *)"slow path", 9, hash, sizeof(hash));
        SSF_ASSERT(SSFRSAKeyGen(2048u, privKeyDer, sizeof(privKeyDer), &privKeyDerLen,
                                pubKeyDer, sizeof(pubKeyDer), &pubKeyDerLen) == true);
        SSF_ASSERT(_SSFRSAUTPIsAboveQ(privKeyDer, privKeyDerLen) == true);
        _ssfbnSlowPathCalls = 0u;
        _ssfbnModShiftCalls = 0u;
        _ssfbnModInvCTBatches = 0u;
        signs = 0u;
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSASignPKCS1(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                   sizeof(hash), sig, sizeof(sig), &sigLen) == true);
        signs++;
        SSF_ASSERT(SSFRSAVerifyPKCS1(pubKeyDer, pubKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                     sizeof(hash), sig, sigLen) == true);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSASignPSS(privKeyDer, privKeyDerLen, SSF_RSA_HASH_SHA256, hash,
                                 sizeof(hash), sig, sizeof(sig), &sigLen) == true);
        signs++;
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
        SSF_ASSERT(_ssfbnSlowPathCalls == 0u);

        /* The CRT split cB mod p, cB mod q is constant-time Montgomery, not shift-subtract */
        SSF_ASSERT(_ssfbnModShiftCalls == 0u);

        /* Signing has no variable-time step: the blinding inverse r^-1 mod n is the constant- */
        /* time safegcd at the width of n, 197 batches for 2048 bits, once per sign (a half-  */
        /* width prime would take 99) (R3(c) P3; P4 removed the binary GCD)                 */
        SSF_ASSERT(_ssfbnModInvCTBatches == (197u * signs));
    }
#endif /* SSF_CONFIG_BN_UNIT_TEST && SSF_RSA_CONFIG_ENABLE_2048 && KEYGEN */

#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    /* === Verify key floor: a short modulus or an exponent of 1 never verifies, e = 3 does === */
    {
        #include "ssfrsa_ut_floor.h"
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
        SSF_ASSERT(SSFRSAVerifyPKCS1(_utFloorPub2048E3, sizeof(_utFloorPub2048E3),
                                     SSF_RSA_HASH_SHA256, _utFloorHash, sizeof(_utFloorHash),
                                     _utFloorSigP1_2048E3, sizeof(_utFloorSigP1_2048E3)));
        SSF_ASSERT(SSFRSAVerifyPKCS1(_utFloorPub1024, sizeof(_utFloorPub1024),
                                     SSF_RSA_HASH_SHA256, _utFloorHash, sizeof(_utFloorHash),
                                     _utFloorSigP1_1024, sizeof(_utFloorSigP1_1024)) ==
                   (SSF_RSA_CONFIG_VERIFY_MIN_BITS <= 1024u));
        SSF_ASSERT(SSFRSAVerifyPKCS1(_utFloorPubE1, sizeof(_utFloorPubE1), SSF_RSA_HASH_SHA256,
                                     _utFloorHash, sizeof(_utFloorHash), _utFloorSigP1_E1,
                                     sizeof(_utFloorSigP1_E1)) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSF_ASSERT(SSFRSAVerifyPSS(_utFloorPub2048E3, sizeof(_utFloorPub2048E3),
                                   SSF_RSA_HASH_SHA256, _utFloorHash, sizeof(_utFloorHash), 32u,
                                   _utFloorSigPss2048E3, sizeof(_utFloorSigPss2048E3)));
        SSF_ASSERT(SSFRSAVerifyPSS(_utFloorPub1024, sizeof(_utFloorPub1024), SSF_RSA_HASH_SHA256,
                                   _utFloorHash, sizeof(_utFloorHash), 32u, _utFloorSigPss1024,
                                   sizeof(_utFloorSigPss1024)) ==
                   (SSF_RSA_CONFIG_VERIFY_MIN_BITS <= 1024u));
        SSF_ASSERT(SSFRSAVerifyPSS(_utFloorPubE1, sizeof(_utFloorPubE1), SSF_RSA_HASH_SHA256,
                                   _utFloorHash, sizeof(_utFloorHash), 32u, _utFloorSigPssE1,
                                   sizeof(_utFloorSigPssE1)) == false);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */

    /* === Wycheproof RSA PKCS#1 v1.5 and PSS verify vectors (counts mismatches, no abort) === */
    {
        #include "wycheproof_rsa.h"
        static uint8_t wpKey[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
        static uint8_t wpMsg[64];
        static uint8_t wpSig[SSF_RSA_MAX_KEY_BYTES + 8u];
        static const uint8_t hashLens[] = { 32u, 48u, 64u };
        uint8_t hashVal[64];
        size_t keyLen;
        size_t msgLen;
        size_t sigLen;
        uint16_t i;
        uint16_t ran = 0;
        uint16_t verified = 0;
        uint16_t mismatches = 0;

        SSF_UT_PRINTF("--- Wycheproof RSA verify (%u tests) ---\n",
                      (unsigned)SSF_WYCHEPROOF_RSA_NTESTS);

        /* Key validation takes every key except the small-exponent ones (verify takes those too) */
        for (i = 0; i < (uint16_t)SSF_WYCHEPROOF_RSA_NKEYS; i++)
        {
            const _SSFWycheproofRsaKey_t *k = &_wp_rsa_keys[i];

            /* Is this key size enabled in this build? */
            if (!_SSFRSAUTWpKeyBitsEnabled(k->keyBits)) continue;
            SSF_ASSERT(_SSFRSAUTHexToBytes(k->pubKeyDerHex, wpKey, sizeof(wpKey), &keyLen));
            SSF_ASSERT(SSFRSAPubKeyIsValid(wpKey, keyLen) == (k->refused == false));
        }

        for (i = 0; i < (uint16_t)SSF_WYCHEPROOF_RSA_NTESTS; i++)
        {
            const _SSFWycheproofRsaTest_t *t = &_wp_rsa_tests[i];
            const _SSFWycheproofRsaKey_t *k = &_wp_rsa_keys[t->key];
            SSFRSAHash_t hash = (SSFRSAHash_t)((int)SSF_RSA_HASH_SHA256 + (int)t->hash);
            size_t hLen = hashLens[t->hash];
            bool got = false;

            /* Can this build run the vector? */
            if (!_SSFRSAUTWpKeyBitsEnabled(k->keyBits)) continue;
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 0
            if (t->pss == 0u) continue;
#endif
#if SSF_RSA_CONFIG_ENABLE_PSS == 0
            if (t->pss != 0u) continue;
#endif
            SSF_ASSERT(_SSFRSAUTHexToBytes(k->pubKeyDerHex, wpKey, sizeof(wpKey), &keyLen));
            SSF_ASSERT(_SSFRSAUTHexToBytes(t->msgHex, wpMsg, sizeof(wpMsg), &msgLen));
            SSF_ASSERT(_SSFRSAUTHexToBytes(t->sigHex, wpSig, sizeof(wpSig), &sigLen));
            switch (hash)
            {
            case SSF_RSA_HASH_SHA256: SSFSHA256(wpMsg, (uint32_t)msgLen, hashVal, 32u); break;
            case SSF_RSA_HASH_SHA384: SSFSHA384(wpMsg, (uint32_t)msgLen, hashVal, 48u); break;
            case SSF_RSA_HASH_SHA512: SSFSHA512(wpMsg, (uint32_t)msgLen, hashVal, 64u); break;
            default: SSF_ASSERT(false); break;
            }

            /* Is this a PSS vector? */
            if (t->pss != 0u)
            {
                /* Yes, verify with the group's salt length */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
                got = SSFRSAVerifyPSS(wpKey, keyLen, hash, hashVal, hLen, (size_t)t->saltLen,
                                      wpSig, sigLen);
#endif
            }
            else
            {
                /* No, PKCS#1 v1.5 */
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
                got = SSFRSAVerifyPKCS1(wpKey, keyLen, hash, hashVal, hLen, wpSig, sigLen);
#endif
            }
            ran++;
            if (got) verified++;

            /* Did verify disagree with the expected result? */
            if (got != t->expectedValid)
            {
                /* Yes, count and report the mismatch */
                mismatches++;
                SSF_UT_PRINTF("  %s tcId %u: expected %s, got %s\n", _wp_rsa_files[t->file],
                              (unsigned)t->tcId, t->expectedValid ? "valid" : "invalid",
                              got ? "valid" : "invalid");
            }
        }
        SSF_UT_PRINTF("--- Wycheproof RSA: %u run, %u verified, %u mismatches ---\n",
                      (unsigned)ran, (unsigned)verified, (unsigned)mismatches);
        SSF_ASSERT(mismatches == 0u);
        SSF_ASSERT(verified > 0u);
#if (SSF_RSA_CONFIG_ENABLE_2048 == 1) && (SSF_RSA_CONFIG_ENABLE_3072 == 1) && \
    (SSF_RSA_CONFIG_ENABLE_4096 == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) && \
    (SSF_RSA_CONFIG_ENABLE_PSS == 1)
        SSF_ASSERT(ran == (uint16_t)SSF_WYCHEPROOF_RSA_NTESTS);
#endif
    }
#endif /* SSF_RSA_ANY_ENABLED */
}
#ifdef _WIN32
#pragma warning(pop)
#endif
#endif /* SSF_CONFIG_RSA_UNIT_TEST */
