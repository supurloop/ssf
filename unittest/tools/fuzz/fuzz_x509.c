/* libFuzzer harness: ssfx509 certificate parser and chain verifier, against OpenSSL and
 * against its own contract.
 *
 * The genuine chain is the unit-test CMS fixture's (OpenSSL-made): an ECDSA P-256 code-signing
 * leaf and its intermediate, embedded in ecdsa_chain_detached.der, under root.der. Every
 * buffer handed to the module is a heap block of exactly its length, so ASan sees any read
 * past the end.
 *
 * Input: byte 0 modulo 3 picks the mode; the rest is the mode's data.
 *
 *   0  Parse. The data is parsed. An accepted certificate has every pointer it returns inside
 *      the input, and OpenSSL must parse the same bytes, all of them, to the same version,
 *      validity period, public key and signature.
 *   1  Chain patches. Records of 4 bytes (target, offset low, offset high, xor value) change
 *      bytes of the leaf (target 0), intermediate (1) or anchor (2, 3). The chain is verified
 *      for code signing at a time inside every validity period: it must verify when nothing
 *      changed, and never with a changed leaf or intermediate (the anchor is trusted as
 *      configured, so a change there may or may not verify).
 *   2  Raw leaf. The data, at any length, is the leaf under the genuine intermediate; it
 *      verifies only if it is the genuine leaf.
 *
 * Needs SSF_CONFIG_HAVE_OPENSSL 1. Any disagreement aborts. Only contract-legal arguments are
 * passed, so a failed SSF_REQUIRE is a finding too.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <time.h>

#include <openssl/x509.h>
#include <openssl/asn1.h>

#include "ssfport.h"
#include "ssfasn1.h"
#include "ssfx509.h"
#include "ssfcms.h"
#include "ssfcms_ut_fix.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "fuzz_x509: %s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); abort(); } } while (0)

#define FZ_NOW (1800000000ull)

static const uint8_t *_leaf;
static uint32_t _leafLen;
static const uint8_t *_inter;
static uint32_t _interLen;

/* A heap copy of exactly len bytes (one byte when len is 0, never read) */
static uint8_t *_Dup(const uint8_t *src, size_t len)
{
    uint8_t *p = (uint8_t *)malloc((len != 0u) ? len : 1u);

    CHECK(p != NULL);
    if (len != 0u) memcpy(p, src, len);
    return p;
}

static bool _Verify(const uint8_t *leaf, uint32_t leafLen, const uint8_t *inter,
                    uint32_t interLen, const uint8_t *root, uint32_t rootLen)
{
    const uint8_t *chain[2];
    uint32_t chainLen[2];
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    SSFX509VerifyErr_t err;

    chain[0] = leaf;
    chainLen[0] = leafLen;
    chain[1] = inter;
    chainLen[1] = interLen;
    trust[0] = root;
    trustLen[0] = rootLen;
    return SSFX509VerifyChainPurpose(chain, chainLen, 2u, trust, trustLen, 1u,
                                     SSF_X509_PURPOSE_CODE_SIGNING, NULL, FZ_NOW, &err);
}

static void _Setup(void)
{
    static bool done = false;
    static SSFCMSSignedData_t sd;
    uint8_t i;

    if (done) return;
    done = true;
    CHECK(SSFCMSParse(_utFixEcdsaChainDetached, sizeof(_utFixEcdsaChainDetached), &sd));
    CHECK(sd.certsLen == 2u);
    for (i = 0; i < 2u; i++)
    {
        SSFX509Cert_t c;

        CHECK(SSFX509Parse(sd.certs[i].der, sd.certs[i].derLen, &c));
        if (c.isCA) { _inter = sd.certs[i].der; _interLen = sd.certs[i].derLen; }
        else { _leaf = sd.certs[i].der; _leafLen = sd.certs[i].derLen; }
    }
    CHECK((_leaf != NULL) && (_inter != NULL));
    CHECK(_Verify(_leaf, _leafLen, _inter, _interLen, _utFixRootDer, sizeof(_utFixRootDer)));
}

/* [p, p + len) lies inside [in, in + n) */
#define INSIDE(p, len) CHECK(((len) == 0u) || (((const uint8_t *)(p) >= in) && \
                             ((const uint8_t *)(p) <= (in + n)) && \
                             ((size_t)(len) <= (size_t)((in + n) - (const uint8_t *)(p)))))

static uint64_t _OSSLTime(const ASN1_TIME *t)
{
    struct tm tm;

    CHECK(ASN1_TIME_to_tm(t, &tm) == 1);
    return (uint64_t)timegm(&tm);
}

static void _Parse(const uint8_t *d, size_t n)
{
    uint8_t *in = _Dup(d, n);
    SSFX509Cert_t c;
    const unsigned char *pp = in;
    const ASN1_BIT_STRING *sig;
    const X509_ALGOR *alg;
    X509 *x;
    SSFX509SAN_t san;
    uint32_t sanOffset = 0;
    uint32_t sans = 0;
    uint8_t i;

    if (!SSFX509Parse(in, (uint32_t)n, &c))
    {
        free(in);
        return;
    }
    INSIDE(c.serial, c.serialLen);
    INSIDE(c.sigAlgOidRaw, c.sigAlgOidRawLen);
    INSIDE(c.sigAlgParams, c.sigAlgParamsLen);
    INSIDE(c.outerSigAlgOidRaw, c.outerSigAlgOidRawLen);
    INSIDE(c.outerSigAlgParams, c.outerSigAlgParamsLen);
    INSIDE(c.issuer.raw, c.issuer.rawLen);
    INSIDE(c.subject.raw, c.subject.rawLen);
    INSIDE(c.pubKeyAlgOidRaw, c.pubKeyAlgOidRawLen);
    INSIDE(c.pubKey, c.pubKeyLen);
    INSIDE(c.ecCurveOidRaw, c.ecCurveOidRawLen);
    INSIDE(c.skid, c.skidLen);
    INSIDE(c.akid, c.akidLen);
    INSIDE(c.tbsRaw, c.tbsRawLen);
    INSIDE(c.signature, c.signatureLen);
    INSIDE(c.sanRaw, c.sanRawLen);
    while (SSFX509SANNext(&c, &sanOffset, &san))
    {
        INSIDE(san.val, san.valLen);
        CHECK((san.type != SSF_X509_SAN_DNS) || (san.valLen != 0u));
        sans++;
    }
    CHECK(sans == c.sanLen);
    CHECK(sanOffset == c.sanRawLen);
    for (i = 0; i < c.permittedLen; i++) INSIDE(c.permittedSubtrees[i].val,
                                                c.permittedSubtrees[i].valLen);
    for (i = 0; i < c.excludedLen; i++) INSIDE(c.excludedSubtrees[i].val,
                                               c.excludedSubtrees[i].valLen);
    CHECK(c.extsLen <= SSF_X509_CONFIG_MAX_EXTENSIONS);

    /* OpenSSL reads the same certificate, every byte of it */
    x = d2i_X509(NULL, &pp, (long)n);
    if (x == NULL) fprintf(stderr, "fuzz_x509: SSF accepts, OpenSSL refuses\n");
    CHECK(x != NULL);
    CHECK(pp == (in + n));
    CHECK(X509_get_version(x) == (long)c.version);
    if (c.notBefore < SSF_ASN1_TIME_FAR_FUTURE)
    {
        CHECK(_OSSLTime(X509_get0_notBefore(x)) == c.notBefore);
    }
    if (c.notAfter < SSF_ASN1_TIME_FAR_FUTURE)
    {
        CHECK(_OSSLTime(X509_get0_notAfter(x)) == c.notAfter);
    }
    {
        const ASN1_BIT_STRING *pk = X509_get0_pubkey_bitstr(x);

        CHECK(pk != NULL);
        CHECK((uint32_t)ASN1_STRING_length(pk) == c.pubKeyLen);
        CHECK(memcmp(ASN1_STRING_get0_data(pk), c.pubKey, c.pubKeyLen) == 0);
    }
    X509_get0_signature(&sig, &alg, x);
    CHECK((uint32_t)ASN1_STRING_length(sig) == c.signatureLen);
    CHECK(memcmp(ASN1_STRING_get0_data(sig), c.signature, c.signatureLen) == 0);
    X509_free(x);
    free(in);
}

static void _ChainPatches(const uint8_t *d, size_t n)
{
    uint8_t *leaf = _Dup(_leaf, _leafLen);
    uint8_t *inter = _Dup(_inter, _interLen);
    uint8_t *root = _Dup(_utFixRootDer, sizeof(_utFixRootDer));
    bool leafSame;
    bool interSame;
    bool rootSame;
    bool ok;
    size_t i;

    for (i = 0; (i + 4u) <= n; i += 4u)
    {
        size_t off = (size_t)d[i + 1u] | ((size_t)d[i + 2u] << 8);

        switch (d[i] & 3u)
        {
        case 0u: leaf[off % _leafLen] ^= d[i + 3u]; break;
        case 1u: inter[off % _interLen] ^= d[i + 3u]; break;
        default: root[off % sizeof(_utFixRootDer)] ^= d[i + 3u]; break;
        }
    }
    leafSame = (memcmp(leaf, _leaf, _leafLen) == 0);
    interSame = (memcmp(inter, _inter, _interLen) == 0);
    rootSame = (memcmp(root, _utFixRootDer, sizeof(_utFixRootDer)) == 0);
    ok = _Verify(leaf, _leafLen, inter, _interLen, root, sizeof(_utFixRootDer));
    if (leafSame && interSame && rootSame) CHECK(ok);
    if (!(leafSame && interSame)) CHECK(!ok);
    free(leaf);
    free(inter);
    free(root);
}

static void _RawLeaf(const uint8_t *d, size_t n)
{
    uint8_t *leaf = _Dup(d, n);
    uint8_t *inter = _Dup(_inter, _interLen);
    uint8_t *root = _Dup(_utFixRootDer, sizeof(_utFixRootDer));
    bool same = (n == _leafLen) && (memcmp(d, _leaf, n) == 0);

    CHECK(_Verify(leaf, (uint32_t)n, inter, _interLen, root, sizeof(_utFixRootDer)) == same);
    free(leaf);
    free(inter);
    free(root);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if ((size < 1u) || (size > 16384u)) return 0;
    _Setup();
    switch (data[0] % 3u)
    {
    case 0u: _Parse(&data[1], size - 1u); break;
    case 1u: _ChainPatches(&data[1], size - 1u); break;
    default: _RawLeaf(&data[1], size - 1u); break;
    }
    return 0;
}
