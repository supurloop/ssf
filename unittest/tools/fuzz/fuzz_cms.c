/* libFuzzer harness: ssfcms SignedData parser and verifier against its own contract.
 *
 * Random bytes are never a valid signature, so the harness starts from the unit-test fixtures
 * OpenSSL made (an ECDSA chain over detached content, an RSA-PSS signer over detached content,
 * and two ECDSA signers over attached content, with and without signed attributes) and lets
 * the fuzzer damage them. Every buffer handed to the module is a heap block of exactly its
 * length, so ASan sees any read past the end.
 *
 * A SignedData has parts no signature covers (the digestAlgorithms set, the certificate set,
 * unsigned attributes), so a damaged message may still verify. The oracle is what a verifier
 * must guarantee instead: a message that verifies has the genuine signer's subject, the genuine
 * signed attributes (which bind the content type and digest) and, when attached, the genuine
 * content; and an undamaged message verifies. VerifyDigest and the stream must agree on a
 * single-signer detached message.
 *
 * Input: byte 0 bit 0 picks the mode, the other bits the fixture (modulo their count); byte 1
 * is where the stream cuts the content; the rest is the mode's data.
 *
 *   0  Patches. Records of 3 bytes (offset low, offset high, xor value) change the message.
 *   1  Raw. The data, at any length, is the message.
 *
 * Every view a parsed message returns must lie inside it. Any disagreement aborts. Only
 * contract-legal arguments are passed, so a failed SSF_REQUIRE is a finding too.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#include "ssfport.h"
#include "ssfsha2.h"
#include "ssfx509.h"
#include "ssfcms.h"
#include "ssfcms_ut_fix.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "fuzz_cms: %s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); abort(); } } while (0)

#define FZ_NOW (1800000000ull)
#define FZ_PURPOSE SSF_X509_PURPOSE_CODE_SIGNING

typedef struct
{
    const uint8_t *der;
    uint32_t derLen;
    const uint8_t *anchor;
    uint32_t anchorLen;
    bool attached;
    /* Filled in from the genuine message at setup */
    uint8_t attrs[2048];            /* Its signed attributes TLV, attrsLen 0 when absent */
    uint32_t attrsLen;
    uint8_t subject[512];           /* Its signer's subject Name DER */
    uint32_t subjectLen;
} FZFix_t;

static FZFix_t _fixes[] =
{
    { _utFixEcdsaChainDetached, sizeof(_utFixEcdsaChainDetached), _utFixRootDer,
      sizeof(_utFixRootDer), false, { 0 }, 0, { 0 }, 0 },
    { _utFixRsaPssDetached, sizeof(_utFixRsaPssDetached), _utFixRsaDer, sizeof(_utFixRsaDer),
      false, { 0 }, 0, { 0 }, 0 },
    { _utFixEcdsaNoattrAttached, sizeof(_utFixEcdsaNoattrAttached), _utFixIntDer,
      sizeof(_utFixIntDer), true, { 0 }, 0, { 0 }, 0 },
    { _utFixEcdsaSkidAttached, sizeof(_utFixEcdsaSkidAttached), _utFixRootDer,
      sizeof(_utFixRootDer), true, { 0 }, 0, { 0 }, 0 },
};
#define FZ_FIXES (sizeof(_fixes) / sizeof(_fixes[0]))

static uint8_t _digest[SSF_SHA2_256_BYTE_SIZE];     /* SHA-256 of _utFixContent */

/* A heap copy of exactly len bytes (one byte when len is 0, never read) */
static uint8_t *_Dup(const uint8_t *src, size_t len)
{
    uint8_t *p = (uint8_t *)malloc((len != 0u) ? len : 1u);

    CHECK(p != NULL);
    if (len != 0u) memcpy(p, src, len);
    return p;
}

/* Verifies sd as fix's kind of message; false if no signer verifies */
static bool _Verify(const FZFix_t *f, const SSFCMSSignedData_t *sd, SSFCMSVerifyResult_t *res)
{
    const uint8_t *trust[1];
    uint32_t trustLen[1];

    trust[0] = f->anchor;
    trustLen[0] = f->anchorLen;
    if (f->attached) return SSFCMSVerifyAttached(sd, trust, trustLen, 1u, FZ_PURPOSE, FZ_NOW,
                                                 res);
    return SSFCMSVerifyDigest(sd, _digest, sizeof(_digest), SSF_CMS_DIGEST_SHA256, trust,
                              trustLen, 1u, FZ_PURPOSE, FZ_NOW, res);
}

/* The stream's verdict for signer 0, the content cut in two at cut */
static bool _Stream(const FZFix_t *f, const SSFCMSSignedData_t *sd, size_t cut)
{
    SSFCMSStreamContext_t ctx;
    SSFCMSVerifyResult_t res;
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    uint8_t *content = _Dup(_utFixContent, sizeof(_utFixContent));
    bool ok;

    if (cut > sizeof(_utFixContent)) cut = sizeof(_utFixContent);
    trust[0] = f->anchor;
    trustLen[0] = f->anchorLen;
    memset(&ctx, 0, sizeof(ctx));
    if (SSFCMSVerifyStreamBegin(&ctx, sd, 0u, trust, trustLen, 1u, FZ_PURPOSE, FZ_NOW))
    {
        SSFCMSVerifyStreamUpdate(&ctx, content, (uint32_t)cut);
        SSFCMSVerifyStreamUpdate(&ctx, &content[cut], (uint32_t)(sizeof(_utFixContent) - cut));
        ok = SSFCMSVerifyStreamEnd(&ctx, &res);
    }
    else
    {
        SSFCMSVerifyStreamDeInit(&ctx);
        ok = false;
    }
    free(content);
    return ok;
}

static void _Setup(void)
{
    static bool done = false;
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    size_t i;

    if (done) return;
    done = true;
    SSFSHA256(_utFixContent, sizeof(_utFixContent), _digest, sizeof(_digest));
    for (i = 0; i < FZ_FIXES; i++)
    {
        FZFix_t *f = &_fixes[i];
        const SSFCMSSignerInfo_t *si;

        CHECK(SSFCMSParse(f->der, f->derLen, &sd));
        CHECK((sd.signersLen == 1u) && (sd.hasEContent == f->attached));
        CHECK(_Verify(f, &sd, &res));
        si = &sd.signers[res.signerIndex];
        CHECK(si->signedAttrsLen <= sizeof(f->attrs));
        if (si->signedAttrs != NULL) memcpy(f->attrs, si->signedAttrs, si->signedAttrsLen);
        f->attrsLen = (si->signedAttrs != NULL) ? si->signedAttrsLen : 0u;
        CHECK(res.signerSubject.rawLen <= sizeof(f->subject));
        memcpy(f->subject, res.signerSubject.raw, res.signerSubject.rawLen);
        f->subjectLen = res.signerSubject.rawLen;
        if (!f->attached) CHECK(_Stream(f, &sd, 5u));
    }
}

/* [p, p + len) lies inside [in, in + n) */
#define INSIDE(p, len) CHECK(((len) == 0u) || (((const uint8_t *)(p) >= in) && \
                             ((const uint8_t *)(p) <= (in + n)) && \
                             ((size_t)(len) <= (size_t)((in + n) - (const uint8_t *)(p)))))

static void _Check(const FZFix_t *f, uint8_t *in, size_t n, uint8_t cut)
{
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    const SSFCMSSignerInfo_t *si;
    bool same = (n == f->derLen) && (memcmp(in, f->der, n) == 0);
    bool ok;
    uint8_t i;

    if (!SSFCMSParse(in, (uint32_t)n, &sd))
    {
        CHECK(!same);
        return;
    }
    INSIDE(sd.eContent, sd.eContentLen);
    INSIDE(sd.eContentTypeOidRaw, sd.eContentTypeOidRawLen);
    for (i = 0; i < sd.certsLen; i++) INSIDE(sd.certs[i].der, sd.certs[i].derLen);
    for (i = 0; i < sd.signersLen; i++)
    {
        si = &sd.signers[i];
        INSIDE(si->sidIssuerRaw, si->sidIssuerRawLen);
        INSIDE(si->sidSerial, si->sidSerialLen);
        INSIDE(si->sidSkid, si->sidSkidLen);
        INSIDE(si->signedAttrs, si->signedAttrsLen);
        INSIDE(si->messageDigest, si->messageDigestLen);
        INSIDE(si->sigAlgParams, si->sigAlgParamsLen);
        INSIDE(si->signature, si->signatureLen);
    }

    ok = _Verify(f, &sd, &res);
    if (same) CHECK(ok);
    if (ok)
    {
        si = &sd.signers[res.signerIndex];
        CHECK(res.signerSubject.rawLen == f->subjectLen);
        CHECK(memcmp(res.signerSubject.raw, f->subject, f->subjectLen) == 0);
        CHECK(((si->signedAttrs != NULL) ? si->signedAttrsLen : 0u) == f->attrsLen);
        if (f->attrsLen != 0u) CHECK(memcmp(si->signedAttrs, f->attrs, f->attrsLen) == 0);
        if (f->attached)
        {
            CHECK(sd.eContentLen == sizeof(_utFixContent));
            CHECK(memcmp(sd.eContent, _utFixContent, sizeof(_utFixContent)) == 0);
        }
    }
    if ((!f->attached) && (sd.signersLen == 1u) && (!sd.hasEContent))
    {
        CHECK(_Stream(f, &sd, cut) == ok);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const FZFix_t *f;
    uint8_t *in;
    size_t i;

    if ((size < 2u) || (size > 32768u)) return 0;
    _Setup();
    f = &_fixes[(data[0] >> 1) % FZ_FIXES];
    if ((data[0] & 1u) == 0u)
    {
        in = _Dup(f->der, f->derLen);
        for (i = 2u; (i + 3u) <= size; i += 3u)
        {
            in[((size_t)data[i] | ((size_t)data[i + 1u] << 8)) % f->derLen] ^= data[i + 2u];
        }
        _Check(f, in, f->derLen, data[1]);
    }
    else
    {
        in = _Dup(&data[2], size - 2u);
        _Check(f, in, size - 2u, data[1]);
    }
    free(in);
    return 0;
}
