/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfrsa.c                                                                                      */
/* Provides RSA digital signature (PKCS#1 v1.5, PSS) and key generation implementation.          */
/*                                                                                               */
/* RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2                                */
/* FIPS 186-5: Digital Signature Standard (DSS)                                                  */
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
#include "ssfasn1.h"
#include "ssfsha2.h"
#include "ssfprng.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

#if SSF_RSA_ANY_ENABLED == 1

#if SSF_CONFIG_RSA_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_ssfrsaScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_RSA_SCRUB_HOOK(p, n) \
    do { if (_ssfrsaScrubTestHook != NULL) { _ssfrsaScrubTestHook((p), (n)); } } while (0)
/* Test-only hook fired with the stack-scrub buffer after each stack scrub; NULL in production. */
void (*_ssfrsaStackScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_RSA_STACK_SCRUB_HOOK(p, n) \
    do { if (_ssfrsaStackScrubTestHook != NULL) { _ssfrsaStackScrubTestHook((p), (n)); } } \
    while (0)
#else
#define _SSF_RSA_SCRUB_HOOK(p, n) do { } while (0)
#define _SSF_RSA_STACK_SCRUB_HOOK(p, n) do { } while (0)
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

/* Largest modulus and prime the enabled key sizes allow, in limbs */
#define SSF_RSA_MAX_N_LIMBS        SSF_BN_BITS_TO_LIMBS(SSF_RSA_MAX_KEY_BITS)
#define SSF_RSA_MAX_HALF_LIMBS     ((SSF_RSA_MAX_N_LIMBS + 1u) / 2u)

/* Width of the public exponent e: 256 bits, the FIPS 186-5 A.1.1 bound (e < 2^256) */
#define SSF_RSA_E_LIMBS            SSF_BN_BITS_TO_LIMBS(256u)

/* The CRT primes fit SSFBNModExpHalf */
typedef char _ssf_rsa_sa_half_fits_modexp_half[
    ((SSF_RSA_MAX_HALF_LIMBS) <= (SSF_BN_HALF_MOD_LIMBS)) ? 1 : -1];

/* Two half-width limb counts fit a modulus-width buffer (the CRT's h * q product) */
typedef char _ssf_rsa_sa_two_halves_fit_n[
    ((2u * (SSF_RSA_MAX_HALF_LIMBS)) <= (SSF_RSA_MAX_N_LIMBS)) ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* PKCS#1 v1.5 DigestInfo DER prefixes, without the hash bytes (RFC 8017 Section 9.2, Note 1).   */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
static const uint8_t _SSFRSADigestInfoSHA256[] = {
    0x30u, 0x31u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u,
    0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u, 0x05u,
    0x00u, 0x04u, 0x20u
};
static const uint8_t _SSFRSADigestInfoSHA384[] = {
    0x30u, 0x41u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u,
    0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x02u, 0x05u,
    0x00u, 0x04u, 0x30u
};
static const uint8_t _SSFRSADigestInfoSHA512[] = {
    0x30u, 0x51u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u,
    0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x03u, 0x05u,
    0x00u, 0x04u, 0x40u
};
#define SSF_RSA_DIGEST_INFO_PREFIX_LEN (19u)
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */

/* --------------------------------------------------------------------------------------------- */
/* Internal: zero a byte buffer through a volatile pointer (defeats dead-store elimination).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSASecureWipe(void *bufOut, size_t bufSize)
{
    volatile uint8_t *p;

    SSF_REQUIRE(bufOut != NULL);

    p = (volatile uint8_t *)bufOut;
    while (bufSize > 0u) { *p++ = 0u; bufSize--; }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: scrub the freed stack frames the ssfbn calls below a sign entry point used.         */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static void _SSFRSAStackScrub(void)
{
    volatile uint8_t scratch[SSF_RSA_SIGN_STACK_SCRUB_BYTES];
    size_t i;
    for (i = 0u; i < sizeof(scratch); i++) scratch[i] = 0u;
    _SSF_RSA_STACK_SCRUB_HOOK((const void *)scratch, sizeof(scratch));
}

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
/* --------------------------------------------------------------------------------------------- */
/* Internal: scrub the freed stack frames the ssfbn calls below a keygen entry point used.       */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static void _SSFRSAStackScrubKeyGen(void)
{
    volatile uint8_t scratch[SSF_RSA_KEYGEN_STACK_SCRUB_BYTES];
    size_t i;
    for (i = 0u; i < sizeof(scratch); i++) scratch[i] = 0u;
    _SSF_RSA_STACK_SCRUB_HOOK((const void *)scratch, sizeof(scratch));
}
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

/* --------------------------------------------------------------------------------------------- */
/* Internal: convert an SSFBN-serialized magnitude into a strict-DER INTEGER body, in place.     */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFRSANormalizeMag(uint8_t *intBufInOut, size_t magLen)
{
    size_t i;

    SSF_REQUIRE(intBufInOut != NULL);

    for (i = 0; (i < magLen) && (intBufInOut[i] == 0u); i++) {}
    /* Is the magnitude zero? */
    if (i == magLen)
    {
        /* Yes, a single 0x00 byte */
        intBufInOut[0] = 0x00u;
        return 1u;
    }
    /* Are there leading zero bytes? */
    if (i > 0u)
    {
        /* Yes, drop them */
        memmove(intBufInOut, &intBufInOut[i], magLen - i);
        magLen -= i;
    }
    /* Is the top bit set? */
    if ((intBufInOut[0] & 0x80u) != 0u)
    {
        /* Yes, prepend 0x00 so the INTEGER stays positive */
        memmove(&intBufInOut[1], intBufInOut, magLen);
        intBufInOut[0] = 0x00u;
        magLen += 1u;
    }
    return magLen;
}

/* An INTEGER's magnitude where it lies in a key's DER: leading zero bytes removed, not copied */
typedef struct
{
    const uint8_t *buf;
    uint32_t len;
} _SSFRSAIntRef_t;

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads the next ASN.1 INTEGER under cursor into refOut; false if wider than limbs.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSADecIntToRef(const SSFASN1Cursor_t *cursor, _SSFRSAIntRef_t *refOut,
                               uint16_t limbs, SSFASN1Cursor_t *nextOut)
{
    const uint8_t *buf;
    uint32_t bufLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(refOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    /* Is the requested width out of range? */
    if ((limbs < 1u) || (limbs > SSF_BN_MAX_LIMBS))
    {
        /* Yes, refuse it */
        return false;
    }
    /* No, decode the INTEGER */
    if (!SSFASN1DecGetUInt(cursor, &buf, &bufLen, nextOut)) return false;
    /* Is there a leading zero byte left to strip? */
    while ((bufLen > 0u) && (*buf == 0u)) { buf++; bufLen--; }
    /* Is the magnitude wider than limbs? */
    if (bufLen > ((uint32_t)limbs * (uint32_t)sizeof(SSFBNLimb_t)))
    {
        /* Yes, refuse it: SSFBNFromBytes at that width will take what is referenced here */
        return false;
    }
    /* No */
    refOut->buf = buf;
    refOut->len = bufLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads the next ASN.1 INTEGER under cursor; imports it at limbs into bnOutOpt if set */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSADecIntToBN(const SSFASN1Cursor_t *cursor, SSFBN_t *bnOutOpt, uint16_t limbs,
                              SSFASN1Cursor_t *nextOut)
{
    const uint8_t *buf;
    uint32_t bufLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(nextOut != NULL);

    /* Is the requested width out of range? */
    if ((limbs < 1u) || (limbs > SSF_BN_MAX_LIMBS))
    {
        /* Yes, refuse it */
        return false;
    }
    /* No, decode the INTEGER */
    if (!SSFASN1DecGetUInt(cursor, &buf, &bufLen, nextOut)) return false;
    /* Is there a leading zero byte left to strip? */
    while ((bufLen > 0u) && (*buf == 0u)) { buf++; bufLen--; }
    /* Does the caller want only a width check? */
    if (bnOutOpt == NULL)
    {
        /* Yes, check that it fits the requested width */
        return (bufLen <= ((uint32_t)limbs * (uint32_t)sizeof(SSFBNLimb_t)));
    }
    /* No, import it */
    return SSFBNFromBytes(bnOutOpt, buf, bufLen, limbs);
}

/* Sign / verify helpers: unused when neither padding scheme is enabled */
#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1)
/* --------------------------------------------------------------------------------------------- */
/* Internal: hash output size for the given hash algorithm.                                      */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFRSAGetHashSize(SSFRSAHash_t hash)
{
    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));

    switch (hash)
    {
    case SSF_RSA_HASH_SHA256: return 32u;
    case SSF_RSA_HASH_SHA384: return 48u;
    case SSF_RSA_HASH_SHA512: return 64u;
    default: SSF_ASSERT(false); return 0;
    }
}
#endif /* (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1) */

#if SSF_RSA_CONFIG_ENABLE_PSS == 1
/* --------------------------------------------------------------------------------------------- */
/* Internal: compute hash using incremental API (for MGF1 and PSS).                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAHashBeginUpdateEnd(SSFRSAHash_t hash, const uint8_t *d1Opt, size_t d1Len,
                                      const uint8_t *d2Opt, size_t d2Len, uint8_t *hashOut,
                                      size_t hashSize)
{
    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));
    SSF_REQUIRE(hashOut != NULL);

    switch (hash)
    {
    case SSF_RSA_HASH_SHA256:
    {
        SSFSHA2_32Context_t ctx;
        SSFSHA256Begin(&ctx);
        if (d1Opt != NULL) SSFSHA256Update(&ctx, d1Opt, (uint32_t)d1Len);
        if (d2Opt != NULL) SSFSHA256Update(&ctx, d2Opt, (uint32_t)d2Len);
        SSFSHA256End(&ctx, hashOut, (uint32_t)hashSize);
        break;
    }
    case SSF_RSA_HASH_SHA384:
    {
        SSFSHA2_64Context_t ctx;
        SSFSHA384Begin(&ctx);
        if (d1Opt != NULL) SSFSHA384Update(&ctx, d1Opt, (uint32_t)d1Len);
        if (d2Opt != NULL) SSFSHA384Update(&ctx, d2Opt, (uint32_t)d2Len);
        SSFSHA384End(&ctx, hashOut, (uint32_t)hashSize);
        break;
    }
    case SSF_RSA_HASH_SHA512:
    {
        SSFSHA2_64Context_t ctx;
        SSFSHA512Begin(&ctx);
        if (d1Opt != NULL) SSFSHA512Update(&ctx, d1Opt, (uint32_t)d1Len);
        if (d2Opt != NULL) SSFSHA512Update(&ctx, d2Opt, (uint32_t)d2Len);
        SSFSHA512End(&ctx, hashOut, (uint32_t)hashSize);
        break;
    }
    default: SSF_ASSERT(false); break;
    }
}
#endif /* SSF_RSA_CONFIG_ENABLE_PSS == 1 */

/* --------------------------------------------------------------------------------------------- */
/* Internal: DER-encode an RSA public key: SEQUENCE { INTEGER n, INTEGER e }.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAPubKeyEncode(const SSFBN_t *n, const SSFBN_t *e, uint8_t *derOut,
                                size_t derSize, size_t *derLenOut)
{
    size_t nBytes;
    size_t eBytes;
    uint8_t nBuf[SSF_RSA_MAX_KEY_BYTES + 1u];
    uint8_t eBuf[(SSF_RSA_E_LIMBS * sizeof(SSFBNLimb_t)) + 1u];
    uint32_t nEncLen;
    uint32_t eEncLen;
    uint32_t contentLen;
    uint32_t seqHdrLen;
    uint32_t offset;

    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(derOut != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    nBytes = (size_t)n->len * sizeof(SSFBNLimb_t);
    eBytes = (size_t)e->len * sizeof(SSFBNLimb_t);
    SSF_REQUIRE(nBytes < sizeof(nBuf));
    SSF_REQUIRE(eBytes < sizeof(eBuf));
    if (!SSFBNToBytes(n, nBuf, nBytes)) return false;
    if (!SSFBNToBytes(e, eBuf, eBytes)) return false;

    nBytes = _SSFRSANormalizeMag(nBuf, nBytes);
    eBytes = _SSFRSANormalizeMag(eBuf, eBytes);

    if (!SSFASN1EncInt(NULL, 0, nBuf, (uint32_t)nBytes, &nEncLen)) return false;
    if (!SSFASN1EncInt(NULL, 0, eBuf, (uint32_t)eBytes, &eEncLen)) return false;

    contentLen = (nEncLen + eEncLen);
    if (!SSFASN1EncTagLen(NULL, 0, SSF_ASN1_TAG_SEQUENCE, contentLen, &seqHdrLen)) return false;

    /* Is the encoding larger than derOut? */
    if ((size_t)(seqHdrLen + contentLen) > derSize) return false;

    {
        uint32_t wrLen;
        if (!SSFASN1EncTagLen(derOut, (uint32_t)derSize, SSF_ASN1_TAG_SEQUENCE, contentLen, &wrLen))
        {
            return false;
        }
        offset = wrLen;
        if (!SSFASN1EncInt(&derOut[offset], (uint32_t)(derSize - offset), nBuf,
                           (uint32_t)nBytes, &wrLen))
        {
            return false;
        }
        offset += wrLen;
        if (!SSFASN1EncInt(&derOut[offset], (uint32_t)(derSize - offset), eBuf,
                           (uint32_t)eBytes, &wrLen))
        {
            return false;
        }
        offset += wrLen;
    }

    *derLenOut = (size_t)offset;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: DER-decode an RSA public key.                                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAPubKeyDecode(const uint8_t *der, size_t derLen, SSFBN_t *nOut, SSFBN_t *eOut,
                                uint16_t *keyLimbsOut)
{
    SSFASN1Cursor_t cursor;
    SSFASN1Cursor_t inner;
    SSFASN1Cursor_t next;
    const uint8_t *nBuf;
    const uint8_t *eBuf;
    const uint8_t *nb;
    const uint8_t *eb;
    uint32_t nLen;
    uint32_t eLen;
    uint32_t nl;
    uint32_t el;
    uint16_t limbs;
    SSFASN1Cursor_t after;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(nOut != NULL);
    SSF_REQUIRE(eOut != NULL);
    SSF_REQUIRE(keyLimbsOut != NULL);

    /* Is derLen too long for the 32-bit ASN.1 cursor? */
    if (derLen > 0xFFFFFFFFu) return false;
    cursor.buf = der;
    cursor.bufLen = (uint32_t)derLen;

    if (!SSFASN1DecOpenConstructed(&cursor, SSF_ASN1_TAG_SEQUENCE, &inner, &after)) return false;
    if (!SSFASN1DecGetUInt(&inner, &nBuf, &nLen, &next)) return false;
    if (!SSFASN1DecGetUInt(&next, &eBuf, &eLen, &next)) return false;

    /* Anything after e inside the SEQUENCE, or after the SEQUENCE? */
    if ((!SSFASN1DecIsEmpty(&next)) || (!SSFASN1DecIsEmpty(&after)))
    {
        /* Yes, not strict DER */
        return false;
    }
    /* No, the encoding ends exactly after e */

    /* Strip ASN.1 INTEGER leading 0x00 sign byte; compute limbs from the trimmed length. */
    nb = nBuf;
    nl = nLen;
    /* Is there a leading zero byte left to strip? */
    while ((nl > 0u) && (*nb == 0u)) { nb++; nl--; }

    /* Is the modulus empty or wider than the largest configured key? */
    if ((nl == 0u) || (nl > (uint32_t)SSF_RSA_MAX_KEY_BYTES))
    {
        /* Yes, refuse it here so every caller's SSF_RSA_MAX_KEY_BYTES buffer is safe. */
        return false;
    }
    /* Is the modulus even? */
    if ((nb[nl - 1u] & 0x01u) == 0u)
    {
        /* Yes, no RSA modulus is even and the Montgomery path requires an odd one. */
        return false;
    }
    limbs = (uint16_t)SSF_BN_BITS_TO_LIMBS(nl * 8u);
    if (!SSFBNFromBytes(nOut, nb, nl, limbs)) return false;

    eb = eBuf;
    el = eLen;
    /* Is there a leading zero byte left to strip? */
    while ((el > 0u) && (*eb == 0u)) { eb++; el--; }
    /* An exponent wider than SSF_RSA_E_LIMBS is refused */
    if (!SSFBNFromBytes(eOut, eb, el, SSF_RSA_E_LIMBS)) return false;

    *keyLimbsOut = limbs;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: DER-encode an RSA private key (PKCS#1 RSAPrivateKey) using caller scratch buf.      */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
static bool _SSFRSAPrivKeyEncodeBuf(const SSFBN_t *n, const SSFBN_t *e, const SSFBN_t *d,
                                    const SSFBN_t *p, const SSFBN_t *q, const SSFBN_t *dp,
                                    const SSFBN_t *dq, const SSFBN_t *qInv, uint8_t *derOut,
                                    size_t derSize, size_t *derLenOut, uint8_t *buf,
                                    size_t bufSize)
{
    uint32_t encLens[9];
    uint32_t contentLen = 0;
    uint32_t seqHdrLen;
    uint32_t offset;
    uint32_t i;

    /* Fields: version=0, n, e, d, p, q, dp, dq, qInv */
    const SSFBN_t *fields[] = { NULL, n, e, d, p, q, dp, dq, qInv };
    size_t fieldBytes[9];

    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(dp != NULL);
    SSF_REQUIRE(dq != NULL);
    SSF_REQUIRE(qInv != NULL);
    SSF_REQUIRE(derOut != NULL);
    SSF_REQUIRE(derLenOut != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufSize >= (SSF_RSA_MAX_KEY_BYTES + 1u));

    /* Version = 0 */
    if (!SSFASN1EncIntU64(NULL, 0, 0, &encLens[0])) return false;
    contentLen += encLens[0];

    for (i = 1; i < 9u; i++)
    {
        size_t magLen = (size_t)fields[i]->len * sizeof(SSFBNLimb_t);
        SSF_REQUIRE(magLen < bufSize);
        if (!SSFBNToBytes(fields[i], buf, magLen)) return false;
        fieldBytes[i] = _SSFRSANormalizeMag(buf, magLen);
        if (!SSFASN1EncInt(NULL, 0, buf, (uint32_t)fieldBytes[i], &encLens[i])) return false;
        contentLen += encLens[i];
    }

    if (!SSFASN1EncTagLen(NULL, 0, SSF_ASN1_TAG_SEQUENCE, contentLen, &seqHdrLen)) return false;
    /* Is the encoding larger than derOut? */
    if ((size_t)(seqHdrLen + contentLen) > derSize) return false;

    /* Encode */
    {
        uint32_t wrLen;
        if (!SSFASN1EncTagLen(derOut, (uint32_t)derSize, SSF_ASN1_TAG_SEQUENCE, contentLen, &wrLen))
        {
            return false;
        }
        offset = wrLen;
        if (!SSFASN1EncIntU64(&derOut[offset], (uint32_t)(derSize - offset), 0, &wrLen))
        {
            return false;
        }
        offset += wrLen;

        for (i = 1; i < 9u; i++)
        {
            size_t magLen = (size_t)fields[i]->len * sizeof(SSFBNLimb_t);
            (void)SSFBNToBytes(fields[i], buf, magLen);
            (void)_SSFRSANormalizeMag(buf, magLen);
            if (!SSFASN1EncInt(&derOut[offset], (uint32_t)(derSize - offset),
                               buf, (uint32_t)fieldBytes[i], &wrLen))
            {
                return false;
            }
            offset += wrLen;
        }
    }

    *derLenOut = (size_t)offset;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: DER-encode an RSA private key, wiping the serialization scratch on every return.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAPrivKeyEncode(const SSFBN_t *n, const SSFBN_t *e, const SSFBN_t *d,
                                 const SSFBN_t *p, const SSFBN_t *q, const SSFBN_t *dp,
                                 const SSFBN_t *dq, const SSFBN_t *qInv, uint8_t *derOut,
                                 size_t derSize, size_t *derLenOut)
{
    uint8_t buf[SSF_RSA_MAX_KEY_BYTES + 1u];
    bool ok;

    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(dp != NULL);
    SSF_REQUIRE(dq != NULL);
    SSF_REQUIRE(qInv != NULL);
    SSF_REQUIRE(derOut != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    ok = _SSFRSAPrivKeyEncodeBuf(n, e, d, p, q, dp, dq, qInv, derOut, derSize, derLenOut, buf,
                                 sizeof(buf));

    /* buf held each private field's magnitude in turn */
    SSFCryptSecureZero(buf, sizeof(buf));
    _SSF_RSA_SCRUB_HOOK(buf, sizeof(buf));
    return ok;
}
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

/* --------------------------------------------------------------------------------------------- */
/* Internal: peeks the next INTEGER's magnitude, zeros stripped; false if it is not unsigned.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAPeekMagnitude(const SSFASN1Cursor_t *cursor, const uint8_t **bufOut,
                                 uint32_t *bufLenOut)
{
    SSFASN1Cursor_t peek;
    const uint8_t *buf;
    uint32_t bufLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufLenOut != NULL);

    peek = *cursor;
    if (!SSFASN1DecGetUInt(&peek, &buf, &bufLen, &peek)) return false;
    /* Is there a leading zero byte left to strip? */
    while ((bufLen > 0u) && (*buf == 0u)) { buf++; bufLen--; }
    *bufOut = buf;
    *bufLenOut = bufLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if the modulus magnitude buf (leading zeros stripped) is usable.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAModulusOK(const uint8_t *buf, uint32_t bufLen)
{
    SSF_REQUIRE((buf != NULL) || (bufLen == 0u));

    /* Is the modulus empty or wider than the largest configured key? */
    if ((bufLen == 0u) || (bufLen > (uint32_t)SSF_RSA_MAX_KEY_BYTES))
    {
        /* Yes, refuse it here so every caller's SSF_RSA_MAX_KEY_BYTES buffer is safe. */
        return false;
    }
    /* No, is it odd? An even one is no RSA modulus, and the Montgomery path needs odd */
    return (buf[bufLen - 1u] & 0x01u) != 0u;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads dp, dq and qInv under *cursorInOut as references at most hl limbs wide.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSADecCRTRefs(SSFASN1Cursor_t *cursorInOut, uint16_t hl, _SSFRSAIntRef_t *dpOut,
                              _SSFRSAIntRef_t *dqOut, _SSFRSAIntRef_t *qInvOut)
{
    SSF_REQUIRE(cursorInOut != NULL);
    SSF_REQUIRE(dpOut != NULL);
    SSF_REQUIRE(dqOut != NULL);
    SSF_REQUIRE(qInvOut != NULL);

    return _SSFRSADecIntToRef(cursorInOut, dpOut, hl, cursorInOut) &&
           _SSFRSADecIntToRef(cursorInOut, dqOut, hl, cursorInOut) &&
           _SSFRSADecIntToRef(cursorInOut, qInvOut, hl, cursorInOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: DER-decode a PKCS#1 RSAPrivateKey into n, e, d, p, q; dp, dq, qInv as references.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAPrivKeyDecode(const uint8_t *der, size_t derLen, SSFBN_t *nOut, SSFBN_t *eOut,
                                 SSFBN_t *dOutOpt, SSFBN_t *pOut, SSFBN_t *qOut,
                                 _SSFRSAIntRef_t *dpOut, _SSFRSAIntRef_t *dqOut,
                                 _SSFRSAIntRef_t *qInvOut, uint16_t *nLimbsOut)
{
    SSFASN1Cursor_t cursor;
    SSFASN1Cursor_t inner;
    SSFASN1Cursor_t next;
    const uint8_t *buf;
    uint32_t bufLen;
    uint64_t version;
    uint16_t nl;
    uint16_t hl;
    SSFASN1Cursor_t after;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(nOut != NULL);
    SSF_REQUIRE(eOut != NULL);
    SSF_REQUIRE(pOut != NULL);
    SSF_REQUIRE(qOut != NULL);
    SSF_REQUIRE(dpOut != NULL);
    SSF_REQUIRE(dqOut != NULL);
    SSF_REQUIRE(qInvOut != NULL);
    SSF_REQUIRE(nLimbsOut != NULL);

    /* Is derLen too long for the 32-bit ASN.1 cursor? */
    if (derLen > 0xFFFFFFFFu) return false;
    cursor.buf = der;
    cursor.bufLen = (uint32_t)derLen;

    if (!SSFASN1DecOpenConstructed(&cursor, SSF_ASN1_TAG_SEQUENCE, &inner, &after)) return false;

    /* version */
    if (!SSFASN1DecGetIntU64(&inner, &version, &next)) return false;
    /* Is it other than version 0 (two-prime)? */
    if (version != 0u) return false;

    /* n: peek to derive nl from the magnitude length, then import via the helper. */
    if (!_SSFRSAPeekMagnitude(&next, &buf, &bufLen)) return false;

    if (!_SSFRSAModulusOK(buf, bufLen)) return false;
    nl = (uint16_t)SSF_BN_BITS_TO_LIMBS(bufLen * 8u);
    if (!_SSFRSADecIntToBN(&next, nOut, nl, &next)) return false;

    /* e: at most SSF_RSA_E_LIMBS wide. d: full key width, only width-checked if dOutOpt is NULL. */
    if (!_SSFRSADecIntToBN(&next, eOut, SSF_RSA_E_LIMBS, &next)) return false;
    if (!_SSFRSADecIntToBN(&next, dOutOpt, nl, &next)) return false;

    /* p: peek to derive hl from the magnitude length. */
    if (!_SSFRSAPeekMagnitude(&next, &buf, &bufLen)) return false;
    hl = (uint16_t)SSF_BN_BITS_TO_LIMBS(bufLen * 8u);

    /* Is p other than exactly half the modulus width? */
    if (hl != ((nl + 1u) / 2u))
    {
        /* Yes, the CRT buffers and SSFBNMul(p, q) need p, q <= n/2 and SSFBNMod needs >= n/2 */
        return false;
    }
    /* No, p and q are loaded at exactly half the modulus width */
    if (!_SSFRSADecIntToBN(&next, pOut, hl, &next)) return false;

    /* q is loaded at half-key width. */
    if (!_SSFRSADecIntToBN(&next, qOut, hl, &next)) return false;

    /* Is p or q even (q == 0 included)? */
    if (((pOut->limbs[0] & qOut->limbs[0]) & 1u) == 0u)
    {
        /* Yes, no RSA prime is even and the CRT reductions require odd p, q */
        return false;
    }
    /* No, p and q are odd; dp, dq, qInv must fit half-key width and are not imported here */
    if (!_SSFRSADecCRTRefs(&next, hl, dpOut, dqOut, qInvOut)) return false;

    /* Anything after qInv inside the SEQUENCE, or after the SEQUENCE? */
    if ((!SSFASN1DecIsEmpty(&next)) || (!SSFASN1DecIsEmpty(&after)))
    {
        /* Yes, not strict DER (version 0 has no otherPrimeInfos) */
        return false;
    }
    /* No, the encoding ends exactly after qInv */

    *nLimbsOut = nl;
    return true;
}

#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1)
/* --------------------------------------------------------------------------------------------- */
/* Internal: ctx->rr = m^e mod n (variable-time, public) for n in ctx->mod; false if m >= n.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAPublicOp(SSFBNMont_t *ctx, const SSFBN_t *m, const SSFBN_t *e)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(e != NULL);

    /* Is m not below n? */
    if (SSFBNCmp(m, &ctx->mod) >= 0) return false;

    /* n is in place in the context, so nothing is copied; the result replaces R^2 mod n */
    SSFBNMontInit(ctx, &ctx->mod);
    SSFBNModExpMontPub(&ctx->rr, m, e, ctx);
    return true;
}
#endif /* (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1) */

#if SSF_CONFIG_RSA_UNIT_TEST == 1
/* Test-only CRT hook (NULL in production): fired with r, rInv, then the blinds, cIn, cBlind */
void (*_ssfrsaSignBlindTestHook)(void *ctx, const SSFBN_t *r, const SSFBN_t *rInv,
                                 const SSFBN_t *expBlindP, const SSFBN_t *expBlindQ,
                                 const SSFBN_t *cIn, const SSFBN_t *cBlind,
                                 const SSFBN_t *n) = NULL;
void *_ssfrsaSignBlindTestHookCtx = NULL;
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1) || \
    (SSF_RSA_CONFIG_ENABLE_KEYGEN == 1)
/* --------------------------------------------------------------------------------------------- */
/* Internal: blinded CRT exponent d + rBlind * (prime - 1), d read from the key DER.             */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its product buffer stays off _SSFRSAPrivateOpCRT's frame (the stack peak) */
SSF_NOINLINE
static void _SSFRSABlindExp(SSFBN_t *resultOut, const _SSFRSAIntRef_t *d, const SSFBN_t *rBlind,
                            const SSFBN_t *prime)
{
    SSFBN_DEFINE(prod, SSF_BN_MAX_MOD_LIMBS);
    bool fits;

    SSF_REQUIRE(resultOut != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(d->buf != NULL);
    SSF_REQUIRE(rBlind != NULL);
    SSF_REQUIRE(prime != NULL);

    /* prime is odd, so prime - 1 does not borrow; d (at most prime wide) fits the product */
    (void)SSFBNSubUint32(resultOut, prime, 1u);
    SSFBNMul(&prod, rBlind, resultOut);
    fits = SSFBNFromBytes(resultOut, d->buf, (size_t)d->len, prod.len);
    SSF_ASSERT(fits);
    (void)SSFBNAdd(resultOut, resultOut, &prod);
    SSFBNZeroize(&prod);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: blinded RSA-CRT c^d mod n in place at ioInOut; true only if result^e mod n == c.    */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so LTO keeps its frame off the sign entry point's frame (the stack peak) */
SSF_NOINLINE
static bool _SSFRSAPrivateOpCRT(uint8_t *ioInOut, size_t ioLen, uint16_t nLimbs, const SSFBN_t *n,
                                const SSFBN_t *e, const SSFBN_t *p, const SSFBN_t *q,
                                const _SSFRSAIntRef_t *dp, const _SSFRSAIntRef_t *dq,
                                const _SSFRSAIntRef_t *qInv)
{
    /* Each buffer holds its listed values in turn; cp, cq are ta's halves until recombination */
    SSFBN_DEFINE(ta, SSF_RSA_MAX_N_LIMBS);   /* r; c; cp and cq; m2 zero-extended; result^e */
    SSFBN_DEFINE(rInv, SSF_RSA_MAX_N_LIMBS); /* r^-1; the result c^d */
    SSFBN_DEFINE(tb, SSF_RSA_MAX_N_LIMBS);   /* r^e; cB; blinded dp, dq; m2 mod p; qInv; mB; c */
    SSFBN_DEFINE(eb1, 2u);
    SSFBN_DEFINE(eb2, 2u);
    SSFBN_t cp;                              /* cB mod p; m1; m1 - m2; h */
    SSFBN_t cq;                              /* cB mod q; m2 */
    SSFPRNGContext_t prng;
    uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];
    uint16_t hl;
    uint16_t attempts;
    bool prngInited = false;
    bool ok = false;

    SSF_REQUIRE(ioInOut != NULL);
    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(dp != NULL);
    SSF_REQUIRE(dq != NULL);
    SSF_REQUIRE(qInv != NULL);
    SSF_REQUIRE(qInv->buf != NULL);
    SSF_REQUIRE(n->len == nLimbs);
    SSF_REQUIRE(q->len == p->len);

    hl = p->len;
    SSF_REQUIRE(hl <= SSF_RSA_MAX_HALF_LIMBS);

    /* cp and cq: two half-width values side by side in ta (the two fit: asserted above) */
    cp.limbs = ta.limbs;
    cp.len = 0u;
    cp.cap = (uint16_t)SSF_RSA_MAX_HALF_LIMBS;
    cq.limbs = &ta.limbs[SSF_RSA_MAX_HALF_LIMBS];
    cq.len = 0u;
    cq.cap = (uint16_t)SSF_RSA_MAX_HALF_LIMBS;

    /* Seed a PRNG for the per-operation blinds (a fresh r, eb1, eb2 each call). */
    if (!SSFPortGetEntropy(entropy, (uint16_t)sizeof(entropy))) goto cleanup;
    SSFPRNGInitContext(&prng, entropy, sizeof(entropy));
    prngInited = true;

    /* Base blinding: random r in [1, n) coprime to n; rInv = r^-1 mod n by constant-time safegcd */
    for (attempts = 0u; attempts < 16u; attempts++)
    {
        if (!SSFBNRandomBelow(&ta, n, &prng)) continue;
        /* Is r zero? */
        if (SSFBNIsZero(&ta)) continue;
        /* Is r coprime to n (the inverse exists)? */
        if (SSFBNModInvCT(&rInv, &ta, n)) break;
    }
    /* Was no usable r found? */
    if (attempts >= 16u) goto cleanup;

#if SSF_CONFIG_RSA_UNIT_TEST == 1
    /* Is a test hook set? */
    if (_ssfrsaSignBlindTestHook != NULL)
    {
        /* Yes, first call: r and r^-1, while r is still in its buffer */
        _ssfrsaSignBlindTestHook(_ssfrsaSignBlindTestHookCtx, &ta, &rInv, NULL, NULL, NULL,
                                 NULL, n);
    }
#endif

    /* cB = c * r^e mod n (blinded input; e is the public exponent), in tb; c replaces r. */
    SSFBNModExpPub(&tb, &ta, e, n);
    if (!SSFBNFromBytes(&ta, ioInOut, ioLen, nLimbs)) goto cleanup;
    SSFBNModMulCTOdd(&tb, &ta, &tb, n);

    /* Exponent blinds: 64-bit eb1, eb2, each forced into [2^63, 2^64) (full width, non-zero) */
    SSFBNRandom(&eb1, 2u, &prng);
    SSFBNRandom(&eb2, 2u, &prng);
    eb1.limbs[1] |= 0x80000000u;
    eb2.limbs[1] |= 0x80000000u;

#if SSF_CONFIG_RSA_UNIT_TEST == 1
    /* Is a test hook set? */
    if (_ssfrsaSignBlindTestHook != NULL)
    {
        /* Yes, second call: the exponent blinds, c and cB, while c is still in its buffer */
        _ssfrsaSignBlindTestHook(_ssfrsaSignBlindTestHookCtx, NULL, NULL, &eb1, &eb2, &ta,
                                 &tb, n);
    }
#endif

    /* cp = cB mod p, cq = cB mod q, over c in ta (the final check rereads c from ioInOut) */
    SSFBNMod(&cp, &tb, p);
    SSFBNMod(&cq, &tb, q);

    /* m1 = cp^(dp + eb1 * (p - 1)) mod p (== cB^dp mod p by Fermat) in cp; exponent over cB */
    _SSFRSABlindExp(&tb, dp, &eb1, p);
    SSFBNModExpHalf(&cp, &cp, &tb, p);

    /* m2 = cq^(dq + eb2 * (q - 1)) mod q, in place in cq; tb is reused for q. */
    _SSFRSABlindExp(&tb, dq, &eb2, q);
    SSFBNModExpHalf(&cq, &cq, &tb, q);

    /* h = qInv * (m1 - m2) mod p in cp, constant time; m2 is first reduced mod p (q may be > p) */
    SSFBNMod(&tb, &cq, p);
    SSFBNModSub(&cp, &cp, &tb, p);
    if (!SSFBNFromBytes(&tb, qInv->buf, (size_t)qInv->len, hl)) goto cleanup;
    SSFBNModMulCTOdd(&cp, &tb, &cp, p);

    /* Recombine mB = h * q + m2 in tb; m2 moves from cq to ta's low limbs, zero-extended */
    SSFBNMul(&tb, &cp, q);
    memcpy(ta.limbs, cq.limbs, (size_t)hl * sizeof(SSFBNLimb_t));
    memset(&ta.limbs[hl], 0, (size_t)hl * sizeof(SSFBNLimb_t));
    ta.len = tb.len;
    (void)SSFBNAdd(&tb, &tb, &ta);

    /* mB < n, so the extra limb an odd nLimbs gives the product (2 * hl = nLimbs + 1) is zero */
    tb.len = nLimbs;

    /* Unblind: mB * r^-1 mod n = c^d mod n, in place in rInv. */
    SSFBNModMulCTOdd(&rInv, &tb, &rInv, n);

    /* Verify-after-sign against the Boneh-DeMillo-Lipton CRT fault attack; c is reread */
    SSFBNModExpPub(&ta, &rInv, e, n);
    if (!SSFBNFromBytes(&tb, ioInOut, ioLen, nLimbs)) goto cleanup;
    /* Does result^e differ from c? */
    if (SSFBNCmp(&ta, &tb) != 0) goto cleanup;

    /* The result is right: only now does it replace c in ioInOut */
    if (!SSFBNToBytes(&rInv, ioInOut, ioLen)) goto cleanup;
    ok = true;

cleanup:
    /* cp and cq are wiped with ta: a key below the largest size leaves m2 above ta's length */
    SSFBNZeroize(&ta);
    _SSF_RSA_SCRUB_HOOK(ta.limbs, (size_t)ta.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&rInv);
    _SSF_RSA_SCRUB_HOOK(rInv.limbs, (size_t)rInv.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&tb);
    _SSF_RSA_SCRUB_HOOK(tb.limbs, (size_t)tb.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&eb1);
    SSFBNZeroize(&eb2);
    /* Was the PRNG initialized? */
    if (prngInited) SSFPRNGDeInitContext(&prng);
    _SSFRSASecureWipe(entropy, sizeof(entropy));
    return ok;
}
#endif /* PKCS1_V15 || PSS || KEYGEN */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if x > 2^k (strictly); reads every limb, so timing depends on x->len only.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAGreaterThanPow2(const SSFBN_t *x, uint32_t k)
{
    uint32_t bitLen;
    uint32_t kLimb = k / SSF_BN_LIMB_BITS;
    SSFBNLimb_t kMask = (SSFBNLimb_t)((((SSFBNLimb_t)1u) << (k % SSF_BN_LIMB_BITS)) - 1u);
    SSFBNLimb_t low = 0u;
    uint16_t i;

    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE(x->limbs != NULL);

    bitLen = SSFBNBitLen(x);

    /* OR together every bit below bit k */
    for (i = 0u; i < x->len; i++)
    {
        SSFBNLimb_t below = (i < kLimb) ? (SSFBNLimb_t)~(SSFBNLimb_t)0u :
                            ((i == kLimb) ? kMask : (SSFBNLimb_t)0u);
        low |= (SSFBNLimb_t)(x->limbs[i] & below);
    }

    /* x > 2^k: longer than k + 1 bits, or exactly k + 1 bits with a lower bit set */
    return (bitLen > (k + 1u)) || ((bitLen == (k + 1u)) && (low != 0u));
}

/* --------------------------------------------------------------------------------------------- */
/* If |p - q| > 2^(halfBits - 100) returns true, else false (FIPS 186-5 A.1.1, A.1.3 step 5.5).  */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so LTO keeps its frame off SSFRSAKeyGen's frame (the stack peak) */
SSF_NOINLINE
bool SSFRSAFipsPrimeDistanceOK(const SSFBN_t *p, const SSFBN_t *q, uint16_t halfBits)
{
    SSFBN_DEFINE(diff, SSF_BN_MAX_LIMBS);
    bool ok;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->limbs != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(q->limbs != NULL);
    SSF_REQUIRE(halfBits > 100u);

    /* Is p >= q? */
    if (SSFBNCmp(p, q) >= 0)
    {
        /* Yes, diff = p - q */
        (void)SSFBNSub(&diff, p, q);
    }
    else
    {
        /* No, diff = q - p */
        (void)SSFBNSub(&diff, q, p);
    }
    /* Strictly greater: |p - q| == 2^(halfBits - 100) fails */
    ok = _SSFRSAGreaterThanPow2(&diff, (uint32_t)(halfBits - 100u));

    /* |p - q| reveals the primes to anyone who also knows n: wipe it for external callers */
    SSFBNZeroize(&diff);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* If d > 2^halfBits returns true, else false (FIPS 186-5 A.1.1, the Wiener-attack bound).       */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so LTO keeps its frame off SSFRSAKeyGen's frame (the stack peak) */
SSF_NOINLINE
bool SSFRSAFipsDLowerBoundOK(const SSFBN_t *d, uint16_t halfBits)
{
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(d->limbs != NULL);
    SSF_REQUIRE(halfBits > 0u);

    /* Strictly greater: d == 2^halfBits fails */
    return _SSFRSAGreaterThanPow2(d, (uint32_t)halfBits);
}

/* --------------------------------------------------------------------------------------------- */
/* If gcd(e, p-1) == 1 and gcd(e, q-1) == 1 returns true, else false.                            */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so LTO keeps its frame off SSFRSAKeyGen's frame (the stack peak) */
SSF_NOINLINE
bool SSFRSAFipsECoprimeOK(const SSFBN_t *e, const SSFBN_t *pMinus1, const SSFBN_t *qMinus1)
{
    SSFBN_DEFINE(eW, SSF_BN_MAX_LIMBS);
    SSFBN_DEFINE(xW, SSF_BN_MAX_LIMBS);
    SSFBN_DEFINE(g, SSF_BN_MAX_LIMBS);
    uint16_t w;
    bool ok;

    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->limbs != NULL);
    SSF_REQUIRE(pMinus1 != NULL);
    SSF_REQUIRE(pMinus1->limbs != NULL);
    SSF_REQUIRE(qMinus1 != NULL);
    SSF_REQUIRE(qMinus1->limbs != NULL);
    SSF_REQUIRE(e->len <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(pMinus1->len <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(qMinus1->len <= SSF_BN_MAX_LIMBS);

    /* SSFBNGcd needs equal lengths and its steps grow with them: widen to the widest of three */
    w = (e->len > pMinus1->len) ? e->len : pMinus1->len;
    w = (w > qMinus1->len) ? w : qMinus1->len;
    SSFBNSetZero(&eW, w);
    memcpy(eW.limbs, e->limbs, (size_t)e->len * sizeof(SSFBNLimb_t));

    SSFBNSetZero(&xW, w);
    memcpy(xW.limbs, pMinus1->limbs, (size_t)pMinus1->len * sizeof(SSFBNLimb_t));
    SSFBNGcd(&g, &eW, &xW);
    ok = SSFBNIsOne(&g);

    /* Was e coprime to p - 1? */
    if (ok)
    {
        /* Yes, check q - 1 too */
        SSFBNSetZero(&xW, w);
        memcpy(xW.limbs, qMinus1->limbs, (size_t)qMinus1->len * sizeof(SSFBNLimb_t));
        SSFBNGcd(&g, &eW, &xW);
        ok = SSFBNIsOne(&g);
    }

    /* xW held p - 1 or q - 1 and g a factor of one: wipe them for external callers */
    SSFBNZeroize(&xW);
    SSFBNZeroize(&g);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if nBits is one of the build-enabled key sizes.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAEnabledBits(uint32_t nBits)
{
    bool sizeOk = false;

#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    if (nBits == 2048u) sizeOk = true;
#endif
#if SSF_RSA_CONFIG_ENABLE_3072 == 1
    if (nBits == 3072u) sizeOk = true;
#endif
#if SSF_RSA_CONFIG_ENABLE_4096 == 1
    if (nBits == 4096u) sizeOk = true;
#endif
    return sizeOk && (nBits <= SSF_BN_CONFIG_MAX_BITS);
}

#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1)
/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if a decoded signing key has an enabled size and e odd and at least 3. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSASignKeyOK(const SSFBN_t *n, const SSFBN_t *e)
{
    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(e != NULL);

    if (!_SSFRSAEnabledBits(SSFBNBitLen(n))) return false;
    return (!SSFBNIsEven(e)) && (SSFBNBitLen(e) >= 2u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if a decoded verify key has n >= VERIFY_MIN_BITS bits and e odd, >= 3. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAVerifyKeyOK(const SSFBN_t *n, const SSFBN_t *e)
{
    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(e != NULL);

    if (SSFBNBitLen(n) < SSF_RSA_CONFIG_VERIFY_MIN_BITS) return false;
    return (!SSFBNIsEven(e)) && (SSFBNBitLen(e) >= 2u);
}
#endif /* (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1) */

/* --------------------------------------------------------------------------------------------- */
/* Internal: validate decoded (n, e); shared by SSFRSAPubKeyIsValid and SSFRSAPrivKeyIsValid.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAValidatePubFields(const SSFBN_t *n, const SSFBN_t *e)
{
    uint32_t nBits;

    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(e != NULL);

    /* n: odd, > 1, and at one of the build-enabled bit lengths. */
    if (SSFBNIsEven(n)) return false;
    if (SSFBNIsOne(n)) return false;
    nBits = SSFBNBitLen(n);
    if (!_SSFRSAEnabledBits(nBits)) return false;

    /* e: odd, >= 65537 (FIPS 186-5 A.1.1: 2^16 < e < 2^256; decoders cap it at 256 bits < n) */
    if (SSFBNIsEven(e)) return false;
    if (SSFBNBitLen(e) < 17u) return false; /* 65537 has bitLen 17 */

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* If the DER-encoded RSA public key is valid returns true, else false.                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSAPubKeyIsValid(const uint8_t *pubKeyDer, size_t pubKeyDerLen)
{
    SSFBN_DEFINE(n, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);
    uint16_t keyLimbs;

    SSF_REQUIRE(pubKeyDer != NULL);

    /* An empty key is malformed DER, not a contract failure */
    if (pubKeyDerLen == 0u) return false;
    if (!_SSFRSAPubKeyDecode(pubKeyDer, pubKeyDerLen, &n, &e, &keyLimbs)) return false;
    return _SSFRSAValidatePubFields(&n, &e);
}

/* --------------------------------------------------------------------------------------------- */
/* If the DER-encoded RSA private key is valid (CRT consistency holds) returns true, else false. */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSAPrivKeyIsValid(const uint8_t *privKeyDer, size_t privKeyDerLen)
{
    SSFBN_DEFINE(n, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);
    SSFBN_DEFINE(d, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(p, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(q, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(dp, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(dq, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(qInv, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(prod, SSF_RSA_MAX_N_LIMBS);       /* p * q; then qInv * q mod p */
    SSFBN_DEFINE(pm1, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(qm1, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(check, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(eRed, SSF_RSA_MAX_HALF_LIMBS);
    _SSFRSAIntRef_t dpRef;
    _SSFRSAIntRef_t dqRef;
    _SSFRSAIntRef_t qInvRef;
    uint16_t nLimbs;
    bool ok = false;

    SSF_REQUIRE(privKeyDer != NULL);

    /* An empty key is malformed DER, not a contract failure */
    if (privKeyDerLen == 0u) return false;
    if (!_SSFRSAPrivKeyDecode(privKeyDer, privKeyDerLen, &n, &e, &d,
                              &p, &q, &dpRef, &dqRef, &qInvRef, &nLimbs)) goto cleanup;

    /* dp, dq, qInv at p's width (the decoder checked that each fits) */
    if (!SSFBNFromBytes(&dp, dpRef.buf, (size_t)dpRef.len, p.len)) goto cleanup;
    if (!SSFBNFromBytes(&dq, dqRef.buf, (size_t)dqRef.len, p.len)) goto cleanup;
    if (!SSFBNFromBytes(&qInv, qInvRef.buf, (size_t)qInvRef.len, p.len)) goto cleanup;

    /* Public-side rules (n size, e bounds, e < n). */
    if (!_SSFRSAValidatePubFields(&n, &e)) goto cleanup;

    /* Is d zero, one, or not below n (RFC 8017 3.2)? */
    if ((SSFBNIsZero(&d)) || (SSFBNIsOne(&d)) || (SSFBNCmp(&d, &n) >= 0))
    {
        /* Yes, 1 < d < n must hold */
        goto cleanup;
    }
    /* No, is p one (the decoder already rejected an even p or q)? */
    if (SSFBNIsOne(&p))
    {
        /* Yes, p must be > 1 */
        goto cleanup;
    }
    /* No, is q one? */
    if (SSFBNIsOne(&q))
    {
        /* Yes, q must be > 1 */
        goto cleanup;
    }

    /* n == p * q (both p and q have len = nLimbs/2). */
    SSFBNMul(&prod, &p, &q);
    /* Is p * q a different width than n? */
    if (prod.len != n.len) goto cleanup;
    /* Is p * q other than n? */
    if (SSFBNCmp(&prod, &n) != 0) goto cleanup;

    /* dp == d mod (p - 1) and e * dp == 1 mod (p - 1). */
    (void)SSFBNSubUint32(&pm1, &p, 1u);
    SSFBNMod(&check, &d, &pm1);
    /* Is dp other than d mod (p - 1)? */
    if (SSFBNCmp(&check, &dp) != 0) goto cleanup;
    SSFBNMod(&eRed, &e, &pm1);
    SSFBNModMul(&check, &eRed, &dp, &pm1);
    /* Is e * dp other than 1 mod (p - 1)? */
    if (!SSFBNIsOne(&check)) goto cleanup;

    /* dq == d mod (q - 1) and e * dq == 1 mod (q - 1). */
    (void)SSFBNSubUint32(&qm1, &q, 1u);
    SSFBNMod(&check, &d, &qm1);
    /* Is dq other than d mod (q - 1)? */
    if (SSFBNCmp(&check, &dq) != 0) goto cleanup;
    SSFBNMod(&eRed, &e, &qm1);
    SSFBNModMul(&check, &eRed, &dq, &qm1);
    /* Is e * dq other than 1 mod (q - 1)? */
    if (!SSFBNIsOne(&check)) goto cleanup;

    /* qInv < p (RFC 8017 Section 3.2) and qInv * q == 1 (mod p). Is qInv not below p? */
    if (SSFBNCmp(&qInv, &p) >= 0) goto cleanup;
    SSFBNModMul(&prod, &qInv, &q, &p);
    /* Is qInv * q other than 1 mod p? */
    if (!SSFBNIsOne(&prod)) goto cleanup;
    ok = true;

cleanup:
    /* Wipe every private field and intermediate on every return */
    SSFBNZeroize(&d);
    _SSF_RSA_SCRUB_HOOK(d.limbs, (size_t)d.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&p);
    _SSF_RSA_SCRUB_HOOK(p.limbs, (size_t)p.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&q);
    _SSF_RSA_SCRUB_HOOK(q.limbs, (size_t)q.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&dp);
    _SSF_RSA_SCRUB_HOOK(dp.limbs, (size_t)dp.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&dq);
    _SSF_RSA_SCRUB_HOOK(dq.limbs, (size_t)dq.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&qInv);
    _SSF_RSA_SCRUB_HOOK(qInv.limbs, (size_t)qInv.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&prod);
    _SSF_RSA_SCRUB_HOOK(prod.limbs, (size_t)prod.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&pm1);
    _SSF_RSA_SCRUB_HOOK(pm1.limbs, (size_t)pm1.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&qm1);
    _SSF_RSA_SCRUB_HOOK(qm1.limbs, (size_t)qm1.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&check);
    _SSF_RSA_SCRUB_HOOK(check.limbs, (size_t)check.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&eRed);
    _SSF_RSA_SCRUB_HOOK(eRed.limbs, (size_t)eRed.cap * sizeof(SSFBNLimb_t));
    /* Scrub the freed frames where the ssfbn calls left private-key-derived products */
    _SSFRSAStackScrub();
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* RSA key generation.                                                                           */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
/* --------------------------------------------------------------------------------------------- */
/* If p and q differ, orders them so p > q and returns true, else returns false.                 */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined: under LTO limbs left in SSFRSAKeyGen's saved registers escape the stack scrub */
SSF_NOINLINE
static bool _SSFRSAKeyGenOrderPrimes(SSFBN_t *pInOut, SSFBN_t *qInOut)
{
    int8_t cmp;

    SSF_REQUIRE(pInOut != NULL);
    SSF_REQUIRE(qInOut != NULL);

    cmp = SSFBNCmp(pInOut, qInOut);

    /* Are the primes the same? */
    if (cmp == 0) return false;

    /* Is p < q? */
    if (cmp < 0)
    {
        /* Yes, swap so p > q for CRT */
        SSFBNCondSwap(pInOut, qInOut, 1u);
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* KeyGen stage 1: seed PRNG, generate two distinct primes p > q.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAKeyGenPrimes(uint16_t bits, SSFBN_t *pOut, SSFBN_t *qOut, uint16_t *nLimbsOut)
{
    SSFPRNGContext_t prng;
    uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];
    uint16_t halfBits;
    uint16_t nLimbs;
    bool ok = false;

    SSF_REQUIRE(pOut != NULL);
    SSF_REQUIRE(qOut != NULL);
    SSF_REQUIRE(nLimbsOut != NULL);
    SSF_REQUIRE(bits > 0u);

    halfBits = bits / 2u;
    nLimbs = (uint16_t)SSF_BN_BITS_TO_LIMBS(bits);
    *nLimbsOut = nLimbs;

    if (!SSFPortGetEntropy(entropy, (uint16_t)sizeof(entropy))) goto cleanup;
    SSFPRNGInitContext(&prng, entropy, sizeof(entropy));

    if (!SSFBNGenPrimeHalf(pOut, halfBits, SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS, &prng))
    {
        goto cleanup_prng;
    }
    if (!SSFBNGenPrimeHalf(qOut, halfBits, SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS, &prng))
    {
        goto cleanup_prng;
    }

    /* Ensure p != q, and p > q for CRT */
    if (!_SSFRSAKeyGenOrderPrimes(pOut, qOut)) goto cleanup_prng;

    ok = true;

cleanup_prng:
    SSFPRNGDeInitContext(&prng);
cleanup:
    /* Wipe the entropy buffer. */
    _SSFRSASecureWipe(entropy, sizeof(entropy));
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns x mod 65537 in constant time (2^16 == -1 mod 65537).                                  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFRSAMod65537(uint32_t x)
{
    uint32_t r = ((x & 0xFFFFu) + 65537u) - (x >> 16); /* in [2, 2^17 + 1] */
    uint32_t ge;

    /* Subtract 65537 once if r >= 65537; never more is needed (r < 2 * 65537) */
    ge = 0u - (1u ^ SSFCryptCTLt(r, 65537u));
    r -= (65537u & ge);
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a * b mod 65537 in constant time for a, b < 65537.                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFRSAMulMod65537(uint32_t a, uint32_t b)
{
    uint64_t p;
    uint32_t r;

    SSF_REQUIRE(a < 65537u);
    SSF_REQUIRE(b < 65537u);

    p = SSF_CT_MUL32(a, b);
    /* p <= 2^32 and 2^32 == 1 mod 65537, so fold the high word into the low */
    r = (_SSFRSAMod65537((uint32_t)p) + (uint32_t)(p >> 32));

    return _SSFRSAMod65537(r);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a mod 65537 in constant time: 2^32 == 1 mod 65537, so it is the sum of a's limbs.     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFRSABNMod65537(const SSFBN_t *a)
{
    uint32_t s = 0u;
    uint16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);

    for (i = 0u; i < a->len; i++) s = _SSFRSAMod65537(s + _SSFRSAMod65537(a->limbs[i]));
    return s;
}

#if SSF_CONFIG_RSA_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to keygen's e coprime check: true if x is not a multiple of 65537.            */
/* --------------------------------------------------------------------------------------------- */
bool _SSFRSAECoprime65537Test(const SSFBN_t *x)
{
    SSF_REQUIRE(x != NULL);

    return (_SSFRSABNMod65537(x) != 0u);
}
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Computes d = 65537^(-1) mod lambda in constant time; t is scratch the caller must wipe.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFRSAInvE65537(SSFBN_t *dOut, const SSFBN_t *lambda, SSFBN_t *t, uint16_t nLimbs)
{
    uint32_t s;
    uint32_t inv = 1u;
    uint32_t k;
    uint32_t c = 0u;
    uint16_t i;

    SSF_REQUIRE(dOut != NULL);
    SSF_REQUIRE(lambda != NULL);
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(lambda->len == nLimbs);
    SSF_REQUIRE(t->cap > nLimbs);
    SSF_REQUIRE(dOut->cap >= nLimbs);

    /* lambda mod 65537; not zero, as the caller checked e coprime to p - 1 and q - 1 */
    s = _SSFRSABNMod65537(lambda);
    SSF_REQUIRE(s != 0u);

    /* inv = s^(65537 - 2) = s^0xFFFF mod 65537 (Fermat; 65537 is prime): 16 fixed steps */
    for (i = 0u; i < 16u; i++) inv = _SSFRSAMulMod65537(_SSFRSAMulMod65537(inv, inv), s);
    k = 65537u - inv;

    /* t = 1 + k * lambda (nLimbs + 1 limbs) */
    SSFBNMulUint32(t, lambda, k);
    (void)SSFBNAddUint32(t, t, 1u);

    /* d = t / 65537, exact: low limb first, q = (t_i - c) * 65537^(-1) mod 2^32 (0xFFFF0001) */
    for (i = 0u; i < nLimbs; i++)
    {
        uint64_t x = (uint64_t)t->limbs[i] - (uint64_t)c;
        uint32_t q = (uint32_t)x * 0xFFFF0001u;

        dOut->limbs[i] = q;
        c = ((uint32_t)(SSF_CT_MUL32(q, 65537u) >> 32) + (uint32_t)((x >> 63) & 1u));
    }
    dOut->len = nLimbs;
}

#if SSF_CONFIG_RSA_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to _SSFRSAInvE65537 (crafted lambdas reach its rare carry cases).             */
/* --------------------------------------------------------------------------------------------- */
void _SSFRSAInvE65537Test(SSFBN_t *dOut, const SSFBN_t *lambda, SSFBN_t *t, uint16_t nLimbs)
{
    SSF_REQUIRE(dOut != NULL);
    SSF_REQUIRE(lambda != NULL);
    SSF_REQUIRE(t != NULL);

    _SSFRSAInvE65537(dOut, lambda, t, nLimbs);
}
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* KeyGen stage 2: given p, q, derive d (private exponent) and dp, dq (CRT exponents).           */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its locals stay off the frame the prime search and q^-1 run below */
SSF_NOINLINE
static bool _SSFRSAKeyGenDerive(uint16_t nLimbs, const SSFBN_t *p, const SSFBN_t *q, SSFBN_t *dOut,
                                SSFBN_t *dpOut, SSFBN_t *dqOut)
{
    SSFBN_DEFINE(pm1, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(qm1, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(g, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(lambda, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(pm1Div, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(prod, SSF_RSA_MAX_N_LIMBS + 1u); /* lambda; then d's scratch, one limb more */
    SSFBN_DEFINE(rem, SSF_RSA_MAX_HALF_LIMBS);
    uint32_t eModP;
    uint32_t eModQ;
    bool ok = false;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(dOut != NULL);
    SSF_REQUIRE(dpOut != NULL);
    SSF_REQUIRE(dqOut != NULL);
    SSF_REQUIRE(nLimbs > 0u);

    /* pm1 = p - 1, qm1 = q - 1 */
    (void)SSFBNSubUint32(&pm1, p, 1u);
    (void)SSFBNSubUint32(&qm1, q, 1u);

    /* FIPS check e _|_ (p - 1), (q - 1): e = 65537 is prime, so neither may be a multiple of it */
    eModP = _SSFRSABNMod65537(&pm1);
    eModQ = _SSFRSABNMod65537(&qm1);
    /* Is p - 1 or q - 1 a multiple of e? (the caller retries with fresh primes) */
    if ((eModP == 0u) || (eModQ == 0u)) goto cleanup;

    /* g = gcd(pm1, qm1) */
    SSFBNGcd(&g, &pm1, &qm1);

    /* lambda = lcm(pm1, qm1) = (pm1 / g) * qm1, g >= 2; Gcd and DivMod are constant time */
    SSFBNDivMod(&pm1Div, &rem, &pm1, &g);
    SSFBNMul(&prod, &pm1Div, &qm1);
    lambda.len = nLimbs;
    memcpy(lambda.limbs, prod.limbs, (size_t)nLimbs * sizeof(SSFBNLimb_t));

    /* d = 65537^(-1) mod lambda; e _|_ lambda by the FIPS check above */
    _SSFRSAInvE65537(dOut, &lambda, &prod, nLimbs);

    /* CRT exponents. */
    SSFBNMod(dpOut, dOut, &pm1);
    SSFBNMod(dqOut, dOut, &qm1);

    ok = true;

cleanup:
    /* Wipe every secret-derived local; SSFRSAKeyGen scrubs the stack below on its way out */
    SSFBNZeroize(&pm1);
    SSFBNZeroize(&qm1);
    SSFBNZeroize(&g);
    SSFBNZeroize(&lambda);
    SSFBNZeroize(&pm1Div);
    SSFBNZeroize(&prod);
    SSFBNZeroize(&rem);
    return ok;
}

#if SSF_CONFIG_RSA_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to _SSFRSAKeyGenDerive.                                                       */
/* --------------------------------------------------------------------------------------------- */
bool _SSFRSAKeyGenDeriveTest(uint16_t nLimbs, const SSFBN_t *p, const SSFBN_t *q, SSFBN_t *dOut,
                             SSFBN_t *dpOut, SSFBN_t *dqOut)
{
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(dOut != NULL);
    SSF_REQUIRE(dpOut != NULL);
    SSF_REQUIRE(dqOut != NULL);

    return _SSFRSAKeyGenDerive(nLimbs, p, q, dOut, dpOut, dqOut);
}
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* KeyGen stage 3: n = p * q, then encode (n, e) and (n, e, d, p, q, dp, dq, qInv) as DER.       */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its locals stay off the frame earlier stages run below; the caller scrubs it */
SSF_NOINLINE
static bool _SSFRSAKeyGenEncode(uint16_t nLimbs, const SSFBN_t *d, const SSFBN_t *p,
                                const SSFBN_t *q, const SSFBN_t *dp, const SSFBN_t *dq,
                                const SSFBN_t *qInv, uint8_t *privKeyDerOut, size_t privKeyDerSize,
                                size_t *privKeyDerLenOut, uint8_t *pubKeyDerOut,
                                size_t pubKeyDerSize, size_t *pubKeyDerLenOut)
{
    SSFBN_DEFINE(n, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);

    SSF_REQUIRE(nLimbs > 0u);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(dp != NULL);
    SSF_REQUIRE(dq != NULL);
    SSF_REQUIRE(qInv != NULL);
    SSF_REQUIRE(privKeyDerOut != NULL);
    SSF_REQUIRE(privKeyDerLenOut != NULL);
    SSF_REQUIRE(pubKeyDerOut != NULL);
    SSF_REQUIRE(pubKeyDerLenOut != NULL);

    /* n = p * q: two half-width primes give exactly nLimbs limbs */
    SSFBNMul(&n, p, q);
    SSF_ENSURE(n.len == nLimbs);

    SSFBNSetUint32(&e, 65537u, SSF_RSA_E_LIMBS);

    if (!_SSFRSAPubKeyEncode(&n, &e, pubKeyDerOut, pubKeyDerSize, pubKeyDerLenOut)) return false;
    if (!_SSFRSAPrivKeyEncode(&n, &e, d, p, q, dp, dq, qInv,
                              privKeyDerOut, privKeyDerSize, privKeyDerLenOut)) return false;
    return true;
}

/* Cap on prime+derive retry budget (guards against pathological loops). */
#define SSF_RSA_KEYGEN_FIPS_MAX_ATTEMPTS (8u)

#if SSF_CONFIG_RSA_UNIT_TEST == 1
/* Test-only hook: may alter the encoded private key before the pairwise consistency test */
void (*_ssfrsaKeyGenPCTTestHook)(uint8_t *privDer, size_t privDerLen) = NULL;
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Internal: pairwise consistency test (SP 800-56B, FIPS 140-3): CRT private op on c = 2.        */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its frame and the private operation's run below KeyGen's, scrubbed here */
SSF_NOINLINE
static bool _SSFRSAKeyGenPCT(const uint8_t *privDer, size_t privDerLen)
{
    SSFBN_DEFINE(n, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);
    SSFBN_DEFINE(p, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(q, SSF_RSA_MAX_HALF_LIMBS);
    _SSFRSAIntRef_t dp;
    _SSFRSAIntRef_t dq;
    _SSFRSAIntRef_t qInv;
    uint8_t io[SSF_RSA_MAX_KEY_BYTES];
    uint16_t nLimbs;
    size_t keyBytes;
    bool ok = false;

    SSF_REQUIRE(privDer != NULL);
    SSF_REQUIRE(privDerLen > 0u);

    /* Does the key decode as signing would decode it? */
    if (_SSFRSAPrivKeyDecode(privDer, privDerLen, &n, &e, NULL, &p, &q, &dp, &dq, &qInv,
                             &nLimbs))
    {
        /* Yes, c = 2 as a modulus-width big-endian value, then c^d mod n checked against e */
        keyBytes = (SSFBNBitLen(&n) + 7u) / 8u;
        memset(io, 0, keyBytes);
        io[keyBytes - 1u] = 2u;
        ok = _SSFRSAPrivateOpCRT(io, keyBytes, nLimbs, &n, &e, &p, &q, &dp, &dq, &qInv);
    }

    SSFBNZeroize(&p);
    SSFBNZeroize(&q);
    _SSFRSASecureWipe(io, sizeof(io));
    _SSFRSAStackScrub();
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: generates and encodes a key pair (KeyGen without its consistency test).             */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its frame (the key's bignums) is gone before the consistency test runs */
SSF_NOINLINE
static bool _SSFRSAKeyGenCore(uint16_t bits, uint8_t *privKeyDerOut, size_t privKeyDerSize,
                              size_t *privKeyDerLenOut, uint8_t *pubKeyDerOut,
                              size_t pubKeyDerSize, size_t *pubKeyDerLenOut)
{
    SSFBN_DEFINE(p, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(q, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(d, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(dp, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(dq, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(qInv, SSF_RSA_MAX_HALF_LIMBS);
    uint16_t nLimbs;
    uint16_t halfBits;
    uint32_t attempts;
    bool ok = false;

    SSF_REQUIRE(privKeyDerOut != NULL);
    SSF_REQUIRE(pubKeyDerOut != NULL);
    SSF_REQUIRE(privKeyDerLenOut != NULL);
    SSF_REQUIRE(pubKeyDerLenOut != NULL);
    {
        bool bitsOk = false;
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
        if (bits == 2048u) bitsOk = true;
#endif
#if SSF_RSA_CONFIG_ENABLE_3072 == 1
        if (bits == 3072u) bitsOk = true;
#endif
#if SSF_RSA_CONFIG_ENABLE_4096 == 1
        if (bits == 4096u) bitsOk = true;
#endif
        SSF_REQUIRE(bitsOk);
    }
    SSF_REQUIRE(privKeyDerSize >= SSF_RSA_MAX_PRIV_KEY_DER_SIZE);
    SSF_REQUIRE(pubKeyDerSize >= SSF_RSA_MAX_PUB_KEY_DER_SIZE);

    halfBits = bits / 2u;
    ok = false;

    /* FIPS 186-5 A.1.1: new p, q and d while any key-pair criterion below fails. */
    for (attempts = 0u; attempts < SSF_RSA_KEYGEN_FIPS_MAX_ATTEMPTS; attempts++)
    {
        /* Did prime generation fail hard (no entropy, etc.)? (no retry) */
        if (!_SSFRSAKeyGenPrimes(bits, &p, &q, &nLimbs)) goto cleanup;

        /* Is |p - q| <= 2^(halfBits - 100) (FIPS 186-5 A.1.3 step 5.5)? */
        if (!SSFRSAFipsPrimeDistanceOK(&p, &q, halfBits)) continue;

        /* Did deriving d fail? (retriable: fresh primes give a fresh lambda(n)) */
        if (!_SSFRSAKeyGenDerive(nLimbs, &p, &q, &d, &dp, &dq)) continue;

        /* Is q not invertible mod p? (constant-time safegcd, run here off Derive's frame) */
        if (!SSFBNModInvCT(&qInv, &q, &p)) continue;

        /* Is d <= 2^halfBits (FIPS 186-5 A.1.1, the Wiener-attack bound)? */
        if (!SSFRSAFipsDLowerBoundOK(&d, halfBits)) continue;

        ok = true;
        break;
    }
    /* Did every attempt fail? */
    if (!ok) goto cleanup;

    /* Did the encoding fail? */
    if (!_SSFRSAKeyGenEncode(nLimbs, &d, &p, &q, &dp, &dq, &qInv,
                             privKeyDerOut, privKeyDerSize, privKeyDerLenOut,
                             pubKeyDerOut, pubKeyDerSize, pubKeyDerLenOut))
    {
        /* Yes, report failure */
        ok = false;
        goto cleanup;
    }

cleanup:
    /* Wipe every secret-bearing local on every return path; then scrub deeper frames. */
    SSFBNZeroize(&d);
    SSFBNZeroize(&p);
    SSFBNZeroize(&q);
    SSFBNZeroize(&dp);
    SSFBNZeroize(&dq);
    SSFBNZeroize(&qInv);
    _SSFRSAStackScrubKeyGen();
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* If keypair is generated, writes DER privKey and pubKey, returns true, else false.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSAKeyGen(uint16_t bits, uint8_t *privKeyDerOut, size_t privKeyDerSize,
                  size_t *privKeyDerLenOut, uint8_t *pubKeyDerOut, size_t pubKeyDerSize,
                  size_t *pubKeyDerLenOut)
{
    SSF_REQUIRE(privKeyDerOut != NULL);
    SSF_REQUIRE(privKeyDerLenOut != NULL);
    SSF_REQUIRE(pubKeyDerOut != NULL);
    SSF_REQUIRE(pubKeyDerLenOut != NULL);
    SSF_REQUIRE(privKeyDerSize >= SSF_RSA_MAX_PRIV_KEY_DER_SIZE);
    SSF_REQUIRE(pubKeyDerSize >= SSF_RSA_MAX_PUB_KEY_DER_SIZE);

    /* The encoder counts in 32 bits, so give it no more than the largest key needs */
    privKeyDerSize = SSF_RSA_MAX_PRIV_KEY_DER_SIZE;
    pubKeyDerSize = SSF_RSA_MAX_PUB_KEY_DER_SIZE;

    /* Was no key pair generated? */
    if (!_SSFRSAKeyGenCore(bits, privKeyDerOut, privKeyDerSize, privKeyDerLenOut, pubKeyDerOut,
                           pubKeyDerSize, pubKeyDerLenOut))
    {
        /* Yes, nothing to test */
        return false;
    }

#if SSF_CONFIG_RSA_UNIT_TEST == 1
    /* Is a test injecting a fault into the encoded key? */
    if (_ssfrsaKeyGenPCTTestHook != NULL)
    {
        /* Yes, let it */
        _ssfrsaKeyGenPCTTestHook(privKeyDerOut, *privKeyDerLenOut);
    }
#endif

    /* Does the encoded key fail the pairwise consistency test (a fault or a bug)? */
    if (!_SSFRSAKeyGenPCT(privKeyDerOut, *privKeyDerLenOut))
    {
        /* Yes, return nothing usable */
        _SSFRSASecureWipe(privKeyDerOut, privKeyDerSize);
        _SSFRSASecureWipe(pubKeyDerOut, pubKeyDerSize);
        *privKeyDerLenOut = 0u;
        *pubKeyDerLenOut = 0u;
        return false;
    }
    return true;
}
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

#if (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1)
/* --------------------------------------------------------------------------------------------- */
/* Returns true if [a, a + aLen) and [b, b + bLen) share no byte.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSANoOverlap(const uint8_t *a, size_t aLen, const uint8_t *b, size_t bLen)
{
    uintptr_t ua = (uintptr_t)a;
    uintptr_t ub = (uintptr_t)b;

    return ((ua + aLen) <= ub) || ((ub + bLen) <= ua);
}
#endif /* (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) || (SSF_RSA_CONFIG_ENABLE_PSS == 1) */

#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
/* --------------------------------------------------------------------------------------------- */
/* Internal: EMSA-PKCS1-v1_5 encoding of hashVal into emOut[0 .. emLen); false if too short.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFRSAEmsaPkcs1Encode(SSFRSAHash_t hash, const uint8_t *hashVal, size_t hashLen,
                                   uint8_t *emOut, size_t emLen)
{
    const uint8_t *diPrefix;
    size_t tLen;
    size_t psLen;

    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));
    SSF_REQUIRE(hashVal != NULL);
    SSF_REQUIRE(hashLen == _SSFRSAGetHashSize(hash));
    SSF_REQUIRE(emOut != NULL);

    switch (hash)
    {
    case SSF_RSA_HASH_SHA256: diPrefix = _SSFRSADigestInfoSHA256; break;
    case SSF_RSA_HASH_SHA384: diPrefix = _SSFRSADigestInfoSHA384; break;
    case SSF_RSA_HASH_SHA512: diPrefix = _SSFRSADigestInfoSHA512; break;
    default: return false;
    }

    /* PS must be at least 8 bytes (RFC 8017 Section 9.2). */
    tLen = SSF_RSA_DIGEST_INFO_PREFIX_LEN + hashLen;
    /* Is EM too short for T and 8 bytes of PS? */
    if (emLen < (tLen + 11u)) return false;
    psLen = (emLen - tLen) - 3u;

    /* The hash goes in first, by memmove, so hashVal may lie inside emOut. */
    memmove(&emOut[(3u + psLen) + SSF_RSA_DIGEST_INFO_PREFIX_LEN], hashVal, hashLen);

    /* EM = 0x00 || 0x01 || PS(0xFF...) || 0x00 || T. */
    emOut[0] = 0x00u;
    emOut[1] = 0x01u;
    memset(&emOut[2], 0xFF, psLen);
    emOut[2u + psLen] = 0x00u;
    memcpy(&emOut[3u + psLen], diPrefix, SSF_RSA_DIGEST_INFO_PREFIX_LEN);
    return true;
}

#if SSF_CONFIG_RSA_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to _SSFRSAEmsaPkcs1Encode.                                                    */
/* --------------------------------------------------------------------------------------------- */
bool _SSFRSAEmsaPkcs1EncodeTest(SSFRSAHash_t hash, const uint8_t *hashVal, size_t hashLen,
                                uint8_t *emOut, size_t emLen)
{
    SSF_REQUIRE(hashVal != NULL);
    SSF_REQUIRE(emOut != NULL);

    return _SSFRSAEmsaPkcs1Encode(hash, hashVal, hashLen, emOut, emLen);
}
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* If RSASSA-PKCS1-v1_5 sign succeeds, writes sigOut and sigLenOut, returns true, else false.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSASignPKCS1(const uint8_t *privKeyDer, size_t privKeyDerLen, SSFRSAHash_t hash,
                     const uint8_t *hashVal, size_t hashLen, uint8_t *sigOut, size_t sigSize,
                     size_t *sigLenOut)
{
    SSFBN_DEFINE(n, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);
    SSFBN_DEFINE(p, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(q, SSF_RSA_MAX_HALF_LIMBS);
    _SSFRSAIntRef_t dp;   /* dp, dq, qInv stay in privKeyDer until the private operation */
    _SSFRSAIntRef_t dq;
    _SSFRSAIntRef_t qInv;
    uint16_t nLimbs;
    size_t keyBytes = 0u;
    size_t hLen;
    uint8_t *em = sigOut; /* EM is built in sigOut, then replaced by the signature */
    bool emBuilt = false;
    bool ok = false;

    SSF_REQUIRE(privKeyDer != NULL);
    SSF_REQUIRE(hashVal != NULL);
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigLenOut != NULL);
    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));
    SSF_REQUIRE(_SSFRSANoOverlap(privKeyDer, privKeyDerLen, sigOut, sigSize));

    hLen = _SSFRSAGetHashSize(hash);
    SSF_REQUIRE(hashLen == hLen);

    /* An empty key is malformed DER, not a contract failure */
    if (privKeyDerLen == 0u) return false;

    /* d is not imported (CRT); dp, dq, qInv are width-checked here, read later from privKeyDer */
    if (!_SSFRSAPrivKeyDecode(privKeyDer, privKeyDerLen, &n, &e, NULL,
                              &p, &q, &dp, &dq, &qInv, &nLimbs)) goto cleanup;
    if (!_SSFRSASignKeyOK(&n, &e)) goto cleanup;

    keyBytes = (SSFBNBitLen(&n) + 7u) / 8u;
    /* Is sigOut smaller than the key? */
    if (sigSize < keyBytes) goto cleanup;

    /* Build EM in sigOut (sigSize >= keyBytes); hashVal may lie inside sigOut */
    if (!_SSFRSAEmsaPkcs1Encode(hash, hashVal, hLen, em, keyBytes)) goto cleanup;
    emBuilt = true;

    /* Private-key operation on EM, in place in sigOut (it verifies its own result). */
    if (!_SSFRSAPrivateOpCRT(em, keyBytes, nLimbs, &n, &e, &p, &q, &dp, &dq, &qInv)) goto cleanup;
    *sigLenOut = keyBytes;
    ok = true;

cleanup:
    /* Wipe every BN local that touched the private key; scrub deeper-stack from CRT primitive. */
    SSFBNZeroize(&p);
    SSFBNZeroize(&q);
    /* Did the call fail after EM was built in sigOut? */
    if ((!ok) && emBuilt)
    {
        /* Yes, wipe it from sigOut */
        _SSFRSASecureWipe(sigOut, keyBytes);
    }
    _SSFRSAStackScrub();
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* If RSASSA-PKCS1-v1_5 signature verifies returns true, else false.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSAVerifyPKCS1(const uint8_t *pubKeyDer, size_t pubKeyDerLen, SSFRSAHash_t hash,
                       const uint8_t *hashVal, size_t hashLen, const uint8_t *sig, size_t sigLen)
{
    SSFBNMONT_DEFINE(ctx, SSF_RSA_MAX_N_LIMBS); /* mod: the modulus; rr: the recovered EM */
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);
    SSFBN_DEFINE(s, SSF_RSA_MAX_N_LIMBS);       /* the signature; the expected EM */
    uint16_t keyLimbs;
    size_t keyBytes;
    size_t hLen;
    uint8_t em[SSF_RSA_MAX_KEY_BYTES];

    SSF_REQUIRE(pubKeyDer != NULL);
    SSF_REQUIRE(hashVal != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));

    hLen = _SSFRSAGetHashSize(hash);
    SSF_REQUIRE(hashLen == hLen);

    /* An empty key is malformed DER, not a contract failure */
    if (pubKeyDerLen == 0u) return false;

    /* The modulus is decoded straight into the Montgomery context */
    if (!_SSFRSAPubKeyDecode(pubKeyDer, pubKeyDerLen, &ctx.mod, &e, &keyLimbs)) return false;
    if (!_SSFRSAVerifyKeyOK(&ctx.mod, &e)) return false;

    keyBytes = (SSFBNBitLen(&ctx.mod) + 7u) / 8u;
    /* Is the signature other than the key's length? */
    if (sigLen != keyBytes) return false;

    /* Import signature and perform public-key operation; the recovered EM is in ctx.rr */
    SSFBNFromBytes(&s, sig, sigLen, keyLimbs);
    if (!_SSFRSAPublicOp(&ctx, &s, &e)) return false;

    /* Build expected EM and import it over s, which is no longer needed */
    if (!_SSFRSAEmsaPkcs1Encode(hash, hashVal, hLen, em, keyBytes)) return false;
    if (!SSFBNFromBytes(&s, em, keyBytes, keyLimbs)) return false;

    /* The whole recovered EM must equal the expected EM. */
    return (SSFBNCmp(&ctx.rr, &s) == 0);
}
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */

/* --------------------------------------------------------------------------------------------- */
/* Internal: XORs the MGF1 mask (RFC 8017 Appendix B.2.1) of seed into bufInOut[0 .. bufLen).    */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
static void _SSFRSAMGF1Xor(SSFRSAHash_t hash, const uint8_t *seed, size_t seedLen,
                           uint8_t *bufInOut, size_t bufLen)
{
    uint32_t counter = 0;
    size_t generated = 0;
    size_t hLen;

    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));
    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE(bufInOut != NULL);

    hLen = _SSFRSAGetHashSize(hash);

    while (generated < bufLen)
    {
        uint8_t hashOut[64];
        uint8_t cBuf[4];
        size_t toCopy;
        size_t k;

        cBuf[0] = (uint8_t)((counter >> 24) & 0xFFu);
        cBuf[1] = (uint8_t)((counter >> 16) & 0xFFu);
        cBuf[2] = (uint8_t)((counter >> 8) & 0xFFu);
        cBuf[3] = (uint8_t)(counter & 0xFFu);

        /* Hash(seed || counter) */
        _SSFRSAHashBeginUpdateEnd(hash, seed, seedLen, cBuf, 4, hashOut, sizeof(hashOut));

        toCopy = bufLen - generated;
        /* Is more than one hash output left to mask? */
        if (toCopy > hLen) toCopy = hLen;
        for (k = 0; k < toCopy; k++) bufInOut[generated + k] ^= hashOut[k];
        generated += toCopy;
        counter++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* If RSASSA-PSS sign succeeds, writes sigOut and sigLenOut, returns true, else false.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSASignPSS(const uint8_t *privKeyDer, size_t privKeyDerLen, SSFRSAHash_t hash,
                   const uint8_t *hashVal, size_t hashLen, uint8_t *sigOut, size_t sigSize,
                   size_t *sigLenOut)
{
    SSFBN_DEFINE(n, SSF_RSA_MAX_N_LIMBS);
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);
    SSFBN_DEFINE(p, SSF_RSA_MAX_HALF_LIMBS);
    SSFBN_DEFINE(q, SSF_RSA_MAX_HALF_LIMBS);
    _SSFRSAIntRef_t dp;   /* dp, dq, qInv stay in privKeyDer until the private operation */
    _SSFRSAIntRef_t dq;
    _SSFRSAIntRef_t qInv;
    uint16_t nLimbs;
    size_t keyBytes = 0u;
    size_t emBits;
    size_t emLen;
    size_t hLen;
    size_t sLen;
    size_t dbLen;
    uint8_t salt[64];
    uint8_t mPrime[8 + 64 + 64];
    uint8_t H[64];
    uint8_t *em = sigOut; /* EM is built in sigOut, then replaced by the signature */
    bool emBuilt = false;
    bool ok = false;

    SSF_REQUIRE(privKeyDer != NULL);
    SSF_REQUIRE(hashVal != NULL);
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigLenOut != NULL);
    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));
    SSF_REQUIRE(_SSFRSANoOverlap(privKeyDer, privKeyDerLen, sigOut, sigSize));

    hLen = _SSFRSAGetHashSize(hash);
    SSF_REQUIRE(hashLen == hLen);

    /* An empty key is malformed DER, not a contract failure */
    if (privKeyDerLen == 0u) return false;

    /* The salt is as long as the hash */
    sLen = hLen;

    /* d is not imported (CRT); dp, dq, qInv are width-checked here, read later from privKeyDer */
    if (!_SSFRSAPrivKeyDecode(privKeyDer, privKeyDerLen, &n, &e, NULL,
                              &p, &q, &dp, &dq, &qInv, &nLimbs)) goto cleanup;
    if (!_SSFRSASignKeyOK(&n, &e)) goto cleanup;

    emBits = SSFBNBitLen(&n) - 1u;
    emLen = (emBits + 7u) / 8u;
    keyBytes = (SSFBNBitLen(&n) + 7u) / 8u;

    /* Is EM too short for H, the salt and two bytes (RFC 8017 9.1.1 step 3)? */
    if (emLen < ((hLen + sLen) + 2u)) goto cleanup;
    /* Is sigOut smaller than the key? */
    if (sigSize < keyBytes) goto cleanup;

    dbLen = (emLen - hLen) - 1u;

    /* Generate random salt (sLen <= 64 bytes, so the uint16_t cast cannot truncate). */
    if (!SSFPortGetEntropy(salt, (uint16_t)sLen)) goto cleanup;

    /* M' = (0x)00 00 00 00 00 00 00 00 || mHash || salt */
    memset(mPrime, 0, 8);
    memcpy(&mPrime[8], hashVal, hLen);
    memcpy(&mPrime[8u + hLen], salt, sLen);

    /* H = Hash(M') */
    _SSFRSAHashBeginUpdateEnd(hash, mPrime, (8u + hLen) + sLen, NULL, 0, H, sizeof(H));

    /* DB = PS || 0x01 || salt, where PS = emLen - hLen - sLen - 2 zero bytes */
    emBuilt = true;
    memset(em, 0, dbLen);
    em[(dbLen - sLen) - 1u] = 0x01u;
    memcpy(&em[dbLen - sLen], salt, sLen);

    /* maskedDB = DB XOR MGF1(H, dbLen), in place */
    _SSFRSAMGF1Xor(hash, H, hLen, em, dbLen);

    /* Clear top bits: set the leftmost 8*emLen - emBits bits of maskedDB to zero */
    {
        uint8_t topMask = (uint8_t)(0xFFu >> ((8u * emLen) - emBits));
        em[0] &= topMask;
    }

    /* EM = maskedDB || H || 0xBC */
    memcpy(&em[dbLen], H, hLen);
    em[emLen - 1u] = 0xBCu;

    /* Is EM shorter than the modulus? */
    if (emLen < keyBytes)
    {
        /* Yes, left-pad EM with zeros to keyBytes */
        memmove(&em[keyBytes - emLen], em, emLen);
        memset(em, 0, keyBytes - emLen);
    }

    /* Private-key operation on EM, in place in sigOut (it verifies its own result). */
    if (!_SSFRSAPrivateOpCRT(em, keyBytes, nLimbs, &n, &e, &p, &q, &dp, &dq, &qInv)) goto cleanup;
    *sigLenOut = keyBytes;
    ok = true;

cleanup:
    SSFBNZeroize(&p);
    SSFBNZeroize(&q);
    /* Wipe salt, mPrime (hash+salt), H. */
    _SSFRSASecureWipe(salt, sizeof(salt));
    _SSFRSASecureWipe(mPrime, sizeof(mPrime));
    _SSFRSASecureWipe(H, sizeof(H));
    /* Did the call fail after EM was built in sigOut? */
    if ((!ok) && emBuilt)
    {
        /* Yes, wipe it from sigOut */
        _SSFRSASecureWipe(sigOut, keyBytes);
    }
    _SSFRSAStackScrub();
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: sig^e mod n to emOut as *keyBytesOut BE bytes; false if malformed or EM cannot fit. */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so the bignums are off SSFRSAVerifyPSS's frame while it hashes (MGF1, H') */
SSF_NOINLINE
static bool _SSFRSAPSSRecoverEM(const uint8_t *pubKeyDer, size_t pubKeyDerLen, const uint8_t *sig,
                                size_t sigLen, size_t emLenMin, uint8_t *emOut,
                                size_t *keyBytesOut, size_t *emBitsOut)
{
    SSFBNMONT_DEFINE(ctx, SSF_RSA_MAX_N_LIMBS); /* mod: the modulus; rr: the recovered EM */
    SSFBN_DEFINE(e, SSF_RSA_E_LIMBS);
    SSFBN_DEFINE(s, SSF_RSA_MAX_N_LIMBS);       /* the signature */
    uint16_t keyLimbs;

    SSF_REQUIRE(pubKeyDer != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(emOut != NULL);
    SSF_REQUIRE(keyBytesOut != NULL);
    SSF_REQUIRE(emBitsOut != NULL);

    /* The modulus is decoded straight into the Montgomery context; failures here are public */
    if (!_SSFRSAPubKeyDecode(pubKeyDer, pubKeyDerLen, &ctx.mod, &e, &keyLimbs)) return false;
    if (!_SSFRSAVerifyKeyOK(&ctx.mod, &e)) return false;

    *emBitsOut = (size_t)SSFBNBitLen(&ctx.mod) - 1u;
    *keyBytesOut = ((size_t)SSFBNBitLen(&ctx.mod) + 7u) / 8u;

    /* Is the signature other than the key's length? */
    if (sigLen != *keyBytesOut) return false;
    /* Is the modulus too short for an emLenMin-byte EM? */
    if (((*emBitsOut + 7u) / 8u) < emLenMin) return false;

    /* Import signature and perform public-key operation; the recovered EM is in ctx.rr */
    SSFBNFromBytes(&s, sig, sigLen, keyLimbs);
    if (!_SSFRSAPublicOp(&ctx, &s, &e)) return false;

    /* Export EM: it is below n, so it fits keyBytes */
    return SSFBNToBytes(&ctx.rr, emOut, *keyBytesOut);
}

/* --------------------------------------------------------------------------------------------- */
/* If RSASSA-PSS signature verifies returns true, else false.                                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSAVerifyPSS(const uint8_t *pubKeyDer, size_t pubKeyDerLen, SSFRSAHash_t hash,
                     const uint8_t *hashVal, size_t hashLen, size_t saltLen,
                     const uint8_t *sig, size_t sigLen)
{
    size_t keyBytes;
    size_t emBits;
    size_t emLen;
    size_t hLen;
    size_t sLen;
    size_t dbLen;
    uint8_t emFull[SSF_RSA_MAX_KEY_BYTES];
    uint8_t *em;
    uint8_t H[64];
    uint8_t HPrime[64];
    uint8_t mPrime[8 + 64 + 64];
    size_t i;
    uint8_t topMask;
    uint8_t diff;

    SSF_REQUIRE(pubKeyDer != NULL);
    SSF_REQUIRE(hashVal != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));

    hLen = _SSFRSAGetHashSize(hash);
    SSF_REQUIRE(hashLen == hLen);
    SSF_REQUIRE(saltLen <= hLen);

    /* An empty key is malformed DER, not a contract failure */
    if (pubKeyDerLen == 0u) return false;

    sLen = saltLen;

    /* EM = sig^e mod n as keyBytes bytes in emFull; its failures depend only on public values */
    if (!_SSFRSAPSSRecoverEM(pubKeyDer, pubKeyDerLen, sig, sigLen, (hLen + sLen) + 2u, emFull,
                             &keyBytes, &emBits)) return false;
    emLen = (emBits + 7u) / 8u;
    dbLen = (emLen - hLen) - 1u;

    /* CT structural checks: fold every divergence into `diff`; run all stages unconditionally. */
    diff = 0u;

    /* Bytes ahead of the emLen window must be zero (RFC 8017) */
    for (i = 0; i < (keyBytes - emLen); i++) diff |= emFull[i];
    em = &emFull[keyBytes - emLen];
    topMask = (uint8_t)(0xFFu >> ((8u * emLen) - emBits));

    /* Trailer byte must be 0xBC. */
    diff |= (uint8_t)(em[emLen - 1u] ^ 0xBCu);

    /* Top (emBits-aligned) bits of em[0] must be zero. */
    diff |= (uint8_t)(em[0] & ~topMask);

    /* Extract H, derive the MGF1 mask, unmask DB -- all unconditional. */
    memcpy(H, &em[dbLen], hLen);
    _SSFRSAMGF1Xor(hash, H, hLen, em, dbLen);
    em[0] &= topMask;

    /* DB = PS(zeros) || 0x01 || salt; accumulate via XOR-into-diff (branchless). */
    for (i = 0; i < ((dbLen - sLen) - 1u); i++) diff |= em[i];
    diff |= (uint8_t)(em[(dbLen - sLen) - 1u] ^ 0x01u);

    /* M' = 00 00 00 00 00 00 00 00 || mHash || salt -- unconditional. */
    memset(mPrime, 0, 8);
    memcpy(&mPrime[8], hashVal, hLen);
    memcpy(&mPrime[8u + hLen], &em[dbLen - sLen], sLen);

    /* H' = Hash(M'). */
    _SSFRSAHashBeginUpdateEnd(hash, mPrime, (8u + hLen) + sLen, NULL, 0, HPrime, sizeof(HPrime));

    /* Fold H vs H' comparison into the same accumulator. */
    for (i = 0; i < hLen; i++) diff |= (uint8_t)(H[i] ^ HPrime[i]);

    return (diff == 0u);
}
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */

#endif /* SSF_RSA_ANY_ENABLED == 1 */

