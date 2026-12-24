/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsha2_ut.c                                                                                  */
/* Unit test for SHA2.                                                                           */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2021 Supurloop Software LLC                                                         */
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
#include "ssfsha2.h"
#include "ssfassert.h"

/* Cross-validate SHA-2 against OpenSSL when libcrypto is linked; otherwise the KATs carry it */
#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_SHA2_UNIT_TEST == 1)
#define SSF_SHA2_OSSL_VERIFY 1
#else
#define SSF_SHA2_OSSL_VERIFY 0
#endif

#if SSF_SHA2_OSSL_VERIFY == 1
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

#if SSF_CONFIG_SHA2_UNIT_TEST == 1

#define RFC_KAT_SHA2
#include "rfc_kat.h"

#if SSF_SHA2_OSSL_VERIFY == 1

/* Tag for one of the SHA-2 variants. */
typedef enum {
    _SHA2_VAR_224 = 0,
    _SHA2_VAR_256,
    _SHA2_VAR_384,
    _SHA2_VAR_512,
    _SHA2_VAR_512_224,
    _SHA2_VAR_512_256,
    _SHA2_VAR_COUNT
} _SHA2Variant_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the OpenSSL EVP_MD for variant v.                                                     */
/* --------------------------------------------------------------------------------------------- */
static const EVP_MD *_OSSLSHA2Md(_SHA2Variant_t v)
{
    switch (v)
    {
        case _SHA2_VAR_224:     return EVP_sha224();
        case _SHA2_VAR_256:     return EVP_sha256();
        case _SHA2_VAR_384:     return EVP_sha384();
        case _SHA2_VAR_512:     return EVP_sha512();
        case _SHA2_VAR_512_224: return EVP_sha512_224();
        case _SHA2_VAR_512_256: return EVP_sha512_256();
        default: SSF_ASSERT(0); return NULL;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the digest size in bytes of variant v.                                                */
/* --------------------------------------------------------------------------------------------- */
static size_t _SHA2HashSize(_SHA2Variant_t v)
{
    switch (v)
    {
        case _SHA2_VAR_224:     return SSF_SHA2_224_BYTE_SIZE;
        case _SHA2_VAR_256:     return SSF_SHA2_256_BYTE_SIZE;
        case _SHA2_VAR_384:     return SSF_SHA2_384_BYTE_SIZE;
        case _SHA2_VAR_512:     return SSF_SHA2_512_BYTE_SIZE;
        case _SHA2_VAR_512_224: return SSF_SHA2_512_224_BYTE_SIZE;
        case _SHA2_VAR_512_256: return SSF_SHA2_512_256_BYTE_SIZE;
        default: SSF_ASSERT(0); return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the SSF one-shot digest of in for variant v.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA2OneShot(_SHA2Variant_t v, const uint8_t *in, size_t inLen,
                            uint8_t *out, size_t outSize)
{
    switch (v)
    {
        case _SHA2_VAR_224:
            SSFSHA224((uint8_t *)in, (uint32_t)inLen, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_256:
            SSFSHA256((uint8_t *)in, (uint32_t)inLen, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_384:
            SSFSHA384((uint8_t *)in, (uint32_t)inLen, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_512:
            SSFSHA512((uint8_t *)in, (uint32_t)inLen, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_512_224:
            SSFSHA512_224((uint8_t *)in, (uint32_t)inLen, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_512_256:
            SSFSHA512_256((uint8_t *)in, (uint32_t)inLen, out, (uint32_t)outSize);
            break;
        default: SSF_ASSERT(0); break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the SSF incremental digest of in for variant v, split in two Updates mid-message.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA2Incremental(_SHA2Variant_t v, const uint8_t *in, size_t inLen,
                                uint8_t *out, size_t outSize)
{
    SSFSHA2_32Context_t c32;
    SSFSHA2_64Context_t c64;
    size_t mid = inLen / 2u;

    switch (v)
    {
        case _SHA2_VAR_224:
            SSFSHA224Begin(&c32);
            if (inLen > 0u) { SSFSHA224Update(&c32, in, (uint32_t)mid);
                              SSFSHA224Update(&c32, &in[mid], (uint32_t)(inLen - mid)); }
            SSFSHA224End(&c32, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_256:
            SSFSHA256Begin(&c32);
            if (inLen > 0u) { SSFSHA256Update(&c32, in, (uint32_t)mid);
                              SSFSHA256Update(&c32, &in[mid], (uint32_t)(inLen - mid)); }
            SSFSHA256End(&c32, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_384:
            SSFSHA384Begin(&c64);
            if (inLen > 0u) { SSFSHA384Update(&c64, in, (uint32_t)mid);
                              SSFSHA384Update(&c64, &in[mid], (uint32_t)(inLen - mid)); }
            SSFSHA384End(&c64, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_512:
            SSFSHA512Begin(&c64);
            if (inLen > 0u) { SSFSHA512Update(&c64, in, (uint32_t)mid);
                              SSFSHA512Update(&c64, &in[mid], (uint32_t)(inLen - mid)); }
            SSFSHA512End(&c64, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_512_224:
            SSFSHA512_224Begin(&c64);
            if (inLen > 0u) { SSFSHA512_224Update(&c64, in, (uint32_t)mid);
                              SSFSHA512_224Update(&c64, &in[mid], (uint32_t)(inLen - mid)); }
            SSFSHA512_224End(&c64, out, (uint32_t)outSize);
            break;
        case _SHA2_VAR_512_256:
            SSFSHA512_256Begin(&c64);
            if (inLen > 0u) { SSFSHA512_256Update(&c64, in, (uint32_t)mid);
                              SSFSHA512_256Update(&c64, &in[mid], (uint32_t)(inLen - mid)); }
            SSFSHA512_256End(&c64, out, (uint32_t)outSize);
            break;
        default: SSF_ASSERT(0); break;
    }
}

/* One-shot SHA-2 via EVP. */
static void _OSSLSHA2(_SHA2Variant_t v, const uint8_t *in, size_t inLen,
                      uint8_t *out, size_t outSize)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int outU = 0;

    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT(EVP_DigestInit_ex(ctx, _OSSLSHA2Md(v), NULL) == 1);
    if (inLen > 0u) SSF_ASSERT(EVP_DigestUpdate(ctx, in, inLen) == 1);
    SSF_ASSERT(EVP_DigestFinal_ex(ctx, out, &outU) == 1);
    SSF_ASSERT((size_t)outU == outSize);
    EVP_MD_CTX_free(ctx);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSF against OpenSSL for every variant across block and padding-overflow boundaries.    */
/* --------------------------------------------------------------------------------------------- */
static void _VerifySHA2AgainstOpenSSLRandom(void)
{
    static const _SHA2Variant_t variants[] = {
        _SHA2_VAR_224, _SHA2_VAR_256, _SHA2_VAR_384,
        _SHA2_VAR_512, _SHA2_VAR_512_224, _SHA2_VAR_512_256
    };
    static const size_t lens[] = {0u, 1u, 31u, 54u, 55u, 56u, 57u, 63u, 64u, 65u, 95u, 110u, 111u,
                                  112u, 113u, 119u, 120u, 127u, 128u, 129u, 191u, 192u, 256u,
                                  1024u, 4096u};
    uint8_t msg[4096];
    uint8_t hashSSF[SSF_SHA2_512_BYTE_SIZE];
    uint8_t hashSSFInc[SSF_SHA2_512_BYTE_SIZE];
    uint8_t hashOSSL[SSF_SHA2_512_BYTE_SIZE];
    size_t vIdx;
    size_t lIdx;
    int iter;

    for (vIdx = 0; vIdx < (sizeof(variants) / sizeof(variants[0])); vIdx++)
    {
        size_t hashSize = _SHA2HashSize(variants[vIdx]);

        for (lIdx = 0; lIdx < (sizeof(lens) / sizeof(lens[0])); lIdx++)
        {
            for (iter = 0; iter < 5; iter++)
            {
                size_t len = lens[lIdx];

                if (len > 0u) SSF_ASSERT(RAND_bytes(msg, (int)len) == 1);

                /* One-shots reject NULL in even when inLen == 0, so always pass msg */
                _SSFSHA2OneShot(variants[vIdx], msg, len, hashSSF, hashSize);
                _OSSLSHA2(variants[vIdx], msg, len, hashOSSL, hashSize);
                SSF_ASSERT(memcmp(hashSSF, hashOSSL, hashSize) == 0);

                _SSFSHA2Incremental(variants[vIdx], msg, len, hashSSFInc, hashSize);
                SSF_ASSERT(memcmp(hashSSFInc, hashOSSL, hashSize) == 0);
            }
        }
    }
}
#endif /* SSF_SHA2_OSSL_VERIFY */

static const uint8_t *_sha224MonteUT[] =
{
    (uint8_t *)"\xed\x2b\x70\xd5\x75\xd9\xd0\xb4\x19\x6a\xe8\x4a\x03\xee\xd9\x40"
               "\x05\x7e\xa8\x9c\xdd\x72\x9b\x95\xb7\xd4\xe6\xa5",
    (uint8_t *)"\xcd\x94\xd7\xda\x13\xc0\x30\x20\x8b\x2d\x0d\x78\xfc\xfe\x9e\xa2"
               "\x2f\xa8\x90\x6d\xf6\x6a\xa9\xa1\xf4\x2a\xfa\x70",
    (uint8_t *)"\x55\x58\x46\xe8\x84\x63\x36\x39\x56\x5d\x5e\x0c\x01\xdd\x93\xba"
               "\x58\xed\xb0\x1e\xe1\x8e\x68\xcc\xca\x28\xf7\xb8",
    (uint8_t *)"\x44\xd5\xf4\xa1\x79\xb3\x32\x31\xf2\x4c\xc2\x09\xed\x25\x42\xdd"
               "\xb9\x31\x39\x1f\x2a\x2d\x60\x4f\x80\xed\x46\x0b",
    (uint8_t *)"\x18\x67\x8e\x3c\x15\x1f\x05\xf9\x2a\x89\xfc\x5b\x2e\xc5\x6b\xfc"
               "\x6f\xaf\xa6\x6d\x73\xff\xc1\x93\x7f\xca\xb4\xd0",
    (uint8_t *)"\xb2\x85\xf8\x29\xb0\x49\x9f\xf4\x5f\x84\x54\xed\xa2\xd4\xe0\x99"
               "\x7b\x3f\x43\x8c\x27\x28\xf1\xa2\x5c\xfb\xb0\x5a",
    (uint8_t *)"\x20\x6d\x44\x2c\x66\x05\xbe\x0e\x67\x5b\x0e\xfc\x76\x24\x3c\x2f"
               "\x18\xf2\x26\x0a\x93\x37\x5f\xb3\x6e\x46\x96\x31",
    (uint8_t *)"\x1c\xd8\xea\x34\xd8\x48\x3b\x6a\x51\x3c\x52\xa7\x4e\x41\x6b\xac"
               "\x2f\x32\x2b\xba\xee\xe0\x2c\x6b\x0b\x05\xa7\x81",
    (uint8_t *)"\x00\xce\xe4\x80\x01\xfe\x84\x42\xef\x39\xc3\x43\x3e\xd0\x54\x73"
               "\x17\x9f\x34\x20\x5d\x33\x79\x40\xd4\xbf\xd3\xcd",
    (uint8_t *)"\xea\xd3\xad\x27\x81\x94\x01\x91\x2b\xc9\xab\xfd\xb5\x00\x37\x67"
               "\x2a\x3a\xed\x0e\x94\xfb\xaa\x1c\xc0\x56\x06\x21",
    (uint8_t *)"\x8f\x4d\xd5\xae\xf9\xce\xa8\x29\xd8\x80\x2f\xfc\xce\xd2\xe8\xed"
               "\x6b\x48\xac\x23\xbb\xfb\xb0\xfa\xe2\xfa\xd0\xfd",
};

static const uint8_t *_sha256MonteUT[] =
{
    (uint8_t *)"\x6d\x1e\x72\xad\x03\xdd\xeb\x5d\xe8\x91\xe5\x72\xe2\x39\x6f\x8d"
               "\xa0\x15\xd8\x99\xef\x0e\x79\x50\x31\x52\xd6\x01\x0a\x3f\xe6\x91",
    (uint8_t *)"\xe9\x3c\x33\x0a\xe5\x44\x77\x38\xc8\xaa\x85\xd7\x1a\x6c\x80\xf2"
               "\xa5\x83\x81\xd0\x58\x72\xd2\x6b\xdd\x39\xf1\xfc\xd4\xf2\xb7\x88",
    (uint8_t *)"\x2e\x78\xf8\xc8\x77\x2e\xa7\xc9\x33\x1d\x41\xed\x3f\x9c\xdf\x27"
               "\xd8\xf5\x14\xa9\x93\x42\xee\x76\x6e\xe3\xb8\xb0\xd0\xb1\x21\xc0",
    (uint8_t *)"\xd6\xa2\x3d\xff\x1b\x7f\x2e\xdd\xc1\xa2\x12\xf8\xa2\x18\x39\x75"
               "\x23\xa7\x99\xb0\x73\x86\xa3\x06\x92\xfd\x6f\xe9\xd2\xbf\x09\x44",
    (uint8_t *)"\xfb\x00\x99\xa9\x64\xfa\xd5\xa8\x8c\xf1\x29\x52\xf2\x99\x1c\xe2"
               "\x56\xa4\xac\x30\x49\xf3\xd3\x89\xc3\xb9\xe6\xc0\x0e\x58\x5d\xb4",
    (uint8_t *)"\xf9\xeb\xa2\xa4\xcf\x62\x63\x82\x6b\xea\xf6\x15\x00\x57\x84\x9e"
               "\xb9\x75\xa9\x51\x3c\x0b\x76\xec\xad\x0f\x1c\x19\xeb\xba\xd8\x9b",
    (uint8_t *)"\x3d\xdf\x05\xba\x8d\xfe\xc9\x82\x45\x1a\x3e\x9a\x97\x69\x5e\xa9"
               "\xcd\xb7\x09\x8c\x87\x7d\x0c\x2c\xd2\xc6\x4e\x58\xa8\x77\x54\xd9",
    (uint8_t *)"\x2c\xc3\xfe\x50\x1e\x3b\x2e\x33\xe6\x04\x07\xb0\xa2\x70\x25\x73"
               "\x5d\xd0\x4f\xd7\x62\x3b\xb4\xfc\xee\xeb\xae\x5c\xad\x67\xad\x4b",
    (uint8_t *)"\xc5\x34\x80\x2a\x45\x9b\x40\xc7\x92\xe1\xfa\x68\xe5\x4c\xea\xb6"
               "\x9e\x33\x3f\xbe\xee\xca\xd6\x5f\xb1\x24\xd2\xf3\xcc\x1f\x1f\xc1",
    (uint8_t *)"\x89\x86\xe9\x5d\x85\xe6\x48\x22\x28\x7c\x78\xcb\x7a\x71\x43\x39"
               "\x43\x13\x32\x18\x21\x07\x10\x9d\x57\x82\x77\x76\xc6\xcc\x93\x0e",
    (uint8_t *)"\x72\x36\x14\x01\xc6\x70\xd0\x7f\x11\x51\xa9\x5e\x2e\xe9\x14\x66"
               "\x5c\x2b\xdb\x12\x28\x58\x18\x33\xc7\xdc\x53\xb8\x9c\x01\xc9\x27",
};

static const uint8_t *_sha512MonteUT[] =
{
    (uint8_t *)"\x5c\x33\x7d\xe5\xca\xf3\x5d\x18\xed\x90\xb5\xcd\xdf\xce\x00\x1c"
               "\xa1\xb8\xee\x86\x02\xf3\x67\xe7\xc2\x4c\xcc\xa6\xf8\x93\x80\x2f"
               "\xb1\xac\xa7\xa3\xda\xe3\x2d\xcd\x60\x80\x0a\x59\x95\x9b\xc5\x40"
               "\xd6\x32\x37\x87\x6b\x79\x92\x29\xae\x71\xa2\x52\x6f\xbc\x52\xcd",
    (uint8_t *)"\xad\xa6\x9a\xdd\x00\x71\xb7\x94\x46\x3c\x88\x06\xa1\x77\x32\x67"
               "\x35\xfa\x62\x4b\x68\xab\x7b\xca\xb2\x38\x8b\x92\x76\xc0\x36\xe4"
               "\xea\xaf\xf8\x73\x33\xe8\x3c\x81\xc0\xbc\xa0\x35\x9d\x4a\xee\xbc"
               "\xbc\xfd\x31\x4c\x06\x30\xe0\xc2\xaf\x68\xc1\xfb\x19\xcc\x47\x0e",
    (uint8_t *)"\xef\x21\x9b\x37\xc2\x4a\xe5\x07\xa2\xb2\xb2\x6d\x1a\xdd\x51\xb3"
               "\x1f\xb5\x32\x7e\xb8\xc3\xb1\x9b\x88\x2f\xe3\x80\x49\x43\x3d\xbe"
               "\xcc\xd6\x3b\x3d\x5b\x99\xba\x23\x98\x92\x0b\xce\xfb\x8a\xca\x98"
               "\xcd\x28\xa1\xee\x5d\x2a\xaf\x13\x9c\xe5\x8a\x15\xd7\x1b\x06\xb4",
    (uint8_t *)"\xc3\xd5\x08\x7a\x62\xdb\x0e\x5c\x6f\x57\x55\xc4\x17\xf6\x90\x37"
               "\x30\x8c\xbc\xe0\xe5\x45\x19\xea\x5b\xe8\x17\x14\x96\xcc\x6d\x18"
               "\x02\x3b\xa1\x57\x68\x15\x3c\xfd\x74\xc7\xe7\xdc\x10\x32\x27\xe9"
               "\xee\xd4\xb0\xf8\x22\x33\x36\x2b\x2a\x7b\x1a\x2c\xbc\xda\x9d\xaf",
    (uint8_t *)"\xbb\x3a\x58\xf7\x11\x48\x11\x6e\x37\x75\x05\x46\x1d\x65\xd6\xc8"
               "\x99\x06\x48\x1f\xed\xfb\xcf\xe4\x81\xb7\xaa\x8c\xeb\x97\x7d\x25"
               "\x2b\x3f\xe2\x1b\xff\xf6\xe7\xfb\xf7\x57\x5c\xee\xcf\x59\x36\xbd"
               "\x63\x5e\x1c\xf5\x26\x98\xc3\x6e\xf6\x90\x8d\xdb\xd5\xb6\xae\x05",
    (uint8_t *)"\xb6\x8f\x0c\xd2\xd6\x35\x66\xb3\x93\x4a\x50\x66\x6d\xec\x6d\x62"
               "\xca\x1d\xb9\x8e\x49\xd7\x73\x30\x84\xc1\xf8\x6d\x91\xa8\xa0\x8c"
               "\x75\x6f\xa7\xec\xe8\x15\xe2\x09\x30\xdd\x7c\xb6\x63\x51\xba\xd8"
               "\xc0\x87\xc2\xf9\x4e\x87\x57\xcb\x98\xe7\xf4\xb8\x6b\x21\xa8\xa8",
    (uint8_t *)"\x93\x7d\x78\x56\xa8\x2a\x84\xc1\x63\xc7\x94\x17\xd0\x54\x0c\x47"
               "\xda\xaf\x9f\xfe\x66\x2c\x84\x37\x37\xdb\xbc\xbe\x5f\x86\x5b\xf6"
               "\xf4\x7a\x9d\x2b\xd1\x01\x29\xa4\xf4\x98\x07\x30\x94\x65\x3c\x32"
               "\x4a\x25\x19\xa1\xc7\x1a\xc1\x27\x9b\x16\x23\xff\x7d\x24\x64\x7a",
    (uint8_t *)"\xf8\xfb\xc0\x58\xc2\xb9\xf8\x41\x31\xc9\xde\xcf\xa5\x43\xa3\x5a"
               "\xde\x41\x58\x1f\x67\x03\x98\xef\xd6\x1b\x3a\xbf\xce\xd9\xc1\xcf"
               "\xcb\x53\x24\xf2\x37\x04\x87\xf9\xc5\x9a\x65\xbc\x66\x8e\xa5\x96"
               "\xc8\xd2\x2c\xe8\xa3\x30\x14\xdf\xad\x28\x35\x7f\xa7\xd0\x5f\x04",
    (uint8_t *)"\x4a\xb0\xc9\x48\x4f\xf5\xc3\x0f\xa6\x4a\xe6\xe8\x15\x10\xc5\xfe"
               "\xa5\x66\xea\xfb\x88\xf1\x75\xf8\xbc\x19\x10\x9f\x40\xfe\x80\x01"
               "\x4c\x8b\x77\xff\xf1\x0b\x87\x50\x77\x84\x29\xbf\x3c\x54\x97\xe4"
               "\xcb\x92\xd9\xb3\x00\x14\xf4\xcb\x97\x5d\xff\x2a\x45\x24\x4c\x28",
    (uint8_t *)"\x68\x51\x79\x39\x75\x54\xd2\x76\x51\x3d\x63\x02\x34\xa0\x34\x19"
               "\x80\x8c\x69\x8a\xbf\x26\x00\xd7\x49\x0a\xab\xb8\xe4\x55\xc6\xab"
               "\x6e\xa4\x12\xc7\x72\x9d\xc1\x40\xa7\x9d\xff\x66\x53\x3c\x69\x46"
               "\xcb\xe9\x0f\x9d\xa9\xed\x16\xe2\xe6\x29\xdb\x16\x51\xbe\xa8\x70",
    (uint8_t *)"\x33\x5e\x6e\x94\x1a\xb7\xda\xdf\xec\xdb\x74\xea\x6c\xb4\xe8\x58"
               "\x4b\x6e\x34\x08\x84\x1a\x33\xa6\xcf\x7f\xd6\xa6\x32\x94\xb1\x93"
               "\x0a\x60\x98\x32\x40\x31\x16\x72\xac\xac\x38\x40\xa9\x0e\x64\xcc"
               "\x36\x6c\xe7\x50\x81\xb2\x25\x26\x27\xe9\xc3\x11\x97\xeb\xad\x03",
};

static const uint8_t *_sha384MonteUT[] =
{
    (uint8_t *)"\xed\xff\x07\x25\x5c\x71\xb5\x4a\x9b\xea\xe5\x2c\xdf\xa0\x83\x56"
               "\x9a\x08\xbe\x89\x94\x9c\xbb\xa7\x3d\xdc\x8a\xcf\x42\x93\x59\xca"
               "\x5e\x5b\xe7\xa6\x73\x63\x3c\xa0\xd9\x70\x98\x48\xf5\x22\xa9\xdf",
    (uint8_t *)"\xe8\x1b\x86\xc4\x9a\x38\xfe\xdd\xfd\x18\x5f\x71\xca\x7d\xa6\x73"
               "\x2a\x05\x3e\xd4\xa2\x64\x0d\x52\xd2\x7f\x53\xf9\xf7\x64\x22\x65"
               "\x0b\x0e\x93\x64\x53\x01\xac\x99\xf8\x29\x5d\x6f\x82\x0f\x10\x35",
    (uint8_t *)"\x1d\x6b\xd2\x17\x13\xbf\xfd\x50\x94\x6a\x10\xc3\x9a\x77\x42\xd7"
               "\x40\xe8\xf2\x71\xf0\xc8\xf6\x43\xd4\xc9\x53\x75\x09\x4f\xd9\xbf"
               "\x29\xd8\x9e\xe6\x1a\x76\x05\x3f\x22\xe4\x4a\x4b\x05\x8a\x64\xed",
    (uint8_t *)"\x42\x51\x67\xb6\x6a\xe9\x65\xbd\x7d\x68\x51\x5b\x54\xeb\xfa\x16"
               "\xf3\x3d\x2b\xdb\x21\x47\xa4\xea\xc5\x15\xa7\x52\x24\xcd\x19\xce"
               "\xa5\x64\xd6\x92\x01\x7d\x2a\x1c\x41\xc1\xa3\xf6\x8b\xb5\xa2\x09",
    (uint8_t *)"\x9e\x74\x77\xff\xd4\xba\xad\x1f\xcc\xa0\x35\xf4\x68\x7b\x35\xed"
               "\x47\xa5\x78\x32\xfb\x27\xd1\x31\xeb\x80\x18\xfc\xb4\x1e\xdf\x4d"
               "\x5e\x25\x87\x44\x66\xd2\xe2\xd6\x1a\xe3\xac\xcd\xfc\x7a\xa3\x64",
    (uint8_t *)"\xd7\xb4\xd4\xe7\x79\xca\x70\xc8\xd0\x65\x63\x0d\xb1\xf9\x12\x8e"
               "\xe4\x3b\x4b\xde\x08\xa8\x1b\xce\x13\xd4\x86\x59\xb6\xef\x47\xb6"
               "\xcf\xc8\x02\xaf\x6d\x87\x56\xf6\xcd\x43\xc7\x09\xbb\x44\x5b\xab",
    (uint8_t *)"\xa0\x38\xea\xa9\x17\x72\xd4\x58\xa7\x33\x96\x12\xf6\xa9\x21\x4e"
               "\x65\x50\xf7\x8d\x58\x70\xd9\x1f\xa7\xa3\xdc\x1c\x23\x21\xe5\x11"
               "\x75\x9c\x15\x9a\x37\x14\x75\xdd\xa7\xad\x1f\xd7\xf5\x1a\xc8\x2b",
    (uint8_t *)"\x85\x52\xb4\xea\x2d\xa9\xf8\x55\xfc\xc7\x23\x0a\xc8\x8e\xcb\x1c"
               "\x3c\xb4\x84\x1c\xc2\x8e\x04\x95\xbf\x1a\xb9\x7d\x10\x0d\x4e\x4c"
               "\x60\xa1\xc5\x19\x49\xd2\x67\x23\x41\x5f\x56\x0d\xa2\x95\x1b\xb0",
    (uint8_t *)"\x66\x83\x38\xb2\xe6\x61\xd9\xe2\x5b\x79\x9d\x73\x29\xe5\x56\x29"
               "\xb6\x24\x16\xee\x4d\x42\xd2\xe5\x52\x45\xff\xe7\x09\x2e\x7a\xe4"
               "\xa3\xda\x69\x03\x94\x4d\x53\x2c\x2a\x88\xe4\x63\x2f\x9a\x4b\x36",
    (uint8_t *)"\xc4\x0c\xd1\x9c\xb7\x70\xb1\xfe\x81\x13\x5f\xcb\x92\x23\xff\xb9"
               "\xef\x50\x34\x0d\x13\x66\x06\x58\xba\x60\x65\x6a\x88\xf4\xea\x08"
               "\xee\x3b\x57\x26\x80\xe2\xb4\xab\xba\xf4\x39\x24\x86\xea\x58\x9a",
    (uint8_t *)"\x54\x0c\x15\x4e\x82\xb5\x79\x14\xab\xc0\x45\x29\x90\xab\xf9\x88"
               "\xe4\x6a\x2f\x65\xb4\x0f\x5e\x9e\xf8\x0a\x38\xc7\x43\x12\x93\xd5"
               "\xef\xa3\x1c\x7c\x83\xdf\x53\x45\xb0\x79\xad\x4e\x31\xb2\xc8\xb2",
};

static const uint8_t *_sha512_224MonteUT[] =
{
    (uint8_t *)"\x2e\x32\x5b\xf8\xc9\x8c\x0b\xe5\x44\x93\xd0\x4c\x32\x9e\x70\x63"
               "\x43\xae\xbe\x49\x68\xfd\xd3\x3b\x37\xda\x9c\x0a",
    (uint8_t *)"\x9e\xe0\x06\x87\x39\x62\xaa\x08\x42\xd6\x36\xc7\x59\x64\x6a\x4e"
               "\xf4\xb6\x5b\xcb\xeb\xcc\x35\x43\x0b\x20\xf7\xf4",
    (uint8_t *)"\x87\x72\x6e\xda\x45\x70\x73\x4b\x39\x6f\x4c\x25\x31\x46\xec\xb9"
               "\x77\x0b\x85\x91\x73\x92\x40\xf0\x2a\x4f\x2a\x02",
    (uint8_t *)"\x7b\xe0\x87\x16\x53\xdb\x5f\xa5\x14\xb4\xec\x1a\x03\x63\xdf\x00"
               "\x46\x57\x15\x55\x75\xb0\x38\x3b\xc9\xfd\xec\x35",
    (uint8_t *)"\x7a\x79\x4a\x3a\x1a\xe2\x55\xe6\x7f\xfb\xf6\x88\xa0\x5b\x6a\xba"
               "\x7f\x23\x1c\xeb\xec\x64\xb4\xfc\x75\x09\x2d\x49",
    (uint8_t *)"\xaa\xf5\xd4\xec\xaf\x94\x26\x14\x98\x21\xb1\x58\x21\xb4\x1c\x49"
               "\xe3\x90\x0c\x0f\xc9\x16\x64\xfb\x29\x42\x16\xea",
    (uint8_t *)"\x60\xf6\xff\x2f\xbf\xfc\x91\x51\xf6\x7c\x7e\x93\x25\xe2\x77\x06"
               "\xf9\x90\x4d\x1d\x55\x31\x1b\xb5\x87\xc1\x83\xc7",
    (uint8_t *)"\xc6\xe4\x6e\x63\xfd\x0b\x37\xa7\xfd\x46\x0f\x72\x43\x15\x79\x6a"
               "\x6b\xe5\xdc\xfd\x04\x79\x07\xac\xc0\x51\x22\x78",
    (uint8_t *)"\x1c\x9d\xd9\x2b\x35\xf0\x0e\xa3\xcd\x13\xbc\xde\xf3\xc9\x9e\x73"
               "\xfd\x60\x4f\xe1\x67\xd4\xa2\x3b\xa1\xae\xc8\xeb",
    (uint8_t *)"\x3e\xbe\xc6\xbb\xf9\x13\xb0\xee\xe0\xcc\x8a\xec\x7f\x96\x11\x64"
               "\x84\x32\x67\x45\x51\xfc\x3f\x1e\x01\x52\x0d\xd8",
    (uint8_t *)"\xb0\x95\x56\xd2\x56\xb3\xde\x7b\x12\x20\x96\xa7\xa2\xa8\xc1\xd2"
               "\xff\xcb\x23\xa9\xbf\xc3\x8b\xb1\xd9\x19\x73\x9a",
};

static const uint8_t *_sha512_256MonteUT[] =
{
    (uint8_t *)"\xf4\x1e\xce\x26\x13\xe4\x57\x39\x15\x69\x6b\x5a\xdc\xd5\x1c\xa3"
               "\x28\xbe\x3b\xf5\x66\xa9\xca\x99\xc9\xce\xb0\x27\x9c\x1c\xb0\xa7",
    (uint8_t *)"\xb1\xd9\x7a\x65\x36\x89\x6a\xa0\x10\x98\xfb\x2b\x9e\x15\xd8\x69"
               "\x26\x21\xc8\x40\x77\x05\x1f\xc1\xf7\x0a\x8a\x48\xba\xa6\xdf\xaf",
    (uint8_t *)"\xa0\x08\xd2\xc5\xad\xce\x31\xa9\x5b\x30\x39\x7a\xc6\x91\xd8\x60"
               "\x6c\x67\x69\xa4\x7b\x80\x14\x41\xba\x3a\xfb\x7f\x72\x7c\x8a\x9c",
    (uint8_t *)"\x8e\xb8\x96\xcb\x2b\x30\x9d\xb0\x19\x12\x1e\xb7\x25\x64\xb8\x9c"
               "\x1a\x59\xf7\x4d\x4e\x2f\x2f\x67\x73\xc8\x7b\x98\xc1\x99\x7d\x77",
    (uint8_t *)"\xac\x71\xb6\x94\x43\x8c\xc3\x00\xdd\xe0\xf6\xf9\xf5\x48\xd2\x30"
               "\x4e\x2b\xdb\x6e\xa4\x5e\x2b\x30\x5a\xf5\xfb\x3e\x4e\xc2\x77\x61",
    (uint8_t *)"\xd4\x7c\xca\x4a\xe0\x27\x77\x8f\xc2\x85\xbc\x78\xfb\x2a\x9c\x1c"
               "\xc7\xcd\xe4\x98\x26\x7c\x35\x15\x7e\x86\xb0\x5f\xc5\x8e\x69\x8d",
    (uint8_t *)"\x8b\xc1\x51\x6e\xce\xa3\x2f\xa3\xcd\x4f\x9f\x12\xac\x13\xa2\xaf"
               "\x67\x63\x09\x02\x26\xe7\xc1\x48\x4b\x2d\x85\x75\x7f\xc9\xe8\x2a",
    (uint8_t *)"\x1a\xbe\x44\x37\x95\x39\x74\x4d\x78\x06\xf5\xd3\xef\x7c\x22\x02"
               "\xd0\xb0\x8f\x57\x5d\x18\x99\xb7\xa3\xdf\x73\x7b\x18\xe2\xa2\xa6",
    (uint8_t *)"\x32\x4a\x76\x06\xee\x9f\xc9\xcb\x26\xab\xd8\x81\x58\x1e\x70\xa0"
               "\x6f\xed\xf3\x34\x56\xf3\x85\xb3\x70\x97\x3f\xce\xe8\xd0\x1b\x7a",
    (uint8_t *)"\x06\xd1\xcc\xb9\x78\xca\x4b\x45\x5e\xd3\x80\xbe\xa2\xe8\xc3\xaf"
               "\xe2\x4d\x0b\x93\x5f\x57\x40\x67\x79\x27\xf6\xf1\xa9\x6f\xa1\x11",
    (uint8_t *)"\xcc\x78\xad\xb5\x72\xc8\xcf\xf2\xcc\x84\x02\x0d\xfb\x61\xc5\x21"
               "\x65\x7b\xaf\x3b\xcd\x8a\xea\x95\x93\x43\x7c\xd2\xcd\xb9\x42\x66",
};

/* --------------------------------------------------------------------------------------------- */
/* AUDIT SHA2-3: scrub-hook callback; counts calls and any buffer that is not all zero.          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _scrubCalls;
static uint32_t _scrubDirty;
static void _ScrubCheck(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    SSF_ASSERT(buf != NULL);
    _scrubCalls++;
    for (i = 0; i < len; i++)
    {
        if (b[i] != 0u)
        {
            _scrubDirty++;
            break;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Every whole-byte SHA-2 test of RFC 6234.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _UTRFCKats(void)
{
    SSFSHA2_32Context_t c32;
    SSFSHA2_64Context_t c64;
    uint8_t md[SSF_SHA2_512_BYTE_SIZE];
    uint32_t i;
    uint32_t k;

    for (i = 0; i < (sizeof(_rfcKatSHA2) / sizeof(_rfcKatSHA2[0])); i++)
    {
        const RFCKatSHA2_t *t = &_rfcKatSHA2[i];
        const uint8_t *msg = (const uint8_t *)t->msg;

        memset(md, 0, sizeof(md));
        if (t->bits <= 256u)
        {
            SSFSHA2_32Begin(&c32, t->bits);
            for (k = 0; k < t->repeat; k++) SSFSHA2_32Update(&c32, msg, t->msgLen);
            SSFSHA2_32End(&c32, md, sizeof(md));
        }
        else
        {
            SSFSHA2_64Begin(&c64, t->bits, 0u);
            for (k = 0; k < t->repeat; k++) SSFSHA2_64Update(&c64, msg, t->msgLen);
            SSFSHA2_64End(&c64, md, sizeof(md));
        }
        SSF_ASSERT((t->mdLen == (t->bits / 8u)) && (memcmp(md, t->md, t->mdLen) == 0));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on SHA2 external interface.                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2UnitTest(void)
{
    _UTRFCKats();

    uint32_t i;
    uint32_t j;
    uint32_t k;
    uint32_t chunkLen;
    uint32_t feed;
    uint8_t monteOut[64 * 3];
    uint8_t seed[64];
    uint8_t out[64];
    SSFSHA2_32Context_t ctx32;
    SSFSHA2_64Context_t ctx64;

    /* (NULL, 0) is the empty message, as in Update (HASH-09); NULL with a length traps */
    {
        uint8_t e[64];

        SSFSHA256(NULL, 0, out, sizeof(out));
        SSFSHA256((const uint8_t *)"", 0, e, sizeof(e));
        SSF_ASSERT(memcmp(out, e, 32u) == 0);
        SSFSHA512(NULL, 0, out, sizeof(out));
        SSFSHA512((const uint8_t *)"", 0, e, sizeof(e));
        SSF_ASSERT(memcmp(out, e, 64u) == 0);
    }
    SSF_ASSERT_TEST(SSFSHA256(NULL, 1, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA256((uint8_t *)"", 0, NULL, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA256((uint8_t *)"", 0, out, 0));

    SSF_ASSERT_TEST(SSFSHA512(NULL, 1, out, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA512((uint8_t *)"", 0, NULL, sizeof(out)));
    SSF_ASSERT_TEST(SSFSHA512((uint8_t *)"", 0, out, 0));

    memcpy(seed, _sha224MonteUT[0], 28);
    for (i = 1; i < 11; i++)
    {
        memcpy(&monteOut[0], seed, 28);
        memcpy(&monteOut[28], seed, 28);
        memcpy(&monteOut[28 * 2], seed, 28);
        for (j = 0; j < 1000; j++)
        {
            SSFSHA224(&monteOut[0], 28 * 3, out, sizeof(out));
            memcpy(&monteOut[0], &monteOut[28], 28);
            memcpy(&monteOut[28], &monteOut[28 * 2], 28);
            memcpy(&monteOut[28 * 2], out, 28);
        }
        memcpy(seed, &monteOut[28 * 2], 28);
        SSF_ASSERT(memcmp(seed, _sha224MonteUT[i], 28) == 0);
    }

    memcpy(seed, _sha256MonteUT[0], 32);
    for (i = 1; i < 11; i++)
    {
        memcpy(&monteOut[0], seed, 32);
        memcpy(&monteOut[32], seed, 32);
        memcpy(&monteOut[32 * 2], seed, 32);
        for (j = 0; j < 1000; j++)
        {
            SSFSHA256(&monteOut[0], 32 * 3, out, sizeof(out));
            memcpy(&monteOut[0], &monteOut[32], 32);
            memcpy(&monteOut[32], &monteOut[32 * 2], 32);
            memcpy(&monteOut[32 * 2], out, 32);
        }
        memcpy(seed, &monteOut[32 * 2], 32);
        SSF_ASSERT(memcmp(seed, _sha256MonteUT[i], 32) == 0);
    }

    memcpy(seed, _sha512MonteUT[0], 64);
    for (i = 1; i < 11; i++)
    {
        memcpy(&monteOut[0], seed, 64);
        memcpy(&monteOut[64], seed, 64);
        memcpy(&monteOut[64 * 2], seed, 64);
        for (j = 0; j < 1000; j++)
        {
            SSFSHA512(&monteOut[0], 64 * 3, out, sizeof(out));
            memcpy(&monteOut[0], &monteOut[64], 64);
            memcpy(&monteOut[64], &monteOut[64 * 2], 64);
            memcpy(&monteOut[64 * 2], out, 64);
        }
        memcpy(seed, &monteOut[64 * 2], 64);
        SSF_ASSERT(memcmp(seed, _sha512MonteUT[i], 64) == 0);
    }

    memcpy(seed, _sha384MonteUT[0], 48);
    for (i = 1; i < 11; i++)
    {
        memcpy(&monteOut[0], seed, 48);
        memcpy(&monteOut[48], seed, 48);
        memcpy(&monteOut[48 * 2], seed, 48);
        for (j = 0; j < 1000; j++)
        {
            SSFSHA384(&monteOut[0], 48 * 3, out, sizeof(out));
            memcpy(&monteOut[0], &monteOut[48], 48);
            memcpy(&monteOut[48], &monteOut[48 * 2], 48);
            memcpy(&monteOut[48 * 2], out, 48);
        }
        memcpy(seed, &monteOut[48 * 2], 48);
        SSF_ASSERT(memcmp(seed, _sha384MonteUT[i], 48) == 0);
    }

    memcpy(seed, _sha512_224MonteUT[0], 28);
    for (i = 1; i < 11; i++)
    {
        memcpy(&monteOut[0], seed, 28);
        memcpy(&monteOut[28], seed, 28);
        memcpy(&monteOut[28 * 2], seed, 28);
        for (j = 0; j < 1000; j++)
        {
            SSFSHA512_224(&monteOut[0], 28 * 3, out, sizeof(out));
            memcpy(&monteOut[0], &monteOut[28], 28);
            memcpy(&monteOut[28], &monteOut[28 * 2], 28);
            memcpy(&monteOut[28 * 2], out, 28);
        }
        memcpy(seed, &monteOut[28 * 2], 28);
        SSF_ASSERT(memcmp(seed, _sha512_224MonteUT[i], 28) == 0);
    }

    memcpy(seed, _sha512_256MonteUT[0], 32);
    for (i = 1; i < 11; i++)
    {
        memcpy(&monteOut[0], seed, 32);
        memcpy(&monteOut[32], seed, 32);
        memcpy(&monteOut[32 * 2], seed, 32);
        for (j = 0; j < 1000; j++)
        {
            SSFSHA512_256(&monteOut[0], 32 * 3, out, sizeof(out));
            memcpy(&monteOut[0], &monteOut[32], 32);
            memcpy(&monteOut[32], &monteOut[32 * 2], 32);
            memcpy(&monteOut[32 * 2], out, 32);
        }
        memcpy(seed, &monteOut[32 * 2], 32);
        SSF_ASSERT(memcmp(seed, _sha512_256MonteUT[i], 32) == 0);
    }

    SSFSHA224((uint8_t *)"", 0, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xd1\x4a\x02\x8c\x2a\x3a\x2b\xc9\x47\x61\x02\xbb\x28\x82\x34\xc4"
                           "\x15\xa2\xb0\x1f\x82\x8e\xa6\x2a\xc5\xb3\xe4\x2f", 28) == 0);

    SSFSHA256((uint8_t *)"", 0, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xe3\xb0\xc4\x42\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24"
                           "\x27\xae\x41\xe4\x64\x9b\x93\x4c\xa4\x95\x99\x1b\x78\x52\xb8\x55",
                      32) == 0);

    SSFSHA512((uint8_t *)"", 0, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xcf\x83\xe1\x35\x7e\xef\xb8\xbd\xf1\x54\x28\x50\xd6\x6d\x80\x07"
                           "\xd6\x20\xe4\x05\x0b\x57\x15\xdc\x83\xf4\xa9\x21\xd3\x6c\xe9\xce"
                           "\x47\xd0\xd1\x3c\x5d\x85\xf2\xb0\xff\x83\x18\xd2\x87\x7e\xec\x2f"
                           "\x63\xb9\x31\xbd\x47\x41\x7a\x81\xa5\x38\x32\x7a\xf9\x27\xda\x3e",
                      64) == 0);

    SSFSHA384((uint8_t *)"", 0, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\x38\xb0\x60\xa7\x51\xac\x96\x38\x4c\xd9\x32\x7e\xb1\xb1\xe3\x6a"
                           "\x21\xfd\xb7\x11\x14\xbe\x07\x43\x4c\x0c\xc7\xbf\x63\xf6\xe1\xda"
                           "\x27\x4e\xde\xbf\xe7\x6f\x65\xfb\xd5\x1a\xd2\xf1\x48\x98\xb9\x5b",
                      48) == 0);

    SSFSHA512_224((uint8_t *)"", 0, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\x6e\xd0\xdd\x02\x80\x6f\xa8\x9e\x25\xde\x06\x0c\x19\xd3\xac\x86"
                           "\xca\xbb\x87\xd6\xa0\xdd\xd0\x5c\x33\x3b\x84\xf4", 28) == 0);

    SSFSHA512_256((uint8_t *)"", 0, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xc6\x72\xb8\xd1\xef\x56\xed\x28\xab\x87\xc3\x62\x2c\x51\x14\x06"
                           "\x9b\xdd\x3a\xd7\xb8\xf9\x73\x74\x98\xd0\xc0\x1e\xce\xf0\x96\x7a",
                      32) == 0);

    SSFSHA224((uint8_t *)"abc", 3, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\x23\x09\x7d\x22\x34\x05\xd8\x22\x86\x42\xa4\x77\xbd\xa2\x55\xb3"
                           "\x2a\xad\xbc\xe4\xbd\xa0\xb3\xf7\xe3\x6c\x9d\xa7", 28) == 0);

    SSFSHA256((uint8_t *)"abc", 3, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xBA\x78\x16\xBF\x8F\x01\xCF\xEA\x41\x41\x40\xDE\x5D\xAE\x22\x23"
                           "\xB0\x03\x61\xA3\x96\x17\x7A\x9C\xB4\x10\xFF\x61\xF2\x00\x15\xAD",
                      32) == 0);

    SSFSHA512((uint8_t *)"abc", 3, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xdd\xaf\x35\xa1\x93\x61\x7a\xba\xcc\x41\x73\x49\xae\x20\x41\x31"
                           "\x12\xe6\xfa\x4e\x89\xa9\x7e\xa2\x0a\x9e\xee\xe6\x4b\x55\xd3\x9a"
                           "\x21\x92\x99\x2a\x27\x4f\xc1\xa8\x36\xba\x3c\x23\xa3\xfe\xeb\xbd"
                           "\x45\x4d\x44\x23\x64\x3c\xe8\x0e\x2a\x9a\xc9\x4f\xa5\x4c\xa4\x9f",
                      64) == 0);

    SSFSHA384((uint8_t *)"abc", 3, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xcb\x00\x75\x3f\x45\xa3\x5e\x8b\xb5\xa0\x3d\x69\x9a\xc6\x50\x07"
                           "\x27\x2c\x32\xab\x0e\xde\xd1\x63\x1a\x8b\x60\x5a\x43\xff\x5b\xed"
                           "\x80\x86\x07\x2b\xa1\xe7\xcc\x23\x58\xba\xec\xa1\x34\xc8\x25\xa7",
                      48) == 0);

    SSFSHA512_224((uint8_t *)"abc", 3, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\x46\x34\x27\x0f\x70\x7b\x6a\x54\xda\xae\x75\x30\x46\x08\x42\xe2"
                           "\x0e\x37\xed\x26\x5c\xee\xe9\xa4\x3e\x89\x24\xaa", 28) == 0);

    SSFSHA512_256((uint8_t *)"abc", 3, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\x53\x04\x8e\x26\x81\x94\x1e\xf9\x9b\x2e\x29\xb7\x6b\x4c\x7d\xab"
                           "\xe4\xc2\xd0\xc6\x34\xfc\x6d\x46\xe0\xe2\xf1\x31\x07\xe7\xaf\x23",
                      32) == 0);

    /* Incremental interface assertion tests: SSFSHA2_32 */
    SSF_ASSERT_TEST(SSFSHA2_32Begin(NULL, 256));
    SSF_ASSERT_TEST(SSFSHA2_32Begin(&ctx32, 512));

    SSF_ASSERT_TEST(SSFSHA2_32Update(NULL, (uint8_t *)"", 0));
    memset(&ctx32, 0, sizeof(ctx32));
    SSF_ASSERT_TEST(SSFSHA2_32Update(&ctx32, (uint8_t *)"", 0));
    SSFSHA256Begin(&ctx32);
    SSF_ASSERT_TEST(SSFSHA2_32Update(&ctx32, NULL, 1));

    SSF_ASSERT_TEST(SSFSHA2_32End(NULL, out, sizeof(out)));
    memset(&ctx32, 0, sizeof(ctx32));
    SSF_ASSERT_TEST(SSFSHA2_32End(&ctx32, out, sizeof(out)));
    SSFSHA256Begin(&ctx32);
    SSF_ASSERT_TEST(SSFSHA2_32End(&ctx32, NULL, sizeof(out)));
    SSFSHA256Begin(&ctx32);
    SSF_ASSERT_TEST(SSFSHA2_32End(&ctx32, out, SSF_SHA2_256_BYTE_SIZE - 1));
    SSFSHA224Begin(&ctx32);
    SSF_ASSERT_TEST(SSFSHA2_32End(&ctx32, out, SSF_SHA2_224_BYTE_SIZE - 1));

    /* Incremental interface assertion tests: SSFSHA2_64 */
    SSF_ASSERT_TEST(SSFSHA2_64Begin(NULL, 512, 0));
    SSF_ASSERT_TEST(SSFSHA2_64Begin(&ctx64, 256, 0));
    SSF_ASSERT_TEST(SSFSHA2_64Begin(&ctx64, 384, 256));
    SSF_ASSERT_TEST(SSFSHA2_64Begin(&ctx64, 512, 128));

    SSF_ASSERT_TEST(SSFSHA2_64Update(NULL, (uint8_t *)"", 0));
    memset(&ctx64, 0, sizeof(ctx64));
    SSF_ASSERT_TEST(SSFSHA2_64Update(&ctx64, (uint8_t *)"", 0));
    SSFSHA512Begin(&ctx64);
    SSF_ASSERT_TEST(SSFSHA2_64Update(&ctx64, NULL, 1));

    SSF_ASSERT_TEST(SSFSHA2_64End(NULL, out, sizeof(out)));
    memset(&ctx64, 0, sizeof(ctx64));
    SSF_ASSERT_TEST(SSFSHA2_64End(&ctx64, out, sizeof(out)));
    SSFSHA512Begin(&ctx64);
    SSF_ASSERT_TEST(SSFSHA2_64End(&ctx64, NULL, sizeof(out)));
    SSFSHA512Begin(&ctx64);
    SSF_ASSERT_TEST(SSFSHA2_64End(&ctx64, out, SSF_SHA2_512_BYTE_SIZE - 1));
    SSFSHA384Begin(&ctx64);
    SSF_ASSERT_TEST(SSFSHA2_64End(&ctx64, out, SSF_SHA2_384_BYTE_SIZE - 1));
    SSFSHA512_224Begin(&ctx64);
    SSF_ASSERT_TEST(SSFSHA2_64End(&ctx64, out, SSF_SHA2_512_224_BYTE_SIZE - 1));
    SSFSHA512_256Begin(&ctx64);
    SSF_ASSERT_TEST(SSFSHA2_64End(&ctx64, out, SSF_SHA2_512_256_BYTE_SIZE - 1));

    /* SHA224 incremental Monte Carlo: all chunk sizes 1 to 84 */
    for (chunkLen = 1; chunkLen <= 28 * 3; chunkLen++)
    {
        memcpy(seed, _sha224MonteUT[0], 28);
        for (i = 1; i < 11; i++)
        {
            memcpy(&monteOut[0], seed, 28);
            memcpy(&monteOut[28], seed, 28);
            memcpy(&monteOut[28 * 2], seed, 28);
            for (j = 0; j < 1000; j++)
            {
                SSFSHA224Begin(&ctx32);
                for (k = 0; k < 28 * 3; k += chunkLen)
                {
                    feed = SSF_MIN(chunkLen, 28 * 3 - k);
                    SSFSHA224Update(&ctx32, &monteOut[k], feed);
                }
                SSFSHA224End(&ctx32, out, sizeof(out));
                memcpy(&monteOut[0], &monteOut[28], 28);
                memcpy(&monteOut[28], &monteOut[28 * 2], 28);
                memcpy(&monteOut[28 * 2], out, 28);
            }
            memcpy(seed, &monteOut[28 * 2], 28);
            SSF_ASSERT(memcmp(seed, _sha224MonteUT[i], 28) == 0);
        }
    }

    /* SHA224 incremental: empty message */
    SSFSHA224Begin(&ctx32);
    SSFSHA224End(&ctx32, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xd1\x4a\x02\x8c\x2a\x3a\x2b\xc9\x47\x61\x02\xbb\x28\x82\x34\xc4"
                           "\x15\xa2\xb0\x1f\x82\x8e\xa6\x2a\xc5\xb3\xe4\x2f", 28) == 0);

    /* SHA224 incremental: "abc", all chunk sizes 1 to 3 */
    for (chunkLen = 1; chunkLen <= 3; chunkLen++)
    {
        SSFSHA224Begin(&ctx32);
        for (k = 0; k < 3; k += chunkLen)
        {
            feed = SSF_MIN(chunkLen, 3 - k);
            SSFSHA224Update(&ctx32, (uint8_t *)"abc" + k, feed);
        }
        SSFSHA224End(&ctx32, out, sizeof(out));
        SSF_ASSERT(memcmp(out, "\x23\x09\x7d\x22\x34\x05\xd8\x22\x86\x42\xa4\x77\xbd\xa2\x55\xb3"
                               "\x2a\xad\xbc\xe4\xbd\xa0\xb3\xf7\xe3\x6c\x9d\xa7", 28) == 0);
    }

    /* SHA256 incremental Monte Carlo: all chunk sizes 1 to 96 */
    for (chunkLen = 1; chunkLen <= 32 * 3; chunkLen++)
    {
        memcpy(seed, _sha256MonteUT[0], 32);
        for (i = 1; i < 11; i++)
        {
            memcpy(&monteOut[0], seed, 32);
            memcpy(&monteOut[32], seed, 32);
            memcpy(&monteOut[32 * 2], seed, 32);
            for (j = 0; j < 1000; j++)
            {
                SSFSHA256Begin(&ctx32);
                for (k = 0; k < 32 * 3; k += chunkLen)
                {
                    feed = SSF_MIN(chunkLen, 32 * 3 - k);
                    SSFSHA256Update(&ctx32, &monteOut[k], feed);
                }
                SSFSHA256End(&ctx32, out, sizeof(out));
                memcpy(&monteOut[0], &monteOut[32], 32);
                memcpy(&monteOut[32], &monteOut[32 * 2], 32);
                memcpy(&monteOut[32 * 2], out, 32);
            }
            memcpy(seed, &monteOut[32 * 2], 32);
            SSF_ASSERT(memcmp(seed, _sha256MonteUT[i], 32) == 0);
        }
    }

    /* SHA256 incremental: empty message */
    SSFSHA256Begin(&ctx32);
    SSFSHA256End(&ctx32, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xe3\xb0\xc4\x42\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24"
                           "\x27\xae\x41\xe4\x64\x9b\x93\x4c\xa4\x95\x99\x1b\x78\x52\xb8\x55",
                      32) == 0);

    /* SHA256 incremental: "abc", all chunk sizes 1 to 3 */
    for (chunkLen = 1; chunkLen <= 3; chunkLen++)
    {
        SSFSHA256Begin(&ctx32);
        for (k = 0; k < 3; k += chunkLen)
        {
            feed = SSF_MIN(chunkLen, 3 - k);
            SSFSHA256Update(&ctx32, (uint8_t *)"abc" + k, feed);
        }
        SSFSHA256End(&ctx32, out, sizeof(out));
        SSF_ASSERT(memcmp(out, "\xBA\x78\x16\xBF\x8F\x01\xCF\xEA\x41\x41\x40\xDE\x5D\xAE\x22\x23"
                               "\xB0\x03\x61\xA3\x96\x17\x7A\x9C\xB4\x10\xFF\x61\xF2\x00\x15\xAD",
                          32) == 0);
    }

    /* SHA512 incremental Monte Carlo: all chunk sizes 1 to 192 */
    for (chunkLen = 1; chunkLen <= 64 * 3; chunkLen++)
    {
        memcpy(seed, _sha512MonteUT[0], 64);
        for (i = 1; i < 11; i++)
        {
            memcpy(&monteOut[0], seed, 64);
            memcpy(&monteOut[64], seed, 64);
            memcpy(&monteOut[64 * 2], seed, 64);
            for (j = 0; j < 1000; j++)
            {
                SSFSHA512Begin(&ctx64);
                for (k = 0; k < 64 * 3; k += chunkLen)
                {
                    feed = SSF_MIN(chunkLen, 64 * 3 - k);
                    SSFSHA512Update(&ctx64, &monteOut[k], feed);
                }
                SSFSHA512End(&ctx64, out, sizeof(out));
                memcpy(&monteOut[0], &monteOut[64], 64);
                memcpy(&monteOut[64], &monteOut[64 * 2], 64);
                memcpy(&monteOut[64 * 2], out, 64);
            }
            memcpy(seed, &monteOut[64 * 2], 64);
            SSF_ASSERT(memcmp(seed, _sha512MonteUT[i], 64) == 0);
        }
    }

    /* SHA512 incremental: empty message */
    SSFSHA512Begin(&ctx64);
    SSFSHA512End(&ctx64, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xcf\x83\xe1\x35\x7e\xef\xb8\xbd\xf1\x54\x28\x50\xd6\x6d\x80\x07"
                           "\xd6\x20\xe4\x05\x0b\x57\x15\xdc\x83\xf4\xa9\x21\xd3\x6c\xe9\xce"
                           "\x47\xd0\xd1\x3c\x5d\x85\xf2\xb0\xff\x83\x18\xd2\x87\x7e\xec\x2f"
                           "\x63\xb9\x31\xbd\x47\x41\x7a\x81\xa5\x38\x32\x7a\xf9\x27\xda\x3e",
                      64) == 0);

    /* SHA512 incremental: "abc", all chunk sizes 1 to 3 */
    for (chunkLen = 1; chunkLen <= 3; chunkLen++)
    {
        SSFSHA512Begin(&ctx64);
        for (k = 0; k < 3; k += chunkLen)
        {
            feed = SSF_MIN(chunkLen, 3 - k);
            SSFSHA512Update(&ctx64, (uint8_t *)"abc" + k, feed);
        }
        SSFSHA512End(&ctx64, out, sizeof(out));
        SSF_ASSERT(memcmp(out, "\xdd\xaf\x35\xa1\x93\x61\x7a\xba\xcc\x41\x73\x49\xae\x20\x41\x31"
                               "\x12\xe6\xfa\x4e\x89\xa9\x7e\xa2\x0a\x9e\xee\xe6\x4b\x55\xd3\x9a"
                               "\x21\x92\x99\x2a\x27\x4f\xc1\xa8\x36\xba\x3c\x23\xa3\xfe\xeb\xbd"
                               "\x45\x4d\x44\x23\x64\x3c\xe8\x0e\x2a\x9a\xc9\x4f\xa5\x4c\xa4\x9f",
                          64) == 0);
    }

    /* SHA384 incremental Monte Carlo: all chunk sizes 1 to 144 */
    for (chunkLen = 1; chunkLen <= 48 * 3; chunkLen++)
    {
        memcpy(seed, _sha384MonteUT[0], 48);
        for (i = 1; i < 11; i++)
        {
            memcpy(&monteOut[0], seed, 48);
            memcpy(&monteOut[48], seed, 48);
            memcpy(&monteOut[48 * 2], seed, 48);
            for (j = 0; j < 1000; j++)
            {
                SSFSHA384Begin(&ctx64);
                for (k = 0; k < 48 * 3; k += chunkLen)
                {
                    feed = SSF_MIN(chunkLen, 48 * 3 - k);
                    SSFSHA384Update(&ctx64, &monteOut[k], feed);
                }
                SSFSHA384End(&ctx64, out, sizeof(out));
                memcpy(&monteOut[0], &monteOut[48], 48);
                memcpy(&monteOut[48], &monteOut[48 * 2], 48);
                memcpy(&monteOut[48 * 2], out, 48);
            }
            memcpy(seed, &monteOut[48 * 2], 48);
            SSF_ASSERT(memcmp(seed, _sha384MonteUT[i], 48) == 0);
        }
    }

    /* SHA384 incremental: empty message */
    SSFSHA384Begin(&ctx64);
    SSFSHA384End(&ctx64, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\x38\xb0\x60\xa7\x51\xac\x96\x38\x4c\xd9\x32\x7e\xb1\xb1\xe3\x6a"
                           "\x21\xfd\xb7\x11\x14\xbe\x07\x43\x4c\x0c\xc7\xbf\x63\xf6\xe1\xda"
                           "\x27\x4e\xde\xbf\xe7\x6f\x65\xfb\xd5\x1a\xd2\xf1\x48\x98\xb9\x5b",
                      48) == 0);

    /* SHA384 incremental: "abc", all chunk sizes 1 to 3 */
    for (chunkLen = 1; chunkLen <= 3; chunkLen++)
    {
        SSFSHA384Begin(&ctx64);
        for (k = 0; k < 3; k += chunkLen)
        {
            feed = SSF_MIN(chunkLen, 3 - k);
            SSFSHA384Update(&ctx64, (uint8_t *)"abc" + k, feed);
        }
        SSFSHA384End(&ctx64, out, sizeof(out));
        SSF_ASSERT(memcmp(out, "\xcb\x00\x75\x3f\x45\xa3\x5e\x8b\xb5\xa0\x3d\x69\x9a\xc6\x50\x07"
                               "\x27\x2c\x32\xab\x0e\xde\xd1\x63\x1a\x8b\x60\x5a\x43\xff\x5b\xed"
                               "\x80\x86\x07\x2b\xa1\xe7\xcc\x23\x58\xba\xec\xa1\x34\xc8\x25\xa7",
                          48) == 0);
    }

    /* SHA512/224 incremental Monte Carlo: all chunk sizes 1 to 84 */
    for (chunkLen = 1; chunkLen <= 28 * 3; chunkLen++)
    {
        memcpy(seed, _sha512_224MonteUT[0], 28);
        for (i = 1; i < 11; i++)
        {
            memcpy(&monteOut[0], seed, 28);
            memcpy(&monteOut[28], seed, 28);
            memcpy(&monteOut[28 * 2], seed, 28);
            for (j = 0; j < 1000; j++)
            {
                SSFSHA512_224Begin(&ctx64);
                for (k = 0; k < 28 * 3; k += chunkLen)
                {
                    feed = SSF_MIN(chunkLen, 28 * 3 - k);
                    SSFSHA512_224Update(&ctx64, &monteOut[k], feed);
                }
                SSFSHA512_224End(&ctx64, out, sizeof(out));
                memcpy(&monteOut[0], &monteOut[28], 28);
                memcpy(&monteOut[28], &monteOut[28 * 2], 28);
                memcpy(&monteOut[28 * 2], out, 28);
            }
            memcpy(seed, &monteOut[28 * 2], 28);
            SSF_ASSERT(memcmp(seed, _sha512_224MonteUT[i], 28) == 0);
        }
    }

    /* SHA512/224 incremental: empty message */
    SSFSHA512_224Begin(&ctx64);
    SSFSHA512_224End(&ctx64, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\x6e\xd0\xdd\x02\x80\x6f\xa8\x9e\x25\xde\x06\x0c\x19\xd3\xac\x86"
                           "\xca\xbb\x87\xd6\xa0\xdd\xd0\x5c\x33\x3b\x84\xf4", 28) == 0);

    /* SHA512/224 incremental: "abc", all chunk sizes 1 to 3 */
    for (chunkLen = 1; chunkLen <= 3; chunkLen++)
    {
        SSFSHA512_224Begin(&ctx64);
        for (k = 0; k < 3; k += chunkLen)
        {
            feed = SSF_MIN(chunkLen, 3 - k);
            SSFSHA512_224Update(&ctx64, (uint8_t *)"abc" + k, feed);
        }
        SSFSHA512_224End(&ctx64, out, sizeof(out));
        SSF_ASSERT(memcmp(out, "\x46\x34\x27\x0f\x70\x7b\x6a\x54\xda\xae\x75\x30\x46\x08\x42\xe2"
                               "\x0e\x37\xed\x26\x5c\xee\xe9\xa4\x3e\x89\x24\xaa", 28) == 0);
    }

    /* SHA512/256 incremental Monte Carlo: all chunk sizes 1 to 96 */
    for (chunkLen = 1; chunkLen <= 32 * 3; chunkLen++)
    {
        memcpy(seed, _sha512_256MonteUT[0], 32);
        for (i = 1; i < 11; i++)
        {
            memcpy(&monteOut[0], seed, 32);
            memcpy(&monteOut[32], seed, 32);
            memcpy(&monteOut[32 * 2], seed, 32);
            for (j = 0; j < 1000; j++)
            {
                SSFSHA512_256Begin(&ctx64);
                for (k = 0; k < 32 * 3; k += chunkLen)
                {
                    feed = SSF_MIN(chunkLen, 32 * 3 - k);
                    SSFSHA512_256Update(&ctx64, &monteOut[k], feed);
                }
                SSFSHA512_256End(&ctx64, out, sizeof(out));
                memcpy(&monteOut[0], &monteOut[32], 32);
                memcpy(&monteOut[32], &monteOut[32 * 2], 32);
                memcpy(&monteOut[32 * 2], out, 32);
            }
            memcpy(seed, &monteOut[32 * 2], 32);
            SSF_ASSERT(memcmp(seed, _sha512_256MonteUT[i], 32) == 0);
        }
    }

    /* SHA512/256 incremental: empty message */
    SSFSHA512_256Begin(&ctx64);
    SSFSHA512_256End(&ctx64, out, sizeof(out));
    SSF_ASSERT(memcmp(out, "\xc6\x72\xb8\xd1\xef\x56\xed\x28\xab\x87\xc3\x62\x2c\x51\x14\x06"
                           "\x9b\xdd\x3a\xd7\xb8\xf9\x73\x74\x98\xd0\xc0\x1e\xce\xf0\x96\x7a",
                      32) == 0);

    /* SHA512/256 incremental: "abc", all chunk sizes 1 to 3 */
    for (chunkLen = 1; chunkLen <= 3; chunkLen++)
    {
        SSFSHA512_256Begin(&ctx64);
        for (k = 0; k < 3; k += chunkLen)
        {
            feed = SSF_MIN(chunkLen, 3 - k);
            SSFSHA512_256Update(&ctx64, (uint8_t *)"abc" + k, feed);
        }
        SSFSHA512_256End(&ctx64, out, sizeof(out));
        SSF_ASSERT(memcmp(out, "\x53\x04\x8e\x26\x81\x94\x1e\xf9\x9b\x2e\x29\xb7\x6b\x4c\x7d\xab"
                               "\xe4\xc2\xd0\xc6\x34\xfc\x6d\x46\xe0\xe2\xf1\x31\x07\xe7\xaf\x23",
                          32) == 0);
    }

    /* Incremental hash produces same result as single-call */
    {
        uint8_t outSingle[64];
        uint8_t outIncr[64];

        SSFSHA256((uint8_t *)"abc", 3, outSingle, sizeof(outSingle));
        SSFSHA256Begin(&ctx32);
        SSFSHA256Update(&ctx32, (uint8_t *)"abc", 3);
        SSFSHA256End(&ctx32, outIncr, sizeof(outIncr));
        SSF_ASSERT(memcmp(outSingle, outIncr, SSF_SHA2_256_BYTE_SIZE) == 0);

        SSFSHA512((uint8_t *)"abc", 3, outSingle, sizeof(outSingle));
        SSFSHA512Begin(&ctx64);
        SSFSHA512Update(&ctx64, (uint8_t *)"abc", 3);
        SSFSHA512End(&ctx64, outIncr, sizeof(outIncr));
        SSF_ASSERT(memcmp(outSingle, outIncr, SSF_SHA2_512_BYTE_SIZE) == 0);
    }

    /* Update with inLen=0 is a no-op */
    {
        uint8_t outRef[64];
        uint8_t outZero[64];

        SSFSHA256((uint8_t *)"abc", 3, outRef, sizeof(outRef));
        SSFSHA256Begin(&ctx32);
        SSFSHA256Update(&ctx32, (uint8_t *)"abc", 0);
        SSFSHA256Update(&ctx32, (uint8_t *)"abc", 3);
        SSFSHA256Update(&ctx32, (uint8_t *)"abc", 0);
        SSFSHA256End(&ctx32, outZero, sizeof(outZero));
        SSF_ASSERT(memcmp(outRef, outZero, SSF_SHA2_256_BYTE_SIZE) == 0);
    }

    /* Multi-chunk Update across block boundaries */
    {
        /* 56-byte message crosses SHA-256's 64-byte block in various chunk patterns */
        uint8_t msg[100];
        uint8_t outSingle[64];
        uint8_t outChunked[64];
        uint32_t msgLen = 100;

        for (i = 0; i < msgLen; i++) msg[i] = (uint8_t)(i & 0xff);

        /* SHA-256: single call reference */
        SSFSHA256(msg, msgLen, outSingle, sizeof(outSingle));

        /* SHA-256: feed in chunks of 31, 33, 36 (sums to 100, crosses 64-byte boundary) */
        SSFSHA256Begin(&ctx32);
        SSFSHA256Update(&ctx32, &msg[0], 31);
        SSFSHA256Update(&ctx32, &msg[31], 33);
        SSFSHA256Update(&ctx32, &msg[64], 36);
        SSFSHA256End(&ctx32, outChunked, sizeof(outChunked));
        SSF_ASSERT(memcmp(outSingle, outChunked, SSF_SHA2_256_BYTE_SIZE) == 0);

        /* SHA-512: single call reference */
        SSFSHA512(msg, msgLen, outSingle, sizeof(outSingle));

        /* SHA-512: feed in chunks of 65, 35 (crosses 128-byte boundary) */
        SSFSHA512Begin(&ctx64);
        SSFSHA512Update(&ctx64, &msg[0], 65);
        SSFSHA512Update(&ctx64, &msg[65], 35);
        SSFSHA512End(&ctx64, outChunked, sizeof(outChunked));
        SSF_ASSERT(memcmp(outSingle, outChunked, SSF_SHA2_512_BYTE_SIZE) == 0);
    }

    /* Context reuse after End should assert-fail (magic invalidated) */
    SSFSHA256Begin(&ctx32);
    SSFSHA256Update(&ctx32, (uint8_t *)"abc", 3);
    SSFSHA256End(&ctx32, out, sizeof(out));
    SSF_ASSERT_TEST(SSFSHA256Update(&ctx32, (uint8_t *)"abc", 3));
    SSF_ASSERT_TEST(SSFSHA256End(&ctx32, out, sizeof(out)));

    SSFSHA512Begin(&ctx64);
    SSFSHA512Update(&ctx64, (uint8_t *)"abc", 3);
    SSFSHA512End(&ctx64, out, sizeof(out));
    SSF_ASSERT_TEST(SSFSHA512Update(&ctx64, (uint8_t *)"abc", 3));
    SSF_ASSERT_TEST(SSFSHA512End(&ctx64, out, sizeof(out)));

    /* NIST known-answer: SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") */
    SSFSHA256((uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out,
              sizeof(out));
    SSF_ASSERT(memcmp(out, "\x24\x8d\x6a\x61\xd2\x06\x38\xb8\xe5\xc0\x26\x93\x0c\x3e\x60\x39"
                            "\xa3\x3c\xe4\x59\x64\xff\x21\x67\xf6\xec\xed\xd4\x19\xdb\x06\xc1",
                      SSF_SHA2_256_BYTE_SIZE) == 0);

    /* NIST known-answer: SHA-512("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") */
    SSFSHA512((uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out,
              sizeof(out));
    SSF_ASSERT(memcmp(out, "\x20\x4a\x8f\xc6\xdd\xa8\x2f\x0a\x0c\xed\x7b\xeb\x8e\x08\xa4\x16"
                            "\x57\xc1\x6e\xf4\x68\xb2\x28\xa8\x27\x9b\xe3\x31\xa7\x03\xc3\x35"
                            "\x96\xfd\x15\xc1\x3b\x1b\x07\xf9\xaa\x1d\x3b\xea\x57\x78\x9c\xa0"
                            "\x31\xad\x85\xc7\xa7\x1d\xd7\x03\x54\xec\x63\x12\x38\xca\x34\x45",
                      SSF_SHA2_512_BYTE_SIZE) == 0);

    /* ---- AUDIT SHA2-1: SHA-512 length 2^64 - 8 + "abc" encodes 2^64 + 16 (128-bit field) ---- */

    {
        static const uint8_t expected[64] = {
            0x3Fu, 0x5Fu, 0x80u, 0x4Cu, 0xB7u, 0x16u, 0x78u, 0x52u,
            0x82u, 0xCEu, 0x9Cu, 0x51u, 0xC5u, 0x66u, 0xFCu, 0x5Fu,
            0x80u, 0x71u, 0xAAu, 0xC5u, 0x7Eu, 0x75u, 0x71u, 0x60u,
            0x05u, 0x39u, 0x1Cu, 0x8Du, 0xC1u, 0xD8u, 0xD1u, 0x03u,
            0xA6u, 0xE1u, 0xC3u, 0x9Du, 0xE5u, 0x45u, 0x80u, 0x31u,
            0x6Eu, 0x9Du, 0xC5u, 0x48u, 0x08u, 0xBCu, 0x51u, 0x84u,
            0xD0u, 0x02u, 0x76u, 0xE5u, 0x54u, 0x92u, 0x27u, 0x52u,
            0x55u, 0x81u, 0x91u, 0x37u, 0x8Eu, 0x5Au, 0x71u, 0xB3u
        };
        SSFSHA2_64Context_t ctx512;
        SSFSHA2_32Context_t ctx256;
        uint8_t limOut[64];

        SSFSHA512Begin(&ctx512);
        ctx512.totalBits = 0xFFFFFFFFFFFFFFF8ull;
        SSFSHA512Update(&ctx512, (const uint8_t *)"abc", 3u);
        SSFSHA512End(&ctx512, limOut, sizeof(limOut));
        SSF_ASSERT(memcmp(limOut, expected, sizeof(expected)) == 0);

        /* SHA-256's own limit is < 2^64 bits: crossing it must trap, not wrap. */
        SSFSHA256Begin(&ctx256);
        ctx256.totalBits = 0xFFFFFFFFFFFFFFF8ull;
        SSF_ASSERT_TEST(SSFSHA256Update(&ctx256, (const uint8_t *)"abc", 3u));
    }

#if SSF_SHA2_OSSL_VERIFY == 1
    _VerifySHA2AgainstOpenSSLRandom();
#endif

    /* ---- AUDIT SHA2-3: secret locals are wiped before return (scrub hook sees zeros) ---- */
    {
        _scrubCalls = 0u;
        _scrubDirty = 0u;
        uint8_t msg[100];
        uint8_t wOut[SSF_SHA2_512_BYTE_SIZE];

        memset(msg, 0x55, sizeof(msg));
        _ssfsha2ScrubTestHook = _ScrubCheck;
        SSFSHA256(msg, sizeof(msg), wOut, sizeof(wOut));
        SSFSHA512(msg, sizeof(msg), wOut, sizeof(wOut));
        _ssfsha2ScrubTestHook = NULL;
        SSF_ASSERT(_scrubCalls == 3u);
        SSF_ASSERT(_scrubDirty == 0u);
    }
}
#endif /* SSF_CONFIG_SHA2_UNIT_TEST */
