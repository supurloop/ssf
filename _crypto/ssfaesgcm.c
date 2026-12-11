/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaesgcm.c                                                                                   */
/* Provides AES-GCM authenticated encryption interface.                                          */
/*                                                                                               */
/* https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf                                      */
/* https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf                 */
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
#include <stdbool.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfaes.h"
#include "ssfaesgcm.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

#if SSF_CONFIG_AESGCM_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_ssfaesgcmScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_AESGCM_SCRUB_HOOK(b) \
    do { if (_ssfaesgcmScrubTestHook != NULL) _ssfaesgcmScrubTestHook((b), sizeof(b)); } while (0)
#define _SSF_AESGCM_SCRUB_HOOK_OBJ(o) \
    do { if (_ssfaesgcmScrubTestHook != NULL) _ssfaesgcmScrubTestHook(&(o), sizeof(o)); } while (0)

/* Test-only count of GHASH key (H) preparations: once per GHASH call */
uint32_t _ssfaesgcmHPreps = 0u;
#define _SSF_AESGCM_COUNT(c) do { (c)++; } while (0)
#else
#define _SSF_AESGCM_COUNT(c) do { } while (0)
#define _SSF_AESGCM_SCRUB_HOOK(b) do { } while (0)
#define _SSF_AESGCM_SCRUB_HOOK_OBJ(o) do { } while (0)
#endif /* SSF_CONFIG_AESGCM_UNIT_TEST */

/* Compile-time bounds checks via typedef-array idiom (size becomes -1 on failure). */
typedef char _ssf_aesgcm_sa_u64_is_64_bit[(sizeof(uint64_t) == 8) ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Local Helper Functions and Macros                                                             */
/* --------------------------------------------------------------------------------------------- */

/* XORs the 16 bytes at y into x in place. */
#define BLOCK_XOR(x, y) \
    (x)[0] ^= (y)[0]; (x)[1] ^= (y)[1]; (x)[2] ^= (y)[2]; (x)[3] ^= (y)[3]; \
    (x)[4] ^= (y)[4]; (x)[5] ^= (y)[5]; (x)[6] ^= (y)[6]; (x)[7] ^= (y)[7]; \
    (x)[8] ^= (y)[8]; (x)[9] ^= (y)[9]; (x)[10] ^= (y)[10]; (x)[11] ^= (y)[11]; \
    (x)[12] ^= (y)[12]; (x)[13] ^= (y)[13]; (x)[14] ^= (y)[14]; (x)[15] ^= (y)[15]

/* --------------------------------------------------------------------------------------------- */
/* Increments the low 32 bits of the counter block (GCM inc32, NIST SP 800-38D Sec. 6.2).        */
/* --------------------------------------------------------------------------------------------- */
static inline void _SSFAESGCMBlockInc32(uint8_t *blockInOut)
{
    uint32_t x;

    SSF_REQUIRE(blockInOut != NULL);

    x = SSF_GETU32BE(blockInOut + 12);
    x += 1;
    SSF_PUTU32BE(blockInOut + 12, x);
}

/* --------------------------------------------------------------------------------------------- */
/* 32-bit carryless multiply over GF(2); writes the 64-bit product's low / high halves.         */
/* --------------------------------------------------------------------------------------------- */
static inline void _SSFAESGCMCarryless32Mult(uint32_t a, uint32_t b, uint32_t *loOut,
                                             uint32_t *hiOut)
{
    uint32_t x[4];
    uint32_t y[4];
    uint64_t z[4];
    uint64_t res;

    x[0] = a & 0x11111111;
    x[1] = a & 0x22222222;
    x[2] = a & 0x44444444;
    x[3] = a & 0x88888888;

    y[0] = b & 0x11111111;
    y[1] = b & 0x22222222;
    y[2] = b & 0x44444444;
    y[3] = b & 0x88888888;

    z[0] = SSF_CT_MUL32(x[0], y[0]) ^ SSF_CT_MUL32(x[1], y[3])
         ^ SSF_CT_MUL32(x[2], y[2]) ^ SSF_CT_MUL32(x[3], y[1]);
    z[1] = SSF_CT_MUL32(x[0], y[1]) ^ SSF_CT_MUL32(x[1], y[0])
         ^ SSF_CT_MUL32(x[2], y[3]) ^ SSF_CT_MUL32(x[3], y[2]);
    z[2] = SSF_CT_MUL32(x[0], y[2]) ^ SSF_CT_MUL32(x[1], y[1])
         ^ SSF_CT_MUL32(x[2], y[0]) ^ SSF_CT_MUL32(x[3], y[3]);
    z[3] = SSF_CT_MUL32(x[0], y[3]) ^ SSF_CT_MUL32(x[1], y[2])
         ^ SSF_CT_MUL32(x[2], y[1]) ^ SSF_CT_MUL32(x[3], y[0]);

    z[0] &= 0x1111111111111111;
    z[1] &= 0x2222222222222222;
    z[2] &= 0x4444444444444444;
    z[3] &= 0x8888888888888888;

    res = z[0] ^ z[1] ^ z[2] ^ z[3];

    *loOut = (uint32_t)res;
    *hiOut = (uint32_t)(res >> 32);
}

/* --------------------------------------------------------------------------------------------- */
/* Reduces a 256-bit carryless product modulo the GCM polynomial x^128 + x^7 + x^2 + x + 1.      */
/* --------------------------------------------------------------------------------------------- */
static inline void _SSFAESGCMCarrylessReduce(uint32_t *xInOut)
{
    uint64_t x0;
    uint64_t x1;
    uint64_t x2;
    uint64_t x3;
    uint64_t a;
    uint64_t b;
    uint64_t c;
    uint64_t d;
    uint64_t t[2];
    uint64_t e[2];
    uint64_t f[2];
    uint64_t g[2];
    uint64_t r[2];

    SSF_REQUIRE(xInOut != NULL);

    x0 = ((uint64_t)xInOut[6] << 32) ^ ((uint64_t)xInOut[7]);
    x1 = ((uint64_t)xInOut[4] << 32) ^ ((uint64_t)xInOut[5]);
    x2 = ((uint64_t)xInOut[2] << 32) ^ ((uint64_t)xInOut[3]);
    x3 = ((uint64_t)xInOut[0] << 32) ^ ((uint64_t)xInOut[1]);

    a = x3 >> 63;
    b = x3 >> 62;
    c = x3 >> 57;
    d = x2 ^ a ^ b ^ c;

    t[0] = d;
    t[1] = x3;
    e[0] = (t[0] << 1);
    e[1] = (t[1] << 1) ^ (t[0] >> 63);
    f[0] = (t[0] << 2);
    f[1] = (t[1] << 2) ^ (t[0] >> 62);
    g[0] = (t[0] << 7);
    g[1] = (t[1] << 7) ^ (t[0] >> 57);

    r[0] = d ^ e[0] ^ f[0] ^ g[0] ^ x0;
    r[1] = x3 ^ e[1] ^ f[1] ^ g[1] ^ x1;

    /* Explicit LE word layout so the result matches across LE and BE hosts. */
    xInOut[0] = (uint32_t)(r[0]);
    xInOut[1] = (uint32_t)(r[0] >> 32);
    xInOut[2] = (uint32_t)(r[1]);
    xInOut[3] = (uint32_t)(r[1] >> 32);
}

/* --------------------------------------------------------------------------------------------- */
/* Bit-reverses a single byte.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static inline uint32_t _SSFAESGCMReverseByte(uint8_t x)
{
    x = ((x & 0xf0) >> 4) | ((x & 0x0f) << 4);
    x = ((x & 0xcc) >> 2) | ((x & 0x33) << 2);
    x = ((x & 0xaa) >> 1) | ((x & 0x55) << 1);
    return x;
}

/* --------------------------------------------------------------------------------------------- */
/* Bit-reverses each byte of a uint32_t independently.                                           */
/* --------------------------------------------------------------------------------------------- */
static inline uint32_t _SSFAESGCMReverseBytes(uint32_t x)
{
    return (_SSFAESGCMReverseByte(x & 0xff)
           ^ (_SSFAESGCMReverseByte((x >> 8) & 0xff) << 8)
           ^ (_SSFAESGCMReverseByte((x >> 16) & 0xff) << 16)
           ^ (_SSFAESGCMReverseByte((x >> 24) & 0xff) << 24));
}

/* GHASH key H, bit-reversed into the multiply's word order once per GHASH call */
typedef struct
{
    uint32_t y[4];
    uint32_t y01;
    uint32_t y23;
    uint32_t y02;
    uint32_t y13;
    uint32_t y0123;
} _SSFAESGCMHKey_t;

/* GF(2^128) multiply scratch, kept in GHASH's frame and wiped once per call */
typedef struct
{
    uint32_t x[4];
    uint32_t res[8];
    uint32_t ac128[4];
    uint32_t bd128[4];
    uint32_t abCd128[4];
    uint32_t ac64[2];    /* The multiply's 64-bit partial products: here, not on MulH's frame, */
    uint32_t bd64[2];    /* so the once-per-call wipe of the work struct covers them (SYM-02)  */
    uint32_t abCd64[2];
} _SSFAESGCMWork_t;

/* --------------------------------------------------------------------------------------------- */
/* Prepares H for the multiply: words bit-reversed and Karatsuba operand sums.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESGCMPrepH(_SSFAESGCMHKey_t *hkOut, const uint8_t *h, size_t hLen)
{
    SSF_REQUIRE(hkOut != NULL);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(hLen == 16u);

    _SSF_AESGCM_COUNT(_ssfaesgcmHPreps);
    hkOut->y[3] = _SSFAESGCMReverseBytes(SSF_GETU32LE(h));
    hkOut->y[2] = _SSFAESGCMReverseBytes(SSF_GETU32LE(&h[4]));
    hkOut->y[1] = _SSFAESGCMReverseBytes(SSF_GETU32LE(&h[8]));
    hkOut->y[0] = _SSFAESGCMReverseBytes(SSF_GETU32LE(&h[12]));
    hkOut->y01 = hkOut->y[0] ^ hkOut->y[1];
    hkOut->y23 = hkOut->y[2] ^ hkOut->y[3];
    hkOut->y02 = hkOut->y[0] ^ hkOut->y[2];
    hkOut->y13 = hkOut->y[1] ^ hkOut->y[3];
    hkOut->y0123 = hkOut->y01 ^ hkOut->y23;
}

/* --------------------------------------------------------------------------------------------- */
/* w->res = w->x * H in GF(2^128), both bit-reversed (Karatsuba carryless multiply, reduce).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESGCMMulH(_SSFAESGCMWork_t *w, const _SSFAESGCMHKey_t *hk)
{
    uint32_t *ac64 = w->ac64;
    uint32_t *bd64 = w->bd64;
    uint32_t *abCd64 = w->abCd64;
    const uint32_t *x;

    /* No argument checks by design: only _SSFAESGCMAbsorb calls this, per block, after checking */
    /* w and hk. See wip/dbc_hot_audit.txt item C before adding any back. */
    x = w->x;
    _SSFAESGCMCarryless32Mult(x[0], hk->y[0], &ac64[1], &ac64[0]);
    _SSFAESGCMCarryless32Mult(x[1], hk->y[1], &bd64[1], &bd64[0]);
    _SSFAESGCMCarryless32Mult((x[0] ^ x[1]), hk->y01, &abCd64[1], &abCd64[0]);
    abCd64[0] ^= ac64[0] ^ bd64[0];
    abCd64[1] ^= ac64[1] ^ bd64[1];

    w->ac128[0] = ac64[0];
    w->ac128[1] = ac64[1] ^ abCd64[0];
    w->ac128[2] = abCd64[1] ^ bd64[0];
    w->ac128[3] = bd64[1];

    _SSFAESGCMCarryless32Mult(x[2], hk->y[2], &ac64[1], &ac64[0]);
    _SSFAESGCMCarryless32Mult(x[3], hk->y[3], &bd64[1], &bd64[0]);
    _SSFAESGCMCarryless32Mult((x[2] ^ x[3]), hk->y23, &abCd64[1], &abCd64[0]);
    abCd64[0] ^= ac64[0] ^ bd64[0];
    abCd64[1] ^= ac64[1] ^ bd64[1];

    w->bd128[0] = ac64[0];
    w->bd128[1] = ac64[1] ^ abCd64[0];
    w->bd128[2] = abCd64[1] ^ bd64[0];
    w->bd128[3] = bd64[1];

    _SSFAESGCMCarryless32Mult((x[0] ^ x[2]), hk->y02, &ac64[1], &ac64[0]);
    _SSFAESGCMCarryless32Mult((x[1] ^ x[3]), hk->y13, &bd64[1], &bd64[0]);
    _SSFAESGCMCarryless32Mult((x[0] ^ x[1] ^ x[2] ^ x[3]), hk->y0123, &abCd64[1], &abCd64[0]);
    abCd64[0] ^= ac64[0] ^ bd64[0];
    abCd64[1] ^= ac64[1] ^ bd64[1];

    w->abCd128[0] = ac64[0] ^ w->ac128[0] ^ w->bd128[0];
    w->abCd128[1] = ac64[1] ^ abCd64[0] ^ w->ac128[1] ^ w->bd128[1];
    w->abCd128[2] = abCd64[1] ^ bd64[0] ^ w->ac128[2] ^ w->bd128[2];
    w->abCd128[3] = bd64[1] ^ w->ac128[3] ^ w->bd128[3];

    w->res[0] = w->ac128[0];
    w->res[1] = w->ac128[1];
    w->res[2] = w->ac128[2] ^ w->abCd128[0];
    w->res[3] = w->ac128[3] ^ w->abCd128[1];
    w->res[4] = w->abCd128[2] ^ w->bd128[0];
    w->res[5] = w->abCd128[3] ^ w->bd128[1];
    w->res[6] = w->bd128[2];
    w->res[7] = w->bd128[3];

    _SSFAESGCMCarrylessReduce(w->res);
}

/* --------------------------------------------------------------------------------------------- */
/* acc = (acc XOR block) * H; acc is the bit-reversed accumulator in multiply word order.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESGCMAbsorb(uint32_t *accInOut, const uint8_t *block, const _SSFAESGCMHKey_t *hk,
                             _SSFAESGCMWork_t *w)
{
    SSF_REQUIRE(accInOut != NULL);
    SSF_REQUIRE(block != NULL);
    SSF_REQUIRE(hk != NULL);
    SSF_REQUIRE(w != NULL);

    /* Bit reversal is linear over XOR, so only the incoming block needs reversing */
    w->x[3] = accInOut[3] ^ _SSFAESGCMReverseBytes(SSF_GETU32LE(block));
    w->x[2] = accInOut[2] ^ _SSFAESGCMReverseBytes(SSF_GETU32LE(&block[4]));
    w->x[1] = accInOut[1] ^ _SSFAESGCMReverseBytes(SSF_GETU32LE(&block[8]));
    w->x[0] = accInOut[0] ^ _SSFAESGCMReverseBytes(SSF_GETU32LE(&block[12]));
    _SSFAESGCMMulH(w, hk);
    accInOut[3] = w->res[0];
    accInOut[2] = w->res[1];
    accInOut[1] = w->res[2];
    accInOut[0] = w->res[3];
}

/* --------------------------------------------------------------------------------------------- */
/* Iterative GHASH update: yInOut := (yInOut XOR each 16-byte block of x) * h, in GF(2^128).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESGCMGHASH(const uint8_t *x, size_t xLen, const uint8_t *h, size_t hLen,
                            uint8_t *yInOut, size_t ySize)
{
    uint8_t buf[16];
    _SSFAESGCMHKey_t hk;
    _SSFAESGCMWork_t w;
    uint32_t acc[4];
    size_t pos;
    size_t iters;
    size_t i;

    /* xLen == 0 is the legitimate empty-AAD / empty-plaintext (auth-only GCM) case. */
    if (xLen == 0u) return;

    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(yInOut != NULL);

    SSF_REQUIRE(hLen == 16);
    SSF_REQUIRE(ySize == 16);

    /* H and the accumulator enter the multiply's bit-reversed form once for the whole call */
    _SSFAESGCMPrepH(&hk, h, hLen);
    acc[3] = _SSFAESGCMReverseBytes(SSF_GETU32LE(yInOut));
    acc[2] = _SSFAESGCMReverseBytes(SSF_GETU32LE(&yInOut[4]));
    acc[1] = _SSFAESGCMReverseBytes(SSF_GETU32LE(&yInOut[8]));
    acc[0] = _SSFAESGCMReverseBytes(SSF_GETU32LE(&yInOut[12]));

    pos = 0u;
    iters = xLen >> 4;
    for (i = 0; i < iters; i++)
    {
        _SSFAESGCMAbsorb(acc, &x[pos], &hk, &w);
        pos += 16u;
    }

    /* Is there a partial trailing block? */
    memset(buf, 0, sizeof(buf));
    if (pos < xLen)
    {
        /* Yes, zero-pad it to 16 bytes and absorb. */
        SSF_ASSERT((xLen - pos) <= sizeof(buf));
        memcpy(buf, &x[pos], xLen - pos);
        _SSFAESGCMAbsorb(acc, buf, &hk, &w);
    }

    /* Symmetric inverse of the SSF_GETU32LE reads above (host-endian-safe). */
    SSF_PUTU32LE(&yInOut[0],  _SSFAESGCMReverseBytes(acc[3]));
    SSF_PUTU32LE(&yInOut[4],  _SSFAESGCMReverseBytes(acc[2]));
    SSF_PUTU32LE(&yInOut[8],  _SSFAESGCMReverseBytes(acc[1]));
    SSF_PUTU32LE(&yInOut[12], _SSFAESGCMReverseBytes(acc[0]));

    /* Every block's intermediates, H and the accumulator are key / data derived: wipe once */
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_AESGCM_SCRUB_HOOK_OBJ(w);
    SSFCryptSecureZero(&hk, sizeof(hk));
    _SSF_AESGCM_SCRUB_HOOK_OBJ(hk);
    SSFCryptSecureZero(acc, sizeof(acc));
    _SSF_AESGCM_SCRUB_HOOK(acc);
    SSFCryptSecureZero(buf, sizeof(buf));
    _SSF_AESGCM_SCRUB_HOOK(buf);
}

/* --------------------------------------------------------------------------------------------- */
/* GCTR mode: XORs x into yOut using AES-CTR keystream starting from initial counter block icb.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESGCMGCTR(const uint8_t *x, size_t xLen, const SSFAESKeySchedule_t *ks,
                           const uint8_t *icb, size_t icbLen, uint8_t *yOut, size_t ySize)
{
    uint8_t cb[16];
    uint8_t buf[16];
    size_t i;
    size_t n;

    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE(yOut != NULL);
    SSF_REQUIRE(ks != NULL);
    SSF_REQUIRE(icb != NULL);
    SSF_REQUIRE(icbLen == 16);
    SSF_REQUIRE(xLen > 0u);
    SSF_REQUIRE(xLen <= ySize);

    memcpy(cb, icb, sizeof(cb));

    /* Are x and yOut different buffers? (memcpy with x == yOut is UB, C11 7.24.2.1) */
    if (x != yOut)
    {
        /* Yes, copy the input to the output; the keystream is XORed into yOut below. */
        memcpy(yOut, x, xLen);
    }
    /* No, in place; yOut already holds the input. */

    n = xLen & (~(size_t)0xFu);
    /* Per-block encrypts skip the argument checks: ks was built by the caller, cb and buf are */
    /* 16-byte locals. See wip/dbc_hot_audit.txt item C before adding any back. */
    for (i = 0; i < n; i += 16u)
    {
        _SSFAESKSBlockEncryptNoCheck(ks, cb, buf);
        BLOCK_XOR(&yOut[i], buf);
        _SSFAESGCMBlockInc32(cb);
    }

    /* Is there a partial trailing block? */
    if (i < xLen)
    {
        /* Yes, encrypt one more keystream block and XOR only the leftover bytes. */
        _SSFAESKSBlockEncryptNoCheck(ks, cb, buf);

        for (i = 0; i < (xLen & (size_t)0xFu); i++)
        {
            yOut[n + i] ^= buf[i];
        }
    }
    SSFCryptSecureZero(cb, sizeof(cb));
    _SSF_AESGCM_SCRUB_HOOK(cb);
    SSFCryptSecureZero(buf, sizeof(buf));
    _SSF_AESGCM_SCRUB_HOOK(buf);
}

/* --------------------------------------------------------------------------------------------- */
/* Wipes the 16-byte locals every GCM entry point holds; J0 = GHASH_H(IV) for a non-96-bit IV    */
/* discloses H, so J0 and J1 are as secret as h and s.                                           */
/* --------------------------------------------------------------------------------------------- */
#define _SSF_AESGCM_WIPE_LOCALS() do { \
    SSFCryptSecureZero(h, sizeof(h)); _SSF_AESGCM_SCRUB_HOOK(h); \
    SSFCryptSecureZero(s, sizeof(s)); _SSF_AESGCM_SCRUB_HOOK(s); \
    SSFCryptSecureZero(j0, sizeof(j0)); _SSF_AESGCM_SCRUB_HOOK(j0); \
    SSFCryptSecureZero(j1, sizeof(j1)); _SSF_AESGCM_SCRUB_HOOK(j1); \
    SSFCryptSecureZero(buf, sizeof(buf)); _SSF_AESGCM_SCRUB_HOOK(buf); \
} while (0)

/* --------------------------------------------------------------------------------------------- */
/* Performs AES-GCM encryption.                                                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFAESGCMEncrypt(const uint8_t *pt, size_t ptLen, const uint8_t *iv, size_t ivLen,
                      const uint8_t *auth, size_t authLen, const uint8_t *key, size_t keyLen,
                      uint8_t *tagOut, size_t tagSize, uint8_t *ctOut, size_t ctSize)
{
    uint8_t h[16] = {0};
    uint8_t s[16] = {0};
    uint8_t j0[16] = {0};
    uint8_t j1[16] = {0};
    uint8_t buf[16] = {0};
    uint64_t t;
    SSFAESKeySchedule_t ks = {0};

    SSF_REQUIRE(iv != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(tagOut != NULL);
    SSF_REQUIRE((pt != NULL) || (ptLen == 0u));
    SSF_REQUIRE((ctOut != NULL) || (ptLen == 0u));
    SSF_REQUIRE((auth != NULL) || (authLen == 0u));
    SSF_REQUIRE(ptLen < ((uint32_t)512u * 1024u * 1024u));
    SSF_REQUIRE(ptLen <= ctSize);
    SSF_REQUIRE(ivLen > 0);
    SSF_REQUIRE((keyLen == 16) || (keyLen == 24) || (keyLen == 32));
    SSF_REQUIRE(((tagSize >= 12) && (tagSize <= 16)) || (tagSize == 8) || (tagSize == 4));

    /* Expand the round keys once for the hash subkey H and every GCTR keystream block. */
    SSFAESKeyScheduleInit(&ks, key, keyLen);
    SSFAESKSBlockEncrypt(&ks, h, sizeof(h), h, sizeof(h));

    /* Is the IV exactly 96 bits (the GCM fast path)? */
    if (ivLen == 12)
    {
        /* Yes, J_0 = IV || 0x00000001 directly. */
        memcpy(j0, iv, ivLen);
        SSF_PUTU32BE(&j0[12], 1);
    }
    else
    {
        /* No, J_0 = GHASH(IV || 0^s || len(IV)). */
        _SSFAESGCMGHASH(iv, ivLen, h, sizeof(h), j0, sizeof(j0));
        t = ((uint64_t)ivLen) << 3;
        SSF_PUTU64BE(&buf[8], t);
        _SSFAESGCMGHASH(buf, sizeof(buf), h, sizeof(h), j0, sizeof(j0));
    }

    memcpy(j1, j0, sizeof(j1));
    _SSFAESGCMBlockInc32(j1);

    /* Is there plaintext to encrypt? (skip the GCTR call when ptLen == 0 / GMAC-only use.) */
    if (ptLen > 0u)
    {
        /* Yes, encrypt under counter J_1. */
        _SSFAESGCMGCTR(pt, ptLen, &ks, j1, sizeof(j1), ctOut, ptLen);
    }

    t = ((uint64_t)authLen) << 3;
    SSF_PUTU64BE(buf, t);
    t = ((uint64_t)ptLen) << 3;
    SSF_PUTU64BE(&buf[8], t);

    _SSFAESGCMGHASH(auth, authLen, h, sizeof(h), s, sizeof(s));
    _SSFAESGCMGHASH(ctOut, ptLen, h, sizeof(h), s, sizeof(s));
    _SSFAESGCMGHASH(buf, sizeof(buf), h, sizeof(h), s, sizeof(s));

    _SSFAESGCMGCTR(s, sizeof(s), &ks, j0, sizeof(j0), s, sizeof(s));

    memcpy(tagOut, s, tagSize);
    SSFAESKeyScheduleDeInit(&ks);
    _SSF_AESGCM_WIPE_LOCALS();
}

/* --------------------------------------------------------------------------------------------- */
/* If tag verifies, decrypts ct into pt, returns true, else zeroes pt and returns false.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFAESGCMDecrypt(const uint8_t *ct, size_t ctLen, const uint8_t *iv, size_t ivLen,
                      const uint8_t *auth, size_t authLen, const uint8_t *key, size_t keyLen,
                      const uint8_t *tag, size_t tagLen, uint8_t *ptOut, size_t ptSize)
{
    uint8_t h[16] = { 0 };
    uint8_t s[16] = { 0 };
    uint8_t j0[16] = { 0 };
    uint8_t j1[16] = { 0 };
    uint8_t buf[16] = { 0 };
    uint64_t t;
    SSFAESKeySchedule_t ks = {0};

    SSF_REQUIRE(iv != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(tag != NULL);
    SSF_REQUIRE((ct != NULL) || (ctLen == 0u));
    SSF_REQUIRE((ptOut != NULL) || (ctLen == 0u));
    SSF_REQUIRE((auth != NULL) || (authLen == 0u));

    SSF_REQUIRE(ctLen <= ptSize);
    SSF_REQUIRE(ivLen > 0);
    SSF_REQUIRE((keyLen == 16) || (keyLen == 24) || (keyLen == 32));
    SSF_REQUIRE(((tagLen >= 12) && (tagLen <= 16)) || (tagLen == 8) || (tagLen == 4));

    /* Is ctLen, which may come from the wire, at or above the 512 MiB cap? */
    if (ctLen >= ((uint32_t)512u * 1024u * 1024u))
    {
        /* Yes, refuse it without reading ct or writing ptOut */
        return false;
    }

    /* Expand the round keys once for the hash subkey H and every GCTR keystream block. */
    SSFAESKeyScheduleInit(&ks, key, keyLen);
    SSFAESKSBlockEncrypt(&ks, h, sizeof(h), h, sizeof(h));

    /* Is the IV exactly 96 bits (the GCM fast path)? */
    if (ivLen == 12)
    {
        /* Yes, J_0 = IV || 0x00000001 directly. */
        memcpy(j0, iv, ivLen);
        SSF_PUTU32BE(&j0[12], 1);
    }
    else
    {
        /* No, J_0 = GHASH(IV || 0^s || len(IV)). */
        _SSFAESGCMGHASH(iv, ivLen, h, sizeof(h), j0, sizeof(j0));
        t = ((uint64_t)ivLen) << 3;
        SSF_PUTU64BE(&buf[8], t);
        _SSFAESGCMGHASH(buf, sizeof(buf), h, sizeof(h), j0, sizeof(j0));
    }

    memcpy(j1, j0, sizeof(j1));
    _SSFAESGCMBlockInc32(j1);

    /* Authenticate ct before GCTR overwrites a possibly aliased pt */
    t = ((uint64_t)authLen) << 3;
    SSF_PUTU64BE(buf, t);
    t = ((uint64_t)ctLen) << 3;
    SSF_PUTU64BE(&buf[8], t);

    _SSFAESGCMGHASH(auth, authLen, h, sizeof(h), s, sizeof(s));
    _SSFAESGCMGHASH(ct, ctLen, h, sizeof(h), s, sizeof(s));
    _SSFAESGCMGHASH(buf, sizeof(buf), h, sizeof(h), s, sizeof(s));

    _SSFAESGCMGCTR(s, sizeof(s), &ks, j0, sizeof(j0), s, sizeof(s));

    /* Did the tags differ? (constant-time compare) */
    if (SSFCryptCTMemEq(s, tag, tagLen) == false)
    {
        /* Yes, authentication failed; zero the plaintext. */
        SSFAESKeyScheduleDeInit(&ks);
        if (ctLen > 0u) memset(ptOut, 0, ctLen);
        _SSF_AESGCM_WIPE_LOCALS();
        return false;
    }

    /* No, tags match. */

    /* Is there ciphertext to decrypt? (skip GCTR when ctLen == 0 / GMAC-only use.) */
    if (ctLen > 0u)
    {
        /* Yes, decrypt under counter J_1. */
        _SSFAESGCMGCTR(ct, ctLen, &ks, j1, sizeof(j1), ptOut, ptSize);
    }

    SSFAESKeyScheduleDeInit(&ks);
    _SSF_AESGCM_WIPE_LOCALS();
    return true;
}

