/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfrs.c                                                                                       */
/* Provides Reed-Solomon FEC encoder/decoder interface.                                          */
/*                                                                                               */
/* Limitations:                                                                                  */
/*     Decode interface does not support erasure corrections, only error corrections.            */
/*     Eraseure corrections are only useful if the location of an error is known.                */
/*                                                                                               */
/* Reed-Solomon algorithms and code inspired and adapted from:                                   */
/*     https://en.wikiversity.org/wiki/Reed-Solomon_codes_for_coders                             */
/*                                                                                               */
/* MOD255 macro algorithm inspired and adapted from:                                             */
/*     http://homepage.cs.uiowa.edu/~jones/bcd/mod.shtml                                         */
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
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include "ssfrs.h"
#include "ssfassert.h"
#include "ssf.h"

/* --------------------------------------------------------------------------------------------- */
/* Galois Field GF(2^8) Base Operations                                                          */
/* --------------------------------------------------------------------------------------------- */

/* GF(2^8) logarithm lookup table */
static const uint8_t _SSFRSGFLog[256] =
{
    0x00, 0x00, 0x01, 0x19, 0x02, 0x32, 0x1A, 0xC6, 0x03, 0xDF, 0x33, 0xEE, 0x1B, 0x68, 0xC7, 0x4B,
    0x04, 0x64, 0xE0, 0x0E, 0x34, 0x8D, 0xEF, 0x81, 0x1C, 0xC1, 0x69, 0xF8, 0xC8, 0x08, 0x4C, 0x71,
    0x05, 0x8A, 0x65, 0x2F, 0xE1, 0x24, 0x0F, 0x21, 0x35, 0x93, 0x8E, 0xDA, 0xF0, 0x12, 0x82, 0x45,
    0x1D, 0xB5, 0xC2, 0x7D, 0x6A, 0x27, 0xF9, 0xB9, 0xC9, 0x9A, 0x09, 0x78, 0x4D, 0xE4, 0x72, 0xA6,
    0x06, 0xBF, 0x8B, 0x62, 0x66, 0xDD, 0x30, 0xFD, 0xE2, 0x98, 0x25, 0xB3, 0x10, 0x91, 0x22, 0x88,
    0x36, 0xD0, 0x94, 0xCE, 0x8F, 0x96, 0xDB, 0xBD, 0xF1, 0xD2, 0x13, 0x5C, 0x83, 0x38, 0x46, 0x40,
    0x1E, 0x42, 0xB6, 0xA3, 0xC3, 0x48, 0x7E, 0x6E, 0x6B, 0x3A, 0x28, 0x54, 0xFA, 0x85, 0xBA, 0x3D,
    0xCA, 0x5E, 0x9B, 0x9F, 0x0A, 0x15, 0x79, 0x2B, 0x4E, 0xD4, 0xE5, 0xAC, 0x73, 0xF3, 0xA7, 0x57,
    0x07, 0x70, 0xC0, 0xF7, 0x8C, 0x80, 0x63, 0x0D, 0x67, 0x4A, 0xDE, 0xED, 0x31, 0xC5, 0xFE, 0x18,
    0xE3, 0xA5, 0x99, 0x77, 0x26, 0xB8, 0xB4, 0x7C, 0x11, 0x44, 0x92, 0xD9, 0x23, 0x20, 0x89, 0x2E,
    0x37, 0x3F, 0xD1, 0x5B, 0x95, 0xBC, 0xCF, 0xCD, 0x90, 0x87, 0x97, 0xB2, 0xDC, 0xFC, 0xBE, 0x61,
    0xF2, 0x56, 0xD3, 0xAB, 0x14, 0x2A, 0x5D, 0x9E, 0x84, 0x3C, 0x39, 0x53, 0x47, 0x6D, 0x41, 0xA2,
    0x1F, 0x2D, 0x43, 0xD8, 0xB7, 0x7B, 0xA4, 0x76, 0xC4, 0x17, 0x49, 0xEC, 0x7F, 0x0C, 0x6F, 0xF6,
    0x6C, 0xA1, 0x3B, 0x52, 0x29, 0x9D, 0x55, 0xAA, 0xFB, 0x60, 0x86, 0xB1, 0xBB, 0xCC, 0x3E, 0x5A,
    0xCB, 0x59, 0x5F, 0xB0, 0x9C, 0xA9, 0xA0, 0x51, 0x0B, 0xF5, 0x16, 0xEB, 0x7A, 0x75, 0x2C, 0xD7,
    0x4F, 0xAE, 0xD5, 0xE9, 0xE6, 0xE7, 0xAD, 0xE8, 0x74, 0xD6, 0xF4, 0xEA, 0xA8, 0x50, 0x58, 0xAF
};

/* GF(2^8) exponent lookup table */
static const uint8_t _SSFRSGFExp[] =
{
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1D, 0x3A, 0x74, 0xE8, 0xCD, 0x87, 0x13, 0x26,
    0x4C, 0x98, 0x2D, 0x5A, 0xB4, 0x75, 0xEA, 0xC9, 0x8F, 0x03, 0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0,
    0x9D, 0x27, 0x4E, 0x9C, 0x25, 0x4A, 0x94, 0x35, 0x6A, 0xD4, 0xB5, 0x77, 0xEE, 0xC1, 0x9F, 0x23,
    0x46, 0x8C, 0x05, 0x0A, 0x14, 0x28, 0x50, 0xA0, 0x5D, 0xBA, 0x69, 0xD2, 0xB9, 0x6F, 0xDE, 0xA1,
    0x5F, 0xBE, 0x61, 0xC2, 0x99, 0x2F, 0x5E, 0xBC, 0x65, 0xCA, 0x89, 0x0F, 0x1E, 0x3C, 0x78, 0xF0,
    0xFD, 0xE7, 0xD3, 0xBB, 0x6B, 0xD6, 0xB1, 0x7F, 0xFE, 0xE1, 0xDF, 0xA3, 0x5B, 0xB6, 0x71, 0xE2,
    0xD9, 0xAF, 0x43, 0x86, 0x11, 0x22, 0x44, 0x88, 0x0D, 0x1A, 0x34, 0x68, 0xD0, 0xBD, 0x67, 0xCE,
    0x81, 0x1F, 0x3E, 0x7C, 0xF8, 0xED, 0xC7, 0x93, 0x3B, 0x76, 0xEC, 0xC5, 0x97, 0x33, 0x66, 0xCC,
    0x85, 0x17, 0x2E, 0x5C, 0xB8, 0x6D, 0xDA, 0xA9, 0x4F, 0x9E, 0x21, 0x42, 0x84, 0x15, 0x2A, 0x54,
    0xA8, 0x4D, 0x9A, 0x29, 0x52, 0xA4, 0x55, 0xAA, 0x49, 0x92, 0x39, 0x72, 0xE4, 0xD5, 0xB7, 0x73,
    0xE6, 0xD1, 0xBF, 0x63, 0xC6, 0x91, 0x3F, 0x7E, 0xFC, 0xE5, 0xD7, 0xB3, 0x7B, 0xF6, 0xF1, 0xFF,
    0xE3, 0xDB, 0xAB, 0x4B, 0x96, 0x31, 0x62, 0xC4, 0x95, 0x37, 0x6E, 0xDC, 0xA5, 0x57, 0xAE, 0x41,
    0x82, 0x19, 0x32, 0x64, 0xC8, 0x8D, 0x07, 0x0E, 0x1C, 0x38, 0x70, 0xE0, 0xDD, 0xA7, 0x53, 0xA6,
    0x51, 0xA2, 0x59, 0xB2, 0x79, 0xF2, 0xF9, 0xEF, 0xC3, 0x9B, 0x2B, 0x56, 0xAC, 0x45, 0x8A, 0x09,
    0x12, 0x24, 0x48, 0x90, 0x3D, 0x7A, 0xF4, 0xF5, 0xF7, 0xF3, 0xFB, 0xEB, 0xCB, 0x8B, 0x0B, 0x16,
    0x2C, 0x58, 0xB0, 0x7D, 0xFA, 0xE9, 0xCF, 0x83, 0x1B, 0x36, 0x6C, 0xD8, 0xAD, 0x47, 0x8E
#if SSF_RS_ENABLE_GF_MUL_OPT == 1
                                                                                            , 0x01,
    0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1D, 0x3A, 0x74, 0xE8, 0xCD, 0x87, 0x13, 0x26, 0x4C,
    0x98, 0x2D, 0x5A, 0xB4, 0x75, 0xEA, 0xC9, 0x8F, 0x03, 0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0, 0x9D,
    0x27, 0x4E, 0x9C, 0x25, 0x4A, 0x94, 0x35, 0x6A, 0xD4, 0xB5, 0x77, 0xEE, 0xC1, 0x9F, 0x23, 0x46,
    0x8C, 0x05, 0x0A, 0x14, 0x28, 0x50, 0xA0, 0x5D, 0xBA, 0x69, 0xD2, 0xB9, 0x6F, 0xDE, 0xA1, 0x5F,
    0xBE, 0x61, 0xC2, 0x99, 0x2F, 0x5E, 0xBC, 0x65, 0xCA, 0x89, 0x0F, 0x1E, 0x3C, 0x78, 0xF0, 0xFD,
    0xE7, 0xD3, 0xBB, 0x6B, 0xD6, 0xB1, 0x7F, 0xFE, 0xE1, 0xDF, 0xA3, 0x5B, 0xB6, 0x71, 0xE2, 0xD9,
    0xAF, 0x43, 0x86, 0x11, 0x22, 0x44, 0x88, 0x0D, 0x1A, 0x34, 0x68, 0xD0, 0xBD, 0x67, 0xCE, 0x81,
    0x1F, 0x3E, 0x7C, 0xF8, 0xED, 0xC7, 0x93, 0x3B, 0x76, 0xEC, 0xC5, 0x97, 0x33, 0x66, 0xCC, 0x85,
    0x17, 0x2E, 0x5C, 0xB8, 0x6D, 0xDA, 0xA9, 0x4F, 0x9E, 0x21, 0x42, 0x84, 0x15, 0x2A, 0x54, 0xA8,
    0x4D, 0x9A, 0x29, 0x52, 0xA4, 0x55, 0xAA, 0x49, 0x92, 0x39, 0x72, 0xE4, 0xD5, 0xB7, 0x73, 0xE6,
    0xD1, 0xBF, 0x63, 0xC6, 0x91, 0x3F, 0x7E, 0xFC, 0xE5, 0xD7, 0xB3, 0x7B, 0xF6, 0xF1, 0xFF, 0xE3,
    0xDB, 0xAB, 0x4B, 0x96, 0x31, 0x62, 0xC4, 0x95, 0x37, 0x6E, 0xDC, 0xA5, 0x57, 0xAE, 0x41, 0x82,
    0x19, 0x32, 0x64, 0xC8, 0x8D, 0x07, 0x0E, 0x1C, 0x38, 0x70, 0xE0, 0xDD, 0xA7, 0x53, 0xA6, 0x51,
    0xA2, 0x59, 0xB2, 0x79, 0xF2, 0xF9, 0xEF, 0xC3, 0x9B, 0x2B, 0x56, 0xAC, 0x45, 0x8A, 0x09, 0x12,
    0x24, 0x48, 0x90, 0x3D, 0x7A, 0xF4, 0xF5, 0xF7, 0xF3, 0xFB, 0xEB, 0xCB, 0x8B, 0x0B, 0x16, 0x2C,
    0x58, 0xB0, 0x7D, 0xFA, 0xE9, 0xCF, 0x83, 0x1B, 0x36, 0x6C, 0xD8, 0xAD, 0x47, 0x8E, 0x01, 0x02
#endif
};

static const uint8_t _SSFRSGFInv[256] =
{
    0x01, 0x01, 0x8E, 0xF4, 0x47, 0xA7, 0x7A, 0xBA, 0xAD, 0x9D, 0xDD, 0x98, 0x3D, 0xAA, 0x5D, 0x96,
    0xD8, 0x72, 0xC0, 0x58, 0xE0, 0x3E, 0x4C, 0x66, 0x90, 0xDE, 0x55, 0x80, 0xA0, 0x83, 0x4B, 0x2A,
    0x6C, 0xED, 0x39, 0x51, 0x60, 0x56, 0x2C, 0x8A, 0x70, 0xD0, 0x1F, 0x4A, 0x26, 0x8B, 0x33, 0x6E,
    0x48, 0x89, 0x6F, 0x2E, 0xA4, 0xC3, 0x40, 0x5E, 0x50, 0x22, 0xCF, 0xA9, 0xAB, 0x0C, 0x15, 0xE1,
    0x36, 0x5F, 0xF8, 0xD5, 0x92, 0x4E, 0xA6, 0x04, 0x30, 0x88, 0x2B, 0x1E, 0x16, 0x67, 0x45, 0x93,
    0x38, 0x23, 0x68, 0x8C, 0x81, 0x1A, 0x25, 0x61, 0x13, 0xC1, 0xCB, 0x63, 0x97, 0x0E, 0x37, 0x41,
    0x24, 0x57, 0xCA, 0x5B, 0xB9, 0xC4, 0x17, 0x4D, 0x52, 0x8D, 0xEF, 0xB3, 0x20, 0xEC, 0x2F, 0x32,
    0x28, 0xD1, 0x11, 0xD9, 0xE9, 0xFB, 0xDA, 0x79, 0xDB, 0x77, 0x06, 0xBB, 0x84, 0xCD, 0xFE, 0xFC,
    0x1B, 0x54, 0xA1, 0x1D, 0x7C, 0xCC, 0xE4, 0xB0, 0x49, 0x31, 0x27, 0x2D, 0x53, 0x69, 0x02, 0xF5,
    0x18, 0xDF, 0x44, 0x4F, 0x9B, 0xBC, 0x0F, 0x5C, 0x0B, 0xDC, 0xBD, 0x94, 0xAC, 0x09, 0xC7, 0xA2,
    0x1C, 0x82, 0x9F, 0xC6, 0x34, 0xC2, 0x46, 0x05, 0xCE, 0x3B, 0x0D, 0x3C, 0x9C, 0x08, 0xBE, 0xB7,
    0x87, 0xE5, 0xEE, 0x6B, 0xEB, 0xF2, 0xBF, 0xAF, 0xC5, 0x64, 0x07, 0x7B, 0x95, 0x9A, 0xAE, 0xB6,
    0x12, 0x59, 0xA5, 0x35, 0x65, 0xB8, 0xA3, 0x9E, 0xD2, 0xF7, 0x62, 0x5A, 0x85, 0x7D, 0xA8, 0x3A,
    0x29, 0x71, 0xC8, 0xF6, 0xF9, 0x43, 0xD7, 0xD6, 0x10, 0x73, 0x76, 0x78, 0x99, 0x0A, 0x19, 0x91,
    0x14, 0x3F, 0xE6, 0xF0, 0x86, 0xB1, 0xE2, 0xF1, 0xFA, 0x74, 0xF3, 0xB4, 0x6D, 0x21, 0xB2, 0x6A,
    0xE3, 0xE7, 0xB5, 0xEA, 0x03, 0x8F, 0xD3, 0xC9, 0x42, 0xD4, 0xE8, 0x75, 0x7F, 0xFF, 0x7E, 0xFD
};

#define GF_ADD(x, y) (((uint8_t) x) ^ ((uint8_t) y))
#define GF_SUB(x, y) GF_ADD(x, y)
#if SSF_RS_ENABLE_GF_MUL_OPT == 1
#define GF_MUL(x, y) (((x == 0) || (y == 0)) ? 0 : _SSFRSGFExp[_SSFRSGFLog[x] + _SSFRSGFLog[y]])
#else
#define GF_MUL(x, y) (((x == 0) || (y == 0)) ? 0 : \
                      _SSFRSGFExp[MOD255(_SSFRSGFLog[x] + _SSFRSGFLog[y])])
#endif
#define GF_DIV(x, y) ((x == 0) ? 0 : _SSFRSGFExp[MOD255((_SSFRSGFLog[x] + 255) - _SSFRSGFLog[y])])
#define GF_POW(x, p) (_SSFRSGFExp[MOD255(((uint32_t) _SSFRSGFLog[x]) * (p))])
#define GF_INV(x) (_SSFRSGFInv[x])

/* --------------------------------------------------------------------------------------------- */
/* Galois Field GF(2^8) Base Polynomial Operations                                               */
/* --------------------------------------------------------------------------------------------- */
/* Fits a code word and, in decoding, the product of the syndromes and an error locator */
#define _SSF_RS_POLY_SIZE \
    (((SSF_RS_MAX_CHUNK_SIZE + SSF_RS_MAX_SYMBOLS) > ((2u * SSF_RS_MAX_SYMBOLS) + 1u)) ? \
     (SSF_RS_MAX_CHUNK_SIZE + SSF_RS_MAX_SYMBOLS) : ((2u * SSF_RS_MAX_SYMBOLS) + 1u))
typedef struct GFPoly
{
    uint8_t array[_SSF_RS_POLY_SIZE];
    size_t len;
} GFPoly_t;

/* --------------------------------------------------------------------------------------------- */
/* Make a copy of a GF polynomial.                                                               */
/* --------------------------------------------------------------------------------------------- */
#define _GFPolyCopy(src, dst) { \
    memcpy(dst, src, (src)->len); \
    (dst)->len = (src)->len; \
}

#if SSF_RS_ENABLE_DECODING == 1
/* --------------------------------------------------------------------------------------------- */
/* Make a reversed copy of a GF polynomial.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _GFPolyCopyRev(const GFPoly_t *src, GFPoly_t *dst)
{
    uint16_t m;
    uint16_t n;
    size_t remLen;

    SSF_REQUIRE(src != NULL);
    SSF_REQUIRE(dst != NULL);
    SSF_REQUIRE(src != dst);
    SSF_REQUIRE(src->len >= 1u);
    SSF_REQUIRE(src->len <= sizeof(dst->array));

    remLen = src->len;
    m = 0;
    n = (uint16_t) (src->len - 1);
    while (remLen >= 8)
    {
        dst->array[n--] = src->array[m++];
        dst->array[n--] = src->array[m++];
        dst->array[n--] = src->array[m++];
        dst->array[n--] = src->array[m++];
        dst->array[n--] = src->array[m++];
        dst->array[n--] = src->array[m++];
        dst->array[n--] = src->array[m++];
        dst->array[n--] = src->array[m++];
        remLen -= 8;
    }
    for (; m < src->len; m++) { dst->array[n--] = src->array[m]; }
    dst->len = src->len;
}

/* --------------------------------------------------------------------------------------------- */
/* Scale a GF polynomial.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _GFPolyScale(const GFPoly_t *p, uint8_t s, GFPoly_t *d)
{
    size_t len;
    const uint8_t *pptr;
    uint8_t *dptr;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(p->len <= sizeof(d->array));

    len = p->len;
    d->len = len;
    pptr = p->array;
    dptr = d->array;
    while (len >= 8)
    {
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        *dptr = GF_MUL(*pptr, s); dptr++; pptr++;
        len -= 8;
    }
    while (len) { *dptr = GF_MUL(*pptr, s); dptr++; pptr++; len--; }
}

/* --------------------------------------------------------------------------------------------- */
/* Add two polynomials.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _GFPolyAdd(const GFPoly_t *p, const GFPoly_t *q, GFPoly_t *d)
{
    uint16_t k;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(d != p);
    SSF_REQUIRE(d != q);
    SSF_REQUIRE(SSF_MAX(p->len, q->len) <= sizeof(d->array));

    d->len = SSF_MAX(p->len, q->len);
    memset(d->array, 0, d->len);
    for (k = 0; k < p->len; k++) { d->array[(k + d->len) - p->len] = p->array[k]; }
    for (k = 0; k < q->len; k++) { d->array[(k + d->len) - q->len] ^= q->array[k]; }
}

/* --------------------------------------------------------------------------------------------- */
/* Multiply two polynomials.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _GFPolyMul(const GFPoly_t *p, const GFPoly_t *q, GFPoly_t *d)
{
    uint8_t m;
    uint16_t n;
    size_t rem;
    uint8_t qj;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(d != p);
    SSF_REQUIRE(d != q);
    SSF_REQUIRE(p->len >= 1u);
    SSF_REQUIRE(q->len >= 1u);
    SSF_REQUIRE(((p->len + q->len) - 1) <= sizeof(d->array));

    d->len = (p->len + q->len) - 1;
    memset(d->array, 0, d->len);
    for (n = 0; n < q->len; n++)
    {
        qj = q->array[n];
        rem = p->len;
        m = 0;
        while (rem >= 4)
        {
            d->array[m + n] ^= GF_MUL(p->array[m], qj); m++;
            d->array[m + n] ^= GF_MUL(p->array[m], qj); m++;
            d->array[m + n] ^= GF_MUL(p->array[m], qj); m++;
            d->array[m + n] ^= GF_MUL(p->array[m], qj); m++;
            rem -= 4;
        }
        for (; m < p->len; m++) { d->array[m + n] ^= GF_MUL(p->array[m], qj); }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the evaluation of the polynomial.                                                     */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _GFPolyEval(const GFPoly_t *p, uint8_t x)
{
    uint16_t i;
    uint8_t y;
    size_t rem;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->len >= 1u);

    y = p->array[0];
    rem = p->len - 1;
    i = 1;
    while (rem >= 8)
    {
        y = GF_MUL(y, x) ^ p->array[i++];
        y = GF_MUL(y, x) ^ p->array[i++];
        y = GF_MUL(y, x) ^ p->array[i++];
        y = GF_MUL(y, x) ^ p->array[i++];
        y = GF_MUL(y, x) ^ p->array[i++];
        y = GF_MUL(y, x) ^ p->array[i++];
        y = GF_MUL(y, x) ^ p->array[i++];
        y = GF_MUL(y, x) ^ p->array[i++];
        rem -= 8;
    }
    for (; i < p->len; i++) { y = GF_MUL(y, x) ^ p->array[i]; }
    return y;
}
#endif /* SSF_RS_ENABLE_DECODING */

#if (SSF_RS_ENABLE_ENCODING == 1) || (SSF_RS_ENABLE_DECODING == 1)
/* --------------------------------------------------------------------------------------------- */
/* Divides dividendInOut by divisor in place and returns the remainder in remainderOut.          */
/* --------------------------------------------------------------------------------------------- */
static void _GFPolyDiv(GFPoly_t *dividendInOut, const GFPoly_t *divisor, GFPoly_t *remainderOut)
{
    uint8_t coef;
    uint16_t m;
    uint16_t n;

    SSF_REQUIRE(dividendInOut != NULL);
    SSF_REQUIRE(divisor != NULL);
    SSF_REQUIRE(remainderOut != NULL);
    SSF_REQUIRE(remainderOut != dividendInOut);
    SSF_REQUIRE(divisor->len >= 1u);
    SSF_REQUIRE(dividendInOut->len >= divisor->len);
    SSF_REQUIRE(dividendInOut->len <= sizeof(dividendInOut->array));

    for (m = 0; m <= (dividendInOut->len - divisor->len); m++)
    {
        coef = dividendInOut->array[m];
        /* Is the leading coefficient non-zero? */
        if (coef != 0)
        {
            /* Yes, subtract coef times the divisor */
            for (n = 1; n < divisor->len; n++)
            {
                /* Does this coefficient contribute? */
                if (divisor->array[n] != 0)
                { dividendInOut->array[m + n] ^= GF_MUL(divisor->array[n], coef); }
            }
        }
    }
    remainderOut->len = divisor->len - 1;
    memcpy(remainderOut->array, &dividendInOut->array[dividendInOut->len - remainderOut->len],
           remainderOut->len);
}
#endif /* SSF_RS_ENABLE_ENCODING || SSF_RS_ENABLE_DECODING */

/* --------------------------------------------------------------------------------------------- */
/* Reed-Solomon Galois Field GF(2^8) Encoding Operations                                         */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RS_ENABLE_ENCODING == 1
/* --------------------------------------------------------------------------------------------- */
/* Build Reed-Solomon generator polynomial                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _RSGeneratorPoly(uint8_t nsym, GFPoly_t *gOut)
{
    uint16_t k;
    size_t j;
    uint8_t a;

    SSF_REQUIRE(gOut != NULL);
    SSF_REQUIRE(nsym < sizeof(gOut->array));

    gOut->array[0] = 1;
    gOut->len = 1;
    for (k = 0; k < nsym; k++)
    {
        /* Multiply by (x - 2^k) in place */
        a = GF_POW(2, k);
        gOut->array[gOut->len] = 0;
        for (j = gOut->len; j > 0; j--) { gOut->array[j] ^= GF_MUL(gOut->array[j - 1], a); }
        gOut->len++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes a message by returning the "checksum" to attach to the message                        */
/* --------------------------------------------------------------------------------------------- */
static void _RSEncodeMsg(GFPoly_t *msgInOut, uint8_t nsym, GFPoly_t *msgOut)
{
    GFPoly_t gen;

    SSF_REQUIRE(msgInOut != NULL);
    SSF_REQUIRE(msgOut != NULL);
    SSF_REQUIRE((msgInOut->len + nsym) <= sizeof(msgInOut->array));

    _RSGeneratorPoly(nsym, &gen);

    memset(&msgInOut->array[msgInOut->len], 0, gen.len - 1);
    msgInOut->len += gen.len - 1;
    _GFPolyDiv(msgInOut, &gen, msgOut);
}
#endif /* SSF_RS_ENABLE_ENCODING */

/* --------------------------------------------------------------------------------------------- */
/* Reed-Solomon Galois Field GF(2^8) Decoding Operations                                         */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RS_ENABLE_DECODING == 1
/* --------------------------------------------------------------------------------------------- */
/* Calculate syndromes.                                                                          */
/* --------------------------------------------------------------------------------------------- */
#define _RSCalcSyndromes(msg, nsym, synd) { \
    uint16_t k; \
    memset((synd)->array, 0, ((size_t) nsym) + 1); \
    (synd)->len = ((size_t) nsym) + 1; \
    for (k = 0; k < nsym; k++) { \
        (synd)->array[k + 1] = _GFPolyEval((msg), GF_POW(2, k)); } \
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if syndromes match, else false.                                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _RSCheckSynd(const GFPoly_t *msg, uint8_t nsym, GFPoly_t *syndOut)
{
    uint16_t i;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(syndOut != NULL);
    SSF_REQUIRE(msg != syndOut);
    SSF_REQUIRE(nsym < sizeof(syndOut->array));

    _RSCalcSyndromes(msg, nsym, syndOut);
    for (i = 1; i <= nsym; i++) { if (syndOut->array[i] != 0) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Evaluates for errors.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _RSFindErrorEvaluator(GFPoly_t *synd, GFPoly_t *errLoc, uint8_t nsym,
                                  GFPoly_t *remainderOut)
{
    GFPoly_t tmp;
    GFPoly_t tmp2;

    SSF_REQUIRE(synd != NULL);
    SSF_REQUIRE(errLoc != NULL);
    SSF_REQUIRE(remainderOut != NULL);
    SSF_REQUIRE((((size_t) nsym) + 2) <= sizeof(tmp2.array));

    _GFPolyMul(synd, errLoc, &tmp);
    tmp2.len = ((size_t) nsym) + 2;
    tmp2.array[0] = 1;
    memset(&tmp2.array[1], 0, tmp2.len - 1);
    _GFPolyDiv(&tmp, &tmp2, remainderOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if errors located and fixed, else false.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _RSFindErrorLocator(const GFPoly_t *synd, uint8_t nsym, GFPoly_t *errLocOut)
{
    GFPoly_t oldLoc;
    GFPoly_t newLoc;
    GFPoly_t tmp;
    GFPoly_t tmp2;
    size_t syndShift;
    uint16_t i;
    uint16_t j;
    uint16_t k;
    uint8_t delta;
    size_t errs;

    SSF_REQUIRE(synd != NULL);
    SSF_REQUIRE(errLocOut != NULL);
    SSF_REQUIRE(synd != errLocOut);
    SSF_REQUIRE(synd->len > nsym);
    SSF_REQUIRE(synd->len <= sizeof(synd->array));

    errLocOut->array[0] = 1;
    errLocOut->len = 1;
    oldLoc.array[0] = 1;
    oldLoc.len = 1;

    syndShift = synd->len - nsym;

    for (i = 0; i < nsym; i++)
    {
        k = (uint16_t) (i + syndShift);

        delta = synd->array[k];
        for (j = 1; j < errLocOut->len; j++)
        {
            delta ^= GF_MUL(errLocOut->array[errLocOut->len - 1 - j], synd->array[k - j]);
        }

        /* Shift polynomials to compute the next degree */
        oldLoc.array[oldLoc.len] = 0;
        oldLoc.len++;

        /* Is there a discrepancy? */
        if (delta != 0)
        {
            /* Yes, is the shifted old locator longer than the current one? */
            if (oldLoc.len > errLocOut->len)
            {
                /* Yes, exchange them, scaled */
                _GFPolyScale(&oldLoc, delta, &newLoc);
                _GFPolyScale(errLocOut, GF_INV(delta), &oldLoc);
                _GFPolyCopy(&newLoc, errLocOut);
            }

            /* Update with the discrepancy */
            _GFPolyScale(&oldLoc, delta, &tmp);
            _GFPolyCopy(errLocOut, &tmp2);
            _GFPolyAdd(&tmp2, &tmp, errLocOut);
        }
    }

    /* Is there a leading zero coefficient left to strip? */
    while ((errLocOut->len) && (errLocOut->array[0] == 0))
    {
        errLocOut->len--;
        memmove(&errLocOut->array[0], &errLocOut->array[1], errLocOut->len);
    }
    errs = errLocOut->len - 1;
    /* Are there more errors than can be corrected? */
    if ((errs << 1) > nsym)
    {
        /* Yes */
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if number of errors are correctable, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _RSFindErrors(const GFPoly_t *errLoc, uint8_t nmess, GFPoly_t *errPosOut)
{
    uint8_t errs;
    uint16_t i;

    SSF_REQUIRE(errLoc != NULL);
    SSF_REQUIRE(errLoc->len >= 1u);
    SSF_REQUIRE(errPosOut != NULL);
    SSF_REQUIRE(errLoc != errPosOut);
    SSF_REQUIRE(nmess <= sizeof(errPosOut->array));

    errs = (uint8_t) (errLoc->len - 1);
    errPosOut->len = 0;

    for (i = 0; i < nmess; i++)
    {
        /* Is this a root of the locator? */
        if (_GFPolyEval(errLoc, GF_POW(2, i)) == 0)
        {
            /* Yes, it gives an error position */
            errPosOut->array[errPosOut->len] = (uint8_t) (nmess - 1 - i);
            errPosOut->len++;
        }
    }

    /* Did the search find more or fewer errors than the locator has? */
    if (errPosOut->len != errs)
    {
        /* Yes, not correctable */
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the location of the errors.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _RSFindErrataLocator(const GFPoly_t *ePos, GFPoly_t *eLocOut)
{
    uint16_t i;
    size_t j;
    uint8_t x;

    SSF_REQUIRE(ePos != NULL);
    SSF_REQUIRE(eLocOut != NULL);
    SSF_REQUIRE(ePos->len < sizeof(eLocOut->array));

    eLocOut->array[0] = 1;
    eLocOut->len = 1;

    for (i = 0; i < ePos->len; i++)
    {
        /* Multiply by (2^pos x + 1) in place */
        x = GF_POW(2, ePos->array[i]);
        eLocOut->array[eLocOut->len] = 0;
        for (j = eLocOut->len; j > 0; j--)
        {
            eLocOut->array[j] = GF_MUL(eLocOut->array[j], x) ^ eLocOut->array[j - 1];
        }
        eLocOut->array[0] = GF_MUL(eLocOut->array[0], x);
        eLocOut->len++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the errata in msgInOut at errPos were corrected in place, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _RSCorrectErrata(GFPoly_t *msgInOut, const GFPoly_t *synd, const GFPoly_t *errPos)
{
    GFPoly_t coefPos;
    GFPoly_t errLoc;
    GFPoly_t syndRev;
    GFPoly_t errEvalRev;
    GFPoly_t x;
    uint16_t i;
    uint16_t j;
    uint8_t xiInv;
    uint8_t errLocPrime;
    uint8_t y;

    SSF_REQUIRE(msgInOut != NULL);
    SSF_REQUIRE(synd != NULL);
    SSF_REQUIRE(errPos != NULL);
    SSF_REQUIRE(errPos->len <= msgInOut->len);

    for (i = 0; i < errPos->len; i++)
    {
        coefPos.array[i] = (uint8_t) (msgInOut->len - 1 - errPos->array[i]);
    }
    coefPos.len = errPos->len;

    _RSFindErrataLocator(&coefPos, &errLoc);
    _GFPolyCopyRev(synd, &syndRev);
    _RSFindErrorEvaluator(&syndRev, &errLoc, (uint8_t) (errLoc.len - 1), &errEvalRev);

    for (i = 0; i < coefPos.len; i++)
    {
        x.array[i] = GF_POW(2, coefPos.array[i]);
    }
    x.len = coefPos.len;

    for (i = 0; i < x.len; i++)
    {
        xiInv = GF_INV(x.array[i]);

        /* Formal derivative of the errata locator at xiInv */
        errLocPrime = 1;
        for (j = 0; j < x.len; j++)
        {
            if (j != i) { errLocPrime = GF_MUL(errLocPrime, GF_SUB(1, GF_MUL(xiInv, x.array[j]))); }
        }
        /* Is it zero, so that the magnitude is undefined? */
        if (errLocPrime == 0) return false;

        y = _GFPolyEval(&errEvalRev, xiInv);
        y = GF_MUL(x.array[i], y);
        msgInOut->array[errPos->array[i]] ^= GF_DIV(y, errLocPrime);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Corrects a message.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _RSCorrectMsg(GFPoly_t *msgIn, uint8_t nsym, GFPoly_t *msgOut)
{
    GFPoly_t errLoc;
    GFPoly_t errLocRev;
    GFPoly_t synd;
    GFPoly_t errPos;

    SSF_REQUIRE(msgIn != NULL);
    SSF_REQUIRE(msgIn->len <= sizeof(msgIn->array));
    SSF_REQUIRE(msgOut != NULL);
    SSF_REQUIRE(msgIn != msgOut);

    /* Is message too long? */
    if (msgIn->len > 255) return false;

    _GFPolyCopy(msgIn, msgOut);
    /* No, is it free of errors? */
    if (_RSCheckSynd(msgIn, nsym, &synd))
    {
        /* Yes */
        return true;
    }

    /* No, are there more errors than nsym / 2, or does the search not find each one? */
    if (!_RSFindErrorLocator(&synd, nsym, &errLoc)) return false;
    _GFPolyCopyRev(&errLoc, &errLocRev);
    if (!_RSFindErrors(&errLocRev, (uint8_t) msgOut->len, &errPos)) return false;

    /* No, was no error located? */
    if (errPos.len == 0) return false;

    /* No, are the errata uncorrectable? */
    if (_RSCorrectErrata(msgOut, &synd, &errPos) == false) return false;

    /* No, does the corrected message check? */
    return _RSCheckSynd(msgOut, nsym, &synd);
}
#endif /* SSF_RS_ENABLE_DECODING */

#if SSF_RS_ENABLE_ENCODING == 1
/* --------------------------------------------------------------------------------------------- */
/* Encodes msg as 1 or more eccNumBytes sized ECC blocks contiguously in eccBufOut.              */
/* --------------------------------------------------------------------------------------------- */
void SSFRSEncode(const uint8_t *msg, uint16_t msgLen, uint8_t *eccBufOut, uint16_t eccBufSize,
                 uint16_t *eccBufLenOut, uint8_t eccNumBytes, uint8_t chunkSize)
{
    GFPoly_t chunk;
    GFPoly_t ecc;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(msgLen > 0);
    SSF_REQUIRE(eccBufOut != NULL);
    SSF_REQUIRE(eccBufLenOut != NULL);
    SSF_REQUIRE(eccNumBytes <= SSF_RS_MAX_SYMBOLS);
    SSF_REQUIRE(eccNumBytes > 0);
    SSF_REQUIRE((eccNumBytes & 0x01) == 0);
    SSF_REQUIRE(chunkSize <= SSF_RS_MAX_CHUNK_SIZE);
    SSF_REQUIRE(chunkSize > 0);

    /* Iterate over msg and encode chunks up to chunkSize with eccChunkBytes symbols */
    *eccBufLenOut = 0;
    while (msgLen)
    {
        SSF_ASSERT(eccBufSize >= eccNumBytes);

        /* Is this a short last chunk? */
        if (msgLen < chunkSize) chunkSize = (uint8_t) msgLen;

        /* Encode */
        memcpy(chunk.array, msg, chunkSize);
        chunk.len = chunkSize;
        _RSEncodeMsg(&chunk, eccNumBytes, &ecc);

        /* Advance to next message chunk */
        msgLen -= chunkSize;
        msg += chunkSize;

        /* Save ECC and advance to next ecc block */
        SSF_ASSERT(ecc.len == eccNumBytes);
        memcpy(eccBufOut, ecc.array, eccNumBytes);
        eccBufSize -= eccNumBytes;
        eccBufOut += eccNumBytes;
        *eccBufLenOut += eccNumBytes;
    }
}
#endif /* SSF_RS_ENABLE_ENCODING */

#if SSF_RS_ENABLE_DECODING == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true and msgLenOut if decoding was successful, else false.                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSDecode(uint8_t *rxInOut, uint16_t rxLen, uint16_t *msgLenOut, uint8_t eccNumBytes,
                 uint8_t chunkSize)
{
    uint16_t tmpSize;
    uint8_t tmpChunkSize;
    uint16_t eccBlockBytes;
    uint8_t *ecc;
    GFPoly_t chunkIn;
    GFPoly_t chunkOut;

    SSF_REQUIRE(rxInOut != NULL);
    SSF_REQUIRE(rxLen > 0);
    SSF_REQUIRE(msgLenOut != NULL);
    SSF_REQUIRE(eccNumBytes <= SSF_RS_MAX_SYMBOLS);
    SSF_REQUIRE(eccNumBytes > 0);
    SSF_REQUIRE((eccNumBytes & 0x01) == 0);
    SSF_REQUIRE(chunkSize <= SSF_RS_MAX_CHUNK_SIZE);
    SSF_REQUIRE(chunkSize > 0);

    /* Determine start of the ECC blocks */
    eccBlockBytes = 0;
    tmpSize = rxLen;
    tmpChunkSize = chunkSize;
    while (tmpSize)
    {
        /* Is the rest too small to hold a message byte and its ECC? */
        if (tmpSize <= eccNumBytes) return false;

        /* Is this a short last chunk? */
        if ((tmpSize - eccNumBytes) < tmpChunkSize)
        { tmpChunkSize = (uint8_t) (tmpSize - eccNumBytes); }

        tmpSize -= eccNumBytes;
        tmpSize -= tmpChunkSize;

        eccBlockBytes += eccNumBytes;
    }
    ecc = &rxInOut[rxLen - eccBlockBytes];

    /* Decode chunk by chunk, correcting rxInOut in place */
    rxLen -= eccBlockBytes;
    *msgLenOut = 0;
    while (rxLen)
    {
        /* Is this a short last chunk? */
        if (rxLen < chunkSize) chunkSize = (uint8_t) rxLen;

        memcpy(chunkIn.array, rxInOut, chunkSize);
        memcpy(&chunkIn.array[chunkSize], ecc, eccNumBytes);
        chunkIn.len = ((size_t) chunkSize) + eccNumBytes;
        /* Is the chunk uncorrectable? */
        if (_RSCorrectMsg(&chunkIn, eccNumBytes, &chunkOut) == false)
        { return false; }
        SSF_ASSERT(chunkOut.len == (((size_t)chunkSize) + eccNumBytes));
        memcpy(rxInOut, chunkOut.array, chunkSize);

        /* Advance to next message chunk */
        rxInOut += chunkSize;
        rxLen -= chunkSize;
        *msgLenOut += chunkSize;

        /* Advance to next ECC block */
        ecc += eccNumBytes;
    }

    /* All chunks were successfully corrected */
    return true;
}
#endif /* SSF_RS_ENABLE_DECODING */
