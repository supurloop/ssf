/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* deadstack.c                                                                                   */
/* Dead-stack scan of ssffs and ssffsr (spec AS06, LS08; T09): each public call runs on a stack  */
/* painted with one byte value; after it returns, the stack is searched for 8-byte windows of    */
/* the key, the derived keys and what is computed from them (HKDF PRKs, AES round keys, CMAC     */
/* subkeys), the seed and nonce state, and the plaintext. With the modules' end-of-call stack    */
/* wipe compiled in it is also searched for single 32-bit words of all of those but plaintext,   */
/* and for words of the AES round state next to a round key: the block XOR the first round key,  */
/* the state before the last SubBytes, and the block XOR the last round key. Whoever knows the   */
/* block gets key words from them (FS-38). The linker wraps the AES calls to log their blocks.   */
/* Everything runs twice with different secrets, and only what is found both times is a hit, so  */
/* a chance match of one word is not. tools/deadstack/run.sh builds and runs it, on this host    */
/* and on Cortex-M cores under qemu-arm.                                                         */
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
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,     */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(__arm__)
#include <ucontext.h>
#endif
#include "ssfport.h"
#include "ssffs.h"
#include "ssffsr.h"
#include "ssffssim.h"
#include "ssfhmac.h"
#include "ssfaes.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define DS_SECTORS (6u)
#define DS_STACK (256u * 1024u)
#define DS_PAINT (0xa7a7a7a7a7a7a7a7ull)
#define DS_TABLE (1ul << 20)                 /* Open-addressing table of needles, a power of 2 */
#define DS_FILE (3000u)
#define DS_DATA (17000u)                    /* Most bytes of a file or record here */
#define DS_WORDS (1ul << 17)                 /* Table of 32-bit words, a power of 2 */
#define DS_LOG (16384u)                      /* Most AES blocks in one call */
#define DS_RUNS (2u)                         /* Passes, each with its own secrets */
#define DS_CALLS (48u)                       /* Most scanned calls in one pass */
/* Single words count only if the modules wipe the stack at the end of each call */
#define DS_IS_STRICT ((SSF_FS_STACK_WIPE_SIZE > 0u) && (SSF_FSR_STACK_WIPE_SIZE > 0u))
/* A record longer than the work buffer takes two programs, if the options allow one */
#define DS_LONG ((SSF_FSR_WORK_BUF_SIZE > 236u) ? (SSF_FSR_WORK_BUF_SIZE + 64u) : 300u)
#define DS_RECORD ((SSF_FSR_MAX_RECORD < DS_LONG) ? SSF_FSR_MAX_RECORD : DS_LONG)
#define DS_IS_SPLIT (SSF_FSR_RECORD_SIZE(DS_RECORD, SSF_FSR_ENC_CHECK_SIZE) > \
                     SSF_FSR_WORK_BUF_SIZE)

/* What a needle is a window of */
typedef enum
{
    DS_NONE,
    DS_KEY,
    DS_DERIVED,
    DS_PRK,
    DS_ROUND,
    DS_SUBKEY,
    DS_SEED,
    DS_PLAIN,
    DS_STATE,
    DS_KINDS
} DSKind_t;
static const char *_dsKindName[DS_KINDS] =
{ "", "key", "derived key", "HKDF PRK", "round key", "CMAC subkey", "seed or nonce state",
  "plaintext", "AES state" };

typedef struct
{
    uint64_t x;
    DSKind_t kind;
} DSNeedle_t;

typedef struct
{
    uint32_t x;
    DSKind_t kind;
} DSWord_t;

/* One AES block as the modules asked for it */
typedef struct
{
    uint8_t in[16];
    uint8_t out[16];
    uint8_t first[16];                       /* First and last round keys, if not one-shot */
    uint8_t last[16];
    uint8_t key[32];                         /* The key, if one-shot (the nonce generator) */
    bool isOneShot;
} DSBlock_t;

/* What one scanned call left, in each pass */
typedef struct
{
    const char *name;
    unsigned long count[DS_RUNS][DS_KINDS];
    size_t deepest[DS_RUNS][DS_KINDS];
} DSCall_t;

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _dsStack[DS_STACK] __attribute__((aligned(64)));
#if !defined(__arm__)
static ucontext_t _dsMain;
static ucontext_t _dsCtx;
static void (*_dsFn)(void);
#endif
static DSNeedle_t _dsTable[DS_TABLE];
static unsigned long _dsNeedles;
static DSWord_t _dsKeyWord[DS_WORDS];        /* Words of the secrets known before the calls */
static DSWord_t _dsCallWord[DS_WORDS];       /* Words from the AES blocks of the call scanned */
static DSBlock_t _dsBlock[DS_LOG];
static unsigned int _dsBlocks;
static unsigned int _dsByte;
static bool _dsIsLogging;
static DSCall_t _dsCall[DS_CALLS];
static unsigned int _dsCalls;
static unsigned int _dsRun;
static uint8_t _dsSbox[256];
static uint8_t _dsInvSbox[256];

static uint8_t _dsFsMem[DS_SECTORS * SSF_FS_SECTOR_SIZE];
static uint8_t _dsFsrMem[DS_SECTORS * SSF_FSR_SECTOR_SIZE];
static SSFFSSim_t _dsFsSim;
static SSFFSSim_t _dsFsrSim;
static SSFFSVol_t _dsFs;
static SSFFSRVol_t _dsFsr;
static SSFFSRReader_t _dsReader;
static uint8_t _dsKey[32];
static uint8_t _dsBadKey[32];
static uint8_t _dsSalt[16];
static uint8_t _dsSeed[SSF_FSR_SEED_SIZE];
static uint8_t _dsData[DS_DATA];
static uint8_t _dsRead[SSF_FS_MAX_FILE_SIZE];
static SSFFSOutcome_t _dsFsOut;
static SSFFSROutcome_t _dsFsrOut;
static SSFFSStat_t _dsStat;
static size_t _dsLen;
static bool _dsMore;
static char _dsName[SSF_FS_NAME_MAX_LEN + 1u];

/* --------------------------------------------------------------------------------------------- */
/* Adds the 8-byte window at p as a needle of kind, unless it has fewer than 6 distinct bytes.   */
/* --------------------------------------------------------------------------------------------- */
static void _DSAdd8(const uint8_t *p, DSKind_t kind)
{
    uint64_t x;
    unsigned long h;
    int i;
    int j;
    int distinct = 0;

    for (i = 0; i < 8; i++)
    {
        for (j = 0; (j < i) && (p[j] != p[i]); j++) { }
        if (j == i) distinct++;
    }
    if (distinct < 6) return;
    memcpy(&x, p, sizeof(x));
    for (h = (unsigned long)((x * 0x9e3779b97f4a7c15ull) >> 44); _dsTable[h].kind != DS_NONE;
         h = (h + 1u) & (DS_TABLE - 1u))
    { if (_dsTable[h].x == x) return; }
    _dsTable[h].x = x;
    _dsTable[h].kind = kind;
    _dsNeedles++;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds each aligned 32-bit word of p[0..n), as it is and byte-reversed, to table as kind.       */
/* --------------------------------------------------------------------------------------------- */
static void _DSAddWords(DSWord_t *table, const uint8_t *p, size_t n, DSKind_t kind)
{
    uint32_t x;
    unsigned long h;
    size_t i;
    int k;

    for (i = 0; (i + 4u) <= n; i += 4u)
    {
        memcpy(&x, &p[i], sizeof(x));
        for (k = 0; k < 2; k++)
        {
            /* Counts and small constants are not secrets */
            if (((x >> 16) != 0) && ((x >> 16) != 0xffffu) && ((x & 0xffffu) != 0))
            {
                for (h = (unsigned long)((x * 0x9e3779b1ul) & 0xfffffffful) >> 15;
                     (table[h].kind != DS_NONE) && (table[h].x != x);
                     h = (h + 1u) & (DS_WORDS - 1u)) { }
                table[h].x = x;
                table[h].kind = kind;
            }
            x = (x >> 24) | ((x >> 8) & 0xff00u) | ((x << 8) & 0xff0000u) | (x << 24);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Adds every window of p[0..n), and of the same bytes with each 32-bit word reversed, as kind.  */
/* --------------------------------------------------------------------------------------------- */
static void _DSAdd(const void *p0, size_t n, DSKind_t kind)
{
    const uint8_t *p = (const uint8_t *)p0;
    uint8_t t[DS_DATA];
    size_t i;
    size_t k = (n / 4u) * 4u;

    for (i = 0; (i + 8u) <= n; i++) _DSAdd8(&p[i], kind);
    if (kind != DS_PLAIN) _DSAddWords(_dsKeyWord, p, n, kind);
    if (k > sizeof(t)) k = sizeof(t);
    for (i = 0; i < k; i++) t[i] = p[((i / 4u) * 4u) + 3u - (i % 4u)];
    for (i = 0; (i + 8u) <= k; i++) _DSAdd8(&t[i], kind);
}

/* --------------------------------------------------------------------------------------------- */
/* Makes the AES S-box from the multiplicative inverse and the affine map, and its inverse.      */
/* --------------------------------------------------------------------------------------------- */
static void _DSMakeSbox(void)
{
    uint8_t p = 1;
    uint8_t q = 1;
    int i;

    do
    {
        p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80u) ? 0x1bu : 0));
        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80u) q ^= 0x09u;
        _dsSbox[p] = (uint8_t)(q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^
                               ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)) ^ 0x63u);
    } while (p != 1u);
    _dsSbox[0] = 0x63u;
    for (i = 0; i < 256; i++) _dsInvSbox[_dsSbox[i]] = (uint8_t)i;
}

/* --------------------------------------------------------------------------------------------- */
/* Expands the AES-256 key k into the 240 bytes of round keys at w (FIPS 197).                   */
/* --------------------------------------------------------------------------------------------- */
static void _DSExpand(const uint8_t *k, uint8_t *w)
{
    uint8_t t[4];
    uint8_t a;
    uint8_t rc = 1;
    int i;
    int j;

    memcpy(w, k, 32);
    for (i = 32; i < 240; i += 4)
    {
        memcpy(t, &w[i - 4], 4);
        if ((i % 32) == 0)
        {
            a = t[0];
            t[0] = (uint8_t)(_dsSbox[t[1]] ^ rc);
            t[1] = _dsSbox[t[2]];
            t[2] = _dsSbox[t[3]];
            t[3] = _dsSbox[a];
            rc = (uint8_t)(rc << 1);
        }
        else if ((i % 32) == 16)
        { for (j = 0; j < 4; j++) t[j] = _dsSbox[t[j]]; }
        for (j = 0; j < 4; j++) w[i + j] = (uint8_t)(w[i - 32 + j] ^ t[j]);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Adds the AES-256 round keys of k and the CMAC subkeys K1, K2 of k (RFC 4493).                 */
/* --------------------------------------------------------------------------------------------- */
static void _DSAddAESKey(const uint8_t *k)
{
    uint8_t w[240];
    uint8_t zero[16] = { 0 };
    uint8_t l[16];
    int i;
    int c;
    int carry;

    _DSExpand(k, w);
    _DSAdd(&w[32], 208, DS_ROUND);

    SSFAES256BlockEncrypt(zero, sizeof(zero), l, sizeof(l), k, 32);
    for (c = 0; c < 2; c++)
    {
        carry = l[0] >> 7;
        for (i = 0; i < 15; i++) l[i] = (uint8_t)((l[i] << 1) | (l[i + 1] >> 7));
        l[15] = (uint8_t)((l[15] << 1) ^ (carry ? 0x87u : 0));
        _DSAdd(l, sizeof(l), DS_SUBKEY);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Adds derived key bytes k[0..n) and, for each 32-byte key in them, its AES schedule.           */
/* --------------------------------------------------------------------------------------------- */
static void _DSAddDerived(const uint8_t *k, size_t n)
{
    size_t i;

    _DSAdd(k, n, DS_DERIVED);
    for (i = 0; (i + 32u) <= n; i += 32u) _DSAddAESKey(&k[i]);
}

/* --------------------------------------------------------------------------------------------- */
/* Adds the HKDF-SHA256 PRK of key under the salt, and its HMAC inner and outer key blocks.      */
/* --------------------------------------------------------------------------------------------- */
static void _DSAddPRK(const uint8_t *key)
{
    uint8_t prk[32];
    uint8_t x[32];
    int i;

    SSF_ASSERT(SSFHMAC(SSF_HMAC_HASH_SHA256, _dsSalt, sizeof(_dsSalt), key, 32, prk,
                       sizeof(prk)));
    _DSAdd(prk, sizeof(prk), DS_PRK);
    for (i = 0; i < 32; i++) x[i] = (uint8_t)(prk[i] ^ 0x36u);
    _DSAdd(x, sizeof(x), DS_PRK);
    for (i = 0; i < 32; i++) x[i] = (uint8_t)(prk[i] ^ 0x5cu);
    _DSAdd(x, sizeof(x), DS_PRK);
}

/* --------------------------------------------------------------------------------------------- */
/* Log each AES block the modules ask for, on its way (ld --wrap). Static variables and byte     */
/* loops: the logging itself leaves nothing on the scanned stack.                                */
/* --------------------------------------------------------------------------------------------- */
void __real__SSFAESKSBlockEncryptNoCheck(const SSFAESKeySchedule_t *ks, const uint8_t *pt,
                                         uint8_t *ctOut);
void __real_SSFAESBlockEncrypt(const uint8_t *pt, size_t ptLen, uint8_t *ctOut, size_t ctSize,
                               const uint8_t *key, size_t keyLen, uint8_t nr, uint8_t nk);
void __wrap__SSFAESKSBlockEncryptNoCheck(const SSFAESKeySchedule_t *ks, const uint8_t *pt,
                                         uint8_t *ctOut)
{
    if (_dsIsLogging == false)
    {
        __real__SSFAESKSBlockEncryptNoCheck(ks, pt, ctOut);
        return;
    }
    SSF_ASSERT(_dsBlocks < DS_LOG);
    _dsBlock[_dsBlocks].isOneShot = false;
    for (_dsByte = 0; _dsByte < 16u; _dsByte++)
    {
        _dsBlock[_dsBlocks].in[_dsByte] = pt[_dsByte];
        _dsBlock[_dsBlocks].first[_dsByte] =
            (uint8_t)(ks->w[_dsByte / 4u] >> (8u * (_dsByte % 4u)));
        _dsBlock[_dsBlocks].last[_dsByte] =
            (uint8_t)(ks->w[(ks->nr * 4u) + (_dsByte / 4u)] >> (8u * (_dsByte % 4u)));
    }
    __real__SSFAESKSBlockEncryptNoCheck(ks, pt, ctOut);
    for (_dsByte = 0; _dsByte < 16u; _dsByte++) _dsBlock[_dsBlocks].out[_dsByte] = ctOut[_dsByte];
    _dsBlocks++;
}
void __wrap_SSFAESBlockEncrypt(const uint8_t *pt, size_t ptLen, uint8_t *ctOut, size_t ctSize,
                               const uint8_t *key, size_t keyLen, uint8_t nr, uint8_t nk)
{
    if (_dsIsLogging == false)
    {
        __real_SSFAESBlockEncrypt(pt, ptLen, ctOut, ctSize, key, keyLen, nr, nk);
        return;
    }
    SSF_ASSERT(_dsBlocks < DS_LOG);
    SSF_ASSERT(keyLen == 32u);
    _dsBlock[_dsBlocks].isOneShot = true;
    for (_dsByte = 0; _dsByte < 16u; _dsByte++) _dsBlock[_dsBlocks].in[_dsByte] = pt[_dsByte];
    for (_dsByte = 0; _dsByte < 32u; _dsByte++) _dsBlock[_dsBlocks].key[_dsByte] = key[_dsByte];
    __real_SSFAESBlockEncrypt(pt, ptLen, ctOut, ctSize, key, keyLen, nr, nk);
    for (_dsByte = 0; _dsByte < 16u; _dsByte++) _dsBlock[_dsBlocks].out[_dsByte] = ctOut[_dsByte];
    _dsBlocks++;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills _dsCallWord from the blocks logged.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _DSAddBlocks(void)
{
    uint8_t w[240];
    uint8_t in[16];
    uint8_t out[16];
    uint8_t before[16];
    unsigned int b;
    int i;

    memset(_dsCallWord, 0, sizeof(_dsCallWord));
    for (b = 0; b < _dsBlocks; b++)
    {
        DSBlock_t *p = &_dsBlock[b];

        if (p->isOneShot)
        {
            _DSExpand(p->key, w);
            _DSAddWords(_dsCallWord, w, 32, DS_SEED);
            _DSAddWords(_dsCallWord, &w[32], 208, DS_ROUND);
            memcpy(p->first, w, 16);
            memcpy(p->last, &w[224], 16);
            /* Separators above 0 make the generator's next key; 0 makes a nonce, which is public */
            if (p->in[8] != 0) _DSAddWords(_dsCallWord, p->out, 16, DS_SEED);
        }
        _DSAddWords(_dsCallWord, p->first, 16, DS_ROUND);
        _DSAddWords(_dsCallWord, p->last, 16, DS_ROUND);
        for (i = 0; i < 16; i++)
        {
            in[i] = (uint8_t)(p->in[i] ^ p->first[i]);
            out[i] = (uint8_t)(p->out[i] ^ p->last[i]);
        }
        /* Back through the last ShiftRows and SubBytes */
        for (i = 0; i < 16; i++) before[(i + (4 * (i % 4))) % 16] = _dsInvSbox[out[i]];
        _DSAddWords(_dsCallWord, in, 16, DS_STATE);
        _DSAddWords(_dsCallWord, before, 16, DS_STATE);
        _DSAddWords(_dsCallWord, out, 16, DS_STATE);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs fn on the painted stack.                                                                 */
/* --------------------------------------------------------------------------------------------- */
#if defined(__arm__)
/* Cortex-M: Thumb-1 code, so it also assembles for a Cortex-M0+ */
__attribute__((naked, noinline)) static void _DSSwitch(void (*fn)(void), uint8_t *top)
{
    __asm__ volatile(
        "push {r4-r7, lr}\n"
        "mov r4, r8\n mov r5, r9\n mov r6, r10\n mov r7, r11\n"
        "push {r3-r7}\n"
        "mov r4, sp\n mov sp, r1\n blx r0\n mov sp, r4\n"
        "pop {r3-r7}\n"
        "mov r8, r4\n mov r9, r5\n mov r10, r6\n mov r11, r7\n"
        "pop {r4-r7, pc}\n");
}
static void _DSOnStack(void (*fn)(void))
{
    _DSSwitch(fn, &_dsStack[sizeof(_dsStack)]);
}
/* The port's assert needs an OS; this one ends the run as a failure */
void SSFPortAssert(const char *fileStr, unsigned int line)
{
    printf("FAIL\tassert %s:%u\n", fileStr, line);
    exit(1);
}
#else
static void _DSTrampoline(void)
{
    _dsFn();
}
static void _DSOnStack(void (*fn)(void))
{
    _dsFn = fn;
    SSF_ASSERT(getcontext(&_dsCtx) == 0);
    _dsCtx.uc_stack.ss_sp = _dsStack;
    _dsCtx.uc_stack.ss_size = sizeof(_dsStack);
    _dsCtx.uc_link = &_dsMain;
    makecontext(&_dsCtx, _DSTrampoline, 0);
    SSF_ASSERT(swapcontext(&_dsMain, &_dsCtx) == 0);
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Counts one find of kind at offset i of the stack for the call.                                */
/* --------------------------------------------------------------------------------------------- */
static void _DSFound(DSCall_t *call, DSKind_t kind, size_t i)
{
    if (call->count[_dsRun][kind]++ == 0) call->deepest[_dsRun][kind] = sizeof(_dsStack) - i;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs fn on the painted stack and searches what it leaves there.                               */
/* --------------------------------------------------------------------------------------------- */
static void _DSRun(const char *name, void (*fn)(void))
{
    DSCall_t *call = &_dsCall[_dsCalls++];
    const DSWord_t *table;
    unsigned long h;
    uint64_t x;
    uint32_t w;
    size_t i;
    int k;

    SSF_ASSERT(_dsCalls <= DS_CALLS);
    call->name = name;
    memset(_dsStack, (int)(DS_PAINT & 0xffu), sizeof(_dsStack));
    _dsBlocks = 0;
    _dsIsLogging = DS_IS_STRICT;
    _DSOnStack(fn);
    _dsIsLogging = false;

    for (i = 0; (i + 8u) <= sizeof(_dsStack); i++)
    {
        memcpy(&x, &_dsStack[i], sizeof(x));
        if ((x == DS_PAINT) || (x == 0)) continue;
        for (h = (unsigned long)((x * 0x9e3779b97f4a7c15ull) >> 44);
             _dsTable[h].kind != DS_NONE; h = (h + 1u) & (DS_TABLE - 1u))
        {
            if (_dsTable[h].x != x) continue;
            _DSFound(call, _dsTable[h].kind, i);
            break;
        }
    }
    if (DS_IS_STRICT == false) return;
    _DSAddBlocks();
    for (i = 0; i < sizeof(_dsStack); i += 4u)
    {
        memcpy(&w, &_dsStack[i], sizeof(w));
        if ((w == (uint32_t)DS_PAINT) || (w == 0)) continue;
        for (k = 0; k < 2; k++)
        {
            table = (k == 0) ? _dsKeyWord : _dsCallWord;
            for (h = (unsigned long)((w * 0x9e3779b1ul) & 0xfffffffful) >> 15;
                 (table[h].kind != DS_NONE) && (table[h].x != w);
                 h = (h + 1u) & (DS_WORDS - 1u)) { }
            if (table[h].kind == DS_NONE) continue;
            _DSFound(call, table[h].kind, i);
            break;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The calls. A copy of the key in a local array: the planted control, which must be found.      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _DSWordAt(const uint8_t *p)
{
    uint32_t x;

    memcpy(&x, p, sizeof(x));
    return x;
}
static void _DSPlanted(void)
{
    volatile uint8_t t[256];
    size_t i;

    for (i = 0; i < sizeof(_dsKey); i++) t[i] = _dsKey[i];
    __asm__ volatile("" : : "r"(t) : "memory");
}
static void _DSPlantedWord(void)
{
    volatile uint32_t t[64];

    t[9] = _DSWordAt(&_dsBadKey[4]);
    __asm__ volatile("" : : "r"(t) : "memory");
}
static void _DSPlantedState(void)
{
    volatile uint32_t t[64];
    static uint8_t out[16];

    /* As a compiler spills it: a word of the block XOR the first round key */
    SSFAES256BlockEncrypt(_dsData, 16, out, sizeof(out), _dsKey, 32);
    t[9] = _DSWordAt(&_dsData[8]) ^ _DSWordAt(&_dsKey[8]);
    __asm__ volatile("" : : "r"(t) : "memory");
}
static void _DSFsFormat(void)
{ (void)SSFFSFormat(&_dsFsSim, DS_SECTORS, _dsKey, 32, _dsSalt, &_dsFsOut); }
static void _DSFsMount(void)
{ (void)SSFFSMount(&_dsFs, &_dsFsSim, DS_SECTORS, _dsKey, 32, &_dsFsOut); }
static void _DSFsMountBadKey(void)
{ (void)SSFFSMount(&_dsFs, &_dsFsSim, DS_SECTORS, _dsBadKey, 32, &_dsFsOut); }
static void _DSFsWrite(void)
{ (void)SSFFSWriteFile(&_dsFs, "a", _dsData, DS_FILE, &_dsFsOut); }
static void _DSFsWriteSmall(void)
{ (void)SSFFSWriteFile(&_dsFs, "a", _dsData, 37, &_dsFsOut); }
static void _DSFsRead(void)
{ (void)SSFFSReadFile(&_dsFs, "a", _dsRead, sizeof(_dsRead), &_dsLen, &_dsFsOut); }
static void _DSFsQuery(void)
{
    (void)SSFFSSize(&_dsFs, "a", &_dsLen, &_dsFsOut);
    _dsName[0] = 0;
    (void)SSFFSListNext(&_dsFs, _dsName, sizeof(_dsName), &_dsLen, &_dsFsOut);
    SSFFSStat(&_dsFs, &_dsStat);
}
static void _DSFsReclaim(void) { (void)SSFFSReclaim(&_dsFs, &_dsMore, &_dsFsOut); }
static void _DSFsWriteB(void)
{ (void)SSFFSWriteFile(&_dsFs, "b", _dsData, 700, &_dsFsOut); }
static void _DSFsStat(void) { SSFFSStat(&_dsFs, &_dsStat); }
static void _DSFsReadB(void)
{ (void)SSFFSReadFile(&_dsFs, "b", _dsRead, sizeof(_dsRead), &_dsLen, &_dsFsOut); }
static void _DSFsRemoveB(void) { (void)SSFFSRemove(&_dsFs, "b", &_dsFsOut); }
static void _DSFsRemove(void) { (void)SSFFSRemove(&_dsFs, "a", &_dsFsOut); }
static void _DSFsUnmount(void) { SSFFSUnmount(&_dsFs); }
static void _DSFsrFormat(void)
{ (void)SSFFSRFormat(&_dsFsrSim, DS_SECTORS, _dsKey, 32, _dsSalt, &_dsFsrOut); }
static void _DSFsrMount(void)
{ (void)SSFFSRMount(&_dsFsr, &_dsFsrSim, DS_SECTORS, _dsKey, 32, _dsSeed, &_dsFsrOut); }
static void _DSFsrMountBadKey(void)
{ (void)SSFFSRMount(&_dsFsr, &_dsFsrSim, DS_SECTORS, _dsBadKey, 32, _dsSeed, &_dsFsrOut); }
static void _DSFsrAppend(void) { (void)SSFFSRAppend(&_dsFsr, _dsData, DS_RECORD, &_dsFsrOut); }
static void _DSFsrReaderInit(void)
{ SSFFSRReaderInit(&_dsFsr, &_dsReader, SSF_FSR_FROM_OLDEST, 0); }
static void _DSFsrRead(void)
{
    (void)SSFFSRReadRecord(&_dsFsr, &_dsReader, _dsRead, sizeof(_dsRead), &_dsLen, &_dsFsrOut);
}
static void _DSFsrFill(void)
{
    while (SSF_FSR_RECORD_SIZE(DS_RECORD, SSF_FSR_ENC_CHECK_SIZE) <=
           (SSF_FSR_SECTOR_SIZE - _dsFsr.headPos))
    { _DSFsrAppend(); }
}
static void _DSFsrService(void)
{ (void)SSFFSRService(&_dsFsr, 0, SSFFSRTell(&_dsReader), &_dsFsrOut); }
static void _DSFsrReset(void) { (void)SSFFSRReset(&_dsFsr, &_dsFsrOut); }
static void _DSFsrTask(void) { (void)SSFFSRTask(&_dsFsr, &_dsMore, &_dsFsrOut); }
static void _DSFsrUnmount(void) { SSFFSRUnmount(&_dsFsr); }

/* --------------------------------------------------------------------------------------------- */
/* Fills buf[0..n) from a fixed pseudo-random sequence.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _DSFill(uint8_t *buf, size_t n, uint32_t *x)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        *x = (*x * 1103515245u) + 12345u;
        buf[i] = (uint8_t)(*x >> 16);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Works on the volume until a deletion record waits for its release while a sector has a slot   */
/* lost to a cut, then scans Stat, which does the release (K4-01); returns false if it never is. */
/* --------------------------------------------------------------------------------------------- */
static bool _DSStatOwed(uint32_t x)
{
    char name[3] = "f0";
    unsigned int n;
    unsigned int i;
    bool isTomb;
    bool isLost;

    SSFFSUnmount(&_dsFs);
    _DSFsFormat();
    _DSFsMount();
    for (n = 0; n < 60000u; n++)
    {
        SSFFSSimSetEraseBusy(&_dsFsSim, 3);
        x = (x * 1103515245u) + 12345u;
        name[1] = (char)('0' + ((x >> 16) % 5u));
        switch ((x >> 20) % 9u)
        {
        case 0: case 1: case 2: case 3:
            if (((x >> 26) % 4u) == 0)
            { SSFFSSimReadOutageAt(&_dsFsSim, (x >> 3) % 200u, 1u + ((x >> 11) % 60u)); }
            (void)SSFFSWriteFile(&_dsFs, name, _dsData, 1u + ((x >> 9) % 2900u), &_dsFsOut);
            break;
        case 4: case 5:
            (void)SSFFSRemove(&_dsFs, name, &_dsFsOut);
            break;
        case 6:
            (void)SSFFSReclaim(&_dsFs, &_dsMore, &_dsFsOut);
            break;
        case 7:
            if (((x >> 25) % 8u) != 0) break;
            SSFFSSimCutAt(&_dsFsSim, (x >> 28) % 3u, SSF_FS_SIM_CUT_TORN);
            for (i = 0; i < 4u; i++)
            { (void)SSFFSWriteFile(&_dsFs, name, _dsData, 500u + i, &_dsFsOut); }
            SSFFSSimPowerOn(&_dsFsSim);
            memset(&_dsFs, 0, sizeof(_dsFs));
            _DSFsMount();
            if (_dsFsOut != SSF_FS_OUTCOME_OK) return false;
            break;
        default:
            break;
        }
        SSFFSSimDisarm(&_dsFsSim);
        for (isTomb = false, i = 0; i < SSF_FS_MAX_FILES; i++)
        { if (_dsFs.entry[i].flags & SSF_FS_ENTRY_TOMB_NEEDED) isTomb = true; }
        for (isLost = false, i = 0; i < DS_SECTORS; i++)
        {
            if (_dsFs.sector[i].state == SSF_FS_SECTOR_ERASING) isTomb = false;
            if ((_dsFs.sector[i].slotCount > 0) &&
                ((_dsFs.sector[i].marks & SSF_FS_MARK_PROVEN) == 0)) isLost = true;
        }
        if ((_dsFs.isReleaseOwed == false) || (isTomb == false) || (isLost == false)) continue;
        _DSRun("ssffs Stat with a release owed", _DSFsStat);
        /* Did it use the key? If not the scan proves nothing: go on, that call not counted */
        if ((DS_IS_STRICT == false) || (_dsBlocks != 0)) return true;
        _dsCalls--;
        memset(&_dsCall[_dsCalls], 0, sizeof(_dsCall[0]));
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* One pass over every call with secrets made from x.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _DSPass(uint32_t x)
{
    uint16_t head;
    int i;

    memset(_dsTable, 0, sizeof(_dsTable));
    memset(_dsKeyWord, 0, sizeof(_dsKeyWord));
    _dsNeedles = 0;
    _dsCalls = 0;
    memset(&_dsFsSim, 0, sizeof(_dsFsSim));
    memset(&_dsFsrSim, 0, sizeof(_dsFsrSim));
    _DSFill(_dsKey, sizeof(_dsKey), &x);
    _DSFill(_dsBadKey, sizeof(_dsBadKey), &x);
    _DSFill(_dsSalt, sizeof(_dsSalt), &x);
    _DSFill(_dsSeed, sizeof(_dsSeed), &x);
    _DSFill(_dsData, sizeof(_dsData), &x);
    SSFFSSimInit(&_dsFsSim, _dsFsMem, sizeof(_dsFsMem), DS_SECTORS, SSF_FS_SECTOR_SIZE,
                 SSF_FS_PROGRAM_UNIT, NULL);
    SSFFSSimInit(&_dsFsrSim, _dsFsrMem, sizeof(_dsFsrMem), DS_SECTORS, SSF_FSR_SECTOR_SIZE,
                 SSF_FSR_PROGRAM_UNIT, NULL);

    /* Needles, from volumes made outside the scan: derived keys and nonce state from RAM */
    _DSFsFormat();
    _DSFsMount();
    _DSFsrFormat();
    _DSFsrMount();
    _DSAdd(_dsKey, sizeof(_dsKey), DS_KEY);
    _DSAdd(_dsBadKey, sizeof(_dsBadKey), DS_KEY);
    _DSAdd(_dsSeed, sizeof(_dsSeed), DS_SEED);
    _DSAdd(_dsFsr.prng.entropy, sizeof(_dsFsr.prng.entropy), DS_SEED);
    _DSAddPRK(_dsKey);
    _DSAddPRK(_dsBadKey);
    _DSAddDerived(_dsFs.sivKey, sizeof(_dsFs.sivKey));
    _DSAddDerived(_dsFs.recKey, sizeof(_dsFs.recKey));
    _DSAddDerived(_dsFsr.encKey, sizeof(_dsFsr.encKey));
    _DSAddDerived(_dsFsr.macKey, sizeof(_dsFsr.macKey));
    _DSAddDerived(_dsFsr.hdrKey, sizeof(_dsFsr.hdrKey));
    _DSAdd(_dsData, sizeof(_dsData), DS_PLAIN);
    SSFFSUnmount(&_dsFs);
    SSFFSRUnmount(&_dsFsr);

    /* The controls: a planted key, a single key word and a single masked word must be found */
    _DSRun("planted", _DSPlanted);
    if (DS_IS_STRICT)
    {
        _DSRun("planted word", _DSPlantedWord);
        _DSRun("planted state", _DSPlantedState);
    }

    _DSRun("ssffs Format", _DSFsFormat);
    _DSRun("ssffs Mount", _DSFsMount);
    _DSRun("ssffs WriteFile", _DSFsWrite);
    _DSRun("ssffs ReadFile", _DSFsRead);
    _DSRun("ssffs WriteFile unchanged", _DSFsWrite);
    _DSRun("ssffs Size ListNext Stat", _DSFsQuery);
    _DSRun("ssffs WriteFile small", _DSFsWriteSmall);
    _DSRun("ssffs ReadFile small", _DSFsRead);
    for (i = 0; i < 8; i++)
    {
        _DSFsWrite();
        _DSFsWriteSmall();
    }
    _DSRun("ssffs Reclaim", _DSFsReclaim);
    /* A write cut in its slot: Mount finds a lost slot, so it and the calls after it check   */
    /* slot tags of that sector below their deepest frames (A7-01)                             */
    _DSFsWriteB();
    SSFFSSimCutAt(&_dsFsSim, 0, SSF_FS_SIM_CUT_TORN);
    (void)SSFFSWriteFile(&_dsFs, "b", _dsData, 901, &_dsFsOut);
    SSFFSSimPowerOn(&_dsFsSim);
    memset(&_dsFs, 0, sizeof(_dsFs));
    _DSRun("ssffs Mount after cut", _DSFsMount);
    if ((_dsFsOut != SSF_FS_OUTCOME_OK) || (_dsFs.lostCount == 0))
    { printf("FAIL\tssffs Mount after cut: no lost slot\n"); }
    _DSRun("ssffs Stat after cut", _DSFsStat);
    _DSRun("ssffs ReadFile after cut", _DSFsReadB);
    _DSRun("ssffs WriteFile after cut", _DSFsWriteB);
    _DSRun("ssffs WriteFile a after cut", _DSFsWrite);
    _DSRun("ssffs Reclaim after cut", _DSFsReclaim);
    _DSRun("ssffs Remove after cut", _DSFsRemoveB);
    /* A wrong key in RAM makes ReadFile give AUTH_FAIL */
    _dsFs.sivKey[0] ^= 1u;
    _DSRun("ssffs ReadFile AUTH_FAIL", _DSFsRead);
    if (_dsFsOut != SSF_FS_OUTCOME_AUTH_FAIL) printf("FAIL\tssffs ReadFile not AUTH_FAIL\n");
    _dsFs.sivKey[0] ^= 1u;
    _DSRun("ssffs Remove", _DSFsRemove);
    if (_DSStatOwed(x) == false) printf("FAIL\tssffs Stat with a release owed: none found\n");
    _DSRun("ssffs Unmount", _DSFsUnmount);
    _DSRun("ssffs Mount wrong key", _DSFsMountBadKey);

    _DSRun("ssffsr Format", _DSFsrFormat);
    _DSRun("ssffsr Mount", _DSFsrMount);
    _DSRun("ssffsr Append", _DSFsrAppend);
    /* An Append whose second program fails: the record is then checked against its tag below */
    /* the writer's frames, and the head goes on after it (C6-01)                             */
    if (DS_IS_SPLIT)
    {
        SSFFSSimFailKindAt(&_dsFsrSim, 1, SSF_FS_SIM_FAIL_TORN);
        _DSRun("ssffsr Append failed", _DSFsrAppend);
        if ((_dsFsrOut != SSF_FSR_OUTCOME_DEVICE) || _dsFsr.isHeadClosed ||
            (_dsFsr.isLastTorn == false))
        { printf("FAIL\tssffsr Append failed: the head did not go on\n"); }
    }
    else printf("NOTE\tssffsr Append failed: not run, the work buffer holds a whole record\n");
    _DSRun("ssffsr ReaderInit", _DSFsrReaderInit);
    _DSRun("ssffsr ReadRecord", _DSFsrRead);
    _DSFsrReaderInit();
    _dsFsr.macKey[0] ^= 1u;
    _DSRun("ssffsr ReadRecord AUTH_FAIL", _DSFsrRead);
    if (_dsFsrOut != SSF_FSR_OUTCOME_AUTH_FAIL) printf("FAIL\tssffsr ReadRecord not AUTH_FAIL\n");
    _dsFsr.macKey[0] ^= 1u;
    _DSRun("ssffsr Service", _DSFsrService);
    _DSRun("ssffsr Reset", _DSFsrReset);
    _DSRun("ssffsr Task", _DSFsrTask);
    /* A reader goes on to the next sector where the headers of two sectors follow its own:  */
    /* the sector after it never erases, the header of the next one lands though reported    */
    /* failed and the open goes on. The window sector is found from the head back, with the  */
    /* header key used more frames down (C6-13)                                              */
    head = _dsFsr.head;
    (void)SSFFSSimSetBadErase(&_dsFsrSim, ((head + 2u) % DS_SECTORS) * SSF_FSR_SECTOR_SIZE);
    while (_dsFsr.head == head) _DSFsrAppend();
    _DSFsrFill();
    SSFFSSimFailKindAt(&_dsFsrSim, 2, SSF_FS_SIM_FAIL_CLEAN);
    _DSFsrAppend();
    SSFFSSimFailKindAt(&_dsFsrSim, 2, SSF_FS_SIM_FAIL_LATE);
    _DSFsrAppend();
    if (_dsFsr.headPassed != 2u)
    { printf("FAIL\tssffsr ReadRecord two headers: not set up\n"); }
    _DSFsrFill();
    _DSFsrAppend();
    _DSFsrReaderInit();
    do { _DSFsrRead(); } while (SSFFSRTell(&_dsReader) != _dsReader.sectorEnd);
    _DSRun("ssffsr ReadRecord two headers", _DSFsrRead);
    if (_dsFsrOut != SSF_FSR_OUTCOME_OK)
    { printf("FAIL\tssffsr ReadRecord two headers: not OK\n"); }
    _DSRun("ssffsr Unmount", _DSFsrUnmount);
    _DSRun("ssffsr Mount wrong key", _DSFsrMountBadKey);
}

/* --------------------------------------------------------------------------------------------- */
/* Prints a HIT line per call and kind of secret found in every pass, with how far below the top */
/* of the stack the deepest was, then the needle count. The caller checks the planted ones.      */
/* --------------------------------------------------------------------------------------------- */
int main(void)
{
    static const uint32_t start[DS_RUNS] = { 12345u, 777u };
    unsigned int c;
    int k;

    _DSMakeSbox();
    for (_dsRun = 0; _dsRun < DS_RUNS; _dsRun++) _DSPass(start[_dsRun]);
    for (c = 0; c < _dsCalls; c++)
    {
        for (k = 1; k < DS_KINDS; k++)
        {
            if ((_dsCall[c].count[0][k] == 0) || (_dsCall[c].count[1][k] == 0)) continue;
            printf("HIT\t%s\t%s\t%lu finds, the deepest %lu bytes below the top\n",
                   _dsCall[c].name, _dsKindName[k], _dsCall[c].count[0][k],
                   (unsigned long)_dsCall[c].deepest[0][k]);
        }
    }
    printf("NEEDLES\t%lu\n", _dsNeedles);
    return 0;
}
