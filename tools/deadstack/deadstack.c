/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* deadstack.c                                                                                   */
/* Dead-stack scan of ssffs and ssffsr (spec AS06, LS08; T09): each public call runs on a stack  */
/* painted with one byte value; after it returns, the stack is searched for 8-byte windows of    */
/* the key, the derived keys and what is computed from them (HKDF PRKs, AES round keys, CMAC     */
/* subkeys), the seed and nonce state, and the plaintext. tools/deadstack/run.sh builds and runs */
/* it at each compiler and level.                                                                */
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
#include <ucontext.h>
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
#define DS_DATA (3000u)
#define DS_RECORD ((SSF_FSR_MAX_RECORD < 300u) ? SSF_FSR_MAX_RECORD : 300u)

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
    DS_KINDS
} DSKind_t;
static const char *_dsKindName[DS_KINDS] =
{ "", "key", "derived key", "HKDF PRK", "round key", "CMAC subkey", "seed or nonce state",
  "plaintext" };

typedef struct
{
    uint64_t x;
    DSKind_t kind;
} DSNeedle_t;

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _dsStack[DS_STACK] __attribute__((aligned(64)));
static ucontext_t _dsMain;
static ucontext_t _dsCall;
static void (*_dsFn)(void);
static DSNeedle_t *_dsTable;
static unsigned long _dsNeedles;
static unsigned int _dsHits;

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
/* Adds every window of p[0..n), and of the same bytes with each 32-bit word reversed, as kind.  */
/* --------------------------------------------------------------------------------------------- */
static void _DSAdd(const void *p0, size_t n, DSKind_t kind)
{
    const uint8_t *p = (const uint8_t *)p0;
    uint8_t t[DS_DATA];
    size_t i;
    size_t k = (n / 4u) * 4u;

    for (i = 0; (i + 8u) <= n; i++) _DSAdd8(&p[i], kind);
    if (k > sizeof(t)) k = sizeof(t);
    for (i = 0; i < k; i++) t[i] = p[((i / 4u) * 4u) + 3u - (i % 4u)];
    for (i = 0; (i + 8u) <= k; i++) _DSAdd8(&t[i], kind);
}

/* --------------------------------------------------------------------------------------------- */
/* Adds the AES-256 round keys of k (FIPS 197 key expansion, S-box computed here) and the CMAC   */
/* subkeys K1, K2 of k (RFC 4493).                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _DSAddAESKey(const uint8_t *k)
{
    static uint8_t sbox[256];
    static bool isSbox;
    uint8_t w[240];
    uint8_t t[4];
    uint8_t a;
    uint8_t rc = 1;
    uint8_t zero[16] = { 0 };
    uint8_t l[16];
    int i;
    int j;
    int c;
    int carry;

    /* The S-box from the multiplicative inverse and the affine map */
    if (isSbox == false)
    {
        uint8_t p = 1;
        uint8_t q = 1;

        do
        {
            p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80u) ? 0x1bu : 0));
            q ^= (uint8_t)(q << 1);
            q ^= (uint8_t)(q << 2);
            q ^= (uint8_t)(q << 4);
            if (q & 0x80u) q ^= 0x09u;
            sbox[p] = (uint8_t)(q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^
                                ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)) ^ 0x63u);
        } while (p != 1u);
        sbox[0] = 0x63u;
        isSbox = true;
    }
    memcpy(w, k, 32);
    for (i = 32; i < 240; i += 4)
    {
        memcpy(t, &w[i - 4], 4);
        if ((i % 32) == 0)
        {
            a = t[0];
            t[0] = (uint8_t)(sbox[t[1]] ^ rc);
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[a];
            rc = (uint8_t)(rc << 1);
        }
        else if ((i % 32) == 16)
        { for (j = 0; j < 4; j++) t[j] = sbox[t[j]]; }
        for (j = 0; j < 4; j++) w[i + j] = (uint8_t)(w[i - 32 + j] ^ t[j]);
    }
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
/* Runs the current call on the painted stack.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _DSTrampoline(void)
{
    _dsFn();
}

/* --------------------------------------------------------------------------------------------- */
/* Runs fn on a freshly painted stack, then prints a HIT line for each kind found in it.         */
/* --------------------------------------------------------------------------------------------- */
static void _DSRun(const char *name, void (*fn)(void))
{
    unsigned long count[DS_KINDS] = { 0 };
    size_t first[DS_KINDS] = { 0 };
    unsigned long h;
    uint64_t x;
    size_t i;
    int k;

    memset(_dsStack, (int)(DS_PAINT & 0xffu), sizeof(_dsStack));
    _dsFn = fn;
    SSF_ASSERT(getcontext(&_dsCall) == 0);
    _dsCall.uc_stack.ss_sp = _dsStack;
    _dsCall.uc_stack.ss_size = sizeof(_dsStack);
    _dsCall.uc_link = &_dsMain;
    makecontext(&_dsCall, _DSTrampoline, 0);
    SSF_ASSERT(swapcontext(&_dsMain, &_dsCall) == 0);

    for (i = 0; (i + 8u) <= sizeof(_dsStack); i++)
    {
        memcpy(&x, &_dsStack[i], sizeof(x));
        if ((x == DS_PAINT) || (x == 0)) continue;
        for (h = (unsigned long)((x * 0x9e3779b97f4a7c15ull) >> 44);
             _dsTable[h].kind != DS_NONE; h = (h + 1u) & (DS_TABLE - 1u))
        {
            if (_dsTable[h].x != x) continue;
            if (count[_dsTable[h].kind]++ == 0) first[_dsTable[h].kind] = sizeof(_dsStack) - i;
            break;
        }
    }
    for (k = 1; k < DS_KINDS; k++)
    {
        if (count[k] == 0) continue;
        printf("HIT\t%s\t%s\t%lu windows, the first %lu bytes below the top\n", name,
               _dsKindName[k], count[k], (unsigned long)first[k]);
        _dsHits++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The calls. A copy of the key in a local array: the planted control, which must be found.      */
/* --------------------------------------------------------------------------------------------- */
static void _DSPlanted(void)
{
    volatile uint8_t t[256];
    size_t i;

    for (i = 0; i < sizeof(_dsKey); i++) t[i] = _dsKey[i];
    __asm__ volatile("" : : "r"(t) : "memory");
}
static void _DSFsFormat(void)
{ (void)SSFFSFormat(&_dsFsSim, DS_SECTORS, _dsKey, 32, _dsSalt, &_dsFsOut); }
static void _DSFsMount(void)
{ (void)SSFFSMount(&_dsFs, &_dsFsSim, DS_SECTORS, _dsKey, 32, &_dsFsOut); }
static void _DSFsMountBadKey(void)
{ (void)SSFFSMount(&_dsFs, &_dsFsSim, DS_SECTORS, _dsBadKey, 32, &_dsFsOut); }
static void _DSFsWrite(void)
{ (void)SSFFSWriteFile(&_dsFs, "a", _dsData, DS_DATA, &_dsFsOut); }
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
/* Prints a HIT line per call and kind of secret found, then the needle count; returns 0, or 1   */
/* if the planted key was not found (the search itself failed).                                  */
/* --------------------------------------------------------------------------------------------- */
int main(void)
{
    uint32_t x = 12345u;
    int i;

    _dsTable = (DSNeedle_t *)calloc(DS_TABLE, sizeof(DSNeedle_t));
    SSF_ASSERT(_dsTable != NULL);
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
    _DSAdd(&_dsFsr.prng, sizeof(_dsFsr.prng), DS_SEED);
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

    /* The control: a planted copy of the key must be found */
    _DSRun("planted", _DSPlanted);
    if (_dsHits == 0)
    {
        printf("FAIL\tthe planted key was not found\n");
        return 1;
    }
    _dsHits = 0;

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
    /* A wrong key in RAM makes ReadFile give AUTH_FAIL */
    _dsFs.sivKey[0] ^= 1u;
    _DSRun("ssffs ReadFile AUTH_FAIL", _DSFsRead);
    if (_dsFsOut != SSF_FS_OUTCOME_AUTH_FAIL) printf("FAIL\tssffs ReadFile not AUTH_FAIL\n");
    _dsFs.sivKey[0] ^= 1u;
    _DSRun("ssffs Remove", _DSFsRemove);
    _DSRun("ssffs Unmount", _DSFsUnmount);
    _DSRun("ssffs Mount wrong key", _DSFsMountBadKey);

    _DSRun("ssffsr Format", _DSFsrFormat);
    _DSRun("ssffsr Mount", _DSFsrMount);
    _DSRun("ssffsr Append", _DSFsrAppend);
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
    _DSRun("ssffsr Unmount", _DSFsrUnmount);
    _DSRun("ssffsr Mount wrong key", _DSFsrMountBadKey);

    printf("NEEDLES\t%lu\n", _dsNeedles);
    return 0;
}
