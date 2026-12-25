/* --------------------------------------------------------------------------------------------- */
/* ctcheck driver: runs one case (CTCHECK_CASE) once per secret between MarkStart and MarkEnd.    */
/* Built at -O0 by tools/ctcheck/ctcheck.py; the library under test is built at the level tested. */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <string.h>
#include "ssfport.h"
#include "ssfcrypt.h"
#include "ssfecdsa.h"
#include "ssfx25519.h"
#include "ssfed25519.h"
#include "ssfpoly1305.h"
#include "ssfaesgcm.h"
#include "ssfaessiv.h"
#include "ssfcrc32.h"
#include "ssffs.h"
#include "ssffsr.h"
#include "ssffssim.h"

/* Case numbers; ctcheck.py keeps the same table. */
#define CT_ECDH_P256 (1)
#define CT_ECDH_P384 (2)
#define CT_ECPUB_P256 (3)
#define CT_ECPUB_P384 (4)
#define CT_ECDSA_SIGN_P256 (5)
#define CT_ECDSA_SIGN_P384 (6)
#define CT_X25519 (7)
#define CT_ED25519_PUB (8)
#define CT_ED25519_SIGN (9)
#define CT_POLY1305 (10)
#define CT_AESGCM (11)
#define CT_CTMEMEQ (12)
#define CT_PLANTED (13)
#define CT_FS_MOUNT (14)
#define CT_FS_WRITE (15)
#define CT_FS_READ (16)
#define CT_FS_REWRITE (17)
#define CT_FSR_MOUNT (18)
#define CT_FSR_APPEND (19)
#define CT_FSR_READ (20)
#define CT_FSR_FORGED (21)
#define CT_FS_FORGED_SLOT (22)
#define CT_FS_FORGED_HEADER (23)
#define CT_FSR_FORGED_HEAD (24)
#define CT_FSR_FORGED_HEADER (25)
#define CT_FSR_FORGED_MOUNT (26)
#define CT_FS_FORGED_DATA (27)
#define CT_IS_FS (((CTCHECK_CASE >= CT_FS_MOUNT) && (CTCHECK_CASE <= CT_FS_REWRITE)) || \
                  (CTCHECK_CASE == CT_FS_FORGED_SLOT) || (CTCHECK_CASE == CT_FS_FORGED_HEADER) || \
                  (CTCHECK_CASE == CT_FS_FORGED_DATA))
#define CT_IS_FSR (((CTCHECK_CASE >= CT_FSR_MOUNT) && (CTCHECK_CASE <= CT_FSR_FORGED)) || \
                   ((CTCHECK_CASE >= CT_FSR_FORGED_HEAD) && (CTCHECK_CASE <= CT_FSR_FORGED_MOUNT)))

#define CT_NUM_SECRETS (6)
#define CT_NUM_CANDIDATES (24)

void SSFPortAssert(const char *fileStr, unsigned int line)
{
    printf("ASSERT %s:%u\n", (fileStr != NULL) ? fileStr : "", line);
    for (;;) { }
}

/* Deterministic xorshift stream: the secrets differ, and every run sees the same ones. */
static uint32_t _ctState = 0x12345678u;
bool SSFPortGetEntropy(uint8_t *bufOut, uint16_t bufLen)
{
    while (bufLen-- > 0u)
    {
        _ctState ^= _ctState << 13; _ctState ^= _ctState >> 17; _ctState ^= _ctState << 5;
        *bufOut++ = (uint8_t)_ctState;
    }
    return true;
}
SSFPortTick_t SSFPortGetTick64(void) { return 0; }

/* The trace between the two markers is compared; noinline keeps one address for each. */
__attribute__((noinline)) void MarkStart(void) { __asm volatile(""); }
__attribute__((noinline)) void MarkEnd(void) { __asm volatile(""); }

static uint8_t _ctCand[CT_NUM_CANDIDATES][48];
static uint8_t _ctPeer[97];
static uint8_t _ctOut[128];
static uint8_t _ctOut2[64];
static uint8_t _ctMsg[64];
static size_t _ctPeerLen;
static size_t _ctOutLen;
static volatile uint32_t _ctSink;
#if CTCHECK_CASE == CT_ED25519_SIGN
static uint8_t _ctPub[CT_NUM_SECRETS][32];
#endif

#if (CTCHECK_CASE >= CT_ECDH_P256) && (CTCHECK_CASE <= CT_ECDSA_SIGN_P384)
/* Fills the candidates for an EC case: 1, 2, n - 1, then pseudo-random below n. */
static void _CTECCandidates(SSFECCurve_t curve, size_t cb)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    uint8_t peerPriv[48];
    int i;

    memset(_ctCand, 0, sizeof(_ctCand));
    _ctCand[0][cb - 1u] = 1u;
    _ctCand[1][cb - 1u] = 2u;
    (void)SSFBNToBytes(&c->n, _ctCand[2], cb);
    _ctCand[2][cb - 1u] -= 1u;
    for (i = 3; i < CT_NUM_CANDIDATES; i++)
    {
        (void)SSFPortGetEntropy(_ctCand[i], (uint16_t)cb);
        _ctCand[i][0] &= 0x7Fu;
    }
    memset(peerPriv, 0, sizeof(peerPriv));
    peerPriv[cb - 1u] = 7u;
    if (!SSFECDSAPubKeyFromPrivKey(curve, peerPriv, cb, _ctPeer, sizeof(_ctPeer), &_ctPeerLen))
    {
        printf("setup failed\n");
    }
}
#endif

#if CT_IS_FS || CT_IS_FSR
#define CT_STORAGE_CANDIDATES (64)
static const uint8_t _ctSalt[16] = { 4u };
static uint8_t _ctKey[32];
static SSFFSSim_t _ctSim;
static bool _ctIsSimUp;
static bool _ctIsMounted;   /* The case's volume is mounted */

/* Draws candidate c's key (all-zero and all-ones first) and n bytes of its content. */
static void _CTDraw(int c, uint8_t *data, size_t n)
{
    (void)SSFPortGetEntropy(_ctKey, sizeof(_ctKey));
    if (c < 2) memset(_ctKey, (c == 0) ? 0x00 : 0xFF, sizeof(_ctKey));
    (void)SSFPortGetEntropy(data, (uint16_t)n);
}

/* Erases the simulator: mem of sectors sectors of sectorSize bytes. */
static void _CTSimInit(uint8_t *mem, size_t memSize, uint16_t sectors, size_t sectorSize,
                       size_t programUnit)
{
    if (_ctIsSimUp) SSFFSSimDeInit(&_ctSim);
    SSFFSSimInit(&_ctSim, mem, memSize, sectors, sectorSize, programUnit, NULL);
    _ctIsSimUp = true;
}

/* Where a forged tag first differs from the true one, per measured call: across its words */
static const uint8_t _ctTagAt[CT_NUM_SECRETS] = { 0u, 1u, 3u, 7u, 8u, 15u };

/* Rewrites the CRC-32 that ends a ssffs header or slot of size bytes, as a forger would. */
static void _CTFixCRC(uint8_t *rec, size_t size)
{
    SSF_PUTU32LE(&rec[size - 4u], SSFCRC32(rec, (uint32_t)(size - 4u), SSF_CRC32_INITIAL));
}

/* True if a CTR stream of blocks blocks from a counter block ending in low never carries out of */
/* its last byte: the increment then takes the same path for every secret (ssfaesctr). The     */
/* counter block is public, stored on flash, but follows from the key and content.             */
static bool _CTNoCarry(uint8_t low, size_t blocks)
{
    return ((size_t)low + blocks) <= 0xFFu;
}
#endif

#if CT_IS_FS
#define CT_FS_SECTORS (4u)
#define CT_FS_LEN (200u)
static uint8_t _ctFsMem[CT_FS_SECTORS * SSF_FS_SECTOR_SIZE];
static SSFFSVol_t _ctFs;
static uint8_t _ctData[CT_FS_LEN];
static uint8_t _ctBuf[CT_FS_LEN + 16u];
static size_t _ctLen;
static const SSFAESSIVAD_t _ctAD = { (const uint8_t *)"f", 1u };
#if CTCHECK_CASE == CT_FS_FORGED_DATA
static SSFFSOutcome_t _ctOutcome;
#endif

/* Sets up candidate c's volume for case n of the measured calls; false if c is not used. */
static bool _CTFsSetup(int c, int n)
{
    /* REWRITE: where the stored copy differs from the content, across the work buffer chunks */
    static const size_t at[CT_NUM_SECRETS] = { 0u, 1u, 17u, 64u, 130u, CT_FS_LEN - 1u };
    uint8_t v[16];
    size_t i;
    bool ok;

    if (_ctIsMounted) SSFFSUnmount(&_ctFs);
    _CTDraw(c, _ctData, sizeof(_ctData));
    _CTSimInit(_ctFsMem, sizeof(_ctFsMem), CT_FS_SECTORS, SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT);
    ok = SSFFSFormat(&_ctSim, CT_FS_SECTORS, _ctKey, sizeof(_ctKey), _ctSalt, NULL) &&
         SSFFSMount(&_ctFs, &_ctSim, CT_FS_SECTORS, _ctKey, sizeof(_ctKey), NULL);
    _ctIsMounted = ok;
    if (!ok) { printf("setup failed\n"); return false; }

    /* The SIV counter block is Q(V), V the tag of the content under the derived key */
    SSFAESSIVTag(_ctFs.sivKey, sizeof(_ctFs.sivKey), &_ctAD, 1, _ctData, sizeof(_ctData), v);
    if (!_CTNoCarry(v[15], (CT_FS_LEN + 15u) / 16u)) return false;
#if CTCHECK_CASE != CT_FS_WRITE
    if (!SSFFSWriteFile(&_ctFs, "f", _ctData, sizeof(_ctData), NULL))
    { printf("setup failed\n"); return false; }
#endif
#if (CTCHECK_CASE == CT_FS_MOUNT) || (CTCHECK_CASE == CT_FS_FORGED_SLOT) || \
    (CTCHECK_CASE == CT_FS_FORGED_HEADER)
    SSFFSUnmount(&_ctFs);
    _ctIsMounted = false;
#endif
#if CTCHECK_CASE == CT_FS_FORGED_SLOT
    /* The file's slot, the first written slot of any sector (slot k of sector i is at the */
    /* sector's start + SSF_FS_HEADER_REGION + k * SSF_FS_SLOT_REGION): its tag forged      */
    for (i = 0; i < CT_FS_SECTORS; i++)
    {
        if (_ctFsMem[(i * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_REGION] != 0xFFu) break;
    }
    if (i == CT_FS_SECTORS) { printf("setup failed\n"); return false; }
    _ctFsMem[(i * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_REGION + SSF_FS_SLOT_TAG_AT +
             _ctTagAt[n]] ^= 0x01u;
    _CTFixCRC(&_ctFsMem[(i * SSF_FS_SECTOR_SIZE) + SSF_FS_HEADER_REGION], SSF_FS_SLOT_SIZE);
#elif CTCHECK_CASE == CT_FS_FORGED_HEADER
    /* Both header copies of sector 0, forged alike: their tags (the copies are compared */
    /* with each other, both public)                                                      */
    _ctFsMem[SSF_FS_HEADER_TAG_AT + _ctTagAt[n]] ^= 0x01u;
    _ctFsMem[SSF_FS_HEADER_COPY_OFFSET(1) + SSF_FS_HEADER_TAG_AT + _ctTagAt[n]] ^= 0x01u;
    _CTFixCRC(_ctFsMem, SSF_FS_HEADER_SIZE);
    _CTFixCRC(&_ctFsMem[SSF_FS_HEADER_COPY_OFFSET(1)], SSF_FS_HEADER_SIZE);
    (void)i;
#elif CTCHECK_CASE == CT_FS_REWRITE
    /* A forged stored copy that matches the content up to at[n]: the full compare must take */
    /* the same path wherever the difference is                                              */
    SSFAESSIVEncrypt(_ctFs.sivKey, sizeof(_ctFs.sivKey), &_ctAD, 1, _ctData, sizeof(_ctData), v,
                     _ctBuf, sizeof(_ctBuf));
    for (i = 0; (i + CT_FS_LEN) <= sizeof(_ctFsMem); i++)
    {
        if (memcmp(&_ctFsMem[i], _ctBuf, CT_FS_LEN) == 0) break;
    }
    if ((i + CT_FS_LEN) > sizeof(_ctFsMem)) { printf("setup failed\n"); return false; }
    _ctFsMem[i + at[n]] ^= 0x01u;
#elif CTCHECK_CASE == CT_FS_FORGED_DATA
    /* Stored data forged with its CRC-32 kept: the keyed slot tag binds the data only by that */
    /* CRC, which is linear, so the tag passes and ReadFile's SIV check runs on a forger's     */
    /* bytes. Its path must not depend on where they differ (A7-02). One bit is flipped; the   */
    /* next four bytes take the difference of the two CRC states back out.                     */
    SSFAESSIVEncrypt(_ctFs.sivKey, sizeof(_ctFs.sivKey), &_ctAD, 1, _ctData, sizeof(_ctData), v,
                     _ctBuf, sizeof(_ctBuf));
    for (i = 0; (i + CT_FS_LEN) <= sizeof(_ctFsMem); i++)
    {
        if (memcmp(&_ctFsMem[i], _ctBuf, CT_FS_LEN) == 0) break;
    }
    if ((i + CT_FS_LEN) > sizeof(_ctFsMem)) { printf("setup failed\n"); return false; }
    {
        size_t p = i + ((at[n] <= (CT_FS_LEN - 5u)) ? at[n] : (CT_FS_LEN - 5u));
        uint8_t was = _ctFsMem[p];
        uint32_t d;
        size_t j;

        _ctFsMem[p] ^= 0x01u;
        d = SSFCRC32(&was, 1, SSF_CRC32_INITIAL) ^ SSFCRC32(&_ctFsMem[p], 1, SSF_CRC32_INITIAL);
        for (j = 0; j < 4u; j++) _ctFsMem[p + 1u + j] ^= (uint8_t)(d >> (8u * j));
    }
    if (SSFCRC32(&_ctFsMem[i], CT_FS_LEN, SSF_CRC32_INITIAL) !=
        SSFCRC32(_ctBuf, CT_FS_LEN, SSF_CRC32_INITIAL)) { printf("setup failed\n"); return false; }
#else
    (void)i;
    (void)n;
#endif
    return true;
}
#endif

#if CT_IS_FSR
#define CT_FSR_SECTORS (SSF_FSR_MIN_SECTORS)
#define CT_FSR_LEN (64u)
static uint8_t _ctFsrMem[CT_FSR_SECTORS * SSF_FSR_SECTOR_SIZE];
static SSFFSRVol_t _ctFsr;
static SSFFSRReader_t _ctReader;
static uint8_t _ctSeed[SSF_FSR_SEED_SIZE];
static uint8_t _ctData[CT_FSR_LEN];
static uint8_t _ctBuf[CT_FSR_LEN];
static size_t _ctLen;
static SSFFSROutcome_t _ctOutcome;
#if CTCHECK_CASE == CT_FSR_FORGED_HEADER
static uint8_t _ctFill[SSF_FSR_MAX_RECORD];
#endif
#if CTCHECK_CASE == CT_FSR_APPEND
static uint8_t _ctFsrSnap[sizeof(_ctFsrMem)];
#endif

/* Flips bit 0 of byte at of the tag of sector i's header and rewrites its CRC-32 (over the */
/* bytes before the CRC, then the tag), as a forger would.                                  */
static void _CTForgeHeader(uint16_t i, uint8_t at)
{
    uint8_t *h = &_ctFsrMem[(uint32_t)i * SSF_FSR_SECTOR_SIZE];
    uint32_t crc;

    h[SSF_FSR_HEADER_TAG_AT + at] ^= 0x01u;
    crc = SSFCRC32(h, SSF_FSR_HEADER_CRC_AT, SSF_CRC32_INITIAL);
    crc = SSFCRC32(&h[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE, crc);
    SSF_PUTU32LE(&h[SSF_FSR_HEADER_CRC_AT], crc);
}

/* Returns the flash offset of the last record's tag: after its header and payload. The nonce */
/* follows the tag, little-endian; its low byte ends the record's first counter block.        */
static uint32_t _CTLastTagAt(void)
{
    return ((uint32_t)_ctFsr.head * SSF_FSR_SECTOR_SIZE) + _ctFsr.headPos -
           SSF_FSR_RECORD_SIZE(CT_FSR_LEN, SSF_FSR_ENC_CHECK_SIZE) + SSF_FSR_REC_HDR_SIZE +
           CT_FSR_LEN;
}

static uint8_t _CTLastNonceLow(void)
{
    return _ctFsrMem[_CTLastTagAt() + SSF_FSR_TAG_SIZE];
}

/* Sets up candidate c's volume (key, content and Mount seed) for measured call n; false if c */
/* is not used.                                                                               */
static bool _CTFsrSetup(int c, int n)
{
    const size_t blocks = (CT_FSR_LEN + 15u) / 16u;
    bool ok;
#if CTCHECK_CASE == CT_FSR_APPEND
    SSFFSSim_t sim;
    SSFFSRVol_t vol;
    uint8_t low;
#endif
#if CTCHECK_CASE == CT_FSR_FORGED_MOUNT
    uint32_t tagAt;
#endif
#if CTCHECK_CASE == CT_FSR_FORGED_HEADER
    uint16_t first;
#endif

    if (_ctIsMounted) SSFFSRUnmount(&_ctFsr);
    _CTDraw(c, _ctData, sizeof(_ctData));
    (void)SSFPortGetEntropy(_ctSeed, sizeof(_ctSeed));
    _CTSimInit(_ctFsrMem, sizeof(_ctFsrMem), CT_FSR_SECTORS, SSF_FSR_SECTOR_SIZE,
               SSF_FSR_PROGRAM_UNIT);
    ok = SSFFSRFormat(&_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey), _ctSalt, NULL) &&
         SSFFSRMount(&_ctFsr, &_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey), _ctSeed, NULL);
    _ctIsMounted = ok;
    if (!ok) { printf("setup failed\n"); return false; }
#if CTCHECK_CASE == CT_FSR_APPEND
    /* The nonce comes from the volume's generator: append once, note it, and go back */
    memcpy(_ctFsrSnap, _ctFsrMem, sizeof(_ctFsrMem));
    sim = _ctSim;
    vol = _ctFsr;
    if (!SSFFSRAppend(&_ctFsr, _ctData, sizeof(_ctData), NULL))
    { printf("setup failed\n"); return false; }
    low = _CTLastNonceLow();
    memcpy(_ctFsrMem, _ctFsrSnap, sizeof(_ctFsrMem));
    _ctSim = sim;
    _ctFsr = vol;
    if (!_CTNoCarry(low, blocks)) return false;
#else
    if (!SSFFSRAppend(&_ctFsr, _ctData, sizeof(_ctData), NULL))
    { printf("setup failed\n"); return false; }
    if (!_CTNoCarry(_CTLastNonceLow(), blocks)) return false;
#if CTCHECK_CASE == CT_FSR_FORGED_MOUNT
    tagAt = _CTLastTagAt();
#endif
#if CTCHECK_CASE == CT_FSR_FORGED_HEADER
    /* Fill the first sector, so that the reader's oldest sector is not the head */
    first = _ctFsr.head;
    while (_ctFsr.head == first)
    {
        if (!SSFFSRAppend(&_ctFsr, _ctFill, sizeof(_ctFill), NULL))
        { printf("setup failed\n"); return false; }
    }
#endif
#if (CTCHECK_CASE == CT_FSR_MOUNT) || (CTCHECK_CASE == CT_FSR_FORGED_HEAD) || \
    (CTCHECK_CASE == CT_FSR_FORGED_MOUNT)
#if CTCHECK_CASE == CT_FSR_FORGED_HEAD
    /* The head's sector header: its tag forged, so Mount must judge it */
    _CTForgeHeader(_ctFsr.head, _ctTagAt[n]);
#endif
    SSFFSRUnmount(&_ctFsr);
    _ctIsMounted = false;
#if CTCHECK_CASE == CT_FSR_FORGED_MOUNT
    /* The last record's tag, which Mount checks to find the end */
    _ctFsrMem[tagAt + _ctTagAt[n]] ^= 0x01u;
#endif
#elif CTCHECK_CASE != CT_FSR_FORGED_HEADER
    SSFFSRReaderInit(&_ctFsr, &_ctReader, SSF_FSR_FROM_OLDEST, 0);
#endif
#if CTCHECK_CASE == CT_FSR_FORGED
    /* A forged tag that matches the true one up to _ctTagAt[n]: the check must take the same */
    /* path wherever the difference is                                                       */
    _ctFsrMem[_CTLastTagAt() + _ctTagAt[n]] ^= 0x01u;
#elif CTCHECK_CASE == CT_FSR_FORGED_HEADER
    /* The first sector's header, read again when a reader starts at the oldest record */
    _CTForgeHeader(first, _ctTagAt[n]);
#endif
#endif
    (void)n;
    return true;
}
#endif

#if CT_IS_FS || CT_IS_FSR
/* Storage cases: each secret (key, content, and Mount seed for ssffsr) gets a fresh volume. */
int main(void)
{
    int n = 0;
    int c;
    bool ok = true;
    bool isMounted;

    for (c = 0; (c < CT_STORAGE_CANDIDATES) && (n < CT_NUM_SECRETS); c++)
    {
#if CT_IS_FS
        if (!_CTFsSetup(c, n)) continue;
#else
        if (!_CTFsrSetup(c, n)) continue;
#endif
        isMounted = true;
        MarkStart();
#if (CTCHECK_CASE == CT_FS_FORGED_SLOT) || (CTCHECK_CASE == CT_FS_FORGED_HEADER)
        /* Forged: whatever Mount makes of it, it must not depend on where the tag differs */
        isMounted = SSFFSMount(&_ctFs, &_ctSim, CT_FS_SECTORS, _ctKey, sizeof(_ctKey), NULL);
#elif CTCHECK_CASE == CT_FS_MOUNT
        ok &= SSFFSMount(&_ctFs, &_ctSim, CT_FS_SECTORS, _ctKey, sizeof(_ctKey), NULL);
#elif (CTCHECK_CASE == CT_FS_WRITE) || (CTCHECK_CASE == CT_FS_REWRITE)
        ok &= SSFFSWriteFile(&_ctFs, "f", _ctData, sizeof(_ctData), NULL);
#elif CTCHECK_CASE == CT_FS_READ
        ok &= SSFFSReadFile(&_ctFs, "f", _ctBuf, sizeof(_ctBuf), &_ctLen, NULL);
#elif CTCHECK_CASE == CT_FS_FORGED_DATA
        /* The forged data must get as far as the SIV check and fail there */
        ok &= !SSFFSReadFile(&_ctFs, "f", _ctBuf, sizeof(_ctBuf), &_ctLen, &_ctOutcome);
        ok &= (_ctOutcome == SSF_FS_OUTCOME_AUTH_FAIL);
#elif CTCHECK_CASE == CT_FSR_MOUNT
        ok &= SSFFSRMount(&_ctFsr, &_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey), _ctSeed,
                          NULL);
#elif CTCHECK_CASE == CT_FSR_APPEND
        ok &= SSFFSRAppend(&_ctFsr, _ctData, sizeof(_ctData), NULL);
#elif CTCHECK_CASE == CT_FSR_READ
        ok &= SSFFSRReadRecord(&_ctFsr, &_ctReader, _ctBuf, sizeof(_ctBuf), &_ctLen, NULL);
#elif CTCHECK_CASE == CT_FSR_FORGED
        ok &= !SSFFSRReadRecord(&_ctFsr, &_ctReader, _ctBuf, sizeof(_ctBuf), &_ctLen, NULL);
#elif (CTCHECK_CASE == CT_FSR_FORGED_HEAD) || (CTCHECK_CASE == CT_FSR_FORGED_MOUNT)
        isMounted = SSFFSRMount(&_ctFsr, &_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey),
                                _ctSeed, &_ctOutcome);
#elif CTCHECK_CASE == CT_FSR_FORGED_HEADER
        SSFFSRReaderInit(&_ctFsr, &_ctReader, SSF_FSR_FROM_OLDEST, 0);
        (void)SSFFSRReadRecord(&_ctFsr, &_ctReader, _ctBuf, sizeof(_ctBuf), &_ctLen, &_ctOutcome);
#endif
        MarkEnd();
        _ctIsMounted = isMounted;
        n++;
    }
    if (n < CT_NUM_SECRETS) ok = false;
    printf("secrets=%d candidates=%d\n", n, c);
    printf("ok=%d\n", (int)ok);
    return ok ? 0 : 1;
}
#else
int main(void)
{
    int use[CT_NUM_SECRETS];
    int n = 0;
    int i;
    bool ok = true;

    memset(_ctMsg, 0x5A, sizeof(_ctMsg));
#if (CTCHECK_CASE >= CT_ECDH_P256) && (CTCHECK_CASE <= CT_ECDSA_SIGN_P384)
    const bool is384 = ((CTCHECK_CASE % 2) == 0);
    const SSFECCurve_t curve = is384 ? SSF_EC_CURVE_P384 : SSF_EC_CURVE_P256;
    const size_t cb = is384 ? 48u : 32u;
    int rl0 = -1;
    int sl0 = -1;

    _CTECCandidates(curve, cb);
    for (i = 0; (i < CT_NUM_CANDIDATES) && (n < CT_NUM_SECRETS); i++)
    {
#if CTCHECK_CASE >= CT_ECDSA_SIGN_P256
        /* The DER shape (lengths of the public r and s) must match: pick keys that agree. */
        int rl;
        int sl;

        ok &= SSFECDSASign(curve, _ctCand[i], cb, _ctMsg, cb, _ctOut, sizeof(_ctOut), &_ctOutLen);
        rl = _ctOut[3];
        sl = _ctOut[4 + _ctOut[3] + 1];
        if (rl0 < 0) { rl0 = rl; sl0 = sl; }
        if ((rl != rl0) || (sl != sl0)) continue;
#endif
        use[n++] = i;
    }
#else
    for (i = 0; i < CT_NUM_CANDIDATES; i++) (void)SSFPortGetEntropy(_ctCand[i], 48u);
    /* Cases with no key constraint: candidates 0 and 1 are all-zero and all-ones. */
    memset(_ctCand[0], 0x00, sizeof(_ctCand[0]));
    memset(_ctCand[1], 0xFF, sizeof(_ctCand[1]));
    for (i = 0; i < CT_NUM_SECRETS; i++) use[n++] = i;
#if CTCHECK_CASE == CT_ED25519_SIGN
    /* Public keys are derived before the measured loop. */
    for (i = 0; i < n; i++) SSFEd25519PubKeyFromSeed(_ctCand[use[i]], _ctPub[i]);
#endif
#endif

    printf("secrets=%d\n", n);
    for (i = 0; i < n; i++)
    {
        const uint8_t *d = _ctCand[use[i]];

        MarkStart();
#if (CTCHECK_CASE == CT_ECDH_P256) || (CTCHECK_CASE == CT_ECDH_P384)
        ok &= SSFECDHComputeSecret(curve, d, cb, _ctPeer, _ctPeerLen, _ctOut, sizeof(_ctOut),
                                   &_ctOutLen);
#elif (CTCHECK_CASE == CT_ECPUB_P256) || (CTCHECK_CASE == CT_ECPUB_P384)
        ok &= SSFECDSAPubKeyFromPrivKey(curve, d, cb, _ctOut, sizeof(_ctOut), &_ctOutLen);
#elif (CTCHECK_CASE == CT_ECDSA_SIGN_P256) || (CTCHECK_CASE == CT_ECDSA_SIGN_P384)
        ok &= SSFECDSASign(curve, d, cb, _ctMsg, cb, _ctOut, sizeof(_ctOut), &_ctOutLen);
#elif CTCHECK_CASE == CT_X25519
        {
            static const uint8_t peer[32] = { 9u };
            ok &= SSFX25519ComputeSecret(d, peer, _ctOut);
        }
#elif CTCHECK_CASE == CT_ED25519_PUB
        SSFEd25519PubKeyFromSeed(d, _ctOut);
#elif CTCHECK_CASE == CT_ED25519_SIGN
        ok &= SSFEd25519Sign(d, _ctPub[i], _ctMsg, sizeof(_ctMsg), _ctOut);
#elif CTCHECK_CASE == CT_POLY1305
        SSFPoly1305Mac(_ctMsg, sizeof(_ctMsg), d, 32u, _ctOut, 16u);
#elif CTCHECK_CASE == CT_AESGCM
        {
            static const uint8_t iv[12] = { 1u };
            SSFAESGCMEncrypt(_ctMsg, sizeof(_ctMsg), iv, sizeof(iv), NULL, 0, d, 32u, _ctOut2, 16u,
                             _ctOut, sizeof(_ctMsg));
        }
#elif CTCHECK_CASE == CT_CTMEMEQ
        /* a is fixed; b is each secret, equal to a for secret 0 and differing elsewhere. */
        _ctSink = (uint32_t)SSFCryptCTMemEq(_ctCand[0], d, 48u);
#elif CTCHECK_CASE == CT_PLANTED
        /* Self-test: a branch on the secret, which the comparison must report. */
        if ((d[0] & 1u) != 0u) _ctSink++;
        _ctSink++;
#else
#error unknown CTCHECK_CASE
#endif
        MarkEnd();
    }
    printf("ok=%d\n", (int)ok);
    return ok ? 0 : 1;
}
#endif
