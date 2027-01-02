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
#define CT_FS_FORGED_DIR (22)
#define CT_FSR_FORGED_HEAD (24)
#define CT_FSR_FORGED_HEADER (25)
#define CT_FSR_FORGED_MOUNT (26)
#define CT_FS_FORGED_DATA (27)
#define CT_IS_FS (((CTCHECK_CASE >= CT_FS_MOUNT) && (CTCHECK_CASE <= CT_FS_REWRITE)) || \
                  (CTCHECK_CASE == CT_FS_FORGED_DIR) || (CTCHECK_CASE == CT_FS_FORGED_DATA))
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
/* A record's associated data: the name's 16 bytes, the sequence (the volume's first change) and */
/* a byte that is 0 for a file                                                                   */
static const uint8_t _ctADBytes[21] = { 'f', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
static const SSFAESSIVAD_t _ctAD = { _ctADBytes, sizeof(_ctADBytes) };
static uint16_t _ctHead;               /* The newest sector, as the setup left it */
#if CTCHECK_CASE == CT_FS_FORGED_DATA
static SSFFSOutcome_t _ctOutcome;
#endif

#if CTCHECK_CASE == CT_FS_FORGED_DIR
/* Forges the tag of the newest sector's header, in both copies, at byte at; the header's CRC is */
/* redone as a forger would                                                                      */
static void _CTForgeDirs(uint8_t at)
{
    uint8_t *h = &_ctFsMem[(uint32_t)_ctHead * SSF_FS_SECTOR_SIZE];

    h[56u + at] ^= 0x01u;
    SSF_PUTU32LE(&h[76], SSFCRC32(h, 76u, SSF_CRC32_INITIAL));
    memcpy(&h[SSF_FS_SEC_HDR_SIZE], h, SSF_FS_SEC_HDR_SIZE);
}
#endif

#if CTCHECK_CASE == CT_FS_FORGED_DATA
/* Forges the stored data of the file near byte at with its CRC-32 kept: the record header binds */
/* the data by its CRC, which is linear, and its SIV tag, so ReadFile's SIV check runs on a      */
/* forger's bytes. Its path must not depend on where they differ (A7-02). One bit is flipped;    */
/* the next four bytes take the difference of the two CRC states back out. False if the CRC      */
/* changed.                                                                                      */
static bool _CTForgeData(size_t at)
{
    uint8_t *data = &_ctFsMem[_ctFs.entry[0].offset + SSF_FS_REC_HDR_SIZE];
    uint32_t crc;
    uint32_t d;
    uint8_t was;
    size_t j;

    if (at > (CT_FS_LEN - 5u)) at = CT_FS_LEN - 5u;
    crc = SSFCRC32(data, CT_FS_LEN, SSF_CRC32_INITIAL);
    was = data[at];
    data[at] ^= 0x01u;
    d = SSFCRC32(&was, 1, SSF_CRC32_INITIAL) ^ SSFCRC32(&data[at], 1, SSF_CRC32_INITIAL);
    for (j = 0; j < 4u; j++) data[at + 1u + j] ^= (uint8_t)(d >> (8u * j));
    return SSFCRC32(data, CT_FS_LEN, SSF_CRC32_INITIAL) == crc;
}
#endif

/* Sets up candidate c's volume for case n of the measured calls; false if c is not used. */
static bool _CTFsSetup(int c, int n)
{
#if CTCHECK_CASE == CT_FS_FORGED_DATA
    /* Where the stored copies differ from the content */
    static const size_t at[CT_NUM_SECRETS] = { 0u, 1u, 17u, 64u, 130u, CT_FS_LEN - 1u };
#endif
    uint8_t v[16];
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
    _ctHead = _ctFs.head;
#if (CTCHECK_CASE == CT_FS_MOUNT) || (CTCHECK_CASE == CT_FS_FORGED_DIR)
    SSFFSUnmount(&_ctFs);
    _ctIsMounted = false;
#endif
#if CTCHECK_CASE == CT_FS_FORGED_DIR
    _CTForgeDirs(_ctTagAt[n]);
#elif CTCHECK_CASE == CT_FS_FORGED_DATA
    if (!_CTForgeData(at[n])) { printf("setup failed\n"); return false; }
#endif
    (void)n;
    return true;
}
#endif

#if CT_IS_FSR
#define CT_FSR_SECTORS (SSF_FSR_MIN_SECTORS)
#define CT_FSR_LEN (64u)
#define CT_FSR_SIZE(len) SSF_FSR_RECORD_SIZE(len, SSF_FSR_ENC_TAIL_SIZE)
static uint8_t _ctFsrMem[CT_FSR_SECTORS * SSF_FSR_SECTOR_SIZE];
static SSFFSRVol_t _ctFsr;
static SSFFSRReader_t _ctReader;
static uint8_t _ctData[CT_FSR_LEN];
static uint8_t _ctBuf[CT_FSR_LEN];
static size_t _ctLen;
static SSFFSROutcome_t _ctOutcome;
static uint8_t _ctFill[SSF_FSR_MAX_RECORD];

/* Flips bit 0 of byte at of the tag of the header of the sector with sequence seq and rewrites */
/* its CRC-32, as a forger would.                                                               */
static void _CTForgeHeader(uint64_t seq, uint8_t at)
{
    uint8_t *h = &_ctFsrMem[(uint32_t)(seq % CT_FSR_SECTORS) * SSF_FSR_SECTOR_SIZE];

    h[SSF_FSR_HEADER_TAG_AT + at] ^= 0x01u;
    SSF_PUTU32LE(&h[SSF_FSR_HEADER_CRC_AT], SSFCRC32(h, SSF_FSR_HEADER_CRC_AT,
                                                     SSF_CRC32_INITIAL));
}

/* Returns the flash offset of the newest sector's last record, whose payload has len bytes. */
static uint32_t _CTLastAt(uint32_t len)
{
    return ((uint32_t)(_ctFsr.newest % CT_FSR_SECTORS) * SSF_FSR_SECTOR_SIZE) + _ctFsr.pos -
           CT_FSR_SIZE(len);
}

/* Flips bit 0 of byte at of the tag of the record at flash offset rec and rewrites the record's */
/* CRC-32, as a forger would: the SIV check must then fail, wherever the tag differs.            */
static void _CTForgeRecord(uint32_t rec, uint32_t len, uint8_t at)
{
    uint8_t *r = &_ctFsrMem[rec];
    uint32_t crc;

    r[SSF_FSR_REC_HDR_SIZE + len + at] ^= 0x01u;
    crc = SSFCRC32(r, 4u, SSF_CRC32_INITIAL);
    crc = SSFCRC32(&r[SSF_FSR_REC_HDR_SIZE], len + SSF_FSR_TAG_SIZE, crc);
    SSF_PUTU32LE(&r[SSF_FSR_REC_HDR_SIZE + len + SSF_FSR_TAG_SIZE], crc);
}

/* True if the record at flash offset rec, payload len, is decrypted without a carry out of the */
/* last byte of its counter block, with its tag as stored or with bit 0 of any byte flipped.    */
static bool _CTRecNoCarry(uint32_t rec, uint32_t len)
{
    return _CTNoCarry(_ctFsrMem[rec + SSF_FSR_REC_HDR_SIZE + len + SSF_FSR_TAG_SIZE - 1u] | 1u,
                      (len + 15u) / 16u);
}

/* Sets up candidate c's volume (key and content) for measured call n; false if c is not used. */
static bool _CTFsrSetup(int c, int n)
{
    SSFFSSim_t sim;
    SSFFSRVol_t vol;
    uint64_t first;
    uint32_t rec;
    bool ok;

    if (_ctIsMounted) SSFFSRUnmount(&_ctFsr);
    _CTDraw(c, _ctData, sizeof(_ctData));
    _CTSimInit(_ctFsrMem, sizeof(_ctFsrMem), CT_FSR_SECTORS, SSF_FSR_SECTOR_SIZE,
               SSF_FSR_PROGRAM_UNIT);
    ok = SSFFSRFormat(&_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey), _ctSalt, NULL) &&
         SSFFSRMount(&_ctFsr, &_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey), NULL);
    _ctIsMounted = ok;
    if (!ok) { printf("setup failed\n"); return false; }

    /* The record: its counter block follows from its tag, which is on flash once appended. For */
    /* the Append case it is appended, looked at, and taken back                                */
    sim = _ctSim;
    vol = _ctFsr;
    if (!SSFFSRAppend(&_ctFsr, _ctData, sizeof(_ctData), NULL))
    { printf("setup failed\n"); return false; }
    rec = _CTLastAt(CT_FSR_LEN);
    if (!_CTRecNoCarry(rec, CT_FSR_LEN)) return false;
#if CTCHECK_CASE == CT_FSR_APPEND
    memset(&_ctFsrMem[rec], 0xff, CT_FSR_SIZE(CT_FSR_LEN));
    _ctSim = sim;
    _ctFsr = vol;
#elif CTCHECK_CASE == CT_FSR_FORGED
    _CTForgeRecord(rec, CT_FSR_LEN, _ctTagAt[n]);
#elif CTCHECK_CASE == CT_FSR_FORGED_MOUNT
    /* A cursor record after it, which Mount opens with the key: its tag forged */
    SSFFSRReaderInit(&_ctFsr, &_ctReader, SSF_FSR_FROM_OLDEST, 0);
    if (!SSFFSRReadRecord(&_ctFsr, &_ctReader, _ctBuf, sizeof(_ctBuf), &_ctLen, NULL) ||
        !SSFFSRService(&_ctFsr, 0, SSFFSRTell(&_ctReader), NULL))
    { printf("setup failed\n"); return false; }
    rec = _CTLastAt(8u);
    if (!_CTRecNoCarry(rec, 8u)) return false;
    _CTForgeRecord(rec, 8u, _ctTagAt[n]);
#elif (CTCHECK_CASE == CT_FSR_FORGED_HEAD) || (CTCHECK_CASE == CT_FSR_FORGED_HEADER)
    /* Fill the first sector, so that the log has two: the header of the newest forged for */
    /* Mount, that of the oldest for a reader                                              */
    first = _ctFsr.newest;
    while (_ctFsr.newest == first)
    {
        if (!SSFFSRAppend(&_ctFsr, _ctFill, sizeof(_ctFill), NULL))
        { printf("setup failed\n"); return false; }
    }
    _CTForgeHeader((CTCHECK_CASE == CT_FSR_FORGED_HEAD) ? _ctFsr.newest : first, _ctTagAt[n]);
#endif
#if (CTCHECK_CASE == CT_FSR_MOUNT) || (CTCHECK_CASE == CT_FSR_FORGED_HEAD) || \
    (CTCHECK_CASE == CT_FSR_FORGED_MOUNT)
    SSFFSRUnmount(&_ctFsr);
    _ctIsMounted = false;
#elif CTCHECK_CASE != CT_FSR_APPEND
    SSFFSRReaderInit(&_ctFsr, &_ctReader, SSF_FSR_FROM_OLDEST, 0);
#endif
    (void)sim;
    (void)vol;
    (void)first;
    (void)n;
    return true;
}
#endif

#if CT_IS_FS || CT_IS_FSR
/* Storage cases: each secret (key and content) gets a fresh volume. */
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
#if CTCHECK_CASE == CT_FS_FORGED_DIR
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
        ok &= SSFFSRMount(&_ctFsr, &_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey), NULL);
#elif CTCHECK_CASE == CT_FSR_APPEND
        ok &= SSFFSRAppend(&_ctFsr, _ctData, sizeof(_ctData), NULL);
#elif CTCHECK_CASE == CT_FSR_READ
        ok &= SSFFSRReadRecord(&_ctFsr, &_ctReader, _ctBuf, sizeof(_ctBuf), &_ctLen, NULL);
#elif CTCHECK_CASE == CT_FSR_FORGED
        /* The forged record must get as far as the SIV check and fail there */
        ok &= !SSFFSRReadRecord(&_ctFsr, &_ctReader, _ctBuf, sizeof(_ctBuf), &_ctLen,
                                &_ctOutcome);
        ok &= (_ctOutcome == SSF_FSR_OUTCOME_AUTH_FAIL);
#elif (CTCHECK_CASE == CT_FSR_FORGED_HEAD) || (CTCHECK_CASE == CT_FSR_FORGED_MOUNT)
        /* Mount leaves the forged sector, or the forged cursor, out */
        isMounted = SSFFSRMount(&_ctFsr, &_ctSim, CT_FSR_SECTORS, _ctKey, sizeof(_ctKey),
                                &_ctOutcome);
        ok &= isMounted;
#elif CTCHECK_CASE == CT_FSR_FORGED_HEADER
        ok &= !SSFFSRReadRecord(&_ctFsr, &_ctReader, _ctBuf, sizeof(_ctBuf), &_ctLen,
                                &_ctOutcome);
        ok &= (_ctOutcome == SSF_FSR_OUTCOME_LOST);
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
