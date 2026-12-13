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
