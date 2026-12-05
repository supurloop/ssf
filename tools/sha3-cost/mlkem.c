/* tools/sha3-cost: bare-metal ARM image that sets up an ML-KEM key pair and ciphertext, then */
/* calls one ssfmlkem function V times (0 or 1) and exits. run.sh counts its instructions     */
/* under qemu-arm for both and takes the difference. Built with -DSET=512|768|1024 -DTEST=n   */
/* -DV=n; see run.sh.                                                                         */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ssfmlkem.h"
#include "start.h"

#if SET == 512
#define P SSF_MLKEM_PARAM_512
#define EK SSF_MLKEM_512_EK_SIZE
#define DK SSF_MLKEM_512_DK_SIZE
#define CT SSF_MLKEM_512_CT_SIZE
#elif SET == 768
#define P SSF_MLKEM_PARAM_768
#define EK SSF_MLKEM_768_EK_SIZE
#define DK SSF_MLKEM_768_DK_SIZE
#define CT SSF_MLKEM_768_CT_SIZE
#else
#define P SSF_MLKEM_PARAM_1024
#define EK SSF_MLKEM_1024_EK_SIZE
#define DK SSF_MLKEM_1024_DK_SIZE
#define CT SSF_MLKEM_1024_CT_SIZE
#endif

static uint8_t seed[SSF_MLKEM_SEED_SIZE];
static uint8_t seed2[SSF_MLKEM_SEED_SIZE];
static uint8_t ek[EK];
static uint8_t ek2[EK];
static uint8_t dk[DK];
static uint8_t ct[CT];
static uint8_t ct2[CT];
static uint8_t key[SSF_MLKEM_SHARED_SIZE];

void _start(void)
{
    int n;
    bool ok = true;

    for (n = 0; n < (int)sizeof(seed); n++) seed[n] = (uint8_t)((n * 7) + 3);
    SSFMLKEMExpandKey(P, seed, ek, EK, dk, DK);
    ok = SSFMLKEMEncaps(P, ek, EK, ct, CT, key) && ok;

    for (n = 0; n < V; n++)
    {
#if TEST == 0
        ok = SSFMLKEMKeyGen(P, ek2, EK, seed2) && ok;
#elif TEST == 1
        SSFMLKEMExpandKey(P, seed, ek2, EK, dk, DK);
#elif TEST == 2
        ok = SSFMLKEMEncaps(P, ek, EK, ct2, CT, key) && ok;
#elif TEST == 3
        ok = SSFMLKEMDecaps(P, dk, DK, ct, CT, key) && ok;
#elif TEST == 4
        ok = SSFMLKEMDecapsFromSeed(P, seed, ct, CT, key) && ok;
#elif TEST == 5
        ok = SSFMLKEMCheckEncapsKey(P, ek, EK) && ok;
#elif TEST == 6
        ok = SSFMLKEMCheckDecapsKey(P, dk, DK) && ok;
#endif
    }
    if (!ok) SSFPortAssert(__FILE__, __LINE__);
    StartExit(0);
}
