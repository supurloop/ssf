/* tools/sha3-cost: host timing of ssfsha3, ssfsha2 and ssfmlkem, best of N. Prints one line */
/* per figure: <row> <value> <unit>. Built twice by run.sh, once per permutation form.       */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "ssfsha3.h"
#include "ssfsha2.h"
#include "ssfmlkem.h"

static double Now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return ((double)t.tv_sec * 1e9) + (double)t.tv_nsec;
}

/* Best time in ns of reps runs of body */
#define BEST(reps, body, res) do { \
    double _best = 1e30; \
    for (int _r = 0; _r < (reps); _r++) \
    { \
        double _t0 = Now(); \
        body; \
        double _t = Now() - _t0; \
        if (_t < _best) _best = _t; \
    } \
    (res) = _best; \
} while (0)

#define KEM_CALLS (20)

static uint8_t buf[1 << 20];
static uint8_t out[1 << 20];

int main(void)
{
    static const uint16_t hb[4] = {224, 256, 384, 512};
    static const size_t ekLen[3] = {SSF_MLKEM_512_EK_SIZE, SSF_MLKEM_768_EK_SIZE,
                                    SSF_MLKEM_1024_EK_SIZE};
    static const size_t dkLen[3] = {SSF_MLKEM_512_DK_SIZE, SSF_MLKEM_768_DK_SIZE,
                                    SSF_MLKEM_1024_DK_SIZE};
    static const size_t ctLen[3] = {SSF_MLKEM_512_CT_SIZE, SSF_MLKEM_768_CT_SIZE,
                                    SSF_MLKEM_1024_CT_SIZE};
    static const char *const set[3] = {"512", "768", "1024"};
    static uint8_t seed[SSF_MLKEM_SEED_SIZE], seed2[SSF_MLKEM_SEED_SIZE];
    static uint8_t ek[SSF_MLKEM_1024_EK_SIZE], ek2[SSF_MLKEM_1024_EK_SIZE];
    static uint8_t dk[SSF_MLKEM_1024_DK_SIZE], ct[SSF_MLKEM_1024_CT_SIZE];
    uint8_t key[SSF_MLKEM_SHARED_SIZE];
    uint64_t st[25];
    uint8_t d[64];
    volatile bool ok = true;
    double t;

    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)((i * 131u) + 7u);
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)((i * 7u) + 3u);
    memset(st, 0, sizeof(st));

    BEST(200, { for (int i = 0; i < 5000; i++) SSFSHA3KeccakF1600(st); }, t);
    printf("permutation %.0f ns\n", t / 5000);
    for (int k = 0; k < 4; k++)
    {
        BEST(100, { SSFSHA3(buf, sizeof(buf), d, 64, hb[k]); }, t);
        printf("sha3-%u %.2f ns/byte\n", hb[k], t / sizeof(buf));
    }
    BEST(100, { SSFSHAKE128(buf, sizeof(buf), d, 32); }, t);
    printf("shake128-absorb %.2f ns/byte\n", t / sizeof(buf));
    BEST(100, { SSFSHAKE128(buf, 32, out, sizeof(out)); }, t);
    printf("shake128-squeeze %.2f ns/byte\n", t / sizeof(out));
    BEST(100, { SSFSHAKE256(buf, sizeof(buf), d, 32); }, t);
    printf("shake256-absorb %.2f ns/byte\n", t / sizeof(buf));
    BEST(100, { SSFSHAKE256(buf, 32, out, sizeof(out)); }, t);
    printf("shake256-squeeze %.2f ns/byte\n", t / sizeof(out));
    BEST(100, { SSFSHA256(buf, sizeof(buf), d, 32); }, t);
    printf("sha256 %.2f ns/byte\n", t / sizeof(buf));
    BEST(100, { SSFSHA512(buf, sizeof(buf), d, 64); }, t);
    printf("sha512 %.2f ns/byte\n", t / sizeof(buf));

#define KEM(name, call) do { \
    BEST(400, { for (int q = 0; q < KEM_CALLS; q++) { call; } }, t); \
    printf("mlkem%s-%s %.2f us\n", set[s], (name), t / (KEM_CALLS * 1000.0)); \
} while (0)

    for (int s = 0; s < 3; s++)
    {
        SSFMLKEMParam_t p = (SSFMLKEMParam_t)(SSF_MLKEM_PARAM_512 + s);

        SSFMLKEMExpandKey(p, seed, ek, ekLen[s], dk, dkLen[s]);
        ok = SSFMLKEMEncaps(p, ek, ekLen[s], ct, ctLen[s], key) && ok;
        KEM("keygen", ok = SSFMLKEMKeyGen(p, ek2, ekLen[s], seed2) && ok);
        KEM("expandkey", SSFMLKEMExpandKey(p, seed, ek2, ekLen[s], dk, dkLen[s]));
        KEM("encaps", ok = SSFMLKEMEncaps(p, ek, ekLen[s], ct, ctLen[s], key) && ok);
        KEM("decaps", ok = SSFMLKEMDecaps(p, dk, dkLen[s], ct, ctLen[s], key) && ok);
        KEM("decapsfromseed", ok = SSFMLKEMDecapsFromSeed(p, seed, ct, ctLen[s], key) && ok);
        KEM("checkencapskey", ok = SSFMLKEMCheckEncapsKey(p, ek, ekLen[s]) && ok);
        KEM("checkdecapskey", ok = SSFMLKEMCheckDecapsKey(p, dk, dkLen[s]) && ok);
    }
    return ok ? 0 : 1;
}
