/* tools/sha3-cost: host program for ssfmldsa, built by run.sh in two forms.                   */
/*   -DFIND  (the module's unit-test seams on, for the attempt counters): prints, per set, the */
/*           messages the ARM driver signs (mldsa.c: the four bytes of a counter, the driver's */
/*           key): the first that takes one attempt, the first that takes two with the first   */
/*           rejected for ||z||, and the first with the first rejected for ||r0||; then how    */
/*           the attempts of 100 keys signing the empty message came out.                      */
/*   otherwise: time of each function, best of N, in microseconds; the signature timed is the  */
/*           mean over the same 100 keys.                                                      */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "ssfmldsa.h"

#define KEYS (100)

static const SSFMLDSAParam_t param[3] = {SSF_MLDSA_PARAM_44, SSF_MLDSA_PARAM_65,
                                         SSF_MLDSA_PARAM_87};
static const size_t pkLen[3] = {SSF_MLDSA_44_PK_SIZE, SSF_MLDSA_65_PK_SIZE,
                                SSF_MLDSA_87_PK_SIZE};
static const size_t skLen[3] = {SSF_MLDSA_44_SK_SIZE, SSF_MLDSA_65_SK_SIZE,
                                SSF_MLDSA_87_SK_SIZE};
static const size_t sigLen[3] = {SSF_MLDSA_44_SIG_SIZE, SSF_MLDSA_65_SIG_SIZE,
                                 SSF_MLDSA_87_SIG_SIZE};
static const char *const set[3] = {"44", "65", "87"};
static uint8_t seed[SSF_MLDSA_SEED_SIZE], seed2[SSF_MLDSA_SEED_SIZE];
static uint8_t pk[SSF_MLDSA_87_PK_SIZE], pk2[SSF_MLDSA_87_PK_SIZE];
static uint8_t sk[SSF_MLDSA_87_SK_SIZE], sig[SSF_MLDSA_87_SIG_SIZE];
static uint8_t keys[KEYS][SSF_MLDSA_87_SK_SIZE];

/* Key k of the 100: the seed is k in its first byte and the driver's bytes after */
static void KeySeed(uint8_t *s, int k)
{
    for (size_t i = 0; i < SSF_MLDSA_SEED_SIZE; i++) s[i] = (uint8_t)((i * 7u) + 3u);
    s[0] = (uint8_t)k;
}

#ifdef FIND
int main(void)
{
    for (int s = 0; s < 3; s++)
    {
        uint32_t found[3] = {0, 0, 0};
        bool have[3] = {false, false, false};
        uint32_t hist[9] = {0};
        uint32_t total = 0;
        uint32_t most = 0;

        for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)((i * 7u) + 3u);
        SSFMLDSAExpandKey(param[s], seed, NULL, 0, sk, skLen[s]);
        for (uint32_t c = 0; !(have[0] && have[1] && have[2]); c++)
        {
            const uint8_t msg[4] = {(uint8_t)c, (uint8_t)(c >> 8), (uint8_t)(c >> 16),
                                    (uint8_t)(c >> 24)};
            int kind = -1;

            memset(_ssfmldsaUTRejects, 0, sizeof(_ssfmldsaUTRejects));
            if (!SSFMLDSASignDeterministic(param[s], sk, skLen[s], msg, sizeof(msg), NULL, 0,
                                           sig, sigLen[s])) return 1;
            if (_ssfmldsaUTAttempts == 1u) kind = 0;
            else if ((_ssfmldsaUTAttempts == 2u) && (_ssfmldsaUTRejects[0] == 1u)) kind = 1;
            else if ((_ssfmldsaUTAttempts == 2u) && (_ssfmldsaUTRejects[1] == 1u)) kind = 2;
            if ((kind >= 0) && !have[kind])
            {
                have[kind] = true;
                found[kind] = c;
            }
        }
        printf("mldsa%s msg-one-attempt %u\n", set[s], found[0]);
        printf("mldsa%s msg-z-rejected %u\n", set[s], found[1]);
        printf("mldsa%s msg-r0-rejected %u\n", set[s], found[2]);

        memset(_ssfmldsaUTRejects, 0, sizeof(_ssfmldsaUTRejects));
        for (int k = 0; k < KEYS; k++)
        {
            KeySeed(seed, k);
            SSFMLDSAExpandKey(param[s], seed, NULL, 0, sk, skLen[s]);
            if (!SSFMLDSASignDeterministic(param[s], sk, skLen[s], NULL, 0, NULL, 0, sig,
                                           sigLen[s])) return 1;
            total += _ssfmldsaUTAttempts;
            if (_ssfmldsaUTAttempts > most) most = _ssfmldsaUTAttempts;
            hist[(_ssfmldsaUTAttempts > 8u) ? 8u : (_ssfmldsaUTAttempts - 1u)]++;
        }
        printf("mldsa%s keys %d\n", set[s], KEYS);
        printf("mldsa%s attempts %u\n", set[s], total);
        printf("mldsa%s most-attempts %u\n", set[s], most);
        printf("mldsa%s rejected-z %u\n", set[s], _ssfmldsaUTRejects[0]);
        printf("mldsa%s rejected-r0 %u\n", set[s], _ssfmldsaUTRejects[1]);
        printf("mldsa%s rejected-ct0 %u\n", set[s], _ssfmldsaUTRejects[2]);
        printf("mldsa%s rejected-hints %u\n", set[s], _ssfmldsaUTRejects[3]);
        printf("mldsa%s signatures-by-attempts(1..8,more)", set[s]);
        for (int i = 0; i < 9; i++) printf(" %u", hist[i]);
        printf("\n");
    }
    return 0;
}
#else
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

#define CALLS (10)
#define DSA(name, call) do { \
    BEST(100, { for (int q = 0; q < CALLS; q++) { call; } }, t); \
    printf("mldsa%s-%s %.1f us\n", set[s], (name), t / (CALLS * 1000.0)); \
} while (0)

int main(void)
{
    volatile bool ok = true;
    double t;

    for (int s = 0; s < 3; s++)
    {
        const SSFMLDSAParam_t p = param[s];

        for (int k = 0; k < KEYS; k++)
        {
            KeySeed(seed, k);
            SSFMLDSAExpandKey(p, seed, pk, pkLen[s], keys[k], skLen[s]);
        }
        KeySeed(seed, 0);
        SSFMLDSAExpandKey(p, seed, pk, pkLen[s], sk, skLen[s]);
        ok = SSFMLDSASignDeterministic(p, sk, skLen[s], NULL, 0, NULL, 0, sig, sigLen[s]) && ok;

        DSA("keygen", ok = SSFMLDSAKeyGen(p, pk2, pkLen[s], seed2) && ok);
        DSA("expandkey", SSFMLDSAExpandKey(p, seed, pk2, pkLen[s], keys[0], skLen[s]));
        BEST(20, { for (int k = 0; k < KEYS; k++) { ok = SSFMLDSASignDeterministic(p, keys[k],
                   skLen[s], NULL, 0, NULL, 0, sig, sigLen[s]) && ok; } }, t);
        printf("mldsa%s-sign-mean-of-%d-keys %.1f us\n", set[s], KEYS, t / (KEYS * 1000.0));
        ok = SSFMLDSASignDeterministic(p, sk, skLen[s], NULL, 0, NULL, 0, sig, sigLen[s]) && ok;
        DSA("verify", ok = SSFMLDSAVerify(p, pk, pkLen[s], NULL, 0, NULL, 0, sig, sigLen[s]) &&
                           ok);
        DSA("checksecretkey", ok = SSFMLDSACheckSecretKey(p, sk, skLen[s]) && ok);
    }
    return ok ? 0 : 1;
}
#endif
