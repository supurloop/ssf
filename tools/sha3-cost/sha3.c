/* tools/sha3-cost: bare-metal ARM image that runs one ssfsha3 / ssfsha2 workload V times (or */
/* over V blocks) and exits. run.sh counts its instructions under qemu-arm for two values of  */
/* V and takes the difference. Built with -DTEST=n -DV=n [-DBITS=n]; see run.sh.              */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ssfsha3.h"
#include "ssfsha2.h"
#include "start.h"

#ifndef BITS
#define BITS 256
#endif
#define RATE (200u - (BITS / 4u)) /* Sponge rate in bytes for a SHA-3 size or SHAKE strength */

static uint8_t buf[16384];
static uint8_t out[16384];
static uint64_t st[25];

void _start(void)
{
    uint8_t d[64];
    int n;

    (void)d;
    (void)n;
#if TEST == 0 /* One permutation */
    for (n = 0; n < V; n++) SSFSHA3KeccakF1600(st);
#elif TEST == 1 /* SHA3-BITS over V blocks */
    SSFSHA3(buf, (size_t)V * RATE, d, 64, BITS);
#elif TEST == 2 /* SHAKE absorbing V blocks */
    SSFSHA3Shake(buf, (size_t)V * RATE, out, 32, BITS);
#elif TEST == 3 /* SHAKE squeezing V blocks */
    SSFSHA3Shake(buf, 32, out, (size_t)V * RATE, BITS);
#elif TEST == 4 /* Short hash call */
    for (n = 0; n < V; n++) SSFSHA3_256(buf, 32, d, 32);
#elif TEST == 5 /* Short XOF call */
    for (n = 0; n < V; n++) SSFSHAKE256(buf, 32, out, 32);
#elif TEST == 6 /* SHA-256 over V blocks */
    SSFSHA256(buf, (uint32_t)V * 64u, d, 32);
#elif TEST == 7 /* SHA-512 over V blocks */
    SSFSHA512(buf, (uint32_t)V * 128u, d, 64);
#endif
    StartExit(0);
}
