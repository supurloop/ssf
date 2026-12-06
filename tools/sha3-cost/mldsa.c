/* tools/sha3-cost: bare-metal ARM image for ssfmldsa. It expands a key pair and signs one     */
/* message, then either calls one ssfmldsa function V times (0 or 1) and exits, so that run.sh */
/* can count the instructions of the call as the difference of two runs under qemu-arm, or     */
/* (-DPAINT) fills the stack below it with a pattern, makes the call once and prints how deep  */
/* the pattern was overwritten. Built with -DSET=44|65|87 -DTEST=n -DMSG=n and -DV=n or        */
/* -DPAINT; see run.sh. The message is the four bytes of MSG, which run.sh chooses for the     */
/* number of signing attempts it takes and for where the first attempt is rejected.            */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ssfmldsa.h"
#include "start.h"

#if SET == 44
#define P SSF_MLDSA_PARAM_44
#define PK SSF_MLDSA_44_PK_SIZE
#define SK SSF_MLDSA_44_SK_SIZE
#define SIG SSF_MLDSA_44_SIG_SIZE
#elif SET == 65
#define P SSF_MLDSA_PARAM_65
#define PK SSF_MLDSA_65_PK_SIZE
#define SK SSF_MLDSA_65_SK_SIZE
#define SIG SSF_MLDSA_65_SIG_SIZE
#else
#define P SSF_MLDSA_PARAM_87
#define PK SSF_MLDSA_87_PK_SIZE
#define SK SSF_MLDSA_87_SK_SIZE
#define SIG SSF_MLDSA_87_SIG_SIZE
#endif
#ifndef MSG
#define MSG 0
#endif

#define PAINT_SIZE (40000u)     /* Bytes painted below the driver; more than any peak */
#define PAINT_GAP (64u)         /* Left alone under the driver's own frame */
#define PAINT_BYTE (0xA5u)

static uint8_t seed[SSF_MLDSA_SEED_SIZE];
static uint8_t seed2[SSF_MLDSA_SEED_SIZE];
static uint8_t pk[PK];
static uint8_t pk2[PK];
static uint8_t sk[SK];
static uint8_t sig[SIG];
static uint8_t sig2[SIG];
static const uint8_t msg[4] = { (uint8_t)(MSG), (uint8_t)((MSG) >> 8), (uint8_t)((MSG) >> 16),
                                (uint8_t)((MSG) >> 24) };

/* The call measured */
static __attribute__((noinline)) bool Call(void)
{
#if TEST == 0
    return SSFMLDSAKeyGen(P, pk2, PK, seed2);
#elif TEST == 1
    SSFMLDSAExpandKey(P, seed, pk2, PK, sk, SK);
    return true;
#elif TEST == 2
    return SSFMLDSASignDeterministic(P, sk, SK, msg, sizeof(msg), NULL, 0, sig2, SIG);
#elif TEST == 3
    return SSFMLDSAVerify(P, pk, PK, msg, sizeof(msg), NULL, 0, sig, SIG);
#elif TEST == 4
    return SSFMLDSACheckSecretKey(P, sk, SK);
#else
    return SSFMLDSASignFromSeed(P, seed, msg, sizeof(msg), NULL, 0, sig2, SIG);
#endif
}

#ifdef PAINT
/* Linux write system call to standard output */
static void StartWrite(const char *s, size_t n)
{
    register int r0 __asm__("r0") = 1;
    register const char *r1 __asm__("r1") = s;
    register size_t r2 __asm__("r2") = n;
    register int r7 __asm__("r7") = 4;

    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
}

/* Paints the stack below the caller, makes the call, and returns the bytes of stack the call */
/* used: from its caller's stack pointer down to the deepest byte it changed.                 */
static __attribute__((noinline)) uint32_t Peak(bool *ok)
{
    volatile uint8_t *top = (volatile uint8_t *)__builtin_frame_address(0);
    uint32_t n;

    for (n = PAINT_GAP; n < PAINT_SIZE; n++) top[-(int32_t)n] = PAINT_BYTE;
    *ok = Call();
    for (n = PAINT_SIZE - 1u; n > PAINT_GAP; n--)
    {
        if (top[-(int32_t)n] != PAINT_BYTE) break;
    }
    return n;
}
#endif

void _start(void)
{
    int n;
    bool ok = true;

    for (n = 0; n < (int)sizeof(seed); n++) seed[n] = (uint8_t)((n * 7) + 3);
    SSFMLDSAExpandKey(P, seed, pk, PK, sk, SK);
    ok = SSFMLDSASignDeterministic(P, sk, SK, msg, sizeof(msg), NULL, 0, sig, SIG) && ok;

#ifdef PAINT
    {
        char text[12];
        uint32_t peak = Peak(&ok);
        int i = (int)sizeof(text);

        text[--i] = '\n';
        do { text[--i] = (char)('0' + (peak % 10u)); peak /= 10u; } while (peak != 0u);
        if (ok) StartWrite(&text[i], sizeof(text) - (size_t)i);
    }
#else
    for (n = 0; n < V; n++) ok = Call() && ok;
#endif
    if (!ok) SSFPortAssert(__FILE__, __LINE__);
    StartExit(0);
}
