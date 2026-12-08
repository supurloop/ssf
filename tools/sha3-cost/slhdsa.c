/* tools/sha3-cost: bare-metal ARM image for ssfslhdsa. It verifies one ACVP sigGen signature  */
/* of set SET (0..11, the order of SSFSLHDSAParam_t; slhdsa_vec.h, written by x86_slhdsa.c    */
/* -DEXTRACT), either V times (0 or 1) so that run.sh can count the instructions of one        */
/* verification as the difference of two runs under qemu-arm, or (-DPAINT) once, with the     */
/* stack below it painted, printing how deep the pattern was overwritten. TEST selects the     */
/* call: 0 SSFSLHDSAVerify, 1 VerifyBegin, 2 VerifyUpdate (the message), 3 VerifyEnd, 4        */
/* CheckPublicKey; the stream calls before the one measured are made first, unmeasured.       */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ssfslhdsa.h"
#include "start.h"
#include "slhdsa_vec.h"

#define PAINT_SIZE (40000u)     /* Bytes painted below the driver; more than any peak */
#define PAINT_GAP (64u)         /* Left alone under the driver's own frame */
#define PAINT_BYTE (0xA5u)

static SSFSLHDSAContext_t context;

/* The call measured */
static __attribute__((noinline)) bool Call(void)
{
#if TEST == 0
    return SSFSLHDSAVerify((SSFSLHDSAParam_t)P, pk, sizeof(pk), msg, MSG_LEN, ctx, CTX_LEN, sig,
                           sizeof(sig));
#elif TEST == 1
    return SSFSLHDSAVerifyBegin(&context, (SSFSLHDSAParam_t)P, pk, sizeof(pk), ctx, CTX_LEN,
                                sig, sizeof(sig));
#elif TEST == 2
    SSFSLHDSAVerifyUpdate(&context, msg, MSG_LEN);
    return true;
#elif TEST == 3
    return SSFSLHDSAVerifyEnd(&context, pk, sizeof(pk), sig, sizeof(sig));
#else
    return SSFSLHDSACheckPublicKey((SSFSLHDSAParam_t)P, pk, sizeof(pk));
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
    bool ok = true;

#if (TEST == 2) || (TEST == 3)
    ok = SSFSLHDSAVerifyBegin(&context, (SSFSLHDSAParam_t)P, pk, sizeof(pk), ctx, CTX_LEN, sig,
                              sizeof(sig));
#endif
#if TEST == 3
    SSFSLHDSAVerifyUpdate(&context, msg, MSG_LEN);
#endif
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
    for (int n = 0; n < V; n++) ok = Call() && ok;
#endif
    if (!ok) SSFPortAssert(__FILE__, __LINE__);
    StartExit(0);
}
