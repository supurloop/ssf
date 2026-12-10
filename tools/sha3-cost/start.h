/* tools/sha3-cost: what a freestanding qemu-arm (Linux user mode) image needs in place of a */
/* C library and ssfport.c. Included by exactly one source file per image.                   */
#ifndef SHA3_COST_START_H_INCLUDE
#define SHA3_COST_START_H_INCLUDE

void *memset(void *d, int c, size_t n)
{
    uint8_t *p = d;

    while (n--) *p++ = (uint8_t)c;
    return d;
}

void *memcpy(void *d, const void *s, size_t n)
{
    uint8_t *p = d;
    const uint8_t *q = s;

    while (n--) *p++ = *q++;
    return d;
}

void *memmove(void *d, const void *s, size_t n)
{
    uint8_t *p = d;
    const uint8_t *q = s;

    if (p < q) { while (n--) *p++ = *q++; }
    else { while (n--) p[n] = q[n]; }
    return d;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *p = a;
    const uint8_t *q = b;

    while (n--)
    {
        if (*p != *q) return *p - *q;
        p++;
        q++;
    }
    return 0;
}

/* Linux exit system call */
static void StartExit(int code)
{
    register int r0 __asm__("r0") = code;
    register int r7 __asm__("r7") = 1;

    __asm__ volatile("svc 0" : : "r"(r0), "r"(r7));
    for (;;) {}
}

/* A failed contract check ends the run with a status run.sh sees as no result */
void SSFPortAssert(const char *file, unsigned int line)
{
    (void)file;
    (void)line;
    __asm__ volatile("udf #0");
    for (;;) {}
}

/* Fixed bytes: the count must not depend on the entropy source */
bool SSFPortGetEntropy(uint8_t *bufOut, uint16_t bufLen)
{
    while (bufLen--) *bufOut++ = (uint8_t)((bufLen * 37u) + 11u);
    return true;
}

#endif /* SHA3_COST_START_H_INCLUDE */
