/* --------------------------------------------------------------------------------------------- */
/* Shared by fsimage.c and fsrimage.c: the random numbers, a flash that fails, a trap for asserts */
/* and hangs, and the checks of every port call.                                                 */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/time.h>
#include <unistd.h>
static uint64_t rs;
static uint32_t rnd(void)
{
    rs ^= rs << 13;
    rs ^= rs >> 7;
    rs ^= rs << 17;
    return (uint32_t)(rs >> 16);
}
static uint32_t R(uint32_t n)
{
    return n ? rnd() % n : 0;
}
static int P(uint32_t pc)
{
    return R(100) < pc;
}
static void rbytes(void *p, size_t n)
{
    uint8_t *b = p;
    while (n--) *b++ = (uint8_t)rnd();
}
/* flash */
typedef struct
{
    uint8_t *mem;
    uint32_t size, sec, pu;
} Dev;
static Dev dev;
static uint64_t ops, opLimit = 6000000, nHang, nTrap, nIt;
static uint32_t pReadFail, pReadFlip, pProgFail, pEraseFail; /* per 10000 */
static uint32_t busyMax, busyLeft;
static int cutAt = -1, off_; /* power cut: ops left */
static sigjmp_buf jb;
static volatile int inCall;
static uint64_t curSeed;
static const char *curCall = "";
static void die(const char *w)
{
    printf("VIOLATION seed %llu call %s: %s\n", (unsigned long long)curSeed, curCall, w);
    fflush(stdout);
    _exit(3);
}
static struct
{
    const char *f;
    unsigned l;
    unsigned long c;
} site[64];
void SSFPortAssert(const char *f, unsigned int l)
{
    int i;
    for (i = 0; i < 63; i++)
    {
        if (!site[i].f)
        {
            site[i].f = f;
            site[i].l = l;
        }
        if (site[i].l == l && !strcmp(site[i].f, f))
        {
            site[i].c++;
            break;
        }
    }
    nTrap++;
    if (!inCall)
    {
        printf("assert outside call %s:%u seed %llu\n", f, l, (unsigned long long)curSeed);
        _exit(4);
    }
    siglongjmp(jb, 1);
}
static void onAlarm(int s)
{
    (void)s;
    if (inCall)
    {
        nHang++;
        printf("TIMEOUT seed %llu call %s\n", (unsigned long long)curSeed, curCall);
        siglongjmp(jb, 2);
    }
}
static void noWr(void)
{
    if (inCall &&
        (strstr(curCall, "Mount(") || strstr(curCall, "Unmount(") || strstr(curCall, "ReadFile(") ||
         strstr(curCall, "ReadRecord(") || strstr(curCall, "ReaderInit(")))
        die("a program or erase in Mount, Unmount or a read");
}
static void tick(void *ctx, uint32_t off, size_t len)
{
    if (ctx != &dev) die("port ctx is not the one given");
    if (len == 0) die("port call of length 0");
    if ((uint64_t)off + len > dev.size) die("port access past the volume");
    if (++ops > opLimit && inCall)
    {
        nHang++;
        siglongjmp(jb, 3);
    }
}
bool PRead(void *ctx, uint32_t off, uint8_t *buf, size_t len)
{
    tick(ctx, off, len);
    if (off_)
    {
        memset(buf, (int)rnd(), len);
        return false;
    }
    if (pReadFail && R(10000) < pReadFail)
    {
        memset(buf, (int)rnd(), len);
        return false;
    }
    memcpy(buf, dev.mem + off, len);
    if (pReadFlip && R(10000) < pReadFlip) buf[R((uint32_t)len)] ^= (uint8_t)(1u << R(8));
    return true;
}
bool PProg(void *ctx, uint32_t off, const uint8_t *d, size_t len)
{
    size_t i;
    noWr();
    tick(ctx, off, len);
    if ((off % dev.pu) || (len % dev.pu)) die("program not aligned to the unit");
    if (off / dev.sec != (off + len - 1) / dev.sec) die("program crosses a sector");
    if (off_) return false;
    if (cutAt >= 0 && cutAt-- == 0)
    {
        off_ = 1;
        size_t n = R((uint32_t)len + 1);
        for (i = 0; i < n; i++) dev.mem[off + i] &= d[i];
        return false;
    }
    if (pProgFail && R(10000) < pProgFail)
    {
        size_t n = R((uint32_t)len + 1);
        for (i = 0; i < n; i++) dev.mem[off + i] &= d[i];
        return P(30) != 0;
    }
    for (i = 0; i < len; i++) dev.mem[off + i] &= d[i];
    return true;
}
bool PErase(void *ctx, uint32_t off)
{
    noWr();
    tick(ctx, off, 1);
    if (off % dev.sec) die("erase not at a sector");
    if (off_) return false;
    if (cutAt >= 0 && cutAt-- == 0)
    {
        off_ = 1;
        if (P(50)) memset(dev.mem + off, 0xff, R(dev.sec + 1));
        return false;
    }
    if (pEraseFail && R(10000) < pEraseFail) return P(50) != 0;
    memset(dev.mem + off, 0xff, dev.sec);
    busyLeft = busyMax;
    return true;
}
bool PBusy(void *ctx)
{
    if (ctx != &dev) die("busy ctx");
    if (busyLeft)
    {
        busyLeft--;
        return true;
    }
    return false;
}
static int lastJ;
#define CALL(stmt)                                                                                 \
    (curCall = #stmt, ops = 0,                                                                     \
     (lastJ = sigsetjmp(jb, 1)) == 0 ? (inCall = 1, (stmt), inCall = 0, 1) : (inCall = 0, 0))
static void timerSetup(void)
{
    signal(SIGALRM, onAlarm);
}
static void report(void)
{
    int i;
    printf("%llu images, %llu traps, %llu hangs\n", (unsigned long long)nIt,
           (unsigned long long)nTrap, (unsigned long long)nHang);
    for (i = 0; i < 64 && site[i].f; i++)
        printf("  trap %s:%u x%lu\n", site[i].f, site[i].l, site[i].c);
}
