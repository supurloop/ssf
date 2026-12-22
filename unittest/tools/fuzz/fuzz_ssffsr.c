/* --------------------------------------------------------------------------------------------- */
/* fuzz_ssffsr.c                                                                                 */
/* libFuzzer harness: the ssffsr record log on hostile and damaged flash images (spec C03, C04,  */
/* T08; plan wip/fs_fuzz_plan.txt).                                                              */
/*                                                                                               */
/* Byte 0 modulo 3 picks the mode; byte 1 picks one of four genuine images, built at start-up    */
/* (encrypted or not, a few records or wrapped many times with service records):                 */
/*   0  Raw (crafted): bytes 1.. repeated over the whole volume.                                  */
/*   1  Patched (crafted): the genuine image, then records of 3 bytes (offset low, offset high,   */
/*      xor) from byte 3 on. If byte 2 bit 0 is set, every sector header with its magic, and     */
/*      every record header on the chain from the first record, then gets its CRC recomputed,   */
/*      and on an unencrypted volume each record's CRC too, so forged fields get past the CRCs.   */
/*   2  Accidental: the genuine image, mounted; up to 8 appends, services, resets and task steps */
/*      from the input, with one power cut or one device failure armed; then, as the input says, */
/*      one kind of damage of spec F03 to F06: one or more decay events (bit flips, unreadable   */
/*      units), or one bad read, or a read outage.                                               */
/* Then every public call runs on the image, with the key and seed and without: Mount, readers   */
/* from oldest, last and each consumer's service cursor, each read to the end or 256 records,    */
/* Service to where a reader got, Append, Task to done or 64 steps, Stat, Reset, Unmount, Mount  */
/* again.                                                                                        */
/*                                                                                               */
/* Findings (abort):                                                                             */
/*   - any ASan or UBSan report (C04);                                                           */
/*   - a read, program or erase that ssffsr asks for outside the volume (C04), checked by        */
/*     wrapping the simulator's port calls;                                                      */
/*   - an SSF assertion outside the checked calls: a harness error;                              */
/*   - in mode 2, any SSF assertion, or a call that runs out the time limit (C03).               */
/* In mode 2, after a cut, a nonzero byte 17 also makes 1 to 8 bits of the cut op marginal: each */
/* read returns them either way at random until rewritten (F07, SSFFSSimSetMarginal()).          */
/* Allowed (decisions D1, D2 of the plan): in modes 0 and 1 an SSF assertion or a time-out ends  */
/* the input; each is counted by place and the counts are printed at exit.                       */
/*                                                                                               */
/* Link with -Wl,--wrap= SSFPortAssert, SSFFSSimRead, SSFFSSimProgram and SSFFSSimEraseStart    */
/* (run.sh does). The program unit, sector size and largest record are the build's              */
/* (SSF_FSR_PROGRAM_UNIT, SSF_FSR_SECTOR_SIZE, SSF_FSR_MAX_RECORD); run.sh FUZZ_DEFS sets them.  */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <setjmp.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>

#include "ssfport.h"
#include "ssfcrc32.h"
#include "ssffsr.h"
#include "ssffssim.h"
#define FSC_WRAP_FSR
#include "../../_storage/fs_contract.h"   /* Every call checked against its doc row (C01) */

/* An outcome outside the call's doc row, or one that disagrees with the result (C01) */
static void FSContractFail(const char *call, bool result, int outcome)
{
    fprintf(stderr, "fuzz_ssffsr: %s returned %s with outcome %d, not in its doc row\n", call,
            result ? "true" : "false", outcome);
    abort();
}

#define FZ_SECTORS (6u)
#define FZ_MEM ((size_t)FZ_SECTORS * SSF_FSR_SECTOR_SIZE)
#define FZ_BASES (4u)
#define FZ_LIMIT_S (2)
#define FZ_SITES (64u)

static uint8_t _mem[FZ_MEM];
static uint8_t _base[FZ_BASES][FZ_MEM];
static bool _baseEnc[FZ_BASES];
static SSFFSSim_t _sim;
static SSFFSRVol_t _vol;
static uint8_t _buf[SSF_FSR_MAX_RECORD];
static uint8_t _data[SSF_FSR_MAX_RECORD];
static const uint8_t _key[SSF_FSR_KEY_SIZE] = { 0x4b, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
static const uint8_t _salt[SSF_FSR_SALT_SIZE] = { 0x53, 0xa1, 7 };
static uint8_t _seed[SSF_FSR_SEED_SIZE] = { 0x5e, 0xed };

static sigjmp_buf _jmp;
static volatile sig_atomic_t _inCall;
static bool _isAccidental;
static struct { const char *file; unsigned line; unsigned long count; } _site[FZ_SITES];
static unsigned long _hangs;
static unsigned long _inputs;
static bool _ctxOK;

/* --------------------------------------------------------------------------------------------- */
/* Counts an allowed stop by place.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _FZCount(const char *file, unsigned line)
{
    unsigned i;

    for (i = 0; i < FZ_SITES; i++)
    {
        if (_site[i].file == NULL) { _site[i].file = file; _site[i].line = line; }
        if ((_site[i].line == line) && (strcmp(_site[i].file, file) == 0))
        { _site[i].count++; return; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Prints the allowed stops at exit.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _FZReport(void)
{
    unsigned i;

    fprintf(stderr, "fuzz_ssffsr: %lu inputs; allowed stops on crafted images: %lu time-outs\n",
            _inputs, _hangs);
    for (i = 0; (i < FZ_SITES) && (_site[i].file != NULL); i++)
    { fprintf(stderr, "  trap %s:%u x%lu\n", _site[i].file, _site[i].line, _site[i].count); }
}

/* --------------------------------------------------------------------------------------------- */
/* Every SSF assertion comes here (-Wl,--wrap=SSFPortAssert).                                     */
/* --------------------------------------------------------------------------------------------- */
void __wrap_SSFPortAssert(const char *file, unsigned int line)
{
    if ((_inCall == 0) || _isAccidental)
    {
        fprintf(stderr, "fuzz_ssffsr: SSF assertion %s:%u (%s)\n", file, line,
                (_inCall == 0) ? "harness" : "accidental damage");
        abort();
    }
    _FZCount(file, line);
    siglongjmp(_jmp, 1);
}

/* --------------------------------------------------------------------------------------------- */
/* The port calls ssffsr makes: each must stay inside the volume (C04).                          */
/* --------------------------------------------------------------------------------------------- */
bool __real_SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len);
bool __real_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool __real_SSFFSSimEraseStart(void *ctx, uint32_t offset);

static void _FZRange(const char *what, uint32_t offset, size_t len)
{
    if ((_ctxOK == false) || (len == 0u) || (offset >= FZ_MEM) || (len > (FZ_MEM - offset)))
    {
        fprintf(stderr, "fuzz_ssffsr: %s of %zu bytes at %lu is outside the volume\n", what, len,
                (unsigned long)offset);
        abort();
    }
}

bool __wrap_SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len)
{
    _ctxOK = (ctx == (void *)&_sim);
    _FZRange("read", offset, len);
    return __real_SSFFSSimRead(ctx, offset, dataOut, len);
}

/* The range of the last program or erase made with the power on: after a cut, the cut op's */
static uint32_t _lastOff;
static uint32_t _lastLen;

bool __wrap_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    _ctxOK = (ctx == (void *)&_sim);
    _FZRange("program", offset, len);
    if (_sim.isPoweredOff == false) { _lastOff = offset; _lastLen = (uint32_t)len; }
    return __real_SSFFSSimProgram(ctx, offset, data, len);
}

bool __wrap_SSFFSSimEraseStart(void *ctx, uint32_t offset)
{
    _ctxOK = (ctx == (void *)&_sim) && ((offset % SSF_FSR_SECTOR_SIZE) == 0u);
    _FZRange("erase", offset, SSF_FSR_SECTOR_SIZE);
    if (_sim.isPoweredOff == false) { _lastOff = offset; _lastLen = SSF_FSR_SECTOR_SIZE; }
    return __real_SSFFSSimEraseStart(ctx, offset);
}

/* --------------------------------------------------------------------------------------------- */
/* The time limit: CPU time, so a call that loops is stopped.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _FZAlarm(int sig)
{
    (void)sig;
    if (_inCall == 0) return;
    if (_isAccidental)
    {
        fprintf(stderr, "fuzz_ssffsr: a call ran past %d s on an accidentally damaged image\n",
                FZ_LIMIT_S);
        abort();
    }
    _hangs++;
    siglongjmp(_jmp, 2);
}

/* CPU time of the fuzzing thread, signalled to that thread: libFuzzer has others */
static timer_t _timer;

static void _FZTimer(int seconds)
{
    struct itimerspec t;

    memset(&t, 0, sizeof(t));
    t.it_value.tv_sec = seconds;
    timer_settime(_timer, 0, &t, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* A fresh simulator over _mem, which it erases.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _FZSim(void)
{
    memset(&_sim, 0, sizeof(_sim));
    SSFFSSimInit(&_sim, _mem, FZ_MEM, FZ_SECTORS, SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, NULL);
}

static void _FZFill(size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0; i < len; i++) _data[i] = (uint8_t)((i * 31u) + seed);
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts with the key and a fresh seed if enc, else without.                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _FZMount(bool enc, SSFFSROutcome_t *o)
{
    _seed[2]++;
    memset(&_vol, 0, sizeof(_vol));
    return SSFFSRMount(&_vol, &_sim, FZ_SECTORS, enc ? _key : NULL, enc ? SSF_FSR_KEY_SIZE : 0,
                       enc ? _seed : NULL, o);
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the genuine images: b bit 0 encrypted, bit 1 wrapped many times.                       */
/* --------------------------------------------------------------------------------------------- */
static void _FZBuild(unsigned b)
{
    bool enc = ((b & 1u) != 0);
    SSFFSRReader_t r;
    SSFFSROutcome_t o;
    unsigned i;
    unsigned n;
    size_t len;
    bool more;

    _FZSim();
    if ((SSFFSRFormat(&_sim, FZ_SECTORS, enc ? _key : NULL, enc ? SSF_FSR_KEY_SIZE : 0,
                      enc ? _salt : NULL, &o) == false) || (_FZMount(enc, &o) == false))
    { fprintf(stderr, "fuzz_ssffsr: cannot build image %u (%d)\n", b, (int)o); abort(); }
    n = (b & 2u) ? ((FZ_MEM * 3u) / 64u) : 12u;
    SSFFSRReaderInit(&_vol, &r, SSF_FSR_FROM_SERVICE, 0);
    for (i = 0; i < n; i++)
    {
        len = 1u + ((i * 37u) % SSF_FSR_MAX_RECORD);
        if ((i % 11u) == 3u) len = SSF_FSR_MAX_RECORD;
        _FZFill(len, (uint8_t)i);
        (void)SSFFSRAppend(&_vol, _data, len, &o);
        if ((i % 9u) == 8u)
        {
            (void)SSFFSRReadRecord(&_vol, &r, _buf, sizeof(_buf), &len, &o);
            (void)SSFFSRService(&_vol, 0, SSFFSRTell(&r), &o);
        }
        while (SSFFSRTask(&_vol, &more, &o) && more) { }
    }
    SSFFSRUnmount(&_vol);
    SSFFSSimDeInit(&_sim);
    memcpy(_base[b], _mem, FZ_MEM);
    _baseEnc[b] = enc;
}

/* --------------------------------------------------------------------------------------------- */
/* Redoes the CRCs of each sector header and of the record chain after it (mode 1).              */
/* --------------------------------------------------------------------------------------------- */
static void _FZFixCRCs(void)
{
    uint32_t s;

    for (s = 0; s < FZ_SECTORS; s++)
    {
        uint8_t *sec = &_mem[(size_t)s * SSF_FSR_SECTOR_SIZE];
        uint32_t at = SSF_FSR_RECORD_AREA;
        uint32_t crc;
        size_t check;

        if ((sec[0] != 0x53u) || (sec[1] != 0x46u) || (sec[2] != 0x53u) || (sec[3] != 0x52u))
        { continue; }
        crc = SSFCRC32(sec, SSF_FSR_HEADER_CRC_AT, SSF_CRC32_INITIAL);
        crc = SSFCRC32(&sec[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE, crc);
        SSF_PUTU32LE(&sec[SSF_FSR_HEADER_CRC_AT], crc);
        check = (sec[5] & SSF_FSR_HEADER_FLAG_ENCRYPTED) ? SSF_FSR_ENC_CHECK_SIZE :
                                                           SSF_FSR_REC_CRC_SIZE;
        while ((at + SSF_FSR_REC_HDR_SIZE) <= SSF_FSR_SECTOR_SIZE)
        {
            uint8_t *rec = &sec[at];
            uint32_t len = (uint32_t)rec[0] | ((uint32_t)rec[1] << 8);
            uint32_t size = SSF_FSR_RECORD_SIZE(len, check);

            if ((rec[0] == 0xffu) && (rec[1] == 0xffu) && (rec[2] == 0xffu)) break;
            SSF_PUTU32LE(&rec[4], SSFCRC32(rec, 4u, SSF_CRC32_INITIAL));
            if ((len == 0u) || (size > (SSF_FSR_SECTOR_SIZE - at))) break;
            if (check == SSF_FSR_REC_CRC_SIZE)
            {
                SSF_PUTU32LE(&rec[SSF_FSR_REC_HDR_SIZE + len],
                             SSFCRC32(rec, SSF_FSR_REC_HDR_SIZE + len, SSF_CRC32_INITIAL));
            }
            at += size;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads with r to the end or 256 records.                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _FZRead(SSFFSRReader_t *r)
{
    SSFFSROutcome_t o;
    size_t len;
    unsigned i;

    for (i = 0; i < 256u; i++)
    {
        if (SSFFSRReadRecord(&_vol, r, _buf, sizeof(_buf), &len, &o) == false)
        { if ((o == SSF_FSR_OUTCOME_END) || (o == SSF_FSR_OUTCOME_DEVICE)) break; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs every public call once on a mounted volume.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _FZUse(void)
{
    SSFFSRReader_t r;
    SSFFSROutcome_t o;
    SSFFSRStat_t st;
    size_t len;
    unsigned c;
    unsigned i;
    bool more = true;

    SSFFSRReaderInit(&_vol, &r, SSF_FSR_FROM_LAST, 0);
    _FZRead(&r);
    for (c = 0; c < SSF_FSR_MAX_CONSUMERS; c++)
    {
        SSFFSRReaderInit(&_vol, &r, SSF_FSR_FROM_SERVICE, (uint8_t)c);
        (void)SSFFSRServiceTell(&_vol, (uint8_t)c);
        (void)SSFFSRReadRecord(&_vol, &r, _buf, sizeof(_buf), &len, &o);
        (void)SSFFSRReadRecord(&_vol, &r, _buf, sizeof(_buf), &len, &o);
        (void)SSFFSRService(&_vol, (uint8_t)c, SSFFSRTell(&r), &o);
    }
    SSFFSRReaderInit(&_vol, &r, SSF_FSR_FROM_OLDEST, 0);
    _FZRead(&r);
    SSFFSRStat(&_vol, &st);
    for (i = 0; i < 3u; i++)
    {
        _FZFill(SSF_FSR_MAX_RECORD - i, (uint8_t)i);
        (void)SSFFSRAppend(&_vol, _data, SSF_FSR_MAX_RECORD - i, &o);
    }
    for (i = 0; (i < 64u) && more; i++)
    { if (SSFFSRTask(&_vol, &more, &o) == false) break; }
    SSFFSRStat(&_vol, &st);
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts, uses, unmounts and mounts again, with the key and without; then Reset once.           */
/* --------------------------------------------------------------------------------------------- */
static void _FZExercise(void)
{
    SSFFSROutcome_t o;
    unsigned k;

    for (k = 0; k < 2u; k++)
    {
        SSFFSSimPowerOn(&_sim);
        if (_FZMount(k == 0, &o) == false) continue;
        _FZUse();
        SSFFSRUnmount(&_vol);
        if (_FZMount(k == 0, &o))
        {
            if (k == 0) (void)SSFFSRReset(&_vol, &o);
            SSFFSRUnmount(&_vol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Mode 2: a short history with a cut or failure armed, then one kind of damage.                 */
/* --------------------------------------------------------------------------------------------- */
static void _FZAccidental(const uint8_t *in, size_t n, unsigned b)
{
    uint8_t g[SSF_PRNG_ENTROPY_SIZE + 24u] = { 0 };
    SSFFSRReader_t r;
    SSFFSROutcome_t o;
    unsigned ops;
    unsigned i;
    unsigned damage;
    size_t len;
    bool more;

    memcpy(g, in, (n < sizeof(g)) ? n : sizeof(g));
    _inCall = 0;
    SSFFSSimSetSeed(&_sim, g, SSF_PRNG_ENTROPY_SIZE);
    /* g[0]: ops count, g[1..8]: ops, g[9]: cut or failure, g[10]: its index, g[11]: damage kind */
    if ((g[9] & 0x0fu) < (uint8_t)SSF_FS_SIM_CUT_MAX)
    { SSFFSSimCutAt(&_sim, g[10], (SSFFSSimCut_t)(g[9] & 0x0fu)); }
    else if ((g[9] & 0x0fu) < (uint8_t)(SSF_FS_SIM_CUT_MAX + SSF_FS_SIM_FAIL_MAX))
    {
        SSFFSSimFailKindAt(&_sim, g[10],
                           (SSFFSSimFail_t)((g[9] & 0x0fu) - (uint8_t)SSF_FS_SIM_CUT_MAX));
    }
    _inCall = 1;
    if (_FZMount(_baseEnc[b], &o))
    {
        SSFFSRReaderInit(&_vol, &r, SSF_FSR_FROM_SERVICE, 0);
        ops = g[0] % 9u;
        for (i = 0; i < ops; i++)
        {
            uint8_t op = g[1u + i];

            len = 1u + (((size_t)(op >> 2) * 67u) % SSF_FSR_MAX_RECORD);
            _FZFill(len, op);
            if ((op & 3u) <= 1u) (void)SSFFSRAppend(&_vol, _data, len, &o);
            else if ((op & 3u) == 2u)
            {
                (void)SSFFSRReadRecord(&_vol, &r, _buf, sizeof(_buf), &len, &o);
                (void)SSFFSRService(&_vol, 0, SSFFSRTell(&r), &o);
            }
            else if (op == 0xffu) (void)SSFFSRReset(&_vol, &o);
            else (void)SSFFSRTask(&_vol, &more, &o);
        }
        SSFFSRUnmount(&_vol);
    }
    _inCall = 0;
    /* F07: after a cut, if g[17] is not 0, 1 to 8 bits of the cut op read either way at random */
    if (_sim.isPoweredOff && (g[17] != 0) && (_lastLen > 0u))
    {
        for (i = 0; i < (1u + (g[17] % 8u)); i++)
        {
            uint32_t off = (((uint32_t)g[18u + (i % 4u)] << 8) | g[22u + (i % 4u)]) ^ (i * 7919u);

            (void)SSFFSSimSetMarginal(&_sim, _lastOff + (off % _lastLen),
                                      (uint8_t)(((g[17] >> 3) + i) & 7u));
        }
    }
    SSFFSSimPowerOn(&_sim);
    /* One kind of damage, F03 is the failure above */
    damage = g[11] % 5u;
    if (damage == 1u)
    {
        /* F04: one decay event */
        uint32_t off = ((uint32_t)g[12] | ((uint32_t)g[13] << 8) | ((uint32_t)g[14] << 16)) %
                       FZ_MEM;

        if (g[15] & 0x80u) (void)SSFFSSimSetUnreadable(&_sim, off);
        else SSFFSSimFlipBit(&_sim, off, (uint8_t)(g[15] & 7u));
    }
    else if (damage == 2u)
    {
        /* F05: several decay events */
        for (i = 0; i < (2u + (g[15] % 5u)); i++)
        {
            uint32_t off = (((uint32_t)g[12 + (i % 4u)] << 8) ^ ((uint32_t)i * 7919u) ^ g[16]) %
                           FZ_MEM;

            SSFFSSimFlipBit(&_sim, off, (uint8_t)((g[13] + i) & 7u));
        }
    }
    else if (damage == 3u)
    {
        /* F06: one bad read */
        uint32_t off = ((uint32_t)g[12] | ((uint32_t)g[13] << 8) | ((uint32_t)g[14] << 16)) %
                       FZ_MEM;

        (void)SSFFSSimReadFaultAdd(&_sim, off, g[15] % 4u,
                                   (g[16] & 1u) ? SSF_FS_SIM_READ_FAULT_FLIP :
                                                  SSF_FS_SIM_READ_FAULT_FAIL, (g[16] >> 1) & 7u);
    }
    else if (damage == 4u)
    {
        /* F06: the flash stops answering for a while */
        SSFFSSimReadOutageAt(&_sim, (uint32_t)g[12] * 4u, 1u + (g[13] % 64u));
    }
    _inCall = 1;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    struct sigaction sa;
    unsigned b;

    (void)argc;
    (void)argv;
    for (b = 0; b < FZ_BASES; b++) _FZBuild(b);
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = _FZAlarm;
    sigaction(SIGVTALRM, &sa, NULL);
    {
        struct sigevent ev;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_THREAD_ID;
        ev.sigev_signo = SIGVTALRM;
        ev._sigev_un._tid = (pid_t)syscall(SYS_gettid);
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &_timer) != 0) abort();
    }
    atexit(_FZReport);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned mode;
    unsigned b;
    size_t i;

    if (size < 2u) return 0;
    _inputs++;
    mode = data[0] % 3u;
    b = data[1] % FZ_BASES;
    _isAccidental = (mode == 2u);
    _FZSim();   /* Erases _mem: the image goes in after */
    if (mode == 0u)
    {
        for (i = 0; i < FZ_MEM; i++) _mem[i] = data[1u + (i % (size - 1u))];
    }
    else
    {
        memcpy(_mem, _base[b], FZ_MEM);
        if (mode == 1u)
        {
            for (i = 3; (i + 3u) <= size; i += 3u)
            {
                uint32_t off = ((uint32_t)data[i] | ((uint32_t)data[i + 1u] << 8)) *
                               (uint32_t)(((FZ_MEM >> 16) != 0u) ? (FZ_MEM >> 16) : 1u);

                _mem[(off + data[i + 2u]) % FZ_MEM] ^= data[i + 2u] | 1u;
            }
            if ((size > 2u) && (data[2] & 1u)) _FZFixCRCs();
        }
    }
    if (sigsetjmp(_jmp, 1) == 0)
    {
        _inCall = 1;
        _FZTimer(FZ_LIMIT_S);
        if (mode == 2u) _FZAccidental(&data[2], size - 2u, b);
        _FZExercise();
    }
    _FZTimer(0);
    _inCall = 0;
    _isAccidental = false;
    return 0;
}
