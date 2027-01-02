/* --------------------------------------------------------------------------------------------- */
/* fsfuzz: random histories of ssffs calls, each result checked against a model of what the      */
/* volume may hold (wip/ssffs_standard.txt, LT11). Built and run by tools/fsfuzz/run.sh, which   */
/* lists the modes. The module is unmodified. The flash is a model of this file's own, not       */
/* ssffssim: a fault of the simulator cannot hide one of the module.                             */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ssfport.h"
#include "ssfcrc32.h"
#include "ssffs.h"
#define FSC_WRAP_FS
#include "../../unittest/_storage/fs_contract.h"   /* Every call checked against its doc row */

#define FF_MAX_SECTORS (8u)
#define FF_MEM (FF_MAX_SECTORS * SSF_FS_SECTOR_SIZE)
#define FF_UNITS (FF_MEM / SSF_FS_PROGRAM_UNIT)
#define FF_NAMES (SSF_FS_MAX_FILES + 2u)
#define FF_CANDS (4u)                  /* Most states the volume may be in */
#define FF_OPS_MAX (4000000ul)         /* Port calls in one call before it counts as a hang */

typedef enum
{
    FF_NONE,
    FF_CUT,                            /* A cut in one call in three */
    FF_CUTS,                           /* Cuts as they come, in the Mount after one too */
    FF_FAIL,                           /* A failed program or erase in a call */
    FF_BAD,                            /* A sector or unit bad for good from some step on */
    FF_DECAY,                          /* One decay event at a time */
    FF_READ,                           /* One bad read, or one outage, in a call */
    FF_ANY,                            /* All of these at any time, and weak bits: safety only */
    FF_CRAFT,                          /* Headers, directories and records forged: safety only */
    FF_MODES
} FFMode_t;
static const char *_ffModeName[FF_MODES] =
{ "none", "cut", "cuts", "fail", "bad", "decay", "read", "any", "craft" };

/* A state: the version of each name, 0 if there is no file. Name and version give the content */
typedef struct
{
    uint32_t ver[FF_NAMES];
} FFState_t;

/* The flash */
static uint8_t _ffMem[FF_MEM];
static uint8_t _ffWeak[FF_MEM];        /* Bits that read either way */
static bool _ffIsUsed[FF_UNITS];       /* Programmed since the last erase */
static bool _ffIsUnreadable[FF_UNITS];
static bool _ffIsBadUnit[FF_UNITS];
static bool _ffIsBadSector[FF_MAX_SECTORS];
static uint32_t _ffPrograms[FF_MAX_SECTORS];   /* Of each sector since its erase */
static uint16_t _ffSectors;
static bool _ffIsOff;
static bool _ffIsReadOnly;             /* In a call that must write nothing */
static long _ffFaultAt;                /* Programs and erases until the armed fault, < 0: none */
static bool _ffIsFaultCut;
static long _ffReadAt;                 /* Reads until the armed bad read, < 0: none */
static long _ffReadCount;              /* Reads the outage takes, 0: one flipped bit */
static bool _ffIsHit;                  /* The armed fault came */
static unsigned long _ffOps;           /* Programs and erases in this call */
static unsigned long _ffPortOps;

/* The history */
static SSFFSVol_t _ffVol;
static bool _ffIsMounted;
static const uint8_t *_ffKey;
static size_t _ffKeyLen;
static uint8_t _ffKeyBytes[SSF_FS_KEY_SIZE];
static FFMode_t _ffMode;
static FFState_t _ffCand[FF_CANDS];
static unsigned int _ffCands;
static FFState_t _ffNow;               /* The state the mounted volume has */
static uint32_t _ffNextVer;
static uint32_t _ffLen[1u << 16];      /* Length of each version */
static uint8_t _ffName[1u << 16];      /* Its name */
static bool _ffIsSettled;              /* No decay event is being taken */
static bool _ffIsPending;              /* A decay event may still show at the next Mount */
static bool _ffIsDead;                 /* A sector or unit is bad for good: DEVICE may stay */
static bool _ffIsOver;                 /* No volume can be made any more: the history ends */
static bool _ffMayBeNone;              /* A Format did not end: there may be no volume */
static int _ffDecaySector;             /* Where the last decay event was, until it is erased */
static uint32_t _ffMaxFile;            /* The largest file */
static uint8_t _ffData[FF_MEM];
static uint8_t _ffRead[FF_MEM];
static uint64_t _ffRandom;
static unsigned long _ffSeed;
static unsigned int _ffStep;
static bool _ffIsVerbose;
static const char *_ffCall = "";

/* --------------------------------------------------------------------------------------------- */
/* Helpers                                                                                       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _FFRnd(uint32_t n)
{
    _ffRandom ^= _ffRandom << 13;
    _ffRandom ^= _ffRandom >> 7;
    _ffRandom ^= _ffRandom << 17;
    return (n == 0) ? 0 : ((uint32_t)(_ffRandom >> 20) % n);
}

static void _FFFail(const char *what)
{
    printf("FAIL seed %lu step %u mode %s, %u sectors, keyed %d, in %s: %s\n", _ffSeed, _ffStep,
           _ffModeName[_ffMode], (unsigned int)_ffSectors, (int)(_ffKey != NULL), _ffCall, what);
    fflush(stdout);
    _exit(1);
}

static void FSContractFail(const char *call, bool result, int outcome)
{
    printf("CONTRACT %s returned %d with outcome %d\n", call, (int)result, outcome);
    _FFFail("not in its doc row");
}

void SSFPortAssert(const char *file, unsigned int line)
{
    printf("Assertion %s:%u\n", file, line);
    _FFFail("assertion");
    for (;;) { }
}

/* --------------------------------------------------------------------------------------------- */
/* The flash. Each call checks the rules of LA12, then does as armed.                            */
/* --------------------------------------------------------------------------------------------- */
static void _FFCheckRange(void *ctx, uint32_t off, size_t len, bool isWrite)
{
    uint32_t size = (uint32_t)_ffSectors * SSF_FS_SECTOR_SIZE;

    if (ctx != (void *)_ffMem) _FFFail("port ctx is not the one given");
    if ((len == 0) || (off >= size) || (len > (size - off))) _FFFail("port call out of the region");
    if (isWrite && _ffIsReadOnly) _FFFail("a program or erase in a call that only reads");
    if (++_ffPortOps > FF_OPS_MAX) _FFFail("hang");
}

/* True if the armed fault hits this program or erase */
static bool _FFIsFault(void)
{
    _ffOps++;
    if (_ffFaultAt < 0) return false;
    if (_ffFaultAt-- > 0) return false;
    _ffIsHit = true;
    return true;
}

bool PRead(void *ctx, uint32_t off, uint8_t *buf, size_t len)
{
    size_t i;

    _FFCheckRange(ctx, off, len, false);
    memset(buf, 0x6b, len);
    if (_ffIsOff) return false;
    if (_ffReadAt >= 0)
    {
        if (_ffReadAt > 0) _ffReadAt--;
        else if (_ffReadCount > 0)
        {
            _ffIsHit = true;
            if (--_ffReadCount == 0) _ffReadAt = -1;
            return false;
        }
    }
    for (i = off / SSF_FS_PROGRAM_UNIT; i <= ((off + len - 1u) / SSF_FS_PROGRAM_UNIT); i++)
    { if (_ffIsUnreadable[i]) return false; }
    for (i = 0; i < len; i++)
    {
        buf[i] = _ffMem[off + i];
        if (_ffWeak[off + i] != 0) buf[i] ^= (uint8_t)(_ffWeak[off + i] & _FFRnd(256));
    }
    /* One wrong read: counted down to 0 above, in the read before */
    if ((_ffReadAt == 0) && (_ffReadCount == 0))
    {
        _ffIsHit = true;
        buf[_FFRnd((uint32_t)len)] ^= (uint8_t)(1u << _FFRnd(8));
        _ffReadAt = -1;
    }
    return true;
}

/* Changes part of the bits that byte at would change to reach want; which part: by shape */
static void _FFPart(uint32_t at, uint8_t want, uint32_t shape)
{
    uint8_t diff = (uint8_t)(_ffMem[at] ^ want);
    uint8_t lands = (uint8_t)_FFRnd(256);

    if (shape == 1u) lands &= (uint8_t)(_FFRnd(256) & _FFRnd(256) & _FFRnd(256));
    else if (shape == 2u) lands |= (uint8_t)(_FFRnd(256) | _FFRnd(256) | _FFRnd(256));
    else if (shape == 3u) lands = 0;
    else if (shape == 4u) lands = 0xffu;
    _ffMem[at] ^= (uint8_t)(diff & lands);
    /* Weak: some of the bits the op touched, whether they landed or not (LN05: safety only) */
    if (_ffIsOff && (_ffMode == FF_ANY) && (_FFRnd(4) == 0))
    { _ffWeak[at] |= (uint8_t)(diff & _FFRnd(256)); }
}

bool PProg(void *ctx, uint32_t off, const uint8_t *data, size_t len)
{
    uint32_t shape;
    uint32_t i;
    bool isBad = false;
    bool isFault;
    bool isTold;

    _FFCheckRange(ctx, off, len, true);
    if (((off % SSF_FS_PROGRAM_UNIT) != 0) || ((len % SSF_FS_PROGRAM_UNIT) != 0))
    { _FFFail("program not aligned to the unit"); }
    if (len > SSF_FS_WORK_BUF_SIZE) _FFFail("program longer than the work buffer");
    if ((off / SSF_FS_SECTOR_SIZE) != ((off + len - 1u) / SSF_FS_SECTOR_SIZE))
    { _FFFail("program over two sectors"); }
    if (_ffIsOff) return false;
#if SSF_FS_SECTOR_PROGRAMS != 0u
    if (++_ffPrograms[off / SSF_FS_SECTOR_SIZE] > SSF_FS_SECTOR_PROGRAMS)
    { _FFFail("more programs in a sector than SSF_FS_SECTOR_PROGRAMS"); }
#endif
    isFault = _FFIsFault();
    for (i = off / SSF_FS_PROGRAM_UNIT; i < ((off + len) / SSF_FS_PROGRAM_UNIT); i++)
    {
        if (_ffIsUsed[i])
        {
            uint32_t b;

            /* But for a unit that a cut left able to read as erased (LN05) */
            for (b = 0; b < SSF_FS_PROGRAM_UNIT; b++)
            {
                if ((_ffMem[(i * SSF_FS_PROGRAM_UNIT) + b] | _ffWeak[(i * SSF_FS_PROGRAM_UNIT) + b]) !=
                    0xffu) _FFFail("unit programmed twice");
            }
        }
        _ffIsUsed[i] = true;
        if (_ffIsBadUnit[i]) isBad = true;
    }
    if (isFault || isBad)
    {
        if (isFault && _ffIsFaultCut) _ffIsOff = true;
        isTold = (_FFRnd(4) != 0);     /* Else a silent failure */
        shape = _FFRnd(5);
        for (i = 0; i < len; i++) _FFPart(off + i, (uint8_t)(_ffMem[off + i] & data[i]), shape);
        /* A cut that changed no bit of a unit leaves nothing to see: the unit may be programmed */
        /* after the next Mount as one that never was (LA12)                                     */
        for (i = off / SSF_FS_PROGRAM_UNIT; _ffIsOff && (i < ((off + len) / SSF_FS_PROGRAM_UNIT));
             i++)
        {
            uint32_t b;

            _ffIsUsed[i] = false;
            for (b = 0; b < SSF_FS_PROGRAM_UNIT; b++)
            {
                if ((_ffMem[(i * SSF_FS_PROGRAM_UNIT) + b] != 0xffu) ||
                    (_ffWeak[(i * SSF_FS_PROGRAM_UNIT) + b] != 0)) _ffIsUsed[i] = true;
            }
            isBad = isBad || _ffIsUsed[i];
        }
        /* Nor does it count as one of the sector's programs */
        if (_ffIsOff && (isBad == false) && (_ffPrograms[off / SSF_FS_SECTOR_SIZE] > 0))
        { _ffPrograms[off / SSF_FS_SECTOR_SIZE]--; }
        return (isTold == false) && (_ffIsOff == false);
    }
    for (i = 0; i < len; i++) _ffMem[off + i] &= data[i];
    return true;
}

bool PErase(void *ctx, uint32_t off)
{
    uint32_t shape;
    uint32_t i;
    uint32_t end = off + SSF_FS_SECTOR_SIZE;
    bool isFault;
    bool isTold;

    _FFCheckRange(ctx, off, SSF_FS_SECTOR_SIZE, true);
    if ((off % SSF_FS_SECTOR_SIZE) != 0) _FFFail("erase not at a sector");
    if (_ffIsOff) return false;
    isFault = _FFIsFault();
    _ffPrograms[off / SSF_FS_SECTOR_SIZE] = 0;
    if (_ffDecaySector == (int)(off / SSF_FS_SECTOR_SIZE))
    {
        _ffDecaySector = -1;
        _ffIsPending = false;
    }
    for (i = off / SSF_FS_PROGRAM_UNIT; i < (end / SSF_FS_PROGRAM_UNIT); i++) _ffIsUsed[i] = false;
    if (isFault || _ffIsBadSector[off / SSF_FS_SECTOR_SIZE])
    {
        if (isFault && _ffIsFaultCut) _ffIsOff = true;
        isTold = (_FFRnd(4) != 0);
        shape = _FFRnd(5);
        for (i = off; i < end; i++) _FFPart(i, 0xffu, shape);
        return (isTold == false) && (_ffIsOff == false);
    }
    memset(&_ffMem[off], 0xff, SSF_FS_SECTOR_SIZE);
    memset(&_ffWeak[off], 0, SSF_FS_SECTOR_SIZE);
    for (i = off / SSF_FS_PROGRAM_UNIT; i < (end / SSF_FS_PROGRAM_UNIT); i++)
    { _ffIsUnreadable[i] = false; }
    return true;
}

bool PBusy(void *ctx) { (void)ctx; return false; }

/* --------------------------------------------------------------------------------------------- */
/* The model                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _FFNameOf(uint32_t n, char *nameOut)
{
    memset(nameOut, 0, SSF_FS_NAME_MAX_LEN + 1u);
    /* Lengths of 1 to the longest, in an order that is not that of n */
    snprintf(nameOut, SSF_FS_NAME_MAX_LEN + 1u, "%c%u%.*s", (char)('z' - (n % 26u)),
             (unsigned int)n, (int)((n * 5u) % 12u), "-.config.bin_");
}

static void _FFFill(uint32_t ver, uint8_t *out)
{
    uint32_t x = (ver * 2654435761u) ^ _ffName[ver];
    uint32_t i;

    for (i = 0; i < _ffLen[ver]; i++)
    {
        x = (x * 1664525u) + 1013904223u;
        out[i] = (uint8_t)(x >> 24);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Space, from the standard and not from the module's header (LR02, LR12): a sector is two       */
/* headers of 80 bytes, a directory of 28 bytes a file and records; a record is a header of 52   */
/* bytes and the data, each rounded up to the larger of the program unit and 4.                  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _FFUp(uint32_t n)
{
    uint32_t a = (SSF_FS_PROGRAM_UNIT > 4u) ? SSF_FS_PROGRAM_UNIT : 4u;

    return ((n + a - 1u) / a) * a;
}

static uint32_t _FFRoom(void) { return SSF_FS_SECTOR_SIZE - (160u + _FFUp(SSF_FS_MAX_FILES * 28u)); }
static uint32_t _FFRecSize(uint32_t len) { return _FFUp(52u) + _FFUp(len); }
static uint32_t _FFProgs(uint32_t n) { return (n + SSF_FS_WORK_BUF_SIZE - 1u) / SSF_FS_WORK_BUF_SIZE; }
static uint32_t _FFRoomProgs(void)
{
    return SSF_FS_SECTOR_PROGRAMS - ((2u * _FFProgs(80u)) + _FFProgs(_FFUp(SSF_FS_MAX_FILES * 28u)));
}

/* The largest file: a record of it fits a sector's bytes and programs */
static bool _FFIsFile(uint64_t len)
{
    if ((len > SSF_FS_SECTOR_SIZE) || (_FFRecSize((uint32_t)len) > _FFRoom())) return false;
    return (SSF_FS_SECTOR_PROGRAMS == 0u) || (_FFProgs(_FFRecSize((uint32_t)len)) <= _FFRoomProgs());
}

/* The share of a sector that a file of len bytes takes, in 65536ths, rounded up: the larger of */
/* its share of the bytes and of the programs                                                    */
static uint64_t _FFCost(uint32_t len)
{
    uint64_t cost = (((uint64_t)_FFRecSize(len) * 65536u) + _FFRoom() - 1u) / _FFRoom();
    uint64_t byPrograms = 0;

    if (SSF_FS_SECTOR_PROGRAMS != 0u)
    {
        byPrograms = (((uint64_t)_FFProgs(_FFRecSize(len)) * 65536u) + _FFRoomProgs() - 1u) /
                     _FFRoomProgs();
    }
    return (byPrograms > cost) ? byPrograms : cost;
}

/* The promise: half of the sectors but two */
static uint64_t _FFPromise(void) { return (uint64_t)((_ffSectors - 2u) / 2u) * 65536u; }

static uint64_t _FFUse(const FFState_t *s)
{
    uint64_t cost = 0;
    uint32_t n;

    for (n = 0; n < FF_NAMES; n++) { if (s->ver[n] != 0) cost += _FFCost(_ffLen[s->ver[n]]); }
    return cost;
}

static uint32_t _FFCount(const FFState_t *s)
{
    uint32_t files = 0;
    uint32_t n;

    for (n = 0; n < FF_NAMES; n++) { if (s->ver[n] != 0) files++; }
    return files;
}

/* The largest new file that the state leaves room for: found, not computed */
static uint32_t _FFMostNew(const FFState_t *s)
{
    uint64_t left = _FFPromise() - SSF_MIN(_FFPromise(), _FFUse(s));
    uint32_t lo = 0;
    uint32_t hi = SSF_FS_SECTOR_SIZE;
    uint32_t mid;

    if ((_FFCount(s) >= SSF_FS_MAX_FILES) || (_FFCost(0) > left)) return 0;
    /* A multiple of the record boundary: what a byte more costs is not told */
    while ((hi - lo) > 1u)
    {
        mid = lo + ((hi - lo) / 2u);
        if (_FFIsFile(mid) && (_FFCost(mid) <= left)) lo = mid;
        else hi = mid;
    }
    return lo;
}

/* The bytes of the region */
static uint32_t _FFSize(void) { return (uint32_t)_ffSectors * SSF_FS_SECTOR_SIZE; }

/* True in the modes that check no more than safety */
static bool _FFIsLoose(void) { return (_ffMode == FF_ANY) || (_ffMode == FF_CRAFT); }

/* The volume may be in state s as well */
static void _FFAddCand(const FFState_t *s)
{
    unsigned int i;

    for (i = 0; i < _ffCands; i++)
    { if (memcmp(&_ffCand[i], s, sizeof(*s)) == 0) return; }
    if (_ffCands == FF_CANDS) _FFFail("harness: too many states");
    _ffCand[_ffCands++] = *s;
}

static void _FFBegin(const char *call, bool isReadOnly)
{
    _ffCall = call;
    _ffIsReadOnly = isReadOnly;
    _ffPortOps = 0;
    _ffOps = 0;
}

/* One decay event: a flipped bit or a unit that no longer reads, mostly where something is */
static void _FFDecayAt(void)
{
    uint32_t at = _FFRnd(_FFSize());
    uint32_t i;

    for (i = 0; (i < 50u) && (_ffMem[at] == 0xffu) && (_FFRnd(8) != 0); i++) at = _FFRnd(_FFSize());
    if (_FFRnd(3) == 0) _ffIsUnreadable[at / SSF_FS_PROGRAM_UNIT] = true;
    else _ffMem[at] ^= (uint8_t)(1u << _FFRnd(8));
    _ffDecaySector = (int)(at / SSF_FS_SECTOR_SIZE);
    if (_ffIsVerbose) printf("  decay at %lu\n", (unsigned long)at);
}

/* Arms one fault of the mode for the next call, if what the volume holds is known */
static void _FFArm(unsigned long ops)
{
    FFMode_t kind = _ffMode;

    _ffFaultAt = -1;
    _ffReadAt = -1;
    _ffIsHit = false;
    if (_ffMode == FF_ANY)
    {
        static const FFMode_t any[] = { FF_NONE, FF_CUT, FF_FAIL, FF_READ, FF_DECAY };
        kind = any[_FFRnd(5)];
    }
    else if ((_ffCands != 1u) || _ffMayBeNone) return;
    if ((_FFRnd(3) == 0) && (_ffMode != FF_CUTS)) return;
    if ((kind == FF_CUT) || (kind == FF_CUTS) || (kind == FF_FAIL))
    {
        _ffFaultAt = (long)_FFRnd((uint32_t)ops + 3u);
        _ffIsFaultCut = (kind != FF_FAIL);
    }
    else if (kind == FF_READ)
    {
        _ffReadAt = (long)_FFRnd((_FFRnd(2) == 0) ? 20u : 600u);
        _ffReadCount = (_FFRnd(2) == 0) ? 0 : (long)(1u + _FFRnd((_FFRnd(2) == 0) ? 4u : 500u));
    }
    else if ((kind == FF_DECAY) && (_ffMode == FF_ANY)) _FFDecayAt();
}

static void _FFDisarm(void)
{
    _ffFaultAt = -1;
    _ffReadAt = -1;
    _ffReadCount = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads every name into *is: the version each has, 0 if there is none, and for a file that      */
/* does not read its name in *lostOut (else FF_NAMES). Lists, and checks the counts.             */
/* --------------------------------------------------------------------------------------------- */
static void _FFReadAll(FFState_t *is, uint32_t *lostOut)
{
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    char last[SSF_FS_NAME_MAX_LEN + 1u];
    SSFFSOutcome_t o;
    SSFFSStat_t st;
    uint32_t listed = 0;
    uint32_t found = 0;
    uint32_t n;
    uint32_t v;
    size_t len;
    size_t size;

    memset(is, 0, sizeof(*is));
    *lostOut = FF_NAMES;
    for (n = 0; n < FF_NAMES; n++)
    {
        _FFNameOf(n, name);
        _FFBegin("ReadFile", true);
        if (SSFFSReadFile(&_ffVol, name, _ffRead, SSF_FS_SECTOR_SIZE, &len, &o) == false)
        {
            if (o == SSF_FS_OUTCOME_NOT_FOUND) continue;
            found++;
            if (_FFIsLoose()) continue;
            /* One decay event may cost one file (LN01) */
            if ((_ffMode != FF_DECAY) || _ffIsSettled || (*lostOut != FF_NAMES) ||
                ((o != SSF_FS_OUTCOME_CORRUPT) && (o != SSF_FS_OUTCOME_DEVICE)))
            { _FFFail("a file does not read"); }
            *lostOut = n;
            continue;
        }
        found++;
        if ((SSFFSSize(&_ffVol, name, &size, &o) == false) || (size != len)) _FFFail("Size");
        if (_ffMode == FF_CRAFT) continue;
        /* Which version is it? One never written is a fault in any mode */
        for (v = _ffNextVer - 1u; v > 0; v--)
        {
            if ((_ffName[v] != n) || (_ffLen[v] != len)) continue;
            _FFFill(v, _ffData);
            if (memcmp(_ffData, _ffRead, len) == 0) break;
        }
        if (v == 0) _FFFail("content never written");
        is->ver[n] = v;
    }
    _FFBegin("ListNext", true);
    memset(name, 0, sizeof(name));
    memset(last, 0, sizeof(last));
    while (SSFFSListNext(&_ffVol, name, sizeof(name), &len, &o))
    {
        if ((++listed > SSF_FS_MAX_FILES) || (strcmp(last, name) >= 0)) _FFFail("the list");
        memcpy(last, name, sizeof(last));
    }
    _FFBegin("Stat", true);
    SSFFSStat(&_ffVol, &st);
    if (st.fileCount != listed) _FFFail("Stat and the list differ");
    if ((_ffMode != FF_CRAFT) && (listed != found)) _FFFail("a file that is listed and has no name");
}

/* True if state a has for name n the content that state b has */
static bool _FFIsSame(const FFState_t *a, const FFState_t *b, uint32_t n)
{
    uint32_t v = a->ver[n];
    uint32_t w = b->ver[n];

    /* An empty file has one content, whatever its version: compare contents, not versions */
    if ((v == 0) != (w == 0)) return false;
    if (v == w) return true;
    if (_ffLen[v] != _ffLen[w]) return false;
    _FFFill(v, _ffData);
    _FFFill(w, _ffRead);
    return (memcmp(_ffData, _ffRead, _ffLen[v]) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* The volume must be in one of the states it may be in, with the space that state leaves.       */
/* --------------------------------------------------------------------------------------------- */
static void _FFVerify(void)
{
    SSFFSStat_t st;
    FFState_t is;
    uint32_t lost;
    uint32_t n;
    unsigned int i;

    _FFReadAll(&is, &lost);
    if (_FFIsLoose()) { _ffNow = is; return; }
    if (lost != FF_NAMES) return;      /* A decay event: _FFDecayStep takes it from here */
    for (i = 0; i < _ffCands; i++)
    {
        for (n = 0; (n < FF_NAMES) && _FFIsSame(&_ffCand[i], &is, n); n++) { }
        if (n == FF_NAMES) break;
    }
    if (i == _ffCands)
    {
        if ((_ffMode == FF_DECAY) && (_ffIsSettled == false)) return;
        for (n = 0; _ffIsVerbose && (n < FF_NAMES); n++)
        {
            printf("  name %u: version %u of %u bytes", (unsigned int)n, (unsigned int)is.ver[n],
                   (unsigned int)_ffLen[is.ver[n]]);
            for (i = 0; i < _ffCands; i++) printf(", may be %u", (unsigned int)_ffCand[i].ver[n]);
            printf("\n");
        }
        _FFFail("the volume is in none of the states it may be in");
    }
    _ffNow = _ffCand[i];
    _FFBegin("Stat", true);
    SSFFSStat(&_ffVol, &st);
    if (st.maxWriteBytes != _FFMostNew(&_ffNow)) _FFFail("maxWriteBytes");
    if (st.totalBytes != ((size_t)((_ffSectors - 2u) / 2u) * _FFRoom())) _FFFail("totalBytes");
}

/* --------------------------------------------------------------------------------------------- */
/* After a decay event (LA05, LN01, LN02): one file at most is not what it was. It is gone, is   */
/* back, does not read, or is an earlier version. Two only if one came back into a directory     */
/* that was full, and so took the place of one written after it. What is found is the state from */
/* here on; a file that does not read is written again.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _FFTakeDecay(void)
{
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    SSFFSOutcome_t o;
    FFState_t is;
    uint32_t lost;
    uint32_t hurt = 0;
    uint32_t back = 0;
    uint32_t gone = 0;
    uint32_t n;
    uint32_t v;

    _ffIsSettled = false;
    _FFReadAll(&is, &lost);
    for (n = 0; n < FF_NAMES; n++)
    {
        if ((n != lost) && _FFIsSame(&_ffNow, &is, n)) continue;
        hurt++;
        if ((_ffNow.ver[n] == 0) && (n != lost)) back++;
        if ((_ffNow.ver[n] != 0) && (is.ver[n] == 0) && (n != lost)) gone++;
        if (_ffIsVerbose) printf("  decay cost name %u\n", (unsigned int)n);
    }
    if ((hurt > 1u) && ((hurt != 2u) || (back != 1u) || (gone != 1u) ||
                        (_FFCount(&is) != SSF_FS_MAX_FILES)))
    { _FFFail("a decay event cost two files"); }
    if (lost != FF_NAMES)
    {
        /* Written again as it was */
        _FFNameOf(lost, name);
        v = _ffNow.ver[lost];
        if (v == 0) _FFFail("a file that was never there does not read");
        _FFFill(v, _ffData);
        _FFBegin("WriteFile", false);
        if ((SSFFSWriteFile(&_ffVol, name, _ffData, _ffLen[v], &o) == false) ||
            (o != SSF_FS_OUTCOME_OK)) _FFFail("a lost file could not be written again");
        is.ver[lost] = v;
    }
    _ffNow = is;
    _ffCands = 0;
    _FFAddCand(&_ffNow);
    _ffIsSettled = true;
    _FFVerify();
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts, at times with a bad read: that Mount may fail as DEVICE, and no other may fail but    */
/* after a Format that did not end.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _FFMount(void)
{
    SSFFSOutcome_t o;
    bool isArmed = false;
    bool ok;

    _ffFaultAt = -1;
    if (((_ffMode == FF_READ) && (_ffCands == 1u)) || (_ffMode == FF_ANY))
    {
        _FFArm(0);
        _ffFaultAt = -1;
        isArmed = (_ffReadAt >= 0);
    }
    _FFBegin("Mount", true);
    memset(&_ffVol, 0, sizeof(_ffVol));
    ok = SSFFSMount(&_ffVol, _ffMem, _ffSectors, _ffKey, _ffKeyLen, &o);
    if (_ffIsVerbose) printf("%u Mount %d %d\n", _ffStep, (int)ok, (int)o);
    _ffReadAt = -1;
    _ffReadCount = 0;
    if ((ok == false) && isArmed)
    {
        if ((o != SSF_FS_OUTCOME_DEVICE) && (_FFIsLoose() == false))
        { _FFFail("a bad read made Mount say other than DEVICE"); }
        memset(&_ffVol, 0, sizeof(_ffVol));
        ok = SSFFSMount(&_ffVol, _ffMem, _ffSectors, _ffKey, _ffKeyLen, &o);
    }
    _ffIsMounted = ok;
    if (ok == false)
    {
        /* LA09: no volume, after a Format that was cut or failed, and only then */
        if ((_FFIsLoose() == false) && ((_ffMayBeNone == false) ||
                                        (o != SSF_FS_OUTCOME_NOT_FORMATTED))) _FFFail("Mount");
        return;
    }
    if (_ffIsPending && (_ffCands == 1u))
    {
        _ffIsPending = false;
        _FFTakeDecay();
    }
    else _FFVerify();
    /* What a Mount found is what there is from now on (LA02) */
    if (_FFIsLoose() == false)
    {
        _ffCands = 0;
        _FFAddCand(&_ffNow);
        _ffMayBeNone = false;
    }
}

static void _FFUnmount(void)
{
    if (_ffIsMounted == false) return;
    _FFBegin("Unmount", true);
    if (_FFRnd(2) == 0) SSFFSUnmount(&_ffVol);
    _ffIsMounted = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes the result of a change that gives name n version v, or of a Format (n is FF_NAMES):     */
/* what may the volume hold now?                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _FFTake(uint32_t n, uint32_t v, bool ok, SSFFSOutcome_t o)
{
    unsigned int count = _ffCands;
    FFState_t next;
    unsigned int i;

    _FFDisarm();
    if (_ffIsVerbose) printf("%u %s %d %d%s\n", _ffStep, _ffCall, (int)ok, (int)o,
                             _ffIsOff ? " cut" : "");
    if ((ok == false) && (o != SSF_FS_OUTCOME_DEVICE)) return;
    if ((ok == false) && (_ffIsHit == false) && (_ffIsOff == false) && (_ffIsDead == false) &&
        (_FFIsLoose() == false)) _FFFail("DEVICE without a fault in the call");
    /* Made: every state the volume may be in has the change. Not made, or not told: it may    */
    /* still show at the next Mount (LN06), so each state may have it or not                    */
    for (i = 0; i < count; i++)
    {
        next = _ffCand[i];
        if (n == FF_NAMES) memset(&next, 0, sizeof(next));
        else next.ver[n] = v;
        if (ok) _ffCand[i] = next;
        else if (_FFIsLoose() == false) _FFAddCand(&next);
    }
    if ((n == FF_NAMES) && (ok == false)) _ffMayBeNone = true;
    if (ok == false) return;
    if (n == FF_NAMES)
    {
        memset(&_ffNow, 0, sizeof(_ffNow));
        _ffCands = 0;
        _FFAddCand(&_ffNow);
        _ffMayBeNone = false;
    }
    else _ffNow.ver[n] = v;
}

/* A new version of name n, of len bytes: its number */
static uint32_t _FFNewVer(uint32_t n, uint32_t len)
{
    uint32_t v = _ffNextVer++;

    if (v >= (1u << 16)) _FFFail("harness: too many versions");
    _ffName[v] = (uint8_t)n;
    _ffLen[v] = len;
    return v;
}

/* --------------------------------------------------------------------------------------------- */
/* One decay event on a volume that has none waiting. What it cost shows now, or at the next     */
/* Mount.                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _FFDecayStep(void)
{
    if ((_ffIsPending) || (_ffCands != 1u) || (_ffDecaySector >= 0)) return;
    _FFDecayAt();
    _ffIsPending = true;
    _FFTakeDecay();
}

/* --------------------------------------------------------------------------------------------- */
/* One step: a write, a remove, a format or a new mount.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _FFDoStep(void)
{
    static unsigned long ops = 20u;    /* Programs and erases of the last change */
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    FFState_t next = _ffNow;
    SSFFSOutcome_t o;
    SSFFSStat_t st;
    uint32_t what = _FFRnd(100);
    uint32_t n = _FFRnd(FF_NAMES);
    uint32_t v;
    bool isSame;
    bool isFit;
    bool ok;

    _FFNameOf(n, name);
    /* Too many states the volume may be in: a Mount tells which it is */
    if ((_ffCands > 2u) || ((_ffCands > 1u) && (_FFRnd(3) == 0))) _FFUnmount();
    else if ((_ffMode == FF_DECAY) && (what < 12u)) _FFDecayStep();
    else if (what < 62u)
    {
        /* A write; one in six of what is there */
        isSame = (_ffNow.ver[n] != 0) && (_FFRnd(6) == 0);
        v = _ffNow.ver[n];
        if (isSame == false)
        {
            v = _FFNewVer(n, _FFRnd((_FFRnd(3) == 0) ? (_ffMaxFile + 2u) :
                                    (SSF_MIN(_ffMaxFile / 3u, 400u) + 1u)));
            if (_FFRnd(12) == 0)
            {
                SSFFSStat(&_ffVol, &st);
                _ffLen[v] = (uint32_t)st.maxWriteBytes + _FFRnd(2);
            }
        }
        next.ver[n] = v;
        _FFFill(v, _ffData);
        isFit = _FFIsFile(_ffLen[v]) && (_FFUse(&next) <= _FFPromise());
        _FFArm(ops);
        _FFBegin("WriteFile", false);
        ok = SSFFSWriteFile(&_ffVol, name, _ffData, _ffLen[v], &o);
        if (_ffOps > 0) ops = _ffOps;
        if ((_FFIsLoose() == false) && (_ffCands == 1u))
        {
            /* LA11: FULL when the files would pass the promise, and only then */
            if ((_FFCount(&next) > SSF_FS_MAX_FILES) && (o != SSF_FS_OUTCOME_TOO_MANY_FILES))
            { _FFFail("TOO_MANY_FILES not given"); }
            else if ((_FFCount(&next) <= SSF_FS_MAX_FILES) &&
                     (isFit == (o == SSF_FS_OUTCOME_FULL))) _FFFail("FULL given or not");
        }
        if ((_ffMode == FF_NONE) && (isSame != (o == SSF_FS_OUTCOME_UNCHANGED)) && ok &&
            (_ffLen[v] > 8u)) _FFFail("UNCHANGED given or not");
        if (((o == SSF_FS_OUTCOME_UNCHANGED) || (o == SSF_FS_OUTCOME_FULL) ||
             (o == SSF_FS_OUTCOME_TOO_MANY_FILES)) && (_ffOps != 0))
        { _FFFail("UNCHANGED, FULL or TOO_MANY_FILES wrote"); }
        if (o != SSF_FS_OUTCOME_UNCHANGED) _FFTake(n, v, ok, o);
        else _FFDisarm();
    }
    else if (what < 82u)
    {
        _FFArm(ops);
        _FFBegin("Remove", false);
        ok = SSFFSRemove(&_ffVol, name, &o);
        if ((_FFIsLoose() == false) && (_ffCands == 1u) &&
            ((o == SSF_FS_OUTCOME_NOT_FOUND) != (_ffNow.ver[n] == 0)))
        { _FFFail("NOT_FOUND given or not"); }
        if ((o == SSF_FS_OUTCOME_NOT_FOUND) && (_ffOps != 0)) _FFFail("NOT_FOUND wrote");
        if (o != SSF_FS_OUTCOME_NOT_FOUND) _FFTake(n, 0, ok, o);
        else _FFDisarm();
    }
    else if (what < 85u)
    {
        /* Format with the key there was: the old volume, none, or the empty one (LA09) */
        _FFUnmount();
        _FFArm(ops);
        _FFBegin("Format", false);
        ok = SSFFSFormat(_ffMem, _ffSectors, _ffKey, _ffKeyLen, (_ffKey == NULL) ? NULL :
                         _ffKeyBytes, &o);
        _FFTake(FF_NAMES, 0, ok, o);
    }
    else if (what < 93u)
    {
        _FFUnmount();
    }
    else if (_FFIsLoose() == false) _FFVerify();
    /* After a cut the volume object is gone, and the power comes back */
    if (_ffIsOff)
    {
        _ffIsOff = false;
        _ffIsMounted = false;
    }
    while (_ffIsMounted == false)
    {
        _FFMount();
        if (_ffIsMounted) break;
        /* No volume: a new one. In the loose modes weak bits go with it */
        memset(_ffWeak, 0, sizeof(_ffWeak));
        _FFBegin("Format", false);
        ok = SSFFSFormat(_ffMem, _ffSectors, _ffKey, _ffKeyLen, (_ffKey == NULL) ? NULL :
                         _ffKeyBytes, &o);
        if ((ok == false) && (o != SSF_FS_OUTCOME_DEVICE)) _FFFail("Format");
        if ((ok == false) && (_ffIsDead == false) && (_FFIsLoose() == false))
        { _FFFail("Format of what a Format left"); }
        if (ok) _FFTake(FF_NAMES, 0, true, o);
        else if (_ffIsDead) { _ffIsOver = true; return; }
        else memset(_ffIsUnreadable, 0, sizeof(_ffIsUnreadable));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Forges bytes of sector headers, directories and record headers, and makes their CRCs good.    */
/* --------------------------------------------------------------------------------------------- */
static void _FFCraft(void)
{
    static const uint8_t odd[] = { 0, 1, 2, 0x7f, 0x80, 0xfe, 0xff, '/', 'a' };
    uint32_t first = 160u + _FFUp(SSF_FS_MAX_FILES * 28u);
    uint8_t *sec;
    uint32_t count;
    uint32_t at;
    uint32_t len;
    uint32_t i;

    for (i = 1u + _FFRnd(4); i > 0; i--)
    {
        sec = &_ffMem[_FFRnd(_ffSectors) * SSF_FS_SECTOR_SIZE];
        switch (_FFRnd(4))
        {
        case 0:
            /* The header, past its magic; both copies get it */
            sec[4u + _FFRnd(72)] = (_FFRnd(2) == 0) ? odd[_FFRnd(sizeof(odd))] : (uint8_t)_FFRnd(256);
            break;
        case 1:
            /* The directory: names, sequences, lengths and places */
            sec[160u + _FFRnd(SSF_FS_MAX_FILES * 28u)] =
                (_FFRnd(2) == 0) ? odd[_FFRnd(sizeof(odd))] : (uint8_t)_FFRnd(256);
            break;
        case 2:
            /* A record header: the first, or one found from the lengths before it */
            at = first;
            for (;;)
            {
                len = (uint32_t)sec[at + 20u] | ((uint32_t)sec[at + 21u] << 8);
                if ((_FFRnd(3) == 0) || ((at + _FFRecSize(len) + _FFUp(52u)) > SSF_FS_SECTOR_SIZE)) break;
                at += _FFRecSize(len);
            }
            sec[at + _FFRnd(48)] = (_FFRnd(2) == 0) ? odd[_FFRnd(sizeof(odd))] : (uint8_t)_FFRnd(256);
            if (_FFRnd(8) != 0)
            {
                len = SSFCRC32(&sec[at], 48u, SSF_CRC32_INITIAL);
                SSF_PUTU32LE(&sec[at + 48u], len);
            }
            continue;
        default:
            sec[_FFRnd(SSF_FS_SECTOR_SIZE)] = (uint8_t)_FFRnd(256);
            continue;
        }
        if (_FFRnd(8) == 0) continue;
        count = (uint32_t)sec[24] | ((uint32_t)sec[25] << 8);
        if (count <= SSF_FS_MAX_FILES)
        {
            len = SSFCRC32(&sec[160], count * 28u, SSF_CRC32_INITIAL);
            SSF_PUTU32LE(&sec[52], len);
        }
        len = SSFCRC32(sec, 76u, SSF_CRC32_INITIAL);
        SSF_PUTU32LE(&sec[76], len);
        if (_FFRnd(4) != 0) memcpy(&sec[80], sec, 80u);
    }
    _ffIsMounted = false;
}

static void _FFHistory(unsigned int steps)
{
    SSFFSOutcome_t o;
    unsigned int badAt = 0;
    uint32_t i;

    _ffRandom = (_ffSeed * 0x9e3779b97f4a7c15ull) ^ 0x5bd1e995u;
    for (i = 0; i < 8u; i++) (void)_FFRnd(2);
    memset(_ffMem, 0xff, sizeof(_ffMem));
    memset(_ffWeak, 0, sizeof(_ffWeak));
    memset(_ffIsUsed, 0, sizeof(_ffIsUsed));
    memset(_ffIsUnreadable, 0, sizeof(_ffIsUnreadable));
    memset(_ffIsBadUnit, 0, sizeof(_ffIsBadUnit));
    memset(_ffIsBadSector, 0, sizeof(_ffIsBadSector));
    memset(_ffPrograms, 0, sizeof(_ffPrograms));
    memset(&_ffNow, 0, sizeof(_ffNow));
    _ffNextVer = 1u;
    _ffFaultAt = -1;
    _ffReadAt = -1;
    _ffReadCount = 0;
    _ffIsOff = false;
    _ffIsDead = false;
    _ffIsOver = false;
    _ffMayBeNone = false;
    _ffDecaySector = -1;
    _ffIsPending = false;
    _ffSectors = (uint16_t)(4u + _FFRnd(FF_MAX_SECTORS - 3u));
    for (_ffMaxFile = 0; _FFIsFile((uint64_t)_ffMaxFile + 1u); _ffMaxFile++) { }
    for (i = 0; i < sizeof(_ffKeyBytes); i++) _ffKeyBytes[i] = (uint8_t)_FFRnd(256);
    _ffKey = ((SSF_FS_ENABLE_ENCRYPTION == 1u) && ((_ffSeed % 3u) == 0)) ? _ffKeyBytes : NULL;
    _ffKeyLen = (_ffKey == NULL) ? 0 : sizeof(_ffKeyBytes);
    _ffStep = 0;
    _FFBegin("Format", false);
    if (SSFFSFormat(_ffMem, _ffSectors, _ffKey, _ffKeyLen, (_ffKey == NULL) ? NULL : _ffKeyBytes,
                    &o) == false) _FFFail("first Format");
    _ffCands = 0;
    _FFAddCand(&_ffNow);
    _ffIsSettled = true;
    _FFMount();
    if (_ffIsMounted == false) _FFFail("first Mount");
    if (_ffMode == FF_BAD) badAt = 1u + _FFRnd(steps / 2u);
    for (_ffStep = 1u; (_ffStep <= steps) && (_ffIsOver == false); _ffStep++)
    {
        if (_ffStep == badAt)
        {
            _ffIsDead = true;
            if (_FFRnd(2) == 0) _ffIsBadSector[_FFRnd(_ffSectors)] = true;
            else
            {
                i = _FFRnd(_ffSectors) * SSF_FS_SECTOR_SIZE;
                i += _FFRnd((_FFRnd(2) == 0) ? 400u : SSF_FS_SECTOR_SIZE);
                _ffIsBadUnit[i / SSF_FS_PROGRAM_UNIT] = true;
            }
        }
        if ((_ffMode == FF_CRAFT) && (_FFRnd(4) == 0))
        {
            _FFCraft();
            _FFMount();
            if (_ffIsMounted == false)
            {
                _FFBegin("Format", false);
                (void)SSFFSFormat(_ffMem, _ffSectors, _ffKey, _ffKeyLen, (_ffKey == NULL) ? NULL :
                                  _ffKeyBytes, &o);
                _FFMount();
                if (_ffIsMounted == false) _FFFail("Mount after Format");
            }
        }
        _FFDoStep();
    }
}

int main(int argc, char **argv)
{
    unsigned long count = 1;
    unsigned int steps = 60u;
    unsigned long i;
    int c;
    int m;

    _ffSeed = 1;
    while ((c = getopt(argc, argv, "m:S:n:o:v")) != -1)
    {
        switch (c)
        {
        case 'm':
            for (m = 0; (m < FF_MODES) && (strcmp(optarg, _ffModeName[m]) != 0); m++) { }
            if (m == FF_MODES) { fprintf(stderr, "no mode %s\n", optarg); return 2; }
            _ffMode = (FFMode_t)m;
            break;
        case 'S': _ffSeed = strtoul(optarg, NULL, 0); break;
        case 'n': count = strtoul(optarg, NULL, 0); break;
        case 'o': steps = (unsigned int)strtoul(optarg, NULL, 0); break;
        case 'v': _ffIsVerbose = true; break;
        default: return 2;
        }
    }
    if ((steps < 2u) || (steps > 60000u)) return 2;
    for (i = 0; i < count; i++, _ffSeed++) _FFHistory(steps);
    printf("%lu histories of %u steps, mode %s: clean\n", count, steps, _ffModeName[_ffMode]);
    return 0;
}
