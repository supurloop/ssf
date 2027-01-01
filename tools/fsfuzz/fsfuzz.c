/* --------------------------------------------------------------------------------------------- */
/* fsfuzz: random histories of ssffs calls, each result checked against a model of what the      */
/* volume may hold (wip/ssffs_standard.txt, HT11). Built and run by tools/fsfuzz/run.sh, which   */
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
    FF_CUT,                            /* One cut at a time, its bits weak */
    FF_CUTS,                           /* Cuts as they come, no weak bits */
    FF_FAIL,                           /* One failed program or erase at a time */
    FF_BAD,                            /* A sector or unit bad for good from some step on */
    FF_DECAY,                          /* One decay event at a time */
    FF_READ,                           /* One bad read, or one outage, at a time */
    FF_ANY,                            /* All of these at any time: safety only */
    FF_CRAFT,                          /* Directories forged, CRCs made good: safety only */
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
static bool _ffIsSettled;              /* Both halves good: the next fault may come */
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
/* The flash. Each call checks the rules of HA12, then does as armed.                            */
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
    /* Weak: some of the bits the op touched, whether they landed or not */
    if (_ffIsOff && ((_ffMode == FF_CUT) || (_ffMode == FF_ANY)) && (_FFRnd(4) == 0))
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
    if ((off / SSF_FS_SECTOR_SIZE) != ((off + len - 1u) / SSF_FS_SECTOR_SIZE))
    { _FFFail("program crosses a sector"); }
    if (_ffIsOff) return false;
    isFault = _FFIsFault();
    for (i = off / SSF_FS_PROGRAM_UNIT; i < ((off + len) / SSF_FS_PROGRAM_UNIT); i++)
    {
        if (_ffIsUsed[i]) _FFFail("unit programmed twice");
        _ffIsUsed[i] = true;
        if (_ffIsBadUnit[i]) isBad = true;
    }
    if (isFault || isBad)
    {
        if (isFault && _ffIsFaultCut) _ffIsOff = true;
        isTold = (_FFRnd(4) != 0);     /* Else a silent failure */
        shape = _FFRnd(5);
        for (i = 0; i < len; i++) _FFPart(off + i, (uint8_t)(_ffMem[off + i] & data[i]), shape);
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

/* Bytes of a half that a state takes, from the format of the standard (HR02) */
static uint32_t _FFUse(const FFState_t *s)
{
    uint32_t pu = SSF_FS_PROGRAM_UNIT;
    uint32_t files = 0;
    uint32_t bytes = 0;
    uint32_t n;

    for (n = 0; n < FF_NAMES; n++)
    {
        if (s->ver[n] == 0) continue;
        files++;
        bytes += ((_ffLen[s->ver[n]] + pu - 1u) / pu) * pu;
    }
    return ((((44u + (files * 40u) + 20u) + pu - 1u) / pu) * pu) + pu + bytes;
}

static uint32_t _FFCount(const FFState_t *s)
{
    uint32_t files = 0;
    uint32_t n;

    for (n = 0; n < FF_NAMES; n++) { if (s->ver[n] != 0) files++; }
    return files;
}

static uint32_t _FFHalf(void) { return (_ffSectors / 2u) * SSF_FS_SECTOR_SIZE; }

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

/* Arms one fault of the mode for the next call, if the volume has two good halves */
static void _FFArm(unsigned long ops)
{
    FFMode_t kind = _ffMode;
    uint32_t i;

    _ffFaultAt = -1;
    _ffReadAt = -1;
    _ffIsHit = false;
    if (_ffMode == FF_ANY)
    {
        static const FFMode_t any[] = { FF_NONE, FF_CUT, FF_FAIL, FF_READ, FF_DECAY };
        kind = any[_FFRnd(5)];
    }
    else if ((_ffIsSettled == false) && (_ffMode != FF_CUTS)) return;
    if (_FFRnd(3) == 0) return;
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
    else if (kind == FF_DECAY)
    {
        /* Mostly where there is something: near the start of a half */
        i = _FFRnd((_FFRnd(3) == 0) ? _FFHalf() : SSF_MIN(_FFHalf(), _FFUse(&_ffNow)));
        i += _FFRnd(2) * _FFHalf();
        if (_FFRnd(3) == 0) _ffIsUnreadable[i / SSF_FS_PROGRAM_UNIT] = true;
        else _ffMem[i] ^= (uint8_t)(1u << _FFRnd(8));
        if (_ffIsVerbose) printf("  decay at %lu\n", (unsigned long)i);
        _ffIsSettled = false;
    }
}

/* Ends what is armed. A fault that hit leaves the volume unsettled                              */
static void _FFDisarm(void)
{
    if (_ffIsHit) _ffIsSettled = false;
    _ffFaultAt = -1;
    _ffReadAt = -1;
    _ffReadCount = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads every name, lists and checks the counts: the volume must be in one of the states.       */
/* --------------------------------------------------------------------------------------------- */
static void _FFVerify(void)
{
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    char last[SSF_FS_NAME_MAX_LEN + 1u];
    SSFFSOutcome_t o;
    SSFFSStat_t st;
    FFState_t is;
    uint32_t listed = 0;
    uint32_t n;
    uint32_t v;
    size_t len;
    size_t size;
    unsigned int i;

    memset(&is, 0, sizeof(is));
    for (n = 0; n < FF_NAMES; n++)
    {
        _FFNameOf(n, name);
        _FFBegin("ReadFile", true);
        if (SSFFSReadFile(&_ffVol, name, _ffRead, _FFHalf(), &len, &o) == false)
        {
            if (o == SSF_FS_OUTCOME_NOT_FOUND) continue;
            if (_FFIsLoose()) continue;
            _FFFail("a file does not read");
        }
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
        is.ver[n] = v;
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
    if (_FFIsLoose()) { _ffNow = is; return; }
    /* An empty file has one content, whatever its version: compare contents, not versions */
    for (i = 0; i < _ffCands; i++)
    {
        for (n = 0; n < FF_NAMES; n++)
        {
            v = _ffCand[i].ver[n];
            if ((v == 0) != (is.ver[n] == 0)) break;
            if (v == is.ver[n]) continue;
            if (_ffLen[v] != _ffLen[is.ver[n]]) break;
            _FFFill(v, _ffData);
            _FFFill(is.ver[n], _ffRead);
            if (memcmp(_ffData, _ffRead, _ffLen[v]) != 0) break;
        }
        if (n == FF_NAMES) break;
    }
    if (i == _ffCands) _FFFail("the volume is in none of the states it may be in");
    _ffNow = _ffCand[i];
    if (listed != _FFCount(&_ffNow)) _FFFail("a file that no state has");
    n = _FFUse(&_ffNow);
    v = ((((44u + ((listed + 1u) * 40u) + 20u) + SSF_FS_PROGRAM_UNIT - 1u) / SSF_FS_PROGRAM_UNIT) -
         (((44u + (listed * 40u) + 20u) + SSF_FS_PROGRAM_UNIT - 1u) / SSF_FS_PROGRAM_UNIT)) *
        SSF_FS_PROGRAM_UNIT;
    v = ((listed < SSF_FS_MAX_FILES) && ((n + v) <= _FFHalf())) ? (_FFHalf() - n - v) : 0;
    if (st.maxWriteBytes != v) _FFFail("maxWriteBytes");
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts, at times with a bad read: that Mount may fail as DEVICE, and no other may fail.       */
/* --------------------------------------------------------------------------------------------- */
static void _FFMount(void)
{
    SSFFSOutcome_t o;
    bool isArmed = false;
    bool ok;

    _ffFaultAt = -1;
    if (((_ffMode == FF_READ) && _ffIsSettled) || (_ffMode == FF_ANY))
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
    if (ok == false)
    {
        if (isArmed && (o != SSF_FS_OUTCOME_DEVICE) && (_FFIsLoose() == false))
        { _FFFail("a bad read made Mount say other than DEVICE"); }
        memset(&_ffVol, 0, sizeof(_ffVol));
        ok = SSFFSMount(&_ffVol, _ffMem, _ffSectors, _ffKey, _ffKeyLen, &o);
    }
    if ((ok == false) && (_FFIsLoose() == false)) _FFFail("Mount");
    _ffIsMounted = ok;
    if (ok && (_ffMode == FF_NONE) && (o != SSF_FS_OUTCOME_OK)) _FFFail("Mount not OK");
    if (ok) _FFVerify();
}

static void _FFUnmount(void)
{
    if (_ffIsMounted == false) return;
    _FFBegin("Unmount", true);
    if (_FFRnd(2) == 0) SSFFSUnmount(&_ffVol);
    _ffIsMounted = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes the result of a change to state next: what may the volume hold now?                     */
/* --------------------------------------------------------------------------------------------- */
static void _FFTake(const FFState_t *next, bool ok, SSFFSOutcome_t o)
{
    _FFDisarm();
    if (_ffIsVerbose) printf("%u %s %d %d%s\n", _ffStep, _ffCall, (int)ok, (int)o,
                             _ffIsOff ? " cut" : "");
    if (_FFIsLoose())
    {
        if (ok) _ffNow = *next;
        return;
    }
    if (ok)
    {
        _ffNow = *next;
        _ffCands = 0;
        _FFAddCand(next);
        if ((o == SSF_FS_OUTCOME_DEGRADED) && (_ffMode != FF_BAD) && (_ffIsHit == false))
        { _FFFail("DEGRADED without a fault in the call"); }
        /* True and not DEGRADED: both halves are good again */
        _ffIsSettled = (o != SSF_FS_OUTCOME_DEGRADED);
        return;
    }
    if (o == SSF_FS_OUTCOME_DEVICE)
    {
        if ((_ffIsHit == false) && (_ffIsOff == false) && (_ffMode != FF_BAD))
        { _FFFail("DEVICE without a fault in the call"); }
        /* A cut leaves either state. So does a mark that could not be read back (HA03) */
        if (_ffIsOff || (_ffMode == FF_READ)) _FFAddCand(next);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* One step: a write, a remove, a repair, a format or a new mount.                               */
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
    if (what < 55u)
    {
        /* A write; one in six of what is there */
        isSame = (_ffNow.ver[n] != 0) && (_FFRnd(6) == 0);
        v = _ffNow.ver[n];
        if (isSame == false)
        {
            v = _ffNextVer++;
            _ffName[v] = (uint8_t)n;
            _ffLen[v] = _FFRnd((_FFRnd(3) == 0) ? _FFHalf() : SSF_MIN(_FFHalf() / 3u, 400u));
            if (_FFRnd(12) == 0)
            {
                SSFFSStat(&_ffVol, &st);
                _ffLen[v] = (uint32_t)st.maxWriteBytes + _FFRnd(2);
            }
        }
        next.ver[n] = v;
        _FFFill(v, _ffData);
        isFit = (_FFUse(&next) <= _FFHalf());
        _FFArm(ops);
        _FFBegin("WriteFile", false);
        ok = SSFFSWriteFile(&_ffVol, name, _ffData, _ffLen[v], &o);
        if (_ffOps > 0) ops = _ffOps;
        if (_ffMode != FF_CRAFT)
        {
            if ((_FFCount(&next) > SSF_FS_MAX_FILES) && (_FFIsLoose() == false) &&
                (o != SSF_FS_OUTCOME_TOO_MANY_FILES)) _FFFail("TOO_MANY_FILES not given");
            else if ((_FFCount(&next) <= SSF_FS_MAX_FILES) && (_FFIsLoose() == false) &&
                     (isFit == (o == SSF_FS_OUTCOME_FULL))) _FFFail("FULL given or not");
        }
        if ((_ffMode == FF_NONE) && (isSame != (o == SSF_FS_OUTCOME_UNCHANGED)) && ok &&
            (_ffLen[v] > 8u)) _FFFail("UNCHANGED given or not");
        if ((o == SSF_FS_OUTCOME_UNCHANGED) && (_ffOps != 0)) _FFFail("UNCHANGED wrote");
        _FFTake(&next, ok, o);
    }
    else if (what < 75u)
    {
        next.ver[n] = 0;
        _FFArm(ops);
        _FFBegin("Remove", false);
        ok = SSFFSRemove(&_ffVol, name, &o);
        if ((_FFIsLoose() == false) && (o == SSF_FS_OUTCOME_NOT_FOUND) && (_ffNow.ver[n] != 0))
        { _FFFail("NOT_FOUND for a file that is there"); }
        _FFTake(&next, ok, o);
    }
    else if (what < 83u)
    {
        _FFArm(ops);
        _FFBegin("Repair", false);
        ok = SSFFSRepair(&_ffVol, &o);
        _FFTake(&next, ok, o);
    }
    else if (what < 86u)
    {
        /* Format with the key there was: the old volume, or the empty one (HA09) */
        _FFUnmount();
        memset(&next, 0, sizeof(next));
        _FFArm(ops);
        _FFBegin("Format", false);
        ok = SSFFSFormat(_ffMem, _ffSectors, _ffKey, _ffKeyLen, (_ffKey == NULL) ? NULL :
                         _ffKeyBytes, &o);
        _FFTake(&next, ok, o);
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
        /* Loose modes only: start again on a new volume */
        memset(_ffWeak, 0, sizeof(_ffWeak));
        _FFBegin("Format", false);
        if (SSFFSFormat(_ffMem, _ffSectors, _ffKey, _ffKeyLen, (_ffKey == NULL) ? NULL :
                        _ffKeyBytes, &o) == false)
        {
            if (o != SSF_FS_OUTCOME_DEVICE) _FFFail("Format");
            memset(_ffIsUnreadable, 0, sizeof(_ffIsUnreadable));
        }
    }
    /* No weak bits: what was seen is what there is */
    if (_ffMode == FF_CUTS)
    {
        _ffCands = 0;
        _FFAddCand(&_ffNow);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Forges fields of the directories, in one half or alike in both, and makes their CRCs good.    */
/* --------------------------------------------------------------------------------------------- */
static void _FFCraft(void)
{
    static const uint8_t odd[] = { 0, 1, 2, 0x7f, 0x80, 0xfe, 0xff, '/', 'a' };
    uint8_t *dir;
    uint32_t size;
    uint32_t at;
    uint32_t i;
    uint32_t h;

    for (i = 1u + _FFRnd(4); i > 0; i--)
    {
        /* Past the magic; the count and the lengths more often than the rest */
        at = 4u + _FFRnd(SSF_MIN(_FFHalf() - 4u, 44u + (40u * SSF_FS_MAX_FILES)));
        if (_FFRnd(3) == 0) at = 14u + _FFRnd(2);
        if (_FFRnd(3) == 0) at = 44u + (_FFRnd(SSF_FS_MAX_FILES) * 40u) + 16u + _FFRnd(4);
        if (at >= _FFHalf()) continue;
        _ffMem[at] = (_FFRnd(2) == 0) ? odd[_FFRnd(sizeof(odd))] : (uint8_t)_FFRnd(256);
    }
    if (_FFRnd(3) != 0) memcpy(&_ffMem[_FFHalf()], _ffMem, _FFHalf());
    for (h = 0; h < 2u; h++)
    {
        dir = &_ffMem[h * _FFHalf()];
        size = 64u + (40u * ((uint32_t)dir[14] | ((uint32_t)dir[15] << 8)));
        if ((size > _FFHalf()) || (_FFRnd(20) == 0)) continue;
        i = SSFCRC32(dir, size - 4u, SSF_CRC32_INITIAL);
        SSF_PUTU32LE(&dir[size - 4u], i);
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
    memset(&_ffNow, 0, sizeof(_ffNow));
    _ffNextVer = 1u;
    _ffFaultAt = -1;
    _ffReadAt = -1;
    _ffReadCount = 0;
    _ffIsOff = false;
    _ffSectors = (uint16_t)(2u + (2u * _FFRnd(FF_MAX_SECTORS / 2u)));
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
    if (_ffMode == FF_BAD) badAt = 1u + _FFRnd(steps / 2u);
    for (_ffStep = 1u; _ffStep <= steps; _ffStep++)
    {
        if (_ffStep == badAt)
        {
            if (_FFRnd(2) == 0) _ffIsBadSector[_FFRnd(_ffSectors)] = true;
            else
            {
                i = _FFRnd(2) * _FFHalf();
                i += _FFRnd((_FFRnd(2) == 0) ? 200u : _FFHalf());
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
