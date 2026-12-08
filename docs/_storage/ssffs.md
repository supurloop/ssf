# ssffs — Power-Fail-Safe Flash File System

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A small file system for configuration files on NOR flash: SPI NOR or the MCU's own flash. Files
are named, written and read whole, and replaced atomically: after a power cut at any point a
file holds either its old or its new content, never a mix. Every record carries a CRC-32. If
the newest version of a file goes bad, reads fall back to the previous version. Writing
identical data costs no flash operations. Erase counts are kept per sector and reclaim spreads
wear across the volume. Files can optionally be encrypted and authenticated with AES-SIV. The
module uses no heap: all state lives in a caller-owned volume struct.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Encryption](#encryption) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h) (aggregated through `ssfoptions.h`)
- [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssffssim`](ssffssim.md) when `SSF_FS_ENABLE_STORAGE_SIM` is `1` (the default)
- [`ssfaessiv`](../_crypto/ssfaessiv.md), [`ssfhkdf`](../_crypto/ssfhkdf.md) and
  [`ssfcrypt`](../_crypto/ssfcrypt.md) when `SSF_FS_ENABLE_ENCRYPTION` is `1`

<a id="notes"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Notes

- **Volumes.** A volume is `sectorCount` consecutive erase sectors of one device; the app
  chooses the count at `SSFFSFormat()` and gives the same count to `SSFFSMount()`. Sector size
  and program unit are compile-time options shared by every volume in a build. One sector is
  always held in reserve for reclaim, so a volume needs at least 2 sectors and has
  `(sectorCount - 1) x (SSF_FS_SECTOR_SIZE - header)` bytes of capacity (`totalBytes`).
- **Files.** A flat namespace, no directories. Names are 1 to 15 characters from `A-Z a-z 0-9
  . _ -`, compared case-sensitively. An invalid name is a programming error (DBC assert), not
  an outcome. Files are 0 to `SSF_FS_MAX_FILE_SIZE` bytes, at most `SSF_FS_MAX_FILES` per
  volume. There is no append, seek, rename or truncate: a file is always written whole.
- **Atomic replace.** `SSFFSWriteFile()` writes the new version beside the old one, and the
  old version stays the file's content until the new one is complete. A cut, a full volume
  or a device failure leaves the previous content in place.
- **Previous-version fallback.** The index keeps each file's previous version until reclaim
  needs its space. If the newest version fails its CRC when read, `SSFFSReadFile()` returns
  the previous one with the outcome `SSF_FS_OUTCOME_OLDER_VERSION`, so the app can rewrite the
  file. A version that fails authentication on an encrypted volume never falls back (see
  [Encryption](#encryption)).
- **Unchanged writes.** `SSFFSWriteFile()` with data identical to the stored file returns
  `true` with `SSF_FS_OUTCOME_UNCHANGED` and does no program or erase. Apps can write their
  settings unconditionally without wearing the flash.
- **Mount reads only.** `SSFFSMount()` scans every header and slot, builds the RAM index
  and checks the CRCs, but never programs or erases. Mounting a volume after a cut is
  safe. Damaged files never fail Mount: they show up when read.
- **Bit decay.** A bit that flips after a successful write (retention loss, disturb) damages
  at most one file. Every sector header is stored twice, and a remove writes its deletion
  record twice, so a single flipped bit never loses a sector or brings back a removed file.
  A damaged record fails its CRC: the file falls back to its previous version or reads as
  `CORRUPT`, and the space is never programmed over.
- **Reclaim.** Deleted and superseded data is recovered by copying a sector's current
  records into another sector and erasing it. Lazy reclaim runs inside `SSFFSWriteFile()`
  and `SSFFSRemove()` when they need space. `SSFFSReclaim()` runs one step and lets the app
  do this work at idle, so that later writes rarely have to wait for an erase. When reclaim
  needs a fresh sector it takes the erased one with the lowest erase count, and
  `SSFFSStat()` reports the minimum and maximum erase counts. Leveling is dynamic only:
  sectors that are rewritten stay within a few erases of each other, but a sector holding
  only files that never change is not erased, so with cold files `minEraseCount` stays low
  while the other sectors wear.
- **Sizing for replace.** Because replace is atomic, the volume must hold the new copy of a
  file before the old one is released. `SSFFSStat()` reports `maxWriteBytes`: the largest
  file a write can store right now, after any lazy reclaim. See
  [Sizing a volume](#ex-sizing).
- **Flash rules.** Between erases every program unit is programmed at most once, and records
  are padded to `SSF_FS_PROGRAM_UNIT`. The module works on MCU flash with ECC that forbids
  reprogramming a word and on serial NOR with partial-page limits.
- **Errors.** Each call returns `bool` and, through an optional `outcomeOpt`, an
  `SSFFSOutcome_t`. `true` means the call did what its name says; `false` means it did not,
  and the outcome says why. Programming errors (`NULL` pointers, a volume that is not
  mounted, an invalid name) are DBC asserts.

  | Outcome | Returned by | Meaning |
  |---------|-------------|---------|
  | `OK` | all | Done. |
  | `UNCHANGED` | `WriteFile` (true), `Reclaim` (true) | Data already stored; no flash activity. `Reclaim`: nothing to do. |
  | `OLDER_VERSION` | `ReadFile`, `Size` (true) | The newest version is unreadable; the previous version is returned. |
  | `NOT_FOUND` | `ReadFile`, `Size`, `ListNext` (false); `Remove` (true) | No such file (`ListNext`: no more files). |
  | `FULL` | `WriteFile`, `Remove` (false) | Not enough space, even after reclaim. `Remove` only after a device failure has left no erased sector. |
  | `TOO_MANY_FILES` | `WriteFile`, `Mount` (false) | The index holds `SSF_FS_MAX_FILES` files already. |
  | `BUF_TOO_SMALL` | `ReadFile` (false) | Nothing copied; `*readLen` is the file size. |
  | `CORRUPT` | `ReadFile` (false) | The file's content is lost; other files are unaffected. |
  | `AUTH_FAIL` | `ReadFile` (false) | Encrypted file failed authentication; buffer zeroed. |
  | `DEVICE` | `Format`, `WriteFile`, `Remove`, `Reclaim` (false) | A program or erase failed (read-back verify included). |
  | `NOT_FORMATTED` | `Mount` (false) | No valid sector header. |
  | `MISMATCH` | `Mount`, `Format` (false) | The volume was formatted with another geometry or format version. |
  | `KEY` | `Mount` (false) | Key missing for an encrypted volume, wrong, or given for an unencrypted one. |

- **Threads.** With `SSF_CONFIG_ENABLE_THREAD_SUPPORT` set to `1`, each mounted volume has its
  own mutex, held for the whole of every call. Calls on one volume from several threads are
  then safe, and volumes never block each other. Rules:
  - No call may overlap the volume's `SSFFSMount()` or `SSFFSUnmount()`.
  - `SSFFSFormat()` takes no lock: never format a device range while a volume is mounted on
    it.
  - Two volumes on one device share its bus, and the per-volume locks do not serialize it:
    the port must lock the bus (see [Porting](#porting)).
  - Never call from an interrupt handler: every call may block on flash.
  - A `SSFFSWriteFile()` that has to reclaim holds the lock until its erases finish; call
    `SSFFSReclaim()` at idle to keep that rare.
- **Power.** Power may be removed at any time. `SSFFSUnmount()` writes nothing, and every
  `SSFFSWriteFile()` and `SSFFSRemove()` is complete when it returns.

<a id="usage"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Usage

<a id="ex-mount"></a>

**Mount, or format a blank device and mount:**

<!-- doccheck: include ssffs.h -->
```c
#define APP_FS_SECTORS (8u)

static SSFFSVol_t _appVol;

/* Never format on MISMATCH or KEY: that would erase a volume the build or key cannot read. */
bool AppFSStart(void *flashCtx)
{
    SSFFSOutcome_t outcome;

    if (SSFFSMount(&_appVol, flashCtx, APP_FS_SECTORS, NULL, 0, &outcome)) return true;
    if (outcome != SSF_FS_OUTCOME_NOT_FORMATTED) return false;
    if (SSFFSFormat(flashCtx, APP_FS_SECTORS, NULL, 0, &outcome) == false) return false;
    return SSFFSMount(&_appVol, flashCtx, APP_FS_SECTORS, NULL, 0, &outcome);
}
```

<a id="ex-rmw"></a>

**Read, modify and write a configuration file:**

<!-- doccheck: include ssffs.h -->
```c
typedef struct
{
    uint32_t baud;
    uint8_t mode;
} AppCfg_t;

/* Writing the same settings again costs no flash operations (outcome UNCHANGED). */
bool AppCfgSetBaud(SSFFSVol_t *vol, uint32_t baud)
{
    AppCfg_t cfg;
    size_t len = 0;
    SSFFSOutcome_t outcome;

    if ((SSFFSReadFile(vol, "app.cfg", (uint8_t *)&cfg, sizeof(cfg), &len, &outcome) == false) ||
        (len != sizeof(cfg)))
    {
        /* Missing, damaged or from another firmware version: start from defaults */
        cfg.baud = 115200u;
        cfg.mode = 0;
    }
    cfg.baud = baud;
    return SSFFSWriteFile(vol, "app.cfg", (const uint8_t *)&cfg, sizeof(cfg), &outcome);
}
```

<a id="ex-idle"></a>

**Reclaim at idle:**

<!-- doccheck: include ssffs.h -->
```c
bool AppIdleTimeLeft(void);

/* Each step erases at most one sector; stop when there is no more useful work or no time. */
void AppFSIdle(SSFFSVol_t *vol)
{
    bool moreWork = true;

    while (moreWork && AppIdleTimeLeft())
    {
        if (SSFFSReclaim(vol, &moreWork, NULL) == false) break;
    }
}
```

<a id="ex-sizing"></a>

**Sizing a volume.** Atomic replace needs room for a second copy of the file being written,
on top of every file's current version and the reserve sector. As a starting point:

```text
sectors  >= 1 + ceil((sum of all files + largest file + overhead) / D)
overhead  = R x (number of files + 2), plus 16 bytes per file on encrypted volumes,
            plus each file's padding to SSF_FS_PROGRAM_UNIT
D         = SSF_FS_SECTOR_SIZE - H - R - SSF_FS_MIN_EXTENT
H, R      = 74 and 40 bytes at SSF_FS_PROGRAM_UNIT 1; 128 and 64 at 16 (sector header, record)
```

D allows, in every sector, for one more record and a gap below `SSF_FS_MIN_EXTENT`: a file
larger than one sector's free space is split into extents, each with its own R-byte record,
and a piece smaller than the minimum extent goes to a fresh sector. Against random sets of up
to 12 files, rewritten at random, the formula was never short and was one sector more than
needed about a quarter of the time. Check the result on the host before choosing: load the
worst-case set of files into an `ssffssim` volume, then confirm that `maxWriteBytes` still
covers the largest file:

<!-- doccheck: include ssffs.h -->
```c
#define APP_LARGEST_FILE (2048u)

/* True if the largest file can still be replaced, after any reclaim a write would run. */
bool AppFSCanReplaceLargest(SSFFSVol_t *vol)
{
    SSFFSStat_t stat;

    SSFFSStat(vol, &stat);
    return stat.maxWriteBytes >= APP_LARGEST_FILE;
}
```

<a id="encryption"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Encryption

With `SSF_FS_ENABLE_ENCRYPTION` set to `1`, a volume formatted with a key encrypts every file.
Encryption is chosen per volume at `SSFFSFormat()`. A build can hold both encrypted and
unencrypted volumes.

- **Construction.** Each file is sealed with AES-256-SIV
  ([RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)) with the file name as associated
  data. The 16-byte tag is stored in front of the ciphertext, and the CRC-32s cover the
  stored bytes. Mount, reclaim and decay detection therefore work without the key. SIV is
  deterministic: it needs no nonce, random number generator or counter, so torn writes
  and retries cannot weaken it.
- **Keys.** The app passes its 32-byte key to `SSFFSFormat()` and `SSFFSMount()`. HKDF-SHA256
  derives the AES-SIV key and an 8-byte key check value. The check value is stored in every
  sector header, so a wrong key fails `SSFFSMount()` with `SSF_FS_OUTCOME_KEY` instead of
  making every file fail later. The key itself is never written to flash. The volume holds
  only the derived key, and `SSFFSUnmount()` or a failed `SSFFSMount()` zeroes it.
- **Reads.** `SSFFSReadFile()` checks the CRCs, then the tag, and decrypts in place. A tag that
  fails returns `false` with `SSF_FS_OUTCOME_AUTH_FAIL`, with the buffer zeroed. The read
  does not fall back to the previous version, so a forged newest version cannot reveal an
  older one. Tags are checked only on read; Mount checks CRCs only.
- **Unchanged writes.** The tag works as a quick reject. When the tags match, the stored bytes
  are compared in full with the ciphertext the write would produce, so a damaged or forged
  version is always rewritten.
- **Sizes.** Size, list and stat figures are plaintext sizes; each file uses 16 more bytes of
  flash.
- **What is protected:** file contents (confidential and authenticated), and the binding of
  contents to the file name: a record moved to another name fails authentication.
- **What is not:** file names, sizes and how often files change are visible. A copy of an
  older version replayed onto the flash is not detected (no rollback protection). There is
  no secure delete: superseded ciphertext stays until its sector is erased. There is no
  key rotation: to change the key, read the files, format with the new key, and write them
  back.

<!-- doccheck: include ssffs.h -->
```c
/* The key comes from the app's secure storage; ssffs copies what it needs and zeroes it at */
/* Unmount. A wrong key fails here with SSF_FS_OUTCOME_KEY. */
bool AppSecureFSStart(SSFFSVol_t *vol, void *flashCtx, const uint8_t key[SSF_FS_KEY_SIZE])
{
    SSFFSOutcome_t outcome;

    return SSFFSMount(vol, flashCtx, 8u, key, SSF_FS_KEY_SIZE, &outcome);
}
```

<a id="porting"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Porting

By default (`SSF_FS_ENABLE_STORAGE_SIM` `1`) the module runs on [`ssffssim`](ssffssim.md),
a RAM NOR simulator. On a target, set `SSF_FS_ENABLE_STORAGE_SIM` to `0` and define three
macros where `ssffs.c` sees them, for example below that option in `_opt/ssffs_opt.h`:

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_FS_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)` | The read failed: bus error or uncorrectable ECC. |
| `bool SSF_FS_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)` | The program failed. |
| `bool SSF_FS_PORT_ERASE(void *ctx, uint32_t offset)` | The erase failed. |

- **`ctx`** is the pointer the app passed to `SSFFSFormat()` and `SSFFSMount()`, stored in
  the volume. Use it to tell volumes and devices apart.
- **`offset`** is a byte offset within the volume, from 0 to `sectorCount x
  SSF_FS_SECTOR_SIZE - 1`. The port adds the volume's base address. Erase offsets are
  sector-aligned. Program offsets and lengths are multiples of `SSF_FS_PROGRAM_UNIT`.
- **Blocking.** Every call blocks until the operation is done. Kick the watchdog inside long
  erases.
- **Page splitting is the port's job.** A program can be any unit-aligned length. On serial
  NOR whose page program wraps at a page boundary (typically 256 bytes), split the call at
  the boundaries.
- **ECC errors must not fault.** On parts where an uncorrectable ECC error raises a bus fault
  or NMI (common on MCU flash), catch it, for example through the flash controller's ECC
  status, and return `false`. The file system treats an unreadable record as invalid and
  unreadable file data as `CORRUPT` for that file only. A cut during a program can leave a
  unit with bad ECC, and Mount must be able to read past it.
- **No verify needed.** The file system reads back every program and erase itself.
- **Shared bus.** If two volumes share one device, or the flash shares a bus with other
  drivers, the port must lock the bus: each volume's lock covers only that volume.
- **Geometry.** `SSF_FS_SECTOR_SIZE` must equal the erase size the port erases at, and
  `SSF_FS_PROGRAM_UNIT` must be the device's smallest program unit (or a multiple of it, up
  to 16). Mount fails with `SSF_FS_OUTCOME_MISMATCH` on a volume formatted under other
  settings.

<!-- doccheck: include ssffs.h -->
```c
/* In the port: the volume starts at APP_FS_BASE on an SPI NOR with 256-byte pages. */
bool AppNorRead(uint32_t addr, uint8_t *buf, size_t len);
bool AppNorPageProgram(uint32_t addr, const uint8_t *data, size_t len);
bool AppNorEraseSector(uint32_t addr);

#define APP_FS_BASE (0x00100000ul)
#define APP_NOR_PAGE (256u)

bool AppFSPortRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    (void)ctx;
    return AppNorRead(APP_FS_BASE + offset, buf, len);
}

bool AppFSPortProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint32_t addr = APP_FS_BASE + offset;
    size_t chunk;

    (void)ctx;
    while (len > 0)
    {
        /* Never cross a page boundary */
        chunk = APP_NOR_PAGE - (addr % APP_NOR_PAGE);
        if (chunk > len) chunk = len;
        if (AppNorPageProgram(addr, data, chunk) == false) return false;
        addr += (uint32_t)chunk;
        data += chunk;
        len -= chunk;
    }
    return true;
}

bool AppFSPortErase(void *ctx, uint32_t offset)
{
    (void)ctx;
    return AppNorEraseSector(APP_FS_BASE + offset);
}

/* And where ssffs.c sees them, with SSF_FS_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_FS_PORT_READ(ctx, offset, buf, len) AppFSPortRead(ctx, offset, buf, len)
 *   #define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) AppFSPortProgram(ctx, offset, data, len)
 *   #define SSF_FS_PORT_ERASE(ctx, offset) AppFSPortErase(ctx, offset)
 */
```

<a id="configuration"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Configuration

Options live in [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h); each may also be set with `-D`.
`SSF_FS_SECTOR_SIZE` and `SSF_FS_PROGRAM_UNIT` (and `SSF_FS_NAME_MAX_LEN`, fixed at 15) are
recorded in every sector header: changing them makes existing volumes fail Mount with
`MISMATCH`.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FS_SECTOR_SIZE` | `4096` | Erase sector size, 512 to 32768 bytes, a multiple of the program unit. |
| `SSF_FS_PROGRAM_UNIT` | `1` | Smallest program unit: 1, 2, 4, 8 or 16 bytes. Records are padded to it. |
| `SSF_FS_MAX_SECTORS` | `32` | Most sectors in any volume; sizes `SSFFSVol_t` (16 bytes each) and `SSFFSStat()`'s stack. |
| `SSF_FS_MAX_FILES` | `32` | Most files in any volume; sizes the RAM index in `SSFFSVol_t`. |
| `SSF_FS_MAX_FILE_SIZE` | `12288` | Largest file in bytes. Also sets the most extents per file, so it sizes each index entry. |
| `SSF_FS_MIN_EXTENT` | `256` | Smallest piece of a file started in a partly used sector; below it a fresh sector is opened. |
| `SSF_FS_WORK_BUF_SIZE` | `64` | Stack buffer for chunked reads, compares and copies; a multiple of the program unit. Larger is faster, uses more stack. |
| `SSF_FS_ENABLE_ENCRYPTION` | `0` | `1` compiles in AES-SIV encryption and its dependencies (`1` in the unit-test build). |
| `SSF_FS_ENABLE_STORAGE_SIM` | `1` | `1` uses [`ssffssim`](ssffssim.md) as the port; `0` uses the `SSF_FS_PORT_*` macros. |
| `SSF_FS_SIM_MAX_UNREADABLE` | `8` | `ssffssim` only: units it can mark unreadable at once. |
| `SSF_FS_EXHAUSTIVE_UNIT_TEST` | `0` | Unit test only: `1` runs the decay test on every bit of its volume (slow). |
| `SSF_FS_ENDURANCE_TEST` | `0` | Unit test only: `1` runs the long endurance test and prints its wear report (slow). |

<a id="resources"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 11–12 KB | — | 0.8–2.5 KB | — |

- Levers: the low end is `SSF_FS_ENABLE_ENCRYPTION` `0`, `SSF_FS_MAX_SECTORS` `4`,
  `SSF_FS_MAX_FILES` `8`. The high end is encryption on, 32 sectors and 32 files. Encryption
  adds about 1 KB here, plus AES-SIV, AES-CMAC, AES-CTR, HKDF, HMAC and SHA-2 in their own
  rows.
- Peak stack is ssffs's own: add your port's program call. At the low end the peak is
  `SSFFSWriteFile()` running reclaim (832 B); with 32 files it is `SSFFSMount()` (1.2 KB, a
  20-byte scratch per file while versions are resolved). With encryption it is
  `SSFFSFormat()` and `SSFFSMount()` deriving keys through HKDF (2.5 KB). Static analysis
  takes the SHA-512 path of HMAC there; the SHA-256 path used is shallower.
- With `ssffssim` as the port, its program path adds about 580 B (its PRNG draws torn-write
  patterns): the repository's measurement of that build
  ([`ranges.py`](../../tools/stack-usage/ranges.py)) is 1.4–2.5 KB.
- `SSFFSStat()` copies the per-sector state onto the stack: 16 bytes x `SSF_FS_MAX_SECTORS`.
- `SSFFSVol_t` is caller-owned: about 24 + 84 x `SSF_FS_MAX_FILES` + 16 x `SSF_FS_MAX_SECTORS`
  bytes on Cortex-M4 with the default file and sector sizes, plus 72 with encryption and a
  mutex with thread support. That is 760 B at the low end and 3.2 KB at the high end. An
  index entry is 84 bytes because it holds the current and previous version's extent lists,
  up to `(SSF_FS_MAX_FILE_SIZE + 16) / (SSF_FS_SECTOR_SIZE - 114) + 2` extents each (5 with
  the defaults, at `SSF_FS_PROGRAM_UNIT` 1).

<a id="api-summary"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_FS_NAME_MAX_LEN` | Constant | `15`, most characters in a file name |
| `SSF_FS_KEY_SIZE` | Constant | `32`, the volume key size |
| `SSF_FS_TAG_SIZE` | Constant | `16`, flash bytes added to each file on encrypted volumes |
| `SSF_FS_MIN_SECTORS` | Constant | `2`, the smallest volume |
| `SSFFSOutcome_t` | Enum | Call outcome; see the table in [Notes](#notes) |
| `SSFFSStat_t` | Struct | Space, file count and wear figures from `SSFFSStat()` |
| `SSFFSVol_t` | Struct | A mounted volume; caller-owned, fields private |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-mount) | [`bool SSFFSFormat(ctxOpt, sectorCount, keyOpt, keyLen, outcomeOpt)`](#ssffsformat) | Create an empty volume |
| [e.g.](#ex-mount) | [`bool SSFFSMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, outcomeOpt)`](#ssffsmount) | Mount a volume |
| [e.g.](#ssffsunmount) | [`void SSFFSUnmount(vol)`](#ssffsunmount) | Unmount a volume |
| [e.g.](#ex-sizing) | [`void SSFFSStat(vol, stat)`](#ssffsstat) | Space, file count and wear figures |
| [e.g.](#ex-rmw) | [`bool SSFFSReadFile(vol, nameStr, buf, bufSize, readLen, outcomeOpt)`](#ssffsreadfile) | Read a whole file |
| [e.g.](#ex-rmw) | [`bool SSFFSWriteFile(vol, nameStr, data, dataLen, outcomeOpt)`](#ssffswritefile) | Create or atomically replace a file |
| [e.g.](#ssffssize) | [`bool SSFFSSize(vol, nameStr, fileLen, outcomeOpt)`](#ssffssize) | Size of a file |
| [e.g.](#ssffsremove) | [`bool SSFFSRemove(vol, nameStr, outcomeOpt)`](#ssffsremove) | Delete a file |
| [e.g.](#ssffslistnext) | [`bool SSFFSListNext(vol, nameStr, nameStrSize, fileLenOpt, outcomeOpt)`](#ssffslistnext) | Next file name in sorted order |
| [e.g.](#ex-idle) | [`bool SSFFSReclaim(vol, moreWorkOpt, outcomeOpt)`](#ssffsreclaim) | One reclaim step |

<a id="function-reference"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Function Reference

<a id="ssffsformat"></a>

### [↑](#functions) [`bool SSFFSFormat()`](#functions)

```c
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 SSFFSOutcome_t *outcomeOpt);
```

Creates an empty volume on `sectorCount` sectors. It works on the device directly, needs no
volume struct, and leaves nothing mounted: call `SSFFSMount()` afterwards. Erase counts from
valid existing headers are kept, so a reformat does not hide wear. Format writes a new format
generation. A cut before the first new header leaves the old volume intact. A cut after it
leaves the new, empty volume, which Mount accepts; old sectors are then erased by reclaim.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctxOpt` | in | `void *` | Port context. With `ssffssim`, the `SSFFSSim_t *`, whose geometry must match the build and hold at least `sectorCount` sectors. |
| `sectorCount` | in | `uint16_t` | `SSF_FS_MIN_SECTORS` to `SSF_FS_MAX_SECTORS`. |
| `keyOpt` | in | `const uint8_t *` | `NULL` for an unencrypted volume, else the `SSF_FS_KEY_SIZE`-byte key (needs `SSF_FS_ENABLE_ENCRYPTION` `1`). |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE`. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK` if formatted. `false` with `DEVICE` (a program or erase failed;
format again) or `MISMATCH` (the format generation counter is exhausted).

<a id="ssffsmount"></a>

### [↑](#functions) [`bool SSFFSMount()`](#functions)

```c
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOpt);
```

Reads the volume and builds the RAM index in `*vol`; programs and erases nothing. Damaged files
do not fail Mount. On failure `*vol` is zeroed (no key material is left) and may be passed to
`SSFFSMount()` again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | out | `SSFFSVol_t *` | Volume to mount. Must not be `NULL` or already mounted. |
| `ctxOpt` | in | `void *` | Port context, as for `SSFFSFormat()`. |
| `sectorCount` | in | `uint16_t` | The count given to `SSFFSFormat()`. |
| `keyOpt` | in | `const uint8_t *` | `NULL` for an unencrypted volume, else the key the volume was formatted with. |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE`. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK` if mounted. `false` with `NOT_FORMATTED`, `MISMATCH`, `KEY` or
`TOO_MANY_FILES` (the volume holds more names than `SSF_FS_MAX_FILES`).

<a id="ssffsunmount"></a>

### [↑](#functions) [`void SSFFSUnmount()`](#functions)

```c
void SSFFSUnmount(SSFFSVol_t *vol);
```

Releases the volume's lock and zeroes `*vol`, key material included. Writes nothing; it is not
needed before power-off. No other call on the volume may be running.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in-out | `SSFFSVol_t *` | A mounted volume. |

**Returns:** Nothing.

<!-- doccheck: include ssffs.h -->
```c
void AppFSStop(SSFFSVol_t *vol)
{
    SSFFSUnmount(vol);
}
```

<a id="ssffsstat"></a>

### [↑](#functions) [`void SSFFSStat()`](#functions)

```c
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *stat);
```

Fills `*stat`:

| Field | Description |
|-------|-------------|
| `totalBytes` | Data capacity: all sectors but the reserve, less their headers. |
| `freeBytes` | Writable now without reclaim (plaintext bytes on encrypted volumes). |
| `reclaimableBytes` | Space reclaim can recover: superseded and deleted data, sectors waiting for erase. |
| `maxWriteBytes` | The largest file `SSFFSWriteFile()` can store now, counting the reclaim it would run. Exact. `0` can also mean no file fits at all, since a 0-byte file still needs a record. |
| `fileCount`, `maxFiles` | Files on the volume, and `SSF_FS_MAX_FILES`. |
| `minEraseCount`, `maxEraseCount` | Lowest and highest sector erase counts. |
| `needsEraseSectors` | Sectors waiting for erase. |
| `excludedSectors` | Sectors whose erase failed; unused until the next Mount. A growing count means the device is wearing out. |
| `encrypted` | `true` on an encrypted volume. |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | A mounted volume. |
| `stat` | out | `SSFFSStat_t *` | Receives the figures. Must not be `NULL`. |

**Returns:** Nothing.

<a id="ssffsreadfile"></a>

### [↑](#functions) [`bool SSFFSReadFile()`](#functions)

```c
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *buf, size_t bufSize,
                   size_t *readLen, SSFFSOutcome_t *outcomeOpt);
```

Reads the whole file. Every CRC is checked (and on an encrypted volume the tag) before `true`
is returned. If the newest version fails its CRC, the previous version is read instead and the
file is marked as in fallback until it is rewritten.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | A mounted volume. |
| `nameStr` | in | `const char *` | A valid file name. |
| `buf` | out | `uint8_t *` | Receives the file. Zeroed (the file's length) on `CORRUPT` and `AUTH_FAIL`. Must not be `NULL`. |
| `bufSize` | in | `size_t` | Size of `buf`. |
| `readLen` | out | `size_t *` | Receives the file size, also with `BUF_TOO_SMALL`. Must not be `NULL`. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`, or `OLDER_VERSION` when the previous version was returned.
`false` with `NOT_FOUND`, `BUF_TOO_SMALL` (nothing copied), `CORRUPT` (no readable version) or
`AUTH_FAIL`.

<a id="ssffswritefile"></a>

### [↑](#functions) [`bool SSFFSWriteFile()`](#functions)

```c
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOpt);
```

Creates the file or replaces it atomically. It runs lazy reclaim first if the volume needs
space. Identical data is detected and nothing is written; a file in fallback is always
rewritten. On `false` the file keeps its previous content.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | A mounted volume. |
| `nameStr` | in | `const char *` | A valid file name. |
| `data` | in | `const uint8_t *` | File content. Must not be `NULL`, even when `dataLen` is 0. |
| `dataLen` | in | `size_t` | 0 to `SSF_FS_MAX_FILE_SIZE`. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`, or `UNCHANGED` when the data was already stored. `false` with
`FULL` (more than `maxWriteBytes`), `TOO_MANY_FILES` (a new name with the index full) or
`DEVICE`.

<a id="ssffssize"></a>

### [↑](#functions) [`bool SSFFSSize()`](#functions)

```c
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLen,
               SSFFSOutcome_t *outcomeOpt);
```

Returns the size of the file from the RAM index, without reading flash.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | A mounted volume. |
| `nameStr` | in | `const char *` | A valid file name. |
| `fileLen` | out | `size_t *` | Receives the size. Must not be `NULL`. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`, or `OLDER_VERSION` for a file in fallback (the size is that of
the version a read returns). `false` with `NOT_FOUND`.

<!-- doccheck: include ssffs.h -->
```c
bool AppFSExists(SSFFSVol_t *vol, const char *nameStr)
{
    size_t len;

    return SSFFSSize(vol, nameStr, &len, NULL);
}
```

<a id="ssffsremove"></a>

### [↑](#functions) [`bool SSFFSRemove()`](#functions)

```c
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOpt);
```

Deletes the file by writing a small deletion record and its copy; the file's space is recovered
by reclaim. Removing a missing file programs nothing.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | A mounted volume. |
| `nameStr` | in | `const char *` | A valid file name. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`, or `NOT_FOUND` when there was no such file. `false` with `FULL`
or `DEVICE` (the file is still there). If only the copy of the deletion record fails, the file
is removed and the call returns `true`; reclaim rewrites the pair later.

A full volume does not stop deletes: when reclaim cannot make room for the deletion record, it
goes in the reserve sector, and the next write's reclaim (or `SSFFSReclaim()`) restores the
reserve from the space the delete freed. `FULL` is left only for a volume that a device failure
has left with no erased sector.

<!-- doccheck: include ssffs.h -->
```c
bool AppFactoryReset(SSFFSVol_t *vol)
{
    return SSFFSRemove(vol, "app.cfg", NULL);
}
```

<a id="ssffslistnext"></a>

### [↑](#functions) [`bool SSFFSListNext()`](#functions)

```c
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStr, size_t nameStrSize, size_t *fileLenOpt,
                   SSFFSOutcome_t *outcomeOpt);
```

Finds the file whose name follows `nameStr` in byte order. Start with an empty string. The
cursor is the name itself, so files added or removed between calls never make the listing
skip or repeat a file that stays.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | A mounted volume. |
| `nameStr` | in-out | `char *` | In: `""` or the previous name. Out: the next name. Must not be `NULL`. |
| `nameStrSize` | in | `size_t` | Size of `nameStr`; at least `SSF_FS_NAME_MAX_LEN + 1`. |
| `fileLenOpt` | out | `size_t *` | Receives the file's size. May be `NULL`. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK` and the next name. `false` with `NOT_FOUND` after the last file.

<!-- doccheck: include ssffs.h -->
```c
/* Returns the total size of all files. */
size_t AppFSUsed(SSFFSVol_t *vol)
{
    char name[SSF_FS_NAME_MAX_LEN + 1] = "";
    size_t len;
    size_t total = 0;

    while (SSFFSListNext(vol, name, sizeof(name), &len, NULL)) total += len;
    return total;
}
```

<a id="ssffsreclaim"></a>

### [↑](#functions) [`bool SSFFSReclaim()`](#functions)

```c
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOpt, SSFFSOutcome_t *outcomeOpt);
```

Runs one reclaim step, the same kind `SSFFSWriteFile()` runs when it needs space. Steps in
priority order: erase a sector waiting for erase; free an index entry held by a deletion
record, when the index is full; copy out the best victim sector while fewer than two sectors
are erased. One step erases at most one sector.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | A mounted volume. |
| `moreWorkOpt` | out | `bool *` | Receives `true` if another call would do useful work. May be `NULL`. |
| `outcomeOpt` | out | `SSFFSOutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK` (a step ran) or `UNCHANGED` (nothing to do). `false` with
`DEVICE`.
