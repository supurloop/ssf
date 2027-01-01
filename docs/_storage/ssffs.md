# ssffs — Power-Fail-Safe Flash File System

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A small file system for configuration files that change rarely, on NOR flash. The region is split
into two halves that each hold every file; a change writes one half, then the other, so a power
cut leaves either the old or the new files. Optional AES-SIV encryption; no heap.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Encryption](#encryption) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [Flash Layout](#layout) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h)
- [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssffssim`](ssffssim.md) when `SSF_FS_ENABLE_STORAGE_SIM` is `1` (the default)
- [`ssfaessiv`](../_crypto/ssfaessiv.md), [`ssfaescmac`](../_crypto/ssfaescmac.md),
  [`ssfhkdf`](../_crypto/ssfhkdf.md), [`ssfcrypt`](../_crypto/ssfcrypt.md) when
  `SSF_FS_ENABLE_ENCRYPTION` is `1` (the default)

<a id="notes"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Notes

- **Volume:** `sectorCount` consecutive erase sectors of one device, an even number; pass the same
  count to `SSFFSFormat()` and `SSFFSMount()`. Half 0 is the first half of them, half 1 the rest.
  Typical: 16 sectors of 64 KB, 512 KB for the files.
- **Files:** flat namespace; names are 1 to 15 characters from `A-Z a-z 0-9 . _ -`,
  case-sensitive. No append, seek, rename or truncate. An invalid name traps (`SSF_REQUIRE`).
  Files are packed: several share a sector, and one may span several.
- <a id="change"></a>**A change** (`SSFFSWriteFile()`, `SSFFSRemove()`, `SSFFSRepair()`) rewrites both
  halves. The half that is not the source is erased and gets all files, its directory and, once all
  of that has been read back, its confirm mark. From then on the change is made. The same is then
  done to the other half.
- **Power** may be removed at any time. After a cut in a change, every file is as before it or
  as after it, never a mix. Once the call has returned `true`, the change stays.
- **Which half is used:** the one whose files are all good; then the one with its mark; then the
  newer; then half 0. Mount, each change and Repair all choose this way; there is no other recovery.
- **Decay:** one flipped bit or one unreadable program unit, anywhere, loses nothing: the other half
  has a good copy, and the next change or Repair restores the second.
- **`DEGRADED`** comes with `true`: the call did what was asked, but one good copy is all there is.
  Call [`SSFFSRepair()`](#ssffsrepair), or make any change. Call Repair now and then, too, on a device
  that seldom writes, so that decay is found while the other copy is good.
- **Unchanged writes:** writing the content a file already has does no program or erase
  (`UNCHANGED`), so settings can be written unconditionally. If the halves do not match it repairs
  them first (`OK`).
- **Damaged content** is never returned as good: each read checks the file's CRC, and its tag on an
  encrypted volume. If one copy fails, the other is read. Without a key, heavy damage passes a
  CRC-32 about once in 2^32; one flipped bit is always found.
- **A file damaged in both halves** reads `CORRUPT` until it is written again. It does not hinder the
  other files: a change copies it as it is.
- **Mount reads only**, so mounting after a cut is safe.
- **Time:** a call blocks until both halves are written. Each change erases every sector in use once.
  Estimates for SPI NOR with 64 KB sectors (erase 0.15 s typical, 2 s at worst), plus programming:

  | Files in all | Erases | Typical | Worst |
  |--------------|--------|---------|-------|
  | Under about 60 KB | 2 | 0.3 s | 4 s |
  | 512 KB of a 1 MB region | 16 | 2.4 s | 32 s |

  Each change, and each `UNCHANGED`, also reads all that is in use, in both halves.
- **Wear:** nothing spreads it. NOR rated for 100,000 erases takes about 100,000 changes, of
  any file. Not for data that changes all the time: use [`ssffsr`](ssffsr.md) for logs.
- <a id="limits"></a>**Limits:**
  - *Half the region.* All files and the directory must fit one half
    ([Sizing a volume](#ex-sizing)).
  - *Two cuts.* A cut can leave weak bits, which read differently from one time to the next. If a
    second cut, or a failed operation, comes before any change or Repair has returned `true`, files
    can be lost, possibly all. Call `SSFFSRepair()` after Mount returns `DEGRADED`.
  - *Two other faults.* Between a cut or `DEGRADED` and the next complete change there is one copy:
    decay in it can lose a file or go back to the state before. Decay of the same file in both halves
    loses that file. If it hits different files, one in each half, both still read, but the next
    change, whichever file it writes, can lose one of them. And if the one good half reads wrong
    during a Mount, that gives `NOT_FORMATTED`, and a Format then loses every file: on a device that
    had files, mount once more before you format.
  - *A sector that is bad for good* makes the volume read-only: every file still reads, and changes
    return `DEVICE`. If the sector is in the half written second, the first change returns `true`
    with `DEGRADED`.
  - *A file that cannot be read at all* (flash with ECC), in both halves: changes to other files
    return `DEVICE` until that file is written or removed. A short failure looks the same.
  - *A build with other geometry* that formats over the volume does not keep the old one
    through a cut.
- **Damaged and crafted flash** never makes a call read or write outside the volume object, its stack,
  the caller's buffers or the volume's flash range.
- **Errors:** calls return `bool`, and the reason through the optional `outcomeOutOpt`.
  `NULL` pointers, an unmounted volume or an invalid name trap via `SSF_REQUIRE`.

  | Outcome | Returned by | Meaning |
  |---------|-------------|---------|
  | `OK` | all | Done. After a change, both halves are good |
  | `UNCHANGED` | `WriteFile`, `Repair` (true) | Content already stored, both halves good; nothing written |
  | `DEGRADED` | `Format`, `Mount`, `ReadFile`, `WriteFile`, `Remove`, `Repair` (true) | Done, but only one good copy is left: call `SSFFSRepair()`. `ReadFile`: the file came from the second copy |
  | `NOT_FOUND` | `ReadFile`, `Size`, `ListNext` (false); `Remove` (true) | No such file (`ListNext`: no more files) |
  | `FULL` | `WriteFile` (false) | The files would not fit one half; nothing written |
  | `TOO_MANY_FILES` | `WriteFile`, `Mount` (false) | `WriteFile`: already `SSF_FS_MAX_FILES` files. `Mount`: the volume has more files than this build's `SSF_FS_MAX_FILES` |
  | `BUF_TOO_SMALL` | `ReadFile` (false) | `bufOut` not written; `*readLenOut` is the file size |
  | `CORRUPT` | `ReadFile` (false) | The file is damaged in both halves; other files are not affected |
  | `AUTH_FAIL` | `ReadFile` (false) | The file failed authentication in both halves: the flash was altered |
  | `DEVICE` | `Format`, `Mount`, `ReadFile`, `WriteFile`, `Remove`, `Repair` (false) | A read, program or erase failed. The change is not made, now or later; call again. One exception: if the confirm mark landed but could not be read back, the change shows at a later Mount. `Mount`: the flash does not answer; try again, never format on it |
  | `NOT_FORMATTED` | `Mount` (false) | Neither half has a directory |
  | `MISMATCH` | `Mount` (false) | Formatted with another sector size, program unit, sector count or format version. One exception: a `sectorCount` smaller than `Format` had gives `NOT_FORMATTED` if the directory does not fit that smaller half (over 11 files at 512-byte sectors, over 1,636 at 64 KB) |
  | `KEY` | `Mount` (false) | Key missing, wrong, or given for an unencrypted volume; or the directories of an encrypted volume were altered |

- **Threads** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`): each mounted volume has its own mutex,
  held for the whole call, so one volume can be used from several threads.
  - No call may overlap the volume's `SSFFSMount()` or `SSFFSUnmount()`. Calls on different
    volumes may overlap, `SSFFSMount()` included.
  - `SSFFSFormat()` takes no lock: never format a range a volume is mounted on.
  - Two volumes on one device: the port must lock the bus ([Porting](#porting)).
  - Never call from an interrupt handler: calls wait for programs and erases.
- **No DBC in per-field and per-byte helpers:** `_SSFFSPut`, `_SSFFSGet`, `_SSFFSIsAll`,
  `_SSFFSWipeStack`, `_SSFFSIsNameValid` and `_SSFFSIsKeyValid` run once per field or byte for callers that
  have already checked their parameters, or take any value and are what the public functions check
  their arguments with.

<a id="usage"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Usage

**Mount, or format a blank device and mount:**

<!-- doccheck: include ssffs.h -->
```c
#define APP_FS_SECTORS (16u)

static SSFFSVol_t _appVol;

/* Format only on NOT_FORMATTED: on MISMATCH or KEY it would erase a volume the build or key */
/* cannot read, and DEVICE is a flash that did not answer.                                   */
bool AppFSStart(void *flashCtx)
{
    SSFFSOutcome_t outcome;

    if (SSFFSMount(&_appVol, flashCtx, APP_FS_SECTORS, NULL, 0, &outcome) == false)
    {
        if (outcome != SSF_FS_OUTCOME_NOT_FORMATTED) return false;
        if (SSFFSFormat(flashCtx, APP_FS_SECTORS, NULL, 0, NULL, &outcome) == false) return false;
        if (SSFFSMount(&_appVol, flashCtx, APP_FS_SECTORS, NULL, 0, &outcome) == false)
        { return false; }
    }
    /* Only one good copy, as after a power cut in a write? Make the second again */
    if (outcome == SSF_FS_OUTCOME_DEGRADED) (void)SSFFSRepair(&_appVol, NULL);
    return true;
}
```

**Read, modify and write a configuration file:**

<!-- doccheck: include ssffs.h -->
```c
typedef struct
{
    uint32_t baud;
    uint8_t mode;
} AppCfg_t;

bool AppCfgSetBaud(SSFFSVol_t *vol, uint32_t baud)
{
    AppCfg_t cfg;
    size_t len = 0;
    SSFFSOutcome_t outcome;
    bool isRead;

    isRead = SSFFSReadFile(vol, "app.cfg", (uint8_t *)&cfg, sizeof(cfg), &len, &outcome);
    /* A flash that did not answer may still hold a good file: do not write over it */
    if ((isRead == false) && (outcome == SSF_FS_OUTCOME_DEVICE)) return false;
    if ((isRead == false) || (len != sizeof(cfg)))
    {
        /* Missing, damaged or from another firmware version: start from defaults */
        cfg.baud = 115200u;
        cfg.mode = 0;
    }
    cfg.baud = baud;
    return SSFFSWriteFile(vol, "app.cfg", (const uint8_t *)&cfg, sizeof(cfg), &outcome);
}
```

<a id="ex-sizing"></a>

**Sizing a volume.** All files must fit one half at once, with the directory. Nothing else takes
room, and a replace needs no spare space:

```text
half      = P(64 + 40 x files) + PU + sum of P(size of each file)
sectors   = 2 x ceil(half / SSF_FS_SECTOR_SIZE)
P(n)      = n padded to SSF_FS_PROGRAM_UNIT (PU)
```

32 files of 1,000 bytes take 33.3 KB: two sectors of 64 KB, one for each half.

<a id="encryption"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Encryption

With `SSF_FS_ENABLE_ENCRYPTION` `1`, the default, a volume formatted with a key encrypts every file;
encrypted and unencrypted volumes can coexist.

- **Construction:** AES-256-SIV ([RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)) with the
  file name as associated data. SIV needs no nonce or RNG. The directory, with every name, length,
  CRC and SIV tag in it, carries a 16-byte AES-256-CMAC
  ([RFC 4493](https://www.rfc-editor.org/rfc/rfc4493)). The space for the tags is there on
  unencrypted volumes too. CRCs cover the stored bytes.
- **Keys:** pass the 32-byte key to `SSFFSFormat()` and `SSFFSMount()`, and 16 random salt
  bytes to `SSFFSFormat()` (a hardware RNG or seeded [`ssfprng`](../_crypto/ssfprng.md)).
  HKDF-SHA256 derives the SIV key, the directory key and a key check value from the key and the
  salt. The directory stores the salt and the check value; a wrong key fails Mount with `KEY`. The
  key is never written to flash; the derived keys in the volume are zeroed by `SSFFSUnmount()`
  or a failed Mount, and no key, derived key or decrypted data is left on the stack when a call
  returns. Compilers also spill key words where no wipe in the source reaches, so the calls on an
  encrypted volume that use a key zero [`SSF_FS_STACK_WIPE_SIZE`](#configuration) bytes of dead
  stack before they return. `0` turns that off. CPU registers are not cleared.
- **Give each device, and each volume on it, a key of its own:** a whole image of another volume
  under the same key mounts and reads.
- **Reads:** if the tag fails in both halves `SSFFSReadFile()` returns `AUTH_FAIL` with the whole
  buffer zeroed.
- **Protected:** file contents (confidential and authenticated) and their binding to the name; the
  set of files, their names and sizes, against forgery. Files of two states cannot be mixed.
- **Not protected:**
  - Names, sizes and the number of changes are visible, and whether two contents under one
    name are equal (SIV is deterministic).
  - Replay of a whole older image of the volume (no rollback protection).
  - Destroying files, one half at a time or all.
  - Removed or replaced ciphertext stays until its sector is erased, past the end of the files for
    as long as the files do not grow there (no secure delete).
  - A Mount without the key: it checks no tags (see the example).
- **Timing:** no branch depends on the key or file content, and the time of a write shows whether
  the content is what is stored (`UNCHANGED`), but not where it differs.
  [`ssfaes`](../_crypto/ssfaes.md) uses table lookups: on a part with a data or flash cache, the
  time of a call can vary slightly with the key and the content. Power analysis is not considered.
- **On `KEY`:** never format and never retry without the key. Check the key by the
  application's own means; if it is right, the flash was altered: treat it as tampering, and
  format only by deliberate policy (the files are then lost).
- **Changing the key:** read the files, format with the new key and write them back.

<!-- doccheck: include ssffs.h -->
```c
bool AppRandom(uint8_t *buf, size_t len);   /* A hardware RNG */

bool AppSecureFSStart(SSFFSVol_t *vol, void *flashCtx, const uint8_t key[SSF_FS_KEY_SIZE])
{
    SSFFSOutcome_t outcome;
    uint8_t salt[SSF_FS_SALT_SIZE];

    /* On KEY never retry without the key: the encrypted flag is not authenticated, and a */
    /* keyless mount of a tampered volume reads tags and ciphertext as file data.         */
    if (SSFFSMount(vol, flashCtx, 16u, key, SSF_FS_KEY_SIZE, &outcome)) return true;
    if (outcome != SSF_FS_OUTCOME_NOT_FORMATTED) return false;
    if (AppRandom(salt, sizeof(salt)) == false) return false;
    if (SSFFSFormat(flashCtx, 16u, key, SSF_FS_KEY_SIZE, salt, &outcome) == false) return false;
    return SSFFSMount(vol, flashCtx, 16u, key, SSF_FS_KEY_SIZE, &outcome);
}
```

<a id="porting"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Porting

By default the module runs on [`ssffssim`](ssffssim.md), a RAM NOR simulator. On a target, set
`SSF_FS_ENABLE_STORAGE_SIM` to `0` and define three macros where `ssffs.c` sees them (for
example in `_opt/ssffs_opt.h`):

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_FS_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)` | The data cannot be read: an error that persists after the port's own retries |
| `bool SSF_FS_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)` | The program failed |
| `bool SSF_FS_PORT_ERASE(void *ctx, uint32_t offset)` | The erase failed. Returns when the erase is done |

- **`ctx`** is the pointer given to `SSFFSFormat()` and `SSFFSMount()`.
- **`offset`** is relative to the volume, `0` to `sectorCount x SSF_FS_SECTOR_SIZE - 1`; the
  port adds the base address. Erases are sector-aligned; programs are multiples of
  `SSF_FS_PROGRAM_UNIT` in offset and length.
- **Programs** are up to `SSF_FS_WORK_BUF_SIZE` bytes and can cross pages and sectors: split them at
  the page boundaries of serial NOR, as the example below does, which splits them at sectors too.
- **Watchdog:** kick it in the port's wait. One erase can take seconds, and one call can make up
  to `sectorCount` erases.
- **Reads** can be as long as the longest file: `SSFFSReadFile()` reads a file with one `READ`. If
  the driver has a length limit, split the read in the port, and kick the watchdog there.
- **`READ`** returns `false` for any read that did not deliver the stored data. Retry short errors (bus,
  ECC) inside the port. ECC errors must return `false`, not fault: a cut can leave a unit with bad ECC
  that Mount must read past. A port that reports success with wrong bytes, such as all `0xFF` from a
  chip without power, cannot be told from a blank flash.
- **No verify needed:** the file system reads back every program and erase.
- **Shared bus:** if two volumes share a device, or the bus has other users, the port must lock
  it.
- **Geometry:** `SSF_FS_SECTOR_SIZE` must equal the erase size, and `SSF_FS_PROGRAM_UNIT` the
  device's program unit, or each a multiple (program unit up to 16).
- <a id="portcheck"></a>**Check the port on the part** before first use: `tools/fsportcheck` (see `fsportcheck.h`)
  runs on three scratch sectors, which it erases, and catches a `READ` or `PROGRAM` that does not
  wait for an erase of its own or another sector, a program that wraps at a page boundary, changes
  bytes outside its range or aborts an erase, a read that rounds its offset, is cut short or writes
  past its buffer, a device program unit larger than the option, an erase that reaches another
  sector, and an `IS_BUSY` that stays set (for [`ssffsr`](ssffsr.md#porting)'s port). `SSF_FSPC_BUF_SIZE`
  (1,024) must be over two device pages to see a program split wrongly at the second page. It cannot
  see an `IS_BUSY` that is always `false`, offsets that wrap outside its sectors (check the volume's
  last three too), stale data returned as success, a read answered `true` without the device (a cache,
  or a layer that knows the sector is erased), transient errors the port does not retry, or ECC
  handling: those need fault injection on the part. A pass covers the paths it ran, not the port.
- **On SLC NAND:** use [`ssfnand`](ssfnand.md) as the port, with `SSF_FS_PORT_ERASE` as
  `SSFNANDEraseStart`. Each sector is a virtual sector of the layer, so `SSF_FS_SECTOR_SIZE` need not
  match the NAND block; options for NAND are in its [NAND profile](ssfnand.md#ex-profile).
  - *A lost page loses no file*, nor does a lost block that holds data: each sector has a NAND block
    of its own, so either is in one half only. The block with the layer's map is the exception: if
    both copies of its last change are lost, files can read older or be gone
    ([The map and decay](ssfnand.md#notes)). Pump [`SSFNANDTask()`](ssfnand.md#ssfnandtask), which
    scrubs weak pages.
  - *`DEVICE` on every change* after a power cut can mean the layer asks for a remount: check
    [`SSFNANDIsRemountNeeded()`](ssfnand.md#ssfnandisremountneeded) and mount the layer and its
    volumes again, as in its [Usage](ssfnand.md#usage). No data is lost.

<!-- doccheck: include ssffs.h -->
```c
/* In the port: the volume starts at APP_FS_BASE on an SPI NOR with 256-byte pages. */
bool AppNorRead(uint32_t addr, uint8_t *buf, size_t len);
bool AppNorPageProgram(uint32_t addr, const uint8_t *data, size_t len); /* Waits until done */
bool AppNorEraseSectorStart(uint32_t addr);  /* Issues the erase and returns */
bool AppNorIsBusy(void);                     /* Status register busy bit */
void AppWatchdogKick(void);

#define APP_FS_BASE (0x00100000ul)
#define APP_NOR_PAGE (256u)

static void AppNorWaitIdle(void)
{
    while (AppNorIsBusy()) AppWatchdogKick();
}

bool AppFSPortRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    (void)ctx;
    AppNorWaitIdle();
    return AppNorRead(APP_FS_BASE + offset, buf, len);
}

bool AppFSPortProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint32_t addr = APP_FS_BASE + offset;
    size_t chunk;

    (void)ctx;
    AppNorWaitIdle();
    while (len > 0)
    {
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
    AppNorWaitIdle();
    if (AppNorEraseSectorStart(APP_FS_BASE + offset) == false) return false;
    AppNorWaitIdle();
    return true;
}

/* And where ssffs.c sees them, with SSF_FS_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_FS_PORT_READ(ctx, offset, buf, len) AppFSPortRead(ctx, offset, buf, len)
 *   #define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) AppFSPortProgram(ctx, offset, data, len)
 *   #define SSF_FS_PORT_ERASE(ctx, offset) AppFSPortErase(ctx, offset)
 */
```

<a id="configuration"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Configuration

Options are in [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h). Changing `SSF_FS_SECTOR_SIZE` or
`SSF_FS_PROGRAM_UNIT` makes existing volumes fail Mount with `MISMATCH`.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FS_SECTOR_SIZE` | `65536` | Erase sector size: 512 to 65536, a multiple of the program unit |
| `SSF_FS_PROGRAM_UNIT` | `1` | Smallest program unit: 1, 2, 4, 8 or 16 bytes |
| `SSF_FS_MAX_FILES` | `32` | Most files in a volume, 1 to 32767: 40 bytes each in `SSFFSVol_t`, and on `SSFFSFormat()`'s stack |
| `SSF_FS_WORK_BUF_SIZE` | `256` | Stack work buffer, a multiple of the program unit, and the longest program; a compare uses two |
| `SSF_FS_ENABLE_ENCRYPTION` | `1` | `1` compiles in [encryption](#encryption); `0` leaves it out |
| `SSF_FS_STACK_WIPE_SIZE` | `3072`, of which 2 for each byte of `SSF_FS_WORK_BUF_SIZE` | Dead stack zeroed at the end of calls that use a key, 0 to 4194304 and a multiple of 8; `0` turns it off (see [Resources](#resources)) |
| `SSF_FS_ENABLE_STORAGE_SIM` | `1` | `1` uses [`ssffssim`](ssffssim.md) as the port; `0` the [`SSF_FS_PORT_*` macros](#porting) |
| `SSF_FS_SIM_MAX_UNREADABLE` | `8` | `ssffssim` only: units it can mark unreadable at once, 1 to 255 |

<a id="resources"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 5.2–6.0 KB | — | 2.0–4.5 KB | — |

- Low end: no encryption, 8 files. High end: encryption, 32 files.
- The peak is `SSFFSFormat()`'s: it has a volume object on its stack, 40 bytes for each file of
  `SSF_FS_MAX_FILES`. It excludes the port's program call, and includes [`ssffssim`](ssffssim.md)'s.
  `tools/fsresources/run.sh` fails on a peak above this range, a heap call, static RAM, a
  variable shared with another module, recursion or a VLA.
- **Stack wipe** (`SSF_FS_STACK_WIPE_SIZE`, encrypted volumes only): dead stack that must be there, so
  see that the stack has room for it. For another compiler, core or set of options than those of
  `tools/deadstack/run.sh`, run it with them (`DEFS`).
- `SSFFSVol_t` is caller-owned: about 72 + 40 x `SSF_FS_MAX_FILES` bytes, plus 96 with encryption and
  a mutex with thread support (1.4 KB with the defaults).

<a id="layout"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Flash Layout

Format version 1. Numbers are little endian. *PU* is `SSF_FS_PROGRAM_UNIT`; "padded" means with
zeros to a multiple of it. Each half holds, from its start:

| Part | Bytes | Content |
|------|-------|---------|
| Directory | 64 + 40 x files, padded | See below |
| Confirm mark | PU | Erased until all else of the half has been checked, then programmed to 0 |
| Files | each padded | One after the other, in the order of the directory; ciphertext on an encrypted volume |

After a complete change both halves hold the same bytes. Sectors past the last file are not read or
erased, and may hold old data.

| Directory byte | Size | Field |
|----------------|------|-------|
| 0 | 4 | Magic: `53 46 53 32` |
| 4 | 1 | Format version, 1 |
| 5 | 1 | Flags: bit 0 set on an encrypted volume |
| 6 | 1 | `SSF_FS_PROGRAM_UNIT` |
| 7 | 1 | `SSF_FS_NAME_MAX_LEN` |
| 8 | 4 | `SSF_FS_SECTOR_SIZE` |
| 12 | 2 | Sectors in the volume |
| 14 | 2 | Number of files |
| 16 | 4 | Generation: one more at each change and Format; wraps |
| 20 | 8 | Key check value; 0 without a key |
| 28 | 16 | Salt; 0 without a key |
| 44 | 40 x files | Entries, by rising name in byte order |
| | 16 | AES-256-CMAC of all bytes before it; 0 without a key |
| | 4 | CRC-32 of all bytes before it |

| Entry byte | Size | Field |
|------------|------|-------|
| 0 | 16 | Name, zero filled |
| 16 | 4 | Length of the file |
| 20 | 4 | CRC-32 of the file as stored, without padding |
| 24 | 16 | AES-256-SIV tag; 0 without a key |

On an encrypted volume HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)), with the
volume key as input key and the salt as salt, gives with each info string (ASCII, no terminator):

| Info | Size | Use |
|------|------|-----|
| `ssffs v2 siv` | 64 | AES-256-SIV key of the files; the name, without zeros, is the associated data |
| `ssffs v2 dir` | 32 | AES-256-CMAC key of the directory |
| `ssffs v2 kcv` | 8 | Key check value |

<a id="api-summary"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFFSFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt, outcomeOutOpt)`](#ssffsformat) | Create an empty volume |
| [`bool SSFFSMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, outcomeOutOpt)`](#ssffsmount) | Mount a volume |
| [`void SSFFSUnmount(vol)`](#ssffsunmount) | Unmount a volume |
| [`void SSFFSStat(vol, statOut)`](#ssffsstat) | Space, file count and state of the halves |
| [`bool SSFFSReadFile(vol, nameStr, bufOut, bufSize, readLenOut, outcomeOutOpt)`](#ssffsreadfile) | Read a whole file |
| [`bool SSFFSWriteFile(vol, nameStr, data, dataLen, outcomeOutOpt)`](#ssffswritefile) | Create or atomically replace a file |
| [`bool SSFFSSize(vol, nameStr, fileLenOut, outcomeOutOpt)`](#ssffssize) | Size of a file |
| [`bool SSFFSRemove(vol, nameStr, outcomeOutOpt)`](#ssffsremove) | Delete a file |
| [`bool SSFFSListNext(vol, nameStrInOut, nameStrSize, fileLenOutOpt, outcomeOutOpt)`](#ssffslistnext) | Next file name in sorted order |
| [`bool SSFFSRepair(vol, outcomeOutOpt)`](#ssffsrepair) | Check both halves and make them match |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_FS_NAME_MAX_LEN` | Constant | `15`, most characters in a file name |
| `SSF_FS_KEY_SIZE` | Constant | `32`, the volume key size |
| `SSF_FS_TAG_SIZE` | Constant | `16`, the tag in each directory entry and of the directory |
| `SSF_FS_SALT_SIZE` | Constant | `16`, the salt given to `SSFFSFormat()` with a key |
| `SSF_FS_MIN_SECTORS` | Constant | `2`, the smallest volume: one sector a half |
| `SSFFSOutcome_t` | Enum | Call outcome; see the [table in Notes](#notes) |
| `SSFFSStat_t` | Struct | Figures from [`SSFFSStat()`](#ssffsstat) |
| `SSFFSVol_t` | Struct | A mounted volume; caller-owned, fields private |

<a id="function-reference"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Function Reference

<a id="ssffsformat"></a>

### [↑](#functions) [`bool SSFFSFormat()`](#functions)

```c
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 const uint8_t *saltOpt, SSFFSOutcome_t *outcomeOutOpt);
```

Creates an empty volume; mounts nothing. It is a [change](#change) to no files: a cut leaves either the
old volume, whole, or the new empty one, with its own key. It erases the first sector of each half;
the content of the others stays on flash until files need them.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctxOpt` | in | `void *` | Port context. With `ssffssim`, an `SSFFSSim_t *` matching the build's geometry with at least `sectorCount` sectors. |
| `sectorCount` | in | `uint16_t` | Even, at least `SSF_FS_MIN_SECTORS`; the volume at most 2 GB |
| `keyOpt` | in | `const uint8_t *` | `NULL` for no encryption, else the `SSF_FS_KEY_SIZE`-byte key: uniformly random (RFC 5116 §2.1), never a password or serial number, which can be guessed offline from the volume |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE` |
| `saltOpt` | in | `const uint8_t *` | `NULL` with no key, else `SSF_FS_SALT_SIZE` random bytes, fresh at each Format |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, or `DEGRADED` if only one half could be written); `false` with
`DEVICE`.

<a id="ssffsmount"></a>

### [↑](#functions) [`bool SSFFSMount()`](#functions)

```c
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOutOpt);
```

Reads and checks both halves, chooses one and keeps its directory in RAM; writes nothing. On failure
`*vol` is zeroed and may be mounted again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | out | `SSFFSVol_t *` | Volume: zeroed before its first Mount (a `static` one is), and not mounted. Non-`NULL`. |
| `ctxOpt` | in | `void *` | Port context, as for `SSFFSFormat()` |
| `sectorCount` | in | `uint16_t` | The count given to `SSFFSFormat()` |
| `keyOpt` | in | `const uint8_t *` | `NULL` for no encryption, else the format key |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE` |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, or `DEGRADED`: call [`SSFFSRepair()`](#ssffsrepair)); `false` with
`NOT_FORMATTED`, `MISMATCH`, `KEY`, `TOO_MANY_FILES` or `DEVICE` (mount again; never format on it).

<a id="ssffsunmount"></a>

### [↑](#functions) [`void SSFFSUnmount()`](#functions)

```c
void SSFFSUnmount(SSFFSVol_t *vol);
```

Releases the lock and zeroes `*vol`, key included. Writes nothing; not needed before power-off.
No other call on the volume may be running.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in-out | `SSFFSVol_t *` | Mounted volume |

**Returns:** nothing.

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
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *statOut);
```

Fills `*statOut` without reading flash:

| Field | Description |
|-------|-------------|
| `totalBytes` | Bytes of one half, the directory's share included |
| `maxWriteBytes` | Largest new file that fits now; `0` also when not even an empty one does, or `maxFiles` is reached. A replace can use the old file's bytes as well |
| `fileCount`, `maxFiles` | Files on the volume, and `SSF_FS_MAX_FILES` |
| `generation` | One more at each change: about the erases each sector in use has had |
| `encrypted` | `true` on an encrypted volume |
| `isMatching` | `false` if one good copy was all there was when the halves were last checked, by Mount or a change |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `statOut` | out | `SSFFSStat_t *` | Figures. Non-`NULL`. |

**Returns:** nothing.

<a id="ssffsreadfile"></a>

### [↑](#functions) [`bool SSFFSReadFile()`](#functions)

```c
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut, size_t bufSize,
                   size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt);
```

Reads the whole file and checks its CRC, and its tag when encrypted. If that fails, reads the copy in
the other half.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `bufOut` | out | `uint8_t *` | File content; zeroed if the file fails its checks or does not read, not written on `NOT_FOUND` and `BUF_TOO_SMALL`. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `readLenOut` | out | `size_t *` | File size, also on `BUF_TOO_SMALL`; `0` on any other `false` outcome. Non-`NULL`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, or `DEGRADED` if it is the second copy); `false` with `NOT_FOUND`,
`BUF_TOO_SMALL`, `CORRUPT`, `AUTH_FAIL` or `DEVICE` (a copy did not read: read again).

<a id="ssffswritefile"></a>

### [↑](#functions) [`bool SSFFSWriteFile()`](#functions)

```c
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt);
```

Creates or atomically replaces the file ([a change](#change)). Identical data writes nothing if both
halves are good. On `false` every file keeps its content.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `data` | in | `const uint8_t *` | Content, which must not change during the call. Non-`NULL`, even when `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Any; more than fits gives `FULL` |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, `UNCHANGED`, or `DEGRADED`: stored, but in one half only); `false`
with `FULL`, `TOO_MANY_FILES` or `DEVICE`.

<a id="ssffssize"></a>

### [↑](#functions) [`bool SSFFSSize()`](#functions)

```c
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
               SSFFSOutcome_t *outcomeOutOpt);
```

Gets the file size from the directory in RAM, without reading flash.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `fileLenOut` | out | `size_t *` | File size. Non-`NULL`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`); `false` with `NOT_FOUND`.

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
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt);
```

Deletes the file ([a change](#change)); a full volume does not stop it. If there is no such file and
the halves do not match, it repairs them first.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, `NOT_FOUND`, or `DEGRADED`: removed, but one half still has to be
made good); `false` with `DEVICE`, and the file is still there.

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
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStrInOut, size_t nameStrSize, size_t *fileLenOutOpt,
                   SSFFSOutcome_t *outcomeOutOpt);
```

Finds the file whose name follows `nameStrInOut` in byte order; start with `""`. Files added or
removed between calls never make the listing skip or repeat a file that stays.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStrInOut` | in-out | `char *` | In: `""` or the previous name. Out: the next name. Non-`NULL`. |
| `nameStrSize` | in | `size_t` | At least `SSF_FS_NAME_MAX_LEN + 1` |
| `fileLenOutOpt` | out | `size_t *` | File size. May be `NULL`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`); `false` with `NOT_FOUND` after the last file.

<!-- doccheck: include ssffs.h -->
```c
size_t AppFSUsed(SSFFSVol_t *vol)
{
    char name[SSF_FS_NAME_MAX_LEN + 1] = "";
    size_t len;
    size_t total = 0;

    while (SSFFSListNext(vol, name, sizeof(name), &len, NULL)) total += len;
    return total;
}
```

<a id="ssffsrepair"></a>

### [↑](#functions) [`bool SSFFSRepair()`](#functions)

```c
bool SSFFSRepair(SSFFSVol_t *vol, SSFFSOutcome_t *outcomeOutOpt);
```

Reads and checks both halves, and if they do not match makes a [change](#change) that alters no file.
A file damaged in both halves stays damaged: it reads `CORRUPT` until it is written again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, `UNCHANGED` if both halves matched, or `DEGRADED`: still one good
copy); `false` with `DEVICE`.

<!-- doccheck: include ssffs.h -->
```c
/* Once a day or so, on a device that seldom writes */
bool AppFSCheck(SSFFSVol_t *vol)
{
    SSFFSOutcome_t outcome;

    return SSFFSRepair(vol, &outcome) && (outcome != SSF_FS_OUTCOME_DEGRADED);
}
```
