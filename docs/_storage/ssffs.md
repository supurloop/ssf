# ssffs — Power-Fail-Safe Flash File System

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A small file system for configuration files on NOR flash: one log of file records in a ring of
erase sectors. A change appends one record, so it costs about the file it writes, and a power cut
leaves either the old or the new file. Optional AES-SIV encryption; no heap.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Encryption](#encryption) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [Flash Layout](#layout) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h)
- [`ssfcrc32`](../_edc/ssfcrc32.md), [`ssfstr`](../_codec/ssfstr.md)
- [`ssffssim`](ssffssim.md) when `SSF_FS_ENABLE_STORAGE_SIM` is `1` (the default)
- [`ssfaessiv`](../_crypto/ssfaessiv.md), [`ssfaescmac`](../_crypto/ssfaescmac.md),
  [`ssfhkdf`](../_crypto/ssfhkdf.md), [`ssfcrypt`](../_crypto/ssfcrypt.md) when
  `SSF_FS_ENABLE_ENCRYPTION` is `1` (the default)

<a id="notes"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Notes

- **Volume:** `sectorCount` consecutive erase sectors of one device, 4 or more, odd or even; pass
  the same count to `SSFFSFormat()` and `SSFFSMount()`. Typical: 16 sectors of 64 KB.
- **Files:** flat namespace; names are 1 to 15 characters from `A-Z a-z 0-9 . _ -`,
  case-sensitive. No append, seek, rename or truncate. An invalid name traps (`SSF_REQUIRE`).
  A file is stored in one piece and never spans sectors: the largest is `SSF_FS_MAX_FILE_SIZE`
  bytes, one sector less its headers and directory (64,428 with the defaults).
- **Records:** each version of a file is one record, a 52-byte header and the data. A removal is
  a record without data. A file's last record is the file. There is one copy of each file.
- **The ring:** the sectors are used in turn. Records are appended to the newest sector. When a
  record does not fit there, the next sector is erased, the records still in use of the sector
  after it are copied in, and the new sector becomes the newest. So old versions are dropped a
  sector at a time, and no sector is erased while a file's last record is in it.
- <a id="change"></a>**A change** is a `SSFFSWriteFile()` that alters a file, or a
  `SSFFSRemove()` of a file that exists. It appends one record and reads it back, header and
  data. When that check passes the change is made; there is no other step. No other file is
  rewritten.
- **Power** may be removed at any time. After a cut in a change, every file is as before it or
  as after it, never a mix, and the same at every later Mount. Once the call has returned `true`,
  the change stays.
- **Unchanged writes:** writing the content a file already has does no program or erase
  (`UNCHANGED`), so settings can be written unconditionally. Nor does removing a file that is not
  there (`NOT_FOUND`, with `true`).
- <a id="space"></a>**Space:** a change returns `FULL` only when the files would take more
  than half of `sectorCount - 2` sectors, rounded down to whole sectors. Below that, no mix of
  sizes, order of changes or power cuts gives `FULL`, and a replace needs no spare space. Two
  sectors are left out, the newest and the next one opened; half of the rest is promised because
  two records of just over half a sector take a sector each. `SSFFSStat()` gives the promise
  (`totalBytes`) and the largest new file that fits now (`maxWriteBytes`). See
  [Sizing a volume](#ex-sizing).
- **Damaged content** is never returned as good: each read checks the record's CRC-32, and its
  tag on an encrypted volume. Without a key, heavy damage passes a CRC-32 about once in 2^32; one
  flipped bit is always found.
- **Files are independent:** a record that is lost or damaged does not hinder reading or
  changing another file. Its file reads `CORRUPT` until it is written again or removed.
- **Decay:** one flipped bit or one unreadable program unit costs at most one change of one
  file, and never stops Mount. In a sector header or a directory it loses nothing: a header has
  a second copy, and Mount builds the directory from the records if it must. In a record see
  [Limits](#limits).
- **Mount reads only**, so mounting after a cut is safe. It reads each sector's header, the
  newest sector's directory, the record headers after it, and the data of the last record. If a
  read fails, Mount runs again, up to three times, and ends when two runs in a row had the same
  reads fail and found the same; else `DEVICE`. Flash that does not answer is never taken for
  blank flash or for a volume without its last changes.
- **Time:** a call blocks until its record is on flash. Most changes erase nothing. A change
  that finds the newest sector full opens the next one: one erase, a read of that whole sector,
  and the copy of up to a sector of records. Near its [promise](#space) a volume may open a few
  in a row. Estimates for SPI NOR with 64 KB sectors (erase 0.15 s typical, 2 s at worst), plus
  programming:

  | Call | Erases | Typical | Worst |
  |------|--------|---------|-------|
  | WriteFile, Remove | 0; 1 for each sector opened | 0.15 s | 2 s |
  | Format of 16 sectors | 17 | 2.6 s | 34 s |
  | Mount, ReadFile | 0 | | |

  The first change after a Mount also reads what is left of the newest sector, once. An
  `UNCHANGED` write reads the file.
- **Wear** is spread round the ring: every sector is erased once for each turn of it. A 64 KB
  sector takes 61 records of a 1,000-byte file, less the records copied into it, before the
  next erase. For logs use [`ssffsr`](ssffsr.md).
- <a id="limits"></a>**Limits:**
  - *Decay loses a file.* There is no second copy. One flipped bit in the record of a file: the
    file reads `CORRUPT` (`DEVICE` if the unit does not read) until it is written again or
    removed. Nothing mends it. Keep what the device cannot lose in a form the application can
    make again: defaults, or a copy elsewhere.
  - *Decay can undo a change.* One flipped bit or one unreadable unit in the header of a record
    in the newest sector: that one change does not count at the next Mount. The file then reads
    the content it had before, with `true` and no sign; a file that the change removed is back.
    If the directory was full, the file that is back takes the place of the file written last.
  - *Weak bits.* A cut can leave a bit that reads good now and bad later, or erased now and
    programmed later. A record appended after it with `true` can then be lost as above. Nothing
    looks for such bits.
  - *A failed or cut change may show.* A change that returned `DEVICE`, or was cut, may count
    after the next Mount if its record was in fact whole.
  - *A sector that is bad for good* ends writing: no sector is passed over, so changes return
    `DEVICE` once the ring comes to it. Files read as before.
  - *A whole sector lost* (on NAND, a block): every file whose record is there is lost or reads
    as before its last change, and the changes of a newest sector are undone. Right after
    Format, until the first sector is opened, one sector holds the only header: without it
    Mount returns `NOT_FORMATTED`. Nothing read is ever wrong.
  - *Content that looks like a record.* On a volume without a key, a file whose bytes are a
    valid record can be taken for that record after decay in the record header before it in the
    newest sector. With a key the stored bytes are ciphertext.
  - *2^32 - 1 changes* end the volume: WriteFile and Remove then return `FULL` until Format. At
    one change a second that is 136 years.
  - *Space.* The promise is under half of the region, and each sector gives 28 bytes for each
    file of `SSF_FS_MAX_FILES` to its directory. Small sectors with many files leave little.
  - *Slow Mounts.* A Mount can take three times as long when reads fail or a cut left units that
    do not read. After damage to the newest directory, each Mount reads the record headers of
    every sector until a change opens a sector.
  - *An attacker who writes the flash* of an encrypted volume cannot change content, but can put
    back an older version of a file, or hide files ([Encryption](#encryption)).
  - *A build with other geometry* that formats over the volume does not keep the old one
    through a cut.
- **Damaged and crafted flash** never makes a call read or write outside the volume object, its
  stack, the caller's buffers or the volume's flash range.
- **Errors:** calls return `bool`, and the reason through the optional `outcomeOutOpt`.
  `NULL` pointers, an unmounted volume or an invalid name trap via `SSF_REQUIRE`.

  | Outcome | Returned by | Meaning |
  |---------|-------------|---------|
  | `OK` | all | Done. After a change, its record is on flash and was read back |
  | `UNCHANGED` | `WriteFile` (true) | Content already stored; nothing written |
  | `NOT_FOUND` | `ReadFile`, `Size`, `ListNext` (false); `Remove` (true) | No such file (`ListNext`: no more files) |
  | `FULL` | `WriteFile` (false) | The file is longer than `SSF_FS_MAX_FILE_SIZE`, or the files would pass the [promise](#space); nothing written. `WriteFile`, `Remove` (false): the volume has had 2^32 - 1 changes |
  | `TOO_MANY_FILES` | `WriteFile` (false) | Already `SSF_FS_MAX_FILES` files; nothing written |
  | `BUF_TOO_SMALL` | `ReadFile` (false) | `bufOut` not written; `*readLenOut` is the file size |
  | `CORRUPT` | `ReadFile` (false) | The file's record is damaged or lost: write the file again or remove it. Other files are not affected |
  | `AUTH_FAIL` | `ReadFile` (false) | The record has a good CRC and a bad tag: the flash was altered |
  | `DEVICE` | `Format`, `WriteFile`, `Remove` (false) | A read, program or erase failed. The change is not made; call again. It may still show after the next Mount ([Limits](#limits)). `ReadFile` (false): the record did not read; read again. `Mount` (false): the flash does not answer; mount again, never format on it |
  | `NOT_FORMATTED` | `Mount` (false) | No sector has a header, or a Format was cut |
  | `MISMATCH` | `Mount` (false) | Formatted with another sector size, program unit, sector count, `SSF_FS_MAX_FILES` or format version |
  | `KEY` | `Mount` (false) | Key missing, wrong, or given for an unencrypted volume |

- **Threads** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`): each mounted volume has its own mutex,
  held for the whole call, so one volume can be used from several threads.
  - No call may overlap the volume's `SSFFSMount()` or `SSFFSUnmount()`. Calls on different
    volumes may overlap, `SSFFSMount()` included.
  - `SSFFSFormat()` takes no lock: never format a range a volume is mounted on.
  - Two volumes on one device: the port must lock the bus ([Porting](#porting)).
  - Never call from an interrupt handler: calls wait for programs and erases.
- **No DBC in per-field and per-byte helpers:** `_SSFFSPut`, `_SSFFSGet`, `_SSFFSIsAll`,
  `_SSFFSWipeStack`, `_SSFFSIsNameValid`, `_SSFFSIsNameField`, `_SSFFSIsKeyValid`, `_SSFFSCost`
  and `_SSFFSMaxWrite` run once per field, byte or file for callers that have
  already checked their parameters, or take any value and are what the public functions check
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

    if (SSFFSMount(&_appVol, flashCtx, APP_FS_SECTORS, NULL, 0, &outcome)) return true;
    if (outcome != SSF_FS_OUTCOME_NOT_FORMATTED) return false;
    if (SSFFSFormat(flashCtx, APP_FS_SECTORS, NULL, 0, NULL, &outcome) == false) return false;
    return SSFFSMount(&_appVol, flashCtx, APP_FS_SECTORS, NULL, 0, &outcome);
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
        /* Missing, lost to decay or from another firmware version: start from defaults */
        cfg.baud = 115200u;
        cfg.mode = 0;
    }
    cfg.baud = baud;
    return SSFFSWriteFile(vol, "app.cfg", (const uint8_t *)&cfg, sizeof(cfg), &outcome);
}
```

<a id="ex-sizing"></a>

**Sizing a volume.** Size the region by the [promise](#space): the records of all files at once
must fit half of `sectorCount - 2` sectors. The macros are in `ssffs.h`; *padded* means to a
multiple of the larger of `SSF_FS_PROGRAM_UNIT` and 4:

```text
record(n)   = SSF_FS_REC_SIZE(n) = 52 padded + n padded
room        = SSF_FS_ROOM        = SSF_FS_SECTOR_SIZE - 160 - (28 x SSF_FS_MAX_FILES) padded
promise     = ((sectorCount - 2) / 2, rounded down) x room
fits        : sum of record(size of each file) <= promise
sectorCount = 2 x ceil(sum / room) + 2
```

With the defaults (64 KB sectors, program unit 1, 32 files) `room` is 65,536 - 160 - 896 =
64,480 bytes, and the largest file 64,480 - 52 = 64,428:

| Files | Sum of records | Sectors of `room` | `sectorCount` |
|-------|----------------|-------------------|---------------|
| 32 of 1,000 bytes | 32 x 1,052 = 33,664 | 1 | 4 |
| 32 of 10,000 bytes | 32 x 10,052 = 321,664 | 5 | 12 |

A region of 1 MB is 16 sectors: its promise is 7 x 64,480 = 451,360 bytes of records. An odd
sector adds nothing to the promise; it spreads the wear. Each file's share of the promise is
rounded up by under one byte. With `SSF_FS_SECTOR_PROGRAMS` a record counts as the larger of
its share of a sector's bytes and its share of a sector's programs ([On SLC NAND](#on-nand)).

<a id="encryption"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Encryption

With `SSF_FS_ENABLE_ENCRYPTION` `1`, the default, a volume formatted with a key encrypts every
file; encrypted and unencrypted volumes can coexist.

- **Construction:** each record is encrypted on its own with AES-256-SIV
  ([RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)); the file's name and the sequence number of
  the change are the associated data, so a record counts only for that name and that change. A
  removal carries a tag too. SIV needs no nonce or RNG. Each sector header, with its directory,
  carries a 16-byte AES-256-CMAC ([RFC 4493](https://www.rfc-editor.org/rfc/rfc4493)). The space
  for the tags is there on unencrypted volumes too. CRCs cover the stored bytes.
- **Keys:** pass the 32-byte key to `SSFFSFormat()` and `SSFFSMount()`, and 16 random salt
  bytes, fresh at each Format, to `SSFFSFormat()` (a hardware RNG or seeded
  [`ssfprng`](../_crypto/ssfprng.md)). HKDF-SHA256 derives the SIV key, the directory key and a
  key check value from the key and the salt. Each sector header stores the salt and the check
  value; a wrong key fails Mount with `KEY`. The key is never written to flash; the derived keys
  in the volume are zeroed by `SSFFSUnmount()` or a failed Mount, and no key, derived key or
  decrypted data is left on the stack when a call returns. Compilers also spill key words where
  no wipe in the source reaches, so the calls on an encrypted volume that use a key zero
  [`SSF_FS_STACK_WIPE_SIZE`](#configuration) bytes of dead stack before they return. `0` turns
  that off. CPU registers are not cleared.
- **Give each device, and each volume on it, a key of its own:** a whole image of another volume
  under the same key mounts and reads.
- **Reads:** if the tag fails `SSFFSReadFile()` returns `AUTH_FAIL`, and the file's bytes in the
  buffer are zeroed.
- **Protected:** file contents (confidential and authenticated) and their binding to the name and
  the change. Changed or foreign bytes read `AUTH_FAIL` or `CORRUPT`, never as content.
- **Visible:** names, lengths, the number of changes, the key check value, and whether two
  contents under one name and sequence number are equal (SIV is deterministic).
- **Not protected:**
  - Rollback of one file: a genuine older record can be put back. The file then reads an older
    version, or a removed file returns.
  - Replay of a whole older image of the volume.
  - Forged record headers: one can add a name whose file reads `AUTH_FAIL`; take a file's place,
    so that the file reads `CORRUPT` or `AUTH_FAIL` or is not found; or, with a length up to the
    sector's end, hide the records after it in the newest sector. None changes content.
  - Destroying files.
  - Removed or replaced ciphertext stays until its sector is erased (no secure delete).
  - A Mount without the key: it checks no tags and cannot tell a forged unencrypted volume (see
    the example).
- **Timing:** no branch depends on the key or file content, and the time of a write shows whether
  the content is what is stored (`UNCHANGED`), but not where it differs.
  [`ssfaes`](../_crypto/ssfaes.md) uses table lookups: on a part with a data or flash cache, the
  time of a call can vary slightly with the key and the content. Power analysis is not considered.
- **On `KEY`:** never format and never retry without the key. Check the key by the
  application's own means; if it is right, the flash was altered: treat it as tampering, and
  format only by deliberate policy (the files are then lost).
- **Changing the key:** read the files, format with the new key and write them back. A cut
  Format leaves the old volume, no volume (`NOT_FORMATTED`) or the new empty one.

<!-- doccheck: include ssffs.h -->
```c
bool AppRandom(uint8_t *buf, size_t len);   /* A hardware RNG */

bool AppSecureFSStart(SSFFSVol_t *vol, void *flashCtx, const uint8_t key[SSF_FS_KEY_SIZE])
{
    SSFFSOutcome_t outcome;
    uint8_t salt[SSF_FS_SALT_SIZE];

    /* On KEY never retry without the key: the encrypted flag is not authenticated, and a */
    /* keyless mount of an altered volume reads ciphertext as file data.                  */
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
- **Programs** are at most `SSF_FS_WORK_BUF_SIZE` bytes and never cross a sector. Each program
  unit is programmed once between erases. A program can cross pages: split it at the page
  boundaries of serial NOR, as the example below does.
- **Erases:** every erase is followed by a read of the whole sector, which must read `0xFF`.
- **Watchdog:** kick it in the port's wait. One erase can take seconds; a change can make a few,
  and `SSFFSFormat()` makes `sectorCount + 1`.
- **Reads** can be as long as the longest file: `SSFFSReadFile()` reads a file with one `READ`. If
  the driver has a length limit, split the read in the port, and kick the watchdog there.
- **`READ`** returns `false` for any read that did not deliver the stored data. Retry short
  errors (bus, ECC) inside the port. ECC errors must return `false`, not fault: a cut can leave a
  unit with bad ECC that Mount must read past. A port that reports success with wrong bytes, such
  as all `0xFF` from a chip without power, cannot be told from a blank flash.
- **No verify needed:** the file system reads back every program and erase.
- **Shared bus:** if two volumes share a device, or the bus has other users, the port must lock
  it. Nothing else may write the volume's range.
- **Geometry:** `SSF_FS_SECTOR_SIZE` must equal the erase size, and `SSF_FS_PROGRAM_UNIT` the
  device's program unit, or each a multiple (program unit up to 16).
- <a id="portcheck"></a>**Check the port on the part** before first use: `tools/fsportcheck`
  (see `fsportcheck.h`) runs on three scratch sectors, which it erases, and catches a `READ` or
  `PROGRAM` that does not wait for an erase of its own or another sector, a program that wraps at
  a page boundary, changes bytes outside its range or aborts an erase, a read that rounds its
  offset, is cut short or writes past its buffer, a device program unit larger than the option,
  an erase that reaches another sector. With `SSF_FSPC_FOR_FSR` `1` it checks
  [`ssffsr`](ssffsr.md#porting)'s port. `SSF_FSPC_BUF_SIZE` (1,024) must be over two device pages
  to see a program split wrongly at the second page. It cannot see offsets that wrap outside its
  sectors (check the volume's last three too), stale data returned as success, a read answered
  `true` without the device (a cache, or a layer that knows the sector is erased), transient
  errors the port does not retry, or ECC handling: those need fault injection on the part. A pass
  covers the paths it ran, not the port.
- <a id="on-nand"></a>**On SLC NAND:** use [`ssfnand`](ssfnand.md) as the port, with
  `SSF_FS_PORT_ERASE` as `SSFNANDErase`. Each sector is one NAND block of the layer; its options
  for NAND are in its [NAND profile](ssfnand.md#ex-profile).
  - *Set two options.* Each program of a sector costs a NAND page, and a block has its pages
    less 2 for them ([the page budget](ssfnand.md#sizing)). Set `SSF_FS_SECTOR_PROGRAMS` to the
    block's pages less 2, and `SSF_FS_WORK_BUF_SIZE` to a page's payload, the page size less 32:
    62 and 2,016 for 64 pages of 2 KB. A sector is then full when its bytes or its programs run
    out, and the [promise](#space) counts both: with these numbers and 32 files a sector takes
    59 records, so no file costs less than 1/59 of a sector.
  - *A page that is lost* is decay: it costs at most one change of one file ([Limits](#limits)).
  - *A cut page* can read blank now and not later. A record appended after it with `true` can
    then be lost, as with weak bits.
  - *A block that is lost* is a whole sector lost ([Limits](#limits)).
  - *A read that does not correct:* `ssfnand` gives no byte of that page for the rest of the
    session. If a sector is opened in that session, the record in that page is left behind and
    its file is lost, though a later session might have read it. If none is opened, files read
    as before after the next Mount.
  - *The port check on NAND:* pass a page size of 0 and build it with `SSF_FSPC_BUF_SIZE` 4096,
    so that its programs fit the pages of a block.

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

Options are in [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h). Changing `SSF_FS_SECTOR_SIZE`,
`SSF_FS_PROGRAM_UNIT` or `SSF_FS_MAX_FILES` makes existing volumes fail Mount with `MISMATCH`.
`SSF_FS_WORK_BUF_SIZE` may change at any time while `SSF_FS_SECTOR_PROGRAMS` is 0. With a program
limit the two set the largest file and how the programs of a sector are counted, and Mount does
not check them: format again after changing either, or files longer than the new largest file are
not found.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FS_SECTOR_SIZE` | `65536` | Erase sector size: 512 to 65536, a multiple of 4 and of the program unit, with room for the directory and two record headers |
| `SSF_FS_PROGRAM_UNIT` | `1` | Smallest program unit: 1, 2, 4, 8 or 16 bytes |
| `SSF_FS_MAX_FILES` | `32` | Most files in a volume, 1 to 32767: 28 bytes each in `SSFFSVol_t` and in every sector's directory |
| `SSF_FS_WORK_BUF_SIZE` | `256` | Stack work buffer, a multiple of the program unit, and the longest program; a compare uses two |
| `SSF_FS_SECTOR_PROGRAMS` | `0` | Most programs a sector takes between erases, 0 to 65535; `0` is no limit (NOR). [On SLC NAND](#on-nand): the block's pages less 2 |
| `SSF_FS_ENABLE_ENCRYPTION` | `1` | `1` compiles in [encryption](#encryption); `0` leaves it out |
| `SSF_FS_STACK_WIPE_SIZE` | `3072`, of which 2 for each byte of `SSF_FS_WORK_BUF_SIZE` and 32 for each file of `SSF_FS_MAX_FILES` | Dead stack zeroed at the end of calls that use a key, 0 to 4194304 and a multiple of 8; `0` turns it off (see [Resources](#resources)) |
| `SSF_FS_ENABLE_STORAGE_SIM` | `1` | `1` uses [`ssffssim`](ssffssim.md) as the port; `0` the [`SSF_FS_PORT_*` macros](#porting) |
| `SSF_FS_SIM_MAX_UNREADABLE` | `8` | `ssffssim` only: units it can mark unreadable at once, 1 to 255 |

<a id="resources"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 6.4–7.3 KB | — | 1.8–4.2 KB | — |

- Low end: no encryption, 8 files. High end: encryption, 32 files.
- The peak is `SSFFSFormat()`'s with encryption, else `SSFFSWriteFile()`'s. It excludes the port's program call, and includes
  [`ssffssim`](ssffssim.md)'s. `SSFFSFormat()` has a volume object on its stack, and a change
  that opens a sector a directory: 28 and 32 bytes for each file of `SSF_FS_MAX_FILES`.
  `tools/fsresources/run.sh` fails on a peak above this range, a heap call, static RAM, a
  variable shared with another module, recursion or a VLA.
- **Stack wipe** (`SSF_FS_STACK_WIPE_SIZE`, encrypted volumes only): dead stack that must be
  there, so see that the stack has room for it. For another compiler, core or set of options
  than those of `tools/deadstack/run.sh`, run it with them (`DEFS`).
- `SSFFSVol_t` is caller-owned: about 72 + 28 x `SSF_FS_MAX_FILES` bytes, plus 96 with
  encryption and a mutex with thread support (1,064 with the defaults and no threads).
- **Flash operations:** a change programs its record; one that opens a sector also makes one
  erase, reads that sector once and programs the copied records, one directory and two headers.

  | Call (64 KB sectors, 32 files of 1,000 bytes, no key) | Read | Programmed | Erases |
  |------|------|------------|--------|
  | Mount of 16 sectors | 6.9 KB | 0 | 0 |
  | WriteFile of 1,000 bytes, no sector opened | 1.4 KB | 1.1 KB | 0 |
  | WriteFile of 1,000 bytes, one sector opened, nothing to copy | 68 KB | 2.1 KB | 1 |
  | Format of 16 sectors | 1.1 MB | 2.1 KB | 17 |

<a id="layout"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Flash Layout

Format version 1. Numbers are little endian. *PU* is `SSF_FS_PROGRAM_UNIT`; the *record boundary*
is a multiple of the larger of PU and 4, and "padded" means with zeros to it. Each sector that is
in use holds, from its start:

| Part | At | Bytes | Content |
|------|----|-------|---------|
| Sector header | 0 | 80 | See below |
| Sector header, second copy | 80 | 80 | The same bytes, in a program of its own |
| Directory | 160 | 28 x `SSF_FS_MAX_FILES`, padded | The files as they were when the sector was opened; zeros after the last entry |
| Records | `SSF_FS_FIRST` (1,056 with the defaults) | To the sector's end | Back to back, each at a record boundary; erased after the last |

The sector with the highest sector sequence is the newest, *N*. Records are appended to it. Sector
*N* + 1 (modulo `sectorCount`) is the next one opened and never holds a file's last record. It is
opened in this order: erase; copy the last records of files that sector *N* + 2 holds; program
the directory; program the two header copies. With its first header copy the sector is the
newest; until then the old records and the old directory count. A newest sector that Mount finds
without two equal header copies (a cut between them, or one decayed) takes no more records: the
next change opens the next sector.

Mount takes the newest sector's directory, then the records after it in order: a file's record
replaces its entry, a removal takes it out. If that directory does not check, Mount takes the
records of every sector instead, for each file the one with the highest sequence.

| Sector header byte | Size | Field |
|--------------------|------|-------|
| 0 | 4 | Magic: `53 46 53 33` |
| 4 | 1 | Format version, 1 |
| 5 | 1 | `SSF_FS_PROGRAM_UNIT` |
| 6 | 1 | `SSF_FS_NAME_MAX_LEN` |
| 7 | 1 | 0 |
| 8 | 4 | `SSF_FS_SECTOR_SIZE` |
| 12 | 2 | Sectors in the volume |
| 14 | 2 | `SSF_FS_MAX_FILES` |
| 16 | 4 | Sector sequence, from 1; one more for each sector opened |
| 20 | 4 | Sequence of the last change when the sector was opened |
| 24 | 2 | Entries in the directory, *n* |
| 26 | 1 | Flags: bit 0 set on an encrypted volume, bit 1 while a Format is in progress |
| 27 | 1 | 0 |
| 28 | 8 | Key check value; 0 without a key |
| 36 | 16 | Salt; 0 without a key |
| 52 | 4 | CRC-32 of the *n* directory entries |
| 56 | 16 | AES-256-CMAC of bytes 0 to 55 and the *n* entries; 0 without a key |
| 72 | 4 | 0 |
| 76 | 4 | CRC-32 of bytes 0 to 75 |

Bytes 0 to 15 are the same in every sector a build writes; another value there gives `MISMATCH`.

| Directory entry byte | Size | Field |
|----------------------|------|-------|
| 0 | 16 | Name, zero filled |
| 16 | 4 | Sequence of the file's last change |
| 20 | 4 | Length of the file |
| 24 | 4 | Place of its record, from the start of the volume; `0xFFFFFFFF` if the record is lost |

A record is a header of 52 bytes, padded, and then the data, padded; ciphertext on an encrypted
volume.

| Record header byte | Size | Field |
|--------------------|------|-------|
| 0 | 16 | Name, zero filled |
| 16 | 4 | Sequence: of the change, one more for each, from 1 after Format |
| 20 | 4 | Length of the data |
| 24 | 4 | CRC-32 of the data as stored, without padding |
| 28 | 16 | AES-256-SIV tag; 0 without a key |
| 44 | 1 | Kind: `0xF1` a file, `0x0D` a file removed (length 0), `0xC9` a file's record copied to a new sector, with its sequence and tag |
| 45 | 3 | 0 |
| 48 | 4 | CRC-32 of bytes 0 to 47 |

On an encrypted volume HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)), with the
volume key as input key and the salt as salt, gives with each info string (ASCII, no terminator):

| Info | Size | Use |
|------|------|-----|
| `ssffs v3 siv` | 64 | AES-256-SIV key of the records. Associated data, 21 bytes: the name's 16, the sequence's 4, and one byte that is 1 for a removal and 0 otherwise |
| `ssffs v3 dir` | 32 | AES-256-CMAC key of the sector headers |
| `ssffs v3 kcv` | 8 | Key check value |

<a id="api-summary"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFFSFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt, outcomeOutOpt)`](#ssffsformat) | Create an empty volume |
| [`bool SSFFSMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, outcomeOutOpt)`](#ssffsmount) | Mount a volume |
| [`void SSFFSUnmount(vol)`](#ssffsunmount) | Unmount a volume |
| [`void SSFFSStat(vol, statOut)`](#ssffsstat) | Space, file count and number of changes |
| [`bool SSFFSReadFile(vol, nameStr, bufOut, bufSize, readLenOut, outcomeOutOpt)`](#ssffsreadfile) | Read a whole file |
| [`bool SSFFSWriteFile(vol, nameStr, data, dataLen, outcomeOutOpt)`](#ssffswritefile) | Create or atomically replace a file |
| [`bool SSFFSSize(vol, nameStr, fileLenOut, outcomeOutOpt)`](#ssffssize) | Size of a file |
| [`bool SSFFSRemove(vol, nameStr, outcomeOutOpt)`](#ssffsremove) | Delete a file |
| [`bool SSFFSListNext(vol, nameStrInOut, nameStrSize, fileLenOutOpt, outcomeOutOpt)`](#ssffslistnext) | Next file name in sorted order |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_FS_NAME_MAX_LEN` | Constant | `15`, most characters in a file name |
| `SSF_FS_KEY_SIZE` | Constant | `32`, the volume key size |
| `SSF_FS_TAG_SIZE` | Constant | `16`, the tag of each record and of each sector header |
| `SSF_FS_SALT_SIZE` | Constant | `16`, the salt given to `SSFFSFormat()` with a key |
| `SSF_FS_MIN_SECTORS` | Constant | `4`, the smallest volume: the newest sector, the next one opened, and two of files |
| `SSF_FS_MAX_FILE_SIZE` | Constant | The largest file: `64428` with the defaults |
| `SSF_FS_ROOM` | Constant | Record bytes of a sector: `64480` with the defaults |
| `SSF_FS_REC_SIZE(len)` | Macro | Bytes a file of `len` bytes takes as a record |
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

Creates an empty volume; mounts nothing. It erases every sector, and one of them twice. Over a
volume of this geometry a cut leaves the old volume, whole, or no volume (`NOT_FORMATTED`), or
the new empty one with its own key; once Format has returned `true` the old volume never
returns. The sequence of changes starts again at 0.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctxOpt` | in | `void *` | Port context. With `ssffssim`, an `SSFFSSim_t *` matching the build's geometry with at least `sectorCount` sectors. |
| `sectorCount` | in | `uint16_t` | At least `SSF_FS_MIN_SECTORS`; the volume at most 2 GB |
| `keyOpt` | in | `const uint8_t *` | `NULL` for no encryption, else the `SSF_FS_KEY_SIZE`-byte key: uniformly random (RFC 5116 §2.1), never a password or serial number, which can be guessed offline from the volume |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE` |
| `saltOpt` | in | `const uint8_t *` | `NULL` with no key, else `SSF_FS_SALT_SIZE` random bytes, fresh at each Format |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`); `false` with `DEVICE`: a read, program or erase failed; format again.

<a id="ssffsmount"></a>

### [↑](#functions) [`bool SSFFSMount()`](#functions)

```c
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOutOpt);
```

Finds the newest sector and builds the directory in RAM from its directory and records; writes
nothing. Runs up to three times when reads fail. On failure `*vol` is zeroed and may be mounted
again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | out | `SSFFSVol_t *` | Volume: zeroed before its first Mount (a `static` one is), and not mounted. Non-`NULL`. |
| `ctxOpt` | in | `void *` | Port context, as for `SSFFSFormat()` |
| `sectorCount` | in | `uint16_t` | The count given to `SSFFSFormat()` |
| `keyOpt` | in | `const uint8_t *` | `NULL` for no encryption, else the format key |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE` |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`); `false` with `NOT_FORMATTED`, `MISMATCH`, `KEY` or `DEVICE` (mount
again; never format on it).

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
| `totalBytes` | The [promise](#space) in bytes of records: `(sectorCount - 2) / 2` sectors, rounded down, of `SSF_FS_ROOM` bytes. Each file takes `SSF_FS_REC_SIZE()` of its length |
| `maxWriteBytes` | Largest new file that fits now, at most `SSF_FS_MAX_FILE_SIZE`; `0` also when not even an empty one does, `maxFiles` is reached or the volume has had all its changes. A replace can use the old file's bytes as well |
| `fileCount`, `maxFiles` | Files on the volume, and `SSF_FS_MAX_FILES` |
| `generation` | The sequence: one more for each change, `0` on an empty volume after Format |
| `encrypted` | `true` on an encrypted volume |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `statOut` | out | `SSFFSStat_t *` | Figures. Non-`NULL`. |

**Returns:** nothing.

<!-- doccheck: include ssffs.h -->
```c
bool AppFSHasRoomFor(SSFFSVol_t *vol, size_t len)
{
    SSFFSStat_t stat;

    SSFFSStat(vol, &stat);
    return len <= stat.maxWriteBytes;
}
```

<a id="ssffsreadfile"></a>

### [↑](#functions) [`bool SSFFSReadFile()`](#functions)

```c
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut, size_t bufSize,
                   size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt);
```

Reads the whole file and checks its CRC, and its tag when encrypted. A record that does not read
or does not check is read once more before the call fails.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `bufOut` | out | `uint8_t *` | File content; the file's bytes zeroed if it fails its checks or does not read, not written on `NOT_FOUND` and `BUF_TOO_SMALL`. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `readLenOut` | out | `size_t *` | File size, also on `BUF_TOO_SMALL`; `0` on any other `false` outcome. Non-`NULL`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`); `false` with `NOT_FOUND`, `BUF_TOO_SMALL`, `CORRUPT`, `AUTH_FAIL` or
`DEVICE` (the record did not read: read again).

<a id="ssffswritefile"></a>

### [↑](#functions) [`bool SSFFSWriteFile()`](#functions)

```c
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt);
```

Creates or atomically replaces the file ([a change](#change)). Identical data writes nothing. On
`false` every file keeps its content; after `DEVICE` see [Limits](#limits).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `data` | in | `const uint8_t *` | Content, which must not change during the call. Non-`NULL`, even when `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Any; more than `SSF_FS_MAX_FILE_SIZE`, or than fits, gives `FULL` |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, or `UNCHANGED`); `false` with `FULL`, `TOO_MANY_FILES` or `DEVICE`.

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
| `fileLenOut` | out | `size_t *` | File size; `0` if there is no such file. Non-`NULL`. |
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

Deletes the file ([a change](#change)): it appends a record that says so. A volume full of
files does not stop it. If there is no such file it writes nothing.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, or `NOT_FOUND` if there was no such file); `false` with `FULL` (the
volume has had 2^32 - 1 changes) or `DEVICE`, and the file is still there.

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
