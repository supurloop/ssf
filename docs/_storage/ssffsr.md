# ssffsr — Power-Fail-Safe Flash Record Log

[SSF](../../README.md) | [Storage](../../_storage/README.md)

An append-only log of records on NOR flash, kept in a ring of erase sectors: when the ring is full
the oldest sector is erased for new records. Up to four clients each keep a cursor in the log that
says which records they have handled. Optional AES-SIV encryption; no heap.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Encryption](#encryption) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [Flash Layout](#layout) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssffsr_opt.h`](../../_opt/ssffsr_opt.h)
- [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssffssim`](ssffssim.md) when `SSF_FSR_ENABLE_STORAGE_SIM` is `1` (the default)
- [`ssfaessiv`](../_crypto/ssfaessiv.md), [`ssfaescmac`](../_crypto/ssfaescmac.md),
  [`ssfhkdf`](../_crypto/ssfhkdf.md), [`ssfcrypt`](../_crypto/ssfcrypt.md) when
  `SSF_FSR_ENABLE_ENCRYPTION` is `1`

<a id="notes"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Notes

- **Volume:** `sectorCount` consecutive erase sectors of one device, at least 2; pass the same
  count to `SSFFSRFormat()` and `SSFFSRMount()`. Typical: 16 sectors of 64 KB.
- **Records** are 1 to `SSF_FSR_MAX_RECORD` bytes, appended whole and never changed. Each has an
  **offset**, a 64-bit number that only grows and is never used again until the next Format.
  `SSFFSRTell()` gives the offset of a reader's next record.
- **The ring:** records fill one sector after the other. When the newest sector has no room for a
  record, the call that writes it erases the oldest sector and goes on there. So the log keeps the
  last `sectorCount - 1` to `sectorCount` sectors of records, and drops the oldest ones a sector at
  a time, whether or not a client has handled them.
- <a id="clients"></a>**Clients and cursors:** a client is a number, 0 to `SSF_FSR_MAX_CONSUMERS - 1`. It reads
  with a reader started at its cursor (`SSF_FSR_FROM_SERVICE`), and once it has handled the records
  it calls `SSFFSRService()` with the reader's offset. The cursor is stored in the log as a small
  record of its own, and copied into the header of each new sector, so it survives power cuts and
  the ring. A cursor only rises. A client that does not use its cursor costs no space.
- **Power** may be removed at any time. A record whose Append returned `true` is there after the
  next Mount, and so is a cursor whose Service returned `true`. A record that was being written when
  the power went is either whole or reads `CORRUPT` once.
- **A cut costs the rest of a sector.** Nothing is written after a record that did not end: the next
  record opens a new sector. Many cuts in a row, with little logged between, use up the ring and
  drop old records early. Log less while the supply is not yet stable.
- **Mount reads only**: the header of every sector, and the records of the newest one. Mounting
  after a cut is safe, and mounting twice gives the same log.
- **Damaged content** is never returned as good: every record has a CRC-32, and a tag on an
  encrypted volume. Without a key, heavy damage passes a CRC-32 about once in 2^32; one flipped bit
  is always found.
- **Decay:** a flipped bit in a record loses that record (`CORRUPT`). In the first 8 bytes of a
  record, or in blank flash of the newest sector, it loses the rest of that sector's records (one
  `CORRUPT`). In a sector's header it loses that sector's records (`LOST`). Records of other sectors
  are not affected.
- **Time:** calls block until the flash work is done. An Append or Service programs its record;
  about once in a sector of records it also erases a sector. `SSFFSRFormat()` erases every sector.
  Estimates for SPI NOR with 64 KB sectors (erase 0.15 s typical, 2 s at worst):

  | Call | Erases | Typical | Worst |
  |------|--------|---------|-------|
  | Append, Service | 0, or 1 when a sector is opened | 0.15 s | 2 s |
  | Format of 16 sectors | 16 | 2.4 s | 32 s |
  | Mount | 0 | reads 112 bytes of each sector, and one sector | |

  An application that cannot wait queues its records in RAM and appends them from a task.
- **Wear** is even: each sector is erased once for each turn of the ring
  ([Sizing](#ex-sizing)).
- <a id="limits"></a>**Limits:**
  - *A failed or cut call may show.* A record whose Append returned `DEVICE`, or was cut, may be read
    whole later: append it again and it can be there twice. The same for Service: its cursor may
    count after the next Mount. After a failed call that opened a sector, the oldest sector's records
    are not read until the next Mount, which may find them again.
  - *Weak bits.* A cut can leave a bit that reads one way at one Mount and the other way later. If it
    lies in blank flash or in a record's first 8 bytes, records appended after it with `true` can
    be lost with the rest of their sector; in a sector header, that sector. Nothing looks for such
    bits.
  - *The newest sector's header.* If it decays, that sector's records are lost, the cursors go back
    to those of the sector before (records are delivered again, never skipped), and the offsets of
    the lost sector are given to new records: an offset kept outside the log can then name another
    record.
  - *A read that fails.* The module makes each read once; the port retries
    ([Porting](#porting)). A failed read counts as damage: `SSFFSRReadRecord()` passes the
    record, or the rest of its sector, and a Mount counts a sector whose header did not read as not
    there. If that was the newest sector, an older one is taken as the newest, and the next sector
    opened erases the real one: up to a sector of records lost. If reads fail for a while, do not
    write until a Mount has succeeded with reads working.
  - *A program that fails without a word.* Nothing is read back. If the flash reports success for a
    program that did not land, Append returns `true` and the record reads `CORRUPT` later; in a
    sector header, that sector is lost at the next Mount.
  - *A sector that is bad for good.* When the ring comes to a sector that no longer erases or
    programs, every Append and Service returns `DEVICE` from then on. The records stay readable.
  - *A cut Format* leaves a part of the old log, which mounts with the old key, or no volume
    (`NOT_FORMATTED`): format again. With a new key the old part gives `KEY`; an application that
    changes keys remembers that it began a Format.
  - *A lower `SSF_FSR_MAX_RECORD`* than the build that wrote the log: a longer record reads
    `CORRUPT`, with the rest of its sector.
  - *2^40 sectors opened* end the log (`DEVICE` until Format): 16 million erases of each sector on
    the largest volume, more on smaller ones.
- **Damaged and crafted flash** never makes a call read or write outside the volume object, its stack,
  the caller's buffers or the volume's flash range.
- **Errors:** calls return `bool`, and the reason through the optional `outcomeOutOpt`.
  `NULL` pointers, an unmounted volume, a record length out of range and an offset for
  `SSFFSRService()` past the end of the log trap via `SSF_REQUIRE`.

  | Outcome | Returned by | Meaning |
  |---------|-------------|---------|
  | `OK` | all | Done |
  | `UNCHANGED` | `Service` (true) | The cursor is already there or past it; nothing written |
  | `END` | `ReadRecord` (false) | No more records; the reader stays, and gets records appended later |
  | `BUF_TOO_SMALL` | `ReadRecord` (false) | `*recordLenOut` is the record's length; the reader stays |
  | `LOST` | `ReadRecord` (false) | Records were dropped by the ring before the reader got them, or a sector's header is damaged; the reader is past them |
  | `CORRUPT` | `ReadRecord` (false) | A record is damaged, was cut, or did not read; the reader is past it, or past the rest of its sector |
  | `AUTH_FAIL` | `ReadRecord` (false) | An encrypted record has a good CRC and a bad tag: it was altered or moved; the reader is past it |
  | `DEVICE` | `Format`, `Append`, `Service` (false) | A program or erase failed; call again. `Mount` (false): no sector header could be read; try again, never format on it |
  | `NOT_FORMATTED` | `Mount` (false) | No sector has a header |
  | `MISMATCH` | `Mount` (false) | Formatted with another sector size, program unit, sector count or format version |
  | `KEY` | `Mount` (false) | Key missing, wrong, or given for an unencrypted volume |

- **Threads** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`): each mounted volume has its own mutex,
  held for the whole call, so one volume can be used from several threads.
  - A reader belongs to one thread at a time. `SSFFSRTell()` takes no lock.
  - No call may overlap the volume's `SSFFSRMount()` or `SSFFSRUnmount()`. Calls on different
    volumes may overlap, `SSFFSRMount()` included.
  - `SSFFSRFormat()` takes no lock: never format a range a volume is mounted on.
  - Two volumes on one device: the port must lock the bus ([Porting](#porting)).
  - Never call from an interrupt handler: calls wait for programs and erases.
- **No DBC in per-field and per-byte helpers:** `_SSFFSRPut`, `_SSFFSRGet`, `_SSFFSRIsAll`,
  `_SSFFSRWipeStack` and `_SSFFSRIsKeyValid` run once per field or byte for callers that have already
  checked their parameters, or take any value and are what the public functions check their arguments
  with.

<a id="usage"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Usage

**Mount, or format a blank device and mount:**

<!-- doccheck: include ssffsr.h -->
```c
#define APP_LOG_SECTORS (16u)

static SSFFSRVol_t _appLog;

/* Format only on NOT_FORMATTED: on MISMATCH or KEY it would erase a log the build or key */
/* cannot read, and DEVICE is a flash that did not answer.                                */
bool AppLogStart(void *flashCtx)
{
    SSFFSROutcome_t outcome;

    if (SSFFSRMount(&_appLog, flashCtx, APP_LOG_SECTORS, NULL, 0, &outcome)) return true;
    if (outcome != SSF_FSR_OUTCOME_NOT_FORMATTED) return false;
    if (SSFFSRFormat(flashCtx, APP_LOG_SECTORS, NULL, 0, NULL, &outcome) == false) return false;
    return SSFFSRMount(&_appLog, flashCtx, APP_LOG_SECTORS, NULL, 0, &outcome);
}
```

**Log an event:**

<!-- doccheck: include ssffsr.h -->
```c
/* One record per event: time, code and argument, little endian. */
bool AppLogEvent(SSFFSRVol_t *vol, uint32_t time, uint16_t code, uint16_t arg)
{
    uint8_t rec[8];

    rec[0] = (uint8_t)time;
    rec[1] = (uint8_t)(time >> 8);
    rec[2] = (uint8_t)(time >> 16);
    rec[3] = (uint8_t)(time >> 24);
    rec[4] = (uint8_t)code;
    rec[5] = (uint8_t)(code >> 8);
    rec[6] = (uint8_t)arg;
    rec[7] = (uint8_t)(arg >> 8);
    return SSFFSRAppend(vol, rec, sizeof(rec), NULL);
}
```

<a id="ex-upload"></a>

**Upload a client's unhandled records in batches:**

<!-- doccheck: include ssffsr.h -->
```c
/* Room for at least two of the largest records, each with a 2-byte length prefix */
#define APP_UPLOAD_BATCH (2u * (SSF_FSR_MAX_RECORD + 2u))

bool AppUpload(const uint8_t *data, size_t len);   /* true once the server acknowledged */

/* Sends client 0's oldest unhandled records, then moves its cursor past them. A cut or a */
/* failed upload sends them again next time: at least once, never skipped.                */
bool AppLogUploadOnce(SSFFSRVol_t *vol)
{
    static uint8_t batch[APP_UPLOAD_BATCH];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t used = 0;
    size_t len;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    while ((sizeof(batch) - used) > 2u)
    {
        if (SSFFSRReadRecord(vol, &reader, &batch[used + 2u], sizeof(batch) - used - 2u, &len,
                             &outcome))
        {
            batch[used] = (uint8_t)len;
            batch[used + 1u] = (uint8_t)(len >> 8);
            used += 2u + len;
        }
        /* END: nothing more; BUF_TOO_SMALL: the next record goes in the next batch */
        else if ((outcome == SSF_FSR_OUTCOME_END) ||
                 (outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL)) break;
        /* LOST, CORRUPT, AUTH_FAIL: the reader is past the gap; keep reading */
    }
    if ((used != 0) && (AppUpload(batch, used) == false)) return false;
    /* Also with nothing to send: the cursor moves past gaps, so they are not met again */
    return SSFFSRService(vol, 0, SSFFSRTell(&reader), &outcome);
}
```

**Dump the whole log (a diagnostic port):**

<!-- doccheck: include ssffsr.h -->
```c
void AppPrintRecord(const uint8_t *rec, size_t len);

/* Reads from the oldest record to the end; moves no cursor, so uploads are unaffected. */
void AppLogDump(SSFFSRVol_t *vol)
{
    static uint8_t rec[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        if (SSFFSRReadRecord(vol, &reader, rec, sizeof(rec), &len, &outcome))
        { AppPrintRecord(rec, len); }
        else if (outcome == SSF_FSR_OUTCOME_END) break;
        /* LOST, CORRUPT, AUTH_FAIL: a gap was passed */
    }
}
```

<a id="ex-sizing"></a>

**Sizing and lifetime.** A record takes `roundup(12 + len, P)` bytes (`roundup(28 + len, P)`
encrypted), `P` being `SSF_FSR_PROGRAM_UNIT`. A cursor record takes `roundup(20, P)`
(`roundup(36, P)`). A sector holds `A = SSF_FSR_SECTOR_SIZE - 112` bytes of records. With `N`
sectors:

```text
history kept      = (N - 1) x A to N x A bytes of records, less each sector's unused end
erases per sector = sectors opened / N
sectors opened   ~= (bytes of all records, cursor records included) / A, plus one for each
                    power cut or failed call
payload lifetime ~= rated cycles x N x A x len / record size
```

Example: 16 sectors of 64 KB, `P` 1, unencrypted, 200-byte events (212 bytes each) keep 4,600 to
4,900 events; at 100,000 rated cycles that is about 99 GB of events, 3 years at 1 KB/s. Batch tiny
events: a 32-byte event takes 44 bytes (60 encrypted).

<a id="encryption"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Encryption

With `SSF_FSR_ENABLE_ENCRYPTION` `1`, a volume formatted with a key encrypts every record, cursor
records included; encrypted and unencrypted volumes can coexist.

- **Construction:** AES-256-SIV ([RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)) for each
  record, with the record's offset, length, type and client as associated data: a record copied to
  another place fails. SIV needs no nonce or RNG. Each sector header carries a 16-byte AES-256-CMAC
  ([RFC 4493](https://www.rfc-editor.org/rfc/rfc4493)). CRCs cover the stored bytes.
- **Keys:** pass the 32-byte key to `SSFFSRFormat()` and `SSFFSRMount()`, and 16 random salt
  bytes to `SSFFSRFormat()` (a hardware RNG or seeded [`ssfprng`](../_crypto/ssfprng.md)).
  HKDF-SHA256 derives the SIV key, the header key and a key check value from the key and the salt.
  Each sector header stores the salt and the check value; a wrong key fails Mount with `KEY`. The key
  is never written to flash; the derived keys in the volume are zeroed by `SSFFSRUnmount()` or a
  failed Mount, and no key, derived key or decrypted data is left on the stack when a call returns.
  Compilers also spill key words where no wipe in the source reaches, so the calls on an encrypted
  volume that use a key zero [`SSF_FSR_STACK_WIPE_SIZE`](#configuration) bytes of dead stack before
  they return. `0` turns that off. CPU registers are not cleared.
- **Give each device, and each volume on it, a key of its own:** a whole image of another volume
  under the same key mounts and reads.
- **Reads:** a record whose tag fails reads `AUTH_FAIL` with its bytes in the buffer zeroed. Damage
  of the flash gives `CORRUPT`, not `AUTH_FAIL`: the CRC is checked first (damage passes it about
  once in 2^32, and then reads `AUTH_FAIL`).
- **Protected:** record contents (confidential and authenticated), their place in the log, and the
  sector headers with the cursors in them.
- **Not protected:**
  - Lengths, the order in time, which records are cursor records and of which client, and the
    cursors in sector headers are visible.
  - Replay of a whole older image of the volume, or of an older state of one sector with fewer
    records (no rollback protection).
  - Destroying records; cursors can be moved back by it.
  - Old ciphertext stays until its sector is erased (no secure delete).
  - A Mount without the key is refused with `KEY`, but the flag that says a volume is encrypted is
    not authenticated: never mount without the key a volume that should have one.
- **Timing:** no branch depends on the key or record content.
  [`ssfaes`](../_crypto/ssfaes.md) uses table lookups: on a part with a data or flash cache, the
  time of a call can vary slightly with the key and the content. Power analysis is not considered.
- **On `KEY`:** never format and never retry without the key. Check the key by the
  application's own means; if it is right, the flash was altered: treat it as tampering, and
  format only by deliberate policy (the log is then lost).
- **Changing the key:** format with the new key; the log starts empty.

<!-- doccheck: include ssffsr.h -->
```c
bool AppRandom(uint8_t *buf, size_t len);   /* A hardware RNG */

bool AppSecureLogStart(SSFFSRVol_t *vol, void *flashCtx, const uint8_t key[SSF_FSR_KEY_SIZE])
{
    SSFFSROutcome_t outcome;
    uint8_t salt[SSF_FSR_SALT_SIZE];

    /* On KEY never retry without the key */
    if (SSFFSRMount(vol, flashCtx, 16u, key, SSF_FSR_KEY_SIZE, &outcome)) return true;
    if (outcome != SSF_FSR_OUTCOME_NOT_FORMATTED) return false;
    if (AppRandom(salt, sizeof(salt)) == false) return false;
    if (SSFFSRFormat(flashCtx, 16u, key, SSF_FSR_KEY_SIZE, salt, &outcome) == false) return false;
    return SSFFSRMount(vol, flashCtx, 16u, key, SSF_FSR_KEY_SIZE, &outcome);
}
```

<a id="porting"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Porting

By default the module runs on [`ssffssim`](ssffssim.md), a RAM NOR simulator. On a target, set
`SSF_FSR_ENABLE_STORAGE_SIM` to `0` and define three macros where `ssffsr.c` sees them (for
example in `_opt/ssffsr_opt.h`):

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_FSR_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)` | The data cannot be read: an error that persists after the port's own retries |
| `bool SSF_FSR_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)` | The program failed |
| `bool SSF_FSR_PORT_ERASE(void *ctx, uint32_t offset)` | The erase failed. Returns when the erase is done |

- **`ctx`** is the pointer given to `SSFFSRFormat()` and `SSFFSRMount()`.
- **`offset`** is relative to the volume, `0` to `sectorCount x SSF_FSR_SECTOR_SIZE - 1`; the
  port adds the base address. Erases are sector-aligned; programs are multiples of
  `SSF_FSR_PROGRAM_UNIT` in offset and length, within one sector.
- **Programs** are up to `SSF_FSR_WORK_BUF_SIZE` bytes and can cross pages: split them at the page
  boundaries of serial NOR, as the example below does.
- **Reads** are up to `SSF_FSR_MAX_RECORD` + 20 bytes, within one sector.
- **`READ`** returns `false` for any read that did not deliver the stored data. **Retry short errors
  (bus, ECC) inside the port:** the module reads once, and takes a failed read as lost data
  ([Limits](#limits)). ECC errors must return `false`, not fault: a cut can leave a unit with bad ECC
  that Mount must read past. A port that reports success with wrong bytes, such as all `0xFF` from a
  chip without power, cannot be told from a blank flash.
- **`PROGRAM` and `ERASE` return only when the work is done** and report its true result: nothing is
  read back. A port that queues the work and answers early must not be used; queue records above
  the module instead.
- **Watchdog:** kick it in the port's wait. One erase can take seconds; `SSFFSRFormat()` makes
  `sectorCount` of them, every other call one at most.
- **Shared bus:** if two volumes share a device, or the bus has other users, the port must lock
  it.
- **Geometry:** `SSF_FSR_SECTOR_SIZE` must equal the erase size, and `SSF_FSR_PROGRAM_UNIT` the
  device's program unit, or each a multiple (program unit up to 16).
- **Check the port on the part** before first use: [`tools/fsportcheck`](ssffs.md#portcheck), built
  with `SSF_FSPC_FOR_FSR` `1`.
- **On SLC NAND:** use [`ssfnand`](ssfnand.md) as the port, with `SSF_FSR_PORT_ERASE` as
  `SSFNANDErase`. Each sector is a virtual sector of the layer, so `SSF_FSR_SECTOR_SIZE` need
  not match the NAND block; options for NAND are in its [NAND profile](ssfnand.md#ex-profile).
  - *Each record costs at least one NAND page*, and a block has only so many
    ([the page budget](ssfnand.md#sizing)). Set `SSF_FSR_WORK_BUF_SIZE` to the longest record with
    its header and tail, so that a record is one program. If a sector's pages run out before its
    bytes, that Append returns `DEVICE` and the next one opens the next sector: size the sector
    for the shortest records to avoid it.
  - *A lost page* costs what decay costs ([Notes](#notes)): its record, the rest of its sector, or the
    sector if it held the header. If it held the only header of a new log, Mount returns
    `NOT_FORMATTED`.

<!-- doccheck: include ssffsr.h -->
```c
/* In the port: the volume starts at APP_LOG_BASE on an SPI NOR with 256-byte pages. */
bool AppNorRead(uint32_t addr, uint8_t *buf, size_t len);
bool AppNorPageProgram(uint32_t addr, const uint8_t *data, size_t len); /* Waits until done */
bool AppNorEraseSectorStart(uint32_t addr);  /* Issues the erase and returns */
bool AppNorIsBusy(void);                     /* Status register busy bit */
void AppWatchdogKick(void);

#define APP_LOG_BASE (0x00200000ul)
#define APP_NOR_PAGE (256u)

static void AppNorWaitIdle(void)
{
    while (AppNorIsBusy()) AppWatchdogKick();
}

bool AppLogPortRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    (void)ctx;
    AppNorWaitIdle();
    return AppNorRead(APP_LOG_BASE + offset, buf, len);
}

bool AppLogPortProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint32_t addr = APP_LOG_BASE + offset;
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

bool AppLogPortErase(void *ctx, uint32_t offset)
{
    (void)ctx;
    AppNorWaitIdle();
    if (AppNorEraseSectorStart(APP_LOG_BASE + offset) == false) return false;
    AppNorWaitIdle();
    return true;
}

/* And where ssffsr.c sees them, with SSF_FSR_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_FSR_PORT_READ(ctx, offset, buf, len) AppLogPortRead(ctx, offset, buf, len)
 *   #define SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) AppLogPortProgram(ctx, offset, data, len)
 *   #define SSF_FSR_PORT_ERASE(ctx, offset) AppLogPortErase(ctx, offset)
 */
```

<a id="configuration"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Configuration

Options are in [`_opt/ssffsr_opt.h`](../../_opt/ssffsr_opt.h); they are independent of
[`ssffs`](ssffs.md)'s. Changing `SSF_FSR_SECTOR_SIZE` or `SSF_FSR_PROGRAM_UNIT` makes existing
volumes fail Mount with `MISMATCH`.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FSR_SECTOR_SIZE` | `65536` | Erase sector size: 512 to 16777216, a multiple of the program unit |
| `SSF_FSR_PROGRAM_UNIT` | `1` | Smallest program unit: 1, 2, 4, 8 or 16 bytes |
| `SSF_FSR_MAX_RECORD` | `4096` | Longest record, 1 to 65535; with its overhead it must fit a sector after the header. A record is read with one `READ` of this size |
| `SSF_FSR_MAX_CONSUMERS` | `1` | Clients with a cursor, 1 to 4. The format has room for 4 in every build |
| `SSF_FSR_WORK_BUF_SIZE` | `64` | Stack work buffer, a multiple of the program unit up to 15872, and the longest program |
| `SSF_FSR_ENABLE_ENCRYPTION` | `0` (`1` in the unit test build) | `1` compiles in [encryption](#encryption); `0` leaves it out |
| `SSF_FSR_STACK_WIPE_SIZE` | `2304`, and 4 more for each byte of `SSF_FSR_WORK_BUF_SIZE` over 64 | Dead stack zeroed at the end of calls that use a key, 0 to 65536 and a multiple of 8; `0` turns it off (see [Resources](#resources)) |
| `SSF_FSR_ENABLE_STORAGE_SIM` | `1` | `1` uses [`ssffssim`](ssffssim.md) as the port; `0` the [`SSF_FSR_PORT_*` macros](#porting) |
| `SSF_FSR_EXHAUSTIVE_UNIT_TEST` | `0` | `1` makes the unit test flip every bit of its volume (slow) |

<a id="resources"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.2–5.2 KB | — | 1.1–2.9 KB | — |

- Low end: no encryption, one client. High end: encryption, 4 clients.
- The peak excludes the port's program call, and includes [`ssffssim`](ssffssim.md)'s.
  `tools/fsresources/run.sh` fails on a peak above this range, a heap call, static RAM, a
  variable shared with another module, recursion or a VLA.
- **Stack wipe** (`SSF_FSR_STACK_WIPE_SIZE`, encrypted volumes only): dead stack that must be there,
  so see that the stack has room for it. For another compiler, core or set of options than those of
  `tools/deadstack/run.sh`, run it with them (`DEFS`).
- `SSFFSRVol_t` is caller-owned: about 80 bytes, plus 120 with encryption compiled in and a mutex
  with thread support. `SSFFSRReader_t` is 24 bytes; any number of readers can be used.

<a id="layout"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Flash Layout

Format version 1. Numbers are little endian. *PU* is `SSF_FSR_PROGRAM_UNIT`; "padded" means with
zeros to a multiple of it. Each sector has a sequence number: the sector with sequence *s* is
sector *s* mod `sectorCount` of the volume, and a record's offset is its sector's sequence times
`SSF_FSR_SECTOR_SIZE` plus its place in the sector. A sector holds, from its start:

| Part | Bytes | Content |
|------|-------|---------|
| Header | 112 | See below |
| Records | each padded | One after the other; the rest of the sector is erased |

| Header byte | Size | Field |
|-------------|------|-------|
| 0 | 4 | Magic: `53 46 52 32` |
| 4 | 1 | Format version, 1 |
| 5 | 1 | Flags: bit 0 set on an encrypted volume |
| 6 | 1 | `SSF_FSR_PROGRAM_UNIT` |
| 7 | 1 | Cursors in the header, 4 |
| 8 | 4 | `SSF_FSR_SECTOR_SIZE` |
| 12 | 2 | Sectors in the volume |
| 14 | 2 | 0 |
| 16 | 8 | Sequence of the sector, 0 to 2^40 - 2 |
| 24 | 4 x 8 | The cursor of each client when the sector was opened |
| 56 | 8 | Key check value; 0 without a key |
| 64 | 16 | Salt; 0 without a key |
| 80 | 12 | 0 |
| 92 | 16 | AES-256-CMAC of bytes 0 to 91; 0 without a key |
| 108 | 4 | CRC-32 of bytes 0 to 107 |

| Record byte | Size | Field |
|-------------|------|-------|
| 0 | 2 | Length of the payload |
| 2 | 1 | Type: `A5` a data record, `5C` a cursor record |
| 3 | 1 | Client of a cursor record, else 0 |
| 4 | 4 | CRC-32 of bytes 0 to 3 |
| 8 | length | Payload; ciphertext on an encrypted volume. A cursor record: the cursor, 8 bytes |
| | 16 | AES-256-SIV tag; only on an encrypted volume |
| | 4 | CRC-32 of bytes 0 to 3, the payload as stored and the tag |
| | | Zeros to a multiple of PU |

Mount takes the sector with the highest sequence whose header is good as the newest, and the
sectors less than `sectorCount` below it as the log. A client's cursor is the highest of the one in
the newest header and those of the cursor records in the newest sector. The newest sector takes
more records if all its records are good and the rest of it reads erased.

On an encrypted volume HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)), with the
volume key as input key and the salt as salt, gives with each info string (ASCII, no terminator):

| Info | Size | Use |
|------|------|-----|
| `ssffsr v2 siv` | 64 | AES-256-SIV key of the records; the associated data is the record's offset (8 bytes) and record bytes 0 to 3 |
| `ssffsr v2 hdr` | 32 | AES-256-CMAC key of the sector headers |
| `ssffsr v2 kcv` | 8 | Key check value |

<a id="api-summary"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFFSRFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt, outcomeOutOpt)`](#ssffsrformat) | Create an empty log |
| [`bool SSFFSRMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, outcomeOutOpt)`](#ssffsrmount) | Mount a volume |
| [`void SSFFSRUnmount(vol)`](#ssffsrunmount) | Unmount a volume |
| [`bool SSFFSRAppend(vol, data, dataLen, outcomeOutOpt)`](#ssffsrappend) | Append a record |
| [`void SSFFSRStat(vol, statOut)`](#ssffsrstat) | Offsets of the log's ends |
| [`void SSFFSRReaderInit(vol, reader, from, consumer)`](#ssffsrreaderinit) | Start a reader |
| [`bool SSFFSRReadRecord(vol, reader, bufOut, bufSize, recordLenOut, outcomeOutOpt)`](#ssffsrreadrecord) | Read the next record |
| [`uint64_t SSFFSRTell(reader)`](#ssffsrtell) | Offset of a reader's next record |
| [`bool SSFFSRService(vol, consumer, throughOffset, outcomeOutOpt)`](#ssffsrservice) | Move a client's cursor forward |
| [`uint64_t SSFFSRServiceTell(vol, consumer)`](#ssffsrservicetell) | A client's cursor |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_FSR_KEY_SIZE` | Constant | `32`, the volume key size |
| `SSF_FSR_SALT_SIZE` | Constant | `16`, the salt given to `SSFFSRFormat()` with a key |
| `SSF_FSR_TAG_SIZE` | Constant | `16`, the tag of each encrypted record and of each sector header |
| `SSF_FSR_MIN_SECTORS` | Constant | `2`, the smallest volume |
| `SSF_FSR_HEADER_SIZE` | Constant | `112`, the header of each sector |
| `SSFFSROutcome_t` | Enum | Call outcome; see the [table in Notes](#notes) |
| `SSFFSRFrom_t` | Enum | Where [`SSFFSRReaderInit()`](#ssffsrreaderinit) starts a reader |
| `SSFFSRStat_t` | Struct | Figures from [`SSFFSRStat()`](#ssffsrstat) |
| `SSFFSRVol_t` | Struct | A mounted volume; caller-owned, fields private |
| `SSFFSRReader_t` | Struct | A place in the log; caller-owned, fields private |

<a id="function-reference"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Function Reference

<a id="ssffsrformat"></a>

### [↑](#functions) [`bool SSFFSRFormat()`](#functions)

```c
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOutOpt);
```

Creates an empty log; mounts nothing. Erases every sector, from the first to the last, then writes
one header. Offsets and cursors start again at 0, and once it has returned `true` nothing of the
old log is found again. A cut leaves a part of the old log or no volume ([Limits](#limits)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctxOpt` | in | `void *` | Port context. With `ssffssim`, an `SSFFSSim_t *` matching the build's geometry with at least `sectorCount` sectors. |
| `sectorCount` | in | `uint16_t` | At least `SSF_FSR_MIN_SECTORS`; the volume below 4 GB |
| `keyOpt` | in | `const uint8_t *` | `NULL` for no encryption, else the `SSF_FSR_KEY_SIZE`-byte key: uniformly random (RFC 5116 §2.1), never a password or serial number, which can be guessed offline from the volume |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FSR_KEY_SIZE` |
| `saltOpt` | in | `const uint8_t *` | `NULL` with no key, else `SSF_FSR_SALT_SIZE` random bytes, fresh at each Format |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `DEVICE`.

<a id="ssffsrmount"></a>

### [↑](#functions) [`bool SSFFSRMount()`](#functions)

```c
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, SSFFSROutcome_t *outcomeOutOpt);
```

Finds the log and the cursors; reads only. On `false` `*vol` is all zero and not mounted.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | out | `SSFFSRVol_t *` | Volume object, not mounted. Non-`NULL`. |
| `ctxOpt` | in | `void *` | Port context, as for `SSFFSRFormat()` |
| `sectorCount` | in | `uint16_t` | The count given to `SSFFSRFormat()` |
| `keyOpt` | in | `const uint8_t *` | `NULL` for an unencrypted volume, else its key |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FSR_KEY_SIZE` |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `NOT_FORMATTED`, `MISMATCH`, `KEY` or `DEVICE`.

<a id="ssffsrunmount"></a>

### [↑](#functions) [`void SSFFSRUnmount()`](#functions)

```c
void SSFFSRUnmount(SSFFSRVol_t *vol);
```

Unmounts: zeroes `*vol`, its keys included. Writes nothing; there is nothing to flush. Readers of
the volume must not be used afterwards, nor after a later Mount of the same object.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in-out | `SSFFSRVol_t *` | Mounted volume |

**Returns:** nothing.

<a id="ssffsrappend"></a>

### [↑](#functions) [`bool SSFFSRAppend()`](#functions)

```c
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOutOpt);
```

Appends a record. If it does not fit the newest sector, opens the next one first: that erases the
oldest sector once the ring is full. Once it has returned `true` the record survives a power cut.
On `false` the record may still be read later ([Limits](#limits)), and the next Append or Service
opens a new sector.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in-out | `SSFFSRVol_t *` | Mounted volume |
| `data` | in | `const uint8_t *` | The record. Non-`NULL`. |
| `dataLen` | in | `size_t` | 1 to `SSF_FSR_MAX_RECORD` |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `DEVICE`.

<a id="ssffsrstat"></a>

### [↑](#functions) [`void SSFFSRStat()`](#functions)

```c
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *statOut);
```

Fills `*statOut`:

| Field | Description |
|-------|-------------|
| `startOffset` | Offset of the first record of the oldest sector. A cursor below it has lost records to the ring |
| `endOffset` | Offset the next record gets; the start of the next sector after a failed call |
| `sectorCount` | Sector count |
| `encrypted` | Encrypted volume |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `statOut` | out | `SSFFSRStat_t *` | Figures. Non-`NULL`. |

**Returns:** nothing.

<!-- doccheck: include ssffsr.h -->
```c
/* True if client 0 has records it has not handled. */
bool AppLogHasWork(SSFFSRVol_t *vol)
{
    SSFFSRStat_t stat;

    SSFFSRStat(vol, &stat);
    return SSFFSRServiceTell(vol, 0) < stat.endOffset;
}
```

<a id="ssffsrreaderinit"></a>

### [↑](#functions) [`void SSFFSRReaderInit()`](#functions)

```c
void SSFFSRReaderInit(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                      uint8_t consumer);
```

Starts or restarts `*reader`. Reads no flash. A reader is not registered with the volume: it needs
no end call, and the ring does not wait for it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `reader` | out | `SSFFSRReader_t *` | Reader. Non-`NULL`. |
| `from` | in | `SSFFSRFrom_t` | `SSF_FSR_FROM_OLDEST`, `_END` (only records appended later) or `_SERVICE` (the client's cursor) |
| `consumer` | in | `uint8_t` | With `_SERVICE`, 0 to `SSF_FSR_MAX_CONSUMERS - 1`; else ignored |

**Returns:** nothing.

<a id="ssffsrreadrecord"></a>

### [↑](#functions) [`bool SSFFSRReadRecord()`](#functions)

```c
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut, size_t bufSize,
                      size_t *recordLenOut, SSFFSROutcome_t *outcomeOutOpt);
```

Reads and checks the next record and moves the reader past it. Cursor records are passed without a
word. `LOST`, `CORRUPT` and `AUTH_FAIL` each stand for a gap that the reader has passed; call again
for the records after it. The size of a gap shows as the change in `SSFFSRTell()`. It never
returns `DEVICE`: a read that fails counts as damage ([Limits](#limits)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | The reader's mounted volume |
| `reader` | in-out | `SSFFSRReader_t *` | Reader of this mount |
| `bufOut` | out | `uint8_t *` | Record; bytes past `*recordLenOut` are not written. The record's bytes are zeroed when it fails its check. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut`; `SSF_FSR_MAX_RECORD` fits any record |
| `recordLenOut` | out | `size_t *` | Record length on `OK` and `BUF_TOO_SMALL`. Non-`NULL`. With `BUF_TOO_SMALL` the length is from the record's header and not yet checked (at most `SSF_FSR_MAX_RECORD`): the read with a buffer of that size checks the record. |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `END` or `BUF_TOO_SMALL` (the reader stays), or
`LOST`, `CORRUPT` or `AUTH_FAIL` (moved on).

<a id="ssffsrtell"></a>

### [↑](#functions) [`uint64_t SSFFSRTell()`](#functions)

```c
uint64_t SSFFSRTell(const SSFFSRReader_t *reader);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `reader` | in | `const SSFFSRReader_t *` | Initialized reader |

**Returns:** the offset of the reader's next record, which `SSFFSRService()` takes. Takes no lock.

<a id="ssffsrservice"></a>

### [↑](#functions) [`bool SSFFSRService()`](#functions)

```c
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOutOpt);
```

Moves a client's cursor forward to `throughOffset`: appends a cursor record, as
`SSFFSRAppend()` appends a record, with the same cost and the same rules after `false`. An offset at
or below the cursor changes nothing and writes nothing (`UNCHANGED`). Once it has returned `true`
the cursor survives a power cut.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in-out | `SSFFSRVol_t *` | Mounted volume |
| `consumer` | in | `uint8_t` | 0 to `SSF_FSR_MAX_CONSUMERS - 1` |
| `throughOffset` | in | `uint64_t` | An offset that `SSFFSRTell()` gave for a reader of this mount. One past the end of the log traps. |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK` or `UNCHANGED`; `false` with `DEVICE`.

<a id="ssffsrservicetell"></a>

### [↑](#functions) [`uint64_t SSFFSRServiceTell()`](#functions)

```c
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `consumer` | in | `uint8_t` | 0 to `SSF_FSR_MAX_CONSUMERS - 1` |

**Returns:** the client's cursor: `0` until its first Service after a Format. It may be below
`startOffset`: a reader from it then gets `LOST` first.
