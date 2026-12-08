# ssffsr — Power-Fail-Safe Flash Record Log

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A record log for event and data logging on NOR flash: SPI NOR or the MCU's own flash. The app
appends records of 1 to `SSF_FSR_MAX_RECORD` bytes. Each Append is atomic and durable when it
returns. Readers read whole records from the oldest, from the end, or from a consumer's
service cursor. The cursor records, power-fail safe, how far a consumer (an uploader, say) has
handled the log, so after a reboot it resumes where it left off. The volume is a ring: when it
is full the oldest sector is dropped, and a reader that falls behind is told so. Sectors are
erased in strict rotation, so wear is even for any write pattern. Every record carries a
CRC-32, or with encryption an AES-CMAC tag over AES-CTR ciphertext. The module uses no heap:
all state lives in caller-owned volume and reader structs.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Encryption](#encryption) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssffsr_opt.h`](../../_opt/ssffsr_opt.h) (aggregated through `ssfoptions.h`)
- [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssffssim`](ssffssim.md) when `SSF_FSR_ENABLE_STORAGE_SIM` is `1` (the default)
- [`ssfaesctr`](../_crypto/ssfaesctr.md), [`ssfaescmac`](../_crypto/ssfaescmac.md),
  [`ssfhkdf`](../_crypto/ssfhkdf.md) and [`ssfcrypt`](../_crypto/ssfcrypt.md) when
  `SSF_FSR_ENABLE_ENCRYPTION` is `1`

<a id="notes"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Notes

- **Volumes.** A volume is `sectorCount` consecutive erase sectors of one device, at least
  `SSF_FSR_MIN_SECTORS` (3) and at most 4 GB in all. The app chooses the count at
  `SSFFSRFormat()` and gives the same count to `SSFFSRMount()`. Sector size, program unit and
  the largest record are compile-time options shared by every volume in a build. A volume
  holds one stream; several logs are several volumes on separate sector ranges.
- **The ring.** Sectors fill in turn. A record never spans sectors: when the next record does
  not fit, the rest of the sector stays blank and the next sector opens. The sector after the
  one being written is kept erased ahead, so opening a sector never waits for an erase first;
  the following sector is erased after the record is on flash. Opening a sector drops the
  oldest one when the ring is full. The volume therefore keeps between `sectorCount - 2` and
  `sectorCount - 1` sectors of records (see [Sizing and lifetime](#ex-sizing)).
- **Records.** One `SSFFSRAppend()` writes one record of 1 to `SSF_FSR_MAX_RECORD` bytes.
  There is no splitting, update or delete: records are read back exactly as appended, oldest
  first. On flash each record has an 8-byte header and a 4-byte CRC-32 (a 16-byte tag when
  encrypted) and is padded to `SSF_FSR_PROGRAM_UNIT`.
- **Offsets.** Every record has a 64-bit logical offset that only increases and is never
  reused, across sector opens, `SSFFSRReset()` and `SSFFSRFormat()`. `SSFFSRStat()` reports
  the window from `startOffset` (the oldest record) to `endOffset` (after the newest). Offsets
  count flash bytes (headers, checks and padding included), not payload.
- **Readers.** A reader is a caller-owned struct holding a position. It starts at the oldest
  record, at the end (only records appended later), or at a consumer's service cursor, and
  reads whole records forward. Readers are not registered with the volume: any number can
  run, an abandoned one costs nothing, and none needs a deinit. A reader belongs to the mount
  it was initialized on; after `SSFFSRUnmount()` it is invalid. `SSFFSRTell()` gives its
  position, the offset of its next record.
- **Service tracking.** Up to `SSF_FSR_MAX_CONSUMERS` consumers each have a service cursor
  that persists across power cuts. Records before the cursor are serviced. Reading does not
  service anything: the app calls `SSFFSRService()` with a reader's `SSFFSRTell()` after it
  has handled the records (for example, after an upload is acknowledged). A cut between
  handling and `SSFFSRService()` delivers those records again: delivery is at least once,
  never skipped. Servicing is in order only. Each call that moves a cursor writes one small
  service record (20 bytes at `SSF_FSR_PROGRAM_UNIT` 1, 32 encrypted), so service once per
  batch, not per record. The ring drops the oldest sector whether or not it is serviced; a
  consumer that falls behind reads `LOST` first.
- **Durability.** `SSFFSRAppend()` returns after the record is programmed and read back. A cut
  during an Append loses at most that record; every record before it is kept. A cut in the
  middle of a record's program closes that sector: the next Append opens a new one, so the
  rest of the sector stays unused. Mount never shows a partly written record; a record
  whose program finished may be shown even if power failed before the call returned.
- **Mount reads only.** `SSFFSRMount()` reads every sector header and walks the newest
  sector's records, checking the last one and that the rest of the sector is blank. It never
  programs or erases, so a reboot loop cannot wear the flash. Damaged records never fail
  Mount: readers report them.
- **Bit decay.** A bit that flips after a write (retention loss, disturb) is never returned as
  data. What it costs depends on where it lands:
  - In a record's payload or check: that record reads as `CORRUPT` (`AUTH_FAIL` encrypted).
  - In a record's header: the reader cannot find the next record, so the rest of that sector
    reads as one `CORRUPT` (the bytes skipped are the change in `SSFFSRTell()`).
  - In the header of a sector inside the window: that sector and every older one leave the
    window, and readers there get `LOST`.
  - In the newest sector's header: that sector's records are lost. Mount takes the sector
    before it as the newest and makes the next open skip a sequence number, so encrypted
    records never reuse a nonce. Not covered: that flip followed by a cut between the next
    open's erase and its header program, or a second flip in that flagged header.
  Sector headers are stored once; the per-record CRC limits most flips to one record.
- **Wear.** Sectors are erased in strict rotation, so every sector of a volume wears equally
  for any write pattern; no erase counts are kept or reported. Across volumes wear is not
  levelled: size a busy log for its lifetime (see [Sizing and lifetime](#ex-sizing)). Mount
  cannot tell whether the spare's erase finished, so the first sector open after each Mount
  erases it again: at most one extra erase per boot.
- **Flash rules.** Between erases every program unit is programmed at most once, and records
  are padded to `SSF_FSR_PROGRAM_UNIT`. The module works on MCU flash with ECC that forbids
  reprogramming a word and on serial NOR with partial-page limits.
- **Not for firmware images.** A downloaded image belongs in a raw slot in the bootloader's own
  format, which the bootloader reads without file-system code.
- **Errors.** Each call returns `bool` and, through an optional `outcomeOpt`, an
  `SSFFSROutcome_t`. `true` means the call did what its name says; `false` means it did not,
  and the outcome says why. Programming errors (`NULL` pointers, a volume that is not
  mounted, a reader of another volume or mount, a record of 0 or more than
  `SSF_FSR_MAX_RECORD` bytes, a service offset that is not a record boundary) are DBC
  asserts.

  | Outcome | Returned by | Meaning |
  |---------|-------------|---------|
  | `OK` | all | Done. |
  | `UNCHANGED` | `Service`, `Reset` (true) | Nothing new to record; no flash activity. |
  | `END` | `ReadRecord` (false) | No record yet; the reader did not move. Call again after more Appends. |
  | `BUF_TOO_SMALL` | `ReadRecord` (false) | Nothing copied, the reader did not move; `*recordLen` is the record's length. |
  | `LOST` | `ReadRecord` (false) | The reader's record was dropped (ring or `Reset`); the reader moved to the oldest record. |
  | `CORRUPT` | `ReadRecord` (false) | A record or the rest of a sector failed its checks and was skipped. |
  | `AUTH_FAIL` | `ReadRecord` (false) | An encrypted record failed authentication and was skipped; the buffer is zeroed. |
  | `DEVICE` | `Format`, `Append`, `Reset`, `Service` (false) | A program or erase failed (read-back verify included). |
  | `NOT_FORMATTED` | `Mount` (false) | No valid sector header. |
  | `MISMATCH` | `Mount` (false); `Format`, `Append`, `Reset`, `Service` (false) | `Mount`: formatted with another geometry or format version. Others: the sequence or offset counters are exhausted (not reachable in practice). |
  | `KEY` | `Mount` (false) | Key missing for an encrypted volume, wrong, or given for an unencrypted one. |

  After `LOST`, `CORRUPT` or `AUTH_FAIL` the reader has moved on: the next call continues.
- **Threads.** With `SSF_CONFIG_ENABLE_THREAD_SUPPORT` set to `1`, each mounted volume has its
  own mutex, held for the whole of every call. Calls on one volume from several threads are
  then safe; a slow reader never blocks the writer for longer than one call. Rules:
  - No call may overlap the volume's `SSFFSRMount()` or `SSFFSRUnmount()`.
  - A reader is used by one thread at a time. It may be handed to another thread between
    calls (for example, a reading thread and an uploader that services with its Tell).
  - `SSFFSRFormat()` takes no lock: never format a device range while a volume is mounted on
    it.
  - Two volumes on one device share its bus, and the per-volume locks do not serialize it:
    the port must lock the bus (see [Porting](#porting)).
  - Never call from an interrupt handler: every call may block on flash.
- **Power.** Power may be removed at any time. `SSFFSRUnmount()` writes nothing, and every
  `SSFFSRAppend()`, `SSFFSRService()` and `SSFFSRReset()` is complete when it returns.

<a id="usage"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Usage

<a id="ex-mount"></a>

**Mount, or format a blank device and mount:**

<!-- doccheck: include ssffsr.h -->
```c
#define APP_LOG_SECTORS (16u)

static SSFFSRVol_t _appLog;

/* Never format on MISMATCH or KEY: that would empty a log the build or key cannot read. */
bool AppLogStart(void *flashCtx)
{
    SSFFSROutcome_t outcome;

    if (SSFFSRMount(&_appLog, flashCtx, APP_LOG_SECTORS, NULL, 0, &outcome)) return true;
    if (outcome != SSF_FSR_OUTCOME_NOT_FORMATTED) return false;
    if (SSFFSRFormat(flashCtx, APP_LOG_SECTORS, NULL, 0, NULL, &outcome) == false) return false;
    return SSFFSRMount(&_appLog, flashCtx, APP_LOG_SECTORS, NULL, 0, &outcome);
}
```

<a id="ex-append"></a>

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

**Upload unserviced records in batches:**

<!-- doccheck: include ssffsr.h -->
```c
/* Room for at least two of the largest records, each with a 2-byte length prefix */
#define APP_UPLOAD_BATCH (2u * (SSF_FSR_MAX_RECORD + 2u))

bool AppUpload(const uint8_t *data, size_t len);   /* true once the server acknowledged */

/* Sends the oldest unserviced records, then services them. A cut or a failed upload sends */
/* them again next time: at least once, never skipped.                                     */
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
        /* LOST, CORRUPT, AUTH_FAIL: the reader has moved past the gap; keep reading */
    }
    if (used == 0) return true;
    if (AppUpload(batch, used) == false) return false;
    return SSFFSRService(vol, 0, SSFFSRTell(&reader), &outcome);
}
```

<a id="ex-dump"></a>

**Dump the whole log (a diagnostic port):**

<!-- doccheck: include ssffsr.h -->
```c
void AppPrintRecord(const uint8_t *rec, size_t len);

/* Reads from the oldest record to the end; services nothing, so uploads are unaffected. */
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
    }
}
```

<a id="ex-sizing"></a>

**Sizing and lifetime.** Each record takes `RECORD_SIZE = roundup(12 + len, P)` bytes of flash
(`roundup(24 + len, P)` encrypted), where `P` is `SSF_FSR_PROGRAM_UNIT`; each sector holds
`SSF_FSR_SECTOR_SIZE - 96` bytes of records after its header. With `N` sectors:

```text
history kept     ~= (N - 2) x (SSF_FSR_SECTOR_SIZE - 96) bytes of records, up to one
                    sector more (less each sector's unused tail)
erases per sector = (sectors opened + Mounts followed by a sector open) / N
sectors opened   ~= (sum of RECORD_SIZE over all records, plus service records)
                    / (SSF_FSR_SECTOR_SIZE - 96)
payload lifetime ~= rated cycles x N x (SSF_FSR_SECTOR_SIZE - 96) x len / RECORD_SIZE
```

For example, 16 sectors of 64 KB at `P` 1, unencrypted, with 200-byte events: each record takes
212 bytes, so the log keeps about 14 x 65,440 bytes, some 4,300 events. At 100,000 rated
cycles the volume takes about 99 GB of events: 3 years at 1 KB/s, 30 years at 100 B/s. Ten
boots a day for those 3 years add about 700 erases per sector, under 1%. The sector tail left
blank when a record does not fit, and the service records, cost a little more: in long
simulated runs flash use was 1.01 to 1.10 times the sum of `RECORD_SIZE`, the high end with
4 KB sectors, 1 KB records and `P` 16. Small events cost more than their payload (a 32-byte
event takes 44 bytes, 56 encrypted); batch tiny events into one record.

<a id="encryption"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Encryption

With `SSF_FSR_ENABLE_ENCRYPTION` set to `1`, a volume formatted with a key encrypts and
authenticates every record. Encryption is chosen per volume at `SSFFSRFormat()`. A build can
hold both encrypted and unencrypted volumes.

- **Construction.** Each record's payload is encrypted with AES-256-CTR and authenticated
  with a 16-byte AES-CMAC tag (encrypt-then-MAC). The counter block is the sector's sequence
  number and the record's position in the sector. The tag covers the sequence number, the
  record's logical offset, its header and the ciphertext, so a record moved, reordered or
  copied to another place fails.
- **Keys and salt.** The app passes its 32-byte key to `SSFFSRFormat()` and `SSFFSRMount()`,
  and 16 random bytes (the salt) to `SSFFSRFormat()`. HKDF-SHA256 derives the CTR key, the
  CMAC key and an 8-byte key check value from key and salt. The salt and the check value are
  stored in every sector header, so a wrong key fails `SSFFSRMount()` with
  `SSF_FSR_OUTCOME_KEY`. The key is never written to flash; the volume holds only the derived
  keys, and `SSFFSRUnmount()` or a failed `SSFFSRMount()` zeroes them.
- **Nonces.** Sequence numbers never repeat on a volume, and NOR cannot program a position
  twice between erases, so each record gets its own keystream with no stored counter, torn
  Appends included. The salt covers what the sequence cannot: a volume erased outside ssffsr
  (a chip erase or factory reflash) and formatted again with the same key, or one key used
  for several volumes. Take the salt from a random source (a hardware RNG or a seeded
  [`ssfprng`](../_crypto/ssfprng.md)) at each Format.
- **Reads.** `SSFFSRReadRecord()` verifies the tag over the ciphertext on flash, then decrypts
  into the caller's buffer. A record that fails returns `false` with
  `SSF_FSR_OUTCOME_AUTH_FAIL` and its bytes in the buffer zeroed. No plaintext is released
  before verification, and no record-sized RAM buffer is needed beyond the caller's.
- **Sizes.** Record lengths are plaintext lengths. Each record takes 12 more bytes of flash
  (the tag replaces the CRC-32), and logical offsets count them.
- **What is protected:** record contents (confidential and authenticated) and their place in
  the stream.
- **What is not:** record lengths, their number and timing are visible, and so are the
  sector headers (window start and service cursors, protected by a CRC only): an attacker
  with flash access can make records read as `LOST` or serviced, but cannot forge them. A
  copy of an older flash image written back is not detected (no rollback protection), nor is
  the removal of the newest records. There is no secure delete: `SSFFSRReset()` and
  `SSFFSRFormat()` leave old ciphertext on flash until the ring erases it. There is no key
  rotation: format with the new key and log on.

<!-- doccheck: include ssffsr.h -->
```c
bool AppRandom(uint8_t *buf, size_t len);   /* A hardware RNG or a seeded ssfprng */

/* The key comes from the app's secure storage; ssffsr keeps only derived keys and zeroes */
/* them at Unmount. A wrong key fails Mount with SSF_FSR_OUTCOME_KEY.                      */
bool AppSecureLogStart(SSFFSRVol_t *vol, void *flashCtx, const uint8_t key[SSF_FSR_KEY_SIZE])
{
    uint8_t salt[SSF_FSR_SALT_SIZE];
    SSFFSROutcome_t outcome;

    if (SSFFSRMount(vol, flashCtx, 16u, key, SSF_FSR_KEY_SIZE, &outcome)) return true;
    if (outcome != SSF_FSR_OUTCOME_NOT_FORMATTED) return false;
    if (AppRandom(salt, sizeof(salt)) == false) return false;
    if (SSFFSRFormat(flashCtx, 16u, key, SSF_FSR_KEY_SIZE, salt, &outcome) == false) return false;
    return SSFFSRMount(vol, flashCtx, 16u, key, SSF_FSR_KEY_SIZE, &outcome);
}
```

<a id="porting"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Porting

By default (`SSF_FSR_ENABLE_STORAGE_SIM` `1`) the module runs on [`ssffssim`](ssffssim.md),
a RAM NOR simulator. On a target, set `SSF_FSR_ENABLE_STORAGE_SIM` to `0` and define three
macros where `ssffsr.c` sees them, for example below that option in `_opt/ssffsr_opt.h`:

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_FSR_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)` | The read failed: bus error or uncorrectable ECC. |
| `bool SSF_FSR_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)` | The program failed. |
| `bool SSF_FSR_PORT_ERASE(void *ctx, uint32_t offset)` | The erase failed. |

- **`ctx`** is the pointer the app passed to `SSFFSRFormat()` and `SSFFSRMount()`, stored in
  the volume. Use it to tell volumes and devices apart.
- **`offset`** is a byte offset within the volume, from 0 to `sectorCount x
  SSF_FSR_SECTOR_SIZE - 1`. The port adds the volume's base address. Erase offsets are
  sector-aligned. Program offsets and lengths are multiples of `SSF_FSR_PROGRAM_UNIT`.
- **Blocking.** Every call blocks until the operation is done. Kick the watchdog inside long
  erases.
- **Page splitting is the port's job.** A program can be any unit-aligned length up to a
  whole record or sector header. On serial NOR whose page program wraps at a page boundary (typically 256
  bytes), split the call at the boundaries.
- **ECC errors must not fault.** On parts where an uncorrectable ECC error raises a bus fault
  or NMI (common on MCU flash), catch it, for example through the flash controller's ECC
  status, and return `false`. The log treats an unreadable record as `CORRUPT`. A cut during
  a program can leave a unit with bad ECC, and Mount must be able to read past it.
- **No verify needed.** The module reads back every program and erase itself.
- **Shared with ssffs.** The macros have the same form as [`ssffs`](ssffs.md#porting)'s, so one
  set of port functions can serve both modules, each volume on its own sector range with its
  own `ctx`. The options of the two modules are independent: set both when they share a
  device.
- **Shared bus.** If two volumes share one device, or the flash shares a bus with other
  drivers, the port must lock the bus: each volume's lock covers only that volume.
- **Geometry.** `SSF_FSR_SECTOR_SIZE` must equal the erase size the port erases at, and
  `SSF_FSR_PROGRAM_UNIT` must be the device's smallest program unit (or a multiple of it, up
  to 16). Mount fails with `SSF_FSR_OUTCOME_MISMATCH` on a volume formatted under other
  settings.

<!-- doccheck: include ssffsr.h -->
```c
/* In the port: an SPI NOR with 256-byte pages; ctx says where each volume starts. */
bool AppNorRead(uint32_t addr, uint8_t *buf, size_t len);
bool AppNorPageProgram(uint32_t addr, const uint8_t *data, size_t len);
bool AppNorEraseSector(uint32_t addr);

#define APP_NOR_PAGE (256u)

typedef struct
{
    uint32_t base;                     /* Device address of the volume's first sector */
} AppNorVolume_t;

bool AppNorPortRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    return AppNorRead(((const AppNorVolume_t *)ctx)->base + offset, buf, len);
}

bool AppNorPortProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint32_t addr = ((const AppNorVolume_t *)ctx)->base + offset;
    size_t chunk;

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

bool AppNorPortErase(void *ctx, uint32_t offset)
{
    return AppNorEraseSector(((const AppNorVolume_t *)ctx)->base + offset);
}

/* And where ssffsr.c sees them, with SSF_FSR_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_FSR_PORT_READ(ctx, offset, buf, len) AppNorPortRead(ctx, offset, buf, len)
 *   #define SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) AppNorPortProgram(ctx, offset, data, len)
 *   #define SSF_FSR_PORT_ERASE(ctx, offset) AppNorPortErase(ctx, offset)
 * The same functions can be ssffs's SSF_FS_PORT_* macros; each volume passes its own
 * AppNorVolume_t as ctx.
 */
```

<a id="configuration"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Configuration

Options live in [`_opt/ssffsr_opt.h`](../../_opt/ssffsr_opt.h); each may also be set with `-D`.
They are independent of ssffs's. `SSF_FSR_SECTOR_SIZE` and `SSF_FSR_PROGRAM_UNIT` are recorded
in every sector header: changing them makes existing volumes fail Mount with `MISMATCH`.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FSR_SECTOR_SIZE` | `65536` | Erase sector size, 512 to 16777216 bytes, a multiple of the program unit. |
| `SSF_FSR_PROGRAM_UNIT` | `1` | Smallest program unit: 1, 2, 4, 8 or 16 bytes. Records are padded to it. |
| `SSF_FSR_MAX_RECORD` | `4096` | Largest record in bytes, 1 to 65535; it and its overhead must fit a sector after the header. Sizes no RAM in the module; readers need a buffer this large to take any record. |
| `SSF_FSR_WORK_BUF_SIZE` | `64` | Stack buffer for chunked reads, verifies and record assembly; a multiple of the program unit. Larger is faster, uses more stack. |
| `SSF_FSR_MAX_CONSUMERS` | `1` | Consumers with a service cursor, 1 to 4. Headers always hold 4 cursors, so changing it needs no Format. |
| `SSF_FSR_ENABLE_ENCRYPTION` | `0` | `1` compiles in AES-CTR / AES-CMAC encryption and its dependencies (`1` in the unit-test build). |
| `SSF_FSR_ENABLE_STORAGE_SIM` | `1` | `1` uses [`ssffssim`](ssffssim.md) as the port; `0` uses the `SSF_FSR_PORT_*` macros. |
| `SSF_FSR_EXHAUSTIVE_UNIT_TEST` | `0` | Unit test only: `1` runs the decay test on every bit of its volume (slow). |
| `SSF_FSR_ENDURANCE_TEST` | `0` | Unit test only: `1` runs the long endurance test and prints its wear report (slow). |

<a id="resources"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 5.4–6.6 KB | 4 B | 0.6–2.8 KB | — |

- Levers: the low end is `SSF_FSR_ENABLE_ENCRYPTION` `0` and one consumer; the high end is
  encryption on and 4 consumers. Encryption adds about 1.2 KB here, plus AES-CTR, AES-CMAC,
  AES, HKDF, HMAC and SHA-2 in their own rows. The static RAM is a counter that ties readers
  to their mount.
- Peak stack is ssffsr's own: add your port's program call. Without encryption the peak is
  `SSFFSRService()` opening a sector to carry the cursor when the current one is full (624 B). With encryption it is
  `SSFFSRMount()` and `SSFFSRFormat()` deriving keys through HKDF (2.8 KB and 2.5 KB). Static
  analysis takes the SHA-512 path of HMAC there; the SHA-256 path used is shallower.
- With `ssffssim` as the port, its program path adds about 420 B (its PRNG draws torn-write
  patterns): the repository's measurement of that build
  ([`ranges.py`](../../tools/stack-usage/ranges.py)) is 1.0–2.8 KB.
- `SSFFSRVol_t` is caller-owned: 136 bytes on Cortex-M4, 200 with encryption, plus a mutex with
  thread support. `SSFFSRReader_t` is 48 bytes. A reader that takes any record needs a
  `SSF_FSR_MAX_RECORD`-byte buffer of the app's own.

<a id="api-summary"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_FSR_KEY_SIZE` | Constant | `32`, the volume key size |
| `SSF_FSR_SALT_SIZE` | Constant | `16`, the random salt a keyed Format takes |
| `SSF_FSR_TAG_SIZE` | Constant | `16`, the tag stored with each encrypted record |
| `SSF_FSR_MIN_SECTORS` | Constant | `3`, the smallest volume |
| `SSFFSROutcome_t` | Enum | Call outcome; see the table in [Notes](#notes) |
| `SSFFSRFrom_t` | Enum | Where a reader starts: `SSF_FSR_FROM_OLDEST`, `SSF_FSR_FROM_END`, `SSF_FSR_FROM_SERVICE` |
| `SSFFSRStat_t` | Struct | Window and free space from `SSFFSRStat()` |
| `SSFFSRVol_t` | Struct | A mounted volume; caller-owned, fields private |
| `SSFFSRReader_t` | Struct | A reader; caller-owned, fields private, no deinit |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-mount) | [`bool SSFFSRFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt, outcomeOpt)`](#ssffsrformat) | Create an empty volume |
| [e.g.](#ex-mount) | [`bool SSFFSRMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, outcomeOpt)`](#ssffsrmount) | Mount a volume |
| [e.g.](#ssffsrunmount) | [`void SSFFSRUnmount(vol)`](#ssffsrunmount) | Unmount a volume |
| [e.g.](#ex-append) | [`bool SSFFSRAppend(vol, data, dataLen, outcomeOpt)`](#ssffsrappend) | Append one record |
| [e.g.](#ssffsrreset) | [`bool SSFFSRReset(vol, outcomeOpt)`](#ssffsrreset) | Empty the log |
| [e.g.](#ssffsrstat) | [`void SSFFSRStat(vol, stat)`](#ssffsrstat) | Window and free space |
| [e.g.](#ex-upload) | [`void SSFFSRReaderInit(vol, reader, from, consumer)`](#ssffsrreaderinit) | Start a reader |
| [e.g.](#ex-upload) | [`bool SSFFSRReadRecord(vol, reader, buf, bufSize, recordLen, outcomeOpt)`](#ssffsrreadrecord) | Read the next record |
| [e.g.](#ex-upload) | [`uint64_t SSFFSRTell(reader)`](#ssffsrtell) | A reader's position |
| [e.g.](#ex-upload) | [`bool SSFFSRService(vol, consumer, throughOffset, outcomeOpt)`](#ssffsrservice) | Record a consumer's progress |
| [e.g.](#ssffsrservicetell) | [`uint64_t SSFFSRServiceTell(vol, consumer)`](#ssffsrservicetell) | A consumer's service cursor |

<a id="function-reference"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Function Reference

<a id="ssffsrformat"></a>

### [↑](#functions) [`bool SSFFSRFormat()`](#functions)

```c
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOpt);
```

Creates an empty volume on `sectorCount` sectors. It works on the device directly, needs no
volume struct, and leaves nothing mounted: call `SSFFSRMount()` afterwards. It works on a
blank, foreign or mismatched device as well as on an existing log. It reads every header,
then erases one sector, writes the new head's header after every old record's offset with a
higher sequence number, and erases the next sector as the spare: two erases, whatever the
volume's size. Old sectors are erased as the ring reaches them. A cut before the new header
leaves the old volume intact; after it, the new empty volume.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctxOpt` | in | `void *` | Port context. With `ssffssim`, the `SSFFSSim_t *`, whose geometry must match the build and hold at least `sectorCount` sectors. |
| `sectorCount` | in | `uint16_t` | `SSF_FSR_MIN_SECTORS` or more; `sectorCount x SSF_FSR_SECTOR_SIZE` at most 4 GB. |
| `keyOpt` | in | `const uint8_t *` | `NULL` for an unencrypted volume, else the `SSF_FSR_KEY_SIZE`-byte key (needs `SSF_FSR_ENABLE_ENCRYPTION` `1`). |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FSR_KEY_SIZE`. |
| `saltOpt` | in | `const uint8_t *` | `NULL` with no key, else `SSF_FSR_SALT_SIZE` random bytes (see [Encryption](#encryption)). |
| `outcomeOpt` | out | `SSFFSROutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK` if formatted. `false` with `DEVICE` (a program or erase failed;
format again) or `MISMATCH` (the sequence or offset counters are exhausted).

<a id="ssffsrmount"></a>

### [↑](#functions) [`bool SSFFSRMount()`](#functions)

```c
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, SSFFSROutcome_t *outcomeOpt);
```

Reads the volume into `*vol`: the window of sectors, the end after the newest whole record,
and every consumer's service cursor. Programs and erases nothing. If the newest record was
cut while being written, the end stays before it and the next Append opens a new sector. On
failure `*vol` is zeroed (no key material is left) and may be passed to `SSFFSRMount()` again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | out | `SSFFSRVol_t *` | Volume to mount. Must not be `NULL` or already mounted. |
| `ctxOpt` | in | `void *` | Port context, as for `SSFFSRFormat()`. |
| `sectorCount` | in | `uint16_t` | The count given to `SSFFSRFormat()`. |
| `keyOpt` | in | `const uint8_t *` | `NULL` for an unencrypted volume, else the key the volume was formatted with. |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FSR_KEY_SIZE`. |
| `outcomeOpt` | out | `SSFFSROutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK` if mounted. `false` with `NOT_FORMATTED`, `MISMATCH` or `KEY`.

<a id="ssffsrunmount"></a>

### [↑](#functions) [`void SSFFSRUnmount()`](#functions)

```c
void SSFFSRUnmount(SSFFSRVol_t *vol);
```

Releases the volume's lock and zeroes `*vol`, key material included. Writes nothing; it is not
needed before power-off. Readers of the volume become invalid. No other call on the volume may
be running.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in-out | `SSFFSRVol_t *` | A mounted volume. |

**Returns:** Nothing.

<!-- doccheck: include ssffsr.h -->
```c
void AppLogStop(SSFFSRVol_t *vol)
{
    SSFFSRUnmount(vol);
}
```

<a id="ssffsrappend"></a>

### [↑](#functions) [`bool SSFFSRAppend()`](#functions)

```c
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOpt);
```

Appends `data` as one record. When it does not fit in the current sector, the next sector
opens first; when the ring is full that drops the oldest sector. The record is programmed and
read back before the call returns; then, if a sector was opened, the following sector is
erased as the new spare (an erase that fails there does not fail the Append: the next open
retries it). An Append that opens a sector takes one erase time, two for the first open after
a Mount. On `false` readers do not see the record, and the next Append opens a new
sector.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | A mounted volume. |
| `data` | in | `const uint8_t *` | The record. Must not be `NULL`. |
| `dataLen` | in | `size_t` | 1 to `SSF_FSR_MAX_RECORD`. |
| `outcomeOpt` | out | `SSFFSROutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`. `false` with `DEVICE` or `MISMATCH` (counters exhausted).

<a id="ssffsrreset"></a>

### [↑](#functions) [`bool SSFFSRReset()`](#functions)

```c
bool SSFFSRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOpt);
```

Empties the log: opens the next sector with the window starting there and every service cursor
at the end, at the cost of one sector open (no mass erase; rotation continues). Old records
stay on flash until the ring erases them. Readers whose next record was dropped get `LOST` and
move to the new start; a reader at the end is unaffected. If the log is already empty and
every cursor is at the end, nothing is written.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | A mounted volume. |
| `outcomeOpt` | out | `SSFFSROutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`, or `UNCHANGED` when there was nothing to drop. `false` with
`DEVICE` or `MISMATCH` (counters exhausted).

<!-- doccheck: include ssffsr.h -->
```c
bool AppLogClear(SSFFSRVol_t *vol)
{
    return SSFFSRReset(vol, NULL);
}
```

<a id="ssffsrstat"></a>

### [↑](#functions) [`void SSFFSRStat()`](#functions)

```c
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *stat);
```

Fills `*stat`:

| Field | Description |
|-------|-------------|
| `startOffset` | Logical offset of the oldest record. |
| `endOffset` | Logical offset after the newest record. `endOffset - startOffset` is the flash the records use. |
| `freeLen` | Flash bytes of records (headers, checks and padding included) that fit before the oldest sector is dropped; capped at `0xFFFFFFFF`. |
| `sectorCount` | The volume's sector count. |
| `encrypted` | `true` on an encrypted volume. |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | A mounted volume. |
| `stat` | out | `SSFFSRStat_t *` | Receives the figures. Must not be `NULL`. |

**Returns:** Nothing.

<!-- doccheck: include ssffsr.h -->
```c
/* True when fewer than minFree bytes of records fit before the oldest ones are dropped. */
bool AppLogIsNearlyFull(SSFFSRVol_t *vol, uint32_t minFree)
{
    SSFFSRStat_t stat;

    SSFFSRStat(vol, &stat);
    return stat.freeLen < minFree;
}
```

<a id="ssffsrreaderinit"></a>

### [↑](#functions) [`void SSFFSRReaderInit()`](#functions)

```c
void SSFFSRReaderInit(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                      uint8_t consumer);
```

Starts `*reader` on the volume: at the oldest record (`SSF_FSR_FROM_OLDEST`), at the end, so
that it reads only records appended later (`SSF_FSR_FROM_END`), or at `consumer`'s service
cursor, its oldest unserviced record (`SSF_FSR_FROM_SERVICE`). Reads no flash. Initializing a
reader again restarts it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | A mounted volume. |
| `reader` | out | `SSFFSRReader_t *` | The reader. Must not be `NULL`. |
| `from` | in | `SSFFSRFrom_t` | Where to start. |
| `consumer` | in | `uint8_t` | With `SSF_FSR_FROM_SERVICE`, 0 to `SSF_FSR_MAX_CONSUMERS - 1`; ignored otherwise. |

**Returns:** Nothing.

<a id="ssffsrreadrecord"></a>

### [↑](#functions) [`bool SSFFSRReadRecord()`](#functions)

```c
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *buf, size_t bufSize,
                      size_t *recordLen, SSFFSROutcome_t *outcomeOpt);
```

Reads the reader's next record whole into `buf`, checks it, and moves the reader past it.
Service records are never returned. With `bufSize` 0 (and `buf` `NULL`) it only reports the
next record's length, as `BUF_TOO_SMALL`. The bytes a `LOST` or `CORRUPT` skipped are the
change in `SSFFSRTell()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | The mounted volume the reader was initialized on. |
| `reader` | in-out | `SSFFSRReader_t *` | A reader of this volume and mount. |
| `buf` | out | `uint8_t *` | Receives the record. On `AUTH_FAIL` the bytes the record would have filled are zeroed. May be `NULL` only with `bufSize` 0. |
| `bufSize` | in | `size_t` | Size of `buf`; `SSF_FSR_MAX_RECORD` takes any record. |
| `recordLen` | out | `size_t *` | Receives the record's length on `OK` and `BUF_TOO_SMALL`, else 0. Must not be `NULL`. |
| `outcomeOpt` | out | `SSFFSROutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`. `false` with `END` or `BUF_TOO_SMALL` (the reader did not move),
or `LOST`, `CORRUPT` or `AUTH_FAIL` (the reader moved on; call again to continue).

<a id="ssffsrtell"></a>

### [↑](#functions) [`uint64_t SSFFSRTell()`](#functions)

```c
uint64_t SSFFSRTell(const SSFFSRReader_t *reader);
```

Returns the logical offset of the reader's next record: a record boundary, which
`SSFFSRService()` accepts. Takes no lock and reads no flash.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `reader` | in | `const SSFFSRReader_t *` | An initialized reader. |

**Returns:** The offset.

<a id="ssffsrservice"></a>

### [↑](#functions) [`bool SSFFSRService()`](#functions)

```c
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOpt);
```

Records, power-fail safe, that `consumer` has handled every record before `throughOffset`. It
writes one service record, or when the current sector has no room for one, opens the next
sector with the new cursor in its header. The cursor moves only once that is on flash: a cut
or failure leaves the previous cursor, so the records are delivered again, never skipped. An
offset at or below the current cursor writes nothing.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | A mounted volume. |
| `consumer` | in | `uint8_t` | 0 to `SSF_FSR_MAX_CONSUMERS - 1`. |
| `throughOffset` | in | `uint64_t` | A record boundary at most `endOffset`: pass `SSFFSRTell()` of a reader of this mount. An offset inside a record is a DBC assert. |
| `outcomeOpt` | out | `SSFFSROutcome_t *` | Receives the outcome. May be `NULL`. |

**Returns:** `true` with `OK`, or `UNCHANGED` when the cursor was already there. `false` with
`DEVICE` or `MISMATCH` (counters exhausted).

<a id="ssffsrservicetell"></a>

### [↑](#functions) [`uint64_t SSFFSRServiceTell()`](#functions)

```c
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer);
```

Returns `consumer`'s service cursor: the offset of its oldest unserviced record. Below
`SSFFSRStat()`'s `startOffset` means records it had not serviced were dropped; a reader started
`SSF_FSR_FROM_SERVICE` then reads `LOST` first. Service records written after the cursor
count in `endOffset`, so `endOffset` minus the cursor is not a count of unserviced records:
read from the cursor to find those.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | A mounted volume. |
| `consumer` | in | `uint8_t` | 0 to `SSF_FSR_MAX_CONSUMERS - 1`. |

**Returns:** The cursor.

<!-- doccheck: include ssffsr.h -->
```c
/* True if the ring dropped records consumer 0 had not serviced (the uploader fell behind). */
bool AppLogUploadFellBehind(SSFFSRVol_t *vol)
{
    SSFFSRStat_t stat;

    SSFFSRStat(vol, &stat);
    return SSFFSRServiceTell(vol, 0) < stat.startOffset;
}
```
