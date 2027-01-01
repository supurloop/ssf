# ssffsr — Power-Fail-Safe Flash Record Log

[SSF](../../README.md) | [Storage](../../_storage/README.md)

Power-fail-safe record log for SPI NOR or MCU flash: atomic, durable appends of 1 to
`SSF_FSR_MAX_RECORD` bytes in a ring with even wear, readers from the oldest record, the end, the
newest record or a consumer's persistent service cursor, and an optional AES-CTR/AES-CMAC
encryption. No heap.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Encryption](#encryption) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [Flash Layout](#layout) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssffsr_opt.h`](../../_opt/ssffsr_opt.h) (aggregated through `ssfoptions.h`)
- [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssffssim`](ssffssim.md) when `SSF_FSR_ENABLE_STORAGE_SIM` is `1` (the default)
- [`ssfaesctr`](../_crypto/ssfaesctr.md), [`ssfaescmac`](../_crypto/ssfaescmac.md),
  [`ssfhkdf`](../_crypto/ssfhkdf.md), [`ssfprng`](../_crypto/ssfprng.md) and
  [`ssfcrypt`](../_crypto/ssfcrypt.md) when `SSF_FSR_ENABLE_ENCRYPTION` is `1`

<a id="notes"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Notes

- **Volumes:** `sectorCount` consecutive erase sectors of one device, `SSF_FSR_MIN_SECTORS` (3)
  or more and less than 4 GB, the same count at Format and Mount. One stream per volume; sector size,
  program unit and largest record are build-wide.
- **The ring:** a record never spans sectors. The sector after the current one is kept erased;
  opening a sector drops the oldest when the ring is full. That erase-ahead runs in the
  background: the call that opens a sector starts it and returns; `SSFFSRTask()` at idle
  finishes it, or the next open does. A volume keeps `sectorCount - 2` to
  `sectorCount - 1` sectors of records ([sizing](#ex-sizing)).
- **Timing** with `SSFFSRTask()` run until `moreWork` is `false` between calls:
  - Append, Service and Reset program one record, plus a sector header when they open a
    sector, start at most one erase (the next spare's) and wait for none.
  - Exceptions: the first sector open after a Mount erases its spare in the call, and an
    open whose spare did not read back erased erases it again in the call, then the sectors after
    it if it is bad (Bad sectors, below).
  - A record whose first program lands nothing is programmed once more, in the next sector.
  - Without the pump, an open may wait for the previous erase-ahead.
  - On SPI NOR with defaults a 4 KB record takes about 12 ms typical, 50 ms max; each erase
    a call waits for adds a 64 KB block erase, about 150 ms typical, 2 s max.
- **Records** are read back exactly as appended, oldest first; no update or delete. Each has an
  8-byte header and a CRC-32 (a 16-byte tag and an 8-byte nonce when encrypted) and is padded to
  `SSF_FSR_PROGRAM_UNIT`.
- **Offsets:** each record has a 64-bit logical offset that only increases, even across Reset and
  Format. Offsets count flash bytes (overhead included), not payload. The one exception: Format
  restarts them at 0 on a volume whose counters cannot rise (crafted flash only). If the newest
  sector's header decays, its records are lost and new ones can get their offsets again, so an
  offset the application stored elsewhere may then name another record.
- **Readers** are caller-owned positions, not registered with the volume: any number, no deinit.
  A reader is valid only for the mount it was initialized on. `SSF_FSR_FROM_LAST` starts one at
  the newest whole record, so the latest value is one read after boot ([example and
  limit](#ex-latest)).
- **Service cursors:** each of `SSF_FSR_MAX_CONSUMERS` consumers has a persistent cursor; records
  before it are serviced. Reading services nothing: call `SSFFSRService()` with the reader's
  `SSFFSRTell()` once the records are handled. A cut in between delivers them again (at least
  once, never skipped). A cursor that flash puts inside a record (crafted or damaged) is moved
  down to that record's start at Mount, or on an encrypted volume to its sector's start, so every `SSFFSRTell()` is a valid `SSFFSRService()`
  offset. Each cursor move writes a small record, so service per batch. The ring
  drops old sectors serviced or not; a consumer that falls behind reads `LOST`.
- **Durability:** Append, Service and Reset are complete on flash when they return; power may be
  removed at any time and Unmount writes nothing. A cut during an Append loses that record only,
  which reads once as `CORRUPT` (`AUTH_FAIL` encrypted) if torn, and Append goes on after it in
  the same sector. So on an encrypted volume one `AUTH_FAIL` after a power cut or a failed Append is
  expected, and is no sign of tampering by itself. The
  exception is a cut in the record's first program, which holds its header: up to
  `SSF_FSR_WORK_BUF_SIZE` bytes (with a buffer under 8 bytes, the programs up to the header's
  eighth byte), or the 8-byte header alone (unencrypted, program unit 8 or less).
  The rest of that sector is then given up and the next Append opens another, which in a full
  ring drops the oldest. So power that fails at the start of a write boot after boot, with little
  logged between, can empty the log: about `sectorCount` such cuts in a row. Log less at boot, or
  wait for the supply to be stable first.
  If a record's first program fails and its place still reads blank, the same `Append` writes the
  record in the next sector (`Service`: the cursor in its header), unless that call had just opened
  the sector: a Mount would lead back to the same place, and one bad program unit would stop a log
  that appends once a boot. In a full ring this drops the oldest sector early.
  Any other program that reports failure (`DEVICE`) costs what a cut there costs: that record only, which
  reads once as `CORRUPT` (`AUTH_FAIL` encrypted), and the retry goes on after it in the same
  sector. The rest of the
  sector is given up, as after a cut in the first program, in four cases: the failed program was
  the record's first; the record may read whole all the same (the failed program landed, or
  the flash does not answer to tell, and it was the record's last or left under 4 bytes of it to
  program), so that no
  reader of this mount gets a record whose Append returned `false`; a Service comes after a
  failed Append with no Append between; or a Mount comes before the next record and nothing past
  the record's first program had landed (Mount cannot know that the header was verified).
  The erase-ahead a call started may still be running: Unmount does not wait for it, and the
  next open erases a spare that a cut left unfinished. A cut during that erase costs no record
  at once, but the next Mount gives up the rest of the newest sector, so in a full ring the next
  Append drops the oldest sector early, and starts the next erase-ahead: the same exposure
  again. The window is the whole erase (about 150 ms typical, 2 s at most for 64 KB), after the
  Append that opened the sector has returned. Power that fails in it boot after boot empties the
  log but for the records of those boots in `sectorCount` - 2 boots. After the first Append of
  a boot, keep power up until [`SSFFSRTask()`](#ssffsrtask) reports no more work.
- **Weak bits after a cut:** a cut at the very end of a header's program can leave a bit that reads
  programmed at the next Mount and erased later. The header then reads good, so records are appended
  after it, and they are lost when the bit changes: the rest of that sector for a record header, all
  of its records for a sector header, though `Append` returned `true`. Mount cannot tell such a header
  from a good one. Older sectors are lost too only if the sector header is no longer the newest.
  A newer header that reads bad at Mount, does not read, or reads good and bad by turns, could end
  the sector before it when it reads good later. Mount then takes no more records in that sector,
  and the next Append opens another: the rest of one sector is given up. A bad sector may hold a
  good old header, or read erased, so Mount looks for the newer one past bad sectors in a row too,
  and the next Append erases it first; so does `Format`, before it writes its own header. An erase that
  fails there is tried once more.
  Known limits, each of two faults or more: with two bad sectors in a row, a newer header after them
  that does not read at one Mount, or has two weak bits in one field, and is whole at a later one is
  not looked for; one that still reads weak in a sector that no longer erases stays there; and one
  with a weak bit is not looked for if a read outage ends just as Mount or an open comes to it.
  Records appended between those Mounts are lost as below.
  Known limit: a newer header that reads wholly erased at one Mount and whole at a later one, every
  bit weak at once, cannot be told from free space. Records appended between those Mounts are lost,
  though `Append` returned `true`.
  A cut can also leave a weak bit in free space that still reads erased. A record appended there reads
  back good and `Append` returns `true`, but where it needs a 1 the program does not touch the cell: if
  the bit reads 0 later, that record is lost, and if it is in a header, those after it as above.
- **Mount only reads**, so a reboot loop cannot wear the flash. Damaged records never fail Mount.
  It walks the record headers of the newest sector, and of older ones only when the newest holds
  no data record (only service records): back to the sector with the newest data record. It also
  walks the sector a service cursor points into. If a cut left the erase-ahead unfinished, Mount
  gives up the rest of the newest sector, as a newer header may have been there, and the next
  Append opens another.
- **Bit decay** is not returned as data. A flip in a record reads as `CORRUPT` (`AUTH_FAIL`
  encrypted); in a record header, the rest of that sector reads as one `CORRUPT`; in a sector
  header in the window, that sector and older ones become `LOST`; in the newest sector header,
  that sector's records are lost. A flip in the only header (from Format until the first sector
  opens) fails Mount with `NOT_FORMATTED`, or, if the volume held a log before that Format, brings
  the old log and its cursors back with `OK`: the records since the Format are lost. One flipped bit
  is always found; random damage passes a record's CRC-32 about 1 time in 2^32 (an encrypted record
  also has to pass its tag).
- **What one flip can undo:** headers and service records are stored once. A flip in a service
  record or a sector header can move a service cursor back, so records are delivered again,
  never skipped; a cursor never moves forward. A flip in the header a `Reset` wrote undoes the
  Reset: the records before it come back.
- **Failed reads:** a read the port reports as failed is read again; only the same read failing
  twice in a row counts as damage. At Mount and in a sector open a record then counts as torn and a
  sector header as decayed, so a unit that never reads back (ECC after a cut) never stops the
  volume. When a read fails in Mount, it reads sector headers until one reads; if none does, the
  flash is not answering: Mount returns `DEVICE` and writes nothing. A call that opens a sector does
  the same before its erase: it returns `DEVICE` with nothing changed, so an outage does not drop
  older records. `Format` does the same if no
  sector header reads back, or if the headers that do not read are not the same at a second
  look: an outage that ends inside the call would hide a log that is back at the next Mount. `ReadRecord` returns `DEVICE` with the record not passed; the same read
  failing again on that reader (a length query in between does not count) is `CORRUPT`, moved on.
  While no sector header reads, the flash is not answering: `ReadRecord` returns `DEVICE` each time
  and passes nothing, so limit the retries.
  Retry with the same reader: a new one starts over.
- **Bad sectors:** a sector whose erase or header program fails twice in a row in one open, while
  the flash answers, is passed over, and the log goes on in the next one. It is tried again at each
  lap and by the first open after a boot, so a sector that fails only once is not lost. After a
  failed header program the next open erases that header first, then starts at the first sector
  again; if it cannot be erased, the open goes on from there. A bad sector
  costs its room for records and, at each lap, two failed erases in the call that opens past it.
  If its header is damaged and does not read as blank, each Mount with the head one or two
  sectors before it takes it for a newer header that a cut stopped, and the next append opens a
  sector: two sectors are given up nearly empty in each lap, and with 3 sectors every boot that
  appends opens one, so the log keeps the records of the last one or two boots only and the two good
  sectors wear faster. Use 4 sectors or more.
  Readers see no gap, also where a bad sector kept a header whose program was reported failed: the
  next sector is the one Mount finds from the newest sector back. Past a bad sector, a sector
  header whose read fails is read again at once, with no `DEVICE`.
  With several bad sectors in a row, each call passes one more: `Append` then
  gives `DEVICE` until it is past them (try again). Known limit: each such failed `Append` can erase
  one more of the oldest sectors, and its records are lost. While erases work but programs fail (a low
  supply, say), 8 sectors went from 21 records to 3 in six tries. So limit the retries, and if they
  all fail wait, or read out what is needed, before more. A cut, or a `DEVICE` return, while an open
  passes a bad sector can leave the oldest sector partly erased: its records read `CORRUPT`
  (`AUTH_FAIL` encrypted), and those the erase took whole are passed with one `CORRUPT`, until
  the next open drops it. Only if the erase took a run of whole records and left bytes after
  them, or began inside the record that ends at a reader's service cursor, are those records
  passed with no outcome, as the unwritten rest of a torn record is.
  Two good sectors keep the log going but hold only the newest sector's records, so give a volume at
  least one sector more than it needs. `Format` passes bad sectors over too. Only a volume whose
  counters cannot rise (crafted flash) needs every sector to erase for `Format`.
- **Wrong reads:** Mount reads a sector header, record header or record that fails its check once
  more, so one read that returns wrong bytes unreported hides no record and moves no cursor back.
  The exception is a record header read as all `0xFF`, which looks like the end of the log and is
  not read again: the records from there on are hidden until the next Mount, and if one was a
  service record and the log is written meanwhile, its cursor stays back.
  The blank end of the newest sector, a header there that does not decode, whether a torn last
  record has bytes past its first program (if not, the sector is given up), and the written state
  of the sector after it are decided by two reads that agree, of up to three: closing the newest
  sector on one wrong read would cost a full ring its oldest sector at the next append.
  The newest sector's header must read good twice, or Mount scans once more: a header that a cut
  left incomplete, and one wrong read makes look whole, would take records that the next Mount
  no longer finds. The other calls take a sector only as part of the log Mount found.
  A wrong read that gives the very bit a cut left out can make the torn newest record pass its
  check in that mount: `SSF_FSR_FROM_LAST` then starts at it and reads `CORRUPT`, or the cut
  Service's cursor counts. That Service repeated in the same mount returns true and writes
  nothing, and the next Mount finds the record torn: the cursor is back where it was, and those
  records are delivered again. A bit the cut left weak does the same if it reads programmed at that
  Mount and erased at the next. The other way round, a cut Append's record that reads torn at Mount
  and whole after it is not returned to a `SSF_FSR_FROM_LAST` reader of that mount, which starts one
  record earlier. In any other call a wrong read counts as decay.
- **Wear:** strict rotation wears a volume's good sectors equally; volumes are not levelled against
  each other. The first sector open after each Mount erases the spare again (one extra erase per
  boot at most).
- **Flash rules:** each program unit is programmed once between erases, so MCU flash with ECC and
  serial NOR with partial-page limits both work. One exception: a unit that a cut or failed program
  left reading erased can be programmed again. Every program is read back, and a read-back that
  fails or differs is read once more, so a bad result is `DEVICE`, never `OK`, and one bad read
  fails no call.
- **Not for firmware images:** keep those in the bootloader's own raw slot.
- **Damaged and crafted flash:** a cut, decay, a bad read or a port failure never makes a call
  trap, hang or reset; it comes back as an outcome. Flash written by an attacker never makes a
  call read or write outside the volume object, its stack, the caller's buffers or the volume's
  flash range, but it can make a call trap or hang, at every boot too.
- **Errors:** each call returns `bool`, and the optional `outcomeOutOpt` says why. Programming
  errors (`NULL`, not mounted, a reader of another mount, a bad record length, a service offset off
  a record boundary) trap via `SSF_REQUIRE`.

  | Outcome | Returned by | Meaning |
  |---------|-------------|---------|
  | `OK` | all | Done. |
  | `UNCHANGED` | `Service`, `Reset`, `Task` (true) | Nothing new to record (`Task`: nothing to finish); no flash activity. |
  | `END` | `ReadRecord` (false) | No record yet; no record was passed. |
  | `BUF_TOO_SMALL` | `ReadRecord` (false) | Nothing copied and the record not passed; `*recordLen` is the length in the record's header; the record is not checked yet. |
  | `LOST` | `ReadRecord` (false) | The reader's record was dropped (ring or `Reset`); the reader moved to the oldest record. |
  | `CORRUPT` | `ReadRecord` (false) | A record or the rest of a sector failed its checks, or a record is longer than `SSF_FSR_MAX_RECORD` and `bufOut`, and was skipped; `*recordLen` is 0. The whole buffer (`bufSize` bytes) is zeroed for a bad or too long data record, and left as it was for a bad record header, sector header or service record. |
  | `AUTH_FAIL` | `ReadRecord` (false) | An encrypted record failed authentication (changed, decayed, or torn by a cut or a failed program) and was skipped; `*recordLen` is 0. The whole buffer is zeroed, or for a service record left as it was. |
  | `DEVICE` | `Format`, `Mount`, `Append`, `Reset`, `Service`, `Task`, `ReadRecord` (false) | A program or erase failed (read-back verify included): try again; a bad sector is passed over. Over [`ssfnand`](ssfnand.md), first see whether the [layer needs a remount](ssfnand.md#ssfnandisremountneeded): until then every write returns `DEVICE`. `Mount`, `Format`: the flash is not answering; nothing written (`Format` can also stop later: the old log is then whole, or empty): try again, never format on it. `Append`: the record is not confirmed; it may still appear after a remount. The retry goes on in the same sector unless the record's first program failed (Durability, above). `Task`: the spare did not read back erased; the next sector open erases it again. `ReadRecord`: a read failed; the record was not passed, and nothing of it is in the buffer: all zeroed if the record or its check did not read, else left as it was. |
  | `NOT_FORMATTED` | `Mount` (false) | No valid sector header. |
  | `MISMATCH` | `Mount`, `Format`, `Append`, `Reset`, `Service` (false) | `Mount`: another geometry or format version, or a crafted header. `Append`, `Reset`, `Service`: counters exhausted, which honest flash never reaches; format again. `Format`: counters exhausted and the salt is already on flash; format with a new salt. |
  | `KEY` | `Mount` (false) | Key missing for an encrypted volume, wrong, or given for an unencrypted one. With the right key, the flash was altered: never mount without the key. |

  After `LOST`, `CORRUPT` or `AUTH_FAIL` the reader has moved on, never back, and after `DEVICE` it retries
  the same record: call again. A reader gives `DEVICE` at most once for each failing place: the
  same read failing again is `CORRUPT` and moves on. Only while the flash does not answer at all
  does `DEVICE` repeat; more in a row than the volume has sectors, plus one, means that.
- **Threads** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`): each mounted volume has a mutex held for
  every call, so one volume may be used from several threads. No call may overlap its Mount or
  Unmount; calls on different volumes may overlap, Mount included; a reader is used by one
  thread at a time; Format takes no lock (never format under a mounted volume); volumes sharing
  a device need the port to lock the bus. Never call from an interrupt: calls wait on flash
  programs, and on an erase the port is still running.
- **No DBC in per-field and per-byte helpers:** `_SSFFSRPutU16`, `_SSFFSRGetU16`,
  `_SSFFSRPutU64`, `_SSFFSRGetU64`, `_SSFFSRIsErased` and `_SSFFSRCtrBlock` run once per field,
  byte or block for callers that have already checked their parameters. `_SSFFSRIsKeyValid`,
  `_SSFFSRIsSectorCountValid` and `_SSFFSRPrevSequence` have none either: they take any value.

<a id="usage"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Usage

**Mount, or format a blank device and mount:**

<!-- doccheck: include ssffsr.h -->
```c
#define APP_LOG_SECTORS (16u)

static SSFFSRVol_t _appLog;

/* Format only on NOT_FORMATTED: on MISMATCH or KEY it would empty a log the build or key */
/* cannot read, and DEVICE is a flash that did not answer.                                */
bool AppLogStart(void *flashCtx)
{
    SSFFSROutcome_t outcome;

    if (SSFFSRMount(&_appLog, flashCtx, APP_LOG_SECTORS, NULL, 0, NULL, &outcome)) return true;
    if (outcome != SSF_FSR_OUTCOME_NOT_FORMATTED) return false;
    if (SSFFSRFormat(flashCtx, APP_LOG_SECTORS, NULL, 0, NULL, &outcome) == false) return false;
    return SSFFSRMount(&_appLog, flashCtx, APP_LOG_SECTORS, NULL, 0, NULL, &outcome);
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

**Upload unserviced records in batches:**

<!-- doccheck: include ssffsr.h -->
```c
/* Room for at least two of the largest records, each with a 2-byte length prefix */
#define APP_UPLOAD_BATCH (2u * (SSF_FSR_MAX_RECORD + 2u))
#define APP_LOG_RETRIES  (20u)   /* DEVICEs in a row: more than the volume's sectors, plus one */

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
    uint8_t fails = 0;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_SERVICE, 0);
    while ((sizeof(batch) - used) > 2u)
    {
        if (SSFFSRReadRecord(vol, &reader, &batch[used + 2u], sizeof(batch) - used - 2u, &len,
                             &outcome))
        {
            batch[used] = (uint8_t)len;
            batch[used + 1u] = (uint8_t)(len >> 8);
            used += 2u + len;
            fails = 0;
        }
        /* END: nothing more; BUF_TOO_SMALL: the next record goes in the next batch */
        else if ((outcome == SSF_FSR_OUTCOME_END) ||
                 (outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL)) break;
        /* DEVICE: the record not passed, the next call retries it; give up if the flash does */
        /* not answer                                                                         */
        else if (outcome == SSF_FSR_OUTCOME_DEVICE)
        {
            if (++fails > APP_LOG_RETRIES) break;
        }
        /* LOST, CORRUPT, AUTH_FAIL: moved past the gap; keep reading */
        else fails = 0;
    }
    if (used == 0) return (outcome != SSF_FSR_OUTCOME_DEVICE);
    if (AppUpload(batch, used) == false) return false;
    return SSFFSRService(vol, 0, SSFFSRTell(&reader), &outcome);
}
```

**Dump the whole log (a diagnostic port):**

<!-- doccheck: include ssffsr.h -->
```c
#define APP_LOG_RETRIES  (20u)   /* DEVICEs in a row: more than the volume's sectors, plus one */

void AppPrintRecord(const uint8_t *rec, size_t len);

/* Reads from the oldest record to the end; services nothing, so uploads are unaffected. */
void AppLogDump(SSFFSRVol_t *vol)
{
    static uint8_t rec[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    uint8_t fails = 0;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    while (fails <= APP_LOG_RETRIES)
    {
        if (SSFFSRReadRecord(vol, &reader, rec, sizeof(rec), &len, &outcome))
        { AppPrintRecord(rec, len); }
        else if (outcome == SSF_FSR_OUTCOME_END) break;
        /* DEVICE: the next call retries the same record; else a gap was skipped */
        fails = (outcome == SSF_FSR_OUTCOME_DEVICE) ? (uint8_t)(fails + 1u) : 0;
    }
}
```

<a id="ex-latest"></a>

**Read the newest record (the latest setting or sample after boot):**

<!-- doccheck: include ssffsr.h -->
```c
/* True with the newest whole record in rec. One cut or damaged before this Mount is passed */
/* over for the one before it; one damaged since Mount reads CORRUPT (AUTH_FAIL encrypted). */
bool AppLogLatest(SSFFSRVol_t *vol, uint8_t *rec, size_t recSize, size_t *lenOut)
{
    SSFFSRReader_t reader;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_LAST, 0);
    return SSFFSRReadRecord(vol, &reader, rec, recSize, lenOut, NULL);
}
```

Mount cannot tell a newest record that was damaged later from one cut by a power loss, and passes
over both. If the read after it gives `CORRUPT` or `AUTH_FAIL`, a newer record was lost; `END`
does not prove that none was (its header was damaged, or it was short).

<a id="ex-sizing"></a>

**Sizing and lifetime.** A record takes `RECORD_SIZE = roundup(12 + len, P)` bytes
(`roundup(32 + len, P)` encrypted), `P` being `SSF_FSR_PROGRAM_UNIT`; a sector holds
`A = SSF_FSR_SECTOR_SIZE - roundup(120, P)` bytes of records (the sector header). With `N`
sectors:

```text
history kept     ~= (N - 2) x A bytes of records, up to one sector more (less each
                    sector's unused tail)
erases per sector = (sectors opened + Mounts followed by a sector open) / N
sectors opened   ~= (sum of RECORD_SIZE over all records, plus service records) / A
payload lifetime ~= rated cycles x N x A x len / RECORD_SIZE
```

Example: 16 sectors of 64 KB, `P` 1, unencrypted, 200-byte events (212 bytes each) keep about
4,300 events; at 100,000 rated cycles that is about 99 GB of events, 3 years at 1 KB/s. Blank
sector tails and service records add 1 to 10%. Batch tiny events: a 32-byte event takes 44 bytes
(64 encrypted).

<a id="encryption"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Encryption

With `SSF_FSR_ENABLE_ENCRYPTION` `1`, a volume formatted with a key encrypts and authenticates
every record; the choice is per volume.

- **Construction:** AES-256-CTR, then a 16-byte AES-CMAC tag over the sector sequence, the
  record's offset, the sector's nonce, the record's nonce, the record header and the
  ciphertext, so a moved or reordered record fails. Each record gets a random 8-byte nonce,
  stored after its tag and part of every counter block in it; each sector opened gets one in
  its header too. The header Format writes has nonce 0: Format takes no seed, and its new salt
  already gives keys no other header or record used. Each sector header carries a 16-byte AES-CMAC tag over its fields, and a
  CRC-32 over both, so a header with a changed start, sequence or cursor does not count: Mount
  takes the newest header that verifies as the head, and a sector whose header fails leaves the window. A newer
  header that is unencrypted or under another key (the volume formatted again) gives `KEY`.
- **Keys:** the 32-byte key goes to Format and Mount, 16 random salt bytes to Format, and
  `SSF_FSR_SEED_SIZE` random seed bytes to Mount.
  HKDF-SHA256 derives the CTR, record CMAC and header CMAC keys and a key check value stored
  with the salt in each sector header; a wrong key fails Mount with `KEY`. The key is never
  written; Unmount and a failed Mount zero the derived keys and the nonce generator, and no
  key, derived key, seed or decrypted data is left on the stack when a call returns. Compilers
  also spill key words where no wipe in the source reaches, so the calls on an encrypted volume
  that use a key zero [`SSF_FSR_STACK_WIPE_SIZE`](#configuration) bytes of dead stack before they
  return. `0` turns that off: key words can then stay on the stack, with some compilers half of an
  AES-256 key for whoever knows a block it encrypted. CPU registers are not cleared.
- **No device binding:** a whole image of another volume under the same key, or of this volume
  before a reformat, mounts and reads. So does a single sector: one copied in from another volume
  under the same key, with an equal or higher sequence, replaces this log with that volume's
  records. Give each device, and each volume on it, a key of its own.
- **Take the salt from a random source at each Format** (a hardware RNG or seeded
  [`ssfprng`](../_crypto/ssfprng.md)): it keeps nonces unique when a volume is erased outside
  ssffsr and reformatted with the same key, or one key serves several volumes.
- **Take the seed from a random source at each Mount**, fresh at every boot: it seeds the
  volume's own `ssfprng` for the record and sector nonces. When flash goes back to an older
  state (an attacker restores an image, or headers decay), sequences and positions come back;
  the new 64-bit record nonces keep the keystream from repeating, but for chance: two records
  of B 16-byte blocks at the same place overlap with odds of about 2B / 2^64, 1 in 2^55 for
  4 KB records. A seed reused across boots repeats the nonces, and with them the keystream.
- **Reads** verify the tag before decrypting into the caller's buffer; on `AUTH_FAIL` of a data
  record the whole buffer is zeroed; of a service record it is not written.
- **Sizes:** lengths are plaintext lengths; each record takes 20 more bytes of flash.
- **Not protected:** record lengths, count and timing; rollback to an older image, whole sectors
  included; removal of the newest records or of whole sectors; a mix of two histories after a
  rollback: a record's tag binds its sector and offset but not the records before it, so records
  appended at the same offsets before and after the rollback each read `OK`, in any combination.
  An attacker with flash access can make records read as `LOST` (by erasing or corrupting
  headers) or a keyed Mount fail with `KEY` or `MISMATCH` (by changing or copying headers), but
  cannot forge records, cursors or window starts.
  They can move the end of the log forward, by at most the rest of the newest sector, with bytes
  written after the newest record: Mount finds the end by the record headers, which carry only a
  CRC-32. Those bytes read `AUTH_FAIL`, the records before and after them read as before, and the
  room and offsets are spent.
  Records appended after a rollback draw new nonces (odds above). No secure delete
  and no key rotation: format with the new key, after reading out what is still needed; records
  under the old key are lost, and a Mount with the old key gives `KEY`.
- **On `KEY`:** never format and never retry without the key. Check the key by the
  application's own means; if it is right, the flash was altered: treat it as tampering, and
  format only by deliberate policy (the records are then lost).
- **Timing:** no branch depends on the key, the seed or record content.
  [`ssfaes`](../_crypto/ssfaes.md) uses table lookups: on a part with a data or flash cache, the
  time of a call can vary slightly with the key and the content. Only timing seen from outside
  the device is considered; power analysis is not.

<!-- doccheck: include ssffsr.h -->
```c
bool AppRandom(uint8_t *buf, size_t len);   /* A hardware RNG, fresh at every boot */

/* The key comes from the app's secure storage; ssffsr keeps only derived keys and zeroes */
/* them at Unmount. A wrong key fails Mount with SSF_FSR_OUTCOME_KEY.                      */
bool AppSecureLogStart(SSFFSRVol_t *vol, void *flashCtx, const uint8_t key[SSF_FSR_KEY_SIZE])
{
    uint8_t salt[SSF_FSR_SALT_SIZE];
    uint8_t seed[SSF_FSR_SEED_SIZE];
    SSFFSROutcome_t outcome;

    if (AppRandom(seed, sizeof(seed)) == false) return false;
    if (SSFFSRMount(vol, flashCtx, 16u, key, SSF_FSR_KEY_SIZE, seed, &outcome)) return true;

    /* On KEY never retry without the key: the encrypted flag is not authenticated, and a  */
    /* keyless Mount of a tampered volume would log every new record in plaintext.         */
    if (outcome != SSF_FSR_OUTCOME_NOT_FORMATTED) return false;
    if (AppRandom(salt, sizeof(salt)) == false) return false;
    if (SSFFSRFormat(flashCtx, 16u, key, SSF_FSR_KEY_SIZE, salt, &outcome) == false) return false;
    return SSFFSRMount(vol, flashCtx, 16u, key, SSF_FSR_KEY_SIZE, seed, &outcome);
}
```

<a id="porting"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Porting

By default the module runs on [`ssffssim`](ssffssim.md), a RAM NOR simulator. On a target set
`SSF_FSR_ENABLE_STORAGE_SIM` to `0` and define these macros where `ssffsr.c` sees them (for
example in `_opt/ssffsr_opt.h`):

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_FSR_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)` | The read failed: bus error or uncorrectable ECC. |
| `bool SSF_FSR_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)` | The program failed. |
| `bool SSF_FSR_PORT_ERASE_START(void *ctx, uint32_t offset)` | The erase could not start. |
| `bool SSF_FSR_PORT_IS_BUSY(void *ctx)` | Returns `true` while an erase is in flight. |

- `ctx` is the pointer given to Format and Mount; `offset` is within the volume (the port adds the
  base). Erase offsets are sector-aligned; program offsets and lengths are multiples of
  `SSF_FSR_PROGRAM_UNIT`.
- **The port decides what waits:** `ERASE_START` may return at once or erase before returning;
  `READ` and `PROGRAM` must wait while the device is still erasing. A port with only a blocking
  erase erases in `ERASE_START` and returns `false` from `IS_BUSY`.
- **What waits where:** ssffsr never polls `IS_BUSY` in a loop. With a non-blocking
  `ERASE_START`, a call that reads or programs while the erase-ahead runs waits in the port's
  `READ` or `PROGRAM`; pump `SSFFSRTask()` until `moreWork` is `false` to keep that rare. Kick
  the watchdog in the port's wait. No verify is needed: the module reads back every program and
  erase.
- **Split programs at page boundaries** on serial NOR; a program may be a whole record or header.
- **Uncorrectable ECC must return `false`, not fault:** a cut can leave a unit with bad ECC that
  Mount must read past.
- **`READ` must return `false` on any failed read**, never stale or partial data as success:
  a sector header read as data that is not there would lose records or reuse sequences.
  **Retry transient errors in the port**, so `false` means the data did not read back. ssffsr
  reads once more and takes a second failure as damage ([Failed reads](#notes)).
- The read and program macros match [`ssffs`](ssffs.md#porting)'s, so one port can serve both, each
  volume on its own range and `ctx`; ssffs's one erase macro is `ERASE_START`, then a wait for
  `IS_BUSY` to end. **Lock the bus in the port** if volumes or drivers share it.
- **The port changes only what it is asked to:** a program or erase alters no flash outside the
  requested range, and nothing but ssffsr writes the volume's sectors.
- `SSF_FSR_SECTOR_SIZE` must be the erase size, and `SSF_FSR_PROGRAM_UNIT` the smallest program
  unit or a multiple up to 16.
- **Check the port on the part** before first use: `tools/fsportcheck` (see `fsportcheck.h`;
  build it with `SSF_FSPC_FOR_FSR` 1) runs on three scratch sectors, which it erases. What it
  catches and what it cannot see is as [for ssffs](ssffs.md#porting).
- **On SLC NAND:** use [`ssfnand`](ssfnand.md) as the port. Each sector is a virtual sector of
  the layer, so `SSF_FSR_SECTOR_SIZE` need not match the NAND block; options for NAND are in its
  [NAND profile](ssfnand.md#ex-profile). Two things differ from NOR:
  - *Decay reaches further.* The layer's ECC corrects weak bits and its task scrubs them, but a
    page that goes past the ECC is lost whole: every record in it (up to 50 seen in one page),
    not one, and without a `CORRUPT` for each. The reach given under [Bit decay](#notes) holds on
    NOR only. Pump
    [`SSFNANDTask()`](ssfnand.md#ssfnandtask).
  - *`DEVICE` on every write* after a power cut can mean the layer asks for a remount: check
    [`SSFNANDIsRemountNeeded()`](ssfnand.md#ssfnandisremountneeded) and mount the layer and its
    volumes again, as in its [Usage](ssfnand.md#usage). Trying the call again does not clear
    it. No data is lost.

<!-- doccheck: include ssffsr.h -->
```c
/* In the port: an SPI NOR with 256-byte pages; ctx says where each volume starts. */
bool AppNorRead(uint32_t addr, uint8_t *buf, size_t len);
bool AppNorPageProgram(uint32_t addr, const uint8_t *data, size_t len); /* Waits until done */
bool AppNorEraseSectorStart(uint32_t addr);  /* Issues the erase and returns */
bool AppNorIsBusy(void);                     /* Status register busy bit */
void AppWatchdogKick(void);

#define APP_NOR_PAGE (256u)

typedef struct
{
    uint32_t base;                     /* Device address of the volume's first sector */
} AppNorVolume_t;

static void AppNorWaitIdle(void)
{
    while (AppNorIsBusy()) AppWatchdogKick();
}

bool AppNorPortRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    AppNorWaitIdle();
    return AppNorRead(((const AppNorVolume_t *)ctx)->base + offset, buf, len);
}

bool AppNorPortProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint32_t addr = ((const AppNorVolume_t *)ctx)->base + offset;
    size_t chunk;

    AppNorWaitIdle();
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

bool AppNorPortEraseStart(void *ctx, uint32_t offset)
{
    AppNorWaitIdle();
    return AppNorEraseSectorStart(((const AppNorVolume_t *)ctx)->base + offset);
}

bool AppNorPortIsBusy(void *ctx)
{
    (void)ctx;
    return AppNorIsBusy();
}

/* And where ssffsr.c sees them, with SSF_FSR_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_FSR_PORT_READ(ctx, offset, buf, len) AppNorPortRead(ctx, offset, buf, len)
 *   #define SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) AppNorPortProgram(ctx, offset, data, len)
 *   #define SSF_FSR_PORT_ERASE_START(ctx, offset) AppNorPortEraseStart(ctx, offset)
 *   #define SSF_FSR_PORT_IS_BUSY(ctx) AppNorPortIsBusy(ctx)
 * The same functions can be ssffs's SSF_FS_PORT_* macros; each volume passes its own
 * AppNorVolume_t as ctx.
 */
```

<a id="configuration"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Configuration

Options are in [`ssffsr_opt.h`](../../_opt/ssffsr_opt.h), independent of ssffs's.
`SSF_FSR_SECTOR_SIZE` and `SSF_FSR_PROGRAM_UNIT` are recorded on flash: changing them fails
Mount with `MISMATCH`. A build with larger sectors may not find the header of a volume with smaller
ones and return `NOT_FORMATTED` instead, for which the usual start-up code formats, and the old log
is gone: read it out before such an update.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FSR_SECTOR_SIZE` | `65536` | Erase sector size, 512 to 16777216, a multiple of the program unit |
| `SSF_FSR_PROGRAM_UNIT` | `1` | Program unit: 1, 2, 4, 8 or 16 |
| `SSF_FSR_MAX_RECORD` | `4096` | Largest record to append, 1 to 65535; must fit a sector with overhead. Sizes no RAM in the module. May change on an existing volume: see [`SSFFSRReadRecord()`](#ssffsrreadrecord) for records longer than a lowered one. |
| `SSF_FSR_WORK_BUF_SIZE` | `64` | Stack work buffer, a multiple of the program unit up to 15872, past which the default stack wipe would exceed its limit; larger is faster |
| `SSF_FSR_MAX_CONSUMERS` | `1` | Service cursors, 1 to 4; changing it needs no Format |
| `SSF_FSR_ENABLE_ENCRYPTION` | `0` | `1` adds [encryption](#encryption) and its dependencies, about 2.6 KB here |
| `SSF_FSR_STACK_WIPE_SIZE` | `2304`, plus 4 for each byte of `SSF_FSR_WORK_BUF_SIZE` over 64 | Dead stack zeroed at the end of calls that use a key, 0 to 65536 and a multiple of 8; `0` turns it off (see [Resources](#resources)) |
| `SSF_FSR_ENABLE_STORAGE_SIM` | `1` | `1`: [`ssffssim`](ssffssim.md) is the port; `0`: the [`SSF_FSR_PORT_*` macros](#porting) |
| `SSF_FSR_EXHAUSTIVE_UNIT_TEST` | `0` | Unit test: decay test on every bit (slow) |
| `SSF_FSR_ENDURANCE_TEST` | `0` | Unit test: endurance test and wear report (slow) |

<a id="resources"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 12.2–14.9 KB | — | 1.1–2.9 KB | — |

- **Levers:** low end without encryption and one consumer; high end with encryption and 4.
- **Peak Stack** is ssffsr's own; add the port's program call. Without encryption the peak is
  Mount (1152 B), then a Service that opens a sector (1096 B); with it, Mount and Format deriving
  keys (2.9 KB and 2.6 KB). With `ssffssim` as the port the measured peak is 1.8–2.9 KB.
  `tools/fsresources/run.sh` fails on a peak above this range, a heap call, static RAM,
  recursion or a VLA.
- **Stack wipe** (`SSF_FSR_STACK_WIPE_SIZE`, encrypted volumes only): as
  [for ssffs](ssffs.md#resources). It does not raise the module's peak, but every call that uses
  a key then needs at least about 2.4 KB, more with a larger work buffer.
- `SSFFSRVol_t` is 152 bytes (304 encrypted, plus a mutex with thread support), `SSFFSRReader_t`
  64. A reader that takes any record needs an `SSF_FSR_MAX_RECORD`-byte buffer.

<a id="layout"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Flash Layout

Format version 1. Numbers are little endian, but for the counter block. *PU* is
`SSF_FSR_PROGRAM_UNIT`; "padded" means with zeros to a multiple of it. Each sector holds its header,
120 bytes, padded, then the records one after another, each padded; the rest is erased. A record
header that reads all `FF` ends them.

| Header byte | Size | Field |
|-------------|------|-------|
| 0 | 4 | Magic: `53 46 53 52` |
| 4 | 1 | Format version, 1 |
| 5 | 1 | Flags: bit 0 set on an encrypted volume; bit 1 one more sequence number was skipped before this sector |
| 6 | 1 | `SSF_FSR_PROGRAM_UNIT` |
| 7 | 1 | Bad sectors passed over right before this one |
| 8 | 4 | `SSF_FSR_SECTOR_SIZE` |
| 12 | 2 | Sectors in the volume |
| 14 | 2 | Index of this sector |
| 16 | 4 | Sequence number: the highest one is the newest sector. It rises by 1, and by 1 more for each sector passed over and for flag bit 1 |
| 20 | 8 | Log offset of the sector's first record |
| 28 | 8 | Log offset the log starts at (Format or [`SSFFSRReset()`](#ssffsrreset)): older records do not count |
| 36 | 4 x 8 | Service cursor of each consumer, 0 to 3 |
| 68 | 8 | Key check value; 0 without a key |
| 76 | 16 | Salt; 0 without a key |
| 92 | 8 | Sector nonce; 0 without a key, and in the header Format writes |
| 100 | 4 | CRC-32 of bytes 0 to 99, then 104 to 119 |
| 104 | 16 | AES-256-CMAC of bytes 0 to 99 under the header key; 0 without a key |

| Record byte | Size | Field |
|-------------|------|-------|
| 0 | 2 | Payload length *n* |
| 2 | 1 | Type: `A5` data, `5C` service |
| 3 | 1 | Consumer of a service record; 0 for data |
| 4 | 4 | CRC-32 of bytes 0 to 3 |
| 8 | *n* | Payload, encrypted on an encrypted volume. A service record's is the 8-byte cursor |
| 8 + *n* | 4 | Without a key: CRC-32 of bytes 0 to 7 + *n* |
| 8 + *n* | 16 | With a key: the record's tag |
| 24 + *n* | 8 | With a key: the record's nonce |

A record's log offset is its sector's (byte 20) plus its distance from the sector's first record.

On an encrypted volume HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)), with the
volume key as input key and the salt as salt, gives with each info string (ASCII, no terminator):

| Info | Size | Use |
|------|------|-----|
| `ssffsr v1 enc` | 32 | AES-256-CTR key of the payloads |
| `ssffsr v1 mac` | 32 | AES-256-CMAC key of the records |
| `ssffsr v1 hdr` | 32 | AES-256-CMAC key of the sector headers |
| `ssffsr v1 kcv` | 8 | Key check value |

- **First counter block** of a record, big endian: the sector's sequence number (4), the record's
  place in the sector in bytes from the sector's start (4), the record's nonce (8). It counts up as
  one 128-bit number.
- **Tag** of a record: AES-256-CMAC of the sector's sequence number (4), the record's log offset
  (8), the sector's nonce (8), the record's nonce (8), record bytes 0 to 7, then the encrypted
  payload.

<a id="api-summary"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFFSRFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt, outcomeOutOpt)`](#ssffsrformat) | Create an empty volume |
| [`bool SSFFSRMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, seedOpt, outcomeOutOpt)`](#ssffsrmount) | Mount a volume |
| [`void SSFFSRUnmount(vol)`](#ssffsrunmount) | Unmount a volume |
| [`bool SSFFSRAppend(vol, data, dataLen, outcomeOutOpt)`](#ssffsrappend) | Append one record |
| [`bool SSFFSRReset(vol, outcomeOutOpt)`](#ssffsrreset) | Empty the log |
| [`bool SSFFSRTask(vol, moreWorkOutOpt, outcomeOutOpt)`](#ssffsrtask) | Finish the background erase |
| [`void SSFFSRStat(vol, statOut)`](#ssffsrstat) | Window and free space |
| [`void SSFFSRReaderInit(vol, reader, from, consumer)`](#ssffsrreaderinit) | Start a reader |
| [`bool SSFFSRReadRecord(vol, reader, bufOut, bufSize, recordLenOut, outcomeOutOpt)`](#ssffsrreadrecord) | Read the next record |
| [`uint64_t SSFFSRTell(reader)`](#ssffsrtell) | A reader's position |
| [`bool SSFFSRService(vol, consumer, throughOffset, outcomeOutOpt)`](#ssffsrservice) | Record a consumer's progress |
| [`uint64_t SSFFSRServiceTell(vol, consumer)`](#ssffsrservicetell) | A consumer's service cursor |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_FSR_KEY_SIZE` | Constant | `32`, the volume key size |
| `SSF_FSR_SALT_SIZE` | Constant | `16`, the random salt a keyed Format takes |
| `SSF_FSR_SEED_SIZE` | Constant | `SSF_PRNG_ENTROPY_SIZE`: 32 with the default crypto options, 16 without P-384 and RSA-4096. The random seed a keyed Mount takes: size the buffer with the macro, Mount reads that many bytes |
| `SSF_FSR_TAG_SIZE` | Constant | `16`, the tag stored with each encrypted record |
| `SSF_FSR_ENC_CHECK_SIZE` | Constant | `24`, the tag and the 8-byte nonce after each encrypted record's payload |
| `SSF_FSR_MIN_SECTORS` | Constant | `3`, the smallest volume |
| `SSFFSROutcome_t` | Enum | Call outcome; see the table in [Notes](#notes) |
| `SSFFSRFrom_t` | Enum | Where a reader starts: `SSF_FSR_FROM_OLDEST`, `SSF_FSR_FROM_END`, `SSF_FSR_FROM_SERVICE`, `SSF_FSR_FROM_LAST` |
| `SSFFSRStat_t` | Struct | Window and free space from `SSFFSRStat()` |
| `SSFFSRVol_t` | Struct | A mounted volume; caller-owned, fields private |
| `SSFFSRReader_t` | Struct | A reader; caller-owned, fields private, no deinit |

<a id="function-reference"></a>

## [↑](#ssffsr--power-fail-safe-flash-record-log) Function Reference

<a id="ssffsrformat"></a>

### [↑](#functions) [`bool SSFFSRFormat()`](#functions)

```c
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOutOpt);
```

Creates an empty volume on the device; nothing is mounted afterwards. Works on blank, foreign or
existing volumes with two erases, whatever the size, and one more for each other sector whose
header does not read or, cut in its program, may read newer than the new one: it would bring the
old log back. Each waits in the port for the one before.
A cut leaves either the old volume or the new empty one. A sector that fails twice is passed over
for the next one, which erases old records: only then can a cut, or `DEVICE`, leave the old volume
without its oldest sectors. On a volume whose counters cannot rise
(crafted flash only) it erases every sector and restarts at sequence 1, offset 0; a cut then
leaves part of the old volume, and Format again completes.

Known limit: over a volume of another format version Format returns `OK`, but Mount returns
`MISMATCH` while a sector still has its old header. Erase the volume's sectors first. Only version 1
exists today.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctxOpt` | in | `void *` | Port context; with `ssffssim`, an `SSFFSSim_t *` of the build's geometry |
| `sectorCount` | in | `uint16_t` | `>= SSF_FSR_MIN_SECTORS`; less than 4 GB in all |
| `keyOpt` | in | `const uint8_t *` | `NULL`, or the `SSF_FSR_KEY_SIZE`-byte key: uniformly random (RFC 5116 §2.1), never a password or serial number, which can be guessed offline from the volume |
| `keyLen` | in | `size_t` | `0` or `SSF_FSR_KEY_SIZE` |
| `saltOpt` | in | `const uint8_t *` | `NULL` with no key, else `SSF_FSR_SALT_SIZE` [random bytes](#encryption) |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `DEVICE` (format again: no sector header read back, or not the same ones twice, and
nothing was erased; or no sector took the new header) or `MISMATCH` (keyed, counters exhausted, salt already on flash: format with a new
salt; a header that does not read back cannot be checked for it).

<a id="ssffsrmount"></a>

### [↑](#functions) [`bool SSFFSRMount()`](#functions)

```c
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, const uint8_t *seedOpt, SSFFSROutcome_t *outcomeOutOpt);
```

Reads the volume into `*vol`; programs and erases nothing. On `false` `*vol` is cleared as by
Unmount and may be mounted again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | out | `SSFFSRVol_t *` | Volume: zeroed before its first Mount, never again while a reader of it may be used. Non-`NULL`. |
| `ctxOpt` | in | `void *` | Port context, as for Format |
| `sectorCount` | in | `uint16_t` | The count given to `SSFFSRFormat()`. |
| `keyOpt` | in | `const uint8_t *` | `NULL`, or the key used to format |
| `keyLen` | in | `size_t` | `0` or `SSF_FSR_KEY_SIZE` |
| `seedOpt` | in | `const uint8_t *` | `NULL` with no key, else `SSF_FSR_SEED_SIZE` [random bytes](#encryption), fresh at every boot |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `NOT_FORMATTED`, `MISMATCH`, `KEY` or `DEVICE` (the
flash is not answering: mount again; never format on it).

<a id="ssffsrunmount"></a>

### [↑](#functions) [`void SSFFSRUnmount()`](#functions)

```c
void SSFFSRUnmount(SSFFSRVol_t *vol);
```

Zeroes `*vol`, keys included, except its mount count, by which readers of an earlier mount are
rejected. Writes nothing; not needed before power-off.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in-out | `SSFFSRVol_t *` | Mounted volume |

**Returns:** nothing.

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
                  SSFFSROutcome_t *outcomeOutOpt);
```

Appends one record, opening the next sector if it does not fit (dropping the oldest when the ring
is full). Returns after the record is programmed and read back. A sector open starts the next
spare's erase and returns without waiting for it; the first open after a Mount also erases the
spare it opens, in the call. After `false` readers do not see the record in this mount; after
`DEVICE` it may still appear after a remount (a program that landed but failed its read-back),
so a retry can duplicate it. A retry after `DEVICE` lands in the same sector, after the failed
record, which reads once as `CORRUPT` (`AUTH_FAIL` encrypted). If the failed program was the record's first, or the
record may have landed whole, the retry opens the next sector instead, which in a full ring
drops the oldest one sector early.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `data` | in | `const uint8_t *` | Record. Non-`NULL`. |
| `dataLen` | in | `size_t` | 1 to `SSF_FSR_MAX_RECORD` |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `DEVICE` or `MISMATCH`.

<a id="ssffsrreset"></a>

### [↑](#functions) [`bool SSFFSRReset()`](#functions)

```c
bool SSFFSRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOutOpt);
```

Empties the log by opening the next sector as the new start, with every cursor at the end (no
mass erase; old records stay until the ring erases them). Readers behind the new start get
`LOST`. After `DEVICE` the log is as before in this mount, but the Reset may have reached the flash:
after the next Mount the log can be empty.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK` or `UNCHANGED` (already empty, and no failed `Append` may have left a
record); `false` with `DEVICE` or `MISMATCH`.

<!-- doccheck: include ssffsr.h -->
```c
bool AppLogClear(SSFFSRVol_t *vol)
{
    return SSFFSRReset(vol, NULL);
}
```

<a id="ssffsrtask"></a>

### [↑](#functions) [`bool SSFFSRTask()`](#functions)

```c
bool SSFFSRTask(SSFFSRVol_t *vol, bool *moreWorkOutOpt, SSFFSROutcome_t *outcomeOutOpt);
```

Finishes the erase-ahead once the device is done: blank-checks the spare and returns. While the
erase still runs it only polls `IS_BUSY` and returns `true` with `moreWork` `true`. It never
starts an erase. Call it at idle until `moreWork` is `false`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `moreWorkOutOpt` | out | `bool *` | `true` while an erase is in flight. May be `NULL`. |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK` (polled or finished) or `UNCHANGED` (nothing to finish); `false` with
`DEVICE`.

<!-- doccheck: include ssffsr.h -->
```c
void AppLogIdle(SSFFSRVol_t *vol)
{
    bool more = true;

    while (more && SSFFSRTask(vol, &more, NULL)) { /* Other idle work may run here */ }
}
```

<a id="ssffsrstat"></a>

### [↑](#functions) [`void SSFFSRStat()`](#functions)

```c
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *statOut);
```

Fills `*statOut`:

| Field | Description |
|-------|-------------|
| `startOffset` | Offset of the oldest record |
| `endOffset` | Offset after the newest record. An Append or Service that returned `DEVICE` can move it with no record added: offsets are spent by a sector it opened or a failed record it passed. If no record follows, the next Mount may end the log before that failed record, with a lower `endOffset`; no record had or gets the offsets between |
| `freeLen` | Flash bytes that fit before the oldest sector is dropped; capped at `0xFFFFFFFF`. One sector's worth low after a Reset that found the head sector empty, until `sectorCount - 2` more sectors have opened: before the last of them it is `0` though that open drops nothing |
| `sectorCount` | Sector count |
| `encrypted` | Encrypted volume |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `statOut` | out | `SSFFSRStat_t *` | Figures. Non-`NULL`. |

**Returns:** nothing.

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

Starts or restarts `*reader`. Reads no flash. With `_LAST` the next read returns the newest data
record (`END` if none is left): its offset is found at Mount and kept by every Append. A newest
record a cut left torn is passed over for the one before it, and so
are ones torn or damaged right before that. One damaged otherwise reads `CORRUPT`
(`AUTH_FAIL` encrypted) and the reader moves on to `END`; one after a damaged record header in an
older sector is unreachable, so the newest before it counts.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `reader` | out | `SSFFSRReader_t *` | Reader. Non-`NULL`. |
| `from` | in | `SSFFSRFrom_t` | `SSF_FSR_FROM_OLDEST`, `_END` (only later records), `_SERVICE` (oldest unserviced) or `_LAST` (newest record) |
| `consumer` | in | `uint8_t` | With `_SERVICE`, 0 to `SSF_FSR_MAX_CONSUMERS - 1`; else ignored |

**Returns:** nothing.

<a id="ssffsrreadrecord"></a>

### [↑](#functions) [`bool SSFFSRReadRecord()`](#functions)

```c
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut, size_t bufSize,
                      size_t *recordLenOut, SSFFSROutcome_t *outcomeOutOpt);
```

Reads and checks the next record and moves past it. With `bufSize` 0 it only reports the
length (`BUF_TOO_SMALL`), from the record's header: the record itself is not checked yet, so the
read that follows can still give `CORRUPT` (`AUTH_FAIL` encrypted). A failed port read is `DEVICE` with the record not passed and nothing of it left in `bufOut`; the same read
failing again on the next read of the record (after `END` or `BUF_TOO_SMALL` too) is `CORRUPT`
and moves on, but if no sector header reads it is `DEVICE` again. Bytes skipped by `LOST` or
`CORRUPT` show as the change in `SSFFSRTell()`.
Service records are never returned, but each one passed is checked like a data record (a length
query too): one that fails is `CORRUPT` (`AUTH_FAIL` encrypted) with `bufOut` untouched, so
service records written over data records cannot hide them.

A record longer than `SSF_FSR_MAX_RECORD`, written before a firmware update lowered it, is read
like any other if `bufOut` can hold it. If not, it is `CORRUPT` and passed when `bufSize` is
`SSF_FSR_MAX_RECORD` or more, though it may be good; with less it is `BUF_TOO_SMALL`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | The reader's mounted volume |
| `reader` | in-out | `SSFFSRReader_t *` | Reader of this mount |
| `bufOut` | out | `uint8_t *` | Record; bytes past `*recordLenOut` are not written. All `bufSize` bytes are zeroed when a data record fails. `NULL` only with `bufSize` 0. |
| `bufSize` | in | `size_t` | Size of `bufOut`; `SSF_FSR_MAX_RECORD` fits any record this build appends |
| `recordLenOut` | out | `size_t *` | Record length on `OK` and `BUF_TOO_SMALL`, else 0. Non-`NULL`. With `BUF_TOO_SMALL` on an encrypted volume the length is not yet authenticated (up to 65535): bound it before sizing a buffer from it; the read with that buffer checks the tag. |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK`; `false` with `END`, `BUF_TOO_SMALL` or `DEVICE` (the record not
passed, though `SSFFSRTell()` may have moved past service records and sector ends to a boundary
`SSFFSRService()` accepts), or `LOST`, `CORRUPT` or `AUTH_FAIL` (moved on).

<a id="ssffsrtell"></a>

### [↑](#functions) [`uint64_t SSFFSRTell()`](#functions)

```c
uint64_t SSFFSRTell(const SSFFSRReader_t *reader);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `reader` | in | `const SSFFSRReader_t *` | Initialized reader |

**Returns:** the offset of the reader's next record, a boundary `SSFFSRService()` accepts. Takes no lock.

<a id="ssffsrservice"></a>

### [↑](#functions) [`bool SSFFSRService()`](#functions)

```c
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOutOpt);
```

Records that `consumer` has handled every record before `throughOffset`, with one service record
(or a sector open when the sector is full or its
newest record is torn). A cut or failure keeps the previous cursor, or the new one if the record
reached the flash: after `DEVICE` the cursor is unchanged in this mount, and may have moved after
the next. A retry after `DEVICE` goes on in the same sector, or opens the next, as for
[`SSFFSRAppend()`](#ssffsrappend).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `consumer` | in | `uint8_t` | 0 to `SSF_FSR_MAX_CONSUMERS - 1` |
| `throughOffset` | in | `uint64_t` | A record boundary `<= endOffset`: `SSFFSRTell()` of a reader of this mount |
| `outcomeOutOpt` | out | `SSFFSROutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` with `OK` or `UNCHANGED` (not past the cursor); `false` with `DEVICE` or `MISMATCH`.

<a id="ssffsrservicetell"></a>

### [↑](#functions) [`uint64_t SSFFSRServiceTell()`](#functions)

```c
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer);
```

Below `startOffset` means unserviced records may have been dropped (not if only service records
followed the cursor in the dropped sectors). `endOffset` minus the cursor is not a
count of unserviced records (service records count too).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSRVol_t *` | Mounted volume |
| `consumer` | in | `uint8_t` | 0 to `SSF_FSR_MAX_CONSUMERS - 1` |

**Returns:** the offset of the consumer's oldest unserviced record.

<!-- doccheck: include ssffsr.h -->
```c
/* True if the ring may have dropped records consumer 0 had not serviced (it fell behind). */
bool AppLogUploadFellBehind(SSFFSRVol_t *vol)
{
    SSFFSRStat_t stat;

    SSFFSRStat(vol, &stat);
    return SSFFSRServiceTell(vol, 0) < stat.startOffset;
}
```
