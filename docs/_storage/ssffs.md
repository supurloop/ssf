# ssffs — Power-Fail-Safe Flash File System

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A small file system for configuration files on NOR flash. Files are written whole and replaced
atomically, so a power cut leaves either the old or the new content; optional AES-SIV
encryption; no heap.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Encryption](#encryption) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [Flash Layout](#layout) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h)
- [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssffssim`](ssffssim.md) when `SSF_FS_ENABLE_STORAGE_SIM` is `1` (the default)
- [`ssfaessiv`](../_crypto/ssfaessiv.md), [`ssfhkdf`](../_crypto/ssfhkdf.md),
  [`ssfcrypt`](../_crypto/ssfcrypt.md) when `SSF_FS_ENABLE_ENCRYPTION` is `1`

<a id="notes"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Notes

- **Volume:** `sectorCount` consecutive erase sectors of one device; pass the same count to
  `SSFFSFormat()` and `SSFFSMount()`. One sector is always held in reserve for reclaim, so the
  minimum is 2.
- **Files:** flat namespace; names are 1 to 15 characters from `A-Z a-z 0-9 . _ -`,
  case-sensitive. No append, seek, rename or truncate. An invalid name traps (`SSF_REQUIRE`).
- **Atomic replace:** the old version stays the file's content until the new one is complete;
  a cut, a full volume or a device failure leaves it in place.
- **Fallback:** if the newest version fails its CRC, reads return the previous one with
  `OLDER_VERSION`; rewrite the file then. Not on authentication failure
  ([Encryption](#encryption)).
- **Unchanged writes:** writing identical data does no program or erase (`UNCHANGED`), so
  settings can be written unconditionally. One exception: the first write or remove after a cut
  may mark the cut records void, or erase a sector an erase or Format was cut in (Weak bits,
  below).
- **Mount reads only**, so mounting after a cut is safe. Damaged files never fail Mount; they
  show up when read.
- **Bit decay** damages at most one file. Headers and deletion records are stored twice, so one
  flipped bit never loses a sector or brings back a removed file. If reclaim finds a live
  file's slot or data decayed (it fails its check on two reads), it uses an intact copy of it
  in another sector if one is there (a power cut during an earlier reclaim can leave one, and it
  is voided once the record has been copied again and read back);
  otherwise it drops that version and goes on: the file reads its previous version
  (`OLDER_VERSION`), as a read or a remount finds, or is gone (`NOT_FOUND`) if it has none. A
  write cut one bit short of a whole slot reads the same way at the next Mount. Reclaim also drops the previous version when it lies
  in the sector being reclaimed and does not fit the step's destination. A deletion record
  with no readable copy left is written again from the index. One with a single copy left, as
  a cut or a failed program in `Remove` leaves it, is written again by `SSFFSReclaim()`
  once no other step is left; until then, or while there is not room for two pairs (one stays
  free for a `Remove`), one flipped bit in that copy can bring the file back.
  Several decay events can damage several files and, where both copies of a header or deletion
  record are hit, lose a sector, bring a removed file back or make Mount return
  `NOT_FORMATTED`.
- **Damaged content** is not returned as good: every CRC is checked on every read. Random
  damage passes a CRC-32 about 1 time in 2^32 on an unencrypted volume; one flipped bit is
  always found. An encrypted file also has to pass its tag.
- **Forged content without encryption:** if a file's slot cannot be read, or has two or
  more bad bits, Mount may look for slots in that file's data. If the file fills its sector and its
  data holds a valid slot in the right place, chosen by an attacker or from a stored `ssffs`
  image, that slot can replace another file, read as `OK`. One bad bit does not cause this.
  Use encryption if others can choose a file's content: forged slots are then rejected.
- **Reclaim** copies a sector's live records elsewhere and starts its erase. It runs lazily
  inside `SSFFSWriteFile()` and `SSFFSRemove()`; call `SSFFSReclaim()` at idle so writes rarely
  wait for an erase. An erase left running is finished (blank check, header) by the next
  `SSFFSReclaim()`, `SSFFSWriteFile()` or `SSFFSRemove()` that finds the device idle, or by a
  write that needs that sector. Before an erase that would leave no sector with a header of this
  volume, another sector gets one first (its running erase is finished, or it is
  erased), so cuts never leave the volume `NOT_FORMATTED` or bring back the one before
  the last Format; if none can get one, the erase waits and reclaim returns `DEVICE`. Wear leveling is dynamic only: sectors holding
  only unchanging files are not erased.
- **Wear of removes:** a removed file's index entry stays in use, for its deletion record, until
  the sector that held its records is erased. Marking them void in place instead frees the entry
  at once, but a cut can then let one read whole again; it is done only when the deletion
  records fit nowhere (see [`SSFFSRemove()`](#ssffsremove)). When a new name finds no free entry,
  a sector is erased to free one. Names written once and removed therefore cost one erase for
  every *spare* removes, *spare* being the index entries no file uses: an erase for each remove
  with one spare entry, one in four with four. A name that is written again costs none, unless
  its entry is the only spare one and `SSFFSReclaim()` runs after the remove: reclaim then frees
  the entry at once, for the next new name, and each remove costs an erase. Writing and removing a
  20-byte file 400 times took 400 erases that way, and 16 with two spare entries or without the
  `SSFFSReclaim()` calls. Use the same names again and leave at least two spare entries in
  `SSF_FS_MAX_FILES`.
- **Timing** with `SSFFSReclaim()` run until `moreWork` is `false` between calls:
  - A write that fits `SSFFSStat()`'s `freeBytes` starts no erase and waits for none.
  - A Remove, or a write that fits, programs at most one sector's relocation plus its own
    records. A Remove whose deletion records fit nowhere but the reserve first reclaims into it
    until they fit elsewhere, and may wait for those erases. If they still do not fit while an
    erase is in flight, it waits for that erase and tries again: with an `ERASE_START` that does
    not block, a Remove can take up to one erase time more. Only if they then do not fit does it
    mark the file's records void in place.
  - A write of a new name when every index entry is in use, by a file, a deletion record or a
    write that a cut stopped, may wait for the erases that free
    an entry held by a deletion record, a sector marked for erase first.
  - A write or Remove in which a program fails can do all this up to six times (`DEVICE`, below).
  - A write larger than `freeBytes` reclaims in the call as often as it needs and may wait
    for each erase; so may the first write after a cut, which restores the reserve first.
  - A sector with no header at Mount (an erase, a header program or a Format was cut) is erased
    before it is used, blank or not, and the call that erases it waits. That is one erase for
    each cut, and for each Unmount or reset while an erase runs, so a device that ends every
    boot that way erases up to twice as often: before `SSFFSUnmount()` or power-off call
    `SSFFSReclaim()` until `moreWork` is `false`. Other boots cost none. A header a cut Format may have left is erased in the first `WriteFile` or `Remove` after the Mount.
  - Without the pump, any call may wait for the erase before it.
  - When no other sector holds a header (in practice on 2 sectors, after a fault), a reclaim, or
    a call of `SSFFSReclaim()`, may start and wait for the other sector's erase before it starts
    its own: two erases in that call.
  - On SPI NOR with defaults a write that fits takes up to about 50 ms typical, 200 ms max;
    each erase it waits for adds about 45 ms typical, 400 ms max.
- **Sizing:** a replace needs room for the new copy before the old one is freed;
  `SSFFSStat()`'s `maxWriteBytes` is the largest file a write can store now
  ([Sizing a volume](#ex-sizing)). A Mount can change it, on an idle volume too: ask again after
  one.
- **Flash rules:** each program unit is programmed at most once between erases, so ECC MCU
  flash and serial NOR with partial-page limits both work. One exception: a unit that a cut or
  failed program left reading erased can be programmed again. Every program is read back, so a bad
  result is never reported as stored.
- **Power** may be removed at any time: `SSFFSUnmount()` writes nothing, and writes and
  removes are complete when they return. An erase a call started may still be running;
  Unmount does not wait for it, and Mount recovers a cut one like any interrupted reclaim.
- **Weak bits after a cut:** a record cut in its program may read as lost at one Mount and
  whole at a later one. The first `WriteFile`, `Remove` or `Reclaim` after a Mount therefore voids each such
  record on flash, one program unit each, once, before it is answered, `UNCHANGED` and
  `NOT_FOUND` included; so an acknowledged result never loses to it. A record Mount found lost is
  voided even if it reads whole by then (the first two a Mount finds that are not yet void; a cut
  leaves one), and so is one that reads good early in a Mount and wrong later in it. A record whose
  program failed its check (`DEVICE`) is voided the same way by the next change. `Remove` of a file that is
  absent because its data failed the check voids that version too. So does a new name that takes
  the last index entry from such a file, and the first write or remove after a Mount that had no
  entry left for it: once void it cannot read whole later and leave flash with more names than
  the index holds, which would fail Mount. The price is the same as for a lost record: a good
  new file whose data reads wrong through a whole Mount, with the index full, is gone at that
  change. New data stays clear of the space a lost record claims; if that cannot be told, the
  sector takes no new records until reclaim has erased it, so a cut in a record's program can
  cost the sector's free space until then. A sector that ends in two or more lost records takes no
  new ones until reclaim has erased it, or Mount might not find them once the lost ones read
  erased. A sector whose retirement mark was cut can likewise
  come back, so a deletion record is kept, with the removed file's index entry, until every
  older record of that file is erased. A reclaim also voids each record elsewhere that does not
  read before it retires a sector. Known limits: power lost during that voiding, or a failed
  program in it, can leave it incomplete, and the record may then still come back (two cuts and
  marginal bits); and a cut record that reads wholly erased at Mount cannot be told from free
  space, so if all its bits read programmed later it can still win over later changes of that
  name, or be programmed over (every bit of the record marginal at once). A cut record or its
  data can also read whole at first, count, and be lost later: the file then reads an older
  version (`OLDER_VERSION`) or is gone, even if a call answered `UNCHANGED` in between or reclaim
  has erased an older copy. The same goes for a cut deletion record: a removed file, or an older
  version of it, can be back (`OK` or `OLDER_VERSION`) after a `Remove` in between answered `NOT_FOUND`. Neither answer writes anything, so
  neither makes a cut record that reads whole any stronger. And a good record that reads wrong through a whole Mount, at least
  four times in a row, but would read right again is voided by the first change or reclaim after that Mount:
  its version is gone for good. Do not mount before the flash supply is stable. Last, a cut
  program can leave a weak bit in free space that still reads erased, and so can a cut erase in a
  sector that reads blank when `SSFFSFormat()` gives it a header without an erase. A later record may be written there, and
  where it needs a 1 the program does not touch the cell: it reads back good and the call returns
  `true`, but if the bit reads 0 later that change is lost, and the file reads its older version,
  or a removed one is back (`OK` or `OLDER_VERSION`).
- **Cut erase or Format:** a sector that has no header at Mount may hold weak bits even if it
  reads blank. A header an erase or a Format was cut in may read good later, and end the volume
  that went on or bring back the records under it; so may one that is gone while bytes after
  it are not blank. So the first is erased before it is used, and the others before a change is
  acknowledged, `UNCHANGED` and `NOT_FOUND` included: the first `WriteFile` or `Remove` after such
  a cut costs an erase. If that erase fails, the call returns `DEVICE` and the
  sector is out of use until the next Mount; the next call goes on without it, and until an erase
  succeeds the header may still come back. `SSFFSFormat()` erases such headers too, and marks
  the first sector of the old volume that it erases as retired first (two program units), so a
  header that its own cut erase leaves cannot bring that sector back into use.
- **Cut retirement:** reclaim retires a sector with two marks before it erases it. If just one
  reads programmed, Mount takes no new records into the sector and uses the copies made elsewhere,
  so nothing depends on how the other reads at a later Mount. If the flash stops answering while
  the marks are programmed, or a program fails, the call returns `DEVICE` and the next reclaim
  programs what is missing before it erases. The sector's free space counts again
  once reclaim has erased it. Known limit: if two cuts, one in each mark, leave both weak and both
  read erased at a Mount, the sector is used again; changes stored in it then are lost if both
  read programmed later.
  Known limit: a cut erase that clears both marks and leaves the rest of the sector whole, but
  weak. Mount then uses the sector's old records and not the copies made elsewhere, and reclaim
  erases those. If the old header reads no more later, files stored before the cut are gone. If it
  reads bad at one Mount and good at a later one, flash can hold a name more than the index does,
  and Mount returns `TOO_MANY_FILES` while it reads good.
  Known limit, two faults: Mount reads each of the two marks once. If one bad read of each says
  programmed, or one mark has decayed so and the other reads so once, a good sector counts as
  retired: the next reclaim erases it, and the files in it are gone.
- <a id="bad-small"></a>**Bad sector on a small volume:** reclaim needs an empty sector, or one
  with room for all that another sector holds. If a sector or program unit that is bad for good
  sits in the only empty sector, and no other has such room, every write returns `FULL`, after
  each Mount too. Files still read, and removing files frees room again, but not always: a sector
  can be full of deletion records that older records in the others still need, and then only
  `SSFFSFormat()` helps. Seen in tests with files that
  need at most half of the sectors but two, one unit or sector bad for good, and a restart before
  each change: with 4 KB sectors in under 1% of the volumes of 4 and 5 sectors, fewer of 6 and
  none of 8; with sectors of 1 KB up to 1% at 5 and rare at 8; with 512 bytes more often. More
  sectors make it rarer, not impossible. To stay clear of it, use one or two sectors more than
  [Sizing a volume](#ex-sizing) gives, and call `SSFFSReclaim()` until `moreWork` is `false` after
  changes.
- **Cut sector header:** an empty sector whose header program was cut with one copy whole is
  not used until it is erased (Mount counts it in `needsEraseSectors`). Known limit: if that
  is the volume's only header (in practice on 2 sectors) and its whole copy then fails before
  the next write or reclaim, Mount returns `NOT_FORMATTED`, or takes the volume before the last
  Format if a sector still holds its header; the volume held no files. Known limit: a cut at the
  very end of that program can leave both copies reading whole with a weak bit in each. Mount
  cannot tell such a header from a good one, so the sector is used; if neither copy reads later,
  the files stored in it since are lost, though the calls returned `true`.
- **Damaged free space:** Mount reads each sector that has no records whole, once, and one that is
  not blank, as a cut erase can leave it, is erased before it is used. In a sector with records, a
  record is written only where its slot reads blank. If decay or an attacker left bytes there, that call returns `DEVICE`, once: call it again, and the
  record goes to another sector. Reclaim erases the first.
- **Damaged and crafted flash:** a cut, decay, a bad read or a port failure never makes a call
  trap, hang or reset; it comes back as an outcome. Flash written by an attacker never makes a
  call read or write outside the volume object, its stack, the caller's buffers or the volume's
  flash range, but it can make a call trap or hang, at every boot too.
- **Errors:** calls return `bool`, and the reason through the optional `outcomeOutOpt`.
  `NULL` pointers, an unmounted volume or an invalid name trap via `SSF_REQUIRE`.

  | Outcome | Returned by | Meaning |
  |---------|-------------|---------|
  | `OK` | all | Done |
  | `UNCHANGED` | `WriteFile`, `Reclaim` (true) | Data already stored / nothing reclaimed; no flash activity, except that the first `WriteFile` or `Reclaim` after a cut may void cut records or erase a sector an erase was cut in |
  | `OLDER_VERSION` | `ReadFile`, `Size` (true) | Newest version unreadable; an earlier one used: the one just before it, or an older one if reclaim has erased that. `Size` reports it once a `ReadFile` or Mount has found the damage. Mount finds it in the newest record's data, and in its slot when one bit of the slot is wrong; with more of the slot wrong or unreadable Mount cannot tell whose record it was, and the earlier version reads `OK`. Until the file is written or removed; a later Mount reports `OK` once reclaim has erased the lost version's records, or once the first write or remove after a Mount has marked a damaged slot void. |
  | `NOT_FOUND` | `ReadFile`, `Size`, `ListNext` (false); `Remove` (true) | No such file (`ListNext`: no more files) |
  | `FULL` | `WriteFile`, `Remove` (false) | No space even after reclaim. A failed `WriteFile` can leave the file reading `OLDER_VERSION`, as Mount would. `Remove` only when a cut, device failure or decay left a record of the file partly marked void (one bit cleared, or its mark unreadable), until reclaim moves that record; Mount does not clear it, and with no erased sector to spare reclaim may not move it until other files are removed or rewritten. Other files' removes are not affected. After an erase failure or a bad read that repeats, until the next Mount: see `DEVICE`. |
  | `TOO_MANY_FILES` | `WriteFile`, `Mount` (false) | Index already holds `SSF_FS_MAX_FILES` files, a file a bad read hid at Mount included once it reads good again. Also a name dropped or not written because its record read wrong, while flash may still hold that record: with a sector excluded, until the next Mount. Also with a sector excluded (a failed erase, or a bad read that repeats in its blank check): deletion records are not released, so a new name can get this while entries are held only by deletion records, until the next Mount. Also while a sector's erase keeps failing: each removed name with older records in that sector keeps its entry, through Mount and Reclaim, until the sector erases or the volume is formatted; no file is lost. Also while a name hidden at Mount keeps its entry because its record cannot be voided (a cut or decay left its status unit half programmed or unreadable): until reclaim erases that sector, which `SSFFSReclaim()` does not do for the entry's sake. Also when a cut left a removed name with one deletion record of two and the volume is too full to write the pair again: `SSFFSReclaim()` and a Mount do not free the entry. In both cases no file is lost, and removing any file frees it (seen with 512-byte sectors and four entries). Also when a reclaim's last program failed, or reads failed in it for a while, or cuts left weak bits, and every sector then holds data (seen on 2 sectors only): after a Mount the copies it made are not used and no reclaim has room, so deletion records keep their entries and writes can get `FULL`. Removing files can end it; if it does not, also with every file removed, only `SSFFSFormat()` does. Use 3 sectors or more. Over [`ssfnand`](ssfnand.md) also while the [layer needs a remount](ssfnand.md#ssfnandisremountneeded). Also, for one call, when the program that voids a name hidden at Mount, or of a new file whose write failed, fails, or when reads fail for a while and every entry is in use, those of removed names included: no file is lost, try again. `Mount`: more than `SSF_FS_MAX_FILES` names have a file or a needed deletion record; names with neither, such as old deletion records, never count. |
  | `BUF_TOO_SMALL` | `ReadFile` (false) | No file content left in `bufOut`, which may be zeroed (when the newest version failed its check in this call and the older one does not fit); `*readLen` is the file size |
  | `CORRUPT` | `ReadFile` (false) | File content lost; other files unaffected. Until the next Mount, which leaves the file out (`NOT_FOUND`); meanwhile `Size` gives `OK` with the lost version's size. |
  | `AUTH_FAIL` | `ReadFile` (false) | Encrypted file failed authentication; whole buffer zeroed |
  | `DEVICE` | `Format`, `Mount`, `ReadFile`, `WriteFile`, `Remove`, `Reclaim` (false) | Program or erase failed (read-back verify included). `Mount`, `ReadFile`, `Format`: the [flash is not answering](#not-answering); nothing written or lost (but see there for a `Format` it stops in): try again, never format on it. `WriteFile`, `Remove`: the change is not made, now or after the next Mount (a write or remove whose record reads back as Mount reads it is `OK`, even if its program reported an error). One exception: a record that is whole but reads wrong twice in that check gives `DEVICE`, and the file can show it later; in the same way a `Remove` that marks records void in place because it has no room for deletion records can give `DEVICE` when reads fail just then, and the file can be gone later. A failed `WriteFile` can leave the file reading `OLDER_VERSION`, as Mount would. A failed program or erase is not reported at once, as a Mount could lead back to the same place each time: the call tries again, up to six times in all, until the bad sector is out of use, so that one bad program unit or sector does not stop a device that writes once a boot. It stops when a second sector refuses too, as then the flash does. Such a call can take several erases, waited for. Or the 64-bit write counter is used up (nothing written; read the files, format). After an erase failure the sector is left out until the next Mount; so it is when its header fails to program after two erases in a row, or when programs in it failed both before and after its last erase (a unit may be bad; one failure costs nothing, and this second rule never leaves fewer than two other sectors); so it is after a bad read that repeats, in the blank check that follows an erase or of a record reclaim copies (a read that goes wrong once is read again and costs nothing). Writes, reclaims and removes that have to mark records void can then keep returning `DEVICE`, or writes `FULL` or (a new name) `TOO_MANY_FILES`, until the next Mount, on any small volume (most likely with 2 to 4 sectors); mount again to retry the sector. On a small volume that outlasts the Mount if the bad sector is the only empty one and each of the others has too little room to take what another holds: see [Bad sector on a small volume](#bad-small). Over [`ssfnand`](ssfnand.md), first see whether the [layer needs a remount](ssfnand.md#ssfnandisremountneeded): until then every write fails, with `DEVICE`, or with `FULL` or `TOO_MANY_FILES` once sectors are left out. |
  | `NOT_FORMATTED` | `Mount` (false) | No valid sector header, though at least one could be read |
  | `MISMATCH` | `Mount` (false) | Formatted with another geometry or format version, or with a larger `SSF_FS_MAX_FILE_SIZE` than this build's |
  | `MISMATCH` | `Format` (false) | Format generation counter exhausted |
  | `KEY` | `Mount` (false) | Key missing, wrong, or given for an unencrypted volume; or the sector headers of an encrypted volume were altered |
  | `TOO_LARGE` | `WriteFile` (false) | File larger than the volume was formatted for (a build with a smaller `SSF_FS_MAX_FILE_SIZE`); nothing written |

- **Threads** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`): each mounted volume has its own mutex,
  held for the whole call, so one volume can be used from several threads.
  - No call may overlap the volume's `SSFFSMount()` or `SSFFSUnmount()`. Calls on different
    volumes may overlap, `SSFFSMount()` included.
  - `SSFFSFormat()` takes no lock: never format a range a volume is mounted on.
  - Two volumes on one device: the port must lock the bus ([Porting](#porting)).
  - Never call from an interrupt handler: calls wait on flash programs, and on an erase the
    port is still running.
- **No DBC in per-field and per-byte helpers:** `_SSFFSPutU16`, `_SSFFSGetU16`, `_SSFFSGetU64`
  and `_SSFFSIsErased` run once per field or byte for callers that have already checked their
  parameters. `_SSFFSIsNameValid` and `_SSFFSIsKeyValid` have none either: they take any value and
  are what the public functions check their arguments with.

<a id="usage"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Usage

**Mount, or format a blank device and mount:**

<!-- doccheck: include ssffs.h -->
```c
#define APP_FS_SECTORS (8u)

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
        /* Missing, damaged or from another firmware version: start from defaults */
        cfg.baud = 115200u;
        cfg.mode = 0;
    }
    cfg.baud = baud;
    return SSFFSWriteFile(vol, "app.cfg", (const uint8_t *)&cfg, sizeof(cfg), &outcome);
}
```

**Reclaim at idle:**

<!-- doccheck: include ssffs.h -->
```c
bool AppIdleTimeLeft(void);

void AppFSIdle(SSFFSVol_t *vol)
{
    bool moreWork = true;

    while (moreWork && AppIdleTimeLeft())
    {
        if (SSFFSReclaim(vol, &moreWork, NULL) == false) break;
    }
}
```

<a id="ex-reformat"></a>

**Format a mounted volume, safe against a cut:**

<!-- doccheck: include ssffs.h -->
```c
#define APP_FS_SECTORS (8u)

/* Kept outside the volume (EEPROM, option bytes, another volume); a torn write reads as set */
bool AppFormatFlagGet(void);
void AppFormatFlagSet(bool isSet);

bool AppFSReformat(SSFFSVol_t *vol, void *flashCtx)
{
    SSFFSOutcome_t outcome;
    bool moreWork = true;

    /* Restore the reserve, so Format gives a file-free sector the first new header */
    while (moreWork && SSFFSReclaim(vol, &moreWork, NULL)) { }
    SSFFSUnmount(vol);
    AppFormatFlagSet(true);
    if (SSFFSFormat(flashCtx, APP_FS_SECTORS, NULL, 0, NULL, &outcome) == false) return false;
    AppFormatFlagSet(false);
    return SSFFSMount(vol, flashCtx, APP_FS_SECTORS, NULL, 0, &outcome);
}

/* At boot, before SSFFSMount(): finish a Format a cut interrupted */
bool AppFSFinishFormat(void *flashCtx)
{
    SSFFSOutcome_t outcome;

    if (AppFormatFlagGet() == false) return true;
    if (SSFFSFormat(flashCtx, APP_FS_SECTORS, NULL, 0, NULL, &outcome) == false) return false;
    AppFormatFlagSet(false);
    return true;
}
```

<a id="ex-sizing"></a>

**Sizing a volume.** Rewriting files leaves gaps, so a volume needs spare room beyond its
files. Start from this estimate:

```text
sectors   = 2 + ceil((sum of all stored files + largest stored file) / D)
D         = 0.7 x (SSF_FS_SECTOR_SIZE - H)
stored    = file size, plus 16 bytes on encrypted volumes, padded to SSF_FS_PROGRAM_UNIT, plus R
H, R      = 146 and 60 bytes at SSF_FS_PROGRAM_UNIT 1; 192 and 80 at 16 (sector header, record)
```

With 4 KB sectors, up to 30 files and random rewrites, it was one sector short for 1 of 11,371
random sets of files, and one or two more than needed for most. With other sector sizes, or to
use fewer sectors, rely on the test below.

Then confirm on the host: in an `ssffssim` volume, rewrite the worst-case files many times in
random order and check after each write that the largest still fits. Checking only after the
first load is not enough:

<!-- doccheck: include ssffs.h -->
```c
#define APP_LARGEST_FILE (2048u)

bool AppFSCanReplaceLargest(SSFFSVol_t *vol)
{
    SSFFSStat_t stat;

    SSFFSStat(vol, &stat);
    return stat.maxWriteBytes >= APP_LARGEST_FILE;
}
```

<a id="encryption"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Encryption

With `SSF_FS_ENABLE_ENCRYPTION` `1`, a volume formatted with a key encrypts every file;
encrypted and unencrypted volumes can coexist.

- **Construction:** AES-256-SIV ([RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)) with the
  file name as associated data; the 16-byte tag precedes the ciphertext. SIV needs no nonce or
  RNG. Each sector header, file record and deletion record carries a 16-byte AES-256-CMAC
  ([RFC 4493](https://www.rfc-editor.org/rfc/rfc4493)) over its fields and its place (sector and
  slot). The space for it is there on unencrypted volumes too. CRCs cover the stored bytes.
- **Keys:** pass the 32-byte key to `SSFFSFormat()` and `SSFFSMount()`, and 16 random salt
  bytes to `SSFFSFormat()` (a hardware RNG or seeded [`ssfprng`](../_crypto/ssfprng.md)).
  HKDF-SHA256 derives the SIV key, the record key and a key check value from the key and the
  salt. Every sector header stores the salt and the check value; a wrong key fails Mount with
  `KEY`. A fresh salt at each Format gives each volume its own keys, so a record copied in from
  another volume under the same key does not count. The salt does not bind a volume to a
  device: a whole image of another volume under the same key, or of this volume before a
  reformat, mounts and reads: give each device, and each volume on it, a key of its own. The
  key is never written to flash; the derived keys in the volume are zeroed by `SSFFSUnmount()`
  or a failed Mount, and no key, derived key or decrypted data is left on the stack when a call
  returns. Compilers also spill key words where no wipe in the source reaches, so the calls on an
  encrypted volume that use a key zero [`SSF_FS_STACK_WIPE_SIZE`](#configuration) bytes of dead
  stack before they return. `0` turns that off: key words can then stay on the stack, with some
  compilers half of an AES-256 key for whoever knows a block it encrypted. CPU registers are not
  cleared.
- **Reads:** a bad tag returns `AUTH_FAIL` with the whole buffer zeroed and never falls back, so a
  forged version cannot reveal an older one. A newest version whose CRC is damaged still falls
  back (`OLDER_VERSION`), so rollback by one version needs no forgery.
- **Mount** checks the tag of every header and of each record once. A record that
  fails counts as damaged: it has no effect on any call and displaces no genuine record. A
  header that fails is not used, but can make Mount fail (below). File content is checked only
  when read. Mount takes longer with a key, by one CMAC for each record.
- **Sizes** reported are plaintext sizes; each file uses 16 more bytes of flash.
- **Protected:** file contents (confidential and authenticated) and their binding to the name;
  names, sizes, deletions and volume parameters against forgery.
- **Not protected:**
  - Names, sizes and write frequency are visible.
  - Erasing or altering genuine records: a file can go missing, read its older version with
    `OK`, or come back after a remove (if both its deletion records are voided), with no sign of it.
    Altered headers can make Mount fail with `KEY` or `MISMATCH`, or `SSFFSFormat()` with
    `MISMATCH`.
  - Replay of genuine older records at the place they were written (no rollback protection).
    A record and its data are tied by a CRC-32 only: older genuine content of the same name,
    length and CRC-32 can also be put under a newer record, and reads `OK`. A
    header copied from another volume under the same key, at the same sector, counts as a
    reformat if its generation is newer, or equal in sector 0: the files here are then gone.
  - A Mount without the key: it checks no tags (see the example).
  - Equal versions (SIV is deterministic: the same content under the same name
    stores the same bytes).
  - Superseded ciphertext stays until erased (no secure delete).
- **Timing:** no branch depends on the key or file content, and the time of a write shows whether
  the content is what is stored (`UNCHANGED`), but not where it differs.
  [`ssfaes`](../_crypto/ssfaes.md) uses table lookups: on a part with a data or flash cache, the
  time of a call can vary slightly with the key and the content. Only timing seen from outside
  the device is considered; power analysis is not.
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
    if (SSFFSMount(vol, flashCtx, 8u, key, SSF_FS_KEY_SIZE, &outcome)) return true;
    if (outcome != SSF_FS_OUTCOME_NOT_FORMATTED) return false;
    if (AppRandom(salt, sizeof(salt)) == false) return false;
    if (SSFFSFormat(flashCtx, 8u, key, SSF_FS_KEY_SIZE, salt, &outcome) == false) return false;
    return SSFFSMount(vol, flashCtx, 8u, key, SSF_FS_KEY_SIZE, &outcome);
}
```

<a id="porting"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Porting

By default the module runs on [`ssffssim`](ssffssim.md), a RAM NOR simulator. On a target, set
`SSF_FS_ENABLE_STORAGE_SIM` to `0` and define four macros where `ssffs.c` sees them (for
example in `_opt/ssffs_opt.h`):

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_FS_PORT_READ(void *ctx, uint32_t offset, uint8_t *buf, size_t len)` | The data cannot be read: an error that persists after the port's own retries |
| `bool SSF_FS_PORT_PROGRAM(void *ctx, uint32_t offset, const uint8_t *data, size_t len)` | The program failed |
| `bool SSF_FS_PORT_ERASE_START(void *ctx, uint32_t offset)` | The erase could not start |
| `bool SSF_FS_PORT_IS_BUSY(void *ctx)` | Returns `true` while an erase is in flight |

- **`ctx`** is the pointer given to `SSFFSFormat()` and `SSFFSMount()`.
- **`READ` retries:** retry transient errors (bus, ECC) inside the port. ssffs reads a slot again
  once if it fails, does not decode or reads erased, a blank sector again once before
  `SSFFSFormat()` uses it without an erase, a sector's two header copies again once if neither decodes,
  and a file's data again once if it fails or does not match its CRC, at Mount and in
  `SSFFSReadFile()`; otherwise, while the flash answers, it takes `false`
  as a permanent loss of that data: Mount may skip a file or a deletion record, and a later reclaim
  erases what it skipped. A file whose newest version still fails its check at Mount keeps its name
  in the index: before a new name takes that entry it is checked again, and if it reads good it is
  back and the new name gets `TOO_MANY_FILES`.
- <a id="not-answering"></a>**Flash that stops answering:** when a read fails in `SSFFSMount()` or
  `SSFFSReadFile()`, ssffs reads sector headers until one reads. If one does, only that place is
  bad, and it is read again. If none does, the flash is not answering: the call returns `DEVICE`,
  writes nothing and treats nothing as lost. `SSFFSMount()` does the same if every sector header it
  found reads wrong when it reads them again. `SSFFSFormat()` that finds the flash not answering at
  its start has written nothing. If the flash stops later it returns `DEVICE` too, and erases no
  more: the new volume is there, or the old one less the files of the sectors erased by then.
  A port that reports success with wrong bytes, such as
  all `0xFF` from a chip without power, cannot be told from damage.
- **`offset`** is relative to the volume, `0` to `sectorCount x SSF_FS_SECTOR_SIZE - 1`; the
  port adds the base address. Erases are sector-aligned; programs are multiples of
  `SSF_FS_PROGRAM_UNIT` in offset and length.
- **The port decides what waits:** `ERASE_START` may return at once or erase before
  returning; `READ` and `PROGRAM` must wait while the device is still erasing. A port with
  only a blocking erase erases in `ERASE_START` and returns `false` from `IS_BUSY`.
- **What waits where:** ssffs never polls `IS_BUSY` in a loop. One call can poll it a few times, as
  it finishes one erase and starts the next: without faults up to 3 times in a Reclaim, 6 in a
  Remove and 7 in a WriteFile were seen, and a few more with failing erases. A Reclaim that finds an erase still running polls once and returns
  ([Timing](#notes)). With a
  non-blocking `ERASE_START`, a call that reads or programs while an erase runs waits in the port's
  `READ` or `PROGRAM`; pump `SSFFSReclaim()` until `moreWork` is `false` to keep that rare. Kick the
  watchdog in the port's wait.
- **Split programs at page boundaries** on serial NOR whose page program wraps.
- **ECC errors must return `false`, not fault:** a cut can leave a unit with bad ECC that Mount
  must read past.
- **No verify needed:** the file system reads back every program and erase.
- **Shared bus:** if two volumes share a device, or the bus has other users, the port must lock
  it.
- **Geometry:** `SSF_FS_SECTOR_SIZE` must equal the erase size, and `SSF_FS_PROGRAM_UNIT` the
  device's program unit (or a multiple, up to 16).
- **Check the port on the part** before first use: `tools/fsportcheck` (see `fsportcheck.h`)
  runs on three scratch sectors, which it erases, and catches a `READ` or `PROGRAM` that does not
  wait for an erase of its own or another sector, a program that wraps at a page boundary, changes
  bytes outside its range or aborts an erase, a read that rounds its offset, is cut short or writes
  past its buffer, a device program unit larger than the option, an erase that reaches another
  sector, and an `IS_BUSY` that stays set. `SSF_FSPC_BUF_SIZE` (1,024) must be over two device
  pages to see a program split wrongly at the second page. It cannot see an `IS_BUSY` that is always
  `false`, offsets that wrap outside its sectors (check the volume's last three too), stale data
  returned as success, a read answered `true` without the device (a cache, or a layer that knows
  the sector is erased; the modules take a failed read as their only sign that the
  [flash is not answering](#not-answering)), transient errors the port does not retry, or ECC
  handling: those need fault injection on the part. A pass covers the paths it ran, not the port.
- **On SLC NAND:** use [`ssfnand`](ssfnand.md) as the port. Each sector is a virtual sector of
  the layer, so `SSF_FS_SECTOR_SIZE` need not match the NAND block; options for NAND are in its
  [NAND profile](ssfnand.md#ex-profile). Two things differ from NOR:
  - *Decay reaches further.* The layer's ECC corrects weak bits and its task scrubs them, but a
    page that goes past the ECC is lost whole, and one NAND page holds several slots and both
    copies of a header or deletion record. One such page can cost several files (5 of 6 seen),
    give an earlier version with `OK`, or bring a removed file back. The "at most one file" of
    [Bit decay](#notes) holds on NOR only. Pump
    [`SSFNANDTask()`](ssfnand.md#ssfnandtask). A write that meets such a page in free space
    returns `DEVICE`, as for [damaged free space](#notes), but can do so more than once (twice
    seen) before the record goes to another sector.
  - *`DEVICE` on every write* after a power cut can mean the layer asks for a remount: check
    [`SSFNANDIsRemountNeeded()`](ssfnand.md#ssfnandisremountneeded) and mount the layer and its
    volumes again, as in its [Usage](ssfnand.md#usage). Trying the call again, or mounting only
    the volume, does not clear it. No data is lost.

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

bool AppFSPortEraseStart(void *ctx, uint32_t offset)
{
    (void)ctx;
    AppNorWaitIdle();
    return AppNorEraseSectorStart(APP_FS_BASE + offset);
}

bool AppFSPortIsBusy(void *ctx)
{
    (void)ctx;
    return AppNorIsBusy();
}

/* And where ssffs.c sees them, with SSF_FS_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_FS_PORT_READ(ctx, offset, buf, len) AppFSPortRead(ctx, offset, buf, len)
 *   #define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) AppFSPortProgram(ctx, offset, data, len)
 *   #define SSF_FS_PORT_ERASE_START(ctx, offset) AppFSPortEraseStart(ctx, offset)
 *   #define SSF_FS_PORT_IS_BUSY(ctx) AppFSPortIsBusy(ctx)
 */
```

<a id="configuration"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Configuration

Options are in [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h). Changing `SSF_FS_SECTOR_SIZE` or
`SSF_FS_PROGRAM_UNIT` makes existing volumes fail Mount with `MISMATCH`. A volume keeps the
`SSF_FS_MAX_FILE_SIZE` it was formatted with. A build with a smaller value fails Mount with
`MISMATCH`, so it never drops larger files. A build with a larger value mounts it, but
`WriteFile` above the volume's size returns `TOO_LARGE` until the volume is formatted again,
so the formatting build can still read every file.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FS_SECTOR_SIZE` | `4096` | Erase sector size: 512 to 65536, a multiple of the program unit. A file may have at most 32 extents, so `(SSF_FS_MAX_FILE_SIZE + 16) / (SSF_FS_SECTOR_SIZE - H - R)` must be under 31 (`H`, `R`: [Sizing a volume](#ex-sizing)): with 512 the default file size does not build, and the largest is 9469, or 7423 at program unit 16. |
| `SSF_FS_PROGRAM_UNIT` | `1` | Smallest program unit: 1, 2, 4, 8 or 16 bytes |
| `SSF_FS_MAX_SECTORS` | `32` | Most sectors in a volume, 2 to 65535; 16 bytes each in `SSFFSVol_t` and on `SSFFSStat()`'s stack, 1 on `SSFFSFormat()`'s; above 32 also 16 each in the stack wipe of an encrypted volume |
| `SSF_FS_MAX_FILES` | `32` | Most files in a volume, 1 to 32767; sizes the RAM index in `SSFFSVol_t`, and adds 24 bytes each to Mount's stack (1.0 KB for its largest frame at 32, 6.2 KB at 256). Leave spare entries if files are removed ([wear of removes](#notes)) |
| `SSF_FS_MAX_FILE_SIZE` | `12288` | Largest file in bytes; also sizes each index entry. Stored by Format (see above). |
| `SSF_FS_MIN_EXTENT` | `256` | Smallest file piece started in a partly used sector; 1 to `SSF_FS_SECTOR_SIZE` - 1 |
| `SSF_FS_WORK_BUF_SIZE` | `64` | Stack work buffer, a multiple of the program unit; larger is faster |
| `SSF_FS_ENABLE_ENCRYPTION` | `0` | `1` compiles in [encryption](#encryption) (`1` in the unit-test build) |
| `SSF_FS_STACK_WIPE_SIZE` | `2560`, plus 4 for each byte of `SSF_FS_WORK_BUF_SIZE` over 64, 24 for each file of `SSF_FS_MAX_FILES` over 32, 16 for each sector of `SSF_FS_MAX_SECTORS` over 32 and 16 for each extent a file can have over 5 | Dead stack zeroed at the end of calls that use a key, 0 to 4194304 and a multiple of 8; `0` turns it off (see [Resources](#resources)) |
| `SSF_FS_ENABLE_STORAGE_SIM` | `1` | `1` uses [`ssffssim`](ssffssim.md) as the port; `0` the [`SSF_FS_PORT_*` macros](#porting) |
| `SSF_FS_SIM_MAX_UNREADABLE` | `8` | `ssffssim` only: units it can mark unreadable at once, 1 to 255 |
| `SSF_FS_EXHAUSTIVE_UNIT_TEST` | `0` | Unit test only: `1` runs the decay test on every bit (slow) |
| `SSF_FS_ENDURANCE_TEST` | `0` | Unit test only: `1` runs the endurance test and prints a wear report (slow) |

<a id="resources"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 22.2–24.6 KB | — | 1.1–2.9 KB | — |

- Low end: no encryption, 4 sectors, 8 files. High end: encryption, 32 sectors, 32 files.
  Encryption adds about 2.4 KB here plus its dependencies.
- Peak stack is for up to 32 files: each file above that adds 24 bytes, in Mount (see
  `SSF_FS_MAX_FILES`). It excludes the port's program call; with `ssffssim` as the port it is
  1.8–2.9 KB.
  `tools/fsresources/run.sh` fails on a peak above this range, a heap call, static RAM, a
  variable shared with another module, recursion or a VLA.
- **Stack wipe** (`SSF_FS_STACK_WIPE_SIZE`, encrypted volumes only): the default covers gcc and
  clang `-O0` to `-Os` on Cortex-M0+, M3, M4F and M33 and x86-64, and XC32 v4.45 `-O0` to `-O2`;
  1792 did not. It grows with the options that put key use deeper: the work buffer, the files of
  the index, the sectors and the extents of a file; `tools/deadstack/run.sh` scans a Mount and the
  calls after a cut write, also at 128 files and 31 extents, and at 2,048 sectors. It does not raise the module's peak, which Mount
  sets, but every call that uses a key then needs at least about 2.7 KB, more with a larger work
  buffer (6.5 KB at 1,024) or more sectors (35 KB at 2,048). It is dead stack that must be there: see that the stack has
  room for it. Cost: about 4,000 instructions a call on Cortex-M4 and 100 bytes of flash. For
  another compiler, core or set of options, run `tools/deadstack/run.sh` with it (`DEFS`).
- `SSFFSVol_t` is caller-owned: about 52 + 96 x `SSF_FS_MAX_FILES` + 16 x `SSF_FS_MAX_SECTORS`
  bytes with default sizes, plus 120 with encryption and a mutex with thread support (880 B to
  3.7 KB).

<a id="layout"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) Flash Layout

Format version 1. Numbers are little endian. *PU* is `SSF_FS_PROGRAM_UNIT`; "padded" means with
zeros to a multiple of it. Each sector holds, from its start:

| Part | Bytes | Content |
|------|-------|---------|
| Header, twice | 72, padded, each | The same bytes in both copies; one good copy is enough |
| Retirement marks | 2 x PU | Erased until reclaim retires the sector, then programmed to 0 |
| Slots, growing up | (59, padded) + PU, each | A slot, then its status unit: erased, or programmed to 0 when the record is void (two cleared bits are enough) |
| Free | | Erased |
| Data, growing down | padded, each | The extents, the first at the end of the sector. An encrypted file is its 16-byte tag, then the ciphertext. |

| Header byte | Size | Field |
|-------------|------|-------|
| 0 | 4 | Magic: `53 46 53 53` |
| 4 | 1 | Format version, 1 |
| 5 | 1 | Flags: bit 0 set on an encrypted volume |
| 6 | 1 | `SSF_FS_PROGRAM_UNIT` |
| 7 | 1 | `SSF_FS_NAME_MAX_LEN` |
| 8 | 4 | `SSF_FS_SECTOR_SIZE` |
| 12 | 2 | Sectors in the volume |
| 14 | 2 | Index of this sector |
| 16 | 4 | Generation: one more at each Format |
| 20 | 4 | Erase count of this sector |
| 24 | 8 | Key check value; 0 without a key |
| 32 | 4 | `SSF_FS_MAX_FILE_SIZE` at Format |
| 36 | 16 | Salt; 0 without a key |
| 52 | 16 | AES-256-CMAC of bytes 0 to 51; 0 without a key |
| 68 | 4 | CRC-32 of bytes 0 to 67 |

| Slot byte | Size | Field |
|-----------|------|-------|
| 0 | 1 | Magic: `5A` |
| 1 | 1 | Flags: bit 0 a deletion record, bits 1 and 2 count the times reclaim moved the record, modulo 4 |
| 2 | 1 | Extent index |
| 3 | 1 | Extents of the version |
| 4 | 8 | Sequence number; the highest one of a name wins |
| 12 | 2 | Offset of the data in the sector; 0 means 65536 (an empty file at the end of a 64 KB sector) |
| 14 | 2 | Length of the data, without padding |
| 16 | 4 | CRC-32 of this extent |
| 20 | 4 | CRC-32 of the whole file as stored |
| 24 | 15 | Name, zero filled |
| 39 | 16 | AES-256-CMAC of bytes 0 to 38, the sector index (2 bytes) and the slot index (2 bytes); 0 without a key |
| 55 | 4 | CRC-32 of bytes 0 to 54 |

A deletion record has one extent of length 0 and both CRCs 0. It is written twice, in two slots.

On an encrypted volume HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)), with the
volume key as input key and the salt as salt, gives with each info string (ASCII, no terminator):

| Info | Size | Use |
|------|------|-----|
| `ssffs v1 siv` | 64 | AES-256-SIV key of the files; the name, without zeros, is the associated data |
| `ssffs v1 rec` | 32 | AES-256-CMAC key of headers and slots |
| `ssffs v1 kcv` | 8 | Key check value |

<a id="api-summary"></a>

## [↑](#ssffs--power-fail-safe-flash-file-system) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFFSFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt, outcomeOutOpt)`](#ssffsformat) | Create an empty volume |
| [`bool SSFFSMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, outcomeOutOpt)`](#ssffsmount) | Mount a volume |
| [`void SSFFSUnmount(vol)`](#ssffsunmount) | Unmount a volume |
| [`void SSFFSStat(vol, statOut)`](#ssffsstat) | Space, file count and wear figures |
| [`bool SSFFSReadFile(vol, nameStr, bufOut, bufSize, readLenOut, outcomeOutOpt)`](#ssffsreadfile) | Read a whole file |
| [`bool SSFFSWriteFile(vol, nameStr, data, dataLen, outcomeOutOpt)`](#ssffswritefile) | Create or atomically replace a file |
| [`bool SSFFSSize(vol, nameStr, fileLenOut, outcomeOutOpt)`](#ssffssize) | Size of a file |
| [`bool SSFFSRemove(vol, nameStr, outcomeOutOpt)`](#ssffsremove) | Delete a file |
| [`bool SSFFSListNext(vol, nameStrInOut, nameStrSize, fileLenOutOpt, outcomeOutOpt)`](#ssffslistnext) | Next file name in sorted order |
| [`bool SSFFSReclaim(vol, moreWorkOutOpt, outcomeOutOpt)`](#ssffsreclaim) | One reclaim step |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_FS_NAME_MAX_LEN` | Constant | `15`, most characters in a file name |
| `SSF_FS_KEY_SIZE` | Constant | `32`, the volume key size |
| `SSF_FS_TAG_SIZE` | Constant | `16`, flash bytes added to each file on encrypted volumes |
| `SSF_FS_SALT_SIZE` | Constant | `16`, the salt given to `SSFFSFormat()` with a key |
| `SSF_FS_MIN_SECTORS` | Constant | `2`, the smallest volume |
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

Creates an empty volume; mounts nothing. A cut leaves either the old volume or the new empty
one, with one exception: when no sector is blank or free of files (after cuts or device
failures during reclaim), or the erase of such a sector fails, Format erases a sector with files before any new header exists, and
a cut in that erase leaves the old volume without that sector's files (a removed file may
return, and a file with an older version elsewhere reads that version). To avoid the first case, pump `SSFFSReclaim()` until `moreWork` is `false` before formatting, so
a file-free sector takes the first new header. For a guarantee, also keep a non-volatile flag
outside the volume, set during Format, and format again at boot while it is set
([example](#ex-reformat)). Blank sectors get a header without an erase; other sectors are
erased only until two are empty (file-free sectors first), so Format erases at most two, and
each sector with a header an earlier Format was cut in or one that does not read. A sector that
fails is passed over, so one that no longer erases does not stop Format while two others work. The
rest keep their old headers and erase counts: Mount reports them in `needsEraseSectors` and
`SSFFSReclaim()` erases them. A blank device reports erase counts `0`.

Known limit: over a volume of another format version Format returns `OK`, but the sectors it leaves
keep their old headers, so Mount still returns `MISMATCH`. Erase the volume's sectors first. Only
version 1 exists today.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctxOpt` | in | `void *` | Port context. With `ssffssim`, an `SSFFSSim_t *` matching the build's geometry with at least `sectorCount` sectors. |
| `sectorCount` | in | `uint16_t` | `SSF_FS_MIN_SECTORS` to `SSF_FS_MAX_SECTORS` |
| `keyOpt` | in | `const uint8_t *` | `NULL` for no encryption, else the `SSF_FS_KEY_SIZE`-byte key: uniformly random (RFC 5116 §2.1), never a password or serial number, which can be guessed offline from the volume |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE` |
| `saltOpt` | in | `const uint8_t *` | `NULL` with no key, else `SSF_FS_SALT_SIZE` random bytes, fresh at each Format |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`); `false` with `DEVICE` (format again; with fewer than two sectors that
work every call fails; if no sector header could be read, nothing was written) or `MISMATCH`.

<a id="ssffsmount"></a>

### [↑](#functions) [`bool SSFFSMount()`](#functions)

```c
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOutOpt);
```

Reads the volume and builds the RAM index; writes nothing. On failure `*vol` is zeroed and may
be mounted again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | out | `SSFFSVol_t *` | Volume: zeroed before its first Mount (a `static` one is), and not mounted. Non-`NULL`. |
| `ctxOpt` | in | `void *` | Port context, as for `SSFFSFormat()` |
| `sectorCount` | in | `uint16_t` | The count given to `SSFFSFormat()` |
| `keyOpt` | in | `const uint8_t *` | `NULL` for no encryption, else the format key |
| `keyLen` | in | `size_t` | `0` with no key, else `SSF_FS_KEY_SIZE` |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`); `false` with `NOT_FORMATTED`, `MISMATCH`, `KEY`,
`TOO_MANY_FILES` or `DEVICE` (the [flash is not answering](#not-answering): mount again; never
format on it).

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

Fills `*statOut`:

| Field | Description |
|-------|-------------|
| `totalBytes` | Capacity: all sectors but the reserve, less headers |
| `freeBytes` | Writable now without reclaim. 0 can also mean that not even an empty new file fits without one |
| `reclaimableBytes` | Space reclaim can recover |
| `maxWriteBytes` | Largest file a write can store now, after the reclaim it would run: a write of at most this succeeds, except a new name when every index entry is in use, whose reclaim to free an entry comes first and can leave less. Exact while no deletion record awaits release, else a lower bound (a write may release one first), and then, rarely, a write of just this size gives `FULL`: do not plan on the last byte. `0` can also mean not even an empty file fits. |
| `fileCount`, `maxFiles` | Files on the volume, and `SSF_FS_MAX_FILES` |
| `minEraseCount`, `maxEraseCount` | Lowest and highest sector erase counts |
| `needsEraseSectors` | Sectors waiting for erase, blank ones with no header included |
| `excludedSectors` | Sectors whose erase failed, in which programs failed both before and after an erase, whose blank check after an erase read bad twice, or that hold a live record reclaim could not read on two reads; unused until the next Mount, and on a small volume writes can fail until then (see `DEVICE`). One bad read excludes none; growth means the device is wearing out. While a sector's erase keeps failing, names removed from it keep their index entries (see `TOO_MANY_FILES`) |
| `encrypted` | `true` on an encrypted volume |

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

Reads the whole file, checking every CRC (and the tag when encrypted). If the newest version is
bad, returns the previous one.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `bufOut` | out | `uint8_t *` | File content; all `bufSize` bytes are zeroed on `CORRUPT`, `AUTH_FAIL` and `DEVICE`, and possibly on `BUF_TOO_SMALL`. On `OLDER_VERSION`, the bytes past `*readLenOut` that the bad newer version filled are zeroed. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `readLenOut` | out | `size_t *` | File size, also on `BUF_TOO_SMALL`. Not written on any other `false` outcome. Non-`NULL`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK` or `OLDER_VERSION`); `false` with `NOT_FOUND`, `BUF_TOO_SMALL`,
`CORRUPT`, `AUTH_FAIL` or `DEVICE` (the [flash is not answering](#not-answering): read again).

<a id="ssffswritefile"></a>

### [↑](#functions) [`bool SSFFSWriteFile()`](#functions)

```c
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt);
```

Creates or atomically replaces the file, reclaiming first if needed. Identical data writes
nothing, unless the file is in fallback. On `false` the file keeps its previous content. A bad read
during the call loses nothing, but it can make identical data be written again (`OK`), or give
`DEVICE`, or `FULL` for a size that fits.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `data` | in | `const uint8_t *` | Content. Non-`NULL`, even when `dataLen` is `0`. |
| `dataLen` | in | `size_t` | `0` to `SSF_FS_MAX_FILE_SIZE`. Above the size the volume was formatted for: `TOO_LARGE`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK` or `UNCHANGED`); `false` with `FULL`, `TOO_MANY_FILES`, `TOO_LARGE` or
`DEVICE`.

<a id="ssffssize"></a>

### [↑](#functions) [`bool SSFFSSize()`](#functions)

```c
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
               SSFFSOutcome_t *outcomeOutOpt);
```

Gets the file size from the RAM index, without reading flash. Damage that no `ReadFile` or
Mount has found yet is not seen: `Size` gives `OK` with the newest version's size.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `fileLenOut` | out | `size_t *` | Size of the version a read returns. Non-`NULL`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK` or `OLDER_VERSION`); `false` with `NOT_FOUND`.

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

Deletes the file by writing a deletion record; reclaim recovers the space later. A full volume
does not stop a delete: reclaim makes room first, waiting for an erase in flight if it must; if
it cannot, the file's records are marked void in place, which uses no space and keeps the
reserve sector empty.

**Limit:** a record marked void has no new deletion record (one the name already has stays). If a
later erase of its sector is cut, or fails in part, so that the void mark and at least one of the
sector's two retirement units read erased again while the record stays whole, the file reads again
after the next Mount, with the content it had when removed or an older one; if the index has no
entry left for it, that Mount fails with `TOO_MANY_FILES` for good. So does a file whose void mark
decays until it does not read: a mark that does not read voids nothing, or decay could lose a good
file. It takes two faults: no room for the deletion records with no erase in flight is expected only
after a cut or a device failure (it was not seen without one in test), and the same goes for a copy
that a cut or failed reclaim left, which is marked void too.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `nameStr` | in | `const char *` | Valid file name |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, or `NOT_FOUND` with no deletion record written); `false` with `FULL` or
`DEVICE`, and the file is still there, or a damaged version of it that may read whole later.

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

<a id="ssffsreclaim"></a>

### [↑](#functions) [`bool SSFFSReclaim()`](#functions)

```c
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOutOpt, SSFFSOutcome_t *outcomeOutOpt);
```

Runs one reclaim step: finishes erases the device has completed, then starts at most one
more erase and returns without waiting for it, or writes a deletion record's missing copy. One
exception: when no other sector holds a header (in practice on 2 sectors, after a fault), it first
gives one to another sector, which can take a second erase that the call waits for. While an erase
is still running it only polls `IS_BUSY` and returns `true` with `moreWork` `true`. Call it until
`moreWork` is `false`. There can be work right after a Mount, on a volume that had none before it.
The first call after a Mount that found cut records also voids them, one program unit each,
whatever it returns.
After a read that failed or returned wrong bytes, a call can find nothing to do (`UNCHANGED`)
while `moreWork` is `true`: the next call reads again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `vol` | in | `SSFFSVol_t *` | Mounted volume |
| `moreWorkOutOpt` | out | `bool *` | `true` if another call would do useful work; `false` when the call returns `false`. May be `NULL`. |
| `outcomeOutOpt` | out | `SSFFSOutcome_t *` | Outcome. May be `NULL`. |

**Returns:** `true` (`OK`, or `UNCHANGED` with nothing reclaimed); `false` with `DEVICE`.
