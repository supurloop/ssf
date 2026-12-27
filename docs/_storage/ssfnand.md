# ssfnand — NAND-to-NOR Flash Layer

[SSF](../../README.md) | [Storage](../../_storage/README.md)

Runs [`ssffs`](ssffs.md) and [`ssffsr`](ssffsr.md) on raw SLC NAND, unchanged. The layer gives
each upper volume the NOR-like device both modules expect (read, program once between erases,
erase a sector). Underneath it writes whole pages in order, checks ECC, retires bad blocks,
scrubs and spreads wear. A power cut at any point leaves each upper program done or not done;
no heap.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Sizing](#sizing) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssfnand_opt.h`](../../_opt/ssfnand_opt.h)
- [`ssfcrc16`](../_edc/ssfcrc16.md), [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssfnandsim`](ssfnandsim.md) when `SSF_NAND_ENABLE_STORAGE_SIM` is `1` (the default)

<a id="notes"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Notes

- **SLC NAND only**, raw parallel or SPI, with ECC in the device or its controller: the
  [port](#porting) reports each page read as `OK`, `CORRECTED` or `UNCORRECTABLE`. MLC, TLC and
  QLC are not supported, nor are their pseudo-SLC modes. Managed NAND (eMMC, SD) has its own
  translation layer and does not need this one.
- **Instance:** one [`SSFNAND_t`](#definitions) per device (or per range of blocks given to the
  layer). Its blocks hold one or more **partitions**, one per upper volume. Partition `i`'s
  handle, [`SSFNANDGetPart()`](#ssfnandgetpart), is the `ctx` its volume passes to the four port
  functions.
- **Virtual sectors:** each upper sector maps to one NAND block. The block holds an image of
  the sector as of its last compaction, a commit page, then a log: each upper program is one
  log record of whole pages. When the log is full, or the sector needs a scrub, the sector is
  compacted into a fresh block. An upper erase commits a fresh, empty block; as the first commit
  after a mount, a block with the image of an erased sector (see power cuts). The old block is
  erased later, by [`SSFNANDTask()`](#ssfnandtask) or when a block is next needed.
- **Never a partial page:** every page is programmed once between erases, whole, in ascending
  order within its block, and read back. The spare area is never written. A page whose program
  or read-back fails retires its block: the sector is compacted elsewhere, with the program
  included.
- **Power cuts:** an upper program is done once its last page lands, or once the commit of the
  compaction that holds it lands; until then the old data stands. Mount only reads, so a reboot
  loop wears nothing. The first program to each sector after a mount compacts it.
- **The last page before a cut** may be marginal: it reads at Mount and fails later. The upper
  volumes count on what they read, so before the first program or erase after a mount, on any
  partition, the layer rewrites the sector that holds the newest page (every page carries a
  sequence number), and any sector whose last page does not read or whose compaction was cut,
  before its commit or at it. A sector that ends in a cut program goes first, the one with the
  newest page last: a page that did not read at this mount may read at the next and be the
  newest then, and its sector is still due if a second cut came between. If that cut came after
  another sector was rewritten, the newest page is that sector's at the next mount. The commit
  of the rewrite carries the highest page its mount placed, so the next mount still finds the
  sector that was due, while it is on the same page, and rewrites it too. One rewrite per boot
  that writes is usual; after 2^32 - 1 page programs, one for each sector.
- **Mount decides once** what a sector's last page is, from one read of it: a page a cut left
  may read differently each time. A last page with no header, or of a record that was not
  finished, is a cut program's: it is left out and its sector is rewritten as above. One whose
  header reads and whose data does not is read once more, for the sequence number in its
  header only: it is a cut program's too, unless another sector holds a newer page (known
  limits). A newer page does not count if it is of the last mount that wrote, and that mount
  found this page the newest and did not get to rewrite its sector: it acknowledged nothing.
- **If that page failed first**, programs and erases return `false`, reads go on, and
  [`SSFNANDIsRemountNeeded()`](#ssfnandisremountneeded) returns `true`: unmount the volumes and
  the layer and mount them again ([Usage](#usage)). One failed read of the page during the
  rewrite (both tries) decides, though the page may read again after it. The cut program is
  then gone, or whole if the page reads at the new mount, and the data from before it stands.
  The upper volumes report it only as `DEVICE` on every write. A last page that did not read at
  the mount asks for no new mount: it is lost as any page that decays is (unreadable data).
  Only a program or an erase looks at the page again. Between the mount and the first of them
  a read of the cut change can return `false` while `SSFNANDIsRemountNeeded()` is still
  `false`: an upper read then reports `DEVICE`, or data from before the cut, and nothing that
  was acknowledged is affected. The next write attempt sets the flag.
- **Until that rewrite**, if a sector's last page is its commit, the block before it is kept:
  should the commit fail, the next mount goes back to it. For the sector with the newest page
  every older block of the sector is kept, as the commit between may be one an earlier cut
  left. A kept block is used earlier only if no other block is left or the others have over
  1000 erases more; then the one needed least goes first: the block of a sector that does not
  hold the newest page, then the older blocks of the one that does, and last the block right
  before the newest commit. [`SSFNANDTask()`](#ssfnandtask) may then erase fewer blocks ahead.
- **A cut commit that does not read at Mount** may read at a later one. Its block is therefore
  erased only if no other is left, until that rewrite commits, so a second cut cannot leave the
  commit over lost data. The block of a compaction cut before its commit is kept the same way:
  it shows that its sector was being rewritten, perhaps for a cut page that reads erased now.
  The commit of an upper erase whose header still reads is kept the same
  way, so the sector does not read erased after later writes were acknowledged. One that lost
  its header too names no sector: before the first program or erase after a mount, every block
  whose first page is used and has no header is erased. If a cut tears that erase and the
  commit reads afterwards, the sector reads erased, or its reads fail until it is erased (three
  faults). If the erase fails, the block is retired with the page in it. A commit that reads
  there at a later mount is one no mount saw (next note) and is left out, within that note's
  limits: after more than 4 mounts that wrote, the sector can read erased.
- **A cut page that reads erased at Mount** may read good at a later one, after writes to other
  sectors were acknowledged. Each commit therefore carries two numbers for its mount, and for
  the 3 mounts that wrote before it: the page sequence the mount began from (the highest of
  any page it read) and the highest it placed (the commits it read, the log pages below each
  sector's last, and a last page that reads). The pages of a write that was cut before its
  commit are not placed, nor is a last page left out as a cut program's: a session whose first
  write is cut too does not hide that it never saw the page. A sector's last log page, or its
  commit, that lies above what a mount placed, where that mount began after the one that wrote
  the commit, was not seen by that mount. Mount leaves such a log page out, whether all of it
  reads by then or only its header, and the sector is rewritten before the next program or
  erase, so the cut program stays undone. It leaves such a commit out as well: the sector
  reads from the block before it, so a cut erase stays undone, and the commit's block is
  erased before the next program or erase. If that erase fails, the sector is rewritten, so
  that the commit left in the retired block stays below the sector's own.
- **The first commit after a mount** is never alone in its block. The mount that does not see a
  cut page tells it from later ones only if it began above the mount that wrote the page, so it
  must find a page of that mount. An upper erase that is the first commit after a mount therefore
  writes the image of an erased sector (`I` pages, [Sizing](#sizing)) before its commit, and so
  does the first program of a sector never written. A cut then leaves a block whose first page
  reads, which is handled as a compaction cut at its commit. That block has `I` fewer log pages,
  and the next erase of its sector is not free.
- **Not covered:** a page that reads erased through more than 4 mounts that wrote, once no
  commit of the first 4 is left; and a page cut after the page sequence has run out. Nor is a
  cut page that is not yet settled when further cuts come. One case: the page reads at a
  mount, that session's first write is cut after it has rewritten another sector (one a cut
  also left to rewrite) and before the page's own, and the page reads erased at the next
  mount: the mount in between saw it, so it counts as seen. The other: three or more cuts in a
  row with no write acknowledged between them, where the page of an earlier cut reads
  differently at each mount. In both, a cut program may then show after later writes, or its
  bytes may read `false` until the sector is erased.
- **Bad blocks:** factory-marked blocks are never erased or programmed. A mark with at most 3
  bits clear on a block holding the layer's data is taken as flipped bits, and the block is used;
  on any other block it costs the block until the bits read set again. A mark that comes with
  a page 0 that does not correct, in both reads, is not relied on: if page 1 has one of the
  layer's headers the block is the layer's, as the layer writes to no marked block. Two bad
  reads of page 0 then cost what an unreadable page 0 costs (unreadable data, known limits),
  not the sector. A block with nothing after page 0, which holds the commit of an erased
  sector, is left out of that mount (known limits). A block whose erase,
  program or read-back fails is retired. Every commit page carries the retired-block map, so
  it persists across reboots with no extra writes. If a page fails and the sector cannot be
  moved then (no block left, or a port outage), its block is retired when the sector next
  moves; a reboot before that forgets the failure, until the block fails again. After an outage
  the sector is moved before the next program or erase of any sector. With no block left the
  others go on: should a reboot follow, a failed page whose header reads counts as one that
  decayed (known limits), so its bytes, never acknowledged, return `false`, and the sector's next
  rewrite gives up the image page they lie in, with the data on it.
- **Port outages:** if `SSF_NAND_PORT_READ()` returns `false` while a new block is being written,
  the erase or program returns `false` and can be retried; the new block is not retired. If the
  read-back of a log page fails so, the sector moves to a new block and none is retired. If that
  read was the read-back of a compaction's or an erase's commit, the commit may have landed: its
  block is erased only
  if no other is left, until a newer commit of the sector is verified, so a cut erase cannot
  leave it over lost data. An outage that makes `SSF_NAND_PORT_ERASE()` return `false` still retires
  blocks.
- **ECC and scrubbing:** a page read that corrects `scrubBits` or more bits (any count if the
  port does not report one) marks its sector for a rewrite. The task does the rewrite, or the
  sector's next program does. With nothing else to do the task patrols, reading one used page
  per call. A read never writes. The task rewrites a sector once in each round of its patrol:
  after a rewrite the sector waits until the patrol begins on it again, so a page that decays
  waits one round at most. On a part where most reads correct bits, with `scrubBits` at `1` or
  a port that reports no count, the pages of each rewrite are marked again at once. The task
  then still returns `false` for its plain reads, but rewrites every sector once a round: set
  `scrubBits` above the count the part corrects when sound, and report the count, or set `0`.
- **Unreadable data:** a page read the port reports as `UNCORRECTABLE` is made again once, in
  every call and in Mount, so one read that does not correct loses nothing. Only a page that
  fails both reads counts as unreadable, and it is read again the next time it is needed.
  A read returns `false` for bytes that cannot be read, never wrong data.
  A program with a byte in an image page that does not read returns `false` and writes nothing,
  so the upper module writes elsewhere: the layer keeps no data it would later give up.
  If a compaction meets such bytes, the new block marks their image pages unreadable and
  writes to the sector's other pages continue. A record logged over part of a page that read
  then, and stopped reading before the sector's next compaction, becomes unreadable with the
  rest of that page at the compaction. Erase the sector to clear it.
- **A port that stops answering:** once a port read has returned `false`, every upper read
  returns `false`, also of erased sectors that need no page, until a page read answers again.
  So an upper Mount sees a device that does not answer, and returns its `DEVICE` outcome,
  not a damaged volume.
- **A lost log page:** if a mount finds a log page of a sector, not its last, with neither copy
  of its header readable, the layer cannot tell which bytes that page held. Bytes of the sector
  that hold data still read; every byte that reads erased (`0xFF`) and that no other log page
  covers returns `false`, as the lost page may have held it. Programs to the sector return
  `false` and the layer does not rewrite it, since a rewrite would have to give up each page
  with such a byte and the readable data on it. Erase the sector to clear it.
- **Wear leveling:** dynamic. Every compaction and upper erase takes the least-erased free block of
  the whole device that is not kept (see power cuts). A block's count is stored with its commit,
  so a block erased ahead and not yet used, or cut before its commit, has none at the next mount:
  it takes the lowest count read, is erased again before use, and the task's erase ahead of it
  is lost. How even the wear stays depends on the blocks, the reboots and `SSF_NAND_PRE_ERASED`.
  With the task pumped, a reboot every 20 to 1,000 programs and enough blocks, the most worn
  block stays within about 1.2 times the mean. The worst measured is a device of 16 blocks with a
  reboot every 20 programs: 1.36 times the mean at `SSF_NAND_PRE_ERASED` `2`, 1.49 at `3`.
- **Erases:** [`SSFNANDEraseStart()`](#ssfnanderasestart) is done when it returns, and
  [`SSFNANDIsBusy()`](#ssfnandisbusy) is always `false`. Pump the task in idle time so
  compactions and upper erases find blocks erased ahead (`SSF_NAND_PRE_ERASED`). Without the
  task they erase inline.
- **Known limits:** a commit page that decays past ECC loses its sector's data: after a mount,
  reads and programs of the whole sector return `false` until it is erased. If nothing was
  logged after that commit, it cannot be told from one a power cut tore, and the sector reads
  as before its last compaction or erase, or as erased if that block is gone. Scrubbing and the
  patrol are the guard, so pump the task. A sector's last log page that decays past ECC
  reads `false` after a mount, as any log page does, if its header still reads and another
  sector holds a newer page; writes go on, and a rewrite of the sector gives up the image page
  the record lies in (unreadable data). If its header is gone too, or it is the newest page of
  the whole device, it cannot be told from a cut program: the mount drops it and its bytes
  read as before that program. A sector takes 2^32 - 2 compactions and erases; then, or
  on flash crafted to look so, its writes and erases return `false` until a new Format. Such
  a sector is not rewritten after a mount either: if a cut left its last page marginal, what it
  reads can change after writes to other sectors were acknowledged. Two reads of a block's
  page 0 that do not correct and show a bad mark byte, in one mount, leave the block out of
  that mount if it has no header in page 1: the sector whose erase it commits reads as before
  that erase, or as erased if that block is gone, and stays so if a write is acknowledged
  before the next mount (the commit is then one no mount saw).
- **Crafted flash:** the layer has no key; its CRCs find damage, not forgery. Someone who can
  write the device can change what a sector reads, and with one commit page that marks every
  block retired can make every write and erase return `false` until a new Format. Data that
  must resist this is kept in an encrypted `ssffs` or `ssffsr` volume above the layer, which
  detects changed data; it cannot keep writes working.
- **Threads:** with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` each mounted instance has one lock,
  held for each whole call, port calls included. Volumes on different partitions of one
  instance need no other lock. The port must still lock a bus shared with other users.
- **Format and Mount** take the same port context, geometry and partition list. Changing the
  geometry or the partitions needs a new Format, which erases the device. So does a device
  written by an earlier version of the layer: with 20-byte page headers it mounts with every
  sector erased; with the commit pages of a later one, which carried one number for each mount,
  the layer does not tell, and sectors may read wrong data.

<a id="usage"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Usage

Mount the layer, then each upper volume on its partition. Format the layer once, at manufacture
or to wipe the device; each upper module then formats its own volume, here at the first boot.
A failed start leaves nothing mounted, so it can be called again.

<!-- doccheck: include ssfnand.h ssffs.h ssffsr.h -->
```c
/* A 1 Gbit SPI NAND: 1024 blocks of 64 pages of 2048 + 64 bytes, on-die ECC of 4 bits per */
/* 512 bytes. ssffs gets 8 sectors of 4 KB, ssffsr 16 of 64 KB.                           */
static const SSFNANDGeometry_t _appGeo = { 1024, 64, 2048, 64, 4, 0, 3 };
static const SSFNANDPartConfig_t _appParts[2] = { { 8, 4096 }, { 16, 65536 } };

static SSFNAND_t _appNand;
static SSFFSVol_t _appFS;
static SSFFSRVol_t _appFSR;

/* The port's context, passed through to the SSF_NAND_PORT_ macros */
extern void *appNandDev;

static bool _appIsUp;

/* Mounts the layer and both volumes, or none. On false, a volume that reports NOT_FORMATTED */
/* needs AppStorageFormat() (first boot); on anything else try again later, and never format */
/* on DEVICE. A volume not reached reports DEVICE.                                            */
bool AppStorageInit(SSFFSOutcome_t *fsOut, SSFFSROutcome_t *fsrOut)
{
    *fsOut = SSF_FS_OUTCOME_DEVICE;
    *fsrOut = SSF_FSR_OUTCOME_DEVICE;
    if (SSFNANDMount(&_appNand, appNandDev, &_appGeo, _appParts, 2) == false) return false;
    if (SSFFSMount(&_appFS, SSFNANDGetPart(&_appNand, 0), 8, NULL, 0, fsOut))
    {
        _appIsUp = SSFFSRMount(&_appFSR, SSFNANDGetPart(&_appNand, 1), 16, NULL, 0, NULL, fsrOut);
        if (_appIsUp) return true;
        SSFFSUnmount(&_appFS);
    }
    SSFNANDUnmount(&_appNand);
    return false;
}

/* Formats the ssffs volume (isFS) or the ssffsr volume that AppStorageInit() reported as */
/* NOT_FORMATTED; nothing is mounted before or after.                                     */
bool AppStorageFormat(bool isFS)
{
    bool isOK;

    if (SSFNANDMount(&_appNand, appNandDev, &_appGeo, _appParts, 2) == false) return false;
    if (isFS) isOK = SSFFSFormat(SSFNANDGetPart(&_appNand, 0), 8, NULL, 0, NULL, NULL);
    else isOK = SSFFSRFormat(SSFNANDGetPart(&_appNand, 1), 16, NULL, 0, NULL, NULL);
    SSFNANDUnmount(&_appNand);
    return isOK;
}

/* In the idle loop: erase ahead, scrub, patrol; one step per call */
void AppStorageIdle(void)
{
    (void)SSFNANDTask(&_appNand);
}

/* After an ssffs or ssffsr call returned DEVICE: if the layer asks for it, mounts all three */
/* again. Returns true if the call is worth trying again.                                    */
bool AppStorageRecover(void)
{
    SSFFSOutcome_t fs;
    SSFFSROutcome_t fsr;

    if (_appIsUp)
    {
        if (SSFNANDIsRemountNeeded(&_appNand) == false) return false;
        SSFFSUnmount(&_appFS);
        SSFFSRUnmount(&_appFSR);
        SSFNANDUnmount(&_appNand);
        _appIsUp = false;
    }
    return AppStorageInit(&fs, &fsr);
}
```

Call `AppStorageRecover()` whenever an upper write, remove or append returns `DEVICE`: after a
power cut that left the newest page marginal, every program and erase fails until this remount
([Notes](#notes)), and trying the upper call again does not clear it.

Each upper module calls the layer through its port macros, with its `_ENABLE_STORAGE_SIM`
option set to `0`. The simplest build is one wrapper file per module, compiled in place of the
module's `.c`. It sets the option before any SSF header, includes `ssfnand.h`, defines the
macros, then includes the module. The unit tests build both modules this way
([`ssfnand_ssffs.c`](../../unittest/_storage/ssfnand_ssffs.c)); ssffsr's is the same with
`SSF_FSR_` and `ssffsr.c`.

<!-- doccheck: skip a whole source file: the option must precede ssfport.h -->
```c
/* app_ssffs.c: build this instead of ssffs.c */
#define SSF_FS_ENABLE_STORAGE_SIM (0u)
#include "ssfnand.h"

#define SSF_FS_PORT_READ(ctx, offset, buf, len) SSFNANDRead(ctx, offset, buf, len)
#define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) SSFNANDProgram(ctx, offset, data, len)
#define SSF_FS_PORT_ERASE_START(ctx, offset) SSFNANDEraseStart(ctx, offset)
#define SSF_FS_PORT_IS_BUSY(ctx) SSFNANDIsBusy(ctx)
#include "ssffs.c"
```

<a id="sizing"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Sizing

With page size `S`, `pagesPerBlock` `P` and upper sector size `V`:

- **Payload per page:** `Pp = S - 48` (two 24-byte header copies).
- **Image pages:** `I = ceil(V / Pp)`. `I` must be at most `P - 2` (else a REQUIRE traps), so
  `V` is at most `(P - 2) x Pp`.
- **Log pages per block:** `L = P - 1 - I`; `P - 1` in the empty block an upper erase leaves,
  unless it was the first commit after a mount ([Notes](#notes)). An upper program of `n` bytes
  uses `ceil(n / Pp)` log pages; a full log costs one compaction (a block erase and `I + 1`
  pages).
- **Blocks:** one per upper sector, plus `SSF_NAND_SPARE_BLOCKS` (checked by Format), plus the
  free pool that spreads wear. Do not size a device to the least count that Format accepts: with
  few spare blocks the blocks kept after a cut ([Notes](#notes)) can be the only ones left. The
  layer then uses one, and if the weak commit it stood behind fails later, that sector's data is
  lost. Usable space is about `V / (S x P)` of the blocks used.

| `S` | `P` | `V` | `I` | `L` |
|-----|-----|-----|-----|-----|
| 2048 | 64 | 4 KB | 3 | 60 |
| 2048 | 64 | 64 KB | 33 | 30 |
| 2048 | 64 | 124000 (the largest) | 62 | 1 |
| 512 | 16 | 4 KB | 9 | 6 |

**Wear:** block erases are about (upper programs x pages each) / `L`, plus upper erases, plus
one compaction for each sector first written after a mount and one for the sector that holds the
last page from before it. They spread over every good block
not in use. Example: 300 small programs a day into 4 KB ssffs sectors (`L = 60`) is about 6
erases a day. Spread over a 1024-block device, each block is erased about once every five
months.

<a id="ex-profile"></a>

**NAND profile for ssffs and ssffsr** (their own options, in the application's build):

| Option | On NAND |
|--------|---------|
| `SSF_FS_SECTOR_SIZE`, `SSF_FSR_SECTOR_SIZE` | Any size up to `(P - 2) x Pp`; it need not match the NAND block. Smaller sectors give a longer log per block (fewer compactions); ssffsr's 64 KB default fits 2 KB x 64 pages. |
| `SSF_FS_PROGRAM_UNIT`, `SSF_FSR_PROGRAM_UNIT` | Any; the layer accepts every program unit. |
| `SSF_FS_WORK_BUF_SIZE`, `SSF_FSR_WORK_BUF_SIZE` | Larger means fewer, larger programs, each costing at least one page, so fewer pages and compactions (encrypted writes gain most); costs stack. Up to `Pp` is useful. |
| Volume `sectorCount` | Each sector is one block; give the partition the same count. |

<a id="porting"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Porting

By default the layer runs on [`ssfnandsim`](ssfnandsim.md), a RAM NAND simulator. On a target,
set `SSF_NAND_ENABLE_STORAGE_SIM` to `0` and define three macros where `ssfnand.c` sees them (for
example in `_opt/ssfnand_opt.h`):

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_NAND_PORT_READ(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut, uint8_t *spareOut, SSFNANDEcc_t *eccOut, uint8_t *bitsOut)` | The page could not be read at all (bus, timeout) after the port's own retries. An ECC failure is not `false`: return `true` with `UNCORRECTABLE`; the layer reads the page again once itself. |
| `bool SSF_NAND_PORT_PROGRAM(void *ctx, uint16_t block, uint16_t page, const uint8_t *data, const uint8_t *spare)` | The device reports a failed program |
| `bool SSF_NAND_PORT_ERASE(void *ctx, uint16_t block)` | The device reports a failed erase |

- **`ctx`** is the pointer given to `SSFNANDFormat()` and `SSFNANDMount()`. `block` counts from
  the first block given to the layer; the port adds any base.
- **`READ`:** fills `pageSize` bytes of data and `spareSize` bytes of spare, and sets
  `*eccOut`. Set `*bitsOut` to the most bits corrected in one codeword, or
  `SSF_NAND_ECC_BITS_UNKNOWN` if the device does not say; it may be `NULL`. An erased page must
  read all `0xFF`, data and spare, with `OK`, or with `CORRECTED` if bits of it had flipped and
  the ECC set them right.
- **`PROGRAM`:** one whole-page program of `pageSize` data bytes; `spare` is `NULL`, meaning
  all `0xFF`. Never program a page in parts, and never write the spare separately.
- **`ERASE`:** erases the block and returns when done; kick the watchdog while waiting.
- **No verify needed:** the layer reads back every page it programs.
- **Spare:** `spareSize` counts the spare bytes the port returns (the user bytes on parts whose
  ECC hides the rest). `bbmOffset` is the spare byte of page 0 holding the factory bad-block
  mark, 0 to 255; check the part's datasheet for where it is. The layer looks at page 0 only.
  If the part may mark a bad block in another page (some use page 1 or the last page), the port
  must read that page too when page 0 is read, and return its mark at `bbmOffset` of page 0's
  spare; otherwise the bad block is erased and used.
- **Geometry** ([`SSFNANDGeometry_t`](#definitions)): `codewords` is the number of ECC
  codewords per page, so a header copy sits at the start of the first and of the last
  codeword. Set `scrubBits` below the ECC strength, so a page is rewritten before it fails.

<!-- doccheck: include ssfnand.h -->
```c
/* In the port: an SPI NAND whose page read loads the cache and reports ECC status. */
bool AppSpiNandReadPage(uint32_t row, uint8_t *data, uint16_t dataLen, uint8_t *spare,
                        uint16_t spareLen, uint8_t *eccStatus);
bool AppSpiNandProgramPage(uint32_t row, const uint8_t *data, uint16_t dataLen);
bool AppSpiNandEraseBlock(uint32_t row);

#define APP_NAND_BASE_BLOCK (0u)
#define APP_NAND_PAGES (64u)

bool AppNandPortRead(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut,
                     uint8_t *spareOut, SSFNANDEcc_t *eccOut, uint8_t *bitsOut)
{
    uint32_t row = ((APP_NAND_BASE_BLOCK + block) * APP_NAND_PAGES) + page;
    uint8_t status;

    (void)ctx;
    if (AppSpiNandReadPage(row, dataOut, 2048, spareOut, 64, &status) == false) return false;
    /* This part's status: 0 no errors, 1 corrected, 2 uncorrectable; no bit count */
    if (status == 0) *eccOut = SSF_NAND_ECC_OK;
    else if (status == 1) *eccOut = SSF_NAND_ECC_CORRECTED;
    else *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
    if (bitsOut != NULL)
    { *bitsOut = (status == 0) ? 0 : SSF_NAND_ECC_BITS_UNKNOWN; }
    return true;
}

bool AppNandPortProgram(void *ctx, uint16_t block, uint16_t page, const uint8_t *data,
                        const uint8_t *spare)
{
    (void)ctx;
    (void)spare;  /* Always NULL: the spare stays 0xFF */
    return AppSpiNandProgramPage(((APP_NAND_BASE_BLOCK + block) * APP_NAND_PAGES) + page,
                                 data, 2048);
}

bool AppNandPortErase(void *ctx, uint16_t block)
{
    (void)ctx;
    return AppSpiNandEraseBlock((APP_NAND_BASE_BLOCK + block) * APP_NAND_PAGES);
}

/* And where ssfnand.c sees them, with SSF_NAND_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_NAND_PORT_READ(ctx, block, page, dataOut, spareOut, eccOut, bitsOut) \
 *       AppNandPortRead(ctx, block, page, dataOut, spareOut, eccOut, bitsOut)
 *   #define SSF_NAND_PORT_PROGRAM(ctx, block, page, data, spare) \
 *       AppNandPortProgram(ctx, block, page, data, spare)
 *   #define SSF_NAND_PORT_ERASE(ctx, block) AppNandPortErase(ctx, block)
 */
```

<a id="configuration"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Configuration

Options are in [`_opt/ssfnand_opt.h`](../../_opt/ssfnand_opt.h). The `MAX` options size
`SSFNAND_t`; the geometry and partitions given at run time must fit them.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_NAND_ENABLE_STORAGE_SIM` | `1` | `1` uses [`ssfnandsim`](ssfnandsim.md) as the port; `0` the [`SSF_NAND_PORT_*` macros](#porting) |
| `SSF_NAND_MAX_BLOCKS` | `1024` | Most blocks one instance manages, 2 to 65534; 7 bytes each. A device's `blockCount` is also bound by its page: `blockCount / 8 + pagesPerBlock / 8` (each rounded up) must be at most `pageSize - 80`, or Format and Mount trap: 15680 blocks at 2048-byte pages and 64 pages per block, 3424 at 512 and 32 |
| `SSF_NAND_MAX_PAGES_PER_BLOCK` | `64` | Most pages per block, 3 to 65535; 6 bytes per page per virtual sector (the log index) |
| `SSF_NAND_MAX_PAGE_SIZE` | `2048` | Largest page data size, 512 to 16384; two page buffers |
| `SSF_NAND_MAX_SPARE_SIZE` | `64` | Largest spare size, 1 to 2048; two page buffers |
| `SSF_NAND_MAX_SECTORS` | `32` | Most virtual sectors over all partitions, 1 to 65534 |
| `SSF_NAND_MAX_PARTS` | `2` | Most partitions, 1 to 255 |
| `SSF_NAND_PRE_ERASED` | `2` | Blocks [`SSFNANDTask()`](#ssfnandtask) keeps erased ahead, 0 to 65534; `0`: none, compactions and upper erases erase inline |
| `SSF_NAND_SPARE_BLOCKS` | `4` | Good blocks Format requires beyond one per virtual sector, 0 to 65533 (one sector on the most blocks, 65534); a `blockCount` below the sectors plus this traps ([Sizing](#sizing)) |
| `SSF_NAND_SIM_MAX_ERRORS`, `SSF_NAND_SIM_MAX_CODEWORDS` | | [`ssfnandsim`](ssfnandsim.md#configuration) only |

<a id="resources"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 9.5 KB | — | 560 B | — |

- Peak stack excludes the port's calls, made up to 536 B deep: a port that uses more than 24 B
  adds the rest. With `ssfnandsim` as the port it is 1.0 KB. An upper volume's peak stack adds
  `SSFNANDProgram()`'s. Mount's frame holds `SSF_NAND_MAX_BLOCKS / 8` bytes of it.
- `SSFNAND_t` is caller-owned: about 130 + 2 x (`SSF_NAND_MAX_PAGE_SIZE` +
  `SSF_NAND_MAX_SPARE_SIZE`) + 7 x `SSF_NAND_MAX_BLOCKS` + `SSF_NAND_MAX_SECTORS` x (28 +
  6.125 x `SSF_NAND_MAX_PAGES_PER_BLOCK`) bytes, plus a mutex with thread support: 24.4 KB at
  the defaults, 8.0 KB with 64 blocks and 8 sectors.

<a id="api-summary"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFNANDFormat(nand, portCtx, geo, parts, partCount)`](#ssfnandformat) | Erase the device for the layer |
| [`bool SSFNANDMount(nand, portCtx, geo, parts, partCount)`](#ssfnandmount) | Mount the layer |
| [`void SSFNANDUnmount(nand)`](#ssfnandunmount) | Unmount the layer |
| [`SSFNANDPart_t *SSFNANDGetPart(nand, index)`](#ssfnandgetpart) | A partition's port context |
| [`bool SSFNANDRead(ctx, offset, dataOut, len)`](#ssfnandread) | Upper port read |
| [`bool SSFNANDProgram(ctx, offset, data, len)`](#ssfnandprogram) | Upper port program |
| [`bool SSFNANDEraseStart(ctx, offset)`](#ssfnanderasestart) | Upper port sector erase |
| [`bool SSFNANDIsBusy(ctx)`](#ssfnandisbusy) | Upper port busy check |
| [`bool SSFNANDIsRemountNeeded(nand)`](#ssfnandisremountneeded) | Have writes stopped until a new mount? |
| [`bool SSFNANDTask(nand)`](#ssfnandtask) | One background step |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFNANDEcc_t` | Enum | A page read's ECC result: `SSF_NAND_ECC_OK` (no bit errors), `SSF_NAND_ECC_CORRECTED` (bit errors, all corrected), `SSF_NAND_ECC_UNCORRECTABLE` (the data is not good) |
| `SSF_NAND_ECC_BITS_UNKNOWN` | Define | `0xFF`: a read's corrected-bit count is not known |
| `SSFNANDGeometry_t` | Struct | `blockCount` (2 to `SSF_NAND_MAX_BLOCKS`), `pagesPerBlock` (3 to `SSF_NAND_MAX_PAGES_PER_BLOCK`), `pageSize` (512 to `SSF_NAND_MAX_PAGE_SIZE`, a multiple of `codewords`), `spareSize` (1 to `SSF_NAND_MAX_SPARE_SIZE`), `codewords` (1 to 16), `bbmOffset` (spare byte of the factory bad mark, < `spareSize` and at most 255: the mark lies in the first 256 spare bytes), `scrubBits` (corrected bits that get a page's sector rewritten; `0` never) |
| `SSFNANDPartConfig_t` | Struct | One partition: `sectorCount` (≥ 1) and `sectorSize` (the upper volume's sector size; its image fits a block, [Sizing](#sizing)) |
| `SSFNANDPart_t` | Struct | A partition handle, the upper port's `ctx`; fields private |
| `SSFNAND_t` | Struct | One layer instance; caller-owned, fields private |

<a id="function-reference"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Function Reference

<a id="ssfnandformat"></a>

### [↑](#functions) [`bool SSFNANDFormat()`](#functions)

```c
bool SSFNANDFormat(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                   const SSFNANDPartConfig_t *parts, uint8_t partCount);
```

Erases every block except factory bad ones, after checking that the good blocks hold every
virtual sector plus `SSF_NAND_SPARE_BLOCKS`. All data is lost, retired-block records included,
with two exceptions. A block that does not erase is left out of the count but keeps what it
holds, so Mount can bring that sector's old data back. A Format that a cut interrupts leaves some
blocks unerased: Mount then still returns `true`, and a sector can hold data from before its last
write. So repeat a cut Format, and format each upper volume after this one. `nand` is left
unmounted. Configuration a build cannot hold traps (`SSF_REQUIRE`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | scratch | `SSFNAND_t *` | Instance, not mounted. Non-`NULL`. |
| `portCtx` | in | `void *` | Passed to the port macros |
| `geo` | in | `const SSFNANDGeometry_t *` | Geometry. Non-`NULL`. |
| `parts` | in | `const SSFNANDPartConfig_t *` | `partCount` partitions. Non-`NULL`. |
| `partCount` | in | `uint8_t` | 1 to `SSF_NAND_MAX_PARTS` |

**Returns:** `true` if the erased blocks hold the reserve; `false` if they do not, or a port
read failed.

<a id="ssfnandmount"></a>

### [↑](#functions) [`bool SSFNANDMount()`](#functions)

```c
bool SSFNANDMount(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                  const SSFNANDPartConfig_t *parts, uint8_t partCount);
```

Mounts the layer: reads page 0 of every block (and the commit page of each block with an
image), each sector's commit once more, and the log of each sector's block; a used block with
no readable commit is read up to its first log or blank page, and page 1 of a block whose
page 0 does not correct and shows a bad mark. Writes nothing. A device never formatted mounts
with every sector erased.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | out | `SSFNAND_t *` | Instance, not mounted. Non-`NULL`. |
| `portCtx` | in | `void *` | Passed to the port macros |
| `geo` | in | `const SSFNANDGeometry_t *` | As given to Format. Non-`NULL`. |
| `parts` | in | `const SSFNANDPartConfig_t *` | As given to Format. Non-`NULL`. |
| `partCount` | in | `uint8_t` | As given to Format |

**Returns:** `true` if mounted; `false`, `nand` not mounted, if a port read failed.

<a id="ssfnandunmount"></a>

### [↑](#functions) [`void SSFNANDUnmount()`](#functions)

```c
void SSFNANDUnmount(SSFNAND_t *nand);
```

Unmounts the layer; its partition handles become invalid. Unmount the upper volumes first.
Nothing is pending: every call completes on flash.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | in-out | `SSFNAND_t *` | Mounted instance |

**Returns:** nothing.

<a id="ssfnandgetpart"></a>

### [↑](#functions) [`SSFNANDPart_t *SSFNANDGetPart()`](#functions)

```c
SSFNANDPart_t *SSFNANDGetPart(SSFNAND_t *nand, uint8_t index);
```

Returns a partition's handle: the `ctx` its upper volume's Format and Mount take, and its port
passes to the four port functions.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | in | `SSFNAND_t *` | Mounted instance |
| `index` | in | `uint8_t` | Less than the mount's `partCount` |

**Returns:** the handle, valid until Unmount.

<a id="ssfnandread"></a>

### [↑](#functions) [`bool SSFNANDRead()`](#functions)

```c
bool SSFNANDRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len);
```

Upper port read: each byte comes from the log record that wrote it, else from the sector's
image, else reads `0xFF`. May span sectors.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Byte in the partition |
| `dataOut` | out | `uint8_t *` | `len` bytes. Non-`NULL`. |
| `len` | in | `size_t` | ≥ 1; `offset + len` within the partition |

**Returns:** `true` if read; `false` if a byte cannot be read (uncorrectable, lost, or the port
failed), or if the last port read failed and the port still does not answer. A read of the
change a power cut left can return `false` before the first program or erase after the mount,
while [`SSFNANDIsRemountNeeded()`](#ssfnandisremountneeded) is still `false`: only a program
or an erase sets it ([Notes](#notes)).

<a id="ssfnandprogram"></a>

### [↑](#functions) [`bool SSFNANDProgram()`](#functions)

```c
bool SSFNANDProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
```

Upper port program: writes the bytes as one log record, or by compacting the sector with them
when the log is full, the sector is suspect after a mount or a failure, or a page fails. Returns
once the data is on NAND and read back. The bytes' place is read first: over
[unreadable data](#notes) nothing is written. The bytes must not have been programmed since the
sector's last erase. That is checked (`SSF_REQUIRE`) only against the sector's log: over bytes a
compaction has moved into the image, the program returns `true` and changes them.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Byte in the partition |
| `data` | in | `const uint8_t *` | `len` bytes. Non-`NULL`. |
| `len` | in | `size_t` | ≥ 1; the bytes within one sector |

**Returns:** `true` if programmed; `false` if no block could take it (none left or the port
failed), with the old data still in place; if a byte's place does not read (erase the sector
first, or write elsewhere); if a
[new mount is needed](#ssfnandisremountneeded); or if the sector's commit page or one of its log
pages was lost (erase it first). Failed bytes may be programmed again, with any data; if nothing more is written to the
sector, they may appear after a remount.

<a id="ssfnanderasestart"></a>

### [↑](#functions) [`bool SSFNANDEraseStart()`](#functions)

```c
bool SSFNANDEraseStart(void *ctx, uint32_t offset);
```

Upper port erase: commits a fresh, empty block for the sector, so it reads `0xFF`; done on
return. A sector never written, or with nothing written since its last erase in this mount,
costs nothing; the first erase of an erased sector after a mount costs one block erase and one
page program. An erase that is the first commit after a mount writes the image of an erased
sector first ([Notes](#notes)): `I` page programs more, and the next erase of the sector costs a
block erase and a page program too.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Start of a sector in the partition |

**Returns:** `true` if erased; `false` if no block could be committed, the port failed a read, or
a [new mount is needed](#ssfnandisremountneeded). After `false` the sector still reads its data,
but it may read erased after a remount: the erase's commit can be on NAND though its read-back
failed.

<a id="ssfnandisbusy"></a>

### [↑](#functions) [`bool SSFNANDIsBusy()`](#functions)

```c
bool SSFNANDIsBusy(void *ctx);
```

Upper port busy check.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |

**Returns:** `false`: [`SSFNANDEraseStart()`](#ssfnanderasestart) completes its erase.

<a id="ssfnandisremountneeded"></a>

### [↑](#functions) [`bool SSFNANDIsRemountNeeded()`](#functions)

```c
bool SSFNANDIsRemountNeeded(SSFNAND_t *nand);
```

Tells why programs and erases fail: a page a power cut left marginal read at Mount and has failed
since ([Notes](#notes)). Check it when an upper module returns `DEVICE`. Rare: it takes a cut and a
page that fails between the mount and the first write. A program or an erase sets it, a read
does not: after `DEVICE` from an upper read with this still `false`, try a write or mount again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | in | `SSFNAND_t *` | Mounted instance |

**Returns:** `true` if every program and erase fails until the upper volumes and `nand` are
unmounted and mounted again; else `false`.

<!-- doccheck: include ssfnand.h ssffs.h ssffsr.h -->
```c
extern SSFNAND_t appNand;
extern SSFFSVol_t appFS;
extern SSFFSRVol_t appFSR;
/* Mounts all three or none, see Usage */
bool AppStorageInit(SSFFSOutcome_t *fsOut, SSFFSROutcome_t *fsrOut);

/* After an upper call returned DEVICE, with all three mounted; true if it is worth trying   */
/* again. On false after the unmounts nothing is mounted: call AppStorageInit() until true. */
bool AppStorageRecover(void)
{
    SSFFSOutcome_t fs;
    SSFFSROutcome_t fsr;

    if (SSFNANDIsRemountNeeded(&appNand) == false) return false;
    SSFFSUnmount(&appFS);
    SSFFSRUnmount(&appFSR);
    SSFNANDUnmount(&appNand);
    return AppStorageInit(&fs, &fsr);
}
```

<a id="ssfnandtask"></a>

### [↑](#functions) [`bool SSFNANDTask()`](#functions)

```c
bool SSFNANDTask(SSFNAND_t *nand);
```

One background step, the first that applies: erase the least-erased unused block while fewer
than `SSF_NAND_PRE_ERASED` are erased ahead; compact a sector marked for a scrub, each sector
once in a round of the patrol ([Notes](#notes)); read one used page on patrol. Pump it in idle
time; it is never required for correctness.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | in-out | `SSFNAND_t *` | Mounted instance |

**Returns:** `true` if it erased or programmed, or its patrol marked a sector for a scrub (more
work may follow); `false` after a plain patrol read.
