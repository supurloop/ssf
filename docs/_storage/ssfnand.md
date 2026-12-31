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
- **Virtual sectors:** each upper sector that holds data has one NAND block: an image of the
  sector as of its last move, then a log. An upper program appends one log record of whole pages.
  When the log is full, or the sector needs a scrub, the sector moves to a new block.
- **The map:** one page that names each sector's block, how many of its pages count, and the
  retired blocks. It alone says what the device holds; a block it does not name is free. A new map
  block starts with 4 copies of the map, each verified before the next. Each move, first program
  or erase of a sector appends 2 copies of the changed map; when the block is full, a new one is
  started. Each log page also carries every sector's page count, so an append needs no new map.
- **Never a partial page:** every page is programmed once between erases, whole, in ascending
  order within its block, and read back. The spare area is never written.
- **Power cuts:** an upper program or erase is done or not done, after any number of cuts in a
  row. Mount only reads, so a reboot loop wears nothing.
- **Other faults, one at a time:** what these notes promise holds for any number of power cuts
  together with one other fault: a failed program or erase, a bad read, a port outage or a page that
  decays. The next one may come once every sector the last one touched has been rewritten or erased.
  Erasing a sector that is already erased writes nothing, so it does not count as such an erase.
  With more at once data can be lost or read older. The layer still keeps the NAND's own rules,
  writes nothing in a read or a mount, and does not trap.
- **The first write after a mount** makes what the mount saw permanent, since a page a cut left may
  read differently each time: the sector with the newest log page moves, and a new map is written.
  From then on nothing the mount did not see counts. An upper call that writes nothing, such as an
  `UNCHANGED` or `NOT_FOUND` of [`ssffs`](ssffs.md), makes nothing permanent. Until then every block that a map a later
  mount might take for the newest needs is kept, and no sector takes a log page: each sector's
  first program after a mount moves it.
- **If that newest page fails first**, programs and erases return `false`, reads of other data go
  on, and [`SSFNANDIsRemountNeeded()`](#ssfnandisremountneeded) returns `true`: unmount the volumes
  and the layer and mount them again ([Usage](#usage)). The page is then gone or reads again, and
  what was there before it stands. The upper volumes do not name it: each write returns
  `DEVICE`, or, from `ssffs` once it has left sectors out, `FULL` or `TOO_MANY_FILES`.
  Only a program, an erase or the scrub of [`SSFNANDTask()`](#ssfnandtask) sets it: between the
  mount and the first of them, an upper read of that page can return `DEVICE` first.
- **Spare blocks:** a cut or a port outage while the map or a sector is being written can keep 2
  more blocks until a later write completes, and a page that no longer corrects 2 more until its
  block is erased. So writes work as long as the device has `sectors + 4 + 2 x n` good blocks, with
  `n` the cuts and outages since the last acknowledged write, plus such pages. A cut or outage
  before that write counts too if its page read erased during the write and reads good again
  later; it stops counting once a write completes in a session in which it reads good.
  `SSF_NAND_SPARE_BLOCKS` is `24`: `n` up to 10. With fewer the
  layer never gives up data to go on: programs and erases return `false`, reads go on, and if the
  doubtful pages keep reading the same, only a new Format ends it.
- **Bad blocks:** factory-marked blocks are never erased or programmed. A mark with at most 3
  bits clear is taken as flipped bits, and the block is used. Every page is read back
  after a program, and every page of a block after its erase. A block whose erase,
  program or read-back fails is retired: a sector on it moves, with the program included. The
  next map records it. If the sector cannot move then (no block left, or a port outage), its block
  is retired when the sector next moves; a reboot before that forgets the failure, until the block
  fails again.
- **Port outages:** a read, program or erase that fails while the device does not answer a page
  read either returns `false`, can be retried, and retires no block. Once a port read has returned
  `false`, every upper read returns `false`, also of erased sectors that need no page, until a page
  read answers again. So an upper Mount sees a device that does not answer, and returns its
  `DEVICE` outcome, not a damaged volume.
- **ECC and scrubbing:** a page read that corrects `scrubBits` or more bits (any count if the
  port does not report one) marks its sector, or the map, for a move. The task does it, or the
  sector's next program does. With nothing else to do the task patrols, reading one used page
  per call. A read never writes. The task moves a sector once in each round of its patrol, so a
  page that decays waits one round at most. On a part where most reads correct bits, with
  `scrubBits` at `1` or a port that reports no count, the task moves every sector once a round: set
  `scrubBits` above the count the part corrects when sound, and report the count, or set `0`.
- **Unreadable data:** a page the port reports as `UNCORRECTABLE` is read once more at once; only
  one that fails both reads counts as unreadable, and it is read again the next time it is needed.
  A read returns `false` for bytes that cannot be read, never wrong or older data. A program over
  such bytes returns `false` and writes nothing there, so the upper module writes elsewhere. A move
  gives those bytes up and keeps the rest of the sector; they go on returning `false`, the erased
  bytes beside them in the image page too. If neither header copy of a log page reads, the layer
  cannot tell which bytes it held: every byte of the sector that reads erased and that no other log
  page covers returns `false`. Erase the sector to clear it.
- **One exception:** if the newest log page of the whole device decays past ECC before a reboot,
  and no map was written since, it cannot be told from a cut program. The mount drops it and its
  bytes read as before that program.
- **The map and decay:** any one page of the map may be lost with no effect, and more of them while
  a copy of the last change reads. The patrol writes a new map when it finds a page of it lost. If
  both copies of the last change are lost, sectors can read older data or erased. So pump the task.
- **Wear leveling:** dynamic. Every write that needs a block takes the least-erased free block of
  the whole device that is not kept; of equals, the next one after the map's block. A block erased
  ahead and not used before a reboot loses its count: it takes the lowest one read, and is erased
  again before use. Measured on 40 to 128
  blocks and 8 to 32 sectors, with a boot every 1 to 100 programs, to a mean of 1500 erases:
  - `SSF_NAND_PRE_ERASED` `0`, every sector rewritten, in turn or in random order: the most worn
    block has at most 1.02 times the mean (at a mean of 100 or more) with two blocks
    or more for each sector, or 1.08 with a boot after every program (1.03 at 1500), and 1.24 with 56 blocks for 32 sectors and a boot after every program.
    With few blocks to spare the gap grows for good: with 40 blocks for 32 sectors, 1.9 times the
    mean with a boot every 2 programs and 2.9 with one after every program (1.1 with one every 5).
    A sector that is never rewritten keeps its block, which takes no more erases: the other blocks
    then take blocks / (blocks - such sectors) times the mean.
  - `2`: up to 1.3 times the mean from 80 blocks for 24 sectors on, and 1.7 with 40 for 32, but up
    to 2 times on any device if the sectors are rewritten in turn and the boots come at a regular
    distance: the same blocks can then be the ones erased ahead and lost at each boot (1.94 seen with
    128 blocks for 24 sectors and a boot every 30 programs). With one program per boot twice the
    erases, as blocks erased ahead and not used are erased again; and with 40 blocks for 32 sectors
    rewritten in turn, one task call a program, up to 3.8 times the mean (2.5 at 32 pages a block).
  - These figures are for 32 pages a block or more. With fewer the map moves more often: with `0`, 40
    blocks for 32 sectors and a boot every 5 programs, 1.4 times the mean at 16 pages and 2.2 at 8.
  - So check the boots expected in the product's life against the block's rated erases, and set `0`
    if they are not far fewer, or if most boots make only one or two writes.
- **Erases:** [`SSFNANDEraseStart()`](#ssfnanderasestart) is done when it returns, and
  [`SSFNANDIsBusy()`](#ssfnandisbusy) is always `false`. Pump the task in idle time so writes find
  blocks erased ahead (`SSF_NAND_PRE_ERASED`). Without the task they erase inline.
- **Life:** after about 4.29 billion (`0xFFF00000`) page programs or new maps, or on flash crafted
  to look so, programs and erases return `false` until a new Format.
- **Crafted flash:** the layer has no key; its CRCs find damage, not forgery. Someone who can
  write the device can change what a sector reads, make every write and erase return `false`
  until a new Format, or leave contents that make a call trap at every boot until then. Data that must resist this is kept in an encrypted `ssffs` or `ssffsr` volume
  above the layer, which detects changed data; it cannot keep writes working.
- **Threads:** with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` each mounted instance has one lock,
  held for each whole call, port calls included. Volumes on different partitions of one
  instance need no other lock. The port must still lock a bus shared with other users.
- **Format and Mount** take the same port context, geometry and partition list. Changing the
  geometry or the partitions needs a new Format, which erases the device. So does a device
  written by an earlier version of the layer: it mounts with every sector erased.
- **No DBC in per-field, per-header and per-log-page helpers:** `_SSFNANDGet16`, `_SSFNANDGet32`,
  `_SSFNANDPut16`, `_SSFNANDPut32`, `_SSFNANDMapSize` and `_SSFNANDIsInPage` run once per field,
  header or log page for callers that have already checked their parameters.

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
    if (_appIsUp) (void)SSFNANDTask(&_appNand);
}

/* After an ssffs or ssffsr call returned DEVICE, or (isFull) FULL or TOO_MANY_FILES with files */
/* that should fit: mounts all three again if that can help. Returns true if the call is worth   */
/* trying again, once. On false look at _appIsUp: if it is false nothing is mounted. Use no      */
/* volume then, and call this again, later, until it returns true.                               */
bool AppStorageRecover(bool isFull)
{
    SSFFSOutcome_t fs;
    SSFFSROutcome_t fsr;
    SSFFSStat_t stat;

    if (_appIsUp)
    {
        SSFFSStat(&_appFS, &stat);
        if ((isFull == false) && (stat.excludedSectors == 0) &&
            (SSFNANDIsRemountNeeded(&_appNand) == false)) return false;
        SSFFSUnmount(&_appFS);
        SSFFSRUnmount(&_appFSR);
        SSFNANDUnmount(&_appNand);
        _appIsUp = false;
    }
    return AppStorageInit(&fs, &fsr);
}
```

Call `AppStorageRecover()` whenever an upper write, remove or append returns `DEVICE`,
or `FULL` or `TOO_MANY_FILES` with files that should fit, and try the call once more if it
returns `true`:

- After a power cut that left the newest page marginal, every program and erase fails until this
  remount ([Notes](#notes)), and trying the upper call again does not clear it.
- An outage of the flash can leave a small `ssffs` volume (seen with up to 5 sectors) returning
  `DEVICE` or `FULL` in the same way, though the layer asks for nothing. Rarely (seen with 3
  sectors) it is `FULL` with no sector left out, so the example mounts again after each such
  `FULL`.
- If the outage still lasts, the Mount fails too, and no volume is mounted until a later
  `AppStorageRecover()` returns `true`: a call on one traps. No data is lost.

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

- **Payload per page:** `Pp = S - 60 - 2 x N` (two 30-byte header copies, 2 bytes for each of the
  `N` sectors of all partitions).
- **Image pages:** `I = ceil(V / Pp)`. `I` must be at most `P - 1` (else a REQUIRE traps), so
  `V` is at most `(P - 1) x Pp`.
- **Log pages per block:** `L = P - I`; `P` in the first block after an upper erase, which has no
  image. An upper program of `n` bytes uses `ceil(n / Pp)` log pages.
- **Cost of a write:** an append that fits the log programs its log pages and nothing else. A move
  is one block erase, `I` pages and 2 of the map; an upper erase, 2 of the map; every
  `(P - 4) / 2 + 1`
  changes of the map add a new map block (one erase, 4 pages). The first write after a mount
  adds a new map block and a move of the sector with the newest log page. Each block erase is
  followed by a read of its `P` pages.
- **Blocks:** one per upper sector, plus `SSF_NAND_SPARE_BLOCKS` (checked by Format; how many
  are needed is under [Notes](#notes)), plus the free pool that spreads wear. Usable space is
  about `V / (S x P)` of the blocks used.
- **The map must fit a page:** `ceil(blockCount / 8) + 5 x N` is at most `S - 60`, or Format and
  Mount trap. With 1024 blocks: 372 sectors at 2048-byte pages, 64 at 512.

| `S` | `P` | `N` | `V` | `I` | `L` |
|-----|-----|-----|-----|-----|-----|
| 2048 | 64 | 24 | 4 KB | 3 | 61 |
| 2048 | 64 | 24 | 64 KB | 34 | 30 |
| 2048 | 64 | 24 | 122220 (the largest) | 63 | 1 |
| 512 | 16 | 8 | 4 KB | 10 | 6 |

**Wear:** block erases are about (upper programs x pages each) / `L`, plus the map's: one for
every `(P - 4) / 2 + 1` moves and upper erases, plus 2 for each mount that writes and one for each
other sector first written after it. They spread over every good block not in use. Example: 300
small programs a day into 4 KB ssffs sectors (`L = 61`) is about 5 erases a day. Spread over a
1024-block device, each block is erased about once every 7 months.

<a id="ex-profile"></a>

**NAND profile for ssffs and ssffsr** (their own options, in the application's build):

| Option | On NAND |
|--------|---------|
| `SSF_FS_SECTOR_SIZE`, `SSF_FSR_SECTOR_SIZE` | Any size up to `(P - 1) x Pp`; it need not match the NAND block. Smaller sectors give a longer log per block (fewer compactions); ssffsr's 64 KB default fits 2 KB x 64 pages. |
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
- **No verify needed:** the layer reads back every page it programs and every block it erases.
- **Spare:** `spareSize` counts the spare bytes the port returns (the user bytes on parts whose
  ECC hides the rest). `bbmOffset` is the spare byte of page 0 holding the factory bad-block
  mark, 0 to 255; check the part's datasheet for where it is. The layer looks at page 0 only.
  If the part may mark a bad block in another page (some use page 1 or the last page), the port
  must read that page too when page 0 is read, and return its mark at `bbmOffset` of page 0's
  spare; otherwise the bad block is erased and used. A mark must read with at least 4 bits clear
  (parts normally give `0x00`), and the spare of an `UNCORRECTABLE` page `0xFF` with at most 3 bits
  flipped: a port that returns anything else there loses good blocks.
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
| `SSF_NAND_MAX_BLOCKS` | `1024` | Most blocks one instance manages, 2 to 65534; 7 bytes each. A device's `blockCount` is also bound by its page, which holds the map ([Sizing](#sizing)): 14624 blocks at 2048-byte pages and 32 sectors, 3296 at 512 and 8 |
| `SSF_NAND_MAX_PAGES_PER_BLOCK` | `64` | Most pages per block, 4 to 65535; 6 bytes per page per virtual sector (the log index) |
| `SSF_NAND_MAX_PAGE_SIZE` | `2048` | Largest page data size, 512 to 16384; two page buffers |
| `SSF_NAND_MAX_SPARE_SIZE` | `64` | Largest spare size, 1 to 2048; two page buffers |
| `SSF_NAND_MAX_SECTORS` | `32` | Most virtual sectors over all partitions, 1 to 65534; the map bounds them too ([Sizing](#sizing)) |
| `SSF_NAND_MAX_PARTS` | `2` | Most partitions, 1 to 255 |
| `SSF_NAND_PRE_ERASED` | `2` | Blocks [`SSFNANDTask()`](#ssfnandtask) keeps erased ahead, 0 to 65534; `0`: none, writes erase inline ([wear](#notes)) |
| `SSF_NAND_SPARE_BLOCKS` | `24` | Good blocks Format requires beyond one per virtual sector, 0 to 65533 (one sector on the most blocks, 65534); a `blockCount` below the sectors plus this traps. `4 + 2 x n` keeps writes working after `n` cuts, outages and decayed pages since the last completed write, and some before it ([Notes](#notes)) |
| `SSF_NAND_SIM_MAX_ERRORS`, `SSF_NAND_SIM_MAX_CODEWORDS` | | [`ssfnandsim`](ssfnandsim.md#configuration) only |

<a id="resources"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 9.2 KB | — | 512 B | — |

- Peak stack excludes the port's calls, made up to 456 B deep: a port that uses more than 56 B
  adds the rest. With `ssfnandsim` as the port it is 1.0 KB. An upper volume's peak stack adds
  `SSFNANDProgram()`'s.
- `SSFNAND_t` is caller-owned: about 190 + 2 x (`SSF_NAND_MAX_PAGE_SIZE` +
  `SSF_NAND_MAX_SPARE_SIZE`) + 7 x `SSF_NAND_MAX_BLOCKS` + `SSF_NAND_MAX_SECTORS` x 6 x (1 +
  `SSF_NAND_MAX_PAGES_PER_BLOCK`) bytes, plus a mutex with thread support: 23.4 KB at
  the defaults, 7.7 KB with 64 blocks and 8 sectors.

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
| `SSFNANDGeometry_t` | Struct | `blockCount` (2 to `SSF_NAND_MAX_BLOCKS`), `pagesPerBlock` (4 to `SSF_NAND_MAX_PAGES_PER_BLOCK`), `pageSize` (512 to `SSF_NAND_MAX_PAGE_SIZE`, a multiple of `codewords`), `spareSize` (1 to `SSF_NAND_MAX_SPARE_SIZE`), `codewords` (1 to 16), `bbmOffset` (spare byte of the factory bad mark, < `spareSize` and at most 255: the mark lies in the first 256 spare bytes), `scrubBits` (corrected bits that get a page's sector rewritten; `0` never) |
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
holds, so Mount can bring old data back. So can a Format that a cut interrupts: Mount then still
returns `true`. So repeat a cut Format, and format each upper volume after this one. `nand` is left
unmounted. Configuration a build cannot hold traps (`SSF_REQUIRE`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | scratch | `SSFNAND_t *` | Instance, not mounted. Non-`NULL`. |
| `portCtx` | in | `void *` | Passed to the port macros |
| `geo` | in | `const SSFNANDGeometry_t *` | Geometry. Non-`NULL`. |
| `parts` | in | `const SSFNANDPartConfig_t *` | `partCount` partitions. Non-`NULL`. |
| `partCount` | in | `uint8_t` | 1 to `SSF_NAND_MAX_PARTS` |

**Returns:** `true` if the erased blocks hold the reserve; `false` if they do not, or if a port read
failed in the look for bad blocks, with nothing erased then. A port read that fails later, in the
check of an erase, only leaves that block out of the count, as one that did not erase.

<a id="ssfnandmount"></a>

### [↑](#functions) [`bool SSFNANDMount()`](#functions)

```c
bool SSFNANDMount(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                  const SSFNANDPartConfig_t *parts, uint8_t partCount);
```

Mounts the layer: reads the first page of every block, the maps that may be the newest, and each
sector's log. A block that holds an old map costs up to 8 page reads; the more boots, the more such
blocks: with 1024 blocks 1519 page reads with no boots, 4638 with one after every program. Writes
nothing. A device never formatted mounts with every sector erased.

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

Upper port program: writes the bytes as one log record, or by moving the sector with them in it
when the log is full, on its first program after a mount, for a scrub, or when a page fails.
Returns once the data is on NAND and read back. The bytes' place is read first: over
[unreadable data](#notes) nothing is written there. The bytes must not have been programmed since
the sector's last erase. That is checked (`SSF_REQUIRE`) only against the sector's log: over bytes
a move has put into the image, the program returns `true` and changes them.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Byte in the partition |
| `data` | in | `const uint8_t *` | `len` bytes. Non-`NULL`. |
| `len` | in | `size_t` | ≥ 1; the bytes within one sector |

**Returns:** `true` if programmed; `false`, with the old data still in place, if no block could
take it (none left or the port failed), if a byte's place does not read (erase the sector first,
or write elsewhere), or if a [new mount is needed](#ssfnandisremountneeded). Failed bytes may be
programmed again, with any data; if nothing more is written to the device, they may appear after a
remount.

<a id="ssfnanderasestart"></a>

### [↑](#functions) [`bool SSFNANDEraseStart()`](#functions)

```c
bool SSFNANDEraseStart(void *ctx, uint32_t offset);
```

Upper port erase: writes a map in which the sector has no block, so it reads `0xFF`; done on
return. It programs 2 pages and erases nothing, but every `(P - 4) / 2 + 1` changes of the map a new
map block (one erase, 4 pages). An erased sector costs nothing, unless this is the first write
after a mount ([Sizing](#sizing)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Start of a sector in the partition |

**Returns:** `true` if erased; `false` if the map could not be written (no block left or the port
failed), or a [new mount is needed](#ssfnandisremountneeded). After `false` the sector still reads
its data, but it may read erased after a remount: the map can be on NAND though its read-back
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

Tells why programs and erases fail: the newest log page read at Mount and has failed since, as a
page a power cut left marginal can, or one that decays ([Notes](#notes)). Check it when an upper
module returns `DEVICE`, `FULL` or `TOO_MANY_FILES`. Rare: the page must fail between the mount and the first write. A program, an erase or the task's scrub
sets it, a read does not: after `DEVICE` from an upper read with this still `false`, try a write or mount again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | in | `SSFNAND_t *` | Mounted instance |

**Returns:** `true` if every program and erase fails until the upper volumes and `nand` are
unmounted and mounted again; else `false`.

`AppStorageRecover()` in [Usage](#usage) shows what to do then, and in the cases in which this
returns `false` and a new mount helps all the same.

<a id="ssfnandtask"></a>

### [↑](#functions) [`bool SSFNANDTask()`](#functions)

```c
bool SSFNANDTask(SSFNAND_t *nand);
```

One background step, the first that applies: erase the least-erased unused block while fewer
than `SSF_NAND_PRE_ERASED` are erased ahead; move the map or a sector marked for a scrub, each
once in a round of the patrol ([Notes](#notes)); read one used page on patrol. Pump it in idle
time; it is never required for correctness.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | in-out | `SSFNAND_t *` | Mounted instance |

**Returns:** `true` if it did work, tried a scrub or its patrol marked something for one (more work
may follow); `false` after a plain patrol read, or if the device does not answer. In an outage each
scrub that is due is tried once, and gives `true` once.
