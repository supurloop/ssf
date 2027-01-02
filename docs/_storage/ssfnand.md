# ssfnand — NAND-to-NOR Flash Layer

[SSF](../../README.md) | [Storage](../../_storage/README.md)

Runs [`ssffs`](ssffs.md) and [`ssffsr`](ssffsr.md) on raw SLC NAND, unchanged. The layer gives
each upper volume the NOR-like device both modules expect (read, program once between erases,
erase a sector). Each upper sector is one NAND block, and each upper program one or more whole
pages of it, in order. There is no map, no copying and no background task: a power cut costs what
it costs on NOR flash. No heap.

[Dependencies](#dependencies) | [Notes](#notes) | [Usage](#usage) | [Sizing](#sizing) | [Porting](#porting) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssfnand_opt.h`](../../_opt/ssfnand_opt.h)
- [`ssfcrc32`](../_edc/ssfcrc32.md)
- [`ssfnandsim`](ssfnandsim.md) when `SSF_NAND_ENABLE_STORAGE_SIM` is `1` (the default)

<a id="notes"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Notes

- **SLC NAND only**, raw parallel or SPI, with ECC in the device or its controller: the
  [port](#porting) reports each page read as `OK`, `CORRECTED` or `UNCORRECTABLE`. MLC, TLC and
  QLC are not supported, nor are their pseudo-SLC modes. Managed NAND (eMMC, SD) has its own
  translation layer and does not need this one.
- **Instance:** one [`SSFNAND_t`](#definitions) per device (or per range of blocks given to the
  layer). Its blocks hold one or more **partitions**, one per upper volume. Partition `i`'s
  handle, [`SSFNANDGetPart()`](#ssfnandgetpart), is the `ctx` its volume passes to the three port
  functions.
- **One block per sector:** an upper sector that was erased or programmed has one NAND block.
  Pages 0 and 1 of the block are two **start pages** that name the sector; each page after them
  holds one run of bytes that an upper program gave, with its offset and length. A page has a
  32-byte header with a CRC-32 over header and run; a byte reads from the last good page that
  holds it, and `0xFF` if none does.
- **The page budget:** each upper program costs one page for each run of up to a page's payload
  in each sector it touches, and a block has its pages less 2 for them. With none left the
  program returns `false` and nothing is written; an erase of the sector gives the budget
  back. Nothing is copied to make room: build the upper volumes to fit ([Sizing](#sizing)).
- **An erase of a sector** takes the next free block: erases it, programs its two start pages,
  and only then erases the sector's old block, which is free again. The sector counts as erased
  once the second start page is on flash. Free blocks are taken in turn, so erases spread over
  all blocks that come free (dynamic wear leveling; blocks whose sectors are never erased stay
  where they are).
- **Never a partial page:** every page is programmed once between erases of its block, whole, in
  ascending order. The spare area is never written. Nothing is read back: the upper volumes
  check what they read.
- **Power cuts** cost what they cost on NOR flash, after any number of cuts in a row. After a cut
  in a program each of its bytes reads old or new, or the read returns `false`. After a cut in an
  erase each byte of the sector reads old or `0xFF`, or the read returns `false`. While a page of a
  block does not read, the bytes of its sector that were never programmed return `false` too:
  they may have been in that page. An erase of the sector ends all of this. Mount, reads and
  Unmount write nothing, so a reboot loop wears nothing.
- **After a cut, erase before programming**, as on NOR: a cut page can read blank now and
  not later, and a later program of that sector then lands on it. Its bytes, though acknowledged,
  may then read `false` or old. The same holds for a sector whose erase was cut. `ssffs` and
  `ssffsr` erase a sector whose erase was cut, but both append to the sector a cut program
  left; their own limits say what that costs ([`ssffs`](ssffs.md#on-nand),
  [`ssffsr`](ssffsr.md)).
- **Other faults, one at a time:** what these notes promise holds for any number of power cuts,
  or for one other fault: a program or erase that reports failure, a read that fails, a port
  outage, or a page that decays. With two together a read may return `false`, bytes that were
  programmed at that place before, or `0xFF`; never bytes of another place.
- **A program that fails** returns `false`; the sector then takes no program until it is erased,
  and its bytes read as after a cut. An erase that returns `false` leaves the sector as a cut
  erase does, and it takes no program until an erase succeeds. Nothing needs a new mount.
- **Bad blocks:** factory-marked blocks are never erased or programmed. A block that fails its
  erase or a start page is passed over and the next free block is taken: the call still succeeds
  while one good free block is left. Nothing is recorded: a block that fails is tried again when
  its turn comes. With no good free block an erase returns `false`; data still reads.
- **Unreadable data:** a page that does not correct, or whose CRC fails, holds nothing. Its
  sector's other pages and every other sector read as before. Nothing patrols: a page that decays
  is found when it is read. `ssffs` loses the file whose record the page held, or its last
  change; `ssffsr` loses that sector's records.
- **Port outages:** while the port's reads fail, every read of the layer returns `false`.
  Nothing is given up or recorded because of it: afterwards everything reads as before.
- **A program that fails without a report** is not found by the layer. `ssffs` reads back what it
  writes; `ssffsr` finds it at the next read of the record.
- **Crafted flash:** the layer has no key; its CRCs find damage, not forgery. Whatever the blocks
  hold, no call traps or reads or writes outside the instance and the caller's buffers.
- **Threads:** with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` each mounted instance has one lock, held
  for the whole of each call on its partitions. Format, Mount and Unmount must not overlap any
  other call on the instance. No call may come from an interrupt handler.
- **Format and Mount** take the same port context, geometry and partition list. The layer writes
  none of them to flash and does not detect a change: after a change of geometry or partitions,
  format the layer and then each upper volume.

<a id="usage"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Usage

Mount the layer, then each upper volume on its partition. Format the layer once, at manufacture
or to wipe the device; each upper module then formats its own volume, here at the first boot.
A failed start leaves nothing mounted, so it can be called again.

<!-- doccheck: include ssfnand.h ssffs.h ssffsr.h -->
```c
/* A 1 Gbit SPI NAND: 1024 blocks of 64 pages of 2048 + 64 bytes, its bad block mark in spare */
/* byte 0. ssffs gets 8 sectors of 64 KB, ssffsr 16 of 64 KB.                                 */
static const SSFNANDGeometry_t _appGeo = { 1024, 64, 2048, 64, 0 };
static const SSFNANDPartConfig_t _appParts[2] = { { 8, 65536 }, { 16, 65536 } };

static SSFNAND_t _appNand;
static SSFFSVol_t _appFS;
static SSFFSRVol_t _appFSR;

/* The port's context, passed through to the SSF_NAND_PORT_ macros */
extern void *appNandDev;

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
        if (SSFFSRMount(&_appFSR, SSFNANDGetPart(&_appNand, 1), 16, NULL, 0, fsrOut)) return true;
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
```

Each upper module calls the layer through its port macros, with its `_ENABLE_STORAGE_SIM`
option set to `0`. The simplest build is one wrapper file per module, compiled in place of the
module's `.c`. It sets the option before any SSF header, includes `ssfnand.h`, defines the
macros, then includes the module. The unit tests build both modules this way
([`ssfnand_ssffs.c`](../../unittest/_storage/ssfnand_ssffs.c)). ssffsr's is the same with
`SSF_FSR_` and `ssffsr.c`.

<!-- doccheck: skip a whole source file: the option must precede ssfport.h -->
```c
/* app_ssffs.c: build this instead of ssffs.c */
#define SSF_FS_ENABLE_STORAGE_SIM (0u)
#include "ssfnand.h"

#define SSF_FS_PORT_READ(ctx, offset, buf, len) SSFNANDRead(ctx, offset, buf, len)
#define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) SSFNANDProgram(ctx, offset, data, len)
#define SSF_FS_PORT_ERASE(ctx, offset) SSFNANDErase(ctx, offset)
#include "ssffs.c"
```

<a id="sizing"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Sizing

With page size `S`, `pagesPerBlock` `P` and upper sector size `V`:

- **Payload per page:** `Pp = S - 32`.
- **Budget:** a sector takes `P - 2` pages between erases. An upper program of `n` bytes within
  one sector uses `ceil(n / Pp)` of them, whatever `n` is: many small programs use the pages up
  before the sector's bytes.
- **Sector size:** `V` is at most `(P - 2) x Pp`, or Format and Mount trap.
- **Blocks:** one per upper sector and 2 more, or Format and Mount trap; add as many as the part
  may lose in its life (2 % is usual). Usable space is about `V / (S x P)` of the blocks used.
- **Cost of a write:** a program programs its pages and nothing else. An erase of a sector is 2
  block erases and 2 page programs.
- **Cost of a read:** the first use of a sector after a mount or an erase of another sector
  reads its block, every page; the layer keeps the place of each run for the last
  `SSF_NAND_LOADED_SECTORS` sectors used. Each read then reads the pages that hold its bytes.

| `S` | `P` | `Pp` | Programs per sector | Largest `V` |
|-----|-----|------|---------------------|-------------|
| 2048 | 64 | 2016 | 62 | 124992 |
| 4096 | 64 | 4064 | 62 | 251968 |
| 512 | 32 | 480 | 30 | 14400 |

**Wear:** each erase of an upper sector erases 2 blocks, one of them the sector's old one, and
they spread over every good block that comes free.

<a id="ex-profile"></a>

**NAND profile for ssffs and ssffsr** (their own options, in the application's build):

| Option | On NAND |
|--------|---------|
| `SSF_FS_SECTOR_SIZE`, `SSF_FSR_SECTOR_SIZE` | Any size up to `(P - 2) x Pp`; it need not match the NAND block. The 64 KB default of both fits 2 KB x 64 pages. |
| `SSF_FS_PROGRAM_UNIT`, `SSF_FSR_PROGRAM_UNIT` | Any; the layer accepts every program unit. |
| `SSF_FS_WORK_BUF_SIZE` | `Pp`, or the largest multiple of the program unit below it: each program of ssffs is then one page. |
| `SSF_FS_SECTOR_PROGRAMS` | `P - 2`: ssffs then counts a sector full when its pages run out, and never asks for one more. Each record takes at least one page: with 32 files a sector holds at most `P - 5` records ([`ssffs`](ssffs.md#on-nand)). |
| `SSF_FSR_WORK_BUF_SIZE` | At least the longest record with its header and tail, so that a record is one program: `ceil(record / Pp)` pages. |
| `SSF_FSR_SECTOR_SIZE` and record sizes | A sector header takes one page and each record at least one, so a sector holds at most `P - 3` records. If the pages run out before the sector's bytes, the append that finds none returns `DEVICE`; the next one opens the next sector. To avoid that, keep `V` below `(P - 3)` times the shortest record. |
| Volume `sectorCount` | Each sector is one block; give the partition the same count. |

<a id="porting"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Porting

By default the layer runs on [`ssfnandsim`](ssfnandsim.md), a RAM NAND simulator. On a target,
set `SSF_NAND_ENABLE_STORAGE_SIM` to `0` and define three macros where `ssfnand.c` sees them (for
example in `_opt/ssfnand_opt.h`):

| Macro | Returns `false` when |
|-------|----------------------|
| `bool SSF_NAND_PORT_READ(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut, uint8_t *spareOut, SSFNANDEcc_t *eccOut)` | The page could not be read at all (bus, timeout) after the port's own retries. An ECC failure is not `false`: return `true` with `UNCORRECTABLE`. |
| `bool SSF_NAND_PORT_PROGRAM(void *ctx, uint16_t block, uint16_t page, const uint8_t *data)` | The device reports a failed program |
| `bool SSF_NAND_PORT_ERASE(void *ctx, uint16_t block)` | The device reports a failed erase |

- **`ctx`** is the pointer given to `SSFNANDFormat()` and `SSFNANDMount()`. `block` counts from
  the first block given to the layer; the port adds any base.
- **`READ`:** fills `pageSize` bytes of data and `spareSize` bytes of spare, and sets
  `*eccOut`. An erased page must read all `0xFF`, data and spare, with `OK`, or with `CORRECTED`
  if bits of it had flipped and the ECC set them right.
- **`PROGRAM`:** one whole-page program of `pageSize` data bytes; the spare stays `0xFF`. Never
  program a page in parts, and never write the spare separately.
- **`ERASE`:** erases the block and returns when done. Feed the watchdog while waiting: an erase
  of an upper sector makes 2 block erases, and more if blocks fail.
- **Spare:** `spareSize` counts the spare bytes the port returns (the user bytes on parts whose
  ECC hides the rest). `bbmOffset` is the spare byte of page 0 holding the factory bad-block
  mark, 0 to 255; check the part's datasheet for where it is. The layer looks at page 0 only.
  If the part may mark a bad block in another page (some use page 1 or the last page), the port
  must read that page too when page 0 is read, and return its mark at `bbmOffset` of page 0's
  spare; otherwise the bad block is erased and used. A mark must read with at least 4 bits clear
  (parts normally give `0x00`), and the spare of an `UNCORRECTABLE` page `0xFF` with at most 3 bits
  flipped: a port that returns anything else there loses good blocks.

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
                     uint8_t *spareOut, SSFNANDEcc_t *eccOut)
{
    uint32_t row = ((APP_NAND_BASE_BLOCK + block) * APP_NAND_PAGES) + page;
    uint8_t status;

    (void)ctx;
    if (AppSpiNandReadPage(row, dataOut, 2048, spareOut, 64, &status) == false) return false;
    /* This part's status: 0 no errors, 1 corrected, 2 uncorrectable */
    if (status == 0) *eccOut = SSF_NAND_ECC_OK;
    else if (status == 1) *eccOut = SSF_NAND_ECC_CORRECTED;
    else *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
    return true;
}

bool AppNandPortProgram(void *ctx, uint16_t block, uint16_t page, const uint8_t *data)
{
    (void)ctx;
    return AppSpiNandProgramPage(((APP_NAND_BASE_BLOCK + block) * APP_NAND_PAGES) + page,
                                 data, 2048);
}

bool AppNandPortErase(void *ctx, uint16_t block)
{
    (void)ctx;
    return AppSpiNandEraseBlock((APP_NAND_BASE_BLOCK + block) * APP_NAND_PAGES);
}

/* And where ssfnand.c sees them, with SSF_NAND_ENABLE_STORAGE_SIM set to 0:
 *   #define SSF_NAND_PORT_READ(ctx, block, page, dataOut, spareOut, eccOut) \
 *       AppNandPortRead(ctx, block, page, dataOut, spareOut, eccOut)
 *   #define SSF_NAND_PORT_PROGRAM(ctx, block, page, data) \
 *       AppNandPortProgram(ctx, block, page, data)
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
| `SSF_NAND_MAX_BLOCKS` | `1024` | Most blocks one instance manages, 3 to 65534; 1 byte each |
| `SSF_NAND_MAX_PAGES_PER_BLOCK` | `64` | Most pages per block, 3 to 65535; 6 bytes per page for each sector of `SSF_NAND_LOADED_SECTORS` |
| `SSF_NAND_MAX_PAGE_SIZE` | `2048` | Largest page data size, 64 to 16384; one page buffer |
| `SSF_NAND_MAX_SPARE_SIZE` | `64` | Largest spare size, 1 to 2048; one page buffer |
| `SSF_NAND_MAX_SECTORS` | `32` | Most virtual sectors over all partitions, 1 to 65534; 4 bytes each |
| `SSF_NAND_MAX_PARTS` | `2` | Most partitions, 1 to 255 |
| `SSF_NAND_LOADED_SECTORS` | `2` | Sectors whose pages the layer keeps track of in RAM, 1 to 255: the last ones used. A sector that is not among them costs a read of its block, every page, at its next use |
| `SSF_NAND_SIM_MAX_ERRORS`, `SSF_NAND_SIM_MAX_CODEWORDS` | | [`ssfnandsim`](ssfnandsim.md#configuration) only |

<a id="resources"></a>

## [↑](#ssfnand--nand-to-nor-flash-layer) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.5 KB | — | 480 B | — |

- Peak stack excludes the port's calls, made up to 464 B deep: a port that uses more than
  16 B adds the rest. An upper volume's peak stack adds `SSFNANDProgram()`'s.
- `SSFNAND_t` is caller-owned: about 70 + `SSF_NAND_MAX_PAGE_SIZE` + `SSF_NAND_MAX_SPARE_SIZE` +
  `SSF_NAND_MAX_BLOCKS` + 4 x `SSF_NAND_MAX_SECTORS` + `SSF_NAND_LOADED_SECTORS` x (8 + 6 x
  `SSF_NAND_MAX_PAGES_PER_BLOCK`) bytes, plus a mutex with thread support: 4.0 KB at the defaults.
- Mount reads one page of each block, and a second one where the first is not blank.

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
| [`bool SSFNANDErase(ctx, offset)`](#ssfnanderase) | Upper port sector erase |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFNANDEcc_t` | Enum | A page read's ECC result: `SSF_NAND_ECC_OK` (no bit errors), `SSF_NAND_ECC_CORRECTED` (bit errors, all corrected), `SSF_NAND_ECC_UNCORRECTABLE` (the data is not good) |
| `SSF_NAND_ECC_BITS_UNKNOWN` | Define | `0xFF`: a read's corrected-bit count is not known ([`ssfnandsim`](ssfnandsim.md) reports one; the layer does not use it) |
| `SSF_NAND_HEADER_SIZE` | Define | `32`: bytes of each page that the layer uses; the rest is payload |
| `SSF_NAND_START_PAGES` | Define | `2`: pages of each block that hold no data |
| `SSFNANDGeometry_t` | Struct | `blockCount` (sectors + 2 to `SSF_NAND_MAX_BLOCKS`), `pagesPerBlock` (3 to `SSF_NAND_MAX_PAGES_PER_BLOCK`), `pageSize` (33 to `SSF_NAND_MAX_PAGE_SIZE`), `spareSize` (1 to `SSF_NAND_MAX_SPARE_SIZE`), `bbmOffset` (spare byte of the factory bad mark, < `spareSize` and at most 255: the mark lies in the first 256 spare bytes) |
| `SSFNANDPartConfig_t` | Struct | One partition: `sectorCount` (≥ 1) and `sectorSize` (the upper volume's sector size, at most the payload of a block's pages less 2, [Sizing](#sizing)) |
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

Erases every block except factory bad ones, in order. All data is lost, with two exceptions: a
block that does not erase keeps what it holds, and so do the blocks a cut Format did not reach;
Mount can bring their data back. So repeat a cut Format, and format each upper volume after this
one. `nand` is left unmounted. Configuration a build cannot hold traps (`SSF_REQUIRE`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nand` | scratch | `SSFNAND_t *` | Instance, not mounted. Non-`NULL`. |
| `portCtx` | in | `void *` | Passed to the port macros |
| `geo` | in | `const SSFNANDGeometry_t *` | Geometry. Non-`NULL`. |
| `parts` | in | `const SSFNANDPartConfig_t *` | `partCount` partitions. Non-`NULL`. |
| `partCount` | in | `uint8_t` | 1 to `SSF_NAND_MAX_PARTS` |

**Returns:** `true` if every block's first page was read; `false` if the port failed a read: the
blocks from that one on are not erased. Run it again.

<a id="ssfnandmount"></a>

### [↑](#functions) [`bool SSFNANDMount()`](#functions)

```c
bool SSFNANDMount(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                  const SSFNANDPartConfig_t *parts, uint8_t partCount);
```

Mounts the layer: reads the first page of every block, and the second where the first is not
blank, to find each sector's block. Of two blocks that name one sector the one taken later
counts. Writes nothing. A device never formatted, or one that holds something else, mounts with
every sector it does not find erased.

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
passes to the three port functions.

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

Upper port read: each byte comes from the last good page of its sector's block that holds it,
else reads `0xFF`. May span sectors.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Byte in the partition |
| `dataOut` | out | `uint8_t *` | `len` bytes. Non-`NULL`. |
| `len` | in | `size_t` | ≥ 1; `offset + len` within the partition |

**Returns:** `true` if read; `false` if the port failed a read, if the page of a byte no longer
reads, or if a byte is in no page while a page of its sector's block does not read
([Notes](#notes)). `dataOut` may then be changed in part.

<a id="ssfnandprogram"></a>

### [↑](#functions) [`bool SSFNANDProgram()`](#functions)

```c
bool SSFNANDProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
```

Upper port program: writes the bytes as runs of up to a page's payload, one page each, at the
next pages of the sector's block. A sector with no block gets one first, as an erase does. The
bytes must not have been programmed since the sector's last erase; that is not checked, and the
later page counts. Returns once the pages are programmed; nothing is read back.

A program that crosses sectors is one program for each sector, in order: after `false` or a power
cut the earlier sectors may hold their part.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Byte in the partition |
| `data` | in | `const uint8_t *` | `len` bytes. Non-`NULL`. |
| `len` | in | `size_t` | ≥ 1; the bytes within the partition, across sectors too |

**Returns:** `true` if all of it is programmed; `false` if the sector has no page left
([budget](#sizing)), if a page failed, if the sector took a failed program or erase since its last
good erase, if no block could be taken for a sector without one, or if the port failed a read.
After a failed page the bytes read as after a power cut; erase the sector before programming it
again.

<a id="ssfnanderase"></a>

### [↑](#functions) [`bool SSFNANDErase()`](#functions)

```c
bool SSFNANDErase(void *ctx, uint32_t offset);
```

Upper port erase: takes the next free block for the sector (a block erase and 2 page programs),
then erases the old block; done on return. A block that fails is passed over and the next one
tried, each free block once.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | A partition handle |
| `offset` | in | `uint32_t` | Start of a sector in the partition |

**Returns:** `true` if erased; `false` if no free block could be taken. The sector then reads
as after a power cut in an erase, and takes no program until an erase of it succeeds.
