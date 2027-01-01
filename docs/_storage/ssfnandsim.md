# ssfnandsim — Strict SLC NAND Flash Simulator

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A RAM-backed SLC NAND flash simulator for host builds and tests of the NAND-to-NOR layer
([`ssfnand`](ssfnand.md)). It asserts on any page program
SLC NAND forbids, models per-codeword ECC, and injects power cuts, device failures, bit errors,
factory bad blocks and worn blocks.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfnandsim--strict-slc-nand-flash-simulator) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssfnand_opt.h`](../../_opt/ssfnand_opt.h),
  [`ssfnand.h`](../../_storage/ssfnand.h) (`SSFNANDEcc_t`)
- [`ssfprng`](../_crypto/ssfprng.md): seeded patterns for torn pages and incomplete erases

<a id="notes"></a>

## [↑](#ssfnandsim--strict-slc-nand-flash-simulator) Notes

- **Host only**, not a target port. SLC only: no paired pages, no multi-pass programming.
- **Geometry** ([`SSFNANDSimGeometry_t`](#definitions)): blocks of pages, each page a data
  area and a spare (OOB) area. ECC works per codeword. Codeword i covers data chunk i and spare
  chunk i, each area split into `codewords` equal chunks, and corrects up to `eccBits` bit
  errors.
- **Strict rules (trap via `SSF_REQUIRE`):**
  - A program writes one whole page (data, and spare or `NULL` for all `0xFF`).
  - A page is programmed once between erases, and pages of a block go in ascending order;
    skipping pages is allowed.
  - Two exceptions, for a used page that reads erased: the layer above cannot tell it from an
    erased one. A page that an erase failed `PART` ([`SSFNANDSimFail_t`](#definitions)) left
    may be programmed, once. The last page used of a block, where a program cut
    `NEARLY_ERASED` left it, may be programmed. See
    [`SSFNANDSimPageProgram()`](#ssfnandsimpageprogram).
  - No program of a free page whose last read showed more bit errors than the ECC corrects
    ([`SSFNANDSimFlipBit()`](#ssfnandsimflipbit)): it read `UNCORRECTABLE`, not clean erased. A
    page that read `CORRECTED`, or whose bit errors no read showed, programs and keeps them. Two
    more programs trap, stricter than a layer needs: of a page that read so and then, by an `ERASED`
    read fault, as erased; and of a page with bit errors the ECC corrects whose last read was made
    `UNCORRECTABLE` ([`SSFNANDSimReadEccFailAt()`](#ssfnandsimreadeccfailat)).
  - No program into a block whose last erase was cut or returned `false`, even if all of it reads
    erased. A `CLEAN` cut has no effect, so it leaves the block as it was.
  - No program or erase of a factory bad block.
  - No spare that clears the bad-block byte (`bbmOffset`).
- **Op:** one `SSFNANDSimPageProgram()` or `SSFNANDSimBlockErase()` call. Fault hooks count
  ops, not reads. Erases are synchronous: there is no busy state.
- **Power cuts** ([`SSFNANDSimCutAt()`](#ssfnandsimcutat)), by kind:

  <a id="cuts"></a>

  | Kind | Program | Erase |
  |------|---------|-------|
  | `SSF_NAND_SIM_CUT_CLEAN` | No effect; the page may still be programmed | No effect |
  | `SSF_NAND_SIM_CUT_TORN` | Part lands; the page reads uncorrectable | Each programmed page, seeded: kept, erased, or torn (uncorrectable) |
  | `SSF_NAND_SIM_CUT_NEARLY_ERASED` | The page reads erased, with 1 bit corrected | Every page reads erased, with 1 bit corrected |
  | `SSF_NAND_SIM_CUT_MARGINAL` | Lands and reads good until [`SSFNANDSimAge()`](#ssfnandsimage), then torn: part of its bits back to 1, uncorrectable | As `NEARLY_ERASED` |

  Every kind but `CLEAN` uses the page: it may not be programmed again until its block is
  erased, or until an erase of the block fails `PART` and leaves the page reading erased. Every
  erase kind but `CLEAN` leaves the erase incomplete: the block must be erased
  again before any program. A page or block that reads erased can therefore still be unusable,
  as on a real device.

  The cut op returns `false` and the device stays off (every op and read returns `false`, no
  effect) until `SSFNANDSimPowerOn()`; contents survive.
- **Device failures** ([`SSFNANDSimFailAt()`](#ssfnandsimfailat)) and **worn blocks**
  ([`SSFNANDSimSetWorn()`](#ssfnandsimsetworn)): see [`SSFNANDSimFail_t`](#definitions). A
  failed program always uses its page.
- **Read outages** ([`SSFNANDSimReadFailAt()`](#ssfnandsimreadfailat)): reads that return
  `false`, as from a bus that does not answer.
- **Failed reads write to the buffers**, as a real port may: every read that returns `false`, in an
  outage or while off, fills the data and spare buffers it was given, in turn with a pattern, with
  `0xFF` (looks erased) and with `0x00`, and sets the ECC result to `OK` with 0 bits. A layer that
  uses any of them after a failed read fails its tests.
- **Reads that do not correct** ([`SSFNANDSimReadEccFailAt()`](#ssfnandsimreadeccfailat)):
  reads of sound pages that report `UNCORRECTABLE` with wrong bits, then read as before.
- **Read faults on one page** ([`SSFNANDSimReadFaultAt()`](#ssfnandsimreadfaultat)): a page
  that reads uncorrectable, or erased, a number of times and then reads what it holds, as a
  page that is bad at one mount and good at the next.
- **Two faults on one op:** a cut wins over a failure, and the failure is spent. A failure wins
  over a worn block, with its own effect.
- **Bit errors** ([`SSFNANDSimFlipBit()`](#ssfnandsimflipbit)): up to
  `SSF_NAND_SIM_MAX_ERRORS`, kept until the page's block is erased or a read fault on the page
  ends. A program of the page keeps them, as stuck bits. A read returns corrected data while
  every codeword has at most `eccBits` errors, and the raw data with the flips otherwise.
- **Deterministic:** torn content comes from a PRNG seeded with zeros at init, or by
  `SSFNANDSimSetSeed()`.
- **Counters:** an op that changes the device counts, and so does a torn erase cut of a block
  with no used page; a clean cut, or an op while off, does not. A read that returns `false` is
  not in `reads`. `sparePrograms` counts every program call given spare bytes, also one cut clean
  or made while off: the simulator stores them, [`ssfnand`](ssfnand.md) gives none, and its tests
  check that the count stays 0, as a port may ignore them.
- **Armed faults persist** through later calls and `SSFNANDSimPowerOn()` until they fire or end;
  [`SSFNANDSimDisarm()`](#ssfnandsimdisarm) ends them all. There is no snapshot call: a copy of
  the device memory holds the pages and their states, not the injected bit errors, the power
  state or what is armed.
- **Threads:** no lock; serialize the calls.
- **Not modelled.** What a real device can do and the simulator cannot:
  - ECC that corrects wrongly: a read reports `OK` or `CORRECTED` only with the data as
    programmed. Wrong data always comes with `UNCORRECTABLE`.
  - Errors that come by themselves. There is no read disturb, retention loss or wear: a page
    has bit errors only after `SSFNANDSimFlipBit()`, and a block fails only after
    `SSFNANDSimSetWorn()` or an armed failure. Erase counts change nothing.
  - A read result that changes by itself. A page reads the same until a call changes it; a
    result that comes and goes needs `SSFNANDSimReadEccFailAt()` or
    `SSFNANDSimReadFaultAt()`.
  - A cut page that reads clean erased by itself. A `CLEAN` cut leaves the page programmable
    and a `NEARLY_ERASED` one always shows 1 corrected bit, in codeword 0. Only an `ERASED`
    read fault makes a used page read all `0xFF` with `OK`.
  - A torn page that passes ECC. A torn page always reads `UNCORRECTABLE`, never `OK` or
    `CORRECTED` with part of its data.
  - A bad-block mark outside the ECC. The whole spare area is in the codewords, so a flipped
    bit of the mark byte is corrected like any other and a read never shows it.
  - Effects on neighbours. A program, cut or failure changes only its page and an erase only
    its block: no program disturb.
  - Factory marks other than `0x00` in page 0 of the block.
  - A program that fails with no effect: a `STATUS` failure lands torn and uses the page. Only a
    `PART` failure, which reports success, leaves the page as it was.
  - An erase with no effect. One that reports success always erases at least page 0 of the block. One
    that reports failure keeps each used page by a seeded draw, so a block of which nothing was
    erased cannot be asked for, and is unlikely.
  - A failure that lasts, other than a worn block: its programs land torn and its erases are left
    incomplete, and both report it. A block whose every program or erase fails late or without a
    status needs a failure armed before each op.
  - A program that clears the bit errors of its page: they stay as stuck bits until the block
    is erased.

<!-- doccheck: include ssfnandsim.h -->
```c
#define APP_BLOCKS (8u)
#define APP_PAGES (16u)
#define APP_MEM_SIZE ((APP_BLOCKS * APP_PAGES * (2048u + 64u + 1u)) + (APP_BLOCKS * 3u))

static uint8_t _appMem[APP_MEM_SIZE];
static uint8_t _appPage[2048];

/* A page cut while it programs must not be programmed again, even if it reads erased. */
bool AppCutTest(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimGeometry_t geo = { APP_BLOCKS, APP_PAGES, 2048, 64, 4, 8, 0, true };
    SSFNANDEcc_t ecc;
    uint8_t bits;

    if (SSFNANDSimMemSize(&geo) > sizeof(_appMem)) return false;
    memset(&sim, 0, sizeof(sim));
    SSFNANDSimInit(&sim, _appMem, sizeof(_appMem), &geo, NULL);
    memset(_appPage, 0x5a, sizeof(_appPage));

    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_NEARLY_ERASED);
    if (SSFNANDSimPageProgram(&sim, 0, 0, _appPage, NULL)) return false;
    SSFNANDSimPowerOn(&sim);
    if (SSFNANDSimPageRead(&sim, 0, 0, _appPage, NULL, &ecc, &bits) == false) return false;

    /* Reads erased with a correction: the next program goes to page 1 */
    if (ecc != SSF_NAND_ECC_CORRECTED) return false;
    memset(_appPage, 0x5a, sizeof(_appPage));
    if (SSFNANDSimPageProgram(&sim, 0, 1, _appPage, NULL) == false) return false;
    SSFNANDSimDeInit(&sim);
    return true;
}
```

<a id="configuration"></a>

## [↑](#ssfnandsim--strict-slc-nand-flash-simulator) Configuration

Options are in [`_opt/ssfnand_opt.h`](../../_opt/ssfnand_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_NAND_SIM_MAX_ERRORS` | `16` | Bit errors one instance tracks at once, 1 to 65535 |
| `SSF_NAND_SIM_MAX_CODEWORDS` | `16` | Most ECC codewords per page, 1 to 16 |

<a id="resources"></a>

## [↑](#ssfnandsim--strict-slc-nand-flash-simulator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.0 KB | — | 640–656 B | — |

- `SSFNANDSim_t` is caller-owned: 312 bytes at the defaults, plus the device memory
  ([`SSFNANDSimMemSize()`](#ssfnandsimmemsize)) and the optional erase-count array (4 bytes per
  block).

<a id="api-summary"></a>

## [↑](#ssfnandsim--strict-slc-nand-flash-simulator) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`size_t SSFNANDSimMemSize(geo)`](#ssfnandsimmemsize) | Device memory a geometry needs |
| [`void SSFNANDSimInit(sim, mem, memSize, geo, eraseCountsOpt)`](#ssfnandsiminit) | Create an erased device |
| [`void SSFNANDSimDeInit(sim)`](#ssfnandsimdeinit) | Release the instance |
| [`bool SSFNANDSimPageRead(ctx, block, page, dataOut, spareOut, eccOut, bitsOut)`](#ssfnandsimpageread) | Port page read |
| [`bool SSFNANDSimPageProgram(ctx, block, page, data, spare)`](#ssfnandsimpageprogram) | Port page program |
| [`bool SSFNANDSimBlockErase(ctx, block)`](#ssfnandsimblockerase) | Port block erase |
| [`void SSFNANDSimSetSeed(sim, seed, seedLen)`](#ssfnandsimsetseed) | Choose the torn-content sequence |
| [`void SSFNANDSimCutAt(sim, opIndex, kind)`](#ssfnandsimcutat) | Arm a power cut |
| [`void SSFNANDSimFailAt(sim, opIndex, kind)`](#ssfnandsimfailat) | Arm a device failure |
| [`void SSFNANDSimReadFailAt(sim, readIndex, count)`](#ssfnandsimreadfailat) | Make page reads fail |
| [`void SSFNANDSimReadEccFailAt(sim, readIndex, count)`](#ssfnandsimreadeccfailat) | Make page reads not correct |
| [`void SSFNANDSimReadFaultAt(sim, block, page, kind, count)`](#ssfnandsimreadfaultat) | Make one page read bad, or erased, a number of times |
| [`void SSFNANDSimDisarm(sim)`](#ssfnandsimdisarm) | End every armed fault |
| [`void SSFNANDSimPowerOn(sim)`](#ssfnandsimpoweron) | Restore power after a cut |
| [`bool SSFNANDSimFlipBit(sim, block, page, offset, bit)`](#ssfnandsimflipbit) | Add a bit error |
| [`void SSFNANDSimAge(sim)`](#ssfnandsimage) | Tear marginal pages |
| [`void SSFNANDSimSetFactoryBad(sim, block)`](#ssfnandsimsetfactorybad) | Mark a block factory bad |
| [`void SSFNANDSimSetWorn(sim, block)`](#ssfnandsimsetworn) | Make a block fail every op |
| [`void SSFNANDSimGetGeometry(sim, geoOut)`](#ssfnandsimgetgeometry) | Read back the geometry |
| [`void SSFNANDSimGetCounters(sim, countersOut)`](#ssfnandsimgetcounters) | Read the op counters |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFNANDEcc_t` | Enum | In [`ssfnand.h`](../../_storage/ssfnand.h): `SSF_NAND_ECC_OK` (no bit errors), `SSF_NAND_ECC_CORRECTED` (bit errors, all corrected), `SSF_NAND_ECC_UNCORRECTABLE` (the data is not good) |
| `SSF_NAND_ECC_BITS_UNKNOWN` | Define | `0xFF`: a read's corrected-bit count is not known |
| `SSFNANDSimGeometry_t` | Struct | `blockCount` (≥ 1), `pagesPerBlock` (≥ 1), `pageSize` (512 to 16384, a multiple of `codewords`), `spareSize` (a multiple of `codewords`, ≥ `codewords`), `codewords` (1 to `SSF_NAND_SIM_MAX_CODEWORDS`), `eccBits` (≥ 1), `bbmOffset` (spare byte of the bad-block mark, < `spareSize`), `isBitCountReported` (`false`: reads report `SSF_NAND_ECC_BITS_UNKNOWN`) |
| `SSFNANDSim_t` | Struct | One simulated device; caller-owned, fields private |
| `SSFNANDSimCut_t` | Enum | Power-cut kind; see the [table](#cuts) |
| `SSFNANDSimFail_t` | Enum | `SSF_NAND_SIM_FAIL_STATUS` (returns `false`; as a `TORN` cut of the op), `SSF_NAND_SIM_FAIL_LATE` (the op completes, then returns `false`; a block erased so must be erased again before a program), `SSF_NAND_SIM_FAIL_SILENT` (returns `true`; a program lands torn, an erase completes but later programs into the block land torn until it is erased again), `SSF_NAND_SIM_FAIL_PART` (returns `true`; a program has no effect but uses the page, an erase erases page 0 only and ends an incomplete erase: the other pages keep what they hold and stay used, and a program of a used one asserts unless the page reads erased, see [`SSFNANDSimPageProgram()`](#ssfnandsimpageprogram)) |
| `SSFNANDSimReadFault_t` | Enum | What a faulted read returns: `SSF_NAND_SIM_READ_FAULT_ECC` (`UNCORRECTABLE`, the data with the page's bit errors), `SSF_NAND_SIM_READ_FAULT_ERASED` (all `0xFF` with `OK`, as a clean erased page) |
| `SSFNANDSimCounters_t` | Struct | `reads`, `programs`, `erases`, `corrected` (reads that reported `CORRECTED`), `uncorrectable` (reads that reported `UNCORRECTABLE`), `sparePrograms` (programs given spare bytes) |

<a id="function-reference"></a>

## [↑](#ssfnandsim--strict-slc-nand-flash-simulator) Function Reference

<a id="ssfnandsimmemsize"></a>

### [↑](#functions) [`size_t SSFNANDSimMemSize()`](#functions)

```c
size_t SSFNANDSimMemSize(const SSFNANDSimGeometry_t *geo);
```

Returns the device memory a geometry needs: per page its data, spare and 1 state byte, plus 3
bytes per block.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `geo` | in | `const SSFNANDSimGeometry_t *` | Valid geometry. Non-`NULL`. |

**Returns:** the size in bytes.

<a id="ssfnandsiminit"></a>

### [↑](#functions) [`void SSFNANDSimInit()`](#functions)

```c
void SSFNANDSimInit(SSFNANDSim_t *sim, uint8_t *mem, size_t memSize,
                    const SSFNANDSimGeometry_t *geo, uint32_t *eraseCountsOpt);
```

Creates an erased device over `mem`: every page `0xFF` and programmable, no bad blocks, power
on, no faults armed, counters zero.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | out | `SSFNANDSim_t *` | Instance. Non-`NULL`, not initialized: zeroed before its first Init (Init reads it to trap a second one). |
| `mem` | in-out | `uint8_t *` | Device memory. Non-`NULL`. |
| `memSize` | in | `size_t` | At least `SSFNANDSimMemSize(geo)` |
| `geo` | in | `const SSFNANDSimGeometry_t *` | Valid geometry; copied. Non-`NULL`. |
| `eraseCountsOpt` | in-out | `uint32_t *` | Per-block erase counts (`blockCount` entries, caller zeroes). May be `NULL`. |

**Returns:** nothing.

<a id="ssfnandsimdeinit"></a>

### [↑](#functions) [`void SSFNANDSimDeInit()`](#functions)

```c
void SSFNANDSimDeInit(SSFNANDSim_t *sim);
```

Deinitializes the instance; device memory is untouched.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |

**Returns:** nothing.

<a id="ssfnandsimpageread"></a>

### [↑](#functions) [`bool SSFNANDSimPageRead()`](#functions)

```c
bool SSFNANDSimPageRead(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut,
                        uint8_t *spareOut, SSFNANDEcc_t *eccOut, uint8_t *bitsOut);
```

Port page read. Reads any page, including those of bad blocks (the layer reads the mark).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFNANDSim_t *` |
| `block` | in | `uint16_t` | Less than `blockCount` |
| `page` | in | `uint16_t` | Less than `pagesPerBlock` |
| `dataOut` | out | `uint8_t *` | `pageSize` bytes of data. May be `NULL` if `spareOut` is not. |
| `spareOut` | out | `uint8_t *` | `spareSize` bytes of spare. May be `NULL` if `dataOut` is not. |
| `eccOut` | out | `SSFNANDEcc_t *` | ECC result. Non-`NULL`. |
| `bitsOut` | out | `uint8_t *` | Bit errors corrected in the worst codeword: 0 when `OK`, `SSF_NAND_ECC_BITS_UNKNOWN` when `UNCORRECTABLE` or not reported. May be `NULL`. |

**Returns:** `true` if read; `false`, not counted, while off or in a read outage
([`SSFNANDSimReadFailAt()`](#ssfnandsimreadfailat)): the outputs then hold values that are not the
page's ([Notes](#notes)).

<a id="ssfnandsimpageprogram"></a>

### [↑](#functions) [`bool SSFNANDSimPageProgram()`](#functions)

```c
bool SSFNANDSimPageProgram(void *ctx, uint16_t block, uint16_t page, const uint8_t *data,
                           const uint8_t *spare);
```

Port page program, under the [strict rules](#notes). A free page last read `UNCORRECTABLE` for its
bit errors traps, as one already used: the layer above must not program a page that it read as
not clean erased. A page that read `CORRECTED` is clean erased, all `0xFF`. It programs, as does
one whose bit errors no read showed; the call returns `true` and the page keeps the errors: it then reads `CORRECTED` or `UNCORRECTABLE` by their count, so the layer above must read
back what it programs.

A used page is reached after an erase of its block that failed `PART`, or as the last page used
of its block: every other erase frees the pages, and any other used page is below the last one
used, which traps. Such a page traps unless it reads erased, in one of two ways (the last page
used: only the first):

- **Nearly erased**: left so by a program cut of kind `NEARLY_ERASED`, or by an erase cut of
  kind `NEARLY_ERASED` or `MARGINAL`. It reads all `0xFF` with 1 bit corrected and holds
  nothing. The program is as one of an erased page: with nothing armed it lands whole and the
  page then reads `OK`.
- **Hidden**: a page that holds something, whose last read was an `ERASED` read fault
  ([`SSFNANDSimReadFaultAt()`](#ssfnandsimreadfaultat)). The program lands torn over what the
  page holds and the page then reads `UNCORRECTABLE`, whatever is armed but a `CLEAN` cut or a
  `PART` failure, which have no effect. The call returns what it would for an erased page:
  `true` with nothing armed. A read that shows what the page holds ends this: the program
  traps again.

Either way the page is used again and a second program of it traps.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFNANDSim_t *` |
| `block` | in | `uint16_t` | Less than `blockCount`; not factory bad; last erase complete |
| `page` | in | `uint16_t` | Less than `pagesPerBlock`; above every used page of the block, or after an erase that failed `PART` not used unless it reads erased; not read `UNCORRECTABLE` with injected bit errors since the block's erase |
| `data` | in | `const uint8_t *` | `pageSize` bytes. Non-`NULL`. |
| `spare` | in | `const uint8_t *` | `spareSize` bytes with `0xFF` at `bbmOffset`, or `NULL` for all `0xFF` |

**Returns:** `true` if the device reports success (also on a `SILENT` or `PART` failure); `false` on a
cut, a `STATUS` or `LATE` failure, a worn block with no failure armed for the op, or while off.

<a id="ssfnandsimblockerase"></a>

### [↑](#functions) [`bool SSFNANDSimBlockErase()`](#functions)

```c
bool SSFNANDSimBlockErase(void *ctx, uint16_t block);
```

Port block erase: every page `0xFF` and programmable from page 0, bit errors cleared, erase
count incremented.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFNANDSim_t *` |
| `block` | in | `uint16_t` | Less than `blockCount`; not factory bad |

**Returns:** `true` if the device reports success (also on a `SILENT` or `PART` failure); `false` on a
cut, a `STATUS` or `LATE` failure, a worn block with no failure armed for the op, or while off.

<a id="ssfnandsimsetseed"></a>

### [↑](#functions) [`void SSFNANDSimSetSeed()`](#functions)

```c
void SSFNANDSimSetSeed(SSFNANDSim_t *sim, const uint8_t *seed, size_t seedLen);
```

Reseeds the generator behind torn content and incomplete erases.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `seed` | in | `const uint8_t *` | Seed. Non-`NULL`. |
| `seedLen` | in | `size_t` | `SSF_PRNG_ENTROPY_SIZE` |

**Returns:** nothing.

<a id="ssfnandsimcutat"></a>

### [↑](#functions) [`void SSFNANDSimCutAt()`](#functions)

```c
void SSFNANDSimCutAt(SSFNANDSim_t *sim, uint32_t opIndex, SSFNANDSimCut_t kind);
```

Arms a power cut; it replaces any cut already armed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `opIndex` | in | `uint32_t` | Ops to let through first; 0 cuts the next op |
| `kind` | in | `SSFNANDSimCut_t` | Cut kind ([table](#cuts)) |

**Returns:** nothing.

<a id="ssfnandsimfailat"></a>

### [↑](#functions) [`void SSFNANDSimFailAt()`](#functions)

```c
void SSFNANDSimFailAt(SSFNANDSim_t *sim, uint32_t opIndex, SSFNANDSimFail_t kind);
```

Arms a one-time device failure; it replaces any failure already armed. The device stays on. A
cut on the same op wins and the failure is spent; the failure wins over a worn block.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `opIndex` | in | `uint32_t` | Ops to let through first; 0 fails the next op |
| `kind` | in | `SSFNANDSimFail_t` | Failure kind ([Definitions](#definitions)) |

**Returns:** nothing.

<a id="ssfnandsimreadfailat"></a>

### [↑](#functions) [`void SSFNANDSimReadFailAt()`](#functions)

```c
void SSFNANDSimReadFailAt(SSFNANDSim_t *sim, uint32_t readIndex, uint32_t count);
```

Arms a read outage; it replaces any already armed. Programs and erases go on as before.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `readIndex` | in | `uint32_t` | Page reads to let through first; 0 fails the next read |
| `count` | in | `uint32_t` | Page reads that then return `false`; 0 disarms |

**Returns:** nothing.

<a id="ssfnandsimreadeccfailat"></a>

### [↑](#functions) [`void SSFNANDSimReadEccFailAt()`](#functions)

```c
void SSFNANDSimReadEccFailAt(SSFNANDSim_t *sim, uint32_t readIndex, uint32_t count);
```

Arms a run of reads that report `SSF_NAND_ECC_UNCORRECTABLE` and return wrong bits, whatever
the page holds; it replaces any already armed. The pages are not changed and read as before
once the run ends. The reads are counted, as `reads` and as `uncorrectable`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `readIndex` | in | `uint32_t` | Page reads to let through first; 0 takes the next read |
| `count` | in | `uint32_t` | Page reads that then do not correct; 0 disarms |

**Returns:** nothing.

<a id="ssfnandsimreadfaultat"></a>

### [↑](#functions) [`void SSFNANDSimReadFaultAt()`](#functions)

```c
void SSFNANDSimReadFaultAt(SSFNANDSim_t *sim, uint16_t block, uint16_t page,
                           SSFNANDSimReadFault_t kind, uint32_t count);
```

Arms a read fault on one page: its next `count` reads are of `kind`, then it reads what it
holds. An `ECC` read reports `SSF_NAND_ECC_UNCORRECTABLE` and returns the page with its bit
errors ([`SSFNANDSimFlipBit()`](#ssfnandsimflipbit)), or as stored if it has none; it counts
as `reads` and as `uncorrectable`. An `ERASED` read returns all `0xFF` with `SSF_NAND_ECC_OK`
and 0 bits, whatever the page holds and whatever else is armed; it counts as `reads` only, and
the page stays used: after an erase that failed `PART`, a program of it while its last read
was such a read lands torn ([`SSFNANDSimPageProgram()`](#ssfnandsimpageprogram)). When the fault ends the page's bit errors are forgotten. Only reads that
return `true` count. A program of the page or an erase of its block does not end the fault.
One fault at a time: arming ends the fault already armed, on whatever page. Tests a page that
reads bad, or erased, at one mount and good at the next.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `block` | in | `uint16_t` | Less than `blockCount` |
| `page` | in | `uint16_t` | Less than `pagesPerBlock` |
| `kind` | in | `SSFNANDSimReadFault_t` | `SSF_NAND_SIM_READ_FAULT_ECC` or `SSF_NAND_SIM_READ_FAULT_ERASED` |
| `count` | in | `uint32_t` | Reads of the page that are faulted; 0 ends a fault now, and the page's bit errors are forgotten |

**Returns:** nothing.

<a id="ssfnandsimdisarm"></a>

### [↑](#functions) [`void SSFNANDSimDisarm()`](#functions)

```c
void SSFNANDSimDisarm(SSFNANDSim_t *sim);
```

Ends every armed cut, failure, read failure and read fault: none of them fires. The contents, the
power state and bad or worn blocks stay; the page a read fault was armed on loses its bit errors,
as when that fault ends by itself.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |

**Returns:** nothing.

<a id="ssfnandsimpoweron"></a>

### [↑](#functions) [`void SSFNANDSimPowerOn()`](#functions)

```c
void SSFNANDSimPowerOn(SSFNANDSim_t *sim);
```

Restores power after a cut; contents are as the cut left them.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |

**Returns:** nothing.

<a id="ssfnandsimflipbit"></a>

### [↑](#functions) [`bool SSFNANDSimFlipBit()`](#functions)

```c
bool SSFNANDSimFlipBit(SSFNANDSim_t *sim, uint16_t block, uint16_t page, uint16_t offset,
                       uint8_t bit);
```

Adds a bit error (read disturb, retention) that counts against its codeword on every read. The
same bit again is still one error. A free page whose last read was `UNCORRECTABLE` for its errors
may not be programmed until its block is erased, a read fault on the page ends or it reads
`CORRECTED`; a program of a page not read so keeps the errors.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `block` | in | `uint16_t` | Less than `blockCount` |
| `page` | in | `uint16_t` | Less than `pagesPerBlock` |
| `offset` | in | `uint16_t` | Byte in the data (0 to `pageSize - 1`), then the spare |
| `bit` | in | `uint8_t` | 0 to 7 |

**Returns:** `true` if added or already there; `false` if `SSF_NAND_SIM_MAX_ERRORS` are
tracked.

<a id="ssfnandsimage"></a>

### [↑](#functions) [`void SSFNANDSimAge()`](#functions)

```c
void SSFNANDSimAge(SSFNANDSim_t *sim);
```

Ages the device: every page a `MARGINAL` cut left is torn, as by a `TORN` cut. A seeded part
of its bits goes back to 1 and it reads uncorrectable, with data that is not what was
programmed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |

**Returns:** nothing.

<a id="ssfnandsimsetfactorybad"></a>

### [↑](#functions) [`void SSFNANDSimSetFactoryBad()`](#functions)

```c
void SSFNANDSimSetFactoryBad(SSFNANDSim_t *sim, uint16_t block);
```

Marks a block factory bad: `0x00` at `bbmOffset` in page 0's spare. A program or erase of it
then asserts.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `block` | in | `uint16_t` | Less than `blockCount` |

**Returns:** nothing.

<a id="ssfnandsimsetworn"></a>

### [↑](#functions) [`void SSFNANDSimSetWorn()`](#functions)

```c
void SSFNANDSimSetWorn(SSFNANDSim_t *sim, uint16_t block);
```

Wears a block out: from now on every program lands torn and every erase is left incomplete,
and both return `false`. After the block's first such erase a program of it traps, as after any
erase that did not finish. An op a failure is armed for takes the failure's effect instead.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFNANDSim_t *` | Initialized instance |
| `block` | in | `uint16_t` | Less than `blockCount` |

**Returns:** nothing.

<a id="ssfnandsimgetgeometry"></a>

### [↑](#functions) [`void SSFNANDSimGetGeometry()`](#functions)

```c
void SSFNANDSimGetGeometry(const SSFNANDSim_t *sim, SSFNANDSimGeometry_t *geoOut);
```

Copies the geometry.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFNANDSim_t *` | Initialized instance |
| `geoOut` | out | `SSFNANDSimGeometry_t *` | Geometry. Non-`NULL`. |

**Returns:** nothing.

<a id="ssfnandsimgetcounters"></a>

### [↑](#functions) [`void SSFNANDSimGetCounters()`](#functions)

```c
void SSFNANDSimGetCounters(const SSFNANDSim_t *sim, SSFNANDSimCounters_t *countersOut);
```

Copies the op counters.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFNANDSim_t *` | Initialized instance |
| `countersOut` | out | `SSFNANDSimCounters_t *` | Counters. Non-`NULL`. |

**Returns:** nothing.
