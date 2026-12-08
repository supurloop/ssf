# ssffssim — Strict NOR Flash Simulator

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A RAM-backed NOR flash device for host builds and tests of [`ssffs`](ssffs.md) and
[`ssffsr`](ssffsr.md). It enforces the
rules of real NOR strictly: a program can only clear bits, and only in units that are fully
erased. It asserts on any misaligned, out-of-range or repeated program, so file system bugs that
a plain RAM buffer would hide fail at once. It counts reads, programs and erases, and injects
faults: power cuts (clean, torn or sparse), device failures, bit decay and unreadable units. With
`SSF_FS_ENABLE_STORAGE_SIM` set to `1` (the default) it is the port of `ssffs`, and with
`SSF_FSR_ENABLE_STORAGE_SIM` set to `1` (the default) that of `ssffsr`.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h) (aggregated through `ssfoptions.h`)
- [`ssfprng`](../_crypto/ssfprng.md): seeded bit patterns for torn operations

<a id="notes"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Notes

- **Purpose.** Host builds, unit tests and volume sizing. It is not a target port. On a target,
  set `SSF_FS_ENABLE_STORAGE_SIM` (or `SSF_FSR_ENABLE_STORAGE_SIM`) to `0` and write a port
  (see [ssffs Porting](ssffs.md#porting) and [ssffsr Porting](ssffsr.md#porting)).
- **Instances.** Each `SSFFSSim_t` simulates one device over caller-owned memory and is the
  `ctx` passed to `SSFFSFormat()` and `SSFFSMount()` (or `SSFFSRFormat()` and
  `SSFFSRMount()`). Each module checks that the instance's sector size and program unit
  match its build and that it holds enough sectors.
- **Strict rules (DBC asserts).** Reads, programs and erases must lie inside the device. A
  program must start and end on a program-unit boundary, and every byte it touches must read
  `0xFF` (or have decayed from it, see below), so a unit is programmed at most once between
  erases. Erases are whole sectors at
  sector-aligned offsets. There are no pages: a program may be any length.
- **Ops.** A *program/erase op* is one `SSFFSSimProgram()` or `SSFFSSimErase()` call. Fault
  hooks count these ops, not reads.
- **Power cut.** `SSFFSSimCutAt()` arms a cut at the n-th op from now (0 = the next). There are
  three kinds:
  - A clean cut leaves the device unchanged.
  - A torn cut applies a seeded, random part of the op: a program clears about half of the
    bits it would clear, and an erase sets about half of the sector's 0 bits to 1.
  - A sparse cut is an op cut just after it started. A program clears at most one of the bits
    it would clear per 64 bytes, and an erase sets one bit to 1 per 64 bytes. A sparse erase
    can leave a sector whose header still reads as valid.

  The cut op returns `false` and the device stays powered off: every read, program and erase then
  returns `false` with no effect until `SSFFSSimPowerOn()`. Contents survive power-off.

  A cut that no op reaches stays armed and keeps counting down through later calls, until it
  fires or another `SSFFSSimCutAt()` replaces it. `sim->isCutArmed` reads `false` once it has
  fired. A sweep that ends when the op under test completes should clear a leftover cut, for
  example by arming one at `UINT32_MAX`, before it goes on using the device.
- **Device failure.** `SSFFSSimFailAt()` makes the n-th op from now return `false` with no
  effect, and leaves power on. A cut armed for the same op wins. A failure no op reaches stays armed
  in the same way (`sim->isFailArmed`).
- **Decay and read errors.** `SSFFSSimFlipBit()` inverts one stored bit (charge loss, a
  disturbed cell). A program may land on an erased byte that decayed; the instance tracks up
  to `SSF_FS_SIM_MAX_DECAYED` (8) such bytes until they are programmed or their sector is
  erased. `SSFFSSimSetUnreadable()` makes every read that touches a program unit fail,
  like an uncorrectable ECC error, until its sector is erased.
- **Determinism.** Torn patterns come from a PRNG seeded with zeros at `SSFFSSimInit()`;
  `SSFFSSimSetSeed()` picks another sequence. A run is fully reproducible from its seed and op
  indexes.
- **Counters.** Reads, bytes read, programs, bytes programmed and erases since init or the
  last `SSFFSSimResetCounters()`. A torn or sparse op counts; a clean cut, a failure and an op while
  powered off do not. Per-sector erase counts accumulate in an optional caller array.
- **Threads.** An instance has no lock. `ssffs` and `ssffsr` call it under the volume lock,
  so one volume per instance is safe; for two volumes on one instance, or test code driving
  the hooks from another thread, serialize the calls.

<!-- doccheck: include ssffs.h ssffssim.h -->
```c
#define APP_SECTORS (4u)

static uint8_t _appMem[APP_SECTORS * SSF_FS_SECTOR_SIZE];

/* A replace cut at every op leaves the file with its old or its new content, never neither. */
bool AppCutTest(void)
{
    static const uint8_t oldData[] = "old";
    static const uint8_t newData[] = "new!";
    SSFFSSim_t sim;
    SSFFSVol_t vol;
    uint8_t buf[8];
    size_t len;
    uint32_t op;
    bool isDone = false;

    memset(&sim, 0, sizeof(sim));
    SSFFSSimInit(&sim, _appMem, sizeof(_appMem), APP_SECTORS, SSF_FS_SECTOR_SIZE,
                 SSF_FS_PROGRAM_UNIT, NULL);
    if (SSFFSFormat(&sim, APP_SECTORS, NULL, 0, NULL) == false) return false;
    memset(&vol, 0, sizeof(vol));
    if (SSFFSMount(&vol, &sim, APP_SECTORS, NULL, 0, NULL) == false) return false;
    if (SSFFSWriteFile(&vol, "f", oldData, sizeof(oldData), NULL) == false) return false;

    for (op = 0; isDone == false; op++)
    {
        SSFFSSimCutAt(&sim, op, SSF_FS_SIM_CUT_TORN);
        isDone = SSFFSWriteFile(&vol, "f", newData, sizeof(newData), NULL);

        /* Reboot: power on, mount again and check */
        SSFFSSimPowerOn(&sim);
        SSFFSUnmount(&vol);
        if (SSFFSMount(&vol, &sim, APP_SECTORS, NULL, 0, NULL) == false) return false;
        if (SSFFSReadFile(&vol, "f", buf, sizeof(buf), &len, NULL) == false) return false;
        if ((len != sizeof(oldData)) && (len != sizeof(newData))) return false;
        if (isDone == false) SSFFSWriteFile(&vol, "f", oldData, sizeof(oldData), NULL);
    }
    SSFFSUnmount(&vol);
    SSFFSSimDeInit(&sim);
    return true;
}
```

<a id="configuration"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Configuration

Options live in [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FS_ENABLE_STORAGE_SIM` | `1` | `1` makes the simulator `ssffs`'s port. The module itself always compiles. |
| `SSF_FSR_ENABLE_STORAGE_SIM` | `1` | `1` makes the simulator `ssffsr`'s port (an `ssffsr` option, in [`_opt/ssffsr_opt.h`](../../_opt/ssffsr_opt.h)). |
| `SSF_FS_SIM_MAX_UNREADABLE` | `8` | Units one instance can mark unreadable at once, 1 to 255. |

<a id="resources"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.0 KB | — | 580–600 B | — |

- No levers.
- Peak stack is reached in `SSFFSSimProgram()` drawing a torn pattern from `ssfprng`.
- `SSFFSSim_t` is caller-owned: 208 bytes on Cortex-M4 with the default
  `SSF_FS_SIM_MAX_UNREADABLE`, plus the device memory (`sectorCount x sectorSize`) and the
  optional erase-count array (4 bytes per sector).

<a id="api-summary"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFFSSim_t` | Struct | One simulated device; caller-owned, fields private |
| `SSFFSSimCut_t` | Enum | `SSF_FS_SIM_CUT_CLEAN` (no effect), `SSF_FS_SIM_CUT_TORN` (partial, seeded effect) or `SSF_FS_SIM_CUT_SPARSE` (one seeded bit per 64 bytes) |
| `SSFFSSimCounters_t` | Struct | `reads`, `bytesRead`, `programs`, `bytesProgrammed`, `erases` |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#notes) | [`void SSFFSSimInit(sim, mem, memSize, sectorCount, sectorSize, programUnit, eraseCountsOpt)`](#ssffssiminit) | Create an erased device |
| [e.g.](#notes) | [`void SSFFSSimDeInit(sim)`](#ssffssimdeinit) | Release the instance |
| | [`bool SSFFSSimRead(ctx, offset, buf, len)`](#ssffssimread) | Port read |
| | [`bool SSFFSSimProgram(ctx, offset, data, len)`](#ssffssimprogram) | Port program |
| | [`bool SSFFSSimErase(ctx, offset)`](#ssffssimerase) | Port erase |
| | [`void SSFFSSimSetSeed(sim, seed, seedLen)`](#ssffssimsetseed) | Choose the torn-pattern sequence |
| [e.g.](#notes) | [`void SSFFSSimCutAt(sim, opIndex, kind)`](#ssffssimcutat) | Arm a power cut |
| | [`void SSFFSSimFailAt(sim, opIndex)`](#ssffssimfailat) | Arm a device failure |
| [e.g.](#notes) | [`void SSFFSSimPowerOn(sim)`](#ssffssimpoweron) | Restore power after a cut |
| | [`void SSFFSSimFlipBit(sim, offset, bit)`](#ssffssimflipbit) | Invert a stored bit |
| | [`bool SSFFSSimSetUnreadable(sim, offset)`](#ssffssimsetunreadable) | Make a unit fail reads |
| | [`void SSFFSSimGetGeometry(sim, sectorCount, sectorSize, programUnit)`](#ssffssimgetgeometry) | Read back the geometry |
| [e.g.](#ssffssimgetcounters) | [`void SSFFSSimGetCounters(sim, counters)`](#ssffssimgetcounters) | Read the op counters |
| | [`void SSFFSSimResetCounters(sim)`](#ssffssimresetcounters) | Zero the op counters |

<a id="function-reference"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Function Reference

<a id="ssffssiminit"></a>

### [↑](#functions) [`void SSFFSSimInit()`](#functions)

```c
void SSFFSSimInit(SSFFSSim_t *sim, uint8_t *mem, size_t memSize, uint16_t sectorCount,
                  size_t sectorSize, size_t programUnit, uint32_t *eraseCountsOpt);
```

Initializes a device over `mem` and erases it to `0xFF`. Power is on, no faults are armed,
counters are zero and the torn-pattern seed is all zeros.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | out | `SSFFSSim_t *` | Instance. Must not be `NULL` or already initialized. |
| `mem` | in-out | `uint8_t *` | Device memory. Must not be `NULL`. |
| `memSize` | in | `size_t` | At least `sectorCount x sectorSize`. |
| `sectorCount` | in | `uint16_t` | At least 1. |
| `sectorSize` | in | `size_t` | A multiple of `programUnit`; `sectorCount x sectorSize` must fit 32 bits. |
| `programUnit` | in | `size_t` | 1, 2, 4, 8 or 16. |
| `eraseCountsOpt` | in-out | `uint32_t *` | `sectorCount` counters, each incremented by an erase of its sector; the caller zeroes them. May be `NULL`. |

**Returns:** Nothing.

<a id="ssffssimdeinit"></a>

### [↑](#functions) [`void SSFFSSimDeInit()`](#functions)

```c
void SSFFSSimDeInit(SSFFSSim_t *sim);
```

Deinitializes the instance; the device memory is left as it is.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |

**Returns:** Nothing.

<a id="ssffssimread"></a>

### [↑](#functions) [`bool SSFFSSimRead()`](#functions)

```c
bool SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len);
```

Port read, the `SSF_FS_PORT_READ` of `ssffs` and `SSF_FSR_PORT_READ` of `ssffsr`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *`. |
| `offset` | in | `uint32_t` | Byte offset in the device. |
| `buf` | out | `uint8_t *` | Receives `len` bytes. Must not be `NULL`. |
| `len` | in | `size_t` | At least 1; `offset + len` within the device. |

**Returns:** `true` if read. `false` while powered off or if the range touches an unreadable
unit (`buf` is then unchanged).

<a id="ssffssimprogram"></a>

### [↑](#functions) [`bool SSFFSSimProgram()`](#functions)

```c
bool SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
```

Port program, the `SSF_FS_PORT_PROGRAM` of `ssffs` and `SSF_FSR_PORT_PROGRAM` of `ssffsr`. Asserts unless `offset` and `len` are
program-unit multiples inside the device and every byte in the range reads `0xFF` or holds a
bit that `SSFFSSimFlipBit()` cleared. Programming only clears bits, as on NOR: a decayed 0
stays 0, so the read-back differs from `data`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *`. |
| `offset` | in | `uint32_t` | Byte offset in the device. |
| `data` | in | `const uint8_t *` | Bytes to program. Must not be `NULL`. |
| `len` | in | `size_t` | At least 1. |

**Returns:** `true` if programmed. `false` on an armed cut (torn or sparse: partly programmed), an armed
failure (no effect) or while powered off (no effect).

<a id="ssffssimerase"></a>

### [↑](#functions) [`bool SSFFSSimErase()`](#functions)

```c
bool SSFFSSimErase(void *ctx, uint32_t offset);
```

Port erase, the `SSF_FS_PORT_ERASE` of `ssffs` and `SSF_FSR_PORT_ERASE` of `ssffsr`: sets the sector to `0xFF` and clears its
unreadable marks.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *`. |
| `offset` | in | `uint32_t` | Sector-aligned byte offset in the device. |

**Returns:** `true` if erased. `false` on an armed cut (torn or sparse: partly erased), an armed failure
or while powered off (no effect).

<a id="ssffssimsetseed"></a>

### [↑](#functions) [`void SSFFSSimSetSeed()`](#functions)

```c
void SSFFSSimSetSeed(SSFFSSim_t *sim, const uint8_t *seed, size_t seedLen);
```

Restarts the torn-pattern generator from `seed`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |
| `seed` | in | `const uint8_t *` | Seed bytes. Must not be `NULL`. |
| `seedLen` | in | `size_t` | `SSF_PRNG_ENTROPY_SIZE`. |

**Returns:** Nothing.

<a id="ssffssimcutat"></a>

### [↑](#functions) [`void SSFFSSimCutAt()`](#functions)

```c
void SSFFSSimCutAt(SSFFSSim_t *sim, uint32_t opIndex, SSFFSSimCut_t kind);
```

Arms a power cut at the `opIndex`-th program/erase op from now, replacing any cut already
armed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |
| `opIndex` | in | `uint32_t` | 0 = the next op. |
| `kind` | in | `SSFFSSimCut_t` | `SSF_FS_SIM_CUT_CLEAN`, `SSF_FS_SIM_CUT_TORN` or `SSF_FS_SIM_CUT_SPARSE`. |

**Returns:** Nothing.

<a id="ssffssimfailat"></a>

### [↑](#functions) [`void SSFFSSimFailAt()`](#functions)

```c
void SSFFSSimFailAt(SSFFSSim_t *sim, uint32_t opIndex);
```

Arms a device failure: the `opIndex`-th program/erase op from now returns `false` with no
effect. Power stays on.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |
| `opIndex` | in | `uint32_t` | 0 = the next op. |

**Returns:** Nothing.

<a id="ssffssimpoweron"></a>

### [↑](#functions) [`void SSFFSSimPowerOn()`](#functions)

```c
void SSFFSSimPowerOn(SSFFSSim_t *sim);
```

Restores power after a cut. Device contents are kept.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |

**Returns:** Nothing.

<a id="ssffssimflipbit"></a>

### [↑](#functions) [`void SSFFSSimFlipBit()`](#functions)

```c
void SSFFSSimFlipBit(SSFFSSim_t *sim, uint32_t offset, uint8_t bit);
```

Inverts one stored bit, simulating decay. Not an op; works while powered off. Asserts if a
1 -> 0 flip would track a ninth decayed byte (`SSF_FS_SIM_MAX_DECAYED`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |
| `offset` | in | `uint32_t` | Byte offset in the device. |
| `bit` | in | `uint8_t` | 0 to 7. |

**Returns:** Nothing.

<a id="ssffssimsetunreadable"></a>

### [↑](#functions) [`bool SSFFSSimSetUnreadable()`](#functions)

```c
bool SSFFSSimSetUnreadable(SSFFSSim_t *sim, uint32_t offset);
```

Makes reads that touch the program unit holding `offset` fail until its sector is erased.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |
| `offset` | in | `uint32_t` | Byte offset in the device. |

**Returns:** `true` if the unit is now (or was already) unreadable. `false` if
`SSF_FS_SIM_MAX_UNREADABLE` units are already marked.

<a id="ssffssimgetgeometry"></a>

### [↑](#functions) [`void SSFFSSimGetGeometry()`](#functions)

```c
void SSFFSSimGetGeometry(const SSFFSSim_t *sim, uint16_t *sectorCount, size_t *sectorSize,
                         size_t *programUnit);
```

Returns the geometry given to `SSFFSSimInit()`; `ssffs` and `ssffsr` use it to check their
builds.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFFSSim_t *` | An initialized instance. |
| `sectorCount` | out | `uint16_t *` | Receives the sector count. Must not be `NULL`. |
| `sectorSize` | out | `size_t *` | Receives the sector size. Must not be `NULL`. |
| `programUnit` | out | `size_t *` | Receives the program unit. Must not be `NULL`. |

**Returns:** Nothing.

<a id="ssffssimgetcounters"></a>

### [↑](#functions) [`void SSFFSSimGetCounters()`](#functions)

```c
void SSFFSSimGetCounters(const SSFFSSim_t *sim, SSFFSSimCounters_t *counters);
```

Copies the op counters.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFFSSim_t *` | An initialized instance. |
| `counters` | out | `SSFFSSimCounters_t *` | Receives the counters. Must not be `NULL`. |

**Returns:** Nothing.

<!-- doccheck: include ssffs.h ssffssim.h -->
```c
/* True if writing the same data again programmed and erased nothing. */
bool AppNoWear(SSFFSSim_t *sim, SSFFSVol_t *vol, const uint8_t *data, size_t len)
{
    SSFFSSimCounters_t counters;

    SSFFSSimResetCounters(sim);
    if (SSFFSWriteFile(vol, "app.cfg", data, len, NULL) == false) return false;
    SSFFSSimGetCounters(sim, &counters);
    return (counters.programs == 0) && (counters.erases == 0);
}
```

<a id="ssffssimresetcounters"></a>

### [↑](#functions) [`void SSFFSSimResetCounters()`](#functions)

```c
void SSFFSSimResetCounters(SSFFSSim_t *sim);
```

Zeroes the op counters. Per-sector erase counts are kept.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | An initialized instance. |

**Returns:** Nothing.
