# ssffssim — Strict NOR Flash Simulator

[SSF](../../README.md) | [Storage](../../_storage/README.md)

A RAM-backed NOR flash simulator for host builds and tests of [`ssffs`](ssffs.md) and
[`ssffsr`](ssffsr.md). It asserts on any write real NOR would reject, counts operations, and
injects power cuts, device failures, bit decay and read errors.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Dependencies

- [`ssfport.h`](../../ssfport.h), [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h)
- [`ssfprng`](../_crypto/ssfprng.md): seeded bit patterns for torn operations

<a id="notes"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Notes

- **Host only**, not a target port; on a target write a port
  ([ssffs Porting](ssffs.md#porting), [ssffsr Porting](ssffsr.md#porting)).
- **Instance:** each `SSFFSSim_t` is one device over caller-owned memory, passed as the `ctx`
  of `SSFFSFormat()`/`SSFFSMount()` (or the `ssffsr` equivalents), which check that its
  geometry matches their build.
- **Strict rules (trap via `SSF_REQUIRE`):** accesses stay inside the device; programs are
  program-unit aligned in offset and length and touch only `0xFF` (or decayed) bytes; erases
  are whole, aligned sectors. No pages: a program may be any length.
- **Op:** one `SSFFSSimProgram()` or `SSFFSSimErase()` call. Fault hooks count ops, not reads.
- **Power cuts** ([`SSFFSSimCutAt()`](#ssffssimcutat)), by kind:

  <a id="cuts"></a>

  | Kind | Program | Erase |
  |------|---------|-------|
  | `SSF_FS_SIM_CUT_CLEAN` | No effect | No effect |
  | `SSF_FS_SIM_CUT_TORN` | Clears a seeded random subset (about half) of the bits it would clear | Sets about half of the sector's 0 bits to 1 |
  | `SSF_FS_SIM_CUT_SPARSE` | Clears at most one of those bits per 64 bytes | Sets one bit per 64 bytes; the header may still read as valid |

  The cut op returns `false` and the device stays off (every op and read returns `false`, no
  effect) until `SSFFSSimPowerOn()`; contents survive.
- **Armed faults persist:** a cut or failure no op reaches keeps counting down through later
  calls (`sim->isCutArmed`, `sim->isFailArmed`). After a sweep, clear a leftover cut, e.g. by
  arming one at `UINT32_MAX`. A cut wins over a failure on the same op.
- **Decay:** a program may land on an erased byte that decayed (up to 8 tracked,
  `SSF_FS_SIM_MAX_DECAYED`).
- **Deterministic:** torn patterns come from a PRNG seeded with zeros at init, or by
  `SSFFSSimSetSeed()`; a run is reproducible from its seed and op indexes.
- **Counters:** a torn or sparse op counts; a clean cut, a failure, or an op while off does not.
- **Threads:** no lock. One `ssffs`/`ssffsr` volume per instance is safe (the volume lock
  covers it); otherwise serialize the calls.

<!-- doccheck: include ssffs.h ssffssim.h -->
```c
#define APP_SECTORS (4u)

static uint8_t _appMem[APP_SECTORS * SSF_FS_SECTOR_SIZE];

/* A replace cut at every op leaves the old or the new content. */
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

Options are in [`_opt/ssffs_opt.h`](../../_opt/ssffs_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_FS_ENABLE_STORAGE_SIM` | `1` | `1` makes the simulator `ssffs`'s port; the module always compiles |
| `SSF_FSR_ENABLE_STORAGE_SIM` | `1` | `1` makes the simulator `ssffsr`'s port ([`_opt/ssffsr_opt.h`](../../_opt/ssffsr_opt.h)) |
| `SSF_FS_SIM_MAX_UNREADABLE` | `8` | Units one instance can mark unreadable at once, 1 to 255 |

<a id="resources"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.0 KB | — | 580–600 B | — |

- `SSFFSSim_t` is caller-owned: 208 bytes, plus the device memory and the optional
  erase-count array (4 bytes per sector).

<a id="api-summary"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFFSSimInit(sim, mem, memSize, sectorCount, sectorSize, programUnit, eraseCountsOpt)`](#ssffssiminit) | Create an erased device |
| [`void SSFFSSimDeInit(sim)`](#ssffssimdeinit) | Release the instance |
| [`bool SSFFSSimRead(ctx, offset, buf, len)`](#ssffssimread) | Port read |
| [`bool SSFFSSimProgram(ctx, offset, data, len)`](#ssffssimprogram) | Port program |
| [`bool SSFFSSimErase(ctx, offset)`](#ssffssimerase) | Port erase |
| [`void SSFFSSimSetSeed(sim, seed, seedLen)`](#ssffssimsetseed) | Choose the torn-pattern sequence |
| [`void SSFFSSimCutAt(sim, opIndex, kind)`](#ssffssimcutat) | Arm a power cut |
| [`void SSFFSSimFailAt(sim, opIndex)`](#ssffssimfailat) | Arm a device failure |
| [`void SSFFSSimPowerOn(sim)`](#ssffssimpoweron) | Restore power after a cut |
| [`void SSFFSSimFlipBit(sim, offset, bit)`](#ssffssimflipbit) | Invert a stored bit |
| [`bool SSFFSSimSetUnreadable(sim, offset)`](#ssffssimsetunreadable) | Make a unit fail reads |
| [`void SSFFSSimGetGeometry(sim, sectorCount, sectorSize, programUnit)`](#ssffssimgetgeometry) | Read back the geometry |
| [`void SSFFSSimGetCounters(sim, counters)`](#ssffssimgetcounters) | Read the op counters |
| [`void SSFFSSimResetCounters(sim)`](#ssffssimresetcounters) | Zero the op counters |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFFSSim_t` | Struct | One simulated device; caller-owned, fields private |
| `SSFFSSimCut_t` | Enum | Power-cut kind; see the [table](#cuts) |
| `SSFFSSimCounters_t` | Struct | `reads`, `bytesRead`, `programs`, `bytesProgrammed`, `erases` |

<a id="function-reference"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) Function Reference

<a id="ssffssiminit"></a>

### [↑](#functions) [`void SSFFSSimInit()`](#functions)

```c
void SSFFSSimInit(SSFFSSim_t *sim, uint8_t *mem, size_t memSize, uint16_t sectorCount,
                  size_t sectorSize, size_t programUnit, uint32_t *eraseCountsOpt);
```

Creates an erased (`0xFF`) device over `mem`: power on, no faults armed, counters zero.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | out | `SSFFSSim_t *` | Instance. Non-`NULL`, not initialized. |
| `mem` | in-out | `uint8_t *` | Device memory. Non-`NULL`. |
| `memSize` | in | `size_t` | At least `sectorCount x sectorSize`. |
| `sectorCount` | in | `uint16_t` | At least 1 |
| `sectorSize` | in | `size_t` | A multiple of `programUnit`; `sectorCount x sectorSize` fits 32 bits |
| `programUnit` | in | `size_t` | 1, 2, 4, 8 or 16 |
| `eraseCountsOpt` | in-out | `uint32_t *` | Per-sector erase counts (`sectorCount` entries, caller zeroes). May be `NULL`. |

**Returns:** nothing.

<a id="ssffssimdeinit"></a>

### [↑](#functions) [`void SSFFSSimDeInit()`](#functions)

```c
void SSFFSSimDeInit(SSFFSSim_t *sim);
```

Deinitializes the instance; device memory is untouched.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |

**Returns:** nothing.

<a id="ssffssimread"></a>

### [↑](#functions) [`bool SSFFSSimRead()`](#functions)

```c
bool SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len);
```

Port read (`SSF_FS_PORT_READ`, `SSF_FSR_PORT_READ`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *` |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `buf` | out | `uint8_t *` | Data read. Non-`NULL`. |
| `len` | in | `size_t` | At least 1; within the device |

**Returns:** `true` if read; `false`, `buf` unchanged, while off or on an unreadable unit.

<a id="ssffssimprogram"></a>

### [↑](#functions) [`bool SSFFSSimProgram()`](#functions)

```c
bool SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
```

Port program (`SSF_FS_PORT_PROGRAM`, `SSF_FSR_PORT_PROGRAM`), under the
[strict rules](#notes). Only clears bits, so a decayed 0 stays 0.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *` |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `data` | in | `const uint8_t *` | Bytes to program. Non-`NULL`. |
| `len` | in | `size_t` | At least 1 |

**Returns:** `true` if programmed; `false` on a cut ([effect](#cuts)), a failure or while off.

<a id="ssffssimerase"></a>

### [↑](#functions) [`bool SSFFSSimErase()`](#functions)

```c
bool SSFFSSimErase(void *ctx, uint32_t offset);
```

Port erase (`SSF_FS_PORT_ERASE`, `SSF_FSR_PORT_ERASE`): sets the sector to `0xFF` and clears
its unreadable marks.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *` |
| `offset` | in | `uint32_t` | Sector-aligned byte offset |

**Returns:** `true` if erased; `false` on a cut ([effect](#cuts)), a failure or while off.

<a id="ssffssimsetseed"></a>

### [↑](#functions) [`void SSFFSSimSetSeed()`](#functions)

```c
void SSFFSSimSetSeed(SSFFSSim_t *sim, const uint8_t *seed, size_t seedLen);
```

Restarts the torn-pattern generator from `seed`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `seed` | in | `const uint8_t *` | Seed. Non-`NULL`. |
| `seedLen` | in | `size_t` | `SSF_PRNG_ENTROPY_SIZE` |

**Returns:** nothing.

<a id="ssffssimcutat"></a>

### [↑](#functions) [`void SSFFSSimCutAt()`](#functions)

```c
void SSFFSSimCutAt(SSFFSSim_t *sim, uint32_t opIndex, SSFFSSimCut_t kind);
```

Arms a power cut at the `opIndex`-th op from now, replacing any armed cut.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `opIndex` | in | `uint32_t` | 0 = the next op |
| `kind` | in | `SSFFSSimCut_t` | [Cut kind](#cuts) |

**Returns:** nothing.

<a id="ssffssimfailat"></a>

### [↑](#functions) [`void SSFFSSimFailAt()`](#functions)

```c
void SSFFSSimFailAt(SSFFSSim_t *sim, uint32_t opIndex);
```

Arms a device failure: the `opIndex`-th op from now returns `false` with no effect; power
stays on.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `opIndex` | in | `uint32_t` | 0 = the next op |

**Returns:** nothing.

<a id="ssffssimpoweron"></a>

### [↑](#functions) [`void SSFFSSimPowerOn()`](#functions)

```c
void SSFFSSimPowerOn(SSFFSSim_t *sim);
```

Restores power after a cut; contents are kept.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |

**Returns:** nothing.

<a id="ssffssimflipbit"></a>

### [↑](#functions) [`void SSFFSSimFlipBit()`](#functions)

```c
void SSFFSSimFlipBit(SSFFSSim_t *sim, uint32_t offset, uint8_t bit);
```

Inverts one stored bit (decay). Not an op; works while off. Traps if a 1 -> 0 flip would track
a ninth decayed byte.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `bit` | in | `uint8_t` | 0 to 7 |

**Returns:** nothing.

<a id="ssffssimsetunreadable"></a>

### [↑](#functions) [`bool SSFFSSimSetUnreadable()`](#functions)

```c
bool SSFFSSimSetUnreadable(SSFFSSim_t *sim, uint32_t offset);
```

Makes reads that touch the program unit holding `offset` fail until its sector is erased.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |

**Returns:** `true` if the unit is (now) unreadable; `false` if `SSF_FS_SIM_MAX_UNREADABLE`
units are already marked.

<a id="ssffssimgetgeometry"></a>

### [↑](#functions) [`void SSFFSSimGetGeometry()`](#functions)

```c
void SSFFSSimGetGeometry(const SSFFSSim_t *sim, uint16_t *sectorCount, size_t *sectorSize,
                         size_t *programUnit);
```

Gets the geometry given to `SSFFSSimInit()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFFSSim_t *` | Initialized instance |
| `sectorCount` | out | `uint16_t *` | Sector count. Non-`NULL`. |
| `sectorSize` | out | `size_t *` | Sector size. Non-`NULL`. |
| `programUnit` | out | `size_t *` | Program unit. Non-`NULL`. |

**Returns:** nothing.

<a id="ssffssimgetcounters"></a>

### [↑](#functions) [`void SSFFSSimGetCounters()`](#functions)

```c
void SSFFSSimGetCounters(const SSFFSSim_t *sim, SSFFSSimCounters_t *counters);
```

Copies the op counters.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFFSSim_t *` | Initialized instance |
| `counters` | out | `SSFFSSimCounters_t *` | Counters. Non-`NULL`. |

**Returns:** nothing.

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

Zeroes the op counters; per-sector erase counts are kept.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |

**Returns:** nothing.
