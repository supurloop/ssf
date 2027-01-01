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
  program-unit aligned in offset and length, can cross sectors, and touch only `0xFF` (or decayed, marginal
  or weak) bytes; erases are whole, aligned sectors. No pages: a program may have any length.
- **Op:** one `SSFFSSimProgram()` or `SSFFSSimEraseStart()` call. Fault hooks count ops, not
  reads or busy polls; [`SSFFSSimReadFaultAt()`](#ssffssimreadfaultat) counts reads instead.
- **Erase in flight** ([`SSFFSSimSetEraseBusy()`](#ssffssimseterasebusy)): with busy polls N > 0
  an erase start leaves the erase in flight; memory keeps its old contents until it completes.
  `SSFFSSimIsBusy()` returns `true` N times, then completes it. A read, program or erase start
  meanwhile completes it first (the port's wait) and counts one busy wait.
  [`SSFFSSimCutNow()`](#ssffssimcutnow) cuts it. N = 0 (the default) erases at once.
- **Power cuts** ([`SSFFSSimCutAt()`](#ssffssimcutat)), by kind:

  <a id="cuts"></a>

  | Kind | Program | Erase |
  |------|---------|-------|
  | `SSF_FS_SIM_CUT_CLEAN` | No effect | No effect |
  | `SSF_FS_SIM_CUT_TORN` | Clears a seeded random subset (about half) of the bits it would clear | Sets about half of the sector's 0 bits to 1 |
  | `SSF_FS_SIM_CUT_SPARSE` | Clears at most one of those bits per 64 bytes | Sets at most one bit per 64 bytes; the header may still read as valid |
  | `SSF_FS_SIM_CUT_PREFIX` | Lands up to a seeded byte, that byte in part, then nothing | The same: the sector's start is erased, its end is not |
  | `SSF_FS_SIM_CUT_NEARLY_DONE` | Lands except for 1 to 3 seeded bits | The same: 1 to 3 bits stay 0 |
  | `SSF_FS_SIM_CUT_UNREADABLE` | As `TORN`, and 1 to 3 seeded units of it fail reads until the sector is erased (bad ECC) | The same, units anywhere in the sector |
  | `SSF_FS_SIM_CUT_CLEARS` | As `TORN` | Clears about half of the sector's 1 bits and sets none, as a part that programs a sector to 0 before it erases it |

  An `UNREADABLE` cut marks fewer units, or none, once `SSF_FS_SIM_MAX_UNREADABLE` units are
  marked; marks go only when their sector is erased. It is then as `TORN` for the units it could
  not mark, and `unreadableDropped` of the [counters](#ssffssimgetcounters) counts them, so a
  test can require 0.

  The cut op returns `false` and the device stays off (every op and read returns `false`, no
  effect) until `SSFFSSimPowerOn()`; contents survive. The strict rules still trap while off.
- **Armed faults persist:** a cut, failure, read fault or read outage nothing reaches keeps
  counting down through later calls and through `SSFFSSimPowerOn()`. After a sweep, end what is
  left with [`SSFFSSimDisarm()`](#ssffssimdisarm). A cut wins over a failure on the same op.
- **No snapshot call:** a test that copies the device memory back to return to an earlier state
  restores the contents only. Unreadable, decayed, marginal, weak and bad marks, the unit map and an
  erase in flight are in the instance: end the erase first (poll
  [`SSFFSSimIsBusy()`](#ssffssimisbusy)), and start from a new Init where marks were set.
- **Bad sectors** ([`SSFFSSimSetBadErase()`](#ssffssimsetbaderase)): every erase of a marked sector
  fails with no effect. It counts as an op. A cut or an armed failure on the same op wins, with
  its own effect: an armed `LATE` failure erases the sector. The mark holds again on the next op.
- **Bad units** ([`SSFFSSimSetBadProgram()`](#ssffssimsetbadprogram)): every program that touches
  a marked unit fails as `SSF_FS_SIM_FAIL_TORN` does, for good; an erase does not mend it. With
  [`SSFFSSimSetBadProgramKind()`](#ssffssimsetbadprogramkind) it can fail as `SSF_FS_SIM_FAIL_CLEAN`
  does instead: nothing of the program lands, and the place still reads erased. A cut or an armed failure on the same op wins, with its own effect: an armed `LATE` failure programs the
  unit. The mark holds again on the next op.
- **Programmed once** ([`SSFFSSimTrackUnits()`](#ssffssimtrackunits)): with a map, a second
  program of a unit between erases of its sector traps, also where the first left the unit reading
  `0xFF`, which the byte rule above cannot see. Off by default. The map, like every check
  here, covers the device: the simulator does not know where a volume ends, so give it only
  the sectors of the volume under test to catch a write past it.
- **Decay:** a program may land on an erased byte that decayed (up to 8 tracked,
  `SSF_FS_SIM_MAX_DECAYED`). That limit and those of marginal bits, armed read faults and bad
  units are fixed in the header, not options: the ninth traps or returns `false`, as each
  function says. Only a flip of a byte that holds `0xFF` takes a place; a flip of any other byte
  takes none and exempts nothing. A byte that holds `0xFF` because `0xFF` was programmed there
  takes one too, and may then be programmed again: only the unit map
  ([`SSFFSSimTrackUnits()`](#ssffssimtrackunits)) tells it from an erased byte. A program of the
  byte or an erase of its sector ends the exemption; so does an erase cut that clears bits of the
  byte (`SSF_FS_SIM_CUT_CLEARS`). Any other erase cut keeps it.
- **Marginal bits** ([`SSFFSSimSetMarginal()`](#ssffssimsetmarginal)): every read returns a
  marked bit as a seeded random 0 or 1 (up to 8 tracked, `SSF_FS_SIM_MAX_MARGINAL`); the stored
  byte does not change. A program of a 0 there or an erase of its sector settles it; a program of
  a 1 does not, as it does not touch a real cell. A program may land on a byte whose only 0 bits
  are marginal. With [`SSFFSSimSetMarginalHold()`](#ssffssimsetmarginalhold) a marked bit reads one
  value for a whole power cycle.
- **Weak end of a program** ([`SSFFSSimSetWeak()`](#ssffssimsetweak)): the programmed bits of up to
  64 bytes (`SSF_FS_SIM_MAX_WEAK`) read erased, then programmed, all together, each time
  [`SSFFSSimSetWeakErased()`](#ssffssimsetweakerased) says so: what a cut at the end of a program
  can leave, and more bits than can be marginal. The memory holds what they read now. A program
  may land on a byte whose only 0 bits are weak, whichever way they read now: the module may have
  read them erased before. A program of a 0 or an erase of their sector settles them.
- **Not modelled:** pages (a program that wraps or is split at a page boundary); a program or
  erase that disturbs another unit or sector; decay that depends on wear or time (flip the bits
  with [`SSFFSSimFlipBit()`](#ssffssimflipbit)); a read that returns stale data as success; a busy
  program (only an erase can be in flight). A cut does not itself leave a marginal bit: mark one
  after it with `SSFFSSimSetMarginal()`, or a range with `SSFFSSimSetWeak()`. A marginal bit at or above offset 2^29 - 1 (a device of
  512 MB) cannot be marked. A failure that lasts, other than a sector whose erase always fails with
  no effect and a unit whose program always fails, torn or with no effect: a program that always
  reports success and does not land, one that always lands and reports failure, and an erase that always fails torn, late or without a status. Each happens once
  ([`SSFFSSimFailKindAt()`](#ssffssimfailkindat)), and a test cannot arm it again between the ops of
  one call.
- **Failed reads write to the buffer**, as a real port may: every read that returns `false` fills
  all `len` bytes of `dataOut`, in turn with a pattern, with `0xFF` (looks erased) and with `0x00`.
  A module that uses the buffer after a failed read fails its tests.
- **Deterministic:** torn patterns and marginal reads come from a PRNG seeded with zeros at init, or by
  `SSFFSSimSetSeed()`; a run is reproducible from its seed and op indexes.
- **Counters:** an op cut other than clean counts; a clean cut, a `CLEAN` failure, or an op while
  off does not. `LATE` and `SILENT` failures count.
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
    if (SSFFSFormat(&sim, APP_SECTORS, NULL, 0, NULL, NULL) == false) return false;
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
| 5.7 KB | — | 700–720 B | — |

- `SSFFSSim_t` is caller-owned: 528 bytes, plus the device memory and the optional
  erase-count array (4 bytes per sector).

<a id="api-summary"></a>

## [↑](#ssffssim--strict-nor-flash-simulator) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFFSSimInit(sim, mem, memSize, sectorCount, sectorSize, programUnit, eraseCountsOpt)`](#ssffssiminit) | Create an erased device |
| [`void SSFFSSimDeInit(sim)`](#ssffssimdeinit) | Release the instance |
| [`bool SSFFSSimRead(ctx, offset, dataOut, len)`](#ssffssimread) | Port read |
| [`bool SSFFSSimProgram(ctx, offset, data, len)`](#ssffssimprogram) | Port program |
| [`bool SSFFSSimEraseStart(ctx, offset)`](#ssffssimerasestart) | Port erase start |
| [`bool SSFFSSimIsBusy(ctx)`](#ssffssimisbusy) | Port busy query |
| [`void SSFFSSimSetEraseBusy(sim, polls)`](#ssffssimseterasebusy) | Leave erases in flight |
| [`void SSFFSSimSetSeed(sim, seed, seedLen)`](#ssffssimsetseed) | Choose the torn-pattern sequence |
| [`void SSFFSSimCutAt(sim, opIndex, kind)`](#ssffssimcutat) | Arm a power cut |
| [`void SSFFSSimCutNow(sim, kind)`](#ssffssimcutnow) | Cut power now |
| [`void SSFFSSimFailAt(sim, opIndex)`](#ssffssimfailat) | Arm a device failure |
| [`void SSFFSSimFailKindAt(sim, opIndex, kind)`](#ssffssimfailkindat) | Arm a device failure of a given kind |
| [`void SSFFSSimReadFaultAt(sim, offset, readIndex, kind)`](#ssffssimreadfaultat) | Arm a one-time read failure or bit flip |
| [`bool SSFFSSimReadFaultAdd(sim, offset, readIndex, kind, bit)`](#ssffssimreadfaultadd) | Arm one more read fault, with a chosen bit |
| [`void SSFFSSimReadOutageAt(sim, readIndex, count)`](#ssffssimreadoutageat) | Make a run of reads fail, wherever they read |
| [`void SSFFSSimDisarm(sim)`](#ssffssimdisarm) | End every armed fault |
| [`void SSFFSSimPowerOn(sim)`](#ssffssimpoweron) | Restore power after a cut |
| [`void SSFFSSimFlipBit(sim, offset, bit)`](#ssffssimflipbit) | Invert a stored bit |
| [`bool SSFFSSimSetUnreadable(sim, offset)`](#ssffssimsetunreadable) | Make a unit fail reads |
| [`bool SSFFSSimSetBadErase(sim, offset)`](#ssffssimsetbaderase) | Make a sector never erase again |
| [`bool SSFFSSimSetBadProgram(sim, offset)`](#ssffssimsetbadprogram) | Make every program of a unit fail |
| [`bool SSFFSSimSetBadProgramKind(sim, offset, kind)`](#ssffssimsetbadprogramkind) | Make every program of a unit fail torn or with no effect |
| [`bool SSFFSSimSetMarginal(sim, offset, bit)`](#ssffssimsetmarginal) | Make a bit read either way at random |
| [`void SSFFSSimSetMarginalHold(sim, isHeld)`](#ssffssimsetmarginalhold) | Make marginal bits hold a value for a power cycle |
| [`void SSFFSSimSetWeak(sim, offset, len)`](#ssffssimsetweak) | Make the programmed bits of a range weak, reading erased |
| [`bool SSFFSSimSetWeakErased(sim, isErased)`](#ssffssimsetweakerased) | Make the weak range read erased or programmed |
| [`void SSFFSSimTrackUnits(sim, mapOpt, mapSize)`](#ssffssimtrackunits) | Trap a unit programmed twice between erases |
| [`void SSFFSSimGetGeometry(sim, sectorCountOut, sectorSizeOut, programUnitOut)`](#ssffssimgetgeometry) | Read back the geometry |
| [`void SSFFSSimGetCounters(sim, countersOut)`](#ssffssimgetcounters) | Read the op counters |
| [`void SSFFSSimResetCounters(sim)`](#ssffssimresetcounters) | Zero the op counters |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFFSSim_t` | Struct | One simulated device; caller-owned, fields private |
| `SSFFSSimCut_t` | Enum | Power-cut kind; see the [table](#cuts) |
| `SSFFSSimFail_t` | Enum | `SSF_FS_SIM_FAIL_CLEAN` (the op returns `false` with no effect), `SSF_FS_SIM_FAIL_LATE` (the op takes effect, then returns `false`), `SSF_FS_SIM_FAIL_SILENT` (the op returns `true` with no effect), `SSF_FS_SIM_FAIL_TORN` (the op takes the partial effect of a `SSF_FS_SIM_CUT_TORN` cut, then returns `false`; power stays on) |
| `SSFFSSimReadFault_t` | Enum | `SSF_FS_SIM_READ_FAULT_FAIL` (the read returns `false`), `SSF_FS_SIM_READ_FAULT_FLIP` (the read returns the byte with one bit inverted) |
| `SSFFSSimCounters_t` | Struct | `reads`, `bytesRead`, `programs`, `bytesProgrammed`, `erases`, `busyPolls` (busy answers), `busyWaits` (accesses that first completed an erase), `readFaults` (read faults that fired), `unreadableDropped` (units an `UNREADABLE` [cut](#cuts) drew and could not mark) |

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
| `sim` | out | `SSFFSSim_t *` | Instance. Non-`NULL`, not initialized: zeroed before its first Init (Init reads it to trap a second one). |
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

Deinitializes the instance; device memory is untouched. No erase may be in flight.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |

**Returns:** nothing.

<a id="ssffssimread"></a>

### [↑](#functions) [`bool SSFFSSimRead()`](#functions)

```c
bool SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len);
```

Port read (`SSF_FS_PORT_READ`, `SSF_FSR_PORT_READ`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *` |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `dataOut` | out | `uint8_t *` | Data read. Non-`NULL`. |
| `len` | in | `size_t` | At least 1; within the device |

**Returns:** `true` if read; `false` while off, on an unreadable unit, at an armed read failure or
in a read outage: `dataOut` then holds bytes that are not the device's ([Notes](#notes)).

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

**Returns:** `true` if programmed (or an armed `SILENT` failure); `false` on a cut
([effect](#cuts)), a failure, a bad unit or while off.

<a id="ssffssimerasestart"></a>

### [↑](#functions) [`bool SSFFSSimEraseStart()`](#functions)

```c
bool SSFFSSimEraseStart(void *ctx, uint32_t offset);
```

Port erase (`SSF_FS_PORT_ERASE` and `SSF_FSR_PORT_ERASE`, with busy polls 0): completes an erase in
flight first, then sets the sector to `0xFF` and clears its unreadable marks, at once or, with
busy polls set, when the erase completes.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *` |
| `offset` | in | `uint32_t` | Sector-aligned byte offset |

**Returns:** `true` if started (or an armed `SILENT` failure); `false` on a cut
([effect](#cuts), at once), a failure, a bad sector or while off.

<a id="ssffssimisbusy"></a>

### [↑](#functions) [`bool SSFFSSimIsBusy()`](#functions)

```c
bool SSFFSSimIsBusy(void *ctx);
```

Busy query, for a port that starts an erase and polls; neither `ssffs` nor `ssffsr` uses it. Not
an op. The call after the last busy answer completes the erase.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | The `SSFFSSim_t *` |

**Returns:** `true` while an erase is in flight; `false` otherwise or while off.

<a id="ssffssimseterasebusy"></a>

### [↑](#functions) [`void SSFFSSimSetEraseBusy()`](#functions)

```c
void SSFFSSimSetEraseBusy(SSFFSSim_t *sim, uint32_t polls);
```

Sets how many busy answers each later erase start leaves in flight.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `polls` | in | `uint32_t` | Busy answers per erase; 0 erases at once (the default) |

**Returns:** nothing.

```c
/* True if a write left no erase for the port to wait on. */
bool AppNoEraseWait(SSFFSSim_t *sim, SSFFSVol_t *vol)
{
    SSFFSSimCounters_t counters;

    SSFFSSimSetEraseBusy(sim, 3u);
    SSFFSSimResetCounters(sim);
    (void)SSFFSWriteFile(vol, "cfg", (const uint8_t *)"x", 1u, NULL);
    SSFFSSimGetCounters(sim, &counters);
    return counters.busyWaits == 0;
}
```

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

<a id="ssffssimcutnow"></a>

### [↑](#functions) [`void SSFFSSimCutNow()`](#functions)

```c
void SSFFSSimCutNow(SSFFSSim_t *sim, SSFFSSimCut_t kind);
```

Cuts power now, between ops: an erase in flight takes the [erase effect](#cuts) of `kind`
(it was counted at its start). The device stays off until `SSFFSSimPowerOn()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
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

<a id="ssffssimfailkindat"></a>

### [↑](#functions) [`void SSFFSSimFailKindAt()`](#functions)

```c
void SSFFSSimFailKindAt(SSFFSSim_t *sim, uint32_t opIndex, SSFFSSimFail_t kind);
```

Arms a device failure of `kind` at the `opIndex`-th op from now, replacing any armed failure;
power stays on. `CLEAN` is [`SSFFSSimFailAt()`](#ssffssimfailat). `LATE` programs or erases
(at once, even with busy polls set), then returns `false`: a port that reports an error after
the bytes landed. `SILENT` returns `true` and changes nothing: a cell that will not program,
or an erase that fails without a status. A silent erase with busy polls set is in flight as
usual and completes, or is cut, with no effect. `LATE` and `SILENT` ops are counted like
successful ones. A cut on the same op overrides the failure; the failure overrides a bad sector
or bad unit.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `opIndex` | in | `uint32_t` | 0 = the next op |
| `kind` | in | `SSFFSSimFail_t` | `SSF_FS_SIM_FAIL_CLEAN`, `SSF_FS_SIM_FAIL_LATE`, `SSF_FS_SIM_FAIL_SILENT` or `SSF_FS_SIM_FAIL_TORN` |

**Returns:** nothing.

<a id="ssffssimreadfaultat"></a>

### [↑](#functions) [`void SSFFSSimReadFaultAt()`](#functions)

```c
void SSFFSSimReadFaultAt(SSFFSSim_t *sim, uint32_t offset, uint32_t readIndex,
                         SSFFSSimReadFault_t kind);
```

Arms a one-time read fault: the `readIndex`-th read from now whose range covers `offset` fails
(`FAIL`) or returns that byte with bit 0 inverted (`FLIP`). The device is unchanged, so the next
read sees the stored data. Reads that fail anyway (off, unreadable) do not count. Replaces all
armed read faults. Tests transient read errors and read disturb.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `readIndex` | in | `uint32_t` | 0 = the next read covering `offset` |
| `kind` | in | `SSFFSSimReadFault_t` | `SSF_FS_SIM_READ_FAULT_FAIL` or `SSF_FS_SIM_READ_FAULT_FLIP` |

**Returns:** nothing.

<a id="ssffssimreadfaultadd"></a>

### [↑](#functions) [`bool SSFFSSimReadFaultAdd()`](#functions)

```c
bool SSFFSSimReadFaultAdd(SSFFSSim_t *sim, uint32_t offset, uint32_t readIndex,
                          SSFFSSimReadFault_t kind, uint8_t bit);
```

Arms a read fault as [`SSFFSSimReadFaultAt()`](#ssffssimreadfaultat) does, beside those already
armed, and picks the bit a `FLIP` inverts. Each counts reads of its own `offset` and fires once.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `readIndex` | in | `uint32_t` | 0 = the next read covering `offset` |
| `kind` | in | `SSFFSSimReadFault_t` | `SSF_FS_SIM_READ_FAULT_FAIL` or `SSF_FS_SIM_READ_FAULT_FLIP` |
| `bit` | in | `uint8_t` | 0 to 7, the bit a `FLIP` inverts; unused for `FAIL` |

**Returns:** `true` if armed; `false` if `SSF_FS_SIM_MAX_READ_FAULTS` (8) are armed already.

<a id="ssffssimreadoutageat"></a>

### [↑](#functions) [`void SSFFSSimReadOutageAt()`](#functions)

```c
void SSFFSSimReadOutageAt(SSFFSSim_t *sim, uint32_t readIndex, uint32_t count);
```

Makes `count` reads in a row fail, whatever they read, after `readIndex` more reads; then reads
work again. Each failure counts in `readFaults`. Reads with the power off do not count. Replaces
any armed outage. Tests a flash that stops answering for a while.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `readIndex` | in | `uint32_t` | 0 = from the next read |
| `count` | in | `uint32_t` | Reads that fail; `0` ends an outage, `0xffffffff` in practice never ends |

**Returns:** nothing.

<a id="ssffssimdisarm"></a>

### [↑](#functions) [`void SSFFSSimDisarm()`](#functions)

```c
void SSFFSSimDisarm(SSFFSSim_t *sim);
```

Ends every armed cut, failure, read fault and read outage: none of them fires. The contents, the
power state, an erase in flight and every mark set on the device (unreadable, decayed, marginal,
weak, bad sector, bad unit) stay.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |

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

Inverts one stored bit (decay). Not an op; works while off. A flip of a byte that holds `0xFF`
tracks it as decayed; traps if that would be a ninth byte.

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

<a id="ssffssimsetbaderase"></a>

### [↑](#functions) [`bool SSFFSSimSetBadErase()`](#functions)

```c
bool SSFFSSimSetBadErase(SSFFSSim_t *sim, uint32_t offset);
```

Makes every erase of the sector holding `offset` return `false` with no effect, for good, as in a
worn out sector; a cut or an armed failure on the same op wins. An erase in flight finishes.
Programs and reads still work. Not an op; works while off; `SSFFSSimInit()` clears it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |

**Returns:** `true` if the sector is (now) marked; `false` if it is not one of the first
`SSF_FS_SIM_MAX_BAD_ERASE` (64).

<a id="ssffssimsetbadprogram"></a>

### [↑](#functions) [`bool SSFFSSimSetBadProgram()`](#functions)

```c
bool SSFFSSimSetBadProgram(SSFFSSim_t *sim, uint32_t offset);
```

Makes every program that touches the program unit holding `offset` return `false` with a seeded
part of its bits landed, for good, as on a worn or stuck cell. An erase does not mend it; a cut or
an armed failure on the same op wins. Reads and erases still work. Not an op; works while off;
`SSFFSSimInit()` clears it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |

**Returns:** `true` if the unit is (now) marked; `false` if `SSF_FS_SIM_MAX_BAD_PROGRAM` (8)
units are already marked.

<a id="ssffssimsetbadprogramkind"></a>

### [↑](#functions) [`bool SSFFSSimSetBadProgramKind()`](#functions)

```c
bool SSFFSSimSetBadProgramKind(SSFFSSim_t *sim, uint32_t offset, SSFFSSimFail_t kind);
```

As [`SSFFSSimSetBadProgram()`](#ssffssimsetbadprogram), with the way the programs fail. With
`SSF_FS_SIM_FAIL_CLEAN` nothing of a program that touches the unit lands, in its other units
neither, and it is not counted. A unit already marked takes the new kind. A program that touches
units of both kinds fails as `SSF_FS_SIM_FAIL_CLEAN`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `kind` | in | `SSFFSSimFail_t` | `SSF_FS_SIM_FAIL_TORN` or `SSF_FS_SIM_FAIL_CLEAN` |

**Returns:** `true` if the unit is (now) marked; `false` if `SSF_FS_SIM_MAX_BAD_PROGRAM` (8)
units are already marked.

<a id="ssffssimsetmarginal"></a>

### [↑](#functions) [`bool SSFFSSimSetMarginal()`](#functions)

```c
bool SSFFSSimSetMarginal(SSFFSSim_t *sim, uint32_t offset, uint8_t bit);
```

Makes every read return the bit as a seeded random 0 or 1, as a cut can leave it, until a program
of a 0 there or an erase of its sector. Not an op; works while off.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device, below 2^29 - 1 |
| `bit` | in | `uint8_t` | 0 to 7 |

**Returns:** `true` if the bit is (now) marginal; `false` if `SSF_FS_SIM_MAX_MARGINAL` bits are
already marked.

<a id="ssffssimsetmarginalhold"></a>

### [↑](#functions) [`void SSFFSSimSetMarginalHold()`](#functions)

```c
void SSFFSSimSetMarginalHold(SSFFSSim_t *sim, bool isHeld);
```

With `isHeld` each marginal bit reads one seeded value, drawn at this call and again at every
`SSFFSSimPowerOn()`, as a weak cell that reads one way for a whole power cycle. Without (the
default) every read draws again. Not an op; works while off; `SSFFSSimInit()` clears it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `isHeld` | in | `bool` | `true`: one value per power cycle; `false`: a new value at every read |

**Returns:** Nothing.

<a id="ssffssimsetweak"></a>

### [↑](#functions) [`void SSFFSSimSetWeak()`](#functions)

```c
void SSFFSSimSetWeak(SSFFSSim_t *sim, uint32_t offset, size_t len);
```

Makes every bit of the range that is 0 now weak, as one group, and makes them read erased from now
on. Replaces the group set before, whose bits stay as they read. Not an op; works while off.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `offset` | in | `uint32_t` | Byte offset in the device |
| `len` | in | `size_t` | 1 to `SSF_FS_SIM_MAX_WEAK` (64) bytes, all in one sector |

**Returns:** nothing.

<a id="ssffssimsetweakerased"></a>

### [↑](#functions) [`bool SSFFSSimSetWeakErased()`](#functions)

```c
bool SSFFSSimSetWeakErased(SSFFSSim_t *sim, bool isErased);
```

Makes the weak group read erased or programmed from now on. Call it between power cycles, or at any
time, as often as needed. Not an op; works while off.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `isErased` | in | `bool` | `true`: the bits read 1; `false`: they read 0 |

**Returns:** `true` if a weak bit is left; `false` if none was set, or an erase or programs settled
them all.

<a id="ssffssimtrackunits"></a>

### [↑](#functions) [`void SSFFSSimTrackUnits()`](#functions)

```c
void SSFFSSimTrackUnits(SSFFSSim_t *sim, uint8_t *mapOpt, size_t mapSize);
```

From now on traps (`SSF_REQUIRE`) a program of a unit that a program has landed in since the last
erase of its sector, so a module that programs a unit twice is caught even where the first program
wrote `0xFF`. A unit that reads erased is forgotten at the next simulated fault (a cut, failure,
failed or altered read, flipped bit) or power-on: after one, a module may take it for an erased
unit and program it. A program that reported failure, or whose unit does not read back as
written, marks nothing. Not for a test that writes the device memory itself, which the map does
not see. `SSFFSSimInit()` stops it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |
| `mapOpt` | in | `uint8_t *` | Caller-owned map, one bit per program unit, zeroed here; it must outlive the instance's use. `NULL` stops the check |
| `mapSize` | in | `size_t` | Size of the map in bytes, at least the device's unit count / 8, rounded up. Ignored with `NULL` |

**Returns:** Nothing.

<a id="ssffssimgetgeometry"></a>

### [↑](#functions) [`void SSFFSSimGetGeometry()`](#functions)

```c
void SSFFSSimGetGeometry(const SSFFSSim_t *sim, uint16_t *sectorCountOut, size_t *sectorSizeOut,
                         size_t *programUnitOut);
```

Gets the geometry given to `SSFFSSimInit()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFFSSim_t *` | Initialized instance |
| `sectorCountOut` | out | `uint16_t *` | Sector count. Non-`NULL`. |
| `sectorSizeOut` | out | `size_t *` | Sector size. Non-`NULL`. |
| `programUnitOut` | out | `size_t *` | Program unit. Non-`NULL`. |

**Returns:** nothing.

<a id="ssffssimgetcounters"></a>

### [↑](#functions) [`void SSFFSSimGetCounters()`](#functions)

```c
void SSFFSSimGetCounters(const SSFFSSim_t *sim, SSFFSSimCounters_t *countersOut);
```

Copies the op counters, and the count of marks that `UNREADABLE` cuts dropped.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in | `const SSFFSSim_t *` | Initialized instance |
| `countersOut` | out | `SSFFSSimCounters_t *` | Counters. Non-`NULL`. |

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

Zeroes the counters; per-sector erase counts are kept.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sim` | in-out | `SSFFSSim_t *` | Initialized instance |

**Returns:** nothing.
