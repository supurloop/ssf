# ssfcfg — Version-Controlled Configuration Storage

[SSF](../../README.md)

Versioned, CRC-protected configuration blocks in NV storage (e.g. NOR flash), one block per
sector. Writes of unchanged data are skipped; reads return the stored version for migration.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfcfg.h -->

<a id="dependencies"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssfcfg_opt.h`](../../_opt/ssfcfg_opt.h) (aggregated through `ssfoptions.h`)
- [`ssfcrc32.h`](../../_edc/ssfcrc32.h)

<a id="notes"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) Notes

- Each `dataId_t` is one NV sector, `0` to `SSF_CFG_MAX_SECTORS - 1`; other IDs trap.
- Versions are `>= 0`; [`SSF_CFG_DATA_VERSION_INVALID`](#ssf-cfg-data-version-invalid) (`-1`)
  means "not found".
- Data per ID is at most `SSF_CFG_MAX_STORAGE_SIZE - 16` bytes: the sector minus the internal
  16-byte header.
- A CRC-32 covers the header (length, version, ID) and the data. A read that fails the check is
  made once more before the block counts as not found. A damaged block passes a 32-bit CRC with a
  chance of about 1 in 4 billion.
- A write erases the sector before programming it, so power loss during a write can lose both the
  old and the new block; the next read then returns `SSF_CFG_DATA_VERSION_INVALID`. Keep defaults
  to fall back on.
- A power cut late in a write, or early in its erase, can also leave a block that reads whole
  now and does not later: a cell left marginal changes its value with time or temperature. Neither
  a read nor [`SSFCfgWrite()`](#ssfcfgwrite) of the same data finds this, and that write programs
  nothing. If the device may have reset during a write (a brown-out reset, or a flag of your own
  set before the write and cleared after it), store the block again with
  [`SSFCfgRewrite()`](#ssfcfgrewrite).
- **When to use [`ssffs`](ssffs.md) instead:** each changed write erases the same sector, with no
  wear levelling; there is no second copy; and the data is stored in clear, with a CRC that finds
  damage but proves nothing about who wrote it. For data that must survive a cut, changes often,
  or is secret (a private key), use `ssffs`, with a key for secrets.
- The header is stored in the CPU's byte order: storage written by a build of the other byte order
  reads as no valid block.
- **Without thread support** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `0`) there is no lock: calls on
  the same `dataId` must not overlap. With RAM storage that is enough. On hardware the IDs
  share one device, so calls on different IDs may overlap only if the port macros may.
- **Thread-safe builds** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`): call
  [`SSFCfgInit()`](#ssfcfginit) first; `Read`/`Write` assert otherwise. `Init`/`DeInit` exist
  only in those builds.

<a id="configuration"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) Configuration

Options are in [`_opt/ssfcfg_opt.h`](../../_opt/ssfcfg_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_CFG_MAX_STORAGE_SIZE` | `4096` | Bytes in one erasable NV sector, 17 to 65536 (else a compile error) |
| `SSF_CFG_WRITE_CHECK_CHUNK_SIZE` | `32` | Stack buffer for the unchanged-data check; lower to save stack. 1 to 65535 (else a compile error). |
| `SSF_CFG_ENABLE_STORAGE_RAM` | `1` | `1`: RAM-simulated storage (tests). `0`: hardware via the port macros below. |
| `SSF_CFG_MAX_SECTORS` | `3` | Number of sectors, so of `dataId_t` values, for any storage. 1 to 4294967295 (else a compile error). |
| `SSF_CFG_TYPEDEF_STRUCT` | `typedef struct` | Add a packed attribute to the internal header if needed |

**Port macros** (implement when `SSF_CFG_ENABLE_STORAGE_RAM` is `0`; as shipped they model blank
storage, reading `0xff`, so every read reports no data). Define all three: the shipped ones
stand in whenever `SSF_CFG_ERASE_STORAGE` is not defined, with only a "redefined" warning for the
other two.

| Macro | Description |
|-------|-------------|
| `SSF_CFG_ERASE_STORAGE(dataId)` | Erase the sector for `dataId` |
| `SSF_CFG_WRITE_STORAGE(data, dataLen, dataId, dataOffset)` | Write `dataLen` bytes at `dataOffset` in the sector |
| `SSF_CFG_READ_STORAGE(data, dataSize, dataId, dataOffset)` | Read `dataSize` bytes at `dataOffset` in the sector. `dataSize` can be `0` (a block with no data): do nothing. |

What the port must do:

- **Return only when done:** the macros report nothing back, so an erase or write must be complete,
  and any wait for a busy device over, when the macro ends.
- **An erase that fails:** retry in the port, and if it still fails drop the programs of that
  sector until an erase of it succeeds. `ssfcfg` programs next, as it is told nothing, and
  bytes over old ones are no block. Over an [`ssfnand`](ssfnand.md) partition this is a must:
  [`SSFNANDProgram()`](ssfnand.md#ssfnandprogram) traps on bytes programmed twice.
- **A read that fails:** retry in the port. If it still fails, fill the buffer with `0xff`, never
  with old or partial data: the block then reads as not found. `ssfcfg` sets its own buffers to
  `0xff` before a read, so a port that leaves the buffer as it was does the same there; the
  buffer of [`SSFCfgRead()`](#ssfcfgread) is the caller's.
- **Take any length and split it:** a write is not aligned or padded to a program unit and may cross
  device pages. The port pads the last unit and splits at page boundaries. `dataLen` can be `0`
  (a block with no data): do nothing.
- **Two programs per block:** the 16-byte header at offset 0, then the data at offset 16. A device
  whose program unit is over 16 bytes would program its first unit twice; with ECC flash that
  fails, and no block is ever stored. Do not use `ssfcfg` on such a device unless the port joins
  the two.

**Thread sync macros** (when `SSF_CONFIG_ENABLE_THREAD_SUPPORT` is `1`; default to the `SSF_MUTEX_*` port macros):

| Macro | Description |
|-------|-------------|
| `SSF_CFG_THREAD_SYNC_DECLARATION` | Declare the mutex |
| `SSF_CFG_THREAD_SYNC_INIT()` | Initialize it |
| `SSF_CFG_THREAD_SYNC_DEINIT()` | De-initialize it |
| `SSF_CFG_THREAD_SYNC_ACQUIRE()` | Lock |
| `SSF_CFG_THREAD_SYNC_RELEASE()` | Unlock |

<a id="resources"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 550–590 B | 4.0–12 KB | 140 B | — |

- **Static RAM:** RAM storage uses `SSF_CFG_MAX_SECTORS` × `SSF_CFG_MAX_STORAGE_SIZE`; hardware
  storage uses none, but for the lock and its flag in a thread-safe build.

<a id="api-summary"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFCfgInit()`](#ssfcfginit) | Initialize (thread-safe builds only) |
| [`void SSFCfgDeInit()`](#ssfcfgdeinit) | De-initialize (thread-safe builds only) |
| [`bool SSFCfgWrite(data, dataLen, dataId, dataVersion)`](#ssfcfgwrite) | Write a block unless unchanged |
| [`void SSFCfgRewrite(data, dataLen, dataId, dataVersion)`](#ssfcfgrewrite) | Erase and write a block, changed or not |
| [`dataVersion_t SSFCfgRead(dataOut, dataLenOut, dataSize, dataId)`](#ssfcfgread) | Read a block and its version |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-cfg-data-version-invalid"></a>`SSF_CFG_DATA_VERSION_INVALID` | Constant | `-1` — no valid block |
| <a id="dataid-t"></a>`dataId_t` | Type (`uint32_t`) | Block ID = sector index |
| <a id="dataversion-t"></a>`dataVersion_t` | Type (`int16_t`) | Application version, `>= 0` |

<a id="function-reference"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) Function Reference

<a id="ssfcfginit"></a>

### [↑](#functions) [`void SSFCfgInit()`](#functions)

```c
void SSFCfgInit(void);  /* compiled only when SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1 */
```

Initializes the module mutex. Call once before `Read`/`Write`; a second call asserts.

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFCfgInit();
```

---

<a id="ssfcfgdeinit"></a>

### [↑](#functions) [`void SSFCfgDeInit()`](#functions)

```c
void SSFCfgDeInit(void);  /* compiled only when SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1 */
```

De-initializes the module mutex. `Read`/`Write` then assert until the next `Init`. `Init` and
`DeInit` are not thread safe themselves: neither may overlap any other `ssfcfg` call.

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFCfgInit();
/* ... use SSFCfgRead / SSFCfgWrite ... */
SSFCfgDeInit();
```

---

<a id="ssfcfgwrite"></a>

### [↑](#functions) [`bool SSFCfgWrite()`](#functions)

```c
bool SSFCfgWrite(uint8_t *data, uint16_t dataLen, dataId_t dataId, dataVersion_t dataVersion);
```

Erases and rewrites the sector for `dataId` with `data`, `dataVersion` and a CRC, unless it
already holds exactly that, to save flash wear.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `data` | in | `uint8_t *` | Data. Non-`NULL`. |
| `dataLen` | in | `uint16_t` | Data length, `0` to `SSF_CFG_MAX_STORAGE_SIZE - 16` |
| `dataId` | in | `dataId_t` | Block ID, `< SSF_CFG_MAX_SECTORS` |
| `dataVersion` | in | `dataVersion_t` | Version. `>= 0`. |

**Returns:** `true` if the erase and writes were made; `false` if unchanged (nothing written).
Invalid arguments trap via `SSF_REQUIRE`. The port macros report no failure, so `true` does not
prove that the data is stored: check with [`SSFCfgRead()`](#ssfcfgread), or call again, which
returns `false` once it is. Neither check finds a block that a power cut left marginal
([Notes](#notes)). After a failed erase or write the old data may be gone too.

**Example:**

<!-- doccheck: body -->
```c
#define MY_CFG_ID  (0u)
#define MY_CFG_VER (1u)

uint8_t cfg[32];

cfg[0] = 0x01u;
cfg[1] = 0x02u;

if (SSFCfgWrite(cfg, 2u, MY_CFG_ID, MY_CFG_VER))
{
    /* written */
}

if (SSFCfgWrite(cfg, 2u, MY_CFG_ID, MY_CFG_VER) == false)
{
    /* unchanged, nothing written */
}
```

---

<a id="ssfcfgrewrite"></a>

### [↑](#functions) [`void SSFCfgRewrite()`](#functions)

```c
void SSFCfgRewrite(uint8_t *data, uint16_t dataLen, dataId_t dataId, dataVersion_t dataVersion);
```

Erases and rewrites the sector for `dataId` with `data`, `dataVersion` and a CRC, also when it
already holds exactly that. Use it after a reset that may have cut a write: the block can read
whole and still hold marginal cells ([Notes](#notes)). Each call costs an erase; use
[`SSFCfgWrite()`](#ssfcfgwrite) otherwise.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `data` | in | `uint8_t *` | Data. Non-`NULL`. |
| `dataLen` | in | `uint16_t` | Data length, `0` to `SSF_CFG_MAX_STORAGE_SIZE - 16` |
| `dataId` | in | `dataId_t` | Block ID, `< SSF_CFG_MAX_SECTORS` |
| `dataVersion` | in | `dataVersion_t` | Version. `>= 0`. |

**Returns:** nothing. Invalid arguments trap via `SSF_REQUIRE`. As with
[`SSFCfgWrite()`](#ssfcfgwrite), the port macros report no failure: check with
[`SSFCfgRead()`](#ssfcfgread).

**Example:**

<!-- doccheck: body -->
```c
#define MY_CFG_ID  (0u)
#define MY_CFG_VER (1u)

uint8_t cfg[32];
uint16_t cfgLen;
bool wasResetInWrite = true; /* From your reset cause or your own flag */

/* The block reads whole, but a write may have been cut: store it again */
if (wasResetInWrite && (SSFCfgRead(cfg, &cfgLen, sizeof(cfg), MY_CFG_ID) == MY_CFG_VER))
{
    SSFCfgRewrite(cfg, cfgLen, MY_CFG_ID, MY_CFG_VER);
}
```

---

<a id="ssfcfgread"></a>

### [↑](#functions) [`dataVersion_t SSFCfgRead()`](#functions)

```c
dataVersion_t SSFCfgRead(uint8_t *dataOut, uint16_t *dataLenOut, size_t dataSize, dataId_t dataId);
```

Reads the block for `dataId` into `dataOut` and checks the CRC of its header and data. A block
that does not check is read once more, so one wrong read does not make a good block read as not
found.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `dataOut` | out | `uint8_t *` | Data. Non-`NULL`. May be overwritten even when the read fails. |
| `dataLenOut` | out | `uint16_t *` | Data length, written only on success. Non-`NULL`. |
| `dataSize` | in | `size_t` | Size of `dataOut`; smaller than the stored data fails the read, so make it hold the largest block any version of the firmware has stored. A block that does not fit cannot be told from none: if firmware may be rolled back, a later version's block may be larger, so make it `SSF_CFG_MAX_STORAGE_SIZE` - 16 |
| `dataId` | in | `dataId_t` | Block ID, `< SSF_CFG_MAX_SECTORS` |

**Returns:** the stored version; [`SSF_CFG_DATA_VERSION_INVALID`](#ssf-cfg-data-version-invalid)
if there is no valid block or it does not fit.

**Example:**

<!-- doccheck: body -->
```c
#define MY_CFG_ID    (0u)
#define MY_CFG_VER_1 (1u)
#define MY_CFG_VER_2 (2u)
#define MY_CFG_LEN   (32u)  /* This version's block */

/* Holds any block that fits a sector: a newer version's larger one would read as not found */
uint8_t       cfg[SSF_CFG_MAX_STORAGE_SIZE - 16u];
uint16_t      cfgLen;
dataVersion_t ver;

ver = SSFCfgRead(cfg, &cfgLen, sizeof(cfg), MY_CFG_ID);

if (ver == MY_CFG_VER_2)
{
    /* current */
}
else if (ver == MY_CFG_VER_1)
{
    /* ... migrate cfg to V2 ... */
    SSFCfgWrite(cfg, cfgLen, MY_CFG_ID, MY_CFG_VER_2);
}
else if (ver == SSF_CFG_DATA_VERSION_INVALID)
{
    /* not found: write defaults */
    memset(cfg, 0, MY_CFG_LEN);
    SSFCfgWrite(cfg, MY_CFG_LEN, MY_CFG_ID, MY_CFG_VER_2);
}
else
{
    /* Stored by newer firmware (this one was rolled back): run on defaults, do not overwrite */
    memset(cfg, 0, sizeof(cfg));
}
```
