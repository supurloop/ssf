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
- Data per ID is at most `SSF_MAX_CFG_DATA_SIZE` bytes: `SSF_CFG_MAX_STORAGE_SIZE` minus the
  internal 16-byte header.
- A CRC-32 covers the header (length, version, ID) and the data.
- A write erases the sector before programming it, so power loss during a write can lose both the
  old and the new block; the next read then returns `SSF_CFG_DATA_VERSION_INVALID`. Keep defaults
  to fall back on.
- **Thread-safe builds** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`): call
  [`SSFCfgInit()`](#ssfcfginit) first; `Read`/`Write` assert otherwise. `Init`/`DeInit` exist
  only in those builds.

<a id="configuration"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) Configuration

Options are in [`_opt/ssfcfg_opt.h`](../../_opt/ssfcfg_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_CFG_MAX_STORAGE_SIZE` | `4096` | Bytes in one erasable NV sector, at most 65536 |
| `SSF_CFG_WRITE_CHECK_CHUNK_SIZE` | `32` | Stack buffer for the unchanged-data check; lower to save stack |
| `SSF_CFG_ENABLE_STORAGE_RAM` | `1` | `1`: RAM-simulated storage (tests). `0`: hardware via the port macros below. |
| `SSF_CFG_MAX_SECTORS` | `3` | Number of sectors, so of `dataId_t` values, for any storage |
| `SSF_CFG_TYPEDEF_STRUCT` | `typedef struct` | Add a packed attribute to the internal header if needed |

**Port macros** (implement when `SSF_CFG_ENABLE_STORAGE_RAM` is `0`; as shipped they model blank
storage, reading `0xff`, so every read reports no data):

| Macro | Description |
|-------|-------------|
| `SSF_CFG_ERASE_STORAGE(dataId)` | Erase the sector for `dataId` |
| `SSF_CFG_WRITE_STORAGE(data, dataLen, dataId, dataOffset)` | Write `dataLen` bytes at `dataOffset` in the sector |
| `SSF_CFG_READ_STORAGE(data, dataSize, dataId, dataOffset)` | Read `dataSize` bytes at `dataOffset` in the sector |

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
| 440–470 B | 4.0–12 KB | 100–120 B | — |

- **Static RAM:** only RAM storage uses any: `SSF_CFG_MAX_SECTORS` × `SSF_CFG_MAX_STORAGE_SIZE`.

<a id="api-summary"></a>

## [↑](#ssfcfg--version-controlled-configuration-storage) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFCfgInit()`](#ssfcfginit) | Initialize (thread-safe builds only) |
| [`void SSFCfgDeInit()`](#ssfcfgdeinit) | De-initialize (thread-safe builds only) |
| [`bool SSFCfgWrite(data, dataLen, dataId, dataVersion)`](#ssfcfgwrite) | Write a block unless unchanged |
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

De-initializes the module mutex. `Read`/`Write` then assert until the next `Init`.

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
| `dataLen` | in | `uint16_t` | Data length, `0` to `SSF_MAX_CFG_DATA_SIZE` |
| `dataId` | in | `dataId_t` | Block ID, `< SSF_CFG_MAX_SECTORS` |
| `dataVersion` | in | `dataVersion_t` | Version. `>= 0`. |

**Returns:** `true` if the erase and writes were made; `false` if unchanged (nothing written).
Invalid arguments trap via `SSF_REQUIRE`. The port macros report no failure, so `true` does not
prove that the data is stored: check with [`SSFCfgRead()`](#ssfcfgread), or call again, which
returns `false` once it is. After a failed erase or write the old data may be gone too.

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

<a id="ssfcfgread"></a>

### [↑](#functions) [`dataVersion_t SSFCfgRead()`](#functions)

```c
dataVersion_t SSFCfgRead(uint8_t *dataOut, uint16_t *dataLenOut, size_t dataSize, dataId_t dataId);
```

Reads the block for `dataId` into `dataOut` and checks the CRC of its header and data.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `dataOut` | out | `uint8_t *` | Data. Non-`NULL`. May be overwritten even when the read fails. |
| `dataLenOut` | out | `uint16_t *` | Data length, written only on success. Non-`NULL`. |
| `dataSize` | in | `size_t` | Size of `dataOut`; smaller than the stored data fails the read |
| `dataId` | in | `dataId_t` | Block ID, `< SSF_CFG_MAX_SECTORS` |

**Returns:** the stored version; [`SSF_CFG_DATA_VERSION_INVALID`](#ssf-cfg-data-version-invalid)
if there is no valid block or it does not fit.

**Example:**

<!-- doccheck: body -->
```c
#define MY_CFG_ID    (0u)
#define MY_CFG_VER_1 (1u)
#define MY_CFG_VER_2 (2u)

uint8_t       cfg[32];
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
else
{
    /* not found: write defaults */
    memset(cfg, 0, sizeof(cfg));
    SSFCfgWrite(cfg, sizeof(cfg), MY_CFG_ID, MY_CFG_VER_2);
}
```
