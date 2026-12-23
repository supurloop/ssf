# ssfheap — Integrity-Checked Heap Interface

[SSF](../../README.md) | [Data Structures](../../_struct/README.md)

Heap over a caller buffer (never `malloc`) that checks block header checksums and the next block
on every operation, catches double frees, and tags each block with an owner mark. Headers use
`+`/`-` markers visible in memory dumps. Not a drop-in `malloc`/`free`.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfheap.h -->

<a id="dependencies"></a>

## [↑](#ssfheap--integrity-checked-heap-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssfheap_opt.h`](../../_opt/ssfheap_opt.h) (aggregated through `ssfoptions.h`)
- [ssfll](ssfll.md) — linked list
- [ssffcsum](../_edc/ssffcsum.md) — Fletcher checksum for block headers

<a id="notes"></a>

## [↑](#ssfheap--integrity-checked-heap-interface) Notes

- Handles and allocation pointers must be `NULL` before Init/Alloc; Free and DeInit set them
  back to `NULL`. A double free or any corruption traps.
- DeInit traps if any allocation remains.
- Allocations are aligned to 8 bytes (`sizeof(uint64_t)`); any word size from 8 to 64 bits works.
- With `SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`, each heap's calls are serialized by its mutex,
  except Init and DeInit.
- **No DBC in the per-block checksum helper** `_SSFFCSum8Block`: it runs on every block header
  visited, for callers that already hold a non-`NULL` block.

<a id="configuration"></a>

## [↑](#ssfheap--integrity-checked-heap-interface) Configuration

Options are in [`ssfheap_opt.h`](../../_opt/ssfheap_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-heap-set-block-check"></a>`SSF_HEAP_SET_BLOCK_CHECK` | `0` | `1` re-checks block headers after every change (more code and time); for porting |

<a id="resources"></a>

## [↑](#ssfheap--integrity-checked-heap-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.8 KB | — | 160 B | — |

- No levers. The heap memory is the caller's buffer.
- **Debug:** [`SSF_HEAP_SET_BLOCK_CHECK`](#opt-heap-set-block-check) `1` is off in every measured configuration.

<a id="api-summary"></a>

## [↑](#ssfheap--integrity-checked-heap-interface) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|------------------|-------------|
| [`uint32_t SSFHeapInitMinMemSize()`](#ssfheapinitminmemsize) | Smallest heap buffer |
| [`void SSFHeapInit(handleOut, heapMem, heapMemSize, heapMark, isZeroed)`](#ssfheapinit) | Initialize a heap |
| [`void SSFHeapDeInit(handleInOut, isZeroed)`](#ssfheapdeinit) | De-initialize |
| [`void SSFHeapCheck(handle)`](#ssfheapcheck) | Check integrity |
| [`void SSFHeapStatus(handle, statusOut)`](#ssfheapstatus) | Usage statistics |
| [`bool SSFHeapAlloc(handle, heapMemOut, size, mark, isZeroed)`](#ssfheapalloc) | Allocate |
| [`bool SSFHeapAllocResize(handle, heapMemInOut, newSize, newMark, newIsZeroed)`](#ssfheapallocresize) | Resize |
| [`void SSFHeapDealloc(handle, heapMemInOut, markOutOpt, isZeroed)`](#ssfheapdealloc) | Free |
| [`bool SSFHeapMalloc(handle, heapMemOut, size, mark)`](#ssf-heap-malloc) | Macro: allocate |
| [`bool SSFHeapMallocAndZero(handle, heapMemOut, size, mark)`](#ssf-heap-malloc-and-zero) | Macro: allocate zeroed |
| [`bool SSFHeapRealloc(handle, heapMemOut, newSize, newMark)`](#ssf-heap-realloc) | Macro: resize |
| [`bool SSFHeapReallocAndZeroNew(handle, heapMemOut, newSize, newMark)`](#ssf-heap-realloc-and-zero-new) | Macro: resize, zeroing growth |
| [`void SSFHeapFree(handle, heapMemOut, markOutOpt)`](#ssf-heap-free) | Macro: free |
| [`void SSFHeapFreeAndZero(handle, heapMemOut, markOutOpt)`](#ssf-heap-free-and-zero) | Macro: free and zero |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfheaphandle-t"></a>`SSFHeapHandle_t` | Typedef | Heap handle (`void *`); opaque. `NULL` before Init and after DeInit. |
| <a id="type-ssfheapstatus-t"></a>`SSFHeapStatus_t` | Struct | Filled by [`SSFHeapStatus()`](#ssfheapstatus): `allocatableSize` (free bytes after Init), `allocatableLen` (free now), `minAllocatableLen` (low-water mark), `numBlocks`, `numAllocatableBlocks` (free blocks), `maxAllocatableBlockLen` (largest free block), `numTotalAllocRequests`, `numAllocRequests` (successful), `numFreeRequests` |

<a id="function-reference"></a>

## [↑](#ssfheap--integrity-checked-heap-interface) Function Reference

<a id="ssfheapinitminmemsize"></a>

### [↑](#functions) [`uint32_t SSFHeapInitMinMemSize()`](#functions)

```c
uint32_t SSFHeapInitMinMemSize(void);
```

**Returns:** the smallest `heapMemSize` [`SSFHeapInit()`](#ssfheapinit) accepts; it leaves almost no
room to allocate.

**Example:**

<!-- doccheck: body -->
```c
uint32_t minSize;

minSize = SSFHeapInitMinMemSize();
/* heap buffers must be larger to allocate anything */
```

---

<a id="ssfheapinit"></a>

### [↑](#functions) [`void SSFHeapInit()`](#functions)

```c
void SSFHeapInit(SSFHeapHandle_t *handleOut, uint8_t *heapMem, uint32_t heapMemSize,
                 uint8_t heapMark, bool isZeroed);
```

Initializes a heap in `heapMem`, which must outlive it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handleOut` | out | [`SSFHeapHandle_t *`](#type-ssfheaphandle-t) | Heap handle; `*handleOut` must be `NULL`. Non-`NULL`. |
| `heapMem` | in | `uint8_t *` | Heap memory. Non-`NULL`. |
| `heapMemSize` | in | `uint32_t` | Size of `heapMem`, `≥` [`SSFHeapInitMinMemSize()`](#ssfheapinitminmemsize) |
| `heapMark` | in | `uint8_t` | Mark for the heap's own blocks; pick one per heap to tell heaps apart in dumps |
| `isZeroed` | in | `bool` | `true` zeroes all of `heapMem`; `false` only the handle area |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapDeInit(&h, false);
```

---

<a id="ssfheapdeinit"></a>

### [↑](#functions) [`void SSFHeapDeInit()`](#functions)

```c
void SSFHeapDeInit(SSFHeapHandle_t *handleInOut, bool isZeroed);
```

De-initializes a heap with no allocations left (else traps) and sets `*handleInOut` to `NULL`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handleInOut` | in-out | [`SSFHeapHandle_t *`](#type-ssfheaphandle-t) | Heap handle, not `NULL`. Non-`NULL`. |
| `isZeroed` | in | `bool` | `true` zeroes all of `heapMem`; `false` only the handle area |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapDeInit(&h, false);
/* h == NULL */
```

---

<a id="ssfheapcheck"></a>

### [↑](#functions) [`void SSFHeapCheck()`](#functions)

```c
void SSFHeapCheck(SSFHeapHandle_t handle);
```

Walks every block header and traps on any corruption.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapCheck(h);
SSFHeapDeInit(&h, false);
```

---

<a id="ssfheapstatus"></a>

### [↑](#functions) [`void SSFHeapStatus()`](#functions)

```c
void SSFHeapStatus(SSFHeapHandle_t handle, SSFHeapStatus_t *statusOut);
```

Merges adjacent free blocks, then fills `*statusOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `statusOut` | out | [`SSFHeapStatus_t *`](#type-ssfheapstatus-t) | Statistics. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
SSFHeapStatus_t status;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapMalloc(h, &ptr, 64u, APP_MARK);

SSFHeapStatus(h, &status);
/* allocatableLen == allocatableSize - 64 - block overhead */
/* status.numAllocRequests == 1 */

SSFHeapFree(h, &ptr, NULL);
SSFHeapDeInit(&h, false);
```

---

<a id="ssfheapalloc"></a>

### [↑](#functions) [`bool SSFHeapAlloc()`](#functions)

```c
bool SSFHeapAlloc(SSFHeapHandle_t handle, void **heapMemOut, uint32_t size, uint8_t mark,
                  bool isZeroed);
```

Allocates `size` bytes, first fit. Usually called through
[`SSFHeapMalloc()`](#ssf-heap-malloc) / [`SSFHeapMallocAndZero()`](#ssf-heap-malloc-and-zero).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemOut` | out | `void **` | Block, or `NULL` on failure; `*heapMemOut` must be `NULL`. Non-`NULL`. |
| `size` | in | `uint32_t` | Bytes; `0` gives a minimum block |
| `mark` | in | `uint8_t` | Owner mark |
| `isZeroed` | in | `bool` | `true` zeroes the block |

**Returns:** `true` on success; `false` if no free block is large enough.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);

if (SSFHeapAlloc(h, (void **)&ptr, 64u, APP_MARK, false))
{
    SSFHeapDealloc(h, (void **)&ptr, NULL, false);
    /* ptr == NULL */
}

SSFHeapDeInit(&h, false);
```

---

<a id="ssfheapallocresize"></a>

### [↑](#functions) [`bool SSFHeapAllocResize()`](#functions)

```c
bool SSFHeapAllocResize(SSFHeapHandle_t handle, void **heapMemInOut, uint32_t newSize,
                        uint8_t newMark, bool newIsZeroed);
```

Resizes `*heapMemInOut`, or allocates if it is `NULL`. The block may move; contents are kept up to
the smaller size. On failure the original block is untouched. Traps on a freed block or corruption.
Usually called through [`SSFHeapRealloc()`](#ssf-heap-realloc) / [`SSFHeapReallocAndZeroNew()`](#ssf-heap-realloc-and-zero-new).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemInOut` | in-out | `void **` | Block or `NULL`; updated on success. Non-`NULL`. |
| `newSize` | in | `uint32_t` | Bytes; `0` gives a minimum block |
| `newMark` | in | `uint8_t` | Owner mark |
| `newIsZeroed` | in | `bool` | `true` zeroes the added bytes |

**Returns:** `true` on success; `false` if no free block is large enough.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapAlloc(h, (void **)&ptr, 64u, APP_MARK, false);

if (SSFHeapAllocResize(h, (void **)&ptr, 128u, APP_MARK, false))
{
    /* 128 bytes; first 64 kept */
}
/* on failure ptr is unchanged */

if (ptr != NULL) { SSFHeapDealloc(h, (void **)&ptr, NULL, false); }
SSFHeapDeInit(&h, false);
```

---

<a id="ssfheapdealloc"></a>

### [↑](#functions) [`void SSFHeapDealloc()`](#functions)

```c
void SSFHeapDealloc(SSFHeapHandle_t handle, void **heapMemInOut, uint8_t *markOutOpt,
                    bool isZeroed);
```

Frees `*heapMemInOut` and sets it to `NULL`; traps on a double free or corruption. Usually called
through [`SSFHeapFree()`](#ssf-heap-free) / [`SSFHeapFreeAndZero()`](#ssf-heap-free-and-zero).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemInOut` | in-out | `void **` | Block, not `NULL`. Non-`NULL`. |
| `markOutOpt` | out | `uint8_t *` | Block's mark. May be `NULL`. |
| `isZeroed` | in | `bool` | `true` zeroes the block |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;
uint8_t mark;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapAlloc(h, (void **)&ptr, 64u, APP_MARK, false);

SSFHeapDealloc(h, (void **)&ptr, &mark, false);
/* ptr == NULL; mark == APP_MARK */

SSFHeapDeInit(&h, false);
```

---

<a id="convenience-macros"></a>

### [↑](#functions) [Convenience Macros](#functions)

Wrappers that fix the `isZeroed` argument; prefer them to the functions.

---

<a id="ssf-heap-malloc"></a>

#### [↑](#functions) [`bool SSFHeapMalloc()`](#functions)

```c
#define SSFHeapMalloc(handle, heapMemOut, size, mark) \
    SSFHeapAlloc(handle, (void **)heapMemOut, size, mark, false)
```

[`SSFHeapAlloc()`](#ssfheapalloc), not zeroed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemOut` | out | `void **` | Block, or `NULL` on failure; `*heapMemOut` must be `NULL`. Non-`NULL`. |
| `size` | in | `uint32_t` | Bytes |
| `mark` | in | `uint8_t` | Owner mark |

**Returns:** `true` on success; `false` if no free block is large enough.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);

if (SSFHeapMalloc(h, &ptr, 64u, APP_MARK))
{
    SSFHeapFree(h, &ptr, NULL);
    /* ptr == NULL */
}

SSFHeapDeInit(&h, false);
```

---

<a id="ssf-heap-malloc-and-zero"></a>

#### [↑](#functions) [`bool SSFHeapMallocAndZero()`](#functions)

```c
#define SSFHeapMallocAndZero(handle, heapMemOut, size, mark) \
    SSFHeapAlloc(handle, (void **)heapMemOut, size, mark, true)
```

[`SSFHeapAlloc()`](#ssfheapalloc), zeroed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemOut` | out | `void **` | Block, or `NULL` on failure; `*heapMemOut` must be `NULL`. Non-`NULL`. |
| `size` | in | `uint32_t` | Bytes |
| `mark` | in | `uint8_t` | Owner mark |

**Returns:** `true` on success; `false` if no free block is large enough.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);

if (SSFHeapMallocAndZero(h, &ptr, 64u, APP_MARK))
{
    /* 64 zero bytes */
    SSFHeapFree(h, &ptr, NULL);
}

SSFHeapDeInit(&h, false);
```

---

<a id="ssf-heap-realloc"></a>

#### [↑](#functions) [`bool SSFHeapRealloc()`](#functions)

```c
#define SSFHeapRealloc(handle, heapMemOut, newSize, newMark) \
    SSFHeapAllocResize(handle, (void **)heapMemOut, newSize, newMark, false)
```

[`SSFHeapAllocResize()`](#ssfheapallocresize); added bytes not zeroed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemOut` | in-out | `void **` | Block or `NULL`; updated on success. Non-`NULL`. |
| `newSize` | in | `uint32_t` | Bytes |
| `newMark` | in | `uint8_t` | Owner mark |

**Returns:** `true` on success; `false` if no free block is large enough.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapMalloc(h, &ptr, 64u, APP_MARK);

if (SSFHeapRealloc(h, &ptr, 128u, APP_MARK))
{
    /* bytes 64-127 not zeroed */
}
if (ptr != NULL) { SSFHeapFree(h, &ptr, NULL); }

SSFHeapDeInit(&h, false);
```

---

<a id="ssf-heap-realloc-and-zero-new"></a>

#### [↑](#functions) [`bool SSFHeapReallocAndZeroNew()`](#functions)

```c
#define SSFHeapReallocAndZeroNew(handle, heapMemOut, newSize, newMark) \
    SSFHeapAllocResize(handle, (void **)heapMemOut, newSize, newMark, true)
```

[`SSFHeapAllocResize()`](#ssfheapallocresize); added bytes zeroed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemOut` | in-out | `void **` | Block or `NULL`; updated on success. Non-`NULL`. |
| `newSize` | in | `uint32_t` | Bytes |
| `newMark` | in | `uint8_t` | Owner mark |

**Returns:** `true` on success; `false` if no free block is large enough.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapMalloc(h, &ptr, 64u, APP_MARK);

if (SSFHeapReallocAndZeroNew(h, &ptr, 128u, APP_MARK))
{
    /* bytes 64-127 zeroed */
}
if (ptr != NULL) { SSFHeapFree(h, &ptr, NULL); }

SSFHeapDeInit(&h, false);
```

---

<a id="ssf-heap-free"></a>

#### [↑](#functions) [`void SSFHeapFree()`](#functions)

```c
#define SSFHeapFree(handle, heapMemOut, markOutOpt) \
    SSFHeapDealloc(handle, (void **)heapMemOut, markOutOpt, false)
```

[`SSFHeapDealloc()`](#ssfheapdealloc), not zeroed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemOut` | in-out | `void **` | Block, not `NULL`; set to `NULL` |
| `markOutOpt` | out | `uint8_t *` | Block's mark. May be `NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapMalloc(h, &ptr, 64u, APP_MARK);

SSFHeapFree(h, &ptr, NULL);
/* ptr == NULL */

SSFHeapDeInit(&h, false);
```

---

<a id="ssf-heap-free-and-zero"></a>

#### [↑](#functions) [`void SSFHeapFreeAndZero()`](#functions)

```c
#define SSFHeapFreeAndZero(handle, heapMemOut, markOutOpt) \
    SSFHeapDealloc(handle, (void **)heapMemOut, markOutOpt, true)
```

[`SSFHeapDealloc()`](#ssfheapdealloc), zeroed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFHeapHandle_t`](#type-ssfheaphandle-t) | Heap. Non-`NULL`. |
| `heapMemOut` | in-out | `void **` | Block, not `NULL`; set to `NULL` |
| `markOutOpt` | out | `uint8_t *` | Block's mark. May be `NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
#define HEAP_SIZE  (1024u)
#define HEAP_MARK  ('H')
#define APP_MARK   ('A')

uint8_t heapMem[HEAP_SIZE];
SSFHeapHandle_t h = NULL;
uint8_t *ptr = NULL;

SSFHeapInit(&h, heapMem, sizeof(heapMem), HEAP_MARK, false);
SSFHeapMalloc(h, &ptr, 64u, APP_MARK);

SSFHeapFreeAndZero(h, &ptr, NULL);
/* ptr == NULL; freed block memory zeroed */

SSFHeapDeInit(&h, false);
```
