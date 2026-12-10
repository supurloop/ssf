# ssfmpool — Memory Pool Interface

[SSF](../../README.md) | [Data Structures](../../_struct/README.md)

Fixed-size block memory pool: every block is taken from the heap at init, then allocate and
free are O(1) with no fragmentation.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfmpool.h -->

<a id="dependencies"></a>

## [↑](#ssfmpool--memory-pool-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssfmpool_opt.h`](../../_opt/ssfmpool_opt.h) (aggregated through `ssfoptions.h`)
- [ssfll](ssfll.md) — Linked list (used internally)

<a id="notes"></a>

## [↑](#ssfmpool--memory-pool-interface) Notes

- **Alloc on an empty pool traps** (it never returns `NULL`); check
  [`SSFMPoolIsEmpty()`](#ssfmpoolisempty) first.
- A canary after each block is checked by `Alloc` and `Free`; an overrun traps.
- Blocks are aligned to `SSF_MPOOL_ALIGN`, so any type fits. `SSF_MALLOC` must return memory
  aligned that strictly; `SSFMPoolInit()` traps otherwise.
- Blocks are zeroed at init only, not on each `Alloc`.

<a id="configuration"></a>

## [↑](#ssfmpool--memory-pool-interface) Configuration

Options are in [`ssfmpool_opt.h`](../../_opt/ssfmpool_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-mpool-debug"></a>`SSF_MPOOL_DEBUG` | `0` | `1` keeps a heap record per block for leak analysis; adds `blocks` heap allocations |

<a id="resources"></a>

## [↑](#ssfmpool--memory-pool-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 670 B | — | 56 B | blocks × (blockSize + 20 B) |

- **Needs:** [ssfll](ssfll.md) (700 B).
- **Heap:** each block is allocated at init with a 16 B header and a 4 B canary/owner trailer;
  `SSFMPoolDeInit()` frees them. 8 blocks of 64 B take 672 B.

<a id="api-summary"></a>

## [↑](#ssfmpool--memory-pool-interface) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`void SSFMPoolInit(pool, blocks, blockSize)`](#ssfmpoolinit) | Allocate the pool's blocks |
| [`void SSFMPoolDeInit(pool)`](#ssfmpooldeinit) | Free the pool's blocks |
| [`void *SSFMPoolAlloc(pool, size, owner)`](#ssfmpoolalloc) | Take a block |
| [`void *SSFMPoolFree(pool, mpool)`](#ssfmpoolfree) | Return a block |
| [`uint32_t SSFMPoolBlockSize(pool)`](#ssfmpoolblocksize) | Block size |
| [`uint32_t SSFMPoolSize(pool)`](#ssfmpoolsize) | Total blocks |
| [`uint32_t SSFMPoolLen(pool)`](#ssfmpoollen) | Free blocks |
| [`bool SSFMPoolIsEmpty(pool)`](#ssfmpoolisempty) | No free blocks |
| [`bool SSFMPoolIsFull(pool)`](#ssfmpoolisfull) | All blocks free |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfmpool-t"></a>`SSFMPool_t` | Struct | Pool; opaque |
| `SSF_MPOOL_MAX_BLOCK_SIZE` | Constant | Largest `blockSize`: `SSF_MPOOL_MAX_MEM_SIZE` less header and canary (65,525 on XC16) |
| `SSF_MPOOL_MAX_MEM_SIZE` | Constant | Smaller of `UINT32_MAX` and `SIZE_MAX` |
| `SSF_MPOOL_HDR_SIZE` | Constant | Aligned header bytes before each block |
| `SSF_MPOOL_ALIGN` | Constant | Block alignment: the strictest basic C type |

<a id="function-reference"></a>

## [↑](#ssfmpool--memory-pool-interface) Function Reference

<a id="ssfmpoolinit"></a>

### [↑](#functions) [`void SSFMPoolInit()`](#functions)

```c
void SSFMPoolInit(SSFMPool_t *pool, uint32_t blocks, uint32_t blockSize);
```

Allocates `blocks` zeroed blocks of `blockSize` bytes from the heap. Traps if `malloc` fails.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | out | [`SSFMPool_t *`](#type-ssfmpool-t) | Pool, not already initialized. Non-`NULL`. |
| `blocks` | in | `uint32_t` | Block count. `> 0`. |
| `blockSize` | in | `uint32_t` | Block size. 1 to `SSF_MPOOL_MAX_BLOCK_SIZE`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
```

---

<a id="ssfmpooldeinit"></a>

### [↑](#functions) [`void SSFMPoolDeInit()`](#functions)

```c
void SSFMPoolDeInit(SSFMPool_t *pool);
```

Zeroes and frees every block. Traps unless all blocks are free.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in-out | [`SSFMPool_t *`](#type-ssfmpool-t) | Pool with all blocks free. Non-`NULL`. |

**Returns:** Nothing.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
SSFMPoolDeInit(&pool);
```

---

<a id="ssfmpoolalloc"></a>

### [↑](#functions) [`void *SSFMPoolAlloc()`](#functions)

```c
void *SSFMPoolAlloc(SSFMPool_t *pool, uint32_t size, uint8_t owner);
```

Takes a free block. Its contents are whatever the last user left.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in-out | [`SSFMPool_t *`](#type-ssfmpool-t) | Pool, not empty. Non-`NULL`. |
| `size` | in | `uint32_t` | Bytes needed. `<= blockSize`. |
| `owner` | in | `uint8_t` | Caller tag for leak analysis, stored after the block's canary |

**Returns:** the block, aligned to `SSF_MPOOL_ALIGN`.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;
MyMsg_t *msg;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));

if (SSFMPoolIsEmpty(&pool) == false)
{
    msg = (MyMsg_t *)SSFMPoolAlloc(&pool, sizeof(MyMsg_t), 0x01u);
    msg->id = 42u;
}
```

---

<a id="ssfmpoolfree"></a>

### [↑](#functions) [`void *SSFMPoolFree()`](#functions)

```c
void *SSFMPoolFree(SSFMPool_t *pool, void *mpool);
```

Checks the block's canary and returns the block to the pool.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in-out | [`SSFMPool_t *`](#type-ssfmpool-t) | Pool the block came from. Non-`NULL`. |
| `mpool` | in | `void *` | Block from `SSFMPoolAlloc()` on this pool. Non-`NULL`. |

**Returns:** `NULL`, so `ptr = SSFMPoolFree(&pool, ptr);` clears the pointer.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;
MyMsg_t *msg;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
msg = (MyMsg_t *)SSFMPoolAlloc(&pool, sizeof(MyMsg_t), 0x01u);

msg = (MyMsg_t *)SSFMPoolFree(&pool, msg);
/* msg == NULL */
```

---

<a id="ssfmpoolblocksize"></a>

### [↑](#functions) [`uint32_t SSFMPoolBlockSize()`](#functions)

```c
uint32_t SSFMPoolBlockSize(const SSFMPool_t *pool);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in | [`const SSFMPool_t *`](#type-ssfmpool-t) | Initialized pool. Non-`NULL`. |

**Returns:** `blockSize` from `SSFMPoolInit()`.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
SSFMPoolBlockSize(&pool);   /* returns sizeof(MyMsg_t) */
```

---

<a id="ssfmpoolsize"></a>

### [↑](#functions) [`uint32_t SSFMPoolSize()`](#functions)

```c
uint32_t SSFMPoolSize(const SSFMPool_t *pool);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in | [`const SSFMPool_t *`](#type-ssfmpool-t) | Initialized pool. Non-`NULL`. |

**Returns:** `blocks` from `SSFMPoolInit()`.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
SSFMPoolSize(&pool);   /* returns 4 */
```

---

<a id="ssfmpoollen"></a>

### [↑](#functions) [`uint32_t SSFMPoolLen()`](#functions)

```c
uint32_t SSFMPoolLen(const SSFMPool_t *pool);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in | [`const SSFMPool_t *`](#type-ssfmpool-t) | Initialized pool. Non-`NULL`. |

**Returns:** the number of free blocks.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;
MyMsg_t *msg;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
SSFMPoolLen(&pool);   /* returns 4 */

msg = (MyMsg_t *)SSFMPoolAlloc(&pool, sizeof(MyMsg_t), 0x01u);
SSFMPoolLen(&pool);   /* returns 3 */
```

---

<a id="ssfmpoolisempty"></a>

### [↑](#functions) [`bool SSFMPoolIsEmpty()`](#functions)

```c
bool SSFMPoolIsEmpty(const SSFMPool_t *pool);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in | [`const SSFMPool_t *`](#type-ssfmpool-t) | Initialized pool. Non-`NULL`. |

**Returns:** `true` if every block is allocated.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;
MyMsg_t *msgs[4];
uint32_t i;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
SSFMPoolIsEmpty(&pool);   /* returns false */

for (i = 0; i < 4u; i++) { msgs[i] = (MyMsg_t *)SSFMPoolAlloc(&pool, sizeof(MyMsg_t), 0x01u); }
SSFMPoolIsEmpty(&pool);   /* returns true */
```

---

<a id="ssfmpoolisfull"></a>

### [↑](#functions) [`bool SSFMPoolIsFull()`](#functions)

```c
bool SSFMPoolIsFull(const SSFMPool_t *pool);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pool` | in | [`const SSFMPool_t *`](#type-ssfmpool-t) | Initialized pool. Non-`NULL`. |

**Returns:** `true` if every block is free, as `SSFMPoolDeInit()` requires.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { uint32_t id; uint8_t payload[16]; } MyMsg_t;

SSFMPool_t pool;
MyMsg_t *msg;

SSFMPoolInit(&pool, 4u, sizeof(MyMsg_t));
SSFMPoolIsFull(&pool);   /* returns true */

msg = (MyMsg_t *)SSFMPoolAlloc(&pool, sizeof(MyMsg_t), 0x01u);
SSFMPoolIsFull(&pool);   /* returns false */
```
