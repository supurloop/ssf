# ssfll — Linked List Interface

[SSF](../../README.md) | [Data Structures](../../_struct/README.md)

Intrusive doubly linked list with a size limit, used as a FIFO, a stack or an ordered list.
Items are caller-owned structs that start with an `SSFLLItem_t`.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfll.h -->

<a id="dependencies"></a>

## [↑](#ssfll--linked-list-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfll--linked-list-interface) Notes

- **`SSFLLItem_t` must be the first field** of each item struct, so the item and struct pointers
  are interchangeable.
- **Zero an item before its first insert** (`MyItem_t a = {0};`); inserting an item that is in a
  list, or has a stale link, traps. Removal clears the link.
- FIFO push and pop work at opposite ends: push at the head, pop at the tail.

<a id="configuration"></a>

## [↑](#ssfll--linked-list-interface) Configuration

None.

<a id="resources"></a>

## [↑](#ssfll--linked-list-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 700 B | — | 24 B | — |

- No levers. Each list and its items belong to the caller.

<a id="api-summary"></a>

## [↑](#ssfll--linked-list-interface) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`void SSFLLInit(ll, maxSize)`](#ssfllinit) | Initialize a list |
| [`void SSFLLDeInit(ll)`](#ssflldeinit) | De-initialize an empty list |
| [`bool SSFLLIsInited(ll)`](#ssfllisinited) | Initialized? |
| [`void SSFLLPutItem(ll, inItem, loc, locItemOpt)`](#ssfllputitem) | Insert at head, tail or after an item |
| [`bool SSFLLGetItem(ll, itemOut, loc, locItemOpt)`](#ssfllgetitem) | Remove from head, tail or a given item |
| [`bool SSFLLIsEmpty(ll)`](#ssfllisempty) | No items? |
| [`bool SSFLLIsFull(ll)`](#ssfllisfull) | At `maxSize`? |
| [`uint32_t SSFLLSize(ll)`](#ssfllsize) | `maxSize` |
| [`uint32_t SSFLLLen(ll)`](#ssflllen) | Item count |
| [`uint32_t SSFLLUnused(ll)`](#ssfllunused) | `Size - Len` |
| [`void SSF_LL_STACK_PUSH(ll, inItem)`](#ssf-ll-stack-push) | Macro: push at head |
| [`bool SSF_LL_STACK_POP(ll, outItem)`](#ssf-ll-stack-pop) | Macro: pop from head |
| [`void SSF_LL_FIFO_PUSH(ll, inItem)`](#ssf-ll-fifo-push) | Macro: enqueue at head |
| [`bool SSF_LL_FIFO_POP(ll, outItem)`](#ssf-ll-fifo-pop) | Macro: dequeue from tail |
| [`void SSF_LL_PUT(ll, inItem, locItem)`](#ssf-ll-put) | Macro: insert `inItem` after `locItem` |
| [`bool SSF_LL_GET(ll, outItem, locItem)`](#ssf-ll-get) | Macro: remove `locItem` from the list |
| [`SSFLLItem_t *SSF_LL_HEAD(ll)`](#ssf-ll-head) | Macro: head item or `NULL` |
| [`SSFLLItem_t *SSF_LL_TAIL(ll)`](#ssf-ll-tail) | Macro: tail item or `NULL` |
| [`SSFLLItem_t *SSF_LL_NEXT_ITEM(item)`](#ssf-ll-next-item) | Macro: next item or `NULL` |
| [`SSFLLItem_t *SSF_LL_PREV_ITEM(item)`](#ssf-ll-prev-item) | Macro: previous item or `NULL` |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfllitem-t"></a>`SSFLLItem_t` | Struct | Link; first field of each item struct; opaque |
| <a id="type-ssfll-t"></a>`SSFLL_t` | Struct | List; opaque |
| <a id="type-ssf-ll-loc-t"></a>`SSF_LL_LOC_t` | Enum | Position: `SSF_LL_LOC_HEAD`, `SSF_LL_LOC_TAIL`, or `SSF_LL_LOC_ITEM` (relative to `locItem`) |

<a id="function-reference"></a>

## [↑](#ssfll--linked-list-interface) Function Reference

<a id="ssfllinit"></a>

### [↑](#functions) [`void SSFLLInit()`](#functions)

```c
void SSFLLInit(SSFLL_t *ll, uint32_t maxSize);
```

Initializes an empty list that holds at most `maxSize` items.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | out | [`SSFLL_t *`](#type-ssfll-t) | List, not already initialized. Non-`NULL`. |
| `maxSize` | in | `uint32_t` | Item limit. `> 0`; `UINT32_MAX` for no practical limit. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFLL_t ll;

SSFLLInit(&ll, 10u);
```

---

<a id="ssflldeinit"></a>

### [↑](#functions) [`void SSFLLDeInit()`](#functions)

```c
void SSFLLDeInit(SSFLL_t *ll);
```

De-initializes a list. Traps unless the list is empty.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | Empty list. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFLL_t ll;

SSFLLInit(&ll, 10u);
SSFLLDeInit(&ll);
```

---

<a id="ssfllisinited"></a>

### [↑](#functions) [`bool SSFLLIsInited()`](#functions)

```c
bool SSFLLIsInited(SSFLL_t *ll);
```

Safe on a zeroed, never-initialized list.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`SSFLL_t *`](#type-ssfll-t) | List. Non-`NULL`. |

**Returns:** `true` if the list is initialized.

**Example:**

<!-- doccheck: body -->
```c
static SSFLL_t ll;   /* zero-initialized */

SSFLLIsInited(&ll);   /* returns false */
SSFLLInit(&ll, 10u);
SSFLLIsInited(&ll);   /* returns true */
SSFLLDeInit(&ll);
SSFLLIsInited(&ll);   /* returns false */
```

---

<a id="ssfllputitem"></a>

### [↑](#functions) [`void SSFLLPutItem()`](#functions)

```c
void SSFLLPutItem(SSFLL_t *ll, SSFLLItem_t *inItem, SSF_LL_LOC_t loc, SSFLLItem_t *locItemOpt);
```

Inserts `inItem`. The [macros](#convenience-macros) cover the common cases.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | List, not full. Non-`NULL`. |
| `inItem` | in | [`SSFLLItem_t *`](#type-ssfllitem-t) | Item, not in a list. Non-`NULL`. |
| `loc` | in | [`SSF_LL_LOC_t`](#type-ssf-ll-loc-t) | Head, tail, or after `locItemOpt` |
| `locItemOpt` | in | [`SSFLLItem_t *`](#type-ssfllitem-t) | `SSF_LL_LOC_ITEM`: item in `ll` to insert after, or `NULL` for the head. Otherwise `NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 0xA0u}, b = {{0}, 0xB0u}, c = {{0}, 0xC0u};

SSFLLInit(&ll, 10u);
SSFLLPutItem(&ll, (SSFLLItem_t *)&a, SSF_LL_LOC_HEAD, NULL); /* list: a */
SSFLLPutItem(&ll, (SSFLLItem_t *)&b, SSF_LL_LOC_TAIL, NULL); /* list: a → b */
SSFLLPutItem(&ll, (SSFLLItem_t *)&c, SSF_LL_LOC_ITEM,        /* list: a → c → b */
             (SSFLLItem_t *)&a);
```

---

<a id="ssfllgetitem"></a>

### [↑](#functions) [`bool SSFLLGetItem()`](#functions)

```c
bool SSFLLGetItem(SSFLL_t *ll, SSFLLItem_t **itemOut, SSF_LL_LOC_t loc, SSFLLItem_t *locItemOpt);
```

Removes an item and returns it in `*itemOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |
| `itemOut` | out | [`SSFLLItem_t **`](#type-ssfllitem-t) | Removed item. Non-`NULL`. |
| `loc` | in | [`SSF_LL_LOC_t`](#type-ssf-ll-loc-t) | Head, tail, or `locItemOpt` itself |
| `locItemOpt` | in | [`SSFLLItem_t *`](#type-ssfllitem-t) | `SSF_LL_LOC_ITEM`: item in `ll` to remove. Otherwise `NULL`. |

**Returns:** `false` if the list is empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 0xA0u}, b = {{0}, 0xB0u};
MyItem_t *out;

SSFLLInit(&ll, 10u);
SSFLLPutItem(&ll, (SSFLLItem_t *)&a, SSF_LL_LOC_TAIL, NULL); /* list: a */
SSFLLPutItem(&ll, (SSFLLItem_t *)&b, SSF_LL_LOC_TAIL, NULL); /* list: a → b */

if (SSFLLGetItem(&ll, (SSFLLItem_t **)&out, SSF_LL_LOC_HEAD, NULL))
{
    /* out == &a, out->data == 0xA0 */
}
if (SSFLLGetItem(&ll, (SSFLLItem_t **)&out, SSF_LL_LOC_ITEM,
                 (SSFLLItem_t *)&b))
{
    /* out == &b, out->data == 0xB0 */
}
```

---

<a id="ssfllisempty"></a>

### [↑](#functions) [`bool SSFLLIsEmpty()`](#functions)

```c
bool SSFLLIsEmpty(const SSFLL_t *ll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`const SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |

**Returns:** `true` if the list has no items.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u};

SSFLLInit(&ll, 10u);
SSFLLIsEmpty(&ll);   /* returns true */

SSFLLPutItem(&ll, (SSFLLItem_t *)&a, SSF_LL_LOC_HEAD, NULL);
SSFLLIsEmpty(&ll);   /* returns false */
```

---

<a id="ssfllisfull"></a>

### [↑](#functions) [`bool SSFLLIsFull()`](#functions)

```c
bool SSFLLIsFull(const SSFLL_t *ll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`const SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |

**Returns:** `true` if the list holds `maxSize` items.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFLLInit(&ll, 2u);
SSFLLIsFull(&ll);   /* returns false */

SSFLLPutItem(&ll, (SSFLLItem_t *)&a, SSF_LL_LOC_HEAD, NULL);
SSFLLPutItem(&ll, (SSFLLItem_t *)&b, SSF_LL_LOC_HEAD, NULL);
SSFLLIsFull(&ll);   /* returns true */
```

---

<a id="ssfllsize"></a>

### [↑](#functions) [`uint32_t SSFLLSize()`](#functions)

```c
uint32_t SSFLLSize(const SSFLL_t *ll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`const SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |

**Returns:** `maxSize` from `SSFLLInit()`.

**Example:**

<!-- doccheck: body -->
```c
SSFLL_t ll;

SSFLLInit(&ll, 10u);
SSFLLSize(&ll);   /* returns 10 */
```

---

<a id="ssflllen"></a>

### [↑](#functions) [`uint32_t SSFLLLen()`](#functions)

```c
uint32_t SSFLLLen(const SSFLL_t *ll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`const SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |

**Returns:** the item count.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFLLInit(&ll, 10u);
SSFLLPutItem(&ll, (SSFLLItem_t *)&a, SSF_LL_LOC_HEAD, NULL);
SSFLLPutItem(&ll, (SSFLLItem_t *)&b, SSF_LL_LOC_HEAD, NULL);
SSFLLLen(&ll);   /* returns 2 */
```

---

<a id="ssfllunused"></a>

### [↑](#functions) [`uint32_t SSFLLUnused()`](#functions)

```c
uint32_t SSFLLUnused(const SSFLL_t *ll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`const SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |

**Returns:** how many more items fit.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u};

SSFLLInit(&ll, 10u);
SSFLLPutItem(&ll, (SSFLLItem_t *)&a, SSF_LL_LOC_HEAD, NULL);
SSFLLUnused(&ll);   /* returns 9 */
```

---

<a id="convenience-macros"></a>

### [↑](#functions) [Convenience Macros](#functions)

Fixed-location wrappers of `SSFLLPutItem()` / `SSFLLGetItem()` that take item struct pointers,
plus traversal macros.

---

<a id="ssf-ll-stack-push"></a>

#### [↑](#functions) [`void SSF_LL_STACK_PUSH()`](#functions)

```c
#define SSF_LL_STACK_PUSH(ll, inItem) \
    SSFLLPutItem(ll, (SSFLLItem_t *)inItem, SSF_LL_LOC_HEAD, NULL)
```

Inserts at the head; with `SSF_LL_STACK_POP()`, LIFO.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | List, not full. Non-`NULL`. |
| `inItem` | in | `void *` | Item struct, not in a list. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFLLInit(&ll, 10u);
SSF_LL_STACK_PUSH(&ll, &a);   /* head: a */
SSF_LL_STACK_PUSH(&ll, &b);   /* head: b → a */
```

---

<a id="ssf-ll-stack-pop"></a>

#### [↑](#functions) [`bool SSF_LL_STACK_POP()`](#functions)

```c
#define SSF_LL_STACK_POP(ll, outItem) \
    SSFLLGetItem(ll, (SSFLLItem_t **)outItem, SSF_LL_LOC_HEAD, NULL)
```

Removes the head item.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |
| `outItem` | out | `void **` | Removed item struct. Non-`NULL`. |

**Returns:** `false` if the list is empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};
MyItem_t *out;

SSFLLInit(&ll, 10u);
SSF_LL_STACK_PUSH(&ll, &a);
SSF_LL_STACK_PUSH(&ll, &b);         /* head: b → a */

if (SSF_LL_STACK_POP(&ll, &out)) { /* out == &b */ }
if (SSF_LL_STACK_POP(&ll, &out)) { /* out == &a */ }
```

---

<a id="ssf-ll-fifo-push"></a>

#### [↑](#functions) [`void SSF_LL_FIFO_PUSH()`](#functions)

```c
#define SSF_LL_FIFO_PUSH(ll, inItem) \
    SSFLLPutItem(ll, (SSFLLItem_t *)inItem, SSF_LL_LOC_HEAD, NULL)
```

Inserts at the head; with `SSF_LL_FIFO_POP()`, FIFO.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | List, not full. Non-`NULL`. |
| `inItem` | in | `void *` | Item struct, not in a list. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFLLInit(&ll, 10u);
SSF_LL_FIFO_PUSH(&ll, &a);   /* head: a */
SSF_LL_FIFO_PUSH(&ll, &b);   /* head: b → a */
```

---

<a id="ssf-ll-fifo-pop"></a>

#### [↑](#functions) [`bool SSF_LL_FIFO_POP()`](#functions)

```c
#define SSF_LL_FIFO_POP(ll, outItem) \
    SSFLLGetItem(ll, (SSFLLItem_t **)outItem, SSF_LL_LOC_TAIL, NULL)
```

Removes the tail item, the oldest pushed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |
| `outItem` | out | `void **` | Removed item struct. Non-`NULL`. |

**Returns:** `false` if the list is empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};
MyItem_t *out;

SSFLLInit(&ll, 10u);
SSF_LL_FIFO_PUSH(&ll, &a);
SSF_LL_FIFO_PUSH(&ll, &b);         /* head: b → a (tail) */

if (SSF_LL_FIFO_POP(&ll, &out)) { /* out == &a */ }
if (SSF_LL_FIFO_POP(&ll, &out)) { /* out == &b */ }
```

---

<a id="ssf-ll-put"></a>

#### [↑](#functions) [`void SSF_LL_PUT()`](#functions)

```c
#define SSF_LL_PUT(ll, inItem, locItem) \
    SSFLLPutItem(ll, (SSFLLItem_t *)inItem, SSF_LL_LOC_ITEM, (SSFLLItem_t *)locItem)
```

Inserts `inItem` after `locItem`, or at the head if `locItem` is `NULL`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | List, not full. Non-`NULL`. |
| `inItem` | in | `void *` | Item struct, not in a list. Non-`NULL`. |
| `locItem` | in | `void *` | Item in `ll`, or `NULL` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u}, c = {{0}, 3u};

SSFLLInit(&ll, 10u);
SSF_LL_STACK_PUSH(&ll, &a);   /* list: a */
SSF_LL_STACK_PUSH(&ll, &b);   /* list: b → a */
SSF_LL_PUT(&ll, &c, &b);      /* list: b → c → a */
```

---

<a id="ssf-ll-get"></a>

#### [↑](#functions) [`bool SSF_LL_GET()`](#functions)

```c
#define SSF_LL_GET(ll, outItem, locItem) \
    SSFLLGetItem(ll, (SSFLLItem_t **)outItem, SSF_LL_LOC_ITEM, (SSFLLItem_t *)locItem)
```

Removes `locItem` and returns it in `*outItem`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in-out | [`SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |
| `outItem` | out | `void **` | Removed item struct. Non-`NULL`. |
| `locItem` | in | `void *` | Item in `ll`. Non-`NULL`. |

**Returns:** `false` if the list is empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};
MyItem_t *out;

SSFLLInit(&ll, 10u);
SSF_LL_STACK_PUSH(&ll, &a);
SSF_LL_STACK_PUSH(&ll, &b);   /* list: b → a */

if (SSF_LL_GET(&ll, &out, &a)) { /* out == &a; list: b */ }
```

---

<a id="ssf-ll-head"></a>

#### [↑](#functions) [`SSFLLItem_t *SSF_LL_HEAD()`](#functions)

```c
#define SSF_LL_HEAD(ll) ((ll)->head)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |

**Returns:** the head item, not removed; `NULL` if empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFLLInit(&ll, 10u);
SSF_LL_STACK_PUSH(&ll, &a);
SSF_LL_STACK_PUSH(&ll, &b);   /* list: b → a */

((MyItem_t *)SSF_LL_HEAD(&ll))->data;   /* == 2 */
```

---

<a id="ssf-ll-tail"></a>

#### [↑](#functions) [`SSFLLItem_t *SSF_LL_TAIL()`](#functions)

```c
#define SSF_LL_TAIL(ll) ((ll)->tail)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ll` | in | [`SSFLL_t *`](#type-ssfll-t) | Initialized list. Non-`NULL`. |

**Returns:** the tail item, not removed; `NULL` if empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFLLInit(&ll, 10u);
SSF_LL_STACK_PUSH(&ll, &a);
SSF_LL_STACK_PUSH(&ll, &b);   /* list: b → a */

((MyItem_t *)SSF_LL_TAIL(&ll))->data;   /* == 1 */
```

---

<a id="ssf-ll-next-item"></a>

#### [↑](#functions) [`SSFLLItem_t *SSF_LL_NEXT_ITEM()`](#functions)

```c
#define SSF_LL_NEXT_ITEM(item) ((item)->next)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `item` | in | [`SSFLLItem_t *`](#type-ssfllitem-t) | Item in a list. Non-`NULL`. |

**Returns:** the item toward the tail; `NULL` at the tail.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u}, c = {{0}, 3u};
MyItem_t *cur;

SSFLLInit(&ll, 10u);
SSF_LL_FIFO_PUSH(&ll, &a);
SSF_LL_FIFO_PUSH(&ll, &b);
SSF_LL_FIFO_PUSH(&ll, &c);   /* head → tail: c → b → a */

for (cur = (MyItem_t *)SSF_LL_HEAD(&ll); cur != NULL;
     cur = (MyItem_t *)SSF_LL_NEXT_ITEM(&cur->item))
{
    /* cur->data: 3, then 2, then 1 */
}
```

---

<a id="ssf-ll-prev-item"></a>

#### [↑](#functions) [`SSFLLItem_t *SSF_LL_PREV_ITEM()`](#functions)

```c
#define SSF_LL_PREV_ITEM(item) ((item)->prev)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `item` | in | [`SSFLLItem_t *`](#type-ssfllitem-t) | Item in a list. Non-`NULL`. |

**Returns:** the item toward the head; `NULL` at the head.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFLLItem_t item; uint32_t data; } MyItem_t;

SSFLL_t ll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u}, c = {{0}, 3u};
MyItem_t *cur;

SSFLLInit(&ll, 10u);
SSF_LL_FIFO_PUSH(&ll, &a);
SSF_LL_FIFO_PUSH(&ll, &b);
SSF_LL_FIFO_PUSH(&ll, &c);   /* head → tail: c → b → a */

for (cur = (MyItem_t *)SSF_LL_TAIL(&ll); cur != NULL;
     cur = (MyItem_t *)SSF_LL_PREV_ITEM(&cur->item))
{
    /* cur->data: 1, then 2, then 3 */
}
```
