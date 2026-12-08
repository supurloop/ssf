# ssfsll — Sorted Linked List Interface

[SSF](../../README.md) | [Data Structures](../../_struct/README.md)

Doubly linked list kept in sorted order by a caller-supplied compare function. Items are caller
structs whose first field is an `SSFSLLItem_t`, so no allocation is needed.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfsll.h -->

<a id="dependencies"></a>

## [↑](#ssfsll--sorted-linked-list-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfsll--sorted-linked-list-interface) Notes

- **`SSFSLLItem_t` must be the first field** of each struct put in a list.
- An item can be in only one list at a time; inserting an item that is in a list traps. Removed
  and popped items can be inserted again at once.
- Sort order is set at [`SSFSLLInit()`](#ssfsllinit): ascending puts the smallest item at the head.
- **Equal items are not kept in insertion order:** a new item goes in front of the items it
  compares equal to, so the newest of a run of equals is nearest the head.
- Insertion is O(N); the list is bounded by `maxSize`.
- Not thread-safe: serialize access externally.

<a id="configuration"></a>

## [↑](#ssfsll--sorted-linked-list-interface) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssfsll--sorted-linked-list-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 910 B | — | 24 B | — |

- No levers. Each list and its items belong to the caller.
- **Peak Stack:** add the frame of the caller's compare function, called during insertion.

<a id="api-summary"></a>

## [↑](#ssfsll--sorted-linked-list-interface) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`void SSFSLLInit(sll, maxSize, compareFn, order)`](#ssfsllinit) | Initialize a list |
| [`void SSFSLLDeInit(sll)`](#ssfslldeinit) | De-initialize an empty list |
| [`bool SSFSLLIsInited(sll)`](#ssfsllisinited) | Is the list initialized? |
| [`void SSFSLLInsertItem(sll, inItem)`](#ssfsllinsertitem) | Insert an item in order |
| [`bool SSFSLLRemoveItem(sll, outItem)`](#ssfsllremoveitem) | Remove a given item |
| [`bool SSFSLLPeekHead(sll, outItem)`](#ssfsllpeekhead) | Head item, not removed |
| [`bool SSFSLLPeekTail(sll, outItem)`](#ssfsllpeektail) | Tail item, not removed |
| [`bool SSFSLLPopHead(sll, outItem)`](#ssfsllpophead) | Remove the head item |
| [`bool SSFSLLPopTail(sll, outItem)`](#ssfsllpoptail) | Remove the tail item |
| [`bool SSFSLLIsEmpty(sll)`](#ssfsllisempty) | Is the list empty? |
| [`bool SSFSLLIsFull(sll)`](#ssfsllisfull) | Is the list full? |
| [`uint32_t SSFSLLSize(sll)`](#ssfsllsize) | Capacity |
| [`uint32_t SSFSLLLen(sll)`](#ssfslllen) | Item count |
| [`uint32_t SSFSLLUnused(sll)`](#ssfsllunused) | Free slots |
| [`SSFSLLItem_t *SSF_SLL_HEAD(sll)`](#ssf-sll-head) | Macro: head item |
| [`SSFSLLItem_t *SSF_SLL_TAIL(sll)`](#ssf-sll-tail) | Macro: tail item |
| [`SSFSLLItem_t *SSF_SLL_NEXT_ITEM(item)`](#ssf-sll-next-item) | Macro: next item |
| [`SSFSLLItem_t *SSF_SLL_PREV_ITEM(item)`](#ssf-sll-prev-item) | Macro: previous item |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfsllitem-t"></a>`SSFSLLItem_t` | Struct | List link; the first field of each tracked struct; opaque |
| <a id="type-ssfsll-t"></a>`SSFSLL_t` | Struct | List instance; opaque |
| <a id="type-comparefn"></a>`SSFSLLCompareFn_t` | Typedef | `int32_t (*)(const SSFSLLItem_t *a, const SSFSLLItem_t *b)` — returns negative, `0` or positive as `a` is less than, equal to or greater than `b` |
| <a id="type-ssf-sll-order-t"></a>`SSF_SLL_ORDER_t` | Enum | Sort order. `MIN` / `MAX` are bounds, not selectors. |
| `SSF_SLL_ORDER_ASCENDING` | Enum value | Smallest item at the head |
| `SSF_SLL_ORDER_DESCENDING` | Enum value | Largest item at the head |

<a id="function-reference"></a>

## [↑](#ssfsll--sorted-linked-list-interface) Function Reference

<a id="ssfsllinit"></a>

### [↑](#functions) [`void SSFSLLInit()`](#functions)

```c
void SSFSLLInit(SSFSLL_t *sll, uint32_t maxSize, SSFSLLCompareFn_t compareFn,
                SSF_SLL_ORDER_t order);
```

Initializes an empty list.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | out | [`SSFSLL_t *`](#type-ssfsll-t) | List, not already initialized. Non-`NULL`. |
| `maxSize` | in | `uint32_t` | Capacity. `> 0`. |
| `compareFn` | in | [`SSFSLLCompareFn_t`](#type-comparefn) | Compare function, called on insert. Non-`NULL`. |
| `order` | in | [`SSF_SLL_ORDER_t`](#type-ssf-sll-order-t) | `SSF_SLL_ORDER_ASCENDING` or `SSF_SLL_ORDER_DESCENDING`. |

**Returns:** nothing.

**Example:**

```c
typedef struct
{
    SSFSLLItem_t item;
    uint32_t key;
} MyItem_t;

static int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b)
{
    const MyItem_t *am = (const MyItem_t *)a;
    const MyItem_t *bm = (const MyItem_t *)b;

    if (am->key < bm->key) return -1;
    if (am->key > bm->key) return  1;
    return 0;
}
```

<!-- doccheck: body -->
```c
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);   /* up to 10 items */
```

---

<a id="ssfslldeinit"></a>

### [↑](#functions) [`void SSFSLLDeInit()`](#functions)

```c
void SSFSLLDeInit(SSFSLL_t *sll);
```

De-initializes an empty list and zeroes it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in-out | [`SSFSLL_t *`](#type-ssfsll-t) | Initialized, empty list. Non-`NULL`. |

**Returns:** nothing.

<a id="ex-deinit"></a>

**Example:**

<!-- doccheck: body -->
```c
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
/* ... drain the list ... */
SSFSLLDeInit(&sll);
```

---

<a id="ssfsllisinited"></a>

### [↑](#functions) [`bool SSFSLLIsInited()`](#functions)

```c
bool SSFSLLIsInited(SSFSLL_t *sll);
```

Reports whether the list is initialized; valid on a zeroed struct.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`SSFSLL_t *`](#type-ssfsll-t) | List. Non-`NULL`. |

**Returns:** `true` if initialized.

**Example:**

<!-- doccheck: body -->
```c
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
static SSFSLL_t sll;   /* zero-initialized */

SSFSLLIsInited(&sll);                                      /* false */
SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLIsInited(&sll);                                      /* true */
SSFSLLDeInit(&sll);
SSFSLLIsInited(&sll);                                      /* false */
```

---

<a id="ssfsllinsertitem"></a>

### [↑](#functions) [`void SSFSLLInsertItem()`](#functions)

```c
void SSFSLLInsertItem(SSFSLL_t *sll, SSFSLLItem_t *inItem);
```

Inserts `inItem` before the first item it does not sort after ([ties](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in-out | [`SSFSLL_t *`](#type-ssfsll-t) | Initialized list, not full. Non-`NULL`. |
| `inItem` | in | [`SSFSLLItem_t *`](#type-ssfsllitem-t) | Item in no list. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 30u}, b = {{0}, 10u}, c = {{0}, 20u};

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);

SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);  /* list (head→tail): 30 */
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&b);  /* list: 10 → 30 */
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&c);  /* list: 10 → 20 → 30 */
```

---

<a id="ssfsllremoveitem"></a>

### [↑](#functions) [`bool SSFSLLRemoveItem()`](#functions)

```c
bool SSFSLLRemoveItem(SSFSLL_t *sll, SSFSLLItem_t *outItem);
```

Removes `outItem` if it is in this list.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in-out | [`SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |
| `outItem` | in-out | [`SSFSLLItem_t *`](#type-ssfsllitem-t) | Item. Non-`NULL`. |

**Returns:** `true` if removed; `false` if `outItem` was not in this list.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 10u}, b = {{0}, 20u}, c = {{0}, 30u};

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&b);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&c);   /* 10 → 20 → 30 */

SSFSLLRemoveItem(&sll, (SSFSLLItem_t *)&b);   /* returns true; list: 10 → 30 */
SSFSLLRemoveItem(&sll, (SSFSLLItem_t *)&b);   /* returns false (already removed) */
```

---

<a id="ssfsllpeekhead"></a>

### [↑](#functions) [`bool SSFSLLPeekHead()`](#functions)

```c
bool SSFSLLPeekHead(const SSFSLL_t *sll, SSFSLLItem_t **outItem);
```

Gets the head item without removing it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`const SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |
| `outItem` | out | [`SSFSLLItem_t **`](#type-ssfsllitem-t) | Head item; unchanged if empty. Non-`NULL`. |

**Returns:** `true` if the list was not empty.

---

<a id="ssfsllpeektail"></a>

### [↑](#functions) [`bool SSFSLLPeekTail()`](#functions)

```c
bool SSFSLLPeekTail(const SSFSLL_t *sll, SSFSLLItem_t **outItem);
```

Gets the tail item without removing it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`const SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |
| `outItem` | out | [`SSFSLLItem_t **`](#type-ssfsllitem-t) | Tail item; unchanged if empty. Non-`NULL`. |

**Returns:** `true` if the list was not empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 10u}, b = {{0}, 20u};
MyItem_t *p;

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&b);   /* head: 10, tail: 20 */

if (SSFSLLPeekHead(&sll, (SSFSLLItem_t **)&p)) { /* p == &a, p->key == 10 */ }
if (SSFSLLPeekTail(&sll, (SSFSLLItem_t **)&p)) { /* p == &b, p->key == 20 */ }
```

---

<a id="ssfsllpophead"></a>

### [↑](#functions) [`bool SSFSLLPopHead()`](#functions)

```c
bool SSFSLLPopHead(SSFSLL_t *sll, SSFSLLItem_t **outItem);
```

Removes the head item.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in-out | [`SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |
| `outItem` | out | [`SSFSLLItem_t **`](#type-ssfsllitem-t) | Removed item. Non-`NULL`. |

**Returns:** `true` if an item was removed; `false` if the list was empty.

---

<a id="ssfsllpoptail"></a>

### [↑](#functions) [`bool SSFSLLPopTail()`](#functions)

```c
bool SSFSLLPopTail(SSFSLL_t *sll, SSFSLLItem_t **outItem);
```

Removes the tail item.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in-out | [`SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |
| `outItem` | out | [`SSFSLLItem_t **`](#type-ssfsllitem-t) | Removed item. Non-`NULL`. |

**Returns:** `true` if an item was removed; `false` if the list was empty.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 10u}, b = {{0}, 20u}, c = {{0}, 30u};
MyItem_t *p;

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&b);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&c);   /* 10 → 20 → 30 */

while (SSFSLLPopHead(&sll, (SSFSLLItem_t **)&p))
{
    /* p->key in ascending order: 10, 20, 30 */
}
```

---

<a id="ssfsllisempty"></a>

### [↑](#functions) [`bool SSFSLLIsEmpty()`](#functions)

```c
bool SSFSLLIsEmpty(const SSFSLL_t *sll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`const SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |

**Returns:** `true` if the list has no items.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 1u};

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLIsEmpty(&sll);                              /* true */

SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLIsEmpty(&sll);                              /* false */
```

---

<a id="ssfsllisfull"></a>

### [↑](#functions) [`bool SSFSLLIsFull()`](#functions)

```c
bool SSFSLLIsFull(const SSFSLL_t *sll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`const SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |

**Returns:** `true` if the list holds `maxSize` items, so a further insert would trap.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFSLLInit(&sll, 2u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLIsFull(&sll);                                /* false */

SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&b);
SSFSLLIsFull(&sll);                                /* true */
```

---

<a id="ssfsllsize"></a>

### [↑](#functions) [`uint32_t SSFSLLSize()`](#functions)

```c
uint32_t SSFSLLSize(const SSFSLL_t *sll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`const SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |

**Returns:** `maxSize` from [`SSFSLLInit()`](#ssfsllinit).

**Example:**

<!-- doccheck: body -->
```c
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLSize(&sll);   /* returns 10 */
```

---

<a id="ssfslllen"></a>

### [↑](#functions) [`uint32_t SSFSLLLen()`](#functions)

```c
uint32_t SSFSLLLen(const SSFSLL_t *sll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`const SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |

**Returns:** number of items in the list.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 1u}, b = {{0}, 2u};

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&b);
SSFSLLLen(&sll);   /* returns 2 */
```

---

<a id="ssfsllunused"></a>

### [↑](#functions) [`uint32_t SSFSLLUnused()`](#functions)

```c
uint32_t SSFSLLUnused(const SSFSLL_t *sll);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`const SSFSLL_t *`](#type-ssfsll-t) | Initialized list. Non-`NULL`. |

**Returns:** `Size - Len`, the inserts left before the list is full.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 1u};

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLUnused(&sll);   /* returns 9 */
```

---

<a id="traversal-macros"></a>

### [↑](#functions) Traversal Macros

Field-access macros for walking the list. Arguments must be non-`NULL`; no checks are made.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sll` | in | [`SSFSLL_t *`](#type-ssfsll-t) | Initialized list |
| `item` | in | [`SSFSLLItem_t *`](#type-ssfsllitem-t) | Item in a list |

**Returns:** the item, or `NULL` past either end or for an empty list.

<a id="ssf-sll-head"></a>

#### [↑](#functions) [`SSFSLLItem_t *SSF_SLL_HEAD()`](#functions)

```c
#define SSF_SLL_HEAD(sll) ((sll)->head)
```

Head item.

<a id="ssf-sll-tail"></a>

#### [↑](#functions) [`SSFSLLItem_t *SSF_SLL_TAIL()`](#functions)

```c
#define SSF_SLL_TAIL(sll) ((sll)->tail)
```

Tail item.

<a id="ssf-sll-next-item"></a>

#### [↑](#functions) [`SSFSLLItem_t *SSF_SLL_NEXT_ITEM()`](#functions)

```c
#define SSF_SLL_NEXT_ITEM(item) ((item)->next)
```

Item after `item`.

<a id="ssf-sll-prev-item"></a>

#### [↑](#functions) [`SSFSLLItem_t *SSF_SLL_PREV_ITEM()`](#functions)

```c
#define SSF_SLL_PREV_ITEM(item) ((item)->prev)
```

Item before `item`.

**Example:**

<!-- doccheck: body -->
```c
typedef struct { SSFSLLItem_t item; uint32_t key; } MyItem_t;
int32_t myCompare(const SSFSLLItem_t *a, const SSFSLLItem_t *b);
SSFSLL_t sll;
MyItem_t a = {{0}, 10u}, b = {{0}, 20u}, c = {{0}, 30u};
MyItem_t *cur;

SSFSLLInit(&sll, 10u, myCompare, SSF_SLL_ORDER_ASCENDING);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&c);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&a);
SSFSLLInsertItem(&sll, (SSFSLLItem_t *)&b);   /* head→tail: 10 → 20 → 30 */

/* Forward walk */
for (cur = (MyItem_t *)SSF_SLL_HEAD(&sll); cur != NULL;
     cur = (MyItem_t *)SSF_SLL_NEXT_ITEM(&cur->item))
{
    /* cur->key: 10, then 20, then 30 */
}

/* Backward walk */
for (cur = (MyItem_t *)SSF_SLL_TAIL(&sll); cur != NULL;
     cur = (MyItem_t *)SSF_SLL_PREV_ITEM(&cur->item))
{
    /* cur->key: 30, then 20, then 10 */
}
```
