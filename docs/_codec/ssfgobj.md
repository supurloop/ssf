# ssfgobj — Generic Object (BETA)

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

> **BETA:** This interface is still under development. The API may change in future releases.

Heap-allocated tree of typed, labeled nodes: an in-memory form of structured data that
[`ssfjson`](ssfjson.md) and [`ssfini`](ssfini.md) build and print.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfgobj.h -->

<a id="dependencies"></a>

## [↑](#ssfgobj--generic-object-beta) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfgpath.h`](ssfgpath.md) — lookup path for [`SSFGObjFindPath()`](#ssfgobjfindpath)
- [`_opt/ssfgobj_opt.h`](../../_opt/ssfgobj_opt.h) (aggregated through `ssfoptions.h`)
- [ssfll](../_struct/ssfll.md) — linked list (child lists, iteration path)

<a id="notes"></a>

## [↑](#ssfgobj--generic-object-beta) Notes

- Nodes and their labels and values are allocated with `SSF_MALLOC`. Node pointers must be
  `NULL` before [`SSFGObjInit()`](#ssfgobjinit); [`SSFGObjDeInit()`](#ssfgobjdeinit) frees a node
  and all its children.
- A container needs `maxChildren > 0` at Init and type OBJECT or ARRAY (set with
  [`SSFGObjSetObject()`](#ssfgobjsetobject) / [`SSFGObjSetArray()`](#ssfgobjsetarray)) before
  children can be inserted. Once inserted, the parent owns the child.
- Depth counts every node, the root being 0; no node may reach
  [`SSF_GOBJ_CONFIG_MAX_IN_DEPTH`](#opt-gobj-max-depth). With the default 4, a value sits inside
  at most 3 nested containers.
- Each `Set*` replaces the node's value and type; each `Get*` returns `false` if the type
  differs, so check [`SSFGObjGetType()`](#ssfgobjgettype) first.
- Setting a container to anything but OBJECT or ARRAY, even if the call returns `false`, frees its
  children; pointers to them are then invalid. To keep one, detach it first with
  [`SSFGObjRemoveChild()`](#ssfgobjremovechild).
- A path matches only a tree of the same shape: a key at an array, an index at an object, or a
  path continuing past a scalar finds nothing. Untrusted input cannot make a key read as an
  index.

<a id="configuration"></a>

## [↑](#ssfgobj--generic-object-beta) Configuration

Options are in [`ssfgobj_opt.h`](../../_opt/ssfgobj_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-gobj-max-depth"></a>`SSF_GOBJ_CONFIG_MAX_IN_DEPTH` | `4` | Tree depth limit, `1`–`254`: no node may be at this depth, the root being 0. Unlike `SSF_JSON_CONFIG_MAX_IN_DEPTH`, it counts every node, not just containers ([`SSFJsonGObjCreate()`](ssfjson.md#ssfjsongobjcreate)). Each level adds about 56 B of stack. |

<a id="resources"></a>

## [↑](#ssfgobj--generic-object-beta) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.3 KB | — | 220–280 B | Yes |

- **Peak Stack:** iteration and teardown recurse once per level, about 56 B per level of `SSF_GOBJ_CONFIG_MAX_IN_DEPTH` (min 3, default and max 4).
- **Heap:** Each node takes 52 B plus its label length + 1 plus its value size (string length + 1, 4 to 8 B for numbers), plus the allocator's per-block overhead on each of those allocations. Typical: 1 to 4 KB for a 20 to 60 node tree. `SSFGObjDeInit()` frees the whole tree.

<a id="api-summary"></a>

## [↑](#ssfgobj--generic-object-beta) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFGObjInit(gobj, maxChildren)`](#ssfgobjinit) | Allocate a node |
| [`void SSFGObjDeInit(gobj)`](#ssfgobjdeinit) | Free a node and its children |
| [`bool SSFGObjSetLabel(gobj, labelStrOpt)`](#ssfgobjsetlabel) | Set or clear the label |
| [`bool SSFGObjGetLabel(gobj, labelStrOut, labelStrSize)`](#ssfgobjgetlabel) | Copy the label |
| [`SSFObjType_t SSFGObjGetType(gobj)`](#ssfgobjgettype) | Value type |
| [`uint16_t SSFGObjGetDepth(gobj)`](#ssfgobjgetdepth) | Depth in its tree |
| [`size_t SSFGObjGetSize(gobj)`](#ssfgobjgetsize) | Value size |
| [`bool SSFGObjSetNone(gobj)`](#ssfgobjsetnone) | Clear the value |
| [`bool SSFGObjSetString(gobj, valueStr)`](#ssfgobjsetstring) | Set a string |
| [`bool SSFGObjGetString(gobj, valueStrOut, valueStrSize)`](#ssfgobjgetstring) | Copy the string |
| [`bool SSFGObjSetInt(gobj, value)`](#ssfgobjsetint) | Set an `int64_t` |
| [`bool SSFGObjGetInt(gobj, valueOut)`](#ssfgobjgetint) | Get the `int64_t` |
| [`bool SSFGObjSetUInt(gobj, value)`](#ssfgobjsetuint) | Set a `uint64_t` |
| [`bool SSFGObjGetUInt(gobj, valueOut)`](#ssfgobjgetuint) | Get the `uint64_t` |
| [`bool SSFGObjSetFloat(gobj, value)`](#ssfgobjsetfloat) | Set a `double` |
| [`bool SSFGObjGetFloat(gobj, valueOut)`](#ssfgobjgetfloat) | Get the `double` |
| [`bool SSFGObjSetBool(gobj, value)`](#ssfgobjsetbool) | Set a `bool` |
| [`bool SSFGObjGetBool(gobj, valueOut)`](#ssfgobjgetbool) | Get the `bool` |
| [`bool SSFGObjSetBin(gobj, value, valueLen)`](#ssfgobjsetbin) | Set bytes |
| [`bool SSFGObjGetBin(gobj, valueOut, valueSize, valueLenOutOpt)`](#ssfgobjgetbin) | Copy the bytes |
| [`bool SSFGObjSetNull(gobj)`](#ssfgobjsetnull) | Set null |
| [`bool SSFGObjSetObject(gobj)`](#ssfgobjsetobject) | Make an object |
| [`bool SSFGObjSetArray(gobj)`](#ssfgobjsetarray) | Make an array |
| [`bool SSFGObjInsertChild(gobjParent, gobjChild)`](#ssfgobjinsertchild) | Append a child |
| [`bool SSFGObjRemoveChild(gobjParent, gobjChild)`](#ssfgobjremovechild) | Remove a child |
| [`bool SSFGObjGetObjectLen(gobj, numChildrenOut)`](#ssfgobjgetobjectlen) | Object member count |
| [`bool SSFGObjGetArrayLen(gobj, numChildrenOut)`](#ssfgobjgetarraylen) | Array element count |
| [`bool SSFGObjFindPath(gobjRoot, path, gobjParentOut, gobjChildOut)`](#ssfgobjfindpath) | Find a node by path |
| [`bool SSFGObjIterate(gobj, iterateCallback)`](#ssfgobjiterate) | Visit every node, depth first |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfobjtype-t"></a>`SSFObjType_t` | Enum | Node value type; values below |
| <a id="type-ssfgobj-t"></a>`SSFGObj_t` | Struct | Tree node; use the functions, not the fields |
| <a id="type-ssfgobjpathitem-t"></a>`SSFGObjPathItem_t` | Struct | Entry of the path list passed to the [iterate callback](#type-ssfgobjiteratefn-t): `gobj` (an ancestor), `index` (`int32_t`, element index under an array, else `-1`) |
| <a id="type-ssfgobjiteratefn-t"></a>`SSFGObjIterateFn_t` | Typedef | `void (*fn)(SSFGObj_t *gobj, SSFLL_t *path)` — [`SSFGObjIterate()`](#ssfgobjiterate) callback |

**`SSFObjType_t` values:**

| Constant | Description |
|----------|-------------|
| `SSF_OBJ_TYPE_NONE` | No value (initial state) |
| `SSF_OBJ_TYPE_STR` | String |
| `SSF_OBJ_TYPE_BIN` | Bytes |
| `SSF_OBJ_TYPE_INT` | `int64_t` |
| `SSF_OBJ_TYPE_UINT` | `uint64_t` |
| `SSF_OBJ_TYPE_FLOAT` | `double` |
| `SSF_OBJ_TYPE_BOOL` | `bool` |
| `SSF_OBJ_TYPE_NULL` | Null value (JSON `null`) |
| `SSF_OBJ_TYPE_OBJECT` | Container of labeled members |
| `SSF_OBJ_TYPE_ARRAY` | Container of ordered elements |

<a id="function-reference"></a>

## [↑](#ssfgobj--generic-object-beta) Function Reference

<a id="ssfgobjinit"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjInit()`](#functions)

```c
bool SSFGObjInit(SSFGObj_t **gobj, uint16_t maxChildren);
```

Allocates a node of type NONE with no label or children.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | out | `SSFGObj_t **` | New node; `*gobj` must be `NULL`. Non-`NULL`. |
| `maxChildren` | in | `uint16_t` | Child capacity; `0` for a leaf |

**Returns:** `true` on success; `false` if allocation failed.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);
/* g is a leaf node with type SSF_OBJ_TYPE_NONE */
SSFGObjDeInit(&g);
/* g == NULL */
```

---

<a id="ssfgobjdeinit"></a>

### [↑](#ssfgobj--generic-object-beta) [`void SSFGObjDeInit()`](#functions)

```c
void SSFGObjDeInit(SSFGObj_t **gobj);
```

Frees the node, its label and value, and all its children, and sets `*gobj` to `NULL`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in-out | `SSFGObj_t **` | Node, not `NULL`. Non-`NULL`. |

**Returns:** nothing.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);
SSFGObjSetInt(g, 42);
SSFGObjDeInit(&g);
/* g == NULL; value memory freed */
```

---

<a id="ssfgobjsetlabel"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetLabel()`](#functions)

```c
bool SSFGObjSetLabel(SSFGObj_t *gobj, SSFCStrIn_t labelStrOpt);
```

Copies `labelStrOpt` as the label, or clears it if `NULL`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `labelStrOpt` | in | `SSFCStrIn_t` | Label, or `NULL` to clear |

**Returns:** `true` on success; `false` if allocation failed, which leaves the node without a label.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);
SSFGObjSetLabel(g, "count");
/* node label is "count" */

SSFGObjSetLabel(g, NULL);
/* label cleared */

SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetlabel"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetLabel()`](#functions)

```c
bool SSFGObjGetLabel(SSFGObj_t *gobj, SSFCStrOut_t labelStrOut, size_t labelStrSize);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `labelStrOut` | out | `SSFCStrOut_t` | Label. Non-`NULL`. |
| `labelStrSize` | in | `size_t` | Size of `labelStrOut`, `≥ strlen(label) + 1` |

**Returns:** `true` on success; `false` if there is no label or it does not fit.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
char buf[16];

SSFGObjInit(&g, 0u);
SSFGObjSetLabel(g, "count");

if (SSFGObjGetLabel(g, buf, sizeof(buf)))
{
    /* buf == "count" */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgettype"></a>

### [↑](#ssfgobj--generic-object-beta) [`SSFObjType_t SSFGObjGetType()`](#functions)

```c
SSFObjType_t SSFGObjGetType(SSFGObj_t *gobj);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |

**Returns:** the node's [`SSFObjType_t`](#type-ssfobjtype-t).

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);
SSFGObjGetType(g);   /* returns SSF_OBJ_TYPE_NONE */

SSFGObjSetInt(g, 7);
SSFGObjGetType(g);   /* returns SSF_OBJ_TYPE_INT */

SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetdepth"></a>

### [↑](#ssfgobj--generic-object-beta) [`uint16_t SSFGObjGetDepth()`](#functions)

```c
uint16_t SSFGObjGetDepth(SSFGObj_t *gobj);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |

**Returns:** the node's depth in its tree, the root being `0`.

---

<a id="ssfgobjgetsize"></a>

### [↑](#ssfgobj--generic-object-beta) [`size_t SSFGObjGetSize()`](#functions)

```c
size_t SSFGObjGetSize(SSFGObj_t *gobj);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |

**Returns:** the value size in bytes (strings include the NUL); `0` for NONE, NULL, OBJECT and
ARRAY.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);
SSFGObjSetString(g, "hi");
SSFGObjGetSize(g);   /* returns 3 (strlen("hi") + 1) */

SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetnone"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetNone()`](#functions)

```c
bool SSFGObjSetNone(SSFGObj_t *gobj);
```

Frees the value and sets type NONE.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |

**Returns:** always `true`.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);
SSFGObjSetInt(g, 42);
SSFGObjSetNone(g);
SSFGObjGetType(g);   /* returns SSF_OBJ_TYPE_NONE */

SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetstring"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetString()`](#functions)

```c
bool SSFGObjSetString(SSFGObj_t *gobj, SSFCStrIn_t valueStr);
```

Stores a copy of `valueStr`; type STR.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `valueStr` | in | `SSFCStrIn_t` | String. Non-`NULL`. |

**Returns:** `true` on success; `false` if allocation failed (the node becomes NONE).

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);

if (SSFGObjSetString(g, "hello"))
{
    /* node type is SSF_OBJ_TYPE_STR, SSFGObjGetSize(g) == 6 */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetstring"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetString()`](#functions)

```c
bool SSFGObjGetString(SSFGObj_t *gobj, SSFCStrOut_t valueStrOut, size_t valueStrSize);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `valueStrOut` | out | `SSFCStrOut_t` | String. Non-`NULL`. |
| `valueStrSize` | in | `size_t` | Size of `valueStrOut`, `≥ strlen(value) + 1` |

**Returns:** `true` on success; `false` if the type is not STR or the string does not fit.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
char buf[16];

SSFGObjInit(&g, 0u);
SSFGObjSetString(g, "hello");

if (SSFGObjGetString(g, buf, sizeof(buf)))
{
    /* buf == "hello" */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetint"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetInt()`](#functions)

```c
bool SSFGObjSetInt(SSFGObj_t *gobj, int64_t value);
```

Stores `value`; type INT.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `value` | in | `int64_t` | Value |

**Returns:** `true` on success; `false` if allocation failed (the node becomes NONE).

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);

if (SSFGObjSetInt(g, -42))
{
    /* node type is SSF_OBJ_TYPE_INT */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetint"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetInt()`](#functions)

```c
bool SSFGObjGetInt(SSFGObj_t *gobj, int64_t *valueOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `valueOut` | out | `int64_t *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if the type is not INT.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
int64_t val;

SSFGObjInit(&g, 0u);
SSFGObjSetInt(g, -42);

if (SSFGObjGetInt(g, &val))
{
    /* val == -42 */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetuint"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetUInt()`](#functions)

```c
bool SSFGObjSetUInt(SSFGObj_t *gobj, uint64_t value);
```

Stores `value`; type UINT.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `value` | in | `uint64_t` | Value |

**Returns:** `true` on success; `false` if allocation failed (the node becomes NONE).

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);

if (SSFGObjSetUInt(g, 100u))
{
    /* node type is SSF_OBJ_TYPE_UINT */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetuint"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetUInt()`](#functions)

```c
bool SSFGObjGetUInt(SSFGObj_t *gobj, uint64_t *valueOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `valueOut` | out | `uint64_t *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if the type is not UINT.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
uint64_t val;

SSFGObjInit(&g, 0u);
SSFGObjSetUInt(g, 100u);

if (SSFGObjGetUInt(g, &val))
{
    /* val == 100 */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetfloat"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetFloat()`](#functions)

```c
bool SSFGObjSetFloat(SSFGObj_t *gobj, double value);
```

Stores `value`; type FLOAT.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `value` | in | `double` | Value |

**Returns:** `true` on success; `false` if allocation failed (the node becomes NONE).

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);

if (SSFGObjSetFloat(g, 3.14))
{
    /* node type is SSF_OBJ_TYPE_FLOAT */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetfloat"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetFloat()`](#functions)

```c
bool SSFGObjGetFloat(SSFGObj_t *gobj, double *valueOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `valueOut` | out | `double *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if the type is not FLOAT.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
double val;

SSFGObjInit(&g, 0u);
SSFGObjSetFloat(g, 3.14);

if (SSFGObjGetFloat(g, &val))
{
    /* val == 3.14 */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetbool"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetBool()`](#functions)

```c
bool SSFGObjSetBool(SSFGObj_t *gobj, bool value);
```

Stores `value`; type BOOL.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `value` | in | `bool` | Value |

**Returns:** `true` on success; `false` if allocation failed (the node becomes NONE).

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);

if (SSFGObjSetBool(g, true))
{
    /* node type is SSF_OBJ_TYPE_BOOL */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetbool"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetBool()`](#functions)

```c
bool SSFGObjGetBool(SSFGObj_t *gobj, bool *valueOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `valueOut` | out | `bool *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if the type is not BOOL.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
bool val;

SSFGObjInit(&g, 0u);
SSFGObjSetBool(g, true);

if (SSFGObjGetBool(g, &val))
{
    /* val == true */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetbin"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetBin()`](#functions)

```c
bool SSFGObjSetBin(SSFGObj_t *gobj, uint8_t *value, size_t valueLen);
```

Stores a copy of `valueLen` bytes; type BIN.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `value` | in | `uint8_t *` | Bytes. Non-`NULL`, even when `valueLen` is `0`. |
| `valueLen` | in | `size_t` | Byte count; may be `0` |

**Returns:** `true` on success; `false` if allocation failed (the node becomes NONE).

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
uint8_t data[] = {0x01u, 0x02u, 0x03u};

SSFGObjInit(&g, 0u);

if (SSFGObjSetBin(g, data, sizeof(data)))
{
    /* node type is SSF_OBJ_TYPE_BIN, SSFGObjGetSize(g) == 3 */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjgetbin"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetBin()`](#functions)

```c
bool SSFGObjGetBin(SSFGObj_t *gobj, uint8_t *valueOut, size_t valueSize,
                   size_t *valueLenOutOpt);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `valueOut` | out | `uint8_t *` | Bytes. Non-`NULL`. |
| `valueSize` | in | `size_t` | Size of `valueOut`, `≥` the stored size |
| `valueLenOutOpt` | out | `size_t *` | Bytes copied. May be `NULL`. |

**Returns:** `true` on success; `false` if the type is not BIN or the bytes do not fit.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;
uint8_t data[] = {0x01u, 0x02u, 0x03u};
uint8_t buf[8];
size_t len;

SSFGObjInit(&g, 0u);
SSFGObjSetBin(g, data, sizeof(data));

if (SSFGObjGetBin(g, buf, sizeof(buf), &len))
{
    /* len == 3, buf[0..2] == {0x01, 0x02, 0x03} */
}
SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetnull"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetNull()`](#functions)

```c
bool SSFGObjSetNull(SSFGObj_t *gobj);
```

Frees the value and sets type NULL (a value, unlike NONE).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |

**Returns:** always `true`.

<!-- doccheck: body -->
```c
SSFGObj_t *g = NULL;

SSFGObjInit(&g, 0u);
SSFGObjSetNull(g);
SSFGObjGetType(g);   /* returns SSF_OBJ_TYPE_NULL */

SSFGObjDeInit(&g);
```

---

<a id="ssfgobjsetobject"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetObject()`](#functions)

```c
bool SSFGObjSetObject(SSFGObj_t *gobj);
```

Frees the value and sets type OBJECT.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |

**Returns:** always `true`.

<!-- doccheck: body -->
```c
SSFGObj_t *parent = NULL;

SSFGObjInit(&parent, 4u);   /* up to 4 children */
SSFGObjSetObject(parent);
SSFGObjGetType(parent);     /* returns SSF_OBJ_TYPE_OBJECT */

SSFGObjDeInit(&parent);
```

---

<a id="ssfgobjsetarray"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjSetArray()`](#functions)

```c
bool SSFGObjSetArray(SSFGObj_t *gobj);
```

Frees the value and sets type ARRAY.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |

**Returns:** always `true`.

<!-- doccheck: body -->
```c
SSFGObj_t *parent = NULL;

SSFGObjInit(&parent, 4u);   /* up to 4 children */
SSFGObjSetArray(parent);
SSFGObjGetType(parent);     /* returns SSF_OBJ_TYPE_ARRAY */

SSFGObjDeInit(&parent);
```

---

<a id="ssfgobjinsertchild"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjInsertChild()`](#functions)

```c
bool SSFGObjInsertChild(SSFGObj_t *gobjParent, SSFGObj_t *gobjChild);
```

Appends `gobjChild` to `gobjParent`, which then owns it. Traps if `gobjChild` already has a parent,
or if `gobjParent` is `gobjChild` or below it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobjParent` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | OBJECT or ARRAY node, else traps. Non-`NULL`. |
| `gobjChild` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Child. Non-`NULL`. |

**Returns:** `true` on success; `false` if the parent has no capacity or is full, or the child's
subtree would reach the [depth limit](#opt-gobj-max-depth).

<!-- doccheck: body -->
```c
SSFGObj_t *parent = NULL;
SSFGObj_t *child = NULL;

SSFGObjInit(&parent, 2u);   /* capacity for 2 children */
SSFGObjSetObject(parent);

SSFGObjInit(&child, 0u);
SSFGObjSetLabel(child, "count");
SSFGObjSetInt(child, 42);

if (SSFGObjInsertChild(parent, child))
{
    /* child is now owned by parent */
}
SSFGObjDeInit(&parent);     /* frees parent and child */
```

---

<a id="ssfgobjremovechild"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjRemoveChild()`](#functions)

```c
bool SSFGObjRemoveChild(SSFGObj_t *gobjParent, SSFGObj_t *gobjChild);
```

Detaches `gobjChild`; the caller then owns it (re-insert it or free it with
[`SSFGObjDeInit()`](#ssfgobjdeinit)). It is then the root of its own tree, at depth `0`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobjParent` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | OBJECT or ARRAY node, else traps. Non-`NULL`. |
| `gobjChild` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Child. Non-`NULL`. |

**Returns:** `true` if removed; `false` if not a child.

<!-- doccheck: body -->
```c
SSFGObj_t *parent = NULL;
SSFGObj_t *child = NULL;

SSFGObjInit(&parent, 2u);
SSFGObjSetObject(parent);
SSFGObjInit(&child, 0u);
SSFGObjSetInt(child, 1);
SSFGObjInsertChild(parent, child);

if (SSFGObjRemoveChild(parent, child))
{
    /* child removed; caller now owns it */
    SSFGObjDeInit(&child);
}
SSFGObjDeInit(&parent);
```

---

<a id="ssfgobjgetobjectlen"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetObjectLen()`](#functions)

```c
bool SSFGObjGetObjectLen(SSFGObj_t *gobj, uint32_t *numChildrenOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `numChildrenOut` | out | `uint32_t *` | Child count; unchanged on failure. Non-`NULL`. |

**Returns:** `true` on success (a zero-capacity node reports `0`); `false` if the type is not OBJECT.

<!-- doccheck: body -->
```c
SSFGObj_t *obj = NULL;
SSFGObj_t *child = NULL;
uint32_t n = 0;

SSFGObjInit(&obj, 2u);
SSFGObjSetObject(obj);

SSFGObjInit(&child, 0u);
SSFGObjSetLabel(child, "count");
SSFGObjSetInt(child, 42);
SSFGObjInsertChild(obj, child);

if (SSFGObjGetObjectLen(obj, &n))
{
    /* n == 1 */
}
SSFGObjDeInit(&obj);
```

---

<a id="ssfgobjgetarraylen"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjGetArrayLen()`](#functions)

```c
bool SSFGObjGetArrayLen(SSFGObj_t *gobj, uint32_t *numChildrenOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Node. Non-`NULL`. |
| `numChildrenOut` | out | `uint32_t *` | Child count; unchanged on failure. Non-`NULL`. |

**Returns:** `true` on success (a zero-capacity node reports `0`); `false` if the type is not ARRAY.

<!-- doccheck: body -->
```c
SSFGObj_t *arr = NULL;
SSFGObj_t *elem = NULL;
uint32_t n = 0;

SSFGObjInit(&arr, 2u);
SSFGObjSetArray(arr);

SSFGObjInit(&elem, 0u);
SSFGObjSetInt(elem, 10);
SSFGObjInsertChild(arr, elem);

if (SSFGObjGetArrayLen(arr, &n))
{
    /* n == 1 */
}
SSFGObjDeInit(&arr);
```

---

<a id="ssfgobjfindpath"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjFindPath()`](#functions)

```c
bool SSFGObjFindPath(SSFGObj_t *gobjRoot, const SSFGPath_t *path,
                     SSFGObj_t **gobjParentOut, SSFGObj_t **gobjChildOut);
```

Follows `path` from `gobjRoot`: each key entry names an object member, each index entry an array
element. The path ends at its first END entry.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobjRoot` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Root. Non-`NULL`. |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | `SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1` entries, zeroed then set; the last must be END. Non-`NULL`. |
| `gobjParentOut` | out | `SSFGObj_t **` | Parent of the found node; `*gobjParentOut` must be `NULL`. Non-`NULL`. |
| `gobjChildOut` | out | `SSFGObj_t **` | Found node; `*gobjChildOut` must be `NULL`. Non-`NULL`. |

**Returns:** `true` if found; `false` if not, or `gobjRoot` is not OBJECT or ARRAY. A malformed
path traps.

<!-- doccheck: body -->
```c
SSFGObj_t *root = NULL;
SSFGObj_t *child = NULL;
SSFGObj_t *foundParent = NULL;
SSFGObj_t *found = NULL;
int64_t val;
SSFGPath_t path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];

SSFGObjInit(&root, 2u);
SSFGObjSetObject(root);

SSFGObjInit(&child, 0u);
SSFGObjSetLabel(child, "count");
SSFGObjSetInt(child, 42);
SSFGObjInsertChild(root, child);

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "count");

if (SSFGObjFindPath(root, path, &foundParent, &found))
{
    SSFGObjGetInt(found, &val);   /* val == 42 */
}
SSFGObjDeInit(&root);   /* frees root and child */
```

---

<a id="ssfgobjiterate"></a>

### [↑](#ssfgobj--generic-object-beta) [`bool SSFGObjIterate()`](#functions)

```c
bool SSFGObjIterate(SSFGObj_t *gobj, SSFGObjIterateFn_t iterateCallback);
```

Calls `iterateCallback` for `gobj` and every descendant, depth first. The callback gets the node
and a list of [`SSFGObjPathItem_t`](#type-ssfgobjpathitem-t) from the root down.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | [`SSFGObj_t *`](#type-ssfgobj-t) | Root. Non-`NULL`. |
| `iterateCallback` | in | [`SSFGObjIterateFn_t`](#type-ssfgobjiteratefn-t) | Callback. Non-`NULL`. |

**Returns:** `true`; descendants are never deeper than the limit, which
[`SSFGObjInsertChild()`](#ssfgobjinsertchild) enforces.

```c
void myCallback(SSFGObj_t *gobj, SSFLL_t *path)
{
    /* once per node */
}
```

<!-- doccheck: body -->
```c
void myCallback(SSFGObj_t *gobj, SSFLL_t *path);
SSFGObj_t *root = NULL;
SSFGObj_t *child = NULL;

SSFGObjInit(&root, 2u);
SSFGObjSetObject(root);
SSFGObjInit(&child, 0u);
SSFGObjSetLabel(child, "x");
SSFGObjSetInt(child, 1);
SSFGObjInsertChild(root, child);

SSFGObjIterate(root, myCallback);
/* myCallback called twice: once for root, once for child */

SSFGObjDeInit(&root);
```

