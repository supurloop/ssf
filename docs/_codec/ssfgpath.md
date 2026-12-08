# ssfgpath — Typed Lookup Path

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

The lookup path used by [`ssfjson`](ssfjson.md), [`ssfubjson`](ssfubjson.md) and
[`ssfgobj`](ssfgobj.md): an array of entries, each an object member name or a pointer to an
array index. Header only.

[Dependencies](#dependencies) | [Notes](#notes) | [API Summary](#api-summary)

<!-- doccheck: include ssfgpath.h -->

<a id="dependencies"></a>

## [↑](#ssfgpath--typed-lookup-path) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfgpath--typed-lookup-path) Notes

- **Size the array** `SSF_JSON_CONFIG_MAX_IN_DEPTH + 1` (or the `UBJSON` / `GOBJ` equivalent)
  and end the path with an END entry.
- `memset` the array to zero first (a zeroed array is an empty path), then set entries in
  order; the first END ends the path.
- An index entry points to the caller's `size_t`, so a loop can change it between lookups
  without re-setting the entry.
- A path that does not match the data's shape (key at an array, index at an object, entries
  left at a scalar) finds nothing.
- The `SSF_GPATH_SET_` macros evaluate each argument once; `path[n++]` is safe.

<a id="api-summary"></a>

## [↑](#ssfgpath--typed-lookup-path) API Summary

| Name | Kind | Description |
|------|------|-------------|
| <a id="ssfgpathkind-t"></a>`SSFGPathKind_t` | Enum | `SSF_GPATH_END` (0), `SSF_GPATH_KEY`, `SSF_GPATH_INDEX` |
| <a id="ssfgpath-t"></a>`SSFGPath_t` | Struct | `kind` plus `u.key` (`SSFCStrIn_t`) or `u.index` (`const size_t *`) |
| <a id="ssf-gpath-set-key"></a>`SSF_GPATH_SET_KEY(e, k)` | Macro | Sets entry `e` to member name `k` |
| <a id="ssf-gpath-set-index"></a>`SSF_GPATH_SET_INDEX(e, i)` | Macro | Sets entry `e` to the index variable at `i` |
| <a id="ssf-gpath-set-end"></a>`SSF_GPATH_SET_END(e)` | Macro | Sets entry `e` to END |
| <a id="ssfgpathisvalid"></a>`bool SSFGPathIsValid(path, maxDepth)` | Function (inline) | `true` if an END occurs within the first `maxDepth + 1` entries and every entry before it has a known kind and a non-`NULL` pointer. The parsers assert it on every lookup. |

<!-- doccheck: body -->
```c
size_t idx = 2;
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];

/* items[2].name */
memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "items");
SSF_GPATH_SET_INDEX(path[1], &idx);
SSF_GPATH_SET_KEY(path[2], "name");
```
