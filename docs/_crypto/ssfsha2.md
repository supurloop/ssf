# ssfsha2 — SHA-2 Hash

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and SHA-512/256 (FIPS 180-4), one-shot and
incremental. Two engines do the work; named macros select the variant.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfsha2.h -->

<a id="dependencies"></a>

## [↑](#ssfsha2--sha-2-hash) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfsha2--sha-2-hash) Notes

- Prefer the [named macros](#variants) to calling the engines directly.
- Input may be `NULL` when its length is `0`, in the one-shots and in `Update`.
- **Context lifecycle:** `End` wipes the context; call `Begin` again before reuse. `Update` or
  `End` on a context not begun, or already ended, traps.
- Input is whole bytes only.
- SHA-224/256 input is limited to fewer than 2⁶⁴ bits (FIPS 180-4); an `Update` past that traps.
- The message schedule is wiped after each block; the working variables `a`..`h` and their
  temporaries are not (best effort). On a register-poor target they may stay on the stack, so
  wipe the stack after keyed use (HMAC, HKDF) if that matters.
- **No DBC in per-block helpers:** `_SSFSHA2_32Block` and `_SSFSHA2_64Block` run once per block for
  callers that have already checked their parameters.

<a id="variants"></a>

| Variant | One-shot | Incremental | Engine arguments | Output |
|---------|----------|-------------|------------------|--------|
| SHA-256 | <a id="ssfsha256"></a>`SSFSHA256` | <a id="sha256-inc-macros"></a>`SSFSHA256Begin/Update/End` | `SSFSHA2_32`, `256` | <a id="ssf-sha2-256-byte-size"></a>`SSF_SHA2_256_BYTE_SIZE` (32) |
| SHA-224 | <a id="ssfsha224"></a>`SSFSHA224` | <a id="sha224-inc-macros"></a>`SSFSHA224Begin/Update/End` | `SSFSHA2_32`, `224` | <a id="ssf-sha2-224-byte-size"></a>`SSF_SHA2_224_BYTE_SIZE` (28) |
| SHA-512 | <a id="ssfsha512"></a>`SSFSHA512` | <a id="sha512-inc-macros"></a>`SSFSHA512Begin/Update/End` | `SSFSHA2_64`, `512, 0` | <a id="ssf-sha2-512-byte-size"></a>`SSF_SHA2_512_BYTE_SIZE` (64) |
| SHA-384 | <a id="ssfsha384"></a>`SSFSHA384` | <a id="sha384-inc-macros"></a>`SSFSHA384Begin/Update/End` | `SSFSHA2_64`, `384, 0` | <a id="ssf-sha2-384-byte-size"></a>`SSF_SHA2_384_BYTE_SIZE` (48) |
| SHA-512/256 | <a id="ssfsha512-256"></a>`SSFSHA512_256` | <a id="sha512-256-inc-macros"></a>`SSFSHA512_256Begin/Update/End` | `SSFSHA2_64`, `512, 256` | <a id="ssf-sha2-512-256-byte-size"></a>`SSF_SHA2_512_256_BYTE_SIZE` (32) |
| SHA-512/224 | <a id="ssfsha512-224"></a>`SSFSHA512_224` | <a id="sha512-224-inc-macros"></a>`SSFSHA512_224Begin/Update/End` | `SSFSHA2_64`, `512, 224` | <a id="ssf-sha2-512-224-byte-size"></a>`SSF_SHA2_512_224_BYTE_SIZE` (28) |

The one-shot macros take `(in, inLen, out, outSize)` and the incremental ones take the engine's
`Begin` / `Update` / `End` arguments without the engine arguments. `outSize` must be at least
the output size.

<a id="configuration"></a>

## [↑](#ssfsha2--sha-2-hash) Configuration

None.

<a id="resources"></a>

## [↑](#ssfsha2--sha-2-hash) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.8 KB | — | 1.2 KB | — |

- No levers. The peak is SHA-384/512 block processing; SHA-224/256 need about half.

<a id="api-summary"></a>

## [↑](#ssfsha2--sha-2-hash) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFSHA2_32(msg, msgLen, hashOut, hashSize, hashBitSize)`](#ssfsha2-32) | One-shot SHA-256 / SHA-224 |
| [`void SSFSHA2_64(msg, msgLen, hashOut, hashSize, hashBitSize, truncationBitSize)`](#ssfsha2-64) | One-shot SHA-512 family |
| [`void SSFSHA2_32Begin()` / `void SSFSHA2_32Update()` / `void SSFSHA2_32End()`](#ssfsha2-32-inc) | Incremental SHA-256 / SHA-224 |
| [`void SSFSHA2_64Begin()` / `void SSFSHA2_64Update()` / `void SSFSHA2_64End()`](#ssfsha2-64-inc) | Incremental SHA-512 family |
| [`SSFSHA256()`, `SSFSHA512Begin()`, ...](#variants) | Named macros per variant |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_SHA2_*_BYTE_SIZE` | Constant | Output size per variant ([table](#variants)) |
| <a id="ssfsha2-32context-t"></a>`SSFSHA2_32Context_t` | Struct | SHA-256 / SHA-224 context; opaque |
| <a id="ssfsha2-64context-t"></a>`SSFSHA2_64Context_t` | Struct | SHA-512 family context; opaque |

<a id="function-reference"></a>

## [↑](#ssfsha2--sha-2-hash) Function Reference

<a id="ssfsha2-32"></a>

### [↑](#functions) [`void SSFSHA2_32()`](#functions)

```c
void SSFSHA2_32(const uint8_t *msg, uint32_t msgLen, uint8_t *hashOut, uint32_t hashSize,
                uint16_t hashBitSize);
```

Hashes `msg` with SHA-256 or SHA-224. Prefer [`SSFSHA256()` / `SSFSHA224()`](#variants).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Data. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `uint32_t` | Data length |
| `hashOut` | out | `uint8_t *` | Hash. Non-`NULL`. |
| `hashSize` | in | `uint32_t` | At least the [output size](#variants) |
| `hashBitSize` | in | `uint16_t` | `256` or `224` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t out256[SSF_SHA2_256_BYTE_SIZE];
uint8_t out224[SSF_SHA2_224_BYTE_SIZE];

SSFSHA256((uint8_t *)"abc", 3, out256, sizeof(out256));
/* out256 == ba7816bf8f01cfea414140de5dae2ec73b00361bbef0469348423f656ab5a6f3 */
SSFSHA2_32((uint8_t *)"abc", 3, out224, sizeof(out224), 224);   /* same as SSFSHA224() */
/* out224 == 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7 */
```

---

<a id="ssfsha2-64"></a>

### [↑](#functions) [`void SSFSHA2_64()`](#functions)

```c
void SSFSHA2_64(const uint8_t *msg, uint32_t msgLen, uint8_t *hashOut, uint32_t hashSize,
                uint16_t hashBitSize, uint16_t truncationBitSize);
```

Hashes `msg` with SHA-512, SHA-384, SHA-512/256 or SHA-512/224. Prefer the
[named macros](#variants).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Data. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `uint32_t` | Data length |
| `hashOut` | out | `uint8_t *` | Hash. Non-`NULL`. |
| `hashSize` | in | `uint32_t` | At least the [output size](#variants) |
| `hashBitSize` | in | `uint16_t` | `512` or `384` |
| `truncationBitSize` | in | `uint16_t` | `0` (full), or `256` / `224` with `512` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t out512[SSF_SHA2_512_BYTE_SIZE];
uint8_t out384[SSF_SHA2_384_BYTE_SIZE];
uint8_t out512_256[SSF_SHA2_512_256_BYTE_SIZE];
uint8_t out512_224[SSF_SHA2_512_224_BYTE_SIZE];

SSFSHA512((uint8_t *)"abc", 3, out512, sizeof(out512));
SSFSHA384((uint8_t *)"abc", 3, out384, sizeof(out384));
SSFSHA2_64((uint8_t *)"abc", 3, out512_256, sizeof(out512_256), 512, 256);  /* SSFSHA512_256() */
SSFSHA2_64((uint8_t *)"abc", 3, out512_224, sizeof(out512_224), 512, 224);  /* SSFSHA512_224() */
```

---

<a id="ssfsha2-32-inc"></a>

### [↑](#functions) [`void SSFSHA2_32Begin() / void SSFSHA2_32Update() / void SSFSHA2_32End()`](#functions)

```c
void SSFSHA2_32Begin(SSFSHA2_32Context_t *context, uint16_t hashBitSize);
void SSFSHA2_32Update(SSFSHA2_32Context_t *context, const uint8_t *msg, uint32_t msgLen);
void SSFSHA2_32End(SSFSHA2_32Context_t *context, uint8_t *hashOut, uint32_t hashSize);
```

`Begin` once, `Update` zero or more times, `End` once. Same result as the one-shot call.
Prefer the [`SSFSHA256` / `SSFSHA224` macros](#variants).

**`SSFSHA2_32Begin()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFSHA2_32Context_t *` | Context. Non-`NULL`. |
| `hashBitSize` | in | `uint16_t` | `256` or `224` |

**`SSFSHA2_32Update()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA2_32Context_t *` | Context after `Begin`. Non-`NULL`. |
| `msg` | in | `const uint8_t *` | Next chunk. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `uint32_t` | Chunk length |

**`SSFSHA2_32End()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA2_32Context_t *` | Context after `Begin`; wiped. Non-`NULL`. |
| `hashOut` | out | `uint8_t *` | Hash. Non-`NULL`. |
| `hashSize` | in | `uint32_t` | At least the [output size](#variants) |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFSHA2_32Context_t ctx;
uint8_t out[SSF_SHA2_256_BYTE_SIZE];

SSFSHA256Begin(&ctx);                          /* SSFSHA2_32Begin(&ctx, 256) */
SSFSHA256Update(&ctx, (uint8_t *)"ab", 2);
SSFSHA256Update(&ctx, (uint8_t *)"c",  1);
SSFSHA256End(&ctx, out, sizeof(out));
/* out == SHA-256("abc") */
```

---

<a id="ssfsha2-64-inc"></a>

### [↑](#functions) [`void SSFSHA2_64Begin() / void SSFSHA2_64Update() / void SSFSHA2_64End()`](#functions)

```c
void SSFSHA2_64Begin(SSFSHA2_64Context_t *context, uint16_t hashBitSize,
                     uint16_t truncationBitSize);
void SSFSHA2_64Update(SSFSHA2_64Context_t *context, const uint8_t *msg, uint32_t msgLen);
void SSFSHA2_64End(SSFSHA2_64Context_t *context, uint8_t *hashOut, uint32_t hashSize);
```

`Begin` once, `Update` zero or more times, `End` once. Same result as the one-shot call.
Prefer the [named macros](#variants).

**`SSFSHA2_64Begin()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFSHA2_64Context_t *` | Context. Non-`NULL`. |
| `hashBitSize` | in | `uint16_t` | `512` or `384` |
| `truncationBitSize` | in | `uint16_t` | `0` (full), or `256` / `224` with `512` |

**`SSFSHA2_64Update()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA2_64Context_t *` | Context after `Begin`. Non-`NULL`. |
| `msg` | in | `const uint8_t *` | Next chunk. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `uint32_t` | Chunk length |

**`SSFSHA2_64End()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA2_64Context_t *` | Context after `Begin`; wiped. Non-`NULL`. |
| `hashOut` | out | `uint8_t *` | Hash. Non-`NULL`. |
| `hashSize` | in | `uint32_t` | At least the [output size](#variants) |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFSHA2_64Context_t ctx;
uint8_t out[SSF_SHA2_384_BYTE_SIZE];

SSFSHA384Begin(&ctx);                          /* SSFSHA2_64Begin(&ctx, 384, 0) */
SSFSHA384Update(&ctx, (uint8_t *)"ab", 2);
SSFSHA384Update(&ctx, (uint8_t *)"c",  1);
SSFSHA384End(&ctx, out, sizeof(out));
/* out == SHA-384("abc") */
```
