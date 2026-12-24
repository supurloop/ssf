# ssfsha1 — SHA-1 Hash

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

SHA-1 (RFC 3174), one-shot and incremental. Only for protocols that mandate it, such as the
RFC 6455 WebSocket handshake; otherwise use [`ssfsha2`](ssfsha2.md).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfsha1.h -->

<a id="dependencies"></a>

## [↑](#ssfsha1--sha-1-hash) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfsha1--sha-1-hash) Notes

- **Do not use SHA-1 where collision resistance matters** (signatures, certificates, new
  designs); practical collisions exist. Legacy uses such as RFC 6455 and HMAC-SHA-1 are fine.
- **Context lifecycle:** `End` wipes the context; call `Begin` again before reuse. `Update` or
  `End` on a context not begun, or already ended, traps.
- Input is whole bytes only.
- Total input is limited to 2⁶¹ − 1 bytes (FIPS 180-4); an `Update` past that traps.
- The message schedule is wiped after each block; the working variables `a`..`e` and their
  temporaries are not (best effort). On a register-poor target they may stay on the stack, so
  wipe the stack after keyed use (HMAC, HKDF) if that matters.
- **No DBC in the per-block helper:** `_SSFSHA1ProcessBlock` runs once per block for callers that
  have already checked their parameters.

<a id="configuration"></a>

## [↑](#ssfsha1--sha-1-hash) Configuration

None.

<a id="resources"></a>

## [↑](#ssfsha1--sha-1-hash) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 840 B | — | 520 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfsha1--sha-1-hash) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFSHA1(msg, msgLen, hashOut)`](#ssfsha1) | One-shot SHA-1 hash |
| [`void SSFSHA1Begin` / `void SSFSHA1Update` / `void SSFSHA1End`](#ssfsha1-inc) | Incremental SHA-1 |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-sha1-hash-size"></a>`SSF_SHA1_HASH_SIZE` | Constant | `20` — hash size in bytes |
| <a id="ssf-sha1-block-size"></a>`SSF_SHA1_BLOCK_SIZE` | Constant | `64` — block size in bytes |
| <a id="ssfsha1context-t"></a>`SSFSHA1Context_t` | Struct | Incremental context; opaque |

<a id="function-reference"></a>

## [↑](#ssfsha1--sha-1-hash) Function Reference

<a id="ssfsha1"></a>

### [↑](#functions) [`void SSFSHA1()`](#functions)

```c
void SSFSHA1(const uint8_t *msg, uint32_t msgLen, uint8_t hashOut[SSF_SHA1_HASH_SIZE]);
```

Hashes `msg`. Same result as `Begin` + `Update` + `End`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Data. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `uint32_t` | Data length |
| `hashOut` | out | `uint8_t[SSF_SHA1_HASH_SIZE]` | Hash. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t hash[SSF_SHA1_HASH_SIZE];

/* RFC 3174 test vector */
SSFSHA1((const uint8_t *)"abc", 3, hash);
/* hash == a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d */

/* RFC 6455 Sec-WebSocket-Accept:
   SHA-1(client-key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11") */
const char *wsInput =
    "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
SSFSHA1((const uint8_t *)wsInput, (uint32_t)strlen(wsInput), hash);
/* hash == b37a4f2c c0624f16 90f64606 cf385945 b2bec4ea; Base64 it for the header */

SSFSHA1(NULL, 0, hash);
/* hash == da39a3ee 5e6b4b0d 3255bfef 95601890 afd80709 */
```

---

<a id="ssfsha1-inc"></a>

### [↑](#functions) [`void SSFSHA1Begin() / void SSFSHA1Update() / void SSFSHA1End()`](#functions)

```c
void SSFSHA1Begin(SSFSHA1Context_t *ctx);
void SSFSHA1Update(SSFSHA1Context_t *ctx, const uint8_t *msg, uint32_t msgLen);
void SSFSHA1End(SSFSHA1Context_t *ctx, uint8_t hashOut[SSF_SHA1_HASH_SIZE]);
```

`Begin` once, `Update` zero or more times, `End` once. Same result as [`SSFSHA1()`](#ssfsha1).
`End` wipes the context.

**`SSFSHA1Begin()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFSHA1Context_t *` | Context. Non-`NULL`. |

**`SSFSHA1Update()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFSHA1Context_t *` | Context after `Begin`. Non-`NULL`. |
| `msg` | in | `const uint8_t *` | Next chunk. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `uint32_t` | Chunk length |

**`SSFSHA1End()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFSHA1Context_t *` | Context after `Begin`; wiped. Non-`NULL`. |
| `hashOut` | out | `uint8_t[SSF_SHA1_HASH_SIZE]` | Hash. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t buffer[];
extern uint32_t      bufferLen;
SSFSHA1Context_t ctx;
uint8_t hash[SSF_SHA1_HASH_SIZE];

SSFSHA1Begin(&ctx);
SSFSHA1Update(&ctx, (const uint8_t *)"a", 1);
SSFSHA1Update(&ctx, (const uint8_t *)"b", 1);
SSFSHA1Update(&ctx, (const uint8_t *)"c", 1);
SSFSHA1End(&ctx, hash);
/* hash == a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d */

/* End() wiped ctx; Begin() again to reuse */
SSFSHA1Begin(&ctx);
SSFSHA1Update(&ctx, buffer, bufferLen);
SSFSHA1End(&ctx, hash);
```
