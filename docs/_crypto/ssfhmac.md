# ssfhmac — HMAC Keyed-Hash MAC

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

HMAC (RFC 2104) over SHA-1, SHA-256, SHA-384, SHA-512 and, optionally, SHA3-224/256/384/512.
One-shot and incremental interfaces; the hash is chosen at run time.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Test Data](#test-data)

<!-- doccheck: include ssfhmac.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfsha1`](ssfsha1.md), [`ssfsha2`](ssfsha2.md) — hash backends
- [`ssfsha3`](ssfsha3.md) — hash backend, only when [`SSF_HMAC_CONFIG_ENABLE_SHA3`](#configuration) is `1`

<a id="notes"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Notes

- **Verify tags with [`SSFCryptCTMemEq()`](ssfcrypt.md), not `memcmp()`**, to avoid a timing
  leak.
- **Truncated tags:** compute the full MAC, then compare its leftmost bytes. RFC 2104 §5: keep
  at least half the hash size and at least 80 bits.
- **Keys** should be random, replaced from time to time (RFC 2104 §3) and at least the hash output
  size. Keys longer than the block are hashed
  first; shorter keys are zero-padded ([sizes](#hashes)).
- **`keyLen == 0` traps**, since an empty key is almost always a bug. For the RFC 2104
  empty-key MAC, pass `hashSize` zero bytes; the result is identical.
- **Context lifecycle:** zero it before the first `Begin` (`SSFHMACContext_t ctx = {0};`).
  `End` wipes the key-derived state, but only `DeInit` is valid afterwards; call it before
  reusing or discarding the storage.
- Messages are whole bytes only.
- Prefer SHA-256 or stronger; SHA-1 is for legacy interop. Use HMAC-SHA3 where a protocol
  names it (KMAC is not provided).

<a id="hashes"></a>

| Hash | Selector | MAC (bytes) | Block (bytes) |
|------|----------|-------------|---------------|
| SHA-1 | `SSF_HMAC_HASH_SHA1` | 20 | 64 |
| SHA-256 | `SSF_HMAC_HASH_SHA256` | 32 | 64 |
| SHA-384 | `SSF_HMAC_HASH_SHA384` | 48 | 128 |
| SHA-512 | `SSF_HMAC_HASH_SHA512` | 64 | 128 |
| SHA3-224¹ | `SSF_HMAC_HASH_SHA3_224` | 28 | 144 |
| SHA3-256¹ | `SSF_HMAC_HASH_SHA3_256` | 32 | 136 |
| SHA3-384¹ | `SSF_HMAC_HASH_SHA3_384` | 48 | 104 |
| SHA3-512¹ | `SSF_HMAC_HASH_SHA3_512` | 64 | 72 |

¹ Only when `SSF_HMAC_CONFIG_ENABLE_SHA3` is `1`.

<a id="configuration"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Configuration

Options are in [`ssfhmac_opt.h`](../../_opt/ssfhmac_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HMAC_CONFIG_ENABLE_SHA3` | `0` | `1` adds the HMAC-SHA3 selectors (and so HKDF-SHA3). Requires `SSF_SHA3_CONFIG_ENABLE` `1` ([`ssfsha3`](ssfsha3.md#configuration)). Off by default because it grows every context by 16 B and links `ssfsha3` (~1.6 KB) into every image that uses `ssfhmac`. |

<a id="resources"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 950 B–1.0 KB | — | 1.9 KB | — |

- **Flash and Peak Stack:** [`SSF_HMAC_CONFIG_ENABLE_SHA3`](#configuration) `1` adds about 90 B of code and 48 B of stack.

<a id="api-summary"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFHMAC(hash, key, keyLen, msg, msgLen, macOut, macSize)`](#ssfhmac) | One-shot HMAC |
| [`void SSFHMACBegin()` / `void SSFHMACUpdate()` / `void SSFHMACEnd()`](#ssfhmac-inc) | Incremental HMAC |
| [`void SSFHMACDeInit(ctx)`](#ssfhmacdeinit) | Wipe a context |
| [`size_t SSFHMACGetHashSize(hash)`](#ssfhmacgethashsize) | MAC size for a hash |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-hmac-max-hash-size"></a>`SSF_HMAC_MAX_HASH_SIZE` | Constant | `64` — largest MAC size |
| <a id="ssf-hmac-max-block-size"></a>`SSF_HMAC_MAX_BLOCK_SIZE` | Constant | Largest block size: `144` with SHA-3 enabled, else `128` |
| <a id="ssfhmachash-t"></a>`SSFHMACHash_t` | Enum | Hash selector; values in the [hash table](#hashes). `MIN` / `MAX` are bounds, not selectors. |
| <a id="ssfhmaccontext-t"></a>`SSFHMACContext_t` | Struct | Incremental context; opaque |

<a id="function-reference"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Function Reference

<a id="ssfhmac"></a>

### [↑](#functions) [`bool SSFHMAC()`](#functions)

<!-- doccheck: skip the prototype from ssfhmac.h, shown for reference -->
```c
bool SSFHMAC(SSFHMACHash_t hash, const uint8_t *key, size_t keyLen,
             const uint8_t *msg, size_t msgLen,
             uint8_t *macOut, size_t macSize);
```

Computes the HMAC of `msg` under `key`. Same result as `Begin` + `Update` + `End`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | [Hash selector](#hashes) |
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | Key length. `> 0`. |
| `msg` | in | `const uint8_t *` | Message. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Message length |
| `macOut` | out | `uint8_t *` | MAC. Non-`NULL`. |
| `macSize` | in | `size_t` | Must equal [`SSFHMACGetHashSize(hash)`](#ssfhmacgethashsize) exactly |

**Returns:** always `true`; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
/* RFC 4231 Test Case 1: HMAC-SHA-256 */
const uint8_t key[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b
};
uint8_t mac[32];                                  /* SHA-256 MAC size */

SSFHMAC(SSF_HMAC_HASH_SHA256, key, sizeof(key),
        (const uint8_t *)"Hi There", 8, mac, sizeof(mac));

const uint8_t expected[32] = { 0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
                               0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
                               0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
                               0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7 };
bool ok = SSFCryptCTMemEq(mac, expected, sizeof(mac));   /* true */
```

**Example (HMAC-SHA3-256, truncated tag; needs `SSF_HMAC_CONFIG_ENABLE_SHA3` `1`):**

<!-- doccheck: skip needs SSF_HMAC_CONFIG_ENABLE_SHA3 1; run in that configuration (wip/sha3_plan.txt 15.12) -->
```c
/* NIST HMAC_SHA3-256 example, sample #4: 32-byte key 00 01 .. 1f, 16-byte truncated tag. */
uint8_t key[32];
uint8_t mac[32];                                  /* the full MAC is always written */
static const uint8_t tag[16] = { 0xc8, 0xdc, 0x71, 0x48, 0xd8, 0xc1, 0x42, 0x3a,
                                 0xa5, 0x49, 0x10, 0x5d, 0xaf, 0xdf, 0x9c, 0xad };
const char *text = "Sample message for keylen<blocklen, with truncated tag";
size_t i;

for (i = 0; i < sizeof(key); i++) key[i] = (uint8_t)i;
SSFHMAC(SSF_HMAC_HASH_SHA3_256, key, sizeof(key), (const uint8_t *)text, strlen(text),
        mac, sizeof(mac));
bool ok = SSFCryptCTMemEq(mac, tag, sizeof(tag));  /* true: compare the leftmost bytes */
```

---

<a id="ssfhmac-inc"></a>

### [↑](#functions) [`void SSFHMACBegin() / void SSFHMACUpdate() / void SSFHMACEnd()`](#functions)

<!-- doccheck: skip the prototypes from ssfhmac.h, shown for reference -->
```c
void SSFHMACBegin(SSFHMACContext_t *ctx, SSFHMACHash_t hash,
                  const uint8_t *key, size_t keyLen);
void SSFHMACUpdate(SSFHMACContext_t *ctx, const uint8_t *data, size_t dataLen);
void SSFHMACEnd(SSFHMACContext_t *ctx, uint8_t *macOut, size_t macSize);
```

`Begin` once, `Update` zero or more times, `End` once. Same result as [`SSFHMAC()`](#ssfhmac).
`End` wipes the key-derived state but leaves the context marked in use; see
[`SSFHMACDeInit()`](#ssfhmacdeinit).

**`SSFHMACBegin()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFHMACContext_t *` | Zeroed context. Non-`NULL`. |
| `hash` | in | `SSFHMACHash_t` | [Hash selector](#hashes) |
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | Key length. `> 0`. |

**`SSFHMACUpdate()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFHMACContext_t *` | Context after `Begin`. Non-`NULL`. |
| `data` | in | `const uint8_t *` | Next chunk. May be `NULL` if `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Chunk length |

**`SSFHMACEnd()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFHMACContext_t *` | Context after `Begin`. Non-`NULL`. |
| `macOut` | out | `uint8_t *` | MAC. Non-`NULL`. |
| `macSize` | in | `size_t` | Must equal the selected hash's MAC size exactly |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip fragment: header, body and footer stand for the caller's data -->
```c
SSFHMACContext_t ctx = {0};                   /* must be zero before the first Begin */
uint8_t          mac256[32];
uint8_t          mac512[64];
extern const uint8_t key[64];                 /* random; at least the MAC size */

SSFHMACBegin(&ctx, SSF_HMAC_HASH_SHA256, key, sizeof(key));
SSFHMACUpdate(&ctx, header, headerLen);
SSFHMACUpdate(&ctx, body,   bodyLen);
SSFHMACUpdate(&ctx, footer, footerLen);
SSFHMACEnd(&ctx, mac256, sizeof(mac256));

SSFHMACDeInit(&ctx);                          /* required before the next Begin */
SSFHMACBegin(&ctx, SSF_HMAC_HASH_SHA512, key, sizeof(key));
/* ... */
SSFHMACEnd(&ctx, mac512, sizeof(mac512));
SSFHMACDeInit(&ctx);                          /* wipe before the storage goes away */
```

---

<a id="ssfhmacdeinit"></a>

### [↑](#functions) [`void SSFHMACDeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfhmac.h, shown for reference -->
```c
void SSFHMACDeInit(SSFHMACContext_t *ctx);
```

Securely zeroes a context after `Begin` (with or without `End`). Required before reusing the
context, and to wipe key-derived state at end of life.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFHMACContext_t *` | Context after `Begin`. Non-`NULL`. |

**Returns:** nothing.

---

<a id="ssfhmacgethashsize"></a>

### [↑](#functions) [`size_t SSFHMACGetHashSize()`](#functions)

<!-- doccheck: skip the prototype from ssfhmac.h, shown for reference -->
```c
size_t SSFHMACGetHashSize(SSFHMACHash_t hash);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | [Hash selector](#hashes) |

**Returns:** the MAC size in bytes for `hash` ([table](#hashes)).

**Example:**

<!-- doccheck: skip fragment: key, keyLen, msg and msgLen stand for the caller's data -->
```c
SSFHMACHash_t hash   = SSF_HMAC_HASH_SHA384;
size_t        macLen = SSFHMACGetHashSize(hash);   /* 48 */
uint8_t       mac[SSF_HMAC_MAX_HASH_SIZE];         /* fits any hash */

SSFHMAC(hash, key, keyLen, msg, msgLen, mac, macLen);   /* writes mac[0..macLen-1] */
```

<a id="test-data"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Test Data

- HMAC-SHA-1/SHA-2: every test case of RFC 2202 and RFC 4231, but its HMAC-SHA-224 ones
  ([`rfc_kat.h`](../../unittest/_crypto/rfc_kat.h)).
- HMAC-SHA3 (run by `unittest/tools/config-matrix/features.sh hmacsha3`, not the default build):
  the 16 NIST HMAC_SHA3 examples, 694 Wycheproof vectors
  ([`wycheproof_hmac_sha3.h`](../../unittest/_crypto/wycheproof_hmac_sha3.h)), and block-boundary
  KATs ([`hmac_sha3_kat.h`](../../unittest/_crypto/hmac_sha3_kat.h)).
- With OpenSSL linked: every hash against OpenSSL over a sweep of key and message lengths.
