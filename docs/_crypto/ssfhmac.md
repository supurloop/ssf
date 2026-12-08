# ssfhmac — HMAC Keyed-Hash MAC

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

HMAC (RFC 2104) keyed-hash message authentication code with SHA-1, SHA-256, SHA-384 and
SHA-512 backends, plus SHA3-224, SHA3-256, SHA3-384 and SHA3-512 when
[`SSF_HMAC_CONFIG_ENABLE_SHA3`](#configuration) is `1` (off by default).

Both one-shot (`SSFHMAC`) and incremental (`SSFHMACBegin` / `SSFHMACUpdate` / `SSFHMACEnd`)
interfaces are provided. The hash algorithm is selected at runtime via the
[`SSFHMACHash_t`](#ssfhmachash-t) enumeration; a single context type
([`SSFHMACContext_t`](#ssfhmaccontext-t)) covers every variant. Helper
[`SSFHMACGetHashSize()`](#ssfhmacgethashsize) returns the MAC output length for a given hash
so callers can size their MAC buffer without hard-coding a constant.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Test Data](#test-data)

<!-- doccheck: include ssfhmac.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfsha1`](ssfsha1.md) — hash backend for `SSF_HMAC_HASH_SHA1`
- [`ssfsha2`](ssfsha2.md) — hash backend for `SSF_HMAC_HASH_SHA256`, `SHA384`, `SHA512`
- [`ssfsha3`](ssfsha3.md) — hash backend for `SSF_HMAC_HASH_SHA3_224`, `SHA3_256`, `SHA3_384`,
  `SHA3_512`; linked only when `SSF_HMAC_CONFIG_ENABLE_SHA3` is `1`

<a id="notes"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Notes

- **Prefer SHA-256 or stronger.** `SSF_HMAC_HASH_SHA1` is provided for interop with legacy
  protocols only (see [`ssfsha1`](ssfsha1.md)). HMAC-SHA-1 itself is not directly broken by
  the SHA-1 collision attacks, but there is no reason to pick it for new designs.
- **Verify MACs with [`ssfcrypt`](ssfcrypt.md), not `memcmp()`.** `SSFHMAC()` computes a tag; callers
  must then compare the computed tag to the expected tag using `SSFCryptCTMemEq()` to avoid a
  timing side channel that would let an attacker forge MACs byte-by-byte.
- `macOut` must be exactly [`SSFHMACGetHashSize(hash)`](#ssfhmacgethashsize) bytes — strict
  equality, enforced by `SSF_REQUIRE` in both [`SSFHMAC()`](#ssfhmac) and
  [`SSFHMACEnd()`](#ssfhmac-inc). Oversize buffers are rejected so the caller cannot
  accidentally transmit or re-hash uninitialised stack bytes past the hash output. If your
  protocol requires HMAC-SHA-256-128 or similar, write to a hash-sized buffer and copy or
  reference the leading bytes at the call site. A truncated tag is always the leftmost bytes
  of the MAC (RFC 2104 §5); verify it by comparing that many leading bytes with
  `SSFCryptCTMemEq()`. RFC 2104 §5 recommends keeping at least half the hash size and at
  least 80 bits.
- Key-length handling follows RFC 2104 §2:
  - `keyLen > blockSize` → the key is pre-hashed with the selected hash and the hash output
    is used as the effective key.
  - `keyLen ≤ blockSize` → the key is zero-padded to the block size.
  - Block sizes: 64 bytes for SHA-1 / SHA-256; 128 bytes for SHA-384 / SHA-512; for SHA-3
    the block is the sponge rate (FIPS 202): 144 / 136 / 104 / 72 bytes for SHA3-224 / 256 /
    384 / 512.
  - For security, the key should be at least as long as the selected hash's output size.
    Short or low-entropy keys weaken the MAC regardless of the underlying hash strength.
- **Zero-length keys are rejected on purpose.** RFC 2104 defines HMAC for an empty key (the
  zero-padded key is an all-zero block), but an empty key is not a secret: anyone can compute
  that MAC. In practice a zero `keyLen` is far more often a caller bug (a length never set, a
  key that failed to load) than an intended input, so `SSFHMACBegin()` and `SSFHMAC()` trap
  on `keyLen == 0` instead of silently producing forgeable MACs (AUDIT2 HMAC-1). A caller
  that needs the RFC 2104 empty-key result, for example a PBKDF2 with an empty password or an
  interop test vector, can pass `hashSize` zero bytes as the key: because short keys are
  zero-padded to the block size, that gives exactly the same MAC as an empty key. (For
  HMAC-SHA-256 with an empty key and empty message the result is
  `b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad`.)
- `SSFHMAC()` returns `bool` for consistency with the SSF API style; in practice it always
  returns `true`. All argument-validity failures are caught by `SSF_REQUIRE` design-by-contract
  asserts, not by a `false` return.
- **Zero the context before the first `Begin`.** `SSFHMACContext_t` carries a magic-number
  validity marker that must be zero on entry to `SSFHMACBegin()` — use
  `SSFHMACContext_t ctx = {0};` (or equivalent) at declaration. `SSFHMACDeInit()` wipes the
  context, so a subsequent `Begin` on the same storage is valid without a re-zero.
  `SSFHMACEnd()` does **not** wipe the context: to reuse a context for a second MAC you must
  call `SSFHMACDeInit()` between the End of the first and the Begin of the second. `Update`,
  `End`, and `DeInit` all assert that the context is currently initialised, so calling them
  on a zeroed, finalised, or DeInit'd context fires a `SSF_REQUIRE` rather than silently
  operating on stale state.
- After `SSFHMACEnd()` the context is finalised but still holds the outer-hash padding and
  inner-hash state — treat it as secret. Call `SSFHMACDeInit()` to scrub it before the
  storage goes out of scope or is reused.
- `SSFHMACContext_t` should be treated as opaque; do not access its members directly.
- `hash` must be one of the variants defined in [`SSFHMACHash_t`](#ssfhmachash-t); the
  `MIN`/`MAX` sentinels are bounds only and must not be passed as a valid selector.
- **What turning on HMAC-SHA3 costs.** With `SSF_HMAC_CONFIG_ENABLE_SHA3` set to `1` the four
  SHA-3 selectors exist, `SSF_HMAC_MAX_BLOCK_SIZE` is 144 instead of 128, and so every
  `SSFHMACContext_t` is 16 bytes larger (384 bytes on 64-bit hosts and ARM, 372 on i386) and
  the HMAC / HKDF peak stack grows by 48 bytes. Because the hash dispatch then refers to
  `ssfsha3`, every image that links `ssfhmac` also links `ssfsha3` (about 1.6 KB on
  Cortex-M4), including ones that only use HMAC-SHA-256 (TLS, for example). That is why the
  option is off by default.
- HMAC-SHA3 is the RFC 2104 construction with SHA-3 as the hash (FIPS 198-1 allows any
  approved hash, which includes the FIPS 202 SHA-3 functions).
  SHA-3 does not need HMAC to resist length extension; KMAC (NIST SP 800-185) is the
  SHA-3-native MAC, but it is not provided here. Use HMAC-SHA3 where a protocol names it.
- `key` must be non-`NULL`. `msg` / `data` may be `NULL` when the corresponding length is `0`.
- **Code not reached by the unit tests, by construction.** On 64-bit hosts the update path
  feeds inputs larger than `UINT32_MAX` bytes in 4 GB chunks; no unit test hashes that much.

<a id="configuration"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Configuration

Options are in [`ssfhmac_opt.h`](../../_opt/ssfhmac_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HMAC_CONFIG_ENABLE_SHA3` | `0` | `1` adds the HMAC-SHA3 selectors (and so HKDF-SHA3). Requires `SSF_SHA3_CONFIG_ENABLE` `1` ([`ssfsha3`](ssfsha3.md#configuration)); the build stops with an `#error` otherwise. Costs are in the [notes](#notes). |

<a id="resources"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 950 B–1.0 KB | — | 1.9 KB | — |

- **Flash and Peak Stack:** [`SSF_HMAC_CONFIG_ENABLE_SHA3`](#configuration) `1` adds about 90 B of code and 48 B of stack.

<a id="api-summary"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-hmac-max-hash-size"></a>`SSF_HMAC_MAX_HASH_SIZE` | Constant | `64` — maximum HMAC output size in bytes across all supported hashes (SHA-512) |
| <a id="ssf-hmac-max-block-size"></a>`SSF_HMAC_MAX_BLOCK_SIZE` | Constant | Maximum hash block size in bytes across all supported hashes: `144` (SHA3-224) when `SSF_HMAC_CONFIG_ENABLE_SHA3` is `1`, else `128` (SHA-384/512) |
| <a id="ssfhmachash-t"></a>`SSFHMACHash_t` | Enum | Hash-algorithm selector: `SSF_HMAC_HASH_SHA1`, `SSF_HMAC_HASH_SHA256`, `SSF_HMAC_HASH_SHA384`, `SSF_HMAC_HASH_SHA512`, and when `SSF_HMAC_CONFIG_ENABLE_SHA3` is `1` `SSF_HMAC_HASH_SHA3_224`, `SSF_HMAC_HASH_SHA3_256`, `SSF_HMAC_HASH_SHA3_384`, `SSF_HMAC_HASH_SHA3_512` (plus `MIN` / `MAX` sentinels). |
| <a id="ssfhmaccontext-t"></a>`SSFHMACContext_t` | Struct | Incremental HMAC context. Treat as opaque; pass by pointer to all API functions. |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-hmac) | [`bool SSFHMAC(hash, key, keyLen, msg, msgLen, macOut, macOutSize)`](#ssfhmac) | One-shot HMAC over `msg` with `key` using the selected hash |
| [e.g.](#ex-hmac-inc) | [`void SSFHMACBegin` / `void SSFHMACUpdate` / `void SSFHMACEnd`](#ssfhmac-inc) | Incremental HMAC: initialize context with key, feed message chunks, finalize MAC |
| [e.g.](#ex-hmac-inc) | [`void SSFHMACDeInit(ctx)`](#ssfhmacdeinit) | Scrub a context's internal state and reset it for a fresh `SSFHMACBegin()` |
| [e.g.](#ex-hashsize) | [`size_t SSFHMACGetHashSize(hash)`](#ssfhmacgethashsize) | Output size in bytes for the selected hash; useful for sizing the MAC buffer |

<a id="function-reference"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Function Reference

<a id="ssfhmac"></a>

### [↑](#functions) [`bool SSFHMAC()`](#functions)

<!-- doccheck: skip the prototype from ssfhmac.h, shown for reference -->
```c
bool SSFHMAC(SSFHMACHash_t hash, const uint8_t *key, size_t keyLen,
             const uint8_t *msg, size_t msgLen,
             uint8_t *macOut, size_t macOutSize);
```

One-shot HMAC. Computes HMAC over `msgLen` bytes from `msg` using `keyLen`-byte `key` and the
hash algorithm selected by `hash`, writing the MAC to `macOut`. Equivalent to
`SSFHMACBegin()` + a single `SSFHMACUpdate()` + `SSFHMACEnd()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | Hash algorithm. Must be one of `SSF_HMAC_HASH_SHA1`, `SHA256`, `SHA384`, `SHA512`, or with `SSF_HMAC_CONFIG_ENABLE_SHA3` `1` `SHA3_224`, `SHA3_256`, `SHA3_384`, `SHA3_512`. |
| `key` | in | `const uint8_t *` | Pointer to the HMAC key. Must not be `NULL`. Keys shorter than the hash's block size are zero-padded; keys longer than the block size are pre-hashed per RFC 2104 §2. |
| `keyLen` | in | `size_t` | Number of key bytes. Must be `> 0`. |
| `msg` | in | `const uint8_t *` | Pointer to the message. May be `NULL` when `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Number of message bytes. |
| `macOut` | out | `uint8_t *` | Buffer receiving the MAC. Must not be `NULL`. |
| `macOutSize` | in | `size_t` | Size of `macOut`. Must equal [`SSFHMACGetHashSize(hash)`](#ssfhmacgethashsize) (strict equality; oversize and undersize both trip `SSF_REQUIRE`). |

**Returns:** `true`. The function always succeeds when it returns; all argument-validity
failures are caught by `SSF_REQUIRE` before return. The `bool` result preserves the SSF API
convention and leaves room for future failure modes without a signature change.

<a id="ex-hmac"></a>

**Example:**

<!-- doccheck: body -->
```c
/* RFC 4231 Test Case 1: HMAC-SHA-256 */
const uint8_t key[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b
};
/* mac size must equal hashSize for the chosen hash (32 for SHA-256). */
uint8_t mac[32];

SSFHMAC(SSF_HMAC_HASH_SHA256, key, sizeof(key),
        (const uint8_t *)"Hi There", 8, mac, sizeof(mac));
/* mac[0..31] ==
   b0 34 4c 61 d8 db 38 53  5c a8 af ce af 0b f1 2b
   88 1d c2 00 c9 83 3d a7  26 e9 37 6c 2e 32 cf f7  */

/* MAC verification must use constant-time comparison, not memcmp(). */
const uint8_t expected[32] = { 0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
                               0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
                               0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
                               0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7 };
bool ok = SSFCryptCTMemEq(mac, expected, SSFHMACGetHashSize(SSF_HMAC_HASH_SHA256));
```

<a id="ex-hmac-sha3"></a>

**Example (HMAC-SHA3-256 with a truncated tag; needs `SSF_HMAC_CONFIG_ENABLE_SHA3` `1`):**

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
/* A truncated tag is the leftmost bytes of the MAC; compare in constant time. */
bool ok = SSFCryptCTMemEq(mac, tag, sizeof(tag));  /* true */
```

---

<a id="ssfhmac-inc"></a>

### [↑](#functions) [`void SSFHMACBegin() / void SSFHMACUpdate() / void SSFHMACEnd()`](#functions)

<!-- doccheck: skip the prototypes from ssfhmac.h, shown for reference -->
```c
void SSFHMACBegin(SSFHMACContext_t *ctx, SSFHMACHash_t hash,
                  const uint8_t *key, size_t keyLen);
void SSFHMACUpdate(SSFHMACContext_t *ctx, const uint8_t *data, size_t dataLen);
void SSFHMACEnd(SSFHMACContext_t *ctx, uint8_t *macOut, size_t macOutSize);
```

Incremental HMAC interface. Call `SSFHMACBegin()` once to bind a hash algorithm and key to the
context, `SSFHMACUpdate()` zero or more times to feed message chunks, then `SSFHMACEnd()` once
to finalize and write the MAC. The result is identical to the one-shot
[`SSFHMAC()`](#ssfhmac) interface. `SSFHMACEnd()` does not scrub the context; call
[`SSFHMACDeInit()`](#ssfhmacdeinit) before issuing another `SSFHMACBegin()` on the same
storage, and at end-of-life to wipe key-derived state.

**`SSFHMACBegin()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFHMACContext_t *` | Pointer to the context to initialize. Must not be `NULL`. |
| `hash` | in | `SSFHMACHash_t` | Hash algorithm; one of the defined variants. |
| `key` | in | `const uint8_t *` | HMAC key. Must not be `NULL`. Pre-hashed when `keyLen` exceeds the hash's block size; otherwise zero-padded to the block size. |
| `keyLen` | in | `size_t` | Number of key bytes. Must be `> 0`. |

**`SSFHMACUpdate()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFHMACContext_t *` | Pointer to an initialized context. Must not be `NULL`. |
| `data` | in | `const uint8_t *` | Pointer to the next message chunk. May be `NULL` when `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Number of bytes in this chunk. |

**`SSFHMACEnd()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFHMACContext_t *` | Pointer to the context to finalize. Invalidated after this call. Must not be `NULL`. |
| `macOut` | out | `uint8_t *` | Buffer receiving the MAC. Must not be `NULL`. |
| `macOutSize` | in | `size_t` | Size of `macOut`. Must equal [`SSFHMACGetHashSize(ctx->hash)`](#ssfhmacgethashsize) (strict equality; oversize and undersize both trip `SSF_REQUIRE`). |

All three functions **return:** Nothing.

<a id="ex-hmac-inc"></a>

**Example:**

<!-- doccheck: skip fragment: header, body and footer stand for the caller's data -->
```c
SSFHMACContext_t ctx = {0};                   /* magic must be zero before first Begin */
uint8_t          mac256[32];                  /* must equal hashSize (32 for SHA-256) */
uint8_t          mac512[64];                  /* must equal hashSize (64 for SHA-512) */
const uint8_t    key[] = "shared-secret-key";

/* Stream a large message (e.g., a file) through HMAC-SHA-256 without
   loading the whole thing into memory. Result matches the one-shot call. */
SSFHMACBegin(&ctx, SSF_HMAC_HASH_SHA256, key, sizeof(key) - 1);
SSFHMACUpdate(&ctx, header, headerLen);
SSFHMACUpdate(&ctx, body,   bodyLen);
SSFHMACUpdate(&ctx, footer, footerLen);
SSFHMACEnd(&ctx, mac256, sizeof(mac256));

/* DeInit between two Begins on the same context: End() does not scrub. */
SSFHMACDeInit(&ctx);
SSFHMACBegin(&ctx, SSF_HMAC_HASH_SHA512, key, sizeof(key) - 1);
/* ... */
SSFHMACEnd(&ctx, mac512, sizeof(mac512));     /* sized to SHA-512's 64-byte output */
SSFHMACDeInit(&ctx);                          /* scrub before storage goes out of scope */
```

---

<a id="ssfhmacdeinit"></a>

### [↑](#functions) [`void SSFHMACDeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfhmac.h, shown for reference -->
```c
void SSFHMACDeInit(SSFHMACContext_t *ctx);
```

Securely zeroes a previously initialised HMAC context, wiping the outer-key pad, the embedded
hash state, the algorithm selector, and the magic marker. Required between two
`SSFHMACBegin()` calls on the same storage (because `SSFHMACEnd()` leaves the magic marker set
and `SSFHMACBegin()` requires it to be zero), and at end-of-life to scrub the key-derived
state before the storage goes out of scope or is reused for an unrelated purpose.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFHMACContext_t *` | Pointer to a context that has previously been initialised by `SSFHMACBegin()` (with or without a subsequent `SSFHMACEnd()`). Must not be `NULL`. |

**Returns:** Nothing.

---

<a id="ssfhmacgethashsize"></a>

### [↑](#functions) [`size_t SSFHMACGetHashSize()`](#functions)

<!-- doccheck: skip the prototype from ssfhmac.h, shown for reference -->
```c
size_t SSFHMACGetHashSize(SSFHMACHash_t hash);
```

Returns the output (MAC) size in bytes for the selected hash: `20` for SHA-1, `32` for
SHA-256, `48` for SHA-384, `64` for SHA-512; `28`, `32`, `48`, `64` for SHA3-224, SHA3-256,
SHA3-384, SHA3-512. Useful for sizing a MAC buffer and for feeding
`macOutSize` when you don't want to hard-code a per-hash constant.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | Hash algorithm; one of the defined variants. |

**Returns:** Output size in bytes for the selected hash (`20`, `28`, `32`, `48` or `64`).

<a id="ex-hashsize"></a>

**Example:**

<!-- doccheck: skip fragment: key, keyLen, msg and msgLen stand for the caller's data -->
```c
/* Size a MAC buffer for the hash actually selected at runtime. SSFHMAC's
   macOutSize must equal hashSize, so size the buffer to SSF_HMAC_MAX_HASH_SIZE
   and pass the per-hash size as macOutSize. */
SSFHMACHash_t hash   = SSF_HMAC_HASH_SHA384;
size_t        macLen = SSFHMACGetHashSize(hash);   /* 48 */
uint8_t       mac[SSF_HMAC_MAX_HASH_SIZE];         /* upper bound across all hashes */

SSFHMAC(hash, key, keyLen, msg, msgLen, mac, macLen);
/* Only the first macLen bytes of mac are written and meaningful. */
```

<a id="test-data"></a>

## [↑](#ssfhmac--hmac-keyed-hash-mac) Test Data

The unit test checks HMAC-SHA-1 and HMAC-SHA-2 with the RFC 2202 and RFC 4231 test cases,
and HMAC-SHA3 (when `SSF_HMAC_CONFIG_ENABLE_SHA3` is `1`; the default `unittest/ssf` build does not
run these, `unittest/tools/config-matrix/features.sh hmacsha3` does) with:

- the 16 NIST HMAC-SHA3 examples (csrc.nist.gov, *Examples with Intermediate Values*,
  HMAC_SHA3-224/256/384/512): keys shorter than, equal to and longer than the block, and a
  truncated tag;
- the Wycheproof `hmac_sha3_*_test.json` vectors (694 tests, valid and modified tags, full and
  half-size tags) in [`wycheproof_hmac_sha3.h`](../../unittest/_crypto/wycheproof_hmac_sha3.h), generated by
  `unittest/tools/gen_wycheproof_hmac.py` from `unittest/tools/wycheproof_data/`;
- [`hmac_sha3_kat.h`](../../unittest/_crypto/hmac_sha3_kat.h), MACs at key and message lengths around each block
  size, generated with Python `hmac` / `hashlib` by `unittest/tools/gen_hmac_sha3.py`.

With OpenSSL linked, every hash is also compared with OpenSSL's HMAC over a sweep of key and
message lengths.

