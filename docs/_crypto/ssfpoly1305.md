# ssfpoly1305 — Poly1305 One-Time MAC

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Poly1305 one-time MAC (RFC 8439 §2.5): a 16-byte tag from a 32-byte one-time key, one-shot or
incremental. Most callers want the [`ssfchacha20poly1305`](ssfchacha20poly1305.md) AEAD, which
derives a fresh key per message.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfpoly1305.h -->

<a id="dependencies"></a>

## [↑](#ssfpoly1305--poly1305-one-time-mac) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfpoly1305--poly1305-one-time-mac) Notes

- **Never use a key for two messages.** Two tags under one key reveal `r` and allow forgery. For
  a reusable key use [`ssfhmac`](ssfhmac.md).
- **Verify with [`SSFPoly1305Verify()`](#ssfpoly1305verify), not `Mac` + `memcmp()`**, to avoid a
  timing leak. For a truncated tag, compare with [`SSFCryptCTMemEq()`](ssfcrypt.md).
- The key is the raw 32 bytes `r || s`; the module clamps `r`.
- **Context lifecycle:** zero it before the first `Begin` (`SSFPoly1305Context_t ctx = {0};`).
  `End` wipes it, so it can be reused with `Begin` directly. To abandon a MAC without a tag,
  call [`SSFPoly1305DeInit()`](#ssfpoly1305deinit), which wipes the key from the context.
- Timing does not depend on the key or message, provided the 32 × 32 → 64-bit multiply is
  constant time. Cortex-M0 / M0+ / M23 get a branch-free helper by default; for other cores
  whose multiply is a library call or finishes early (Cortex-M3), see
  [`SSF_CRYPT_CONFIG_CT_MUL32`](ssfcrypt.md#ssf-crypt-config-ct-mul32).
- **No DBC in per-block helpers:** `_SSFPoly1305MulR` and `_SSFPoly1305ProcessFullBlock` run once
  per block for callers that have already checked their parameters.

<a id="configuration"></a>

## [↑](#ssfpoly1305--poly1305-one-time-mac) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssfpoly1305--poly1305-one-time-mac) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.5 KB | — | 280 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfpoly1305--poly1305-one-time-mac) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFPoly1305Mac(msg, msgLen, key, keyLen, tagOut, tagSize)`](#ssfpoly1305mac) | One-shot tag |
| [`bool SSFPoly1305Verify(msg, msgLen, key, keyLen, expectedTag)`](#ssfpoly1305verify) | One-shot verify, constant time |
| [`void SSFPoly1305Begin(ctx, key, keyLen)`](#ssfpoly1305begin) | Incremental: start |
| [`void SSFPoly1305Update(ctx, msg, msgLen)`](#ssfpoly1305update) | Incremental: add data |
| [`void SSFPoly1305End(ctx, tagOut, tagSize)`](#ssfpoly1305end) | Incremental: write tag and wipe context |
| [`void SSFPoly1305DeInit(ctx)`](#ssfpoly1305deinit) | Incremental: wipe context without a tag |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-poly1305-key-size"></a>`SSF_POLY1305_KEY_SIZE` | Constant | `32` — key size, `r` (bytes 0–15) then `s` (16–31) |
| <a id="ssf-poly1305-tag-size"></a>`SSF_POLY1305_TAG_SIZE` | Constant | `16` — tag size |
| <a id="ssfpoly1305context-t"></a>`SSFPoly1305Context_t` | Struct | Incremental context, about 100 bytes; opaque |

<a id="function-reference"></a>

## [↑](#ssfpoly1305--poly1305-one-time-mac) Function Reference

<a id="ssfpoly1305mac"></a>

### [↑](#functions) [`void SSFPoly1305Mac()`](#functions)

```c
void SSFPoly1305Mac(const uint8_t *msg, size_t msgLen,
                    const uint8_t *key, size_t keyLen,
                    uint8_t *tagOut, size_t tagSize);
```

Computes the tag of `msg`. Same result as `Begin` + `Update` + `End`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Message. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Message length |
| `key` | in | `const uint8_t *` | One-time key. Non-`NULL`. |
| `keyLen` | in | `size_t` | Must equal [`SSF_POLY1305_KEY_SIZE`](#ssf-poly1305-key-size) |
| `tagOut` | out | `uint8_t *` | Tag. Non-`NULL`. |
| `tagSize` | in | `size_t` | Size of `tagOut`. `≥` [`SSF_POLY1305_TAG_SIZE`](#ssf-poly1305-tag-size); 16 bytes are written. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
/* RFC 8439 §2.5.2 test vector */
const uint8_t key[SSF_POLY1305_KEY_SIZE] = {
    0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,
    0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
    0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,
    0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
};
const uint8_t msg[] = "Cryptographic Forum Research Group";
uint8_t tag[SSF_POLY1305_TAG_SIZE];

SSFPoly1305Mac(msg, sizeof(msg) - 1,     /* exclude trailing NUL */
               key, sizeof(key),
               tag, sizeof(tag));
/* tag == a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9 */
```

---

<a id="ssfpoly1305verify"></a>

### [↑](#functions) [`bool SSFPoly1305Verify()`](#functions)

```c
bool SSFPoly1305Verify(const uint8_t *msg, size_t msgLen,
                       const uint8_t *key, size_t keyLen,
                       const uint8_t *expectedTag);
```

Computes the tag of `msg` and compares it with `expectedTag` in constant time.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Message. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Message length |
| `key` | in | `const uint8_t *` | One-time key. Non-`NULL`. |
| `keyLen` | in | `size_t` | Must equal [`SSF_POLY1305_KEY_SIZE`](#ssf-poly1305-key-size) |
| `expectedTag` | in | `const uint8_t *` | Full 16-byte tag. Non-`NULL`. |

**Returns:** `true` if all 16 bytes match, else `false`.

<a id="ex-verify"></a>

**Example:**

<!-- doccheck: body -->
```c
const uint8_t key[SSF_POLY1305_KEY_SIZE] = {
    0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,
    0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
    0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,
    0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
};
const uint8_t msg[] = "Cryptographic Forum Research Group";
const uint8_t receivedTag[SSF_POLY1305_TAG_SIZE] = {
    0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,
    0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9
};

if (SSFPoly1305Verify(msg, sizeof(msg) - 1, key, sizeof(key), receivedTag))
{
    /* Authentic — process the message. */
}
else
{
    /* Reject. */
}
```

---

<a id="ssfpoly1305begin"></a>

### [↑](#functions) [`void SSFPoly1305Begin()`](#functions)

```c
void SSFPoly1305Begin(SSFPoly1305Context_t *ctx,
                      const uint8_t *key, size_t keyLen);
```

Starts a MAC under `key`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFPoly1305Context_t *` | Zeroed context (or one wiped by `End`). Non-`NULL`. |
| `key` | in | `const uint8_t *` | One-time key. Non-`NULL`. |
| `keyLen` | in | `size_t` | Must equal [`SSF_POLY1305_KEY_SIZE`](#ssf-poly1305-key-size) |

**Returns:** nothing.

---

<a id="ssfpoly1305update"></a>

### [↑](#functions) [`void SSFPoly1305Update()`](#functions)

```c
void SSFPoly1305Update(SSFPoly1305Context_t *ctx,
                       const uint8_t *msg, size_t msgLen);
```

Adds message bytes; any chunking gives the same tag.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFPoly1305Context_t *` | Context after `Begin`. Non-`NULL`. |
| `msg` | in | `const uint8_t *` | Next chunk. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Chunk length |

**Returns:** nothing.

---

<a id="ssfpoly1305end"></a>

### [↑](#functions) [`void SSFPoly1305End()`](#functions)

```c
void SSFPoly1305End(SSFPoly1305Context_t *ctx,
                    uint8_t *tagOut, size_t tagSize);
```

Writes the tag and securely zeroes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFPoly1305Context_t *` | Context after `Begin`. Non-`NULL`. |
| `tagOut` | out | `uint8_t *` | Tag. Non-`NULL`. |
| `tagSize` | in | `size_t` | Size of `tagOut`. `≥` [`SSF_POLY1305_TAG_SIZE`](#ssf-poly1305-tag-size); 16 bytes are written. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t key[SSF_POLY1305_KEY_SIZE];   /* the RFC 8439 §2.5.2 key above */
SSFPoly1305Context_t ctx = {0};                    /* must be zero before the first Begin */
uint8_t tag[SSF_POLY1305_TAG_SIZE];

SSFPoly1305Begin(&ctx, key, sizeof(key));
SSFPoly1305Update(&ctx, (const uint8_t *)"Cryptographic ", 14u);
SSFPoly1305Update(&ctx, (const uint8_t *)"Forum Research Group", 20u);
SSFPoly1305End(&ctx, tag, sizeof(tag));
/* tag == a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9, as in the one-shot example */
```

---

<a id="ssfpoly1305deinit"></a>

### [↑](#functions) [`void SSFPoly1305DeInit()`](#functions)

```c
void SSFPoly1305DeInit(SSFPoly1305Context_t *ctx);
```

Securely zeroes the context without writing a tag, for a MAC that is abandoned part way. Any
state is accepted: begun, wiped by `End`, or never used.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFPoly1305Context_t *` | Context. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t key[SSF_POLY1305_KEY_SIZE];
SSFPoly1305Context_t ctx = {0};

SSFPoly1305Begin(&ctx, key, sizeof(key));
SSFPoly1305Update(&ctx, (const uint8_t *)"partial", 7u);
SSFPoly1305DeInit(&ctx);                           /* abandoned: key and state wiped */
```
