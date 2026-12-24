# ssfaessiv — AES-SIV Deterministic Authenticated Encryption

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES-SIV ([RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)): nonce-misuse-resistant authenticated
encryption. A 16-byte synthetic IV `V`, computed from the associated data and plaintext, is both
the CTR IV and the tag; without a nonce the output is deterministic, which suits key wrapping and
stored records.

[Dependencies](#dependencies) | [Notes](#notes) | [Streaming usage](#streaming-usage) | [Threat model](#threat-model) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaescmac`](ssfaescmac.md) — S2V
- [`ssfaesctr`](ssfaesctr.md) — CTR keystream
- [`ssfaes`](ssfaes.md), through the two modules above
- [`ssfcrypt`](ssfcrypt.md) — constant-time compare, secure zeroing

<a id="notes"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Notes

- **Not timing-safe.** [`ssfaes`](ssfaes.md) uses S-box lookups; do not use where an attacker can
  time execution or share a cache.
- **Key:** 32, 48 or 64 bytes (AES-SIV-256/384/512), `K1 || K2`: K1 for S2V, K2 for CTR. Generate
  it randomly or derive it (e.g. [`ssfhkdf`](ssfhkdf.md)); never reuse either half elsewhere.
- **Store or send `V` with the ciphertext.** The ciphertext is as long as the plaintext; this API
  keeps `V` and `C` in separate buffers rather than RFC 5297's `V || C`.
- **Associated data** is an ordered array of up to `SSF_AESSIV_MAX_AD` components, each
  authenticated separately: `{"ab", "c"}` ≠ `{"a", "bc"}`, and one empty component ≠ none.
- **For a nonce,** pass it as the last AD component (RFC 5297 A.2), at least 16 bytes if random
  (§3); see the
  [threat model](#threat-model).
- **In place:** `ct == pt` is allowed. Partial overlap, or `v` or AD overlapping `pt`/`ct`, is not
  detected and gives wrong results.
- On a failed decryption the plaintext buffer is zeroed, as in every SSF AEAD, so
  unauthenticated plaintext is never released. Internal secrets are wiped; `V` is not secret.
- Decrypt has no length cap, so no wire-supplied length traps. `NULL` pointers,
  `ptSize < ctLen`, a wrong key length and more than `SSF_AESSIV_MAX_AD` components are caller
  bugs and trap.

<a id="streaming-usage"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Streaming usage

`V` needs the whole plaintext first. When the plaintext is in RAM but the ciphertext must go out
in small pieces (e.g. to flash), compute `V` with `SSFAESSIVTag()`, then run the CTR stream:

<!-- doccheck: include ssfaessiv.h -->
```c
/* Encrypt a RAM-resident record to storage in 64-byte chunks. Returns false on a write error. */
bool WriteSealed(const uint8_t key[64], const SSFAESSIVAD_t *ad, size_t adCount,
                 const uint8_t *pt, size_t ptLen,
                 bool (*write)(const uint8_t *data, size_t dataLen))
{
    SSFAESSIVCTRContext_t ctx = {0};
    uint8_t v[SSF_AESSIV_V_SIZE];
    uint8_t chunk[64];
    size_t off;
    bool ok;

    SSFAESSIVTag(key, 64u, ad, adCount, pt, ptLen, v);
    ok = write(v, sizeof(v));
    SSFAESSIVCTRBegin(&ctx, key, 64u, v);
    for (off = 0; ok && (off < ptLen); off += sizeof(chunk))
    {
        size_t n = ptLen - off;

        if (n > sizeof(chunk)) n = sizeof(chunk);
        SSFAESSIVCTRCrypt(&ctx, &pt[off], chunk, n);
        ok = write(chunk, n);
    }
    SSFAESSIVCTRDeInit(&ctx);
    return ok;
}
```

The output is exactly `V` followed by what `SSFAESSIVEncrypt()` would produce, for any chunk
size. Read it back with `SSFAESSIVDecrypt()`. Equal `V`s mean equal key, AD and plaintext, so
comparing a fresh `Tag()` with the stored `V` detects unchanged content.

**The CTR stream authenticates nothing.** Run over ciphertext it yields unauthenticated plaintext;
do not act on it until `SSFAESSIVTag()` over all of it equals the received `V` (compare with
[`SSFCryptCTMemEq()`](ssfcrypt.md)). Use `SSFAESSIVDecrypt()` whenever the record fits in RAM.

<a id="threat-model"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Threat model

- **Gives:** confidentiality and integrity of the plaintext, and integrity of every AD component,
  their number and order.
- **Determinism reveals equality:** the same plaintext and AD encrypt identically. Add a nonce or
  counter as the last AD component when that matters.
- **Misuse:** a reused nonce only leaks equality (unlike AES-GCM, where it exposes the
  authentication key).
- **Limit:** at most 2^48 invocations per key (RFC 5297 §7); the module does not count them.
- **Timing:** this module branches only on lengths, component count and the accept/reject result,
  and compares `V` in constant time; the AES underneath is [not timing-safe](#notes).

<a id="configuration"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.4 KB | — | 580 B | — |

- No levers. Peak stack is in `SSFAESSIVDecrypt()`.
- `SSFAESSIVCTRContext_t` is caller-owned: 292 bytes on Cortex-M4.

<a id="api-summary"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFAESSIVEncrypt(key, keyLen, ad, adCount, pt, ptLen, vOut, ctOut, ctSize)`](#ssfaessivencrypt) | One-shot encrypt |
| [`bool SSFAESSIVDecrypt(key, keyLen, ad, adCount, ct, ctLen, v, ptOut, ptSize)`](#ssfaessivdecrypt) | One-shot decrypt and verify |
| [`void SSFAESSIVTag(key, keyLen, ad, adCount, pt, ptLen, vOut)`](#ssfaessivtag) | Compute `V` only |
| [`void SSFAESSIVCTRBegin(ctx, key, keyLen, v)`](#ssfaessivctrbegin) | Start a CTR stream from `V` |
| [`void SSFAESSIVCTRCrypt(ctx, src, dstOut, srcLen)`](#ssfaessivctrcrypt) | Encrypt the next chunk |
| [`void SSFAESSIVCTRDeInit(ctx)`](#ssfaessivctrdeinit) | Wipe the CTR context |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_AESSIV_V_SIZE` | Constant | `16` — size of `V` |
| `SSF_AESSIV_MAX_AD` | Constant | `126` — most AD components (RFC 5297 §7) |
| `SSFAESSIVAD_t` | Struct | One AD component: `data`, `dataLen`. `data` may be `NULL` only if `dataLen` is 0. |
| `SSFAESSIVCTRContext_t` | Struct | CTR stream context; opaque |

<a id="function-reference"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Function Reference

<a id="ssfaessivencrypt"></a>

### [↑](#functions) [`void SSFAESSIVEncrypt()`](#functions)

```c
void SSFAESSIVEncrypt(const uint8_t *key, size_t keyLen,
                      const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *pt, size_t ptLen,
                      uint8_t *vOut, uint8_t *ctOut, size_t ctSize);
```

SIV-Encrypt (RFC 5297 §2.6): computes `V`, then encrypts `pt` with CTR from `V`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | Key `K1 \|\| K2`. Non-`NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64 |
| `ad` | in | `const SSFAESSIVAD_t *` | AD components. May be `NULL` if `adCount` is 0. |
| `adCount` | in | `size_t` | 0 to `SSF_AESSIV_MAX_AD` |
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` if `ptLen` is 0. |
| `ptLen` | in | `size_t` | Plaintext length |
| `vOut` | out | `uint8_t *` | `V`, `SSF_AESSIV_V_SIZE` bytes. Non-`NULL`. |
| `ctOut` | out | `uint8_t *` | Ciphertext, `ptLen` bytes. May equal `pt`. May be `NULL` if `ptLen` is 0. |
| `ctSize` | in | `size_t` | Size of `ctOut`. `≥ ptLen`. |

**Returns:** nothing.

<a id="ssfaessivdecrypt"></a>

### [↑](#functions) [`bool SSFAESSIVDecrypt()`](#functions)

```c
bool SSFAESSIVDecrypt(const uint8_t *key, size_t keyLen,
                      const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *ct, size_t ctLen,
                      const uint8_t *v, uint8_t *ptOut, size_t ptSize);
```

SIV-Decrypt (RFC 5297 §2.7): decrypts, recomputes `V` and compares it with `v` in constant time.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64 |
| `ad` | in | `const SSFAESSIVAD_t *` | Same components, same order, as at encryption. May be `NULL` if `adCount` is 0. |
| `adCount` | in | `size_t` | 0 to `SSF_AESSIV_MAX_AD` |
| `ct` | in | `const uint8_t *` | Ciphertext. May be `NULL` if `ctLen` is 0. |
| `ctLen` | in | `size_t` | Ciphertext length |
| `v` | in | `const uint8_t *` | Received `V`, `SSF_AESSIV_V_SIZE` bytes. Non-`NULL`. |
| `ptOut` | out | `uint8_t *` | Plaintext, `ctLen` bytes; zeroed on failure. May equal `ct`. May be `NULL` if `ctLen` is 0. |
| `ptSize` | in | `size_t` | Size of `ptOut`. `≥ ctLen`. |

**Returns:** `true` if authentic; `false` otherwise, with `ptOut[0 .. ctLen)` zeroed.

**One-shot example:**

<!-- doccheck: include ssfaessiv.h -->
```c
/* Seal a record in place, binding it to its name, then open it again in place. */
bool SealOpen(const uint8_t key[64], const char *name, uint8_t *rec, size_t recLen)
{
    SSFAESSIVAD_t ad[1];
    uint8_t v[SSF_AESSIV_V_SIZE];

    ad[0].data = (const uint8_t *)name;
    ad[0].dataLen = strlen(name);

    SSFAESSIVEncrypt(key, 64u, ad, 1u, rec, recLen, v, rec, recLen);
    /* ... store v and rec, read them back ... */
    return SSFAESSIVDecrypt(key, 64u, ad, 1u, rec, recLen, v, rec, recLen);
}
```

<a id="ssfaessivtag"></a>

### [↑](#functions) [`void SSFAESSIVTag()`](#functions)

```c
void SSFAESSIVTag(const uint8_t *key, size_t keyLen,
                  const SSFAESSIVAD_t *ad, size_t adCount,
                  const uint8_t *pt, size_t ptLen, uint8_t *vOut);
```

Computes `V` without encrypting; equals the `vOut` that `SSFAESSIVEncrypt()` outputs.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64 |
| `ad` | in | `const SSFAESSIVAD_t *` | AD components. May be `NULL` if `adCount` is 0. |
| `adCount` | in | `size_t` | 0 to `SSF_AESSIV_MAX_AD` |
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` if `ptLen` is 0. |
| `ptLen` | in | `size_t` | Plaintext length |
| `vOut` | out | `uint8_t *` | `V`, `SSF_AESSIV_V_SIZE` bytes. Non-`NULL`. |

**Returns:** nothing.

**Tag example:**

<!-- doccheck: include ssfaessiv.h ssfcrypt.h -->
```c
/* True when pt is exactly the content already stored under storedV. */
bool IsUnchanged(const uint8_t key[64], const SSFAESSIVAD_t *ad, size_t adCount,
                 const uint8_t *pt, size_t ptLen, const uint8_t storedV[SSF_AESSIV_V_SIZE])
{
    uint8_t v[SSF_AESSIV_V_SIZE];

    SSFAESSIVTag(key, 64u, ad, adCount, pt, ptLen, v);
    return SSFCryptCTMemEq(v, storedV, sizeof(v));
}
```

<a id="ssfaessivctrbegin"></a>

### [↑](#functions) [`void SSFAESSIVCTRBegin()`](#functions)

```c
void SSFAESSIVCTRBegin(SSFAESSIVCTRContext_t *ctx, const uint8_t *key, size_t keyLen,
                       const uint8_t *v);
```

Starts a CTR stream under K2 from `v`; see [Streaming usage](#streaming-usage).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFAESSIVCTRContext_t *` | Zeroed context (or one after `CTRDeInit`). Non-`NULL`. |
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64 |
| `v` | in | `const uint8_t *` | `V`, `SSF_AESSIV_V_SIZE` bytes. Non-`NULL`. |

**Returns:** nothing.

<a id="ssfaessivctrcrypt"></a>

### [↑](#functions) [`void SSFAESSIVCTRCrypt()`](#functions)

```c
void SSFAESSIVCTRCrypt(SSFAESSIVCTRContext_t *ctx, const uint8_t *src, uint8_t *dstOut,
                       size_t srcLen);
```

Encrypts the next `srcLen` bytes; chunks may be any size. Authenticates nothing.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESSIVCTRContext_t *` | Context after `CTRBegin`. Non-`NULL`. |
| `src` | in | `const uint8_t *` | Input. May be `NULL` if `srcLen` is 0. |
| `dstOut` | out | `uint8_t *` | Output. May equal `src`. May be `NULL` if `srcLen` is 0. |
| `srcLen` | in | `size_t` | Byte count |

**Returns:** nothing.

<a id="ssfaessivctrdeinit"></a>

### [↑](#functions) [`void SSFAESSIVCTRDeInit()`](#functions)

```c
void SSFAESSIVCTRDeInit(SSFAESSIVCTRContext_t *ctx);
```

Securely zeroes a CTR context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESSIVCTRContext_t *` | Context after `CTRBegin`. Non-`NULL`. |

**Returns:** nothing.
