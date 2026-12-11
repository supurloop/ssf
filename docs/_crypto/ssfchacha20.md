# ssfchacha20 — ChaCha20 Stream Cipher

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

ChaCha20 stream cipher (RFC 8439, IETF 96-bit nonce). Not authenticated: for AEAD use
[`ssfchacha20poly1305`](ssfchacha20poly1305.md).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfchacha20.h -->

<a id="dependencies"></a>

## [↑](#ssfchacha20--chacha20-stream-cipher) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfchacha20--chacha20-stream-cipher) Notes

- **Never reuse a `(key, nonce)` pair**: the XOR of two ciphertexts reveals the XOR of the
  plaintexts. Use a fresh nonce per message.
- **Not authenticated**: an attacker can flip plaintext bits. Add a MAC or use
  [`ssfchacha20poly1305`](ssfchacha20poly1305.md).
- Constant time: only 32-bit add, XOR and rotate, no table lookups.
- **`counter` must not wrap**: `counter + ⌈ptLen / 64⌉ ≤ 2³²` or the call traps (wrap behaviour is
  not interoperable). Past that, change the nonce.
- **Long messages in pieces:** each call starts at the beginning of block `counter`, and the
  module keeps no state between calls. Split the message into pieces that are a multiple of
  64 bytes (except the last), and advance `counter` by `pieceLen / 64` for the next call.

<a id="configuration"></a>

## [↑](#ssfchacha20--chacha20-stream-cipher) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssfchacha20--chacha20-stream-cipher) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 890 B | — | 290 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfchacha20--chacha20-stream-cipher) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFChaCha20Encrypt(pt, ptLen, key, keyLen, nonce, nonceLen, counter, ctOut, ctSize)`](#ssfchacha20encrypt) | Encrypt (XOR with keystream) |
| [`SSFChaCha20Decrypt(...)`](#ssfchacha20decrypt) | Decrypt; alias of `SSFChaCha20Encrypt` |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-chacha20-key-size"></a>`SSF_CHACHA20_KEY_SIZE` | Constant | `32` — key size in bytes |
| <a id="ssf-chacha20-nonce-size"></a>`SSF_CHACHA20_NONCE_SIZE` | Constant | `12` — nonce size in bytes |
| <a id="ssf-chacha20-block-size"></a>`SSF_CHACHA20_BLOCK_SIZE` | Constant | `64` — keystream block size; `counter` advances once per block |

<a id="function-reference"></a>

## [↑](#ssfchacha20--chacha20-stream-cipher) Function Reference

<a id="ssfchacha20encrypt"></a>

### [↑](#functions) [`void SSFChaCha20Encrypt()`](#functions)

```c
void SSFChaCha20Encrypt(const uint8_t *pt, size_t ptLen,
                        const uint8_t *key, size_t keyLen,
                        const uint8_t *nonce, size_t nonceLen,
                        uint32_t counter,
                        uint8_t *ctOut, size_t ctSize);
```

XORs `ptLen` bytes of `pt` with the keystream for `(key, nonce)` starting at block `counter`,
writing `ctOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` if `ptLen` is `0`. |
| `ptLen` | in | `size_t` | Plaintext length. `< 2²⁹` (512 MiB); `0` is a no-op. |
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | Must equal [`SSF_CHACHA20_KEY_SIZE`](#ssf-chacha20-key-size) |
| `nonce` | in | `const uint8_t *` | Nonce, unique per key. Non-`NULL`. |
| `nonceLen` | in | `size_t` | Must equal [`SSF_CHACHA20_NONCE_SIZE`](#ssf-chacha20-nonce-size) |
| `counter` | in | `uint32_t` | First block number: usually `0`; `1` for the body in ChaCha20-Poly1305 (block 0 makes the Poly1305 key) |
| `ctOut` | out | `uint8_t *` | Ciphertext. May equal `pt` (in place); partial overlap is not allowed. May be `NULL` if `ptLen` is `0`. |
| `ctSize` | in | `size_t` | Size of `ctOut`. `>= ptLen`; bytes past `ptLen` are untouched. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
/* RFC 8439 §2.4.2 test vector */
const uint8_t key[SSF_CHACHA20_KEY_SIZE] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};
const uint8_t nonce[SSF_CHACHA20_NONCE_SIZE] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4a,0x00,0x00,0x00,0x00
};
const uint8_t pt[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only"
    " one tip for the future, sunscreen would be it.";
uint8_t ct[sizeof(pt) - 1];   /* exclude trailing NUL */

SSFChaCha20Encrypt(pt, sizeof(pt) - 1,
                   key, sizeof(key),
                   nonce, sizeof(nonce),
                   1u,                       /* the RFC vector starts at block 1 */
                   ct, sizeof(ct));
/* ct[0..13] ==
   6e 2e 35 9a 25 68 f9 80 41 ba 07 28 dd 0d  ...  */

uint8_t buf[128];
size_t  plaintextLen = 64u;
/* ... fill buf with plaintext ... */
SSFChaCha20Encrypt(buf, plaintextLen,
                   key, sizeof(key),
                   nonce, sizeof(nonce),
                   0u,
                   buf, sizeof(buf));                  /* in place */
```

---

<a id="ssfchacha20decrypt"></a>

### [↑](#functions) [`SSFChaCha20Decrypt`](#functions)

```c
#define SSFChaCha20Decrypt SSFChaCha20Encrypt
```

Alias of [`SSFChaCha20Encrypt()`](#ssfchacha20encrypt): decryption is the same operation.
Parameters and return are identical.

**Example:**

<!-- doccheck: skip continues the example above -->
```c
uint8_t recovered[sizeof(pt) - 1];

SSFChaCha20Decrypt(ct, sizeof(ct),
                   key, sizeof(key),
                   nonce, sizeof(nonce),
                   1u,
                   recovered, sizeof(recovered));
/* memcmp(recovered, pt, sizeof(pt) - 1) == 0 */
```
