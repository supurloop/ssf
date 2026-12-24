# ssfchacha20poly1305 — ChaCha20-Poly1305 AEAD

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

ChaCha20-Poly1305 AEAD (RFC 8439 §2.8): authenticated encryption with associated data, built on
[`ssfchacha20`](ssfchacha20.md) and [`ssfpoly1305`](ssfpoly1305.md).

[Dependencies](#dependencies) | [Notes](#notes) | [Choosing the nonce](#nonce) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfchacha20poly1305.h -->

<a id="dependencies"></a>

## [↑](#ssfchacha20poly1305--chacha20-poly1305-aead) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfchacha20`](ssfchacha20.md) — stream cipher
- [`ssfpoly1305`](ssfpoly1305.md) — one-time MAC

<a id="notes"></a>

## [↑](#ssfchacha20poly1305--chacha20-poly1305-aead) Notes

- **Never reuse a `(key, nonce)` pair**; reuse leaks plaintext and lets an attacker forge tags.
  The nonce must not be random (RFC 8439 §2.6), as 96 bits are too few to rule out a repeat. Use
  a [counter](#nonce).
- **On a `false` decrypt, discard the message**; `pt[0..ctLen-1]` is zeroed on a tag mismatch,
  as in every SSF AEAD.
- **Wire input does not trap.** Decrypt returns `false` for a `ctLen` of 512 MiB or more and
  writes nothing. `NULL` pointers, `ptSize < ctLen` and wrong key, nonce or tag lengths are
  caller bugs and trap.
- Only the IETF 96-bit nonce (`iv`) is supported.
- The 16-byte tag is separate from the ciphertext; append it at the protocol layer if needed.
  Do not truncate it: RFC 8439 §4 forbids that, and only full tags are verified.
- AAD (`auth`) is authenticated, not encrypted; both sides must pass the same bytes.
- In-place operation (`ct == pt`) is supported.

<a id="nonce"></a>

## [↑](#ssfchacha20poly1305--chacha20-poly1305-aead) Choosing the nonce

A 4-byte sender ID, then a 64-bit message number:

```c
void CCPMessageNonce(const uint8_t senderId[4], uint64_t msgNum,
                     uint8_t nonceOut[SSF_CCP_NONCE_SIZE])
{
    uint32_t i;

    memcpy(nonceOut, senderId, 4u);
    for (i = 0; i < 8u; i++) nonceOut[4u + i] = (uint8_t)(msgNum >> (56u - (8u * i)));
}
```

- The sender ID differs for each sender that shares the key; with one sender it may be 0.
- The message number never repeats under the key, also after a reset: keep it in non-volatile
  storage, or use a new key.

<a id="configuration"></a>

## [↑](#ssfchacha20poly1305--chacha20-poly1305-aead) Configuration

None.

<a id="resources"></a>

## [↑](#ssfchacha20poly1305--chacha20-poly1305-aead) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 710 B | — | 430 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfchacha20poly1305--chacha20-poly1305-aead) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFChaCha20Poly1305Encrypt(pt, ptLen, iv, ivLen, auth, authLen, key, keyLen, tagOut, tagSize, ctOut, ctSize)`](#ssfchacha20poly1305encrypt) | Encrypt and compute the tag |
| [`bool SSFChaCha20Poly1305Decrypt(ct, ctLen, iv, ivLen, auth, authLen, key, keyLen, tag, tagLen, ptOut, ptSize)`](#ssfchacha20poly1305decrypt) | Verify the tag and decrypt |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-ccp-key-size"></a>`SSF_CCP_KEY_SIZE` | Constant | `32` — key size in bytes |
| <a id="ssf-ccp-nonce-size"></a>`SSF_CCP_NONCE_SIZE` | Constant | `12` — nonce size in bytes |
| <a id="ssf-ccp-tag-size"></a>`SSF_CCP_TAG_SIZE` | Constant | `16` — tag size in bytes |

<a id="function-reference"></a>

## [↑](#ssfchacha20poly1305--chacha20-poly1305-aead) Function Reference

<a id="ssfchacha20poly1305encrypt"></a>

### [↑](#functions) [`void SSFChaCha20Poly1305Encrypt()`](#functions)

```c
void SSFChaCha20Poly1305Encrypt(const uint8_t *pt,  size_t ptLen,
                                const uint8_t *iv,  size_t ivLen,
                                const uint8_t *auth, size_t authLen,
                                const uint8_t *key, size_t keyLen,
                                uint8_t *tagOut, size_t tagSize,
                                uint8_t *ctOut,  size_t ctSize);
```

Encrypts `pt` to `ctOut` (same length) and writes a tag over `auth` and the ciphertext.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` if `ptLen` is `0`. |
| `ptLen` | in | `size_t` | Plaintext length. `< 512 MiB`. |
| `iv` | in | `const uint8_t *` | Nonce, [unique per key](#nonce). Non-`NULL`. |
| `ivLen` | in | `size_t` | [`SSF_CCP_NONCE_SIZE`](#ssf-ccp-nonce-size) |
| `auth` | in | `const uint8_t *` | AAD. May be `NULL` if `authLen` is `0`. |
| `authLen` | in | `size_t` | AAD length |
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | [`SSF_CCP_KEY_SIZE`](#ssf-ccp-key-size) |
| `tagOut` | out | `uint8_t *` | Tag. Non-`NULL`. |
| `tagSize` | in | `size_t` | `≥` [`SSF_CCP_TAG_SIZE`](#ssf-ccp-tag-size); 16 bytes are written |
| `ctOut` | out | `uint8_t *` | Ciphertext. May alias `pt`; may be `NULL` if `ptLen` is `0`. |
| `ctSize` | in | `size_t` | `≥ ptLen` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
/* RFC 8439 §2.8.2 test vector. */
const uint8_t key[SSF_CCP_KEY_SIZE] = {
    0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
    0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
    0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,
    0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
};
const uint8_t iv[SSF_CCP_NONCE_SIZE] = {
    0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
};
const uint8_t aad[] = { 0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,
                        0xc4,0xc5,0xc6,0xc7 };
const uint8_t pt[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only"
    " one tip for the future, sunscreen would be it.";

uint8_t ct[sizeof(pt) - 1];
uint8_t tag[SSF_CCP_TAG_SIZE];

SSFChaCha20Poly1305Encrypt(pt, sizeof(pt) - 1,
                           iv, sizeof(iv),
                           aad, sizeof(aad),
                           key, sizeof(key),
                           tag, sizeof(tag),
                           ct, sizeof(ct));
/* tag == 1a e1 0b 59 4f 09 e2 6a 7e 90 2e cb d0 60 06 91 */
```

---

<a id="ssfchacha20poly1305decrypt"></a>

### [↑](#functions) [`bool SSFChaCha20Poly1305Decrypt()`](#functions)

```c
bool SSFChaCha20Poly1305Decrypt(const uint8_t *ct,  size_t ctLen,
                                const uint8_t *iv,  size_t ivLen,
                                const uint8_t *auth, size_t authLen,
                                const uint8_t *key, size_t keyLen,
                                const uint8_t *tag, size_t tagLen,
                                uint8_t *ptOut, size_t ptSize);
```

Checks `tag` in constant time and, only if it matches, decrypts `ct` to `ptOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ct` | in | `const uint8_t *` | Ciphertext. May be `NULL` if `ctLen` is `0`. |
| `ctLen` | in | `size_t` | Ciphertext length. 512 MiB or more returns `false`. |
| `iv` | in | `const uint8_t *` | Nonce used to encrypt. Non-`NULL`. |
| `ivLen` | in | `size_t` | [`SSF_CCP_NONCE_SIZE`](#ssf-ccp-nonce-size) |
| `auth` | in | `const uint8_t *` | AAD used to encrypt. May be `NULL` if `authLen` is `0`. |
| `authLen` | in | `size_t` | AAD length |
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | [`SSF_CCP_KEY_SIZE`](#ssf-ccp-key-size) |
| `tag` | in | `const uint8_t *` | Received tag. Non-`NULL`. |
| `tagLen` | in | `size_t` | [`SSF_CCP_TAG_SIZE`](#ssf-ccp-tag-size) |
| `ptOut` | out | `uint8_t *` | Plaintext; zeroed on a tag mismatch. May alias `ct`; may be `NULL` if `ctLen` is `0`. |
| `ptSize` | in | `size_t` | `≥ ctLen` |

**Returns:** `true` if the tag is valid and `ptOut` is written; `false` on a tag mismatch or a
`ctLen` over the cap.

**Example:**

<!-- doccheck: skip continues the example above -->
```c
uint8_t recovered[sizeof(pt) - 1];

bool ok = SSFChaCha20Poly1305Decrypt(ct,  sizeof(ct),
                                     iv,  sizeof(iv),
                                     aad, sizeof(aad),
                                     key, sizeof(key),
                                     tag, sizeof(tag),
                                     recovered, sizeof(recovered));
if (!ok)
{
    return;                                   /* discard the message */
}

/* In place */
uint8_t buf[512];
/* ... fill buf[0..recvLen-1] with received ciphertext ... */
bool ok2 = SSFChaCha20Poly1305Decrypt(buf, recvLen,
                                      iv, sizeof(iv),
                                      aad, sizeof(aad),
                                      key, sizeof(key),
                                      recvTag, SSF_CCP_TAG_SIZE,
                                      buf, sizeof(buf));
/* on a tag mismatch buf[0..recvLen-1] is zeroed: the ciphertext is gone too */
```
