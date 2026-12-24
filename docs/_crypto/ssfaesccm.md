# ssfaesccm — AES-CCM AEAD

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES-CCM AEAD (RFC 3610, NIST SP 800-38C), as used by IEEE 802.15.4, BLE and WPA2. Without a
protocol mandate, prefer [`ssfaesgcm`](ssfaesgcm.md) or
[`ssfchacha20poly1305`](ssfchacha20poly1305.md).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfaesccm.h -->

<a id="dependencies"></a>

## [↑](#ssfaesccm--aes-ccm-aead) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaes`](ssfaes.md) — AES block cipher
- [`ssfcrypt`](ssfcrypt.md) — constant-time tag comparison

<a id="notes"></a>

## [↑](#ssfaesccm--aes-ccm-aead) Notes

- **Never reuse a `(key, nonce)` pair**; reuse leaks plaintext and allows forgery. A counter
  padded to `nonceLen` works.
- **Key lifetime:** at most 2^61 AES block operations per key (RFC 3610 §2.6), about two per
  16 bytes of message; the module does not count.
- **On a `false` decrypt, discard the message.** `pt[0..ctLen-1]` is zeroed on a tag mismatch.
- **Tag length** is 4–16 bytes, even. A forgery succeeds with probability `2^-(8·tagLen)`; use
  16 unless the protocol says otherwise.
- **`nonceLen` (7–13) sets the length field `L = 15 - nonceLen`**, which caps the message at
  `2^(8·L) - 1` bytes. Encrypt traps on a longer `ptLen`; decrypt returns `false` for a longer
  `ctLen`.

  | `nonceLen` | `L` | Max plaintext |
  |---|---|---|
  | 7  | 8 | 2⁶⁴ − 1 |
  | 11 | 4 | 4 GiB − 1 |
  | 12 | 3 | 16 MiB − 1 |
  | 13 | 2 | 65 535 bytes (IEEE 802.15.4) |

- AAD must be shorter than `0xFF00` bytes (only the 2-byte RFC 3610 length encoding is
  implemented). Encrypt traps on a longer `aadLen`; decrypt returns `false` and writes nothing.
- **Wire input does not trap.** Decrypt returns `false` for a `ctLen` or `aadLen` over its cap.
  `NULL` pointers, `ptSize < ctLen` and wrong key, nonce or tag lengths are caller bugs and
  trap.
- **[`ssfaes`](ssfaes.md) is not constant time**; do not use AES-CCM where an attacker can
  time per-block encryption.
- The tag is separate from the ciphertext. In-place operation (`ct == pt`) is supported.
- **No DBC in per-block helpers:** `_SSFAESCCMXorBlock` and `_SSFAESCCMEncBlock` run once per block
  for callers that have already checked their parameters.

<a id="configuration"></a>

## [↑](#ssfaesccm--aes-ccm-aead) Configuration

None.

<a id="resources"></a>

## [↑](#ssfaesccm--aes-ccm-aead) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.4 KB | — | 530 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfaesccm--aes-ccm-aead) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFAESCCMEncrypt(pt, ptLen, nonce, nonceLen, aad, aadLen, key, keyLen, tagOut, tagSize, ctOut, ctSize)`](#ssfaesccmencrypt) | Encrypt and compute the tag |
| [`bool SSFAESCCMDecrypt(ct, ctLen, nonce, nonceLen, aad, aadLen, key, keyLen, tag, tagLen, ptOut, ptSize)`](#ssfaesccmdecrypt) | Verify the tag and decrypt |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-aesccm-block-size"></a>`SSF_AESCCM_BLOCK_SIZE` | Constant | `16` — AES block size in bytes |

<a id="function-reference"></a>

## [↑](#ssfaesccm--aes-ccm-aead) Function Reference

<a id="ssfaesccmencrypt"></a>

### [↑](#functions) [`void SSFAESCCMEncrypt()`](#functions)

```c
void SSFAESCCMEncrypt(const uint8_t *pt,    size_t ptLen,
                      const uint8_t *nonce, size_t nonceLen,
                      const uint8_t *aad,   size_t aadLen,
                      const uint8_t *key,   size_t keyLen,
                      uint8_t *tagOut,      size_t tagSize,
                      uint8_t *ctOut,       size_t ctSize);
```

Encrypts `pt` to `ctOut` (same length) and writes a `tagSize`-byte tag over `aad` and `pt`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` if `ptLen` is `0`. |
| `ptLen` | in | `size_t` | Plaintext length. Within the [`L` cap](#notes). |
| `nonce` | in | `const uint8_t *` | Nonce. Non-`NULL`. **Unique per key.** |
| `nonceLen` | in | `size_t` | 7 to 13 |
| `aad` | in | `const uint8_t *` | AAD. May be `NULL` if `aadLen` is `0`. |
| `aadLen` | in | `size_t` | AAD length. `< 0xFF00`. |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | `16`, `24` or `32` |
| `tagOut` | out | `uint8_t *` | Tag. Non-`NULL`. |
| `tagSize` | in | `size_t` | Tag length: `4`, `6`, ..., `16`; exactly this many bytes are written |
| `ctOut` | out | `uint8_t *` | Ciphertext. May alias `pt`; may be `NULL` if `ptLen` is `0`. |
| `ctSize` | in | `size_t` | `≥ ptLen` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
/* RFC 3610 Packet Vector #1 (AES-128-CCM, 13-byte nonce, 8-byte tag). */
const uint8_t key[16] = {
    0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,
    0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,0xcf
};
const uint8_t nonce[13] = {
    0x00,0x00,0x00,0x03,0x02,0x01,0x00,0xa0,
    0xa1,0xa2,0xa3,0xa4,0xa5
};
const uint8_t aad[8] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07 };
const uint8_t pt[23] = {
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e
};

uint8_t ct[sizeof(pt)];
uint8_t tag[8];

SSFAESCCMEncrypt(pt,    sizeof(pt),
                 nonce, sizeof(nonce),
                 aad,   sizeof(aad),
                 key,   sizeof(key),
                 tag,   sizeof(tag),
                 ct,    sizeof(ct));
/* tag ==  17 e8 d1 2c fd f9 26 e0 */
```

---

<a id="ssfaesccmdecrypt"></a>

### [↑](#functions) [`bool SSFAESCCMDecrypt()`](#functions)

```c
bool SSFAESCCMDecrypt(const uint8_t *ct,    size_t ctLen,
                      const uint8_t *nonce, size_t nonceLen,
                      const uint8_t *aad,   size_t aadLen,
                      const uint8_t *key,   size_t keyLen,
                      const uint8_t *tag,   size_t tagLen,
                      uint8_t *ptOut,       size_t ptSize);
```

Decrypts `ct` to `ptOut` and checks `tag` in constant time; on a mismatch zeroes
`ptOut[0..ctLen-1]`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ct` | in | `const uint8_t *` | Ciphertext. May be `NULL` if `ctLen` is `0`. |
| `ctLen` | in | `size_t` | Ciphertext length. Over the [`L` cap](#notes) returns `false`. |
| `nonce` | in | `const uint8_t *` | Nonce used to encrypt. Non-`NULL`. |
| `nonceLen` | in | `size_t` | 7 to 13, as used to encrypt |
| `aad` | in | `const uint8_t *` | AAD used to encrypt. May be `NULL` if `aadLen` is `0`. |
| `aadLen` | in | `size_t` | AAD length. `0xFF00` or more returns `false`. |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | `16`, `24` or `32` |
| `tag` | in | `const uint8_t *` | Received tag. Non-`NULL`. |
| `tagLen` | in | `size_t` | Tag length: `4`, `6`, ..., `16` |
| `ptOut` | out | `uint8_t *` | Plaintext; zeroed on a tag mismatch. May alias `ct`; may be `NULL` if `ctLen` is `0`. |
| `ptSize` | in | `size_t` | `≥ ctLen` |

**Returns:** `true` if the tag is valid; `false` on a tag mismatch (`ptOut` zeroed) or a
`ctLen` or `aadLen` over its cap (nothing written).

**Example:**

<!-- doccheck: skip continues the example above -->
```c
uint8_t recovered[sizeof(pt)];

bool ok = SSFAESCCMDecrypt(ct,    sizeof(ct),
                           nonce, sizeof(nonce),
                           aad,   sizeof(aad),
                           key,   sizeof(key),
                           tag,   sizeof(tag),
                           recovered, sizeof(recovered));
if (!ok)
{
    return;                                   /* discard; recovered is zeroed */
}

/* In place */
uint8_t buf[128];
/* ... receive ciphertext into buf[0..recvLen-1], and tag into recvTag ... */
bool ok2 = SSFAESCCMDecrypt(buf, recvLen,
                            nonce, sizeof(nonce),
                            aad,   sizeof(aad),
                            key,   sizeof(key),
                            recvTag, tagLen,
                            buf, sizeof(buf));
/* on failure buf[0..recvLen-1] is zeroed */
```
