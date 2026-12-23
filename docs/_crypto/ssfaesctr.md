# ssfaesctr — AES-CTR Stream Cipher

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES counter mode (CTR), NIST SP 800-38A §6.5. **Confidentiality only, no authentication:**
integrity must come from elsewhere, or use [`ssfaesgcm`](ssfaesgcm.md) /
[`ssfaesccm`](ssfaesccm.md).

[Dependencies](#dependencies) | [Notes](#notes) | [Counter convention](#counter-convention) | [Choosing the IV](#choosing-the-iv) | [Streaming usage](#streaming-usage) | [Threat model](#threat-model) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfaesctr.h -->

<a id="dependencies"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaes`](ssfaes.md) — block cipher
- [`ssfcrypt`](ssfcrypt.md) — secure zeroing

<a id="notes"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Notes

- **Counter ranges under one key must never overlap** (SP 800-38A §6.5). A message uses the
  counter blocks `IV` to `IV + ⌈srcLen / 16⌉ - 1`; where two messages share a block, their
  ciphertexts XOR to `pt1 ⊕ pt2`. A different IV is not enough: IVs 1 and 2 share all but one
  block. Build IVs as in [Choosing the IV](#choosing-the-iv).
- **Check integrity before trusting plaintext** ([threat model](#threat-model)): a flipped
  ciphertext bit flips the same plaintext bit, undetected.
- The IV is the whole 16-byte counter, incremented as a 128-bit big-endian integer
  ([convention](#counter-convention)). Wrap at `2^128` blocks is not detected.
- Encrypt and decrypt are the same call. No padding: any `srcLen`, and chunked `Crypt` calls give
  the same stream as one call.
- `src` and `dstOut` may be the same buffer.
- **Zero the context before the first `Begin`** (`SSFAESCTRContext_t ctx = {0};`) and call
  `DeInit` before the next `Begin`; `Begin` on a live context traps.
- WolfSSL `wc_AesSetKeyDirect()` + `wc_AesCtrEncrypt()` map to `Begin` + `Crypt`,
  byte-compatible.

<a id="counter-convention"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Counter convention

The full 16-byte IV is a big-endian counter; the carry runs through byte 0 (SP 800-38A §B.1).

| Source | Convention | Compatible |
|---|---|---|
| NIST SP 800-38A §B.1, WolfSSL `wc_AesCtrEncrypt`, OpenSSL `EVP_aes_*_ctr` | full 128-bit BE | Yes |
| RFC 3686 | nonce + IV + 32-bit counter | Only below 2^32 blocks (64 GiB) |
| AES-GCM `J0` | 96-bit nonce + 32-bit counter | Only below 2^32 blocks (64 GiB) |
| CCM (SP 800-38C) | flags + nonce + counter | No |

A 32-bit-counter scheme wraps its last 4 bytes; this module carries into byte 11.

<a id="choosing-the-iv"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Choosing the IV

Give each message its own number and leave the low 32 bits to count its blocks (RFC 3686 §4):

| Bytes | Field | Rule |
|---|---|---|
| 0–3 | Nonce | Fixed for the key; different for each sender that shares the key |
| 4–11 | Message number | Never repeated under the key, also after a reset: keep it in non-volatile storage, or use a new key |
| 12–15 | Block counter | Starts at 1 |

```c
void CTRMessageIV(const uint8_t nonce[4], uint64_t msgNum, uint8_t ivOut[SSF_AESCTR_BLOCK_SIZE])
{
    uint32_t i;

    memcpy(ivOut, nonce, 4u);
    for (i = 0; i < 8u; i++) ivOut[4u + i] = (uint8_t)(msgNum >> (56u - (8u * i)));
    memset(&ivOut[12], 0, 3u);
    ivOut[15] = 1u;
}
```

A message may then be at most 2^32 - 1 blocks (16 bytes short of 64 GiB); a longer one runs into
the next message's range, which is not detected. With one message per key, any IV will do.

<a id="streaming-usage"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Streaming usage

**Do not call [`SSFAESCTR()`](#ssfaesctr) per chunk with the same IV:** it does not advance the
caller's IV, so every chunk reuses the keystream. Use the incremental API, which keeps the
counter and any partial keystream block between calls; chunks may be any size.

<!-- doccheck: skip uses application-supplied I/O functions -->
```c
SSFAESCTRContext_t ctx = {0};

SSFAESCTRBegin(&ctx, key, keyLen, iv);
while (haveMoreInput()) {
    size_t got = readChunk(buf, sizeof(buf));
    SSFAESCTRCrypt(&ctx, buf, buf, got);    /* in-place */
    consume(buf, got);
}
SSFAESCTRDeInit(&ctx);
```

If you must use the one-shot per chunk, advance the IV by `chunk / 16` blocks yourself and keep
every chunk but the last a multiple of 16.

<a id="threat-model"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Threat model

| Property | AES-CTR |
|---|---|
| Confidentiality (counter ranges never overlap) | Yes |
| Integrity, authenticity, non-malleability | No: `ct ⊕ Δ` decrypts to `pt ⊕ Δ` |
| Replay protection | No: needs a sequence number or timestamp above |
| Safety if counter ranges overlap | No: reveals `pt1 ⊕ pt2` |

Use CTR only when something else covers the ciphertext: an envelope signature (ECDSA, Ed25519,
RSA-PSS; e.g. a signed firmware manifest over the encrypted image), a MAC verified before
decrypting, or an authenticated container. Otherwise use an AEAD mode
([`ssfaesgcm`](ssfaesgcm.md), [`ssfaesccm`](ssfaesccm.md)).

<a id="configuration"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Configuration

None.

<a id="resources"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 500 B | — | 460 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFAESCTR(key, keyLen, iv, src, dstOut, srcLen)`](#ssfaesctr) | One-shot encrypt/decrypt |
| [`void SSFAESCTRBegin(ctx, key, keyLen, iv)`](#ssfaesctrbegin) | Start an incremental context |
| [`void SSFAESCTRCrypt(ctx, src, dstOut, srcLen)`](#ssfaesctrcrypt) | Encrypt or decrypt a chunk |
| [`void SSFAESCTRDeInit(ctx)`](#ssfaesctrdeinit) | Wipe a context |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_AESCTR_BLOCK_SIZE` | Constant | `16` — IV and block size |
| `SSF_AESCTR_KEY_MAX_SIZE` | Constant | `32` — largest key |
| `SSFAESCTRContext_t` | Struct | Incremental context; opaque |

<a id="function-reference"></a>

## [↑](#ssfaesctr--aes-ctr-stream-cipher) Function Reference

<a id="ssfaesctrbegin"></a>

### [↑](#functions) [`void SSFAESCTRBegin()`](#functions)

```c
void SSFAESCTRBegin(SSFAESCTRContext_t *ctx, const uint8_t *key, size_t keyLen,
                    const uint8_t *iv);
```

Expands the key and loads the initial counter.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESCTRContext_t *` | Zeroed or `DeInit`ed context. Non-`NULL`. |
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | `16`, `24` or `32` |
| `iv` | in | `const uint8_t *` | 16-byte initial counter ([choosing it](#choosing-the-iv)). Non-`NULL`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssfaesctrcrypt"></a>

### [↑](#functions) [`void SSFAESCTRCrypt()`](#functions)

```c
void SSFAESCTRCrypt(SSFAESCTRContext_t *ctx, const uint8_t *src, uint8_t *dstOut, size_t srcLen);
```

Encrypts or decrypts the next `srcLen` bytes of the stream.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESCTRContext_t *` | Context after `Begin`. Non-`NULL`. |
| `src` | in | `const uint8_t *` | Input. May be `NULL` if `srcLen` is `0`. |
| `dstOut` | out | `uint8_t *` | Output, `srcLen` bytes; may equal `src`. May be `NULL` if `srcLen` is `0`. |
| `srcLen` | in | `size_t` | Bytes to process |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssfaesctrdeinit"></a>

### [↑](#functions) [`void SSFAESCTRDeInit()`](#functions)

```c
void SSFAESCTRDeInit(SSFAESCTRContext_t *ctx);
```

Securely zeroes the context, including the key schedule.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESCTRContext_t *` | Context after `Begin`. Non-`NULL`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:** see [Streaming usage](#streaming-usage).

<a id="ssfaesctr"></a>

### [↑](#functions) [`void SSFAESCTR()`](#functions)

```c
void SSFAESCTR(const uint8_t *key, size_t keyLen, const uint8_t *iv,
               const uint8_t *src, uint8_t *dstOut, size_t srcLen);
```

Same as `Begin` + `Crypt` + `DeInit`. Not for chunked data ([Streaming usage](#streaming-usage)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | Key. Non-`NULL`. |
| `keyLen` | in | `size_t` | `16`, `24` or `32` |
| `iv` | in | `const uint8_t *` | 16-byte initial counter ([choosing it](#choosing-the-iv)). Non-`NULL`. |
| `src` | in | `const uint8_t *` | Input. May be `NULL` if `srcLen` is `0`. |
| `dstOut` | out | `uint8_t *` | Output, `srcLen` bytes; may equal `src`. May be `NULL` if `srcLen` is `0`. |
| `srcLen` | in | `size_t` | Bytes to process |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: skip elides the SSFECDSAVerify() arguments -->
```c
/* AES-256-CTR firmware payload; an ECDSA signature over the ciphertext gives integrity. */
uint8_t key[32];   /* derived earlier */
uint8_t iv[16];    /* shipped with the payload; its range is not shared with another payload */
uint8_t pt[FW_SIZE];

if (SSFECDSAVerify(..., ct, FW_SIZE, sig, sigLen)) {
    SSFAESCTR(key, sizeof(key), iv, ct, pt, FW_SIZE);
}
```
