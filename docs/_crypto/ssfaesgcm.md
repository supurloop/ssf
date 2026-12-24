# ssfaesgcm — AES-GCM Authenticated Encryption

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES-GCM authenticated encryption (NIST SP 800-38D) with 128-, 192- and 256-bit keys. With no
plaintext it computes a tag over the AAD alone (GMAC).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfaesgcm.h -->

<a id="dependencies"></a>

## [↑](#ssfaesgcm--aes-gcm-authenticated-encryption) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaes`](ssfaes.md) — AES block cipher

<a id="notes"></a>

## [↑](#ssfaesgcm--aes-gcm-authenticated-encryption) Notes

- **Not for hosts where an attacker can time execution precisely:** the [`ssfaes`](ssfaes.md)
  block cipher is not constant-time. GHASH is constant-time where the 32 × 32 → 64-bit multiply
  is; see [`SSF_CRYPT_CONFIG_CT_MUL32`](ssfcrypt.md#ssf-crypt-config-ct-mul32) for the cores
  that need its branch-free form.
- **Never reuse an IV with the same key**; it breaks both confidentiality and authenticity. Use
  12-byte IVs (the fast path), e.g. an 8-byte device EUI-64 plus a 4-byte frame counter.
- **Key lifetime:** with random IVs, or any IV that is not 12 bytes, encrypt at most 2^32
  messages per key (SP 800-38D §8.3), all devices that share the key together; the module does
  not count.
- Tags of 4 or 8 bytes are for protocols that mandate them (SP 800-38D Appendix C); prefer 16.
- Decrypt checks the tag before writing any plaintext; on failure it zeroes `pt[0..ctLen-1]`
  and returns `false`, as in every SSF AEAD.
- **Wire input does not trap.** Decrypt returns `false` for a `ctLen` of 512 MiB or more and
  writes nothing. `NULL` pointers, `ptSize < ctLen` and wrong key, IV or tag lengths are caller
  bugs and trap.
- In place (`ct == pt`) is supported; other overlap is not.
- Key schedule and intermediate values, J0 and J1 included, are wiped before return.
- **No DBC in per-block helpers:** `_SSFAESGCMCarryless32Mult`, `_SSFAESGCMReverseByte`,
  `_SSFAESGCMReverseBytes` and `_SSFAESGCMMulH` run once per GHASH block or word for callers that
  have already checked their parameters.

<a id="configuration"></a>

## [↑](#ssfaesgcm--aes-gcm-authenticated-encryption) Configuration

None.

<a id="resources"></a>

## [↑](#ssfaesgcm--aes-gcm-authenticated-encryption) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.9 KB | — | 540 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfaesgcm--aes-gcm-authenticated-encryption) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFAESGCMEncrypt(pt, ptLen, iv, ivLen, auth, authLen, key, keyLen, tagOut, tagSize, ctOut, ctSize)`](#ssfaesgcmencrypt) | Encrypt and tag |
| [`bool SSFAESGCMDecrypt(ct, ctLen, iv, ivLen, auth, authLen, key, keyLen, tag, tagLen, ptOut, ptSize)`](#ssfaesgcmdecrypt) | Verify tag and decrypt |

<a id="function-reference"></a>

## [↑](#ssfaesgcm--aes-gcm-authenticated-encryption) Function Reference

<a id="ssfaesgcmencrypt"></a>

### [↑](#functions) [`void SSFAESGCMEncrypt()`](#functions)

```c
void SSFAESGCMEncrypt(const uint8_t *pt, size_t ptLen, const uint8_t *iv, size_t ivLen,
                      const uint8_t *auth, size_t authLen, const uint8_t *key, size_t keyLen,
                      uint8_t *tagOut, size_t tagSize, uint8_t *ctOut, size_t ctSize);
```

Encrypts `ptLen` bytes of `pt` into `ctOut` and writes a `tagSize`-byte tag over the AAD and
ciphertext. With `ptLen` `0`, `pt` and `ctOut` may be `NULL` and only the tag is computed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` if `ptLen` is `0`. |
| `ptLen` | in | `size_t` | Plaintext length, `< 2²⁹` (512 MiB) |
| `iv` | in | `const uint8_t *` | IV, unique per key. Non-`NULL`. |
| `ivLen` | in | `size_t` | IV length, `> 0`; 12 recommended |
| `auth` | in | `const uint8_t *` | AAD. May be `NULL` if `authLen` is `0`. |
| `authLen` | in | `size_t` | AAD length |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | `16`, `24` or `32` |
| `tagOut` | out | `uint8_t *` | Tag. Non-`NULL`. |
| `tagSize` | in | `size_t` | Tag length: `4`, `8` or `12`–`16` |
| `ctOut` | out | `uint8_t *` | Ciphertext. May be `NULL` if `ptLen` is `0`. |
| `ctSize` | in | `size_t` | Size of `ctOut`, `≥ ptLen` |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t key[16] = {
    0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
    0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu
};
/* unique per key */
uint8_t iv[12] = {
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
    0x18u, 0x19u, 0x1au, 0x1bu
};
uint8_t tag[16];
uint8_t pt[]   = { 0x48u, 0x65u, 0x6cu, 0x6cu, 0x6fu }; /* "Hello" */
uint8_t auth[] = { 0x68u, 0x64u, 0x72u };                /* "hdr"   */
uint8_t ct[sizeof(pt)];

/* Tag over an empty message */
SSFAESGCMEncrypt(NULL, 0, iv, sizeof(iv), NULL, 0,
                 key, sizeof(key), tag, sizeof(tag), NULL, 0);

/* Tag over AAD only (GMAC) */
SSFAESGCMEncrypt(NULL, 0, iv, sizeof(iv), auth, sizeof(auth),
                 key, sizeof(key), tag, sizeof(tag), NULL, 0);

/* Encrypt, no AAD */
SSFAESGCMEncrypt(pt, sizeof(pt), iv, sizeof(iv), NULL, 0,
                 key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));

/* Encrypt with AAD */
SSFAESGCMEncrypt(pt, sizeof(pt), iv, sizeof(iv), auth, sizeof(auth),
                 key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));
```

---

<a id="ssfaesgcmdecrypt"></a>

### [↑](#functions) [`bool SSFAESGCMDecrypt()`](#functions)

```c
bool SSFAESGCMDecrypt(const uint8_t *ct, size_t ctLen, const uint8_t *iv, size_t ivLen,
                      const uint8_t *auth, size_t authLen, const uint8_t *key, size_t keyLen,
                      const uint8_t *tag, size_t tagLen, uint8_t *ptOut, size_t ptSize);
```

Verifies `tag` over the AAD and ciphertext, then decrypts `ct` into `ptOut`. Every input must match
the encryption.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ct` | in | `const uint8_t *` | Ciphertext. May be `NULL` if `ctLen` is `0`. |
| `ctLen` | in | `size_t` | Ciphertext length; `2²⁹` (512 MiB) or more returns `false` |
| `iv` | in | `const uint8_t *` | IV. Non-`NULL`. |
| `ivLen` | in | `size_t` | IV length, `> 0` |
| `auth` | in | `const uint8_t *` | AAD. May be `NULL` if `authLen` is `0`. |
| `authLen` | in | `size_t` | AAD length |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | `16`, `24` or `32` |
| `tag` | in | `const uint8_t *` | Tag. Non-`NULL`. |
| `tagLen` | in | `size_t` | Tag length: `4`, `8` or `12`–`16` |
| `ptOut` | out | `uint8_t *` | Plaintext; zeroed on a tag mismatch. May be `NULL` if `ctLen` is `0`. |
| `ptSize` | in | `size_t` | Size of `ptOut`, `≥ ctLen` |

**Returns:** `true` if the tag verifies; `false` on a tag mismatch or a `ctLen` over the cap
(nothing written). Other invalid arguments are caller bugs and trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t key[16] = {
    0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
    0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu
};
uint8_t iv[12] = {
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
    0x18u, 0x19u, 0x1au, 0x1bu
};
uint8_t pt[]   = { 0x48u, 0x65u, 0x6cu, 0x6cu, 0x6fu }; /* "Hello" */
uint8_t auth[] = { 0x68u, 0x64u, 0x72u };                /* "hdr"   */
uint8_t ct[sizeof(pt)];
uint8_t tag[16];
uint8_t dpt[sizeof(pt)];

SSFAESGCMEncrypt(pt, sizeof(pt), iv, sizeof(iv), auth, sizeof(auth),
                 key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));

if (SSFAESGCMDecrypt(ct, sizeof(ct), iv, sizeof(iv), auth, sizeof(auth),
                     key, sizeof(key), tag, sizeof(tag), dpt, sizeof(dpt)))
{
    /* dpt == pt */
}

uint8_t badTag[16] = { 0 };
if (!SSFAESGCMDecrypt(ct, sizeof(ct), iv, sizeof(iv), auth, sizeof(auth),
                      key, sizeof(key), badTag, sizeof(badTag), dpt, sizeof(dpt)))
{
    /* tampered; dpt is zeroed */
}

/* AAD only */
if (SSFAESGCMDecrypt(NULL, 0, iv, sizeof(iv), auth, sizeof(auth),
                     key, sizeof(key), tag, sizeof(tag), NULL, 0))
{
    /* AAD authentic */
}
```
