# ssfaes — AES Block Cipher

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES-128/192/256 (FIPS 197) single-block encryption and decryption, one-shot or with a reusable
[key schedule](#ssf-aes-key-schedule) for many blocks.

<!-- doccheck: include ssfaes.h -->

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfaes--aes-block-cipher) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfaes--aes-block-cipher) Notes

- **Not timing-safe:** the S-box lookups leak timing; do not use where an attacker can time
  execution precisely (network servers, shared hosts).
- One 16-byte block per call; build modes such as CBC or CTR on top (or use
  [`ssfaesgcm`](ssfaesgcm.md) and the other `ssfaes*` modules).
- All block lengths and output sizes must equal [`SSF_AES_BLOCK_SIZE`](#ssf-aes-block-size)
  exactly.
- **Key schedule lifecycle:** zero it before the first `Init` (`= {0}`); `Init` on a live
  schedule traps. It holds secret round keys: call `DeInit` to wipe it when done.
- The one-shot functions and macros wipe their key schedule and working state before returning.
- **No DBC in per-block helpers:** `_SSFAESEncryptRounds`, `_SSFAESDecryptRounds` and
  `_SSFAESKSBlockEncryptNoCheck` run once per block for callers that have already checked their
  parameters.

<a id="configuration"></a>

## [↑](#ssfaes--aes-block-cipher) Configuration

No options.

<a id="resources"></a>

## [↑](#ssfaes--aes-block-cipher) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.9 KB | — | 420 B | — |

- Flash includes the 512 B S-box tables.

<a id="api-summary"></a>

## [↑](#ssfaes--aes-block-cipher) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFAESKeyScheduleInit(ks, key, keyLen)`](#ssfaeskeyscheduleinit) | Expand a key once for many blocks |
| [`void SSFAESKeyScheduleDeInit(ks)`](#ssfaeskeyscheduledeinit) | Wipe a key schedule |
| [`void SSFAESKSBlockEncrypt(ks, pt, ptLen, ctOut, ctSize)`](#ssfaesksblockencrypt) | Encrypt a block with a key schedule |
| [`void SSFAESKSBlockDecrypt(ks, ct, ctLen, ptOut, ptSize)`](#ssfaesksblockdecrypt) | Decrypt a block with a key schedule |
| [`void SSFAESBlockEncrypt(pt, ptLen, ctOut, ctSize, key, keyLen, nr, nk)`](#ssfaesblockencrypt) | One-shot encrypt, explicit `nr`, `nk` |
| [`void SSFAESBlockDecrypt(ct, ctLen, ptOut, ptSize, key, keyLen, nr, nk)`](#ssfaesblockdecrypt) | One-shot decrypt, explicit `nr`, `nk` |
| [`void SSFAES128BlockEncrypt(pt, ptLen, ct, ctSize, key, keyLen)`](#ssfaes128blockencrypt) | Macro: one-shot AES-128 encrypt |
| [`void SSFAES128BlockDecrypt(ct, ctLen, pt, ptSize, key, keyLen)`](#ssfaes128blockdecrypt) | Macro: one-shot AES-128 decrypt |
| [`void SSFAES192BlockEncrypt(pt, ptLen, ct, ctSize, key, keyLen)`](#ssfaes192blockencrypt) | Macro: one-shot AES-192 encrypt |
| [`void SSFAES192BlockDecrypt(ct, ctLen, pt, ptSize, key, keyLen)`](#ssfaes192blockdecrypt) | Macro: one-shot AES-192 decrypt |
| [`void SSFAES256BlockEncrypt(pt, ptLen, ct, ctSize, key, keyLen)`](#ssfaes256blockencrypt) | Macro: one-shot AES-256 encrypt |
| [`void SSFAES256BlockDecrypt(ct, ctLen, pt, ptSize, key, keyLen)`](#ssfaes256blockdecrypt) | Macro: one-shot AES-256 decrypt |
| [`void SSFAESXXXBlockEncrypt(pt, ptLen, ct, ctSize, key, keyLen)`](#ssfaesxxxblockencrypt) | Macro: one-shot encrypt, key size from `keyLen` |
| [`void SSFAESXXXBlockDecrypt(ct, ctLen, pt, ptSize, key, keyLen)`](#ssfaesxxxblockdecrypt) | Macro: one-shot decrypt, key size from `keyLen` |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-aes-block-size"></a>`SSF_AES_BLOCK_SIZE` | Constant | `16` — AES block size |
| <a id="ssf-aes-max-round-key-words"></a>`SSF_AES_MAX_ROUND_KEY_WORDS` | Constant | `60` — round-key words for AES-256 |
| <a id="ssf-aes-key-schedule"></a>`SSFAESKeySchedule_t` | Type | Key schedule; secret, opaque |

<a id="function-reference"></a>

## [↑](#ssfaes--aes-block-cipher) Function Reference

<a id="ssfaeskeyscheduleinit"></a>

### [↑](#functions) [`void SSFAESKeyScheduleInit()`](#functions)

```c
void SSFAESKeyScheduleInit(SSFAESKeySchedule_t *ks, const uint8_t *key, size_t keyLen);
```

Expands `key` into a schedule for any number of blocks.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ks` | out | `SSFAESKeySchedule_t *` | Zeroed or wiped schedule. Non-`NULL`. |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 16, 24 or 32 |

**Returns:** nothing.

---

<a id="ssfaeskeyscheduledeinit"></a>

### [↑](#functions) [`void SSFAESKeyScheduleDeInit()`](#functions)

```c
void SSFAESKeyScheduleDeInit(SSFAESKeySchedule_t *ks);
```

Securely zeroes a schedule so it can be re-initialized or discarded.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ks` | in-out | `SSFAESKeySchedule_t *` | Schedule after `Init`. Non-`NULL`. |

**Returns:** nothing.

---

<a id="ssfaesksblockencrypt"></a>

### [↑](#functions) [`void SSFAESKSBlockEncrypt()`](#functions)

```c
void SSFAESKSBlockEncrypt(const SSFAESKeySchedule_t *ks, const uint8_t *pt, size_t ptLen,
                          uint8_t *ctOut, size_t ctSize);
```

Encrypts one block with `ks`, which is left intact.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ks` | in | `const SSFAESKeySchedule_t *` | Schedule after [`Init`](#ssfaeskeyscheduleinit). Non-`NULL`. |
| `pt` | in | `const uint8_t *` | Input block. Non-`NULL`. |
| `ptLen` | in | `size_t` | `16` |
| `ctOut` | out | `uint8_t *` | Output block. Non-`NULL`. |
| `ctSize` | in | `size_t` | `16` |

**Returns:** nothing.

---

<a id="ssfaesksblockdecrypt"></a>

### [↑](#functions) [`void SSFAESKSBlockDecrypt()`](#functions)

```c
void SSFAESKSBlockDecrypt(const SSFAESKeySchedule_t *ks, const uint8_t *ct, size_t ctLen,
                          uint8_t *ptOut, size_t ptSize);
```

Decrypts one block with `ks`, which is left intact.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ks` | in | `const SSFAESKeySchedule_t *` | Schedule after [`Init`](#ssfaeskeyscheduleinit). Non-`NULL`. |
| `ct` | in | `const uint8_t *` | Input block. Non-`NULL`. |
| `ctLen` | in | `size_t` | `16` |
| `ptOut` | out | `uint8_t *` | Output block. Non-`NULL`. |
| `ptSize` | in | `size_t` | `16` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t key[16] = {
    0x2bu, 0x7eu, 0x15u, 0x16u, 0x28u, 0xaeu, 0xd2u, 0xa6u,
    0xabu, 0xf7u, 0x15u, 0x88u, 0x09u, 0xcfu, 0x4fu, 0x3cu
};
uint8_t pt[SSF_AES_BLOCK_SIZE] = {
    0x32u, 0x43u, 0xf6u, 0xa8u, 0x88u, 0x5au, 0x30u, 0x8du,
    0x31u, 0x31u, 0x98u, 0xa2u, 0xe0u, 0x37u, 0x07u, 0x34u
};
uint8_t ct[SSF_AES_BLOCK_SIZE];
uint8_t dt[SSF_AES_BLOCK_SIZE];
SSFAESKeySchedule_t ks = {0};

SSFAESKeyScheduleInit(&ks, key, sizeof(key));
SSFAESKSBlockEncrypt(&ks, pt, sizeof(pt), ct, sizeof(ct));
SSFAESKSBlockDecrypt(&ks, ct, sizeof(ct), dt, sizeof(dt));
/* memcmp(dt, pt, SSF_AES_BLOCK_SIZE) == 0 */
SSFAESKeyScheduleDeInit(&ks);
```

---

<a id="ssfaesblockencrypt"></a>

### [↑](#functions) [`void SSFAESBlockEncrypt()`](#functions)

```c
void SSFAESBlockEncrypt(const uint8_t *pt, size_t ptLen, uint8_t *ctOut, size_t ctSize,
                        const uint8_t *key, size_t keyLen, uint8_t nr, uint8_t nk);
```

Encrypts one block under `key`. The macros below are easier to use.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const uint8_t *` | Input block. Non-`NULL`. |
| `ptLen` | in | `size_t` | `16` |
| `ctOut` | out | `uint8_t *` | Output block. Non-`NULL`; may be `pt` itself, but must not partly overlap it. |
| `ctSize` | in | `size_t` | `16` |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 16, 24 or 32; must equal `4 * nk` |
| `nr` | in | `uint8_t` | Rounds: 10, 12 or 14 |
| `nk` | in | `uint8_t` | Key words: 4, 6 or 8 (matching `nr`) |

**Returns:** nothing; invalid arguments, including a mismatched `keyLen`/`nr`/`nk`, trap via
`SSF_REQUIRE`.

---

<a id="ssfaesblockdecrypt"></a>

### [↑](#functions) [`void SSFAESBlockDecrypt()`](#functions)

```c
void SSFAESBlockDecrypt(const uint8_t *ct, size_t ctLen, uint8_t *ptOut, size_t ptSize,
                        const uint8_t *key, size_t keyLen, uint8_t nr, uint8_t nk);
```

Decrypts one block under `key`. The macros below are easier to use.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ct` | in | `const uint8_t *` | Input block. Non-`NULL`. |
| `ctLen` | in | `size_t` | `16` |
| `ptOut` | out | `uint8_t *` | Output block. Non-`NULL`; may be `ct` itself, but must not partly overlap it. |
| `ptSize` | in | `size_t` | `16` |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 16, 24 or 32; must equal `4 * nk` |
| `nr` | in | `uint8_t` | Rounds: 10, 12 or 14 |
| `nk` | in | `uint8_t` | Key words: 4, 6 or 8 (matching `nr`) |

**Returns:** nothing; invalid arguments, including a mismatched `keyLen`/`nr`/`nk`, trap via
`SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
/* FIPS-197 Appendix B test vector (AES-128) */
uint8_t key[16] = {
    0x2bu, 0x7eu, 0x15u, 0x16u, 0x28u, 0xaeu, 0xd2u, 0xa6u,
    0xabu, 0xf7u, 0x15u, 0x88u, 0x09u, 0xcfu, 0x4fu, 0x3cu
};
uint8_t pt[SSF_AES_BLOCK_SIZE] = {
    0x32u, 0x43u, 0xf6u, 0xa8u, 0x88u, 0x5au, 0x30u, 0x8du,
    0x31u, 0x31u, 0x98u, 0xa2u, 0xe0u, 0x37u, 0x07u, 0x34u
};
uint8_t ct[SSF_AES_BLOCK_SIZE];
uint8_t dt[SSF_AES_BLOCK_SIZE];

SSFAESBlockEncrypt(pt, sizeof(pt), ct, sizeof(ct), key, sizeof(key), 10, 4);
/* ct == { 0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb,
           0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32 } */

SSFAESBlockDecrypt(ct, sizeof(ct), dt, sizeof(dt), key, sizeof(key), 10, 4);
/* memcmp(dt, pt, SSF_AES_BLOCK_SIZE) == 0 */
```

---

<a id="fixed-key-encrypt-macros"></a>
<a id="fixed-key-decrypt-macros"></a>

### [↑](#functions) Fixed-Key Macros

Each expands to [`SSFAESBlockEncrypt()`](#ssfaesblockencrypt) or
[`SSFAESBlockDecrypt()`](#ssfaesblockdecrypt) with `nr` and `nk` filled in; the other
parameters are the same. A `keyLen` other than the one shown traps.

<!-- doccheck: skip the macros from ssfaes.h, shown for reference -->
```c
SSFAES128BlockEncrypt(pt, ptLen, ct, ctSize, key, keyLen)
SSFAES128BlockDecrypt(ct, ctLen, pt, ptSize, key, keyLen)
```

| Macro | `nr`, `nk` | `keyLen` |
|-------|------------|----------|
| <a id="ssfaes128blockencrypt"></a>`SSFAES128BlockEncrypt` / <a id="ssfaes128blockdecrypt"></a>`SSFAES128BlockDecrypt` | 10, 4 | 16 |
| <a id="ssfaes192blockencrypt"></a>`SSFAES192BlockEncrypt` / <a id="ssfaes192blockdecrypt"></a>`SSFAES192BlockDecrypt` | 12, 6 | 24 |
| <a id="ssfaes256blockencrypt"></a>`SSFAES256BlockEncrypt` / <a id="ssfaes256blockdecrypt"></a>`SSFAES256BlockDecrypt` | 14, 8 | 32 |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t key128[16] = {
    0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
    0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu
};
uint8_t key192[24] = {
    0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
    0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu,
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u
};
uint8_t key256[32] = {
    0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
    0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu,
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
    0x18u, 0x19u, 0x1au, 0x1bu, 0x1cu, 0x1du, 0x1eu, 0x1fu
};
uint8_t pt[SSF_AES_BLOCK_SIZE] = {
    0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u,
    0x88u, 0x99u, 0xaau, 0xbbu, 0xccu, 0xddu, 0xeeu, 0xffu
};
uint8_t ct[SSF_AES_BLOCK_SIZE];
uint8_t dt[SSF_AES_BLOCK_SIZE];

SSFAES128BlockEncrypt(pt, sizeof(pt), ct, sizeof(ct), key128, sizeof(key128));
SSFAES128BlockDecrypt(ct, sizeof(ct), dt, sizeof(dt), key128, sizeof(key128));
SSFAES192BlockEncrypt(pt, sizeof(pt), ct, sizeof(ct), key192, sizeof(key192));
SSFAES192BlockDecrypt(ct, sizeof(ct), dt, sizeof(dt), key192, sizeof(key192));
SSFAES256BlockEncrypt(pt, sizeof(pt), ct, sizeof(ct), key256, sizeof(key256));
SSFAES256BlockDecrypt(ct, sizeof(ct), dt, sizeof(dt), key256, sizeof(key256));
/* memcmp(dt, pt, SSF_AES_BLOCK_SIZE) == 0 after each pair */
```

---

<a id="ssfaesxxxblockencrypt"></a>

### [↑](#functions) [`void SSFAESXXXBlockEncrypt()`](#functions)

<!-- doccheck: skip the macro from ssfaes.h, shown for reference -->
```c
SSFAESXXXBlockEncrypt(pt, ptLen, ct, ctSize, key, keyLen)
```

Expands to [`SSFAESBlockEncrypt()`](#ssfaesblockencrypt) with `nk = keyLen / 4` and
`nr = 6 + nk`, so one call site serves all three key sizes. `keyLen` must be 16, 24 or 32;
another value traps. Parameters as for `SSFAESBlockEncrypt()` without `nr` and `nk`.

**Returns:** nothing.

---

<a id="ssfaesxxxblockdecrypt"></a>

### [↑](#functions) [`void SSFAESXXXBlockDecrypt()`](#functions)

<!-- doccheck: skip the macro from ssfaes.h, shown for reference -->
```c
SSFAESXXXBlockDecrypt(ct, ctLen, pt, ptSize, key, keyLen)
```

As [`SSFAESXXXBlockEncrypt()`](#ssfaesxxxblockencrypt), expanding to
[`SSFAESBlockDecrypt()`](#ssfaesblockdecrypt).

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t key[32] = {
    0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
    0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu,
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
    0x18u, 0x19u, 0x1au, 0x1bu, 0x1cu, 0x1du, 0x1eu, 0x1fu
};
uint8_t pt[SSF_AES_BLOCK_SIZE] = {
    0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u,
    0x88u, 0x99u, 0xaau, 0xbbu, 0xccu, 0xddu, 0xeeu, 0xffu
};
uint8_t ct[SSF_AES_BLOCK_SIZE];
uint8_t dt[SSF_AES_BLOCK_SIZE];

/* sizeof(key) == 32: AES-256 */
SSFAESXXXBlockEncrypt(pt, sizeof(pt), ct, sizeof(ct), key, sizeof(key));
SSFAESXXXBlockDecrypt(ct, sizeof(ct), dt, sizeof(dt), key, sizeof(key));
/* memcmp(dt, pt, SSF_AES_BLOCK_SIZE) == 0 */
```
