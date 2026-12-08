# ssfaescmac — AES-CMAC Message Authentication

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES-CMAC per [RFC 4493](https://www.rfc-editor.org/rfc/rfc4493) and
[NIST SP 800-38B](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf):
a message authentication code built on the AES block cipher, with AES-128, AES-192 or AES-256
keys and a tag of 8 to 16 bytes. Both one-shot and incremental interfaces are provided.
CMAC is also the building block of [`ssfaessiv`](ssfaessiv.md).

[Dependencies](#dependencies) | [Notes](#notes) | [Internal interface](#internal-interface) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaes`](ssfaes.md): the key schedule and single-block AES encryption
- [`ssfcrypt`](ssfcrypt.md): `SSFCryptSecureZero`, used to wipe secrets

<a id="notes"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Notes

- **Timing attack warning.** This module relies on the [`ssfaes`](ssfaes.md) block cipher,
  which is not hardened against timing attacks on its S-box lookups. Do not use it where an
  attacker can observe precise execution times or share a cache (network servers, shared
  hosts). This is a property of the block cipher, not of CMAC itself.
- **Key use.** Use a CMAC key for CMAC only. The subkeys are derived from the AES encryption
  of the all-zero block, so any other use of the same key that can reveal that block (ECB,
  CBC, a CTR or GCM keystream) lets an attacker forge tags.
- **Key lifetime.** SP 800-38B Appendix B recommends authenticating no more than 2^48
  messages under one AES key, or, where higher confidence is required, no more than 2^48
  message blocks (16 bytes each) in total. The module does not count them.
- **Verifying a tag.** There is no verify function. Compute the expected tag and compare it with
  the received one using [`SSFCryptCTMemEq()`](ssfcrypt.md), which runs in constant time.
  Never use `memcmp()`, because it returns early on the first differing byte.
- **Tag length.** `tagSize` is 8 to 16 bytes, and the output is the leading `tagSize` bytes of
  the full tag (SP 800-38B §6.2). A shorter tag is easier to forge by guessing. 16 bytes is the
  safe default; read SP 800-38B Appendix A before using fewer, and never use fewer than 8.
- **Context lifecycle.** A context must start out zeroed (`= {0}`) before
  `SSFAESCMACBegin()`. `SSFAESCMACEnd()` outputs the tag and zeroizes the context.
  `SSFAESCMACDeInit()` zeroizes it without producing a tag, for example when an operation
  is abandoned. A second `Begin()` on a live context, and any call on a context that isn't
  live, is a DBC assertion.
- **Secrets.** The context holds the expanded key schedule, the subkeys K1 and K2, and the
  chaining value, all of them secret. The subkey seed L and the full tag are wiped from the
  stack after use.
- **Constant time, this module's own code only.** Doubling in GF(2^128) (subkey generation)
  builds the reduction mask from the top bit instead of branching on it, and the rest
  branches only on lengths. The AES block encryption underneath is not constant time; see the
  timing attack warning above.
- **Incremental input.** `SSFAESCMACUpdate()` may be called any number of times with chunks of
  any size, including 0. The result equals the one-shot tag of the concatenated input.
- **DBC exception (claude.ssf).** `_SSFAESCMACDblNoCheck()` (static) has no DBC assertions.
  It runs inside `SSFAESCMACBegin()` and `_SSFAESCMACDbl()`, which check its argument first.
- **Sources.** The module was written only from RFC 4493 and SP 800-38B. No other
  implementation was ported or adapted. OpenSSL serves only as a black-box oracle in the unit
  test.

<a id="internal-interface"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Internal interface

These two functions are declared in `ssfaescmac.h` for [`ssfaessiv`](ssfaessiv.md) (S2V), which
needs several CMACs under one key. They are not a public API and may change.

- `void _SSFAESCMACDbl(uint8_t block[16])` doubles a block in GF(2^128) in place.
- `void _SSFAESCMACEndRestart(SSFAESCMACContext_t *ctx, uint8_t tag[16])` writes the full
  16-byte tag of the message absorbed so far, then starts a new message under the same key
  schedule and subkeys. The context stays live; call `SSFAESCMACDeInit()` when done.

<a id="configuration"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Configuration

This module has no compile-time configuration options in `ssfoptions.h`. Unit-test inclusion is
gated by `SSF_CONFIG_AESCMAC_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 880 B | — | 480 B | — |

- No levers.
- `SSFAESCMACContext_t` is caller-owned: 304 bytes on Cortex-M4 (the key schedule
  is 248 of them).

<a id="api-summary"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_AESCMAC_BLOCK_SIZE` | Constant | `16`, the AES block size |
| `SSF_AESCMAC_TAG_MIN_SIZE` | Constant | `8`, the shortest allowed tag |
| `SSF_AESCMAC_TAG_MAX_SIZE` | Constant | `16`, the full tag |
| `SSFAESCMACContext_t` | Struct | Incremental context; zero-initialize before `Begin` |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-oneshot) | [`void SSFAESCMAC(key, keyLen, msg, msgLen, tag, tagSize)`](#ssfaescmac) | One-shot CMAC |
| [e.g.](#ex-incremental) | [`void SSFAESCMACBegin(ctx, key, keyLen)`](#ssfaescmacbegin) | Start an incremental CMAC |
| [e.g.](#ex-incremental) | [`void SSFAESCMACUpdate(ctx, data, dataLen)`](#ssfaescmacupdate) | Absorb more message bytes |
| [e.g.](#ex-incremental) | [`void SSFAESCMACEnd(ctx, tag, tagSize)`](#ssfaescmacend) | Output the tag and zeroize the context |
| [e.g.](#ex-deinit) | [`void SSFAESCMACDeInit(ctx)`](#ssfaescmacdeinit) | Zeroize the context without producing a tag |

<a id="function-reference"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Function Reference

<a id="ssfaescmac"></a>

### [↑](#functions) [`void SSFAESCMAC()`](#functions)

```c
void SSFAESCMAC(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen,
                uint8_t *tag, size_t tagSize);
```

Computes the CMAC of `msg` in one call. Equivalent to `Begin` / `Update` / `End` on an internal
context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | AES key. Must not be `NULL`. |
| `keyLen` | in | `size_t` | Key length in bytes: 16, 24 or 32. |
| `msg` | in | `const uint8_t *` | Message. May be `NULL` only when `msgLen` is 0. |
| `msgLen` | in | `size_t` | Message length in bytes. May be 0. |
| `tag` | out | `uint8_t *` | Receives the leading `tagSize` bytes of the tag. Must not be `NULL`. |
| `tagSize` | in | `size_t` | Tag length: `SSF_AESCMAC_TAG_MIN_SIZE` (8) to `SSF_AESCMAC_TAG_MAX_SIZE` (16). |

**Returns:** Nothing.

<a id="ex-oneshot"></a>

**One-shot example:**

<!-- doccheck: include ssfaescmac.h ssfcrypt.h -->
```c
/* Verify a received 16-byte tag over a message. */
bool CheckTag(const uint8_t key[16], const uint8_t *msg, size_t msgLen, const uint8_t rxTag[16])
{
    uint8_t tag[SSF_AESCMAC_TAG_MAX_SIZE];
    bool ok;

    SSFAESCMAC(key, 16u, msg, msgLen, tag, sizeof(tag));
    ok = SSFCryptCTMemEq(tag, rxTag, sizeof(tag));
    SSFCryptSecureZero(tag, sizeof(tag));
    return ok;
}
```

<a id="ssfaescmacbegin"></a>

### [↑](#functions) [`void SSFAESCMACBegin()`](#functions)

```c
void SSFAESCMACBegin(SSFAESCMACContext_t *ctx, const uint8_t *key, size_t keyLen);
```

Expands the key, derives the subkeys K1 and K2, and makes the context live.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFAESCMACContext_t *` | Context to start. Must not be `NULL` and must not be live (zero-initialize it, or `End` / `DeInit` it first). |
| `key` | in | `const uint8_t *` | AES key. Must not be `NULL`. |
| `keyLen` | in | `size_t` | Key length in bytes: 16, 24 or 32. |

**Returns:** Nothing.

<a id="ssfaescmacupdate"></a>

### [↑](#functions) [`void SSFAESCMACUpdate()`](#functions)

```c
void SSFAESCMACUpdate(SSFAESCMACContext_t *ctx, const uint8_t *data, size_t dataLen);
```

Absorbs the next `dataLen` bytes of the message. The last block received is held back until
more data arrives or `End` is called, because CMAC processes the final block differently.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in/out | `SSFAESCMACContext_t *` | Live context. |
| `data` | in | `const uint8_t *` | Next message bytes. May be `NULL` only when `dataLen` is 0. |
| `dataLen` | in | `size_t` | Number of bytes. May be 0. |

**Returns:** Nothing.

<a id="ssfaescmacend"></a>

### [↑](#functions) [`void SSFAESCMACEnd()`](#functions)

```c
void SSFAESCMACEnd(SSFAESCMACContext_t *ctx, uint8_t *tag, size_t tagSize);
```

Finishes the message, writes the leading `tagSize` bytes of the tag, and zeroizes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in/out | `SSFAESCMACContext_t *` | Live context; all zero on return. |
| `tag` | out | `uint8_t *` | Receives the tag. Must not be `NULL`. Bytes past `tagSize` are not written. |
| `tagSize` | in | `size_t` | Tag length: 8 to 16. |

**Returns:** Nothing.

<a id="ex-incremental"></a>

**Incremental example:**

<!-- doccheck: include ssfaescmac.h -->
```c
/* Tag a header and a body sent separately, with an 8-byte truncated tag. */
void TagRecord(const uint8_t key[32], const uint8_t *hdr, size_t hdrLen,
               const uint8_t *body, size_t bodyLen, uint8_t tag[8])
{
    SSFAESCMACContext_t ctx = {0};

    SSFAESCMACBegin(&ctx, key, 32u);
    SSFAESCMACUpdate(&ctx, hdr, hdrLen);
    SSFAESCMACUpdate(&ctx, body, bodyLen);
    SSFAESCMACEnd(&ctx, tag, 8u);
}
```

<a id="ssfaescmacdeinit"></a>

### [↑](#functions) [`void SSFAESCMACDeInit()`](#functions)

```c
void SSFAESCMACDeInit(SSFAESCMACContext_t *ctx);
```

Zeroizes a live context without producing a tag.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in/out | `SSFAESCMACContext_t *` | Live context; all zero on return. |

**Returns:** Nothing.

<a id="ex-deinit"></a>

**Abandon example:**

<!-- doccheck: include ssfaescmac.h -->
```c
/* Stop a CMAC part way when the input turns out to be invalid. */
bool TagIfValid(const uint8_t key[16], const uint8_t *data, size_t dataLen, uint8_t tag[16])
{
    SSFAESCMACContext_t ctx = {0};

    SSFAESCMACBegin(&ctx, key, 16u);
    SSFAESCMACUpdate(&ctx, data, dataLen);
    if ((dataLen == 0u) || (data[0] != 0x01u))
    {
        SSFAESCMACDeInit(&ctx);
        return false;
    }
    SSFAESCMACEnd(&ctx, tag, 16u);
    return true;
}
```
