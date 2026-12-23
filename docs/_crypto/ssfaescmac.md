# ssfaescmac — AES-CMAC Message Authentication

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES-CMAC ([RFC 4493](https://www.rfc-editor.org/rfc/rfc4493),
[NIST SP 800-38B](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf))
with AES-128/192/256 keys and 8- to 16-byte tags; one-shot and incremental.

[Dependencies](#dependencies) | [Notes](#notes) | [Internal interface](#internal-interface) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaes`](ssfaes.md) — block cipher
- [`ssfcrypt`](ssfcrypt.md) — secure zeroing

<a id="notes"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Notes

- **Not timing-safe:** the [`ssfaes`](ssfaes.md) S-box lookups leak timing; do not use where an
  attacker can time execution precisely or shares a cache.
- **Use a CMAC key for CMAC only.** Any other use of the key that can reveal the AES
  encryption of the zero block (ECB, CBC, CTR, GCM) lets an attacker forge tags.
- **Verify tags with [`SSFCryptCTMemEq()`](ssfcrypt.md), not `memcmp()`**, to avoid a timing
  leak.
- **Tag length:** the output is the leading `tagSize` bytes of the full tag. Use 16 unless
  SP 800-38B Appendix A says fewer is safe for you; never fewer than 8.
- **Key lifetime:** SP 800-38B App. B recommends at most 2^48 messages (or, for higher
  confidence, 2^48 blocks) per key; the module does not count.
- **Context lifecycle:** zero it before `Begin` (`= {0}`). `End` and `DeInit` both wipe it;
  any other call on a context that is not live traps. The context holds secret key material.
- `Update` takes chunks of any size, including 0; the tag equals the one-shot tag.
- **No DBC in the per-block helper:** `_SSFAESCMACDblNoCheck` runs once per block for callers that
  have already checked their parameters.

<a id="internal-interface"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Internal interface

Declared in `ssfaescmac.h` for [`ssfaessiv`](ssfaessiv.md) (S2V); not public API, may change.

- `void _SSFAESCMACDbl(uint8_t blockInOut[16])` — doubles a block in GF(2^128) in place.
- `void _SSFAESCMACEndRestart(SSFAESCMACContext_t *ctx, uint8_t tagOut[16])` — writes the full tag
  of the input so far and starts a new message under the same key; the context stays live.

<a id="configuration"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Configuration

No options. The unit test is gated by `SSF_CONFIG_AESCMAC_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 880 B | — | 480 B | — |

- `SSFAESCMACContext_t` is caller-owned: 304 bytes on Cortex-M4.

<a id="api-summary"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFAESCMAC(key, keyLen, msg, msgLen, tagOut, tagSize)`](#ssfaescmac) | One-shot CMAC |
| [`void SSFAESCMACBegin(ctx, key, keyLen)`](#ssfaescmacbegin) | Start an incremental CMAC |
| [`void SSFAESCMACUpdate(ctx, data, dataLen)`](#ssfaescmacupdate) | Absorb more message bytes |
| [`void SSFAESCMACEnd(ctx, tagOut, tagSize)`](#ssfaescmacend) | Finish: write the tag, wipe the context |
| [`void SSFAESCMACDeInit(ctx)`](#ssfaescmacdeinit) | Abandon: wipe the context |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_AESCMAC_BLOCK_SIZE` | Constant | `16` — AES block size |
| `SSF_AESCMAC_TAG_MIN_SIZE` | Constant | `8` — shortest tag |
| `SSF_AESCMAC_TAG_MAX_SIZE` | Constant | `16` — full tag |
| `SSFAESCMACContext_t` | Struct | Incremental context; opaque |

<a id="function-reference"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Function Reference

<a id="ssfaescmac"></a>

### [↑](#functions) [`void SSFAESCMAC()`](#functions)

```c
void SSFAESCMAC(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen,
                uint8_t *tagOut, size_t tagSize);
```

Computes the CMAC of `msg`. Same result as `Begin` + `Update` + `End`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 16, 24 or 32 |
| `msg` | in | `const uint8_t *` | Message. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Message length |
| `tagOut` | out | `uint8_t *` | Tag. Non-`NULL`. |
| `tagSize` | in | `size_t` | 8..16 |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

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

Expands the key and makes the context live.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFAESCMACContext_t *` | Zeroed or wiped context. Non-`NULL`. |
| `key` | in | `const uint8_t *` | AES key. Non-`NULL`. |
| `keyLen` | in | `size_t` | 16, 24 or 32 |

**Returns:** nothing.

<a id="ssfaescmacupdate"></a>

### [↑](#functions) [`void SSFAESCMACUpdate()`](#functions)

```c
void SSFAESCMACUpdate(SSFAESCMACContext_t *ctx, const uint8_t *data, size_t dataLen);
```

Absorbs the next chunk of the message.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESCMACContext_t *` | Live context. Non-`NULL`. |
| `data` | in | `const uint8_t *` | Next chunk. May be `NULL` if `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Chunk length |

**Returns:** nothing.

<a id="ssfaescmacend"></a>

### [↑](#functions) [`void SSFAESCMACEnd()`](#functions)

```c
void SSFAESCMACEnd(SSFAESCMACContext_t *ctx, uint8_t *tagOut, size_t tagSize);
```

Writes the leading `tagSize` bytes of the tag and wipes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESCMACContext_t *` | Live context; zero on return. Non-`NULL`. |
| `tagOut` | out | `uint8_t *` | Tag. Non-`NULL`. |
| `tagSize` | in | `size_t` | 8..16 |

**Returns:** nothing.

**Example:**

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

Wipes a live context without producing a tag.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFAESCMACContext_t *` | Live context; zero on return. Non-`NULL`. |

**Returns:** nothing.

**Example:**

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
