# ssfaessiv — AES-SIV Deterministic Authenticated Encryption

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

AES-SIV per [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297): authenticated encryption that
resists nonce misuse. S2V, built on [AES-CMAC](ssfaescmac.md), computes a 16-byte synthetic IV
`V` from the associated data and the plaintext. [AES-CTR](ssfaesctr.md), starting from `V`, then
encrypts. `V` is both the IV and the authentication tag. Without a nonce, SIV is deterministic:
the same key, associated data and plaintext always give the same `V` and ciphertext. That makes
it suitable for key wrapping, storage encryption, and deduplication-friendly records.

[Dependencies](#dependencies) | [Notes](#notes) | [Streaming usage](#streaming-usage) | [Threat model](#threat-model) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaescmac`](ssfaescmac.md): S2V, including its internal helpers for several CMACs
  under one key
- [`ssfaesctr`](ssfaesctr.md): the CTR keystream
- [`ssfaes`](ssfaes.md), through the two modules above
- [`ssfcrypt`](ssfcrypt.md): constant-time compare and secure zeroing

<a id="notes"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Notes

- **Timing attack warning.** This module relies on the [`ssfaes`](ssfaes.md) block cipher,
  which is not hardened against timing attacks on its S-box lookups. Do not use it where an
  attacker can observe precise execution times or share a cache (network servers, shared
  hosts). This is a property of the block cipher, not of SIV itself.
- **Key.** `keyLen` is 32, 48 or 64 bytes (AES-SIV-256, -384 or -512), so each half is an
  AES-128, AES-192 or AES-256 key. The key is `K1 || K2`: the left half K1 drives S2V and the
  right half K2 drives CTR (RFC 5297 §2.6). Generate it randomly or derive it, for example with
  [`ssfhkdf`](ssfhkdf.md). Don't build it from two keys used elsewhere.
- **`V` and the ciphertext.** `V` (`SSF_AESSIV_V_SIZE`, 16 bytes) must be stored or sent with
  the ciphertext, which is exactly as long as the plaintext. RFC 5297 writes the output as
  `V || C`; this API keeps them in separate buffers.
- **Associated data.** An array of `SSFAESSIVAD_t` components, at most `SSF_AESSIV_MAX_AD`
  (126, RFC 5297 §7). Each component is authenticated as a separate string, in order, so
  `{"ab", "c"}` and `{"a", "bc"}` give different `V`s. Likewise one empty component differs
  from no components. `ad` may be `NULL` only when `adCount` is 0, and a component's `data`
  may be `NULL` only when its `dataLen` is 0.
- **Nonce-based use.** Pass the nonce as the last AD component, as in RFC 5297 A.2. SIV then hides
  repeated plaintexts, and a nonce that is accidentally reused reveals only that repetition.
- **In place.** `ct == pt` is allowed for both `SSFAESSIVEncrypt()` and `SSFAESSIVDecrypt()`.
  Buffers that partly overlap are not allowed and are not detected. `v` and every AD
  component must not overlap `pt` or `ct` at all: an overlap is not detected either, and
  gives a ciphertext that will not decrypt, or a decryption that returns `false`.
- **Failed decryption.** `SSFAESSIVDecrypt()` decrypts first, recomputes `V` over the result,
  and compares it with the received `V` in constant time. On mismatch it zeroizes
  `pt[0 .. ctLen)` and returns `false`, so no unauthenticated plaintext is ever released.
- **Secrets.** S2V's intermediates and the recomputed `V` are wiped from the stack. The CMAC
  context is zeroized after each operation, and `SSFAESSIVCTRDeInit()` zeroizes the stream
  context. `V` itself is not secret.
- **Sources.** The module was written only from RFC 5297. No other implementation was ported or
  adapted. OpenSSL and Python `cryptography` serve only as black-box oracles: OpenSSL is a
  random cross-check in the unit test, and Python `cryptography` generated the fixed
  384- and 512-bit vectors.

<a id="streaming-usage"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Streaming usage

S2V must see the whole plaintext before encryption can start, because `V` is the IV. When the
plaintext is in RAM but the ciphertext must be written out in small pieces (for example
programmed to flash through a small stack buffer), compute `V` with `SSFAESSIVTag()`, then run
the CTR stream:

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

The bytes written are exactly `V` followed by the ciphertext that `SSFAESSIVEncrypt()` would
produce, whatever the chunk size. The same `V` also serves as a content check: two `Tag()` calls
give equal `V`s exactly when the key, associated data and plaintext are equal (barring a 2^-128
collision). So a writer can skip rewriting identical content by comparing a fresh `Tag()` with
the stored `V`. To read such a record back, load `V` and the ciphertext and call
`SSFAESSIVDecrypt()`, in place if you like.

The CTR stream authenticates nothing; it is for encryption after `SSFAESSIVTag()`. CTR is
symmetric, so running the stream over ciphertext does give back plaintext, but that plaintext
is unauthenticated: it may be forged or corrupted. Don't act on it until `SSFAESSIVTag()` over
all of it equals the received `V` (compare with [`SSFCryptCTMemEq()`](ssfcrypt.md)). Use
`SSFAESSIVDecrypt()` whenever the record fits in RAM.

<a id="threat-model"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Threat model

- **What SIV gives.** Confidentiality and integrity of the plaintext, and integrity of every AD
  component, under a secret key. Any change to `V`, the ciphertext, an AD component, or the
  number or order of components makes decryption fail.
- **What determinism reveals.** Without a nonce, encrypting the same plaintext with the same
  AD twice gives the same output, so an observer learns that the two are equal, and nothing
  else. When that matters, add a nonce or a counter as the last AD component.
- **Misuse resistance.** If a nonce component is reused, SIV degrades to deterministic
  encryption: equality leaks but nothing more. Contrast this with AES-GCM, where a reused nonce
  exposes the authentication key.
- **Key separation.** Use a SIV key only with this module. Don't use K1 or K2 as an AES-CMAC
  or AES-CTR key elsewhere.
- **Limits.** RFC 5297 §7 recommends no more than 2^48 distinct invocations of SIV under one
  key. The module does not count them; rotate keys on a schedule that stays inside that.
- **Timing.** The AES block cipher underneath is not constant time; see the timing attack
  warning in [Notes](#notes). This module's own code branches only on lengths, the component
  count and the accept / reject result, and compares `V` in constant time.

<a id="configuration"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Configuration

This module has no compile-time configuration options in `ssfoptions.h`. Unit-test inclusion is
gated by `SSF_CONFIG_AESSIV_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.4 KB | — | 580 B | — |

- No levers.
- Peak stack is reached in `SSFAESSIVDecrypt()`. The one-shot functions hold a CMAC context
  (304 bytes on Cortex-M4) and a CTR context in turn, never both at once.
- `SSFAESSIVCTRContext_t` is caller-owned: 292 bytes on Cortex-M4.

<a id="api-summary"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_AESSIV_V_SIZE` | Constant | `16`, the synthetic IV (tag) size |
| `SSF_AESSIV_MAX_AD` | Constant | `126`, the most associated data components |
| `SSFAESSIVAD_t` | Struct | One associated data component: `data`, `dataLen` |
| `SSFAESSIVCTRContext_t` | Struct | CTR stream context; zero-initialize before `CTRBegin` |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-oneshot) | [`void SSFAESSIVEncrypt(key, keyLen, ad, adCount, pt, ptLen, v, ct, ctSize)`](#ssfaessivencrypt) | One-shot encrypt; outputs `V` and the ciphertext |
| [e.g.](#ex-oneshot) | [`bool SSFAESSIVDecrypt(key, keyLen, ad, adCount, ct, ctLen, v, pt, ptSize)`](#ssfaessivdecrypt) | One-shot decrypt and verify |
| [e.g.](#ex-tag) | [`void SSFAESSIVTag(key, keyLen, ad, adCount, pt, ptLen, v)`](#ssfaessivtag) | Compute `V` only |
| [e.g.](#streaming-usage) | [`void SSFAESSIVCTRBegin(ctx, key, keyLen, v)`](#ssfaessivctrbegin) | Start a CTR stream from a known `V` |
| [e.g.](#streaming-usage) | [`void SSFAESSIVCTRCrypt(ctx, in, out, len)`](#ssfaessivctrcrypt) | Encrypt the next chunk |
| [e.g.](#streaming-usage) | [`void SSFAESSIVCTRDeInit(ctx)`](#ssfaessivctrdeinit) | Zeroize the CTR context |

<a id="function-reference"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Function Reference

<a id="ssfaessivencrypt"></a>

### [↑](#functions) [`void SSFAESSIVEncrypt()`](#functions)

```c
void SSFAESSIVEncrypt(const uint8_t *key, size_t keyLen,
                      const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *pt, size_t ptLen,
                      uint8_t *v, uint8_t *ct, size_t ctSize);
```

SIV-Encrypt (RFC 5297 §2.6): `V = S2V(K1, AD..., pt)`, then `ct = CTR(K2, Q(V), pt)`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | SIV key `K1 \|\| K2`. Must not be `NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64. |
| `ad` | in | `const SSFAESSIVAD_t *` | Associated data components. May be `NULL` only when `adCount` is 0. |
| `adCount` | in | `size_t` | Number of components, 0 to `SSF_AESSIV_MAX_AD`. |
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` only when `ptLen` is 0. |
| `ptLen` | in | `size_t` | Plaintext length. May be 0. |
| `v` | out | `uint8_t *` | Receives `V`, `SSF_AESSIV_V_SIZE` bytes. Must not be `NULL`. |
| `ct` | out | `uint8_t *` | Receives `ptLen` bytes of ciphertext. May equal `pt`. May be `NULL` only when `ptLen` is 0. |
| `ctSize` | in | `size_t` | Size of `ct`; at least `ptLen`. |

**Returns:** Nothing.

<a id="ssfaessivdecrypt"></a>

### [↑](#functions) [`bool SSFAESSIVDecrypt()`](#functions)

```c
bool SSFAESSIVDecrypt(const uint8_t *key, size_t keyLen,
                      const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *ct, size_t ctLen,
                      const uint8_t *v, uint8_t *pt, size_t ptSize);
```

SIV-Decrypt (RFC 5297 §2.7): decrypts `ct` with CTR from `Q(v)`, recomputes `V` over the
result, and accepts only if it equals `v` (compared in constant time).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | SIV key. Must not be `NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64. |
| `ad` | in | `const SSFAESSIVAD_t *` | The same components, in the same order, as at encryption. May be `NULL` only when `adCount` is 0. |
| `adCount` | in | `size_t` | Number of components, 0 to `SSF_AESSIV_MAX_AD`. |
| `ct` | in | `const uint8_t *` | Ciphertext. May be `NULL` only when `ctLen` is 0. |
| `ctLen` | in | `size_t` | Ciphertext length. May be 0. |
| `v` | in | `const uint8_t *` | Received `V`, `SSF_AESSIV_V_SIZE` bytes. Must not be `NULL`. |
| `pt` | out | `uint8_t *` | Receives `ctLen` bytes of plaintext; zeroized on failure. May equal `ct`. May be `NULL` only when `ctLen` is 0. |
| `ptSize` | in | `size_t` | Size of `pt`; at least `ctLen`. |

**Returns:** `true` if authentic (`pt` holds the plaintext). `false` otherwise (`pt[0 .. ctLen)`
is all zero).

<a id="ex-oneshot"></a>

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
                  const uint8_t *pt, size_t ptLen, uint8_t *v);
```

Computes `V = S2V(K1, AD..., pt)` without encrypting. The result equals the `v` that
`SSFAESSIVEncrypt()` outputs for the same inputs.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const uint8_t *` | SIV key. Must not be `NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64. |
| `ad` | in | `const SSFAESSIVAD_t *` | Associated data components. May be `NULL` only when `adCount` is 0. |
| `adCount` | in | `size_t` | Number of components, 0 to `SSF_AESSIV_MAX_AD`. |
| `pt` | in | `const uint8_t *` | Plaintext. May be `NULL` only when `ptLen` is 0. |
| `ptLen` | in | `size_t` | Plaintext length. May be 0. |
| `v` | out | `uint8_t *` | Receives `V`, `SSF_AESSIV_V_SIZE` bytes. Must not be `NULL`. |

**Returns:** Nothing.

<a id="ex-tag"></a>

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

Starts a CTR stream under K2 from `Q(v)`. With `v` from `SSFAESSIVTag()`, the stream produces
the same ciphertext as `SSFAESSIVEncrypt()`. See [Streaming usage](#streaming-usage).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFAESSIVCTRContext_t *` | Context to start. Must not be `NULL` and must not be live (zero-initialize it, or `CTRDeInit` it first). |
| `key` | in | `const uint8_t *` | SIV key. Must not be `NULL`. |
| `keyLen` | in | `size_t` | 32, 48 or 64. |
| `v` | in | `const uint8_t *` | `V`, `SSF_AESSIV_V_SIZE` bytes. Must not be `NULL`. |

**Returns:** Nothing.

<a id="ssfaessivctrcrypt"></a>

### [↑](#functions) [`void SSFAESSIVCTRCrypt()`](#functions)

```c
void SSFAESSIVCTRCrypt(SSFAESSIVCTRContext_t *ctx, const uint8_t *in, uint8_t *out,
                       size_t len);
```

Encrypts the next `len` bytes of the stream. Chunks may be any size. The stream authenticates
nothing: run over ciphertext it returns plaintext that is unauthenticated until
`SSFAESSIVTag()` over all of it equals the received `V`; see
[Streaming usage](#streaming-usage). Prefer `SSFAESSIVDecrypt()` for decryption.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in/out | `SSFAESSIVCTRContext_t *` | Live context. |
| `in` | in | `const uint8_t *` | Input bytes. May be `NULL` only when `len` is 0. |
| `out` | out | `uint8_t *` | Output bytes. May equal `in`. May be `NULL` only when `len` is 0. |
| `len` | in | `size_t` | Number of bytes. May be 0. |

**Returns:** Nothing.

<a id="ssfaessivctrdeinit"></a>

### [↑](#functions) [`void SSFAESSIVCTRDeInit()`](#functions)

```c
void SSFAESSIVCTRDeInit(SSFAESSIVCTRContext_t *ctx);
```

Zeroizes a live CTR stream context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in/out | `SSFAESSIVCTRContext_t *` | Live context; all zero on return. |

**Returns:** Nothing.
