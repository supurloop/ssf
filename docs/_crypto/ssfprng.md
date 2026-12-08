# ssfprng — Pseudo Random Number Generator

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Cryptographically secure capable PRNG based on AES in a NIST SP 800-90A CTR_DRBG-style
construction with a 128-bit (AES-128) or 256-bit (AES-256) seed, selected at build time; see
[Configuration](#configuration).

Each call to `SSFPRNGGetRandom()` internally encrypts a monotonically increasing 64-bit counter
(zero-padded to 128 bits) with the current key as the AES key, producing up to 16 bytes of
pseudo-random output. After emitting output the call performs a CTR_DRBG-style Update (re-key): it
derives a fresh AES key by encrypting a domain-separated block under the current key and overwrites
the context key with it, destroying the key that produced the returned bytes. This gives
**backtracking resistance** — a later compromise of the PRNG context cannot recover previously
returned output — so the generator is no longer a fixed-key CTR keystream. The construction remains
deterministic for a given seed (the same seed produces the same output stream on every host), and
the counter advances by one per call. Security depends entirely on the quality of the entropy
supplied to `SSFPRNGInitContext()`.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfprng.h -->

<a id="dependencies"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaes`](ssfaes.md) — AES block cipher used internally

<a id="notes"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Notes

- **Timing attack warning — seed recovery, not just per-call leakage.** This implementation
  uses the timing-attack-vulnerable [`ssfaes`](ssfaes.md) block cipher with the entropy as
  the AES key. In an ordinary AES use, recovering the key via timing observation
  compromises only the message protected with that key. Here, **the AES key IS the PRNG
  state**: an attacker who recovers the current key from timing observations can predict every
  future PRNG output (the key and counter evolve deterministically, so the forward keystream is
  reproducible), and any keys, nonces, IVs, or other secrets the higher-level code derives from
  current or future PRNG output become predictable. Output produced before the recovered key is
  still protected by the per-call re-key (backtracking resistance), but that does not lessen the
  exposure of all subsequent output. Do not use in
  environments where an attacker can observe precise execution times unless the consuming
  application is explicitly designed to tolerate seed-recovery (e.g., one-shot use with
  immediate re-seed from a fresh entropy source).
- Cryptographic security depends entirely on the quality of the entropy provided to
  `SSFPRNGInitContext()`. Weak or predictable entropy produces weak output.
- Each `SSFPRNGGetRandom()` call performs a CTR_DRBG-style re-key after producing output: it
  derives a new AES key under the current key from a domain-separated block and overwrites the
  seed stored in the context. The key that generated the returned bytes is destroyed, providing
  **backtracking resistance** — a later compromise of the context cannot reconstruct previously
  returned output. The generator is therefore no longer a fixed-key CTR stream, though it remains
  fully deterministic for a given initial seed.
- Each `SSFPRNGGetRandom()` call advances the internal counter by one regardless of `randomSize`;
  unused bytes from the AES block are discarded.
- The counter starts at zero after `SSFPRNGInitContext()` / `SSFPRNGReInitContext()` and enters the
  AES input as a big-endian 64-bit value, so a given seed yields the same byte stream on little-
  and big-endian hosts. For the seed whose byte `i` is `i`, the first two 16-byte outputs are
  `c6a13b37878f5b826f4f8162a1c8d879` and `b6d3903fa2a87a2d49758c7fac6791f7` with a 128-bit key
  (seed `00 … 0F`), and `f29000b62a499fd0a9f39a6add2e7780` and
  `869ce1c4dcb5478dd831db73c7b2f20d` with a 256-bit key (seed `00 … 1F`). (Before 2026-11-18
  the key was always AES-128 and the counter started at the negated first 8 seed bytes in host
  byte order, so seeded output streams from earlier versions differ.)
- After each output block the key is replaced by one AES block per 16 key bytes under the
  current key, with separator byte `0x01` (and `0x02` for the second half of a 256-bit key) in
  place of the output block's `0x00`.
- Re-seed with `SSFPRNGReInitContext()` when there is concern about the 64-bit counter eventually
  exhausting its period or when fresh entropy becomes available.
- **Re-seeding replaces the state; it does not mix.** `SSFPRNGReInitContext()` is an alias for
  `SSFPRNGInitContext()`: the new entropy becomes the AES key outright and the counter restarts
  at zero, discarding the previous key. This differs from an SP 800-90A reseed, which combines
  the old state with the new input. The consequence is that every reseed must supply
  full-strength entropy: reseeding from a source that is weak, stuck or attacker-influenced
  throws away whatever strength the earlier seed provided, rather than adding to it. If your
  entropy source can degrade, check its health before reseeding (or keep the existing context)
  rather than reseeding unconditionally. The behaviour is deliberate so that a given seed always
  reproduces the same output stream (AUDIT2 PRNG-3).
- The PRNG is not thread-safe; use separate contexts per thread or protect access with a mutex.
- Call `SSFPRNGDeInitContext()` when finished to clear the seed material from memory.

<a id="configuration"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Configuration

Options live in [`_opt/ssfprng_opt.h`](../../_opt/ssfprng_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| `SSF_PRNG_CONFIG_KEY_BITS` | `128` | Requested AES key (and seed) size, `128` or `256`. A minimum, not a cap: the effective size `SSF_PRNG_KEY_BITS` is forced to `256` whenever `SSF_EC_CONFIG_ENABLE_P384` or `SSF_RSA_CONFIG_ENABLE_4096` is `1`, because P-384 (192-bit strength) and RSA-4096 (~152-bit) key generation draw every key byte from this PRNG and need more than 128 bits of seed entropy. Both of those default to `1`, so the default build uses `256`. |

`SSF_PRNG_ENTROPY_SIZE` follows the effective key size (16 or 32 bytes), so always size seed
buffers with the macro rather than a literal. A 256-bit key costs about twice the per-call time
of a 128-bit key (three AES-256 block encryptions instead of two AES-128 ones), 16 more bytes of
context, and 32 rather than 16 bytes from the platform entropy source per seed.

<a id="resources"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 360–390 B | — | 510–530 B | — |

- **Flash and Peak Stack:** `SSF_PRNG_CONFIG_KEY_BITS` 256 (forced by P-384 or RSA-4096) adds about 24 B of code and 16 B of stack over 128.

<a id="api-summary"></a>

## [↑](#ssfprng--pseudo-random-number-generator) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-prng-key-bits"></a>`SSF_PRNG_KEY_BITS` | Constant | Effective AES key size, `128` or `256` (see [Configuration](#configuration)) |
| <a id="ssf-prng-entropy-size"></a>`SSF_PRNG_ENTROPY_SIZE` | Constant | `SSF_PRNG_KEY_BITS / 8` (16 or 32) — required size in bytes of the entropy buffer passed to `SSFPRNGInitContext()` and `SSFPRNGReInitContext()` |
| <a id="ssf-prng-random-max-size"></a>`SSF_PRNG_RANDOM_MAX_SIZE` | Constant | `16` — maximum number of bytes that can be requested in a single `SSFPRNGGetRandom()` call |
| <a id="ssfprngcontext-t"></a>`SSFPRNGContext_t` | Struct | PRNG context holding the entropy seed, internal counter, and state marker. Treat as opaque; pass by pointer to all API functions. |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-init) | [`void SSFPRNGInitContext(context, entropy, entropyLen)`](#ssfprnginitcontext) | Initialize a PRNG context with `SSF_PRNG_ENTROPY_SIZE` bytes of entropy |
| [e.g.](#ex-reinit) | [`void SSFPRNGReInitContext(context, entropy, entropyLen)`](#ssfprngreinitcontext) | Re-seed an existing context with fresh entropy (alias for `SSFPRNGInitContext`) |
| [e.g.](#ex-deinit) | [`void SSFPRNGDeInitContext(context)`](#ssfprngdeinitcontext) | De-initialize a context and clear its internal state |
| [e.g.](#ex-getrandom) | [`void SSFPRNGGetRandom(context, random, randomSize)`](#ssfprnggetrandom) | Generate 1–16 bytes of pseudo-random data |

<a id="function-reference"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Function Reference

<a id="ssfprnginitcontext"></a>

### [↑](#functions) [`void SSFPRNGInitContext()`](#functions)

```c
void SSFPRNGInitContext(SSFPRNGContext_t *context, const uint8_t *entropy, size_t entropyLen);
```

Initializes a PRNG context using `entropy` as the AES key (128 or 256 bits) and resets the internal counter
to zero. May also be called on an already-initialized context to re-seed it; the behaviour is
identical to [`SSFPRNGReInitContext()`](#ssfprngreinitcontext). After this call the context is
ready for use with `SSFPRNGGetRandom()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFPRNGContext_t *` | Pointer to the context to initialize. Must not be `NULL`. |
| `entropy` | in | `const uint8_t *` | Pointer to [`SSF_PRNG_ENTROPY_SIZE`](#ssf-prng-entropy-size) (16 or 32) bytes of entropy. Must not be `NULL`. The quality of the PRNG output depends entirely on the quality of this data. |
| `entropyLen` | in | `size_t` | Must equal [`SSF_PRNG_ENTROPY_SIZE`](#ssf-prng-entropy-size) (16 or 32). |

**Returns:** Nothing.

<a id="ex-init"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t         entropy[SSF_PRNG_ENTROPY_SIZE] = { 0 };
SSFPRNGContext_t ctx;

/* Obtain SSF_PRNG_ENTROPY_SIZE bytes of true entropy from a hardware source */
/* entropy <--- hardware RNG or other true entropy source */

SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));
/* ctx is ready; call SSFPRNGGetRandom() to produce random bytes */
```

---

<a id="ssfprngreinitcontext"></a>

### [↑](#functions) [`void SSFPRNGReInitContext()`](#functions)

```c
#define SSFPRNGReInitContext SSFPRNGInitContext
```

Alias for [`SSFPRNGInitContext()`](#ssfprnginitcontext). Re-seeds an existing context with fresh
entropy and resets the internal counter. Functionally identical to `SSFPRNGInitContext()`; the
separate name improves readability at re-seed call sites. Parameters and return value are the same
as [`SSFPRNGInitContext()`](#ssfprnginitcontext).

<a id="ex-reinit"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t         entropy[SSF_PRNG_ENTROPY_SIZE] = { 0 };
SSFPRNGContext_t ctx;

/* entropy <--- hardware RNG */
SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));

/* ... generate many random values ... */

/* Re-seed with fresh entropy to reset the counter and update the key */
/* entropy <--- hardware RNG */
SSFPRNGReInitContext(&ctx, entropy, sizeof(entropy));
/* ctx counter reset to zero; subsequent calls use the new seed */
```

---

<a id="ssfprngdeinitcontext"></a>

### [↑](#functions) [`void SSFPRNGDeInitContext()`](#functions)

```c
void SSFPRNGDeInitContext(SSFPRNGContext_t *context);
```

De-initializes a PRNG context, zeroing the entropy seed, counter, and state marker. Call this
when the context is no longer needed so that seed material does not remain in memory. After this
call, `SSFPRNGGetRandom()` must not be used until `SSFPRNGInitContext()` is called again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFPRNGContext_t *` | Pointer to an initialized context to de-initialize. Must not be `NULL`. |

**Returns:** Nothing.

<a id="ex-deinit"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t         entropy[SSF_PRNG_ENTROPY_SIZE] = { 0 };
SSFPRNGContext_t ctx;

/* entropy <--- hardware RNG */
SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));
/* ... use ctx ... */
SSFPRNGDeInitContext(&ctx);
/* ctx internal state zeroed; entropy seed no longer in memory */
```

---

<a id="ssfprnggetrandom"></a>

### [↑](#functions) [`void SSFPRNGGetRandom()`](#functions)

```c
void SSFPRNGGetRandom(SSFPRNGContext_t *context, uint8_t *random, size_t randomSize);
```

Generates `randomSize` pseudo-random bytes into `random`. Internally, encrypts the current 64-bit
counter (big-endian, zero-padded to 128 bits) with the current key as the AES key and writes the first
`randomSize` bytes of the result to `random`. It then performs a CTR_DRBG-style Update: a fresh AES
key is derived by encrypting a domain-separated block under the current key, that key overwrites the
seed stored in the context, and the counter is incremented. Destroying the key that produced the
output gives backtracking resistance — a later compromise of the context cannot recover previously
returned bytes. Unused bytes from the AES block are discarded; the counter always advances by one
per call.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFPRNGContext_t *` | Pointer to an initialized context. Must not be `NULL`. |
| `random` | out | `uint8_t *` | Buffer receiving the pseudo-random bytes. Must not be `NULL`. |
| `randomSize` | in | `size_t` | Number of bytes to generate. Must be between `1` and [`SSF_PRNG_RANDOM_MAX_SIZE`](#ssf-prng-random-max-size) (16) inclusive. |

**Returns:** Nothing.

<a id="ex-getrandom"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t         entropy[SSF_PRNG_ENTROPY_SIZE] = { 0 };
SSFPRNGContext_t ctx;
uint8_t random16[SSF_PRNG_RANDOM_MAX_SIZE];
uint8_t random8[8];
uint8_t random1[1];

/* entropy <--- hardware RNG */
SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));

/* Generate a full 16-byte block */
SSFPRNGGetRandom(&ctx, random16, sizeof(random16));

/* Generate any size from 1 to SSF_PRNG_RANDOM_MAX_SIZE; counter advances by 1 each call */
SSFPRNGGetRandom(&ctx, random8, sizeof(random8));
SSFPRNGGetRandom(&ctx, random1, sizeof(random1));

SSFPRNGDeInitContext(&ctx);
```
