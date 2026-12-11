# ssfprng — Pseudo Random Number Generator

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Fast-key-erasure AES generator with a 128- or 256-bit seed. It is not an SP 800-90A DRBG: the
seed must be full entropy, as there is no derivation function. Each call re-keys after output, so
a later compromise of the context cannot recover earlier output (backtracking resistance).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfprng.h -->

<a id="dependencies"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfaes`](ssfaes.md) — block cipher

<a id="notes"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Notes

- **Seed with full-strength entropy.** Output is only as unpredictable as the seed.
- **Not timing-safe.** [`ssfaes`](ssfaes.md) is not constant time and its key is the PRNG state:
  an attacker who recovers it by timing predicts all later output. Do not use where execution time
  can be measured precisely.
- **Re-seeding mixes.** [`SSFPRNGReInitContext()`](#ssfprngreinitcontext) keys from both the old
  key and the new entropy, so output stays unpredictable if either is secret; it restarts the
  counter. [`SSFPRNGInitContext()`](#ssfprnginitcontext) instead replaces the state. Reseed when
  fresh entropy is available or the 64-bit counter nears its end.
- Each call encrypts the counter (big-endian 64 bits, zero-padded) under the key, returns the
  first `randomSize` bytes, then replaces the key with one AES block per 16 key bytes under the
  old key (separator byte `0x01`, then `0x02`, in place of the first padding byte), and advances
  the counter by one. Output is the same on every host for a given seed.
- Known answer, seed byte `i` = `i`: first two outputs `c6a13b37878f5b826f4f8162a1c8d879`,
  `b6d3903fa2a87a2d49758c7fac6791f7` (128-bit); `f29000b62a499fd0a9f39a6add2e7780`,
  `869ce1c4dcb5478dd831db73c7b2f20d` (256-bit).
- Not thread-safe: use one context per thread or a mutex.

<a id="configuration"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Configuration

Options live in [`_opt/ssfprng_opt.h`](../../_opt/ssfprng_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| `SSF_PRNG_CONFIG_KEY_BITS` | `128` | Minimum key (seed) size, `128` or `256`. The effective [`SSF_PRNG_KEY_BITS`](#ssf-prng-key-bits) is forced to `256` when `SSF_EC_CONFIG_ENABLE_P384` or `SSF_RSA_CONFIG_ENABLE_4096` is `1` (both default on), since their key generation needs more than 128 bits of seed. 256 costs about twice the time per call, 16 B more context and a 32-byte seed. |

<a id="resources"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 360–390 B | — | 510–530 B | — |

- **Flash and Peak Stack:** `SSF_PRNG_CONFIG_KEY_BITS` 256 (forced by P-384 or RSA-4096) adds about 24 B of code and 16 B of stack over 128.

<a id="api-summary"></a>

## [↑](#ssfprng--pseudo-random-number-generator) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFPRNGInitContext(context, entropy, entropyLen)`](#ssfprnginitcontext) | Seed a context |
| [`void SSFPRNGReInitContext(context, entropy, entropyLen)`](#ssfprngreinitcontext) | Re-seed a context, mixing in the old key |
| [`void SSFPRNGDeInitContext(context)`](#ssfprngdeinitcontext) | Wipe a context |
| [`void SSFPRNGGetRandom(context, randomOut, randomSize)`](#ssfprnggetrandom) | Get 1–16 random bytes |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-prng-key-bits"></a>`SSF_PRNG_KEY_BITS` | Constant | Effective key size, `128` or `256` ([Configuration](#configuration)) |
| <a id="ssf-prng-entropy-size"></a>`SSF_PRNG_ENTROPY_SIZE` | Constant | Seed size in bytes, `SSF_PRNG_KEY_BITS / 8` (16 or 32); size seed buffers with it, not a literal |
| <a id="ssf-prng-random-max-size"></a>`SSF_PRNG_RANDOM_MAX_SIZE` | Constant | `16` — most bytes per `SSFPRNGGetRandom()` call |
| <a id="ssfprngcontext-t"></a>`SSFPRNGContext_t` | Struct | PRNG context; opaque |

<a id="function-reference"></a>

## [↑](#ssfprng--pseudo-random-number-generator) Function Reference

<a id="ssfprnginitcontext"></a>

### [↑](#functions) [`void SSFPRNGInitContext()`](#functions)

```c
void SSFPRNGInitContext(SSFPRNGContext_t *context, const uint8_t *entropy, size_t entropyLen);
```

Makes `entropy` the AES key and sets the counter to zero. Called again, it discards the old
state; to keep it, use [`SSFPRNGReInitContext()`](#ssfprngreinitcontext).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFPRNGContext_t *` | Context. Non-`NULL`. |
| `entropy` | in | `const uint8_t *` | Seed. Non-`NULL`. |
| `entropyLen` | in | `size_t` | Must equal [`SSF_PRNG_ENTROPY_SIZE`](#ssf-prng-entropy-size) |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t         entropy[SSF_PRNG_ENTROPY_SIZE] = { 0 };
SSFPRNGContext_t ctx;

/* entropy <--- hardware RNG or other true entropy source */
SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));
```

---

<a id="ssfprngreinitcontext"></a>

### [↑](#functions) [`void SSFPRNGReInitContext()`](#functions)

```c
void SSFPRNGReInitContext(SSFPRNGContext_t *context, const uint8_t *entropy, size_t entropyLen);
```

Re-seeds an initialized context: each 16-byte key block becomes AES under the old key of
(big-endian counter, separator `0x03` then `0x04`, zeros) XOR the matching block of `entropy`.
The counter restarts at zero.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFPRNGContext_t *` | Initialized context. Non-`NULL`. |
| `entropy` | in | `const uint8_t *` | Fresh seed. Non-`NULL`. |
| `entropyLen` | in | `size_t` | Must equal [`SSF_PRNG_ENTROPY_SIZE`](#ssf-prng-entropy-size) |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t         entropy[SSF_PRNG_ENTROPY_SIZE] = { 0 };
SSFPRNGContext_t ctx;

/* entropy <--- hardware RNG */
SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));

/* ... generate many random values ... */

/* entropy <--- hardware RNG */
SSFPRNGReInitContext(&ctx, entropy, sizeof(entropy));
```

---

<a id="ssfprngdeinitcontext"></a>

### [↑](#functions) [`void SSFPRNGDeInitContext()`](#functions)

```c
void SSFPRNGDeInitContext(SSFPRNGContext_t *context);
```

Securely zeroes the context. Call it when done, so no key material stays in memory.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFPRNGContext_t *` | Initialized context. Non-`NULL`. |

**Returns:** nothing.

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
```

---

<a id="ssfprnggetrandom"></a>

### [↑](#functions) [`void SSFPRNGGetRandom()`](#functions)

```c
void SSFPRNGGetRandom(SSFPRNGContext_t *context, uint8_t *randomOut, size_t randomSize);
```

Writes `randomSize` random bytes, then re-keys. Each call uses one AES block of output; bytes
beyond `randomSize` are discarded.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFPRNGContext_t *` | Initialized context. Non-`NULL`. |
| `randomOut` | out | `uint8_t *` | Random bytes. Non-`NULL`. |
| `randomSize` | in | `size_t` | `1` to [`SSF_PRNG_RANDOM_MAX_SIZE`](#ssf-prng-random-max-size) |

**Returns:** nothing.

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

SSFPRNGGetRandom(&ctx, random16, sizeof(random16));
SSFPRNGGetRandom(&ctx, random8, sizeof(random8));
SSFPRNGGetRandom(&ctx, random1, sizeof(random1));

SSFPRNGDeInitContext(&ctx);
```
