# ssfmlkem — ML-KEM key encapsulation

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

ML-KEM (FIPS 203) post-quantum key encapsulation, ML-KEM-512/768/1024, with the FIPS 203
section 7 input checks. The receiver publishes an encapsulation key `ek`; the sender
[encapsulates](#ssfmlkemencaps) to it and sends the ciphertext; the receiver
[decapsulates](#ssfmlkemdecaps) it to the same 32-byte shared secret.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<!-- doccheck: include ssfmlkem.h ssfhkdf.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Dependencies

- [`ssfport.h`](../../ssfport.h) — also the entropy source, `SSFPortGetEntropy()`
- [`ssfsha3`](ssfsha3.md) — the FIPS 203 hash functions
- [`ssfcrypt`](ssfcrypt.md) — `SSFCryptSecureZero()`

<a id="notes"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Notes

<a id="sets"></a>

| Set | Category | `ek` (bytes) | `dk` (bytes) | Ciphertext (bytes) | Shared secret (bytes) |
|-----|----------|--------------|--------------|--------------------|-----------------------|
| ML-KEM-512 | 1 (AES-128) | 800 | 1632 | 768 | 32 |
| ML-KEM-768 | 3 (AES-192) | 1184 | 2400 | 1088 | 32 |
| ML-KEM-1024 | 5 (AES-256) | 1568 | 3168 | 1568 | 32 |

- ML-KEM-768 is the usual choice (TLS X25519MLKEM768); CNSA 2.0 requires ML-KEM-1024. Both
  peers must use the same set; nothing in the keys or ciphertext identifies it.
- <a id="key-forms"></a>**Key forms:** [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) returns `ek` and
  the 64-byte seed d || z, which stands in for the decapsulation key; protect it as one.

  | Decapsulate with | Stored secret | ML-KEM-768 (Thumb-2) | Stack |
  |---|---|---|---|
  | Seed, [`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed) | 64 B | 5.0 M instructions | ~750 B more |
  | Expanded key, [`SSFMLKEMExpandKey()`](#ssfmlkemexpandkey) once, then [`SSFMLKEMDecaps()`](#ssfmlkemdecaps) | `dk` size | 2.8 M instructions | — |

- **Port `SSFPortGetEntropy()` to a real entropy source** (a TRNG or a seeded DRBG of at least
  the set's strength) before using `KeyGen` or `Encaps`; predictable values expose the key or
  the secret. Both return `false` if it fails.
- **Implicit rejection:** decapsulating a ciphertext not made for the key, including a
  tampered one, returns `true` with a pseudorandom key the sender cannot know. `true` does not
  mean the ciphertext was genuine; the protocol's first authenticated message detects it.
- The shared secret may be used directly as a key; derive further keys with an approved KDF
  such as [`ssfhkdf`](ssfhkdf.md). Combine with another key exchange only through a published
  combiner (SP 800-227), such as the TLS hybrid groups'.
- Peer input failing the section 7 checks gives `false`, never an assertion; every function
  that returns `false` zeroes its outputs first. The 7.1 key-pair consistency check is not
  provided.
- **Outputs must not overlap inputs or each other**; overlap is not detected. `Encaps` writing
  `c` over `ek` returns `true` with an unusable ciphertext.
- Constant time: no branch or division depends on secret data. This assumes a 32 × 32-bit
  multiply whose time does not depend on its operands: true of Cortex-M0+/M3/M4/M23/M33 and
  common hosts, not of ARM7TDMI/ARM9-class cores, the 68000 or some PowerPC cores. Cortex-M3 is
  safe here because ML-KEM needs no 64-bit product, the one whose time varies on that core.
- Each function wipes its stack workspace before returning; at `-O3` ssfsha3 can leave secret
  hash state on the freed stack below it ([ssfsha3 Notes](ssfsha3.md#notes)). The stack needed is
  set by the largest *enabled* set, so enable only the sets you need ([Resources](#resources)).
- Reentrant: no static state.
- **No DBC in per-coefficient and per-polynomial helpers:** `_SSFMLKEMSignMask`, `_SSFMLKEMDivQ`,
  `_SSFMLKEMReduce`, `_SSFMLKEMAdd`, `_SSFMLKEMSub`, `_SSFMLKEMMul`, `_SSFMLKEMCompress`,
  `_SSFMLKEMDecompress`, `_SSFMLKEMBaseCaseMultiplyAcc`, `_SSFMLKEMNTT`, `_SSFMLKEMInvNTT`,
  `_SSFMLKEMMultiplyNTTsAcc`, `_SSFMLKEMPolyAdd`, `_SSFMLKEMPolyCompress`,
  `_SSFMLKEMPolyDecompress`, `_SSFMLKEMByteEncode` and `_SSFMLKEMByteDecode` run once per
  coefficient or polynomial for callers that have already checked their parameters.
- Patents: NIST's 2022 license agreements cover FIPS 203 as standardized ([summary](https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/selected-algos-2022/nist-pqc-license-summary-and-excerpts.pdf)),
  so this module implements it exactly, with no pre-standard Kyber variants. Not legal advice;
  not a FIPS (CMVP) validation.

<a id="cost"></a>

### Cost

Thousands of instructions per call (qemu-arm, gcc `-Os`; Thumb-2 = Cortex-M4, ARMv6-M =
Cortex-M0+), with `ssfsha3`'s compact / fast permutation
(`SSF_SHA3_CONFIG_FAST_PERMUTATION`, [ssfsha3 Cost](ssfsha3.md#cost)):

| Set | KeyGen | ExpandKey | Encaps | Decaps | DecapsFromSeed | CheckEncapsKey | CheckDecapsKey |
|-----|--------|-----------|--------|--------|----------------|----------------|----------------|
| ML-KEM-512, Thumb-2 | 1,034 / 689 | 1,222 / 778 | 1,365 / 938 | 1,781 / 1,255 | 3,346 / 2,343 | 4.4 | 175 / 76 |
| ML-KEM-768, Thumb-2 | 1,668 / 1,109 | 1,950 / 1,243 | 2,204 / 1,480 | 2,788 / 1,916 | 5,048 / 3,518 | 6.6 | 261 / 113 |
| ML-KEM-1024, Thumb-2 | 2,671 / 1,733 | 3,046 / 1,911 | 3,342 / 2,191 | 4,097 / 2,748 | 7,557 / 5,139 | 8.7 | 348 / 150 |
| ML-KEM-512, ARMv6-M | 1,443 / 965 | 1,736 / 1,121 | 1,886 / 1,294 | 2,421 / 1,693 | 4,571 / 3,183 | 5.4 | 275 / 138 |
| ML-KEM-768, ARMv6-M | 2,308 / 1,534 | 2,747 / 1,768 | 3,053 / 2,051 | 3,810 / 2,604 | 6,857 / 4,740 | 8.1 | 411 / 206 |
| ML-KEM-1024, ARMv6-M | 3,722 / 2,424 | 4,305 / 2,735 | 4,660 / 3,066 | 5,643 / 3,776 | 10,350 / 7,004 | 10.8 | 547 / 274 |

x86-64 (gcc `-O2`, desktop CPU), microseconds per call, compact / fast:

| Set | KeyGen | ExpandKey | Encaps | Decaps | DecapsFromSeed | CheckEncapsKey | CheckDecapsKey |
|-----|--------|-----------|--------|--------|----------------|----------------|----------------|
| ML-KEM-512 | 29 / 17 | 32 / 17 | 37 / 21 | 47 / 29 | 88 / 52 | 0.1 | 4.6 / 1.1 |
| ML-KEM-768 | 48 / 29 | 53 / 27 | 59 / 34 | 75 / 44 | 134 / 80 | 0.2 | 6.9 / 1.6 |
| ML-KEM-1024 | 78 / 45 | 83 / 42 | 90 / 50 | 111 / 63 | 203 / 117 | 0.2 | 9.2 / 2.2 |

A whole ML-KEM-768 exchange (KeyGen, Encaps, DecapsFromSeed) is about 8.9 M instructions
(~55 ms at 168 MHz on Cortex-M4) with the compact permutation and 6.1 M (~37 ms) with the fast
one. The fast permutation costs about 1 KB more flash and 136–184 B more stack and takes about
a third off every operation; prefer it where ML-KEM runs often.

<a id="test-data"></a>

### Test data

- FIPS 203 spec-derived checks computed independently in the test (NTT, multiplication,
  encode/decode, sampling; reduction and Compress over every input), and round trips including
  every single-bit ciphertext flip.
- C2SP CCTV intermediate values (K-PKE steps), `modulus`, `strcmp`, `unluckysample` and the
  accumulated test.
- NIST ACVP keyGen, encapDecap and key-check vectors, in seed and expanded form
  ([`acvp_mlkem.h`](../../unittest/_crypto/acvp_mlkem.h)).
- Wycheproof `mlkem_<n>_test`, `_encaps_test`, `_keygen_seed_test` and
  `_semi_expanded_decaps_test` ([`wycheproof_mlkem.h`](../../unittest/_crypto/wycheproof_mlkem.h),
  [`cctv_mlkem.h`](../../unittest/_crypto/cctv_mlkem.h)).
- Sweeps of the section 7 checks and a simulated entropy failure.
- A libFuzzer harness ([`fuzz_mlkem`](../../unittest/tools/fuzz/README.md)): damaged ciphertexts
  and keys decapsulated and checked against OpenSSL and the section 7 checks.
- With OpenSSL linked: key generation, encapsulation and decapsulation against OpenSSL in both
  directions, 100 cases per set.
- Only the enabled sets are tested. ML-KEM-512 is off by default, so the default unit-test build
  does not run it; the `mlkem512` row of
  [`features.sh`](../../unittest/tools/config-matrix/features.sh) does.

<a id="configuration"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Configuration

Options are in [`_opt/ssfmlkem_opt.h`](../../_opt/ssfmlkem_opt.h). Enabling any set requires
`SSF_SHA3_CONFIG_ENABLE` `1`; with all three `0` the module compiles to nothing.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_MLKEM_CONFIG_ENABLE_512` | `0` | `1` builds ML-KEM-512. |
| `SSF_MLKEM_CONFIG_ENABLE_768` | `1` | `1` builds ML-KEM-768. |
| `SSF_MLKEM_CONFIG_ENABLE_1024` | `1` | `1` builds ML-KEM-1024; the largest enabled set sets the stack. |

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_MLKEM_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Define a
switch to `0` when compiling `ssfmlkem_ut.c` to leave out a vector source; sizes are added
test-object size (Cortex-M4, `-Os`, default sets).

| Option | Default | Adds | What it runs |
|--------|---------|------|--------------|
| `SSF_MLKEM_UT_CCTV_INTERMEDIATE` | `1` | ~70 KB | CCTV intermediate values |
| `SSF_MLKEM_UT_ACVP` | `1` | ~943 KB | NIST ACVP vectors |
| `SSF_MLKEM_UT_WYCHEPROOF` | `1` | ~1.3 MB | Wycheproof vectors |
| `SSF_MLKEM_UT_CCTV` | `1` | ~30 KB | CCTV modulus, strcmp and unluckysample |
| `SSF_MLKEM_UT_ACCUMULATED_COUNT` | `1000` | ~1 KB | CCTV accumulated cases per set: `0`, `1000` or `10000` (~0.7 s / 7.3 s on a PC) |

<a id="resources"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.6–4.7 KB | — | 3.8–5.0 KB | — |

- **Peak Stack** is [`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed) and depends on the
  largest enabled set: 3.8 KB (512), 4.3 KB (768), 4.8 KB (1024); the fast SHA-3 permutation
  adds 136 B. Other functions need about 750 B less; the check functions under 650 B.
- Cortex-M0+: flash 4,958–5,018 B; stack within 16 B of Cortex-M4 (56 B more with the fast
  permutation). Speed is in [Cost](#cost).

<a id="api-summary"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFMLKEMKeyGen(p, ekOut, ekSize, seedOut[64])`](#ssfmlkemkeygen) | New key pair: `ekOut` and the seed |
| [`void SSFMLKEMExpandKey(p, seed[64], ekOut, ekSize, dkOut, dkSize)`](#ssfmlkemexpandkey) | Seed to `ekOut` and expanded `dkOut` |
| [`bool SSFMLKEMEncaps(p, ek, ekLen, cOut, cSize, keyOut[32])`](#ssfmlkemencaps) | Sender: shared secret and ciphertext |
| [`bool SSFMLKEMDecaps(p, dk, dkLen, c, cLen, keyOut[32])`](#ssfmlkemdecaps) | Receiver, with the expanded key |
| [`bool SSFMLKEMDecapsFromSeed(p, seed[64], c, cLen, keyOut[32])`](#ssfmlkemdecapsfromseed) | Receiver, with the seed |
| [`bool SSFMLKEMCheckEncapsKey(p, ek, ekLen)`](#ssfmlkemcheckencapskey) | FIPS 203 7.2 check of `ek` |
| [`bool SSFMLKEMCheckDecapsKey(p, dk, dkLen)`](#ssfmlkemcheckdecapskey) | FIPS 203 7.3 check of `dk` |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_MLKEM_N` | Constant | `256` — coefficients per polynomial |
| `SSF_MLKEM_Q` | Constant | `3329` — the modulus q |
| <a id="ssf-mlkem-seed-size"></a>`SSF_MLKEM_SEED_SIZE` | Constant | `64` — seed d \|\| z |
| <a id="ssf-mlkem-shared-size"></a>`SSF_MLKEM_SHARED_SIZE` | Constant | `32` — shared secret |
| `SSF_MLKEM_512_EK_SIZE` / `_768_` / `_1024_` | Constant | `ek` size ([sets](#sets)) |
| `SSF_MLKEM_512_DK_SIZE` / `_768_` / `_1024_` | Constant | Expanded `dk` size ([sets](#sets)) |
| `SSF_MLKEM_512_CT_SIZE` / `_768_` / `_1024_` | Constant | Ciphertext size ([sets](#sets)) |
| <a id="ssfmlkemparam-t"></a>`SSFMLKEMParam_t` | Enum | `SSF_MLKEM_PARAM_512`, `_768`, `_1024`; only [enabled](#configuration) sets |

<a id="usage-examples"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Usage Examples

<a id="ex-exchange"></a>

### A complete exchange

Both sides in one place; the receiver keeps only the seed, and the secret goes through
[`ssfhkdf`](ssfhkdf.md).

<!-- doccheck: body -->
```c
/* Receiver: keep seed secret, send ek */
uint8_t seed[SSF_MLKEM_SEED_SIZE];
uint8_t ek[SSF_MLKEM_768_EK_SIZE];

if (!SSFMLKEMKeyGen(SSF_MLKEM_PARAM_768, ek, sizeof(ek), seed)) return; /* No entropy */

/* Sender: encapsulate to ek, send c */
uint8_t c[SSF_MLKEM_768_CT_SIZE];
uint8_t senderSecret[SSF_MLKEM_SHARED_SIZE];

if (!SSFMLKEMEncaps(SSF_MLKEM_PARAM_768, ek, sizeof(ek), c, sizeof(c), senderSecret))
{
    return; /* ek malformed (or no entropy) */
}

/* Receiver: decapsulate c with the seed */
uint8_t receiverSecret[SSF_MLKEM_SHARED_SIZE];

if (!SSFMLKEMDecapsFromSeed(SSF_MLKEM_PARAM_768, seed, c, sizeof(c), receiverSecret))
{
    return; /* c has the wrong length */
}
/* receiverSecret equals senderSecret unless c was altered */

uint8_t sessionKeys[64];

SSFHKDF(SSF_HMAC_HASH_SHA256, NULL, 0, receiverSecret, sizeof(receiverSecret),
        (const uint8_t *)"example session keys", 20, sessionKeys, sizeof(sessionKeys));
SSFCryptSecureZero(receiverSecret, sizeof(receiverSecret));
SSFCryptSecureZero(senderSecret, sizeof(senderSecret));
```

<a id="ex-expanded"></a>

### Keeping the expanded key

Expand the seed once and keep `dk`; each decapsulation then costs about 45% less
([Key forms](#key-forms)).

<!-- doccheck: body -->
```c
static uint8_t dk[SSF_MLKEM_768_DK_SIZE];   /* Secret */
uint8_t seed[SSF_MLKEM_SEED_SIZE];
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
uint8_t c[SSF_MLKEM_768_CT_SIZE];
uint8_t senderSecret[SSF_MLKEM_SHARED_SIZE];
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (!SSFMLKEMKeyGen(SSF_MLKEM_PARAM_768, ek, sizeof(ek), seed)) return;

SSFMLKEMExpandKey(SSF_MLKEM_PARAM_768, seed, ek, sizeof(ek), dk, sizeof(dk));
SSFCryptSecureZero(seed, sizeof(seed));

if (!SSFMLKEMEncaps(SSF_MLKEM_PARAM_768, ek, sizeof(ek), c, sizeof(c), senderSecret)) return;

if (SSFMLKEMDecaps(SSF_MLKEM_PARAM_768, dk, sizeof(dk), c, sizeof(c), secret))
{
    /* secret equals senderSecret */
}
SSFCryptSecureZero(dk, sizeof(dk));
```

<a id="function-reference"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Function Reference

In every function `p` must be an [enabled](#configuration) set and every pointer non-`NULL`
(`SSF_REQUIRE`). An output `Size` must be at least the [set's size](#sets) (traps otherwise);
only that many bytes are written. An input `Len` from the peer must equal the set's size, or
the function returns `false`.

<a id="ssfmlkemkeygen"></a>

### [↑](#functions) [`bool SSFMLKEMKeyGen()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMKeyGen(SSFMLKEMParam_t p, uint8_t *ekOut, size_t ekSize,
                    uint8_t seedOut[SSF_MLKEM_SEED_SIZE]);
```

Generates a key pair (FIPS 203 Algorithm 19) from a seed drawn from `SSFPortGetEntropy()`. The
seed is the decapsulation key ([Key forms](#key-forms)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set |
| `ekOut` | out | `uint8_t *` | Encapsulation key. Public. |
| `ekSize` | in | `size_t` | Size of `ekOut` |
| `seedOut` | out | `uint8_t[64]` | Seed d \|\| z. Secret; wipe when done. |

**Returns:** `true`; `false`, with `ekOut` and `seedOut` zeroed, if the entropy source fails.

**Example:**

<!-- doccheck: body -->
```c
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
uint8_t seed[SSF_MLKEM_SEED_SIZE];

if (SSFMLKEMKeyGen(SSF_MLKEM_PARAM_768, ek, sizeof(ek), seed))
{
    /* Store seed in secure storage; publish ek */
}
else
{
    /* No entropy */
}
```

---

<a id="ssfmlkemexpandkey"></a>

### [↑](#functions) [`void SSFMLKEMExpandKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
void SSFMLKEMExpandKey(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE], uint8_t *ekOut,
                       size_t ekSize, uint8_t *dkOut, size_t dkSize);
```

Deterministically expands a seed to `ekOut` and the FIPS 203 decapsulation key
dkPKE \|\| ek \|\| H(ek) \|\| z (Algorithm 16), the form other implementations use. `ekOut` equals
the one `KeyGen` returned.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set |
| `seed` | in | `const uint8_t[64]` | Seed d \|\| z |
| `ekOut` | out | `uint8_t *` | Encapsulation key |
| `ekSize` | in | `size_t` | Size of `ekOut` |
| `dkOut` | out | `uint8_t *` | Expanded decapsulation key. Secret. |
| `dkSize` | in | `size_t` | Size of `dkOut` |

**Returns:** nothing; it cannot fail.

**Example:**

<!-- doccheck: body -->
```c
uint8_t seed[SSF_MLKEM_SEED_SIZE] = { 0 };   /* In practice: the stored seed */
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
uint8_t dk[SSF_MLKEM_768_DK_SIZE];

SSFMLKEMExpandKey(SSF_MLKEM_PARAM_768, seed, ek, sizeof(ek), dk, sizeof(dk));
/* ... SSFMLKEMDecaps() with dk ... */
SSFCryptSecureZero(dk, sizeof(dk));
```

---

<a id="ssfmlkemencaps"></a>

### [↑](#functions) [`bool SSFMLKEMEncaps()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMEncaps(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen, uint8_t *cOut,
                    size_t cSize, uint8_t keyOut[SSF_MLKEM_SHARED_SIZE]);
```

Sender side (Algorithm 20): checks `ek` (7.2), draws 32 random bytes, and writes the shared
secret and the ciphertext for the owner of `ek`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set |
| `ek` | in | `const uint8_t *` | Peer's encapsulation key |
| `ekLen` | in | `size_t` | Length of `ek` |
| `cOut` | out | `uint8_t *` | Ciphertext to send. Must not overlap `ek`. |
| `cSize` | in | `size_t` | Size of `cOut` |
| `keyOut` | out | `uint8_t[32]` | Shared secret. Secret. |

**Returns:** `true`; `false`, with `cOut` and `keyOut` zeroed, if `ek` fails the check or the
entropy source fails.

**Example:**

<!-- doccheck: body -->
```c
uint8_t peerEk[SSF_MLKEM_1024_EK_SIZE] = { 0 };   /* In practice: received from the peer */
uint8_t c[SSF_MLKEM_1024_CT_SIZE];
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (SSFMLKEMEncaps(SSF_MLKEM_PARAM_1024, peerEk, sizeof(peerEk), c, sizeof(c), secret))
{
    /* Send c; use secret, then wipe it */
    SSFCryptSecureZero(secret, sizeof(secret));
}
else
{
    /* Malformed ek (or no entropy): abort */
}
```

---

<a id="ssfmlkemdecaps"></a>

### [↑](#functions) [`bool SSFMLKEMDecaps()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMDecaps(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen, const uint8_t *c,
                    size_t cLen, uint8_t keyOut[SSF_MLKEM_SHARED_SIZE]);
```

Receiver side with the expanded key (Algorithm 21), after the 7.3 checks (lengths and the H(ek)
in `dk`). A ciphertext not made for this key still returns `true`
([implicit rejection](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set |
| `dk` | in | `const uint8_t *` | Expanded decapsulation key (from `ExpandKey` or another FIPS 203 implementation) |
| `dkLen` | in | `size_t` | Length of `dk` |
| `c` | in | `const uint8_t *` | Received ciphertext |
| `cLen` | in | `size_t` | Length of `c` |
| `keyOut` | out | `uint8_t[32]` | Shared secret (or the rejection key). Secret. |

**Returns:** `true`; `false`, with `keyOut` zeroed, if `c` or `dk` fails the 7.3 checks.

**Example:** see also [Keeping the expanded key](#ex-expanded).

<!-- doccheck: body -->
```c
static uint8_t dk[SSF_MLKEM_768_DK_SIZE];      /* From SSFMLKEMExpandKey() */
uint8_t c[SSF_MLKEM_768_CT_SIZE] = { 0 };      /* In practice: received from the sender */
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (SSFMLKEMDecaps(SSF_MLKEM_PARAM_768, dk, sizeof(dk), c, sizeof(c), secret))
{
    /* Use secret, then wipe it */
    SSFCryptSecureZero(secret, sizeof(secret));
}
else
{
    /* c or dk malformed (here: dk never expanded, so its H(ek) is wrong) */
}
```

---

<a id="ssfmlkemdecapsfromseed"></a>

### [↑](#functions) [`bool SSFMLKEMDecapsFromSeed()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMDecapsFromSeed(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE],
                            const uint8_t *c, size_t cLen, uint8_t keyOut[SSF_MLKEM_SHARED_SIZE]);
```

Receiver side with the seed: the same result as `Decaps` with the expanded key, without forming
it, for about one key generation more per call ([Key forms](#key-forms)). Only `cLen` is
checked.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set |
| `seed` | in | `const uint8_t[64]` | Seed from [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) |
| `c` | in | `const uint8_t *` | Received ciphertext |
| `cLen` | in | `size_t` | Length of `c` |
| `keyOut` | out | `uint8_t[32]` | Shared secret (or the rejection key). Secret. |

**Returns:** `true`; `false`, with `keyOut` zeroed, if `cLen` is wrong.

**Example:** see also [A complete exchange](#ex-exchange).

<!-- doccheck: body -->
```c
uint8_t seed[SSF_MLKEM_SEED_SIZE] = { 0 };     /* In practice: from secure storage */
uint8_t c[SSF_MLKEM_768_CT_SIZE] = { 0 };      /* In practice: received from the sender */
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (SSFMLKEMDecapsFromSeed(SSF_MLKEM_PARAM_768, seed, c, sizeof(c), secret))
{
    SSFCryptSecureZero(secret, sizeof(secret));
}
```

---

<a id="ssfmlkemcheckencapskey"></a>

### [↑](#functions) [`bool SSFMLKEMCheckEncapsKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMCheckEncapsKey(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen);
```

The 7.2 check alone (length, every coefficient below q), to reject a key early; `Encaps` runs
it on every call.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set |
| `ek` | in | `const uint8_t *` | Encapsulation key |
| `ekLen` | in | `size_t` | Length of `ek` |

**Returns:** `true` if `ek` passes.

**Example:**

<!-- doccheck: body -->
```c
uint8_t rxEk[SSF_MLKEM_768_EK_SIZE] = { 0 };   /* In practice: received from the peer */

if (!SSFMLKEMCheckEncapsKey(SSF_MLKEM_PARAM_768, rxEk, sizeof(rxEk)))
{
    /* Reject the peer's key */
}
```

---

<a id="ssfmlkemcheckdecapskey"></a>

### [↑](#functions) [`bool SSFMLKEMCheckDecapsKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMCheckDecapsKey(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen);
```

The 7.3 checks alone (length, stored H(ek)), for a key imported or loaded from storage;
`Decaps` runs them on every call. Does not prove the secret part matches `ek` (7.1).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set |
| `dk` | in | `const uint8_t *` | Expanded decapsulation key |
| `dkLen` | in | `size_t` | Length of `dk` |

**Returns:** `true` if `dk` passes.

**Example:**

<!-- doccheck: body -->
```c
uint8_t seed[SSF_MLKEM_SEED_SIZE] = { 0 };
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
static uint8_t dk[SSF_MLKEM_768_DK_SIZE];

SSFMLKEMExpandKey(SSF_MLKEM_PARAM_768, seed, ek, sizeof(ek), dk, sizeof(dk));
if (SSFMLKEMCheckDecapsKey(SSF_MLKEM_PARAM_768, dk, sizeof(dk)))
{
    /* dk is well formed */
}
SSFCryptSecureZero(dk, sizeof(dk));
```
