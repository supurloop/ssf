# ssfsha3 — SHA-3 and SHAKE

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

SHA3-224/256/384/512 and SHAKE128/256 (FIPS 202), plus the Keccak sponge and the
Keccak-f[1600] permutation they are built on, for other Keccak-based functions. HMAC-SHA3 is in
[`ssfhmac`](ssfhmac.md#configuration).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfsha3--sha-3-and-shake) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfcrypt`](ssfcrypt.md) (`SSFCryptSecureZero`)

<!-- doccheck: include ssfsha3.h -->

<a id="notes"></a>

## [↑](#ssfsha3--sha-3-and-shake) Notes

- **Choosing a layer:** a fixed-size digest → [`SSFSHA3_256()`](#ssfsha3) etc. or
  Begin/Update/End; output of any or unknown length → [SHAKE](#ssfsha3shake) or its
  [incremental macros](#ssfshake-macros); cSHAKE, KMAC, TurboSHAKE (not provided) → the
  [sponge layer](#ssfsha3spongebegin) ([example](#ex-custom-sponge)); anything else →
  [`SSFSHA3KeccakF1600()`](#ssfsha3keccakf1600).
- Security strength in bits (FIPS 202 Table 4, Appendix A.1):

  | Function | Collision | Preimage | Second preimage |
  |----------|-----------|----------|-----------------|
  | SHA3-224 / 256 / 384 / 512 | 112 / 128 / 192 / 256 | 224 / 256 / 384 / 512 | 224 / 256 / 384 / 512 |
  | SHAKE128, d output bits | min(d/2, 128) | min(d, 128) or more | min(d, 128) |
  | SHAKE256, d output bits | min(d/2, 256) | min(d, 256) or more | min(d, 256) |

- Constant time: no state-dependent branches or table lookups; run time depends only on lengths.
- No global state: separate contexts may be used from separate threads.
- **Context lifecycle:** `Begin` (hash or sponge) starts or restarts any context; every other
  call traps unless the context is begun and not yet ended. `SSFSHA3End()` and
  `SSFSHA3SpongeDeInit()` wipe it. To wipe an abandoned hash context, use
  `SSFSHA3SpongeDeInit()`.
- A context may be copied by assignment, for example after a shared prefix
  ([example](#usage-examples)); wipe each copy separately.
- Hash and sponge contexts are not interchangeable: each layer's calls trap on the other's. The
  SHAKE macros cannot tell a SHAKE sponge from one with another rate or domain.
- **Sponge:** absorb, then squeeze; absorbing after the first squeeze traps. Output is a stream:
  any split of the squeeze gives the same bytes, and shorter output is a prefix of longer.
- Input may be `NULL` when its length is `0`, in the one-shots and the incremental calls. A
  one-shot's `out` may overlap its `in`.
- Input is whole bytes only.
- Round temporaries are wiped after each permutation, but not what the compiler spills to the
  stack: at `-Os` or `-O2` with gcc a few 64-bit locals at most, at `-O3` (with clang on x86-64
  also at `-O2`) up to most of the state. Where secrets are hashed and freed stack could be read,
  build ssfsha3 with `-Os`.
- **No DBC in per-round and sponge helpers:** `_SSFSHA3Round`, `_SSFSHA3KeccakF1600Compact`,
  `_SSFSHA3FastRound`, `_SSFSHA3KeccakF1600Fast`, `_SSFSHA3AbsorbBytes`, `_SSFSHA3Pad`,
  `_SSFSHA3SqueezeBytes` and `_SSFSHA3Wipe` run once per round, permutation or sponge call for
  callers that have already checked their parameters.

<a id="cost"></a>

### Cost

Executed instructions under QEMU (arm-none-eabi-gcc 15.2) and time on an x86-64 desktop;
flash and stack are in [Resources](#resources). Each cell is compact form / fast form
(`SSF_SHA3_CONFIG_FAST_PERMUTATION` `1`).

| Per byte (long input or output) | Thumb-2 `-Os` | ARMv6-M `-Os` | x86-64 `-O2` |
|---------------------------------|---------------|---------------|--------------|
| Keccak-f[1600], per permutation | 28,533 / 12,084 | 44,763 / 22,001 | 770 / 157 ns |
| SHA3-224 / SHA3-256 | 201 / 212, 86 / 91 | 316 / 334, 158 / 167 | 5.5 / 5.8, 1.2 / 1.3 ns |
| SHA3-384 / SHA3-512 | 277 / 399, 119 / 170 | 435 / 627, 217 / 311 | 7.6 / 10.9, 1.6 / 2.3 ns |
| SHAKE128 absorb or squeeze | 173 / 75 | 271 / 135 | 4.7 / 1.0 ns |
| SHAKE256 absorb or squeeze | 213 / 92 | 334 / 166 | 5.9 / 1.2 ns |
| For comparison, ssfsha2 SHA-256 / SHA-512 | 63 / 105 | 110 / 166 | 2.1 / 1.4 ns |

A short call is one permutation plus about 1,550 instructions (Thumb-2): `SSFSHA3_256()` of
32 bytes takes 30,085 with the compact form. The fast form takes about 40% of the instructions
on Thumb-2, half on ARMv6-M and a fifth of the time on x86-64; ML-KEM-768 runs about 30–35%
faster with it.

<a id="test-data"></a>

### Test data

- NIST CAVP SHA-3 and SHAKE byte-oriented vectors (CAVS 19.0): ShortMsg, LongMsg, Monte Carlo,
  and SHAKE VariableOut, from the unmodified `.rsp` files in `unittest/tools/cavs_data/sha3/`,
  rechecked with Python `hashlib` when the headers are generated.
- FIPS 202 example values and Keccak team known answers.
- Block-boundary tables from `hashlib` (`cavs_sha3_boundary.h`, `cavs_shake_boundary.h`).
- Every round of both permutation forms against a bit-level transcription of FIPS 202, the
  constant tables recomputed from the specification, and the two forms against each other.
- Every split of incremental input and squeeze, several rates against a reference sponge,
  unaligned buffers, context copies, contracts and wiping.
- With OpenSSL linked: every input length up to three blocks.

<a id="configuration"></a>

## [↑](#ssfsha3--sha-3-and-shake) Configuration

Options are in [`_opt/ssfsha3_opt.h`](../../_opt/ssfsha3_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_SHA3_CONFIG_ENABLE` | `1` | `0` compiles `ssfsha3.c` to nothing and leaves the functions undeclared. |
| `SSF_SHA3_CONFIG_FAST_PERMUTATION` | `0` | `1` uses the fast (unrolled) permutation: 2–2.4× faster on 32-bit ARM and about 5× on x86-64, for 0.9–1.2 KB more flash and 136–184 B more stack ([Cost](#cost)). Same results. |

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_SHA3_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Define a
switch `0` when compiling `ssfsha3_ut.c` to drop that CAVP group; sizes are Cortex-M4 `-Os`
(about 25 KB with none, 4.5 MB with all).

| Option | Default | Adds | What it runs |
|--------|---------|------|--------------|
| `SSF_SHA3_UT_CAVS_SHORTMSG` | `1` | ~176 KB | SHA-3 and SHAKE ShortMsg: every input length up to one (SHA-3) or two (SHAKE) blocks |
| `SSF_SHA3_UT_CAVS_LONGMSG` | `1` | ~4 MB | SHA-3 and SHAKE LongMsg: 100 long messages per function |
| `SSF_SHA3_UT_CAVS_MONTE` | `1` | ~43 KB | SHA-3 and SHAKE Monte Carlo tests (100,000 calls per function) |
| `SSF_SHA3_UT_CAVS_VARIABLEOUT` | `1` | ~310 KB | SHAKE VariableOut: output lengths from 2 to 250 bytes |

The other checks always run.

<a id="resources"></a>

## [↑](#ssfsha3--sha-3-and-shake) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.2–3.2 KB | — | 460–590 B | — |

- `SSF_SHA3_CONFIG_FAST_PERMUTATION`: low ends `0` (default), high ends `1`. On Cortex-M0+ the
  fast form is about 3.5 KB and 640 B. Speed is in [Cost](#cost).

<a id="api-summary"></a>

## [↑](#ssfsha3--sha-3-and-shake) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFSHA3(msg, msgLen, hashOut, hashSize, hashBitSize)`](#ssfsha3) | One-shot SHA-3; `SSFSHA3_224()`..`SSFSHA3_512()` |
| [`void SSFSHA3Begin(context, hashBitSize)`](#ssfsha3begin) | Start a hash; `SSFSHA3_256Begin()` etc. |
| [`void SSFSHA3Update(context, msg, msgLen)`](#ssfsha3update) | Feed input |
| [`void SSFSHA3End(context, hashOut, hashSize)`](#ssfsha3end) | Write the digest and wipe |
| [`void SSFSHA3Shake(msg, msgLen, hashOut, hashLen, securityBits)`](#ssfsha3shake) | One-shot SHAKE; `SSFSHAKE128()`, `SSFSHAKE256()` |
| [`SSFSHAKE128Begin(context)` / `SSFSHAKE256Begin(context)`](#ssfshake-macros) | Start an incremental SHAKE |
| [`SSFSHAKEAbsorb(context, in, inLen)`](#ssfshake-macros) | Absorb input |
| [`SSFSHAKESqueeze(context, out, outLen)`](#ssfshake-macros) | Squeeze output |
| [`SSFSHAKEDeInit(context)`](#ssfshake-macros) | Wipe |
| [`void SSFSHA3SpongeBegin(context, rateSize, domain)`](#ssfsha3spongebegin) | Start a sponge |
| [`void SSFSHA3SpongeAbsorb(context, msg, msgLen)`](#ssfsha3spongeabsorb) | Absorb input |
| [`void SSFSHA3SpongeSqueeze(context, hashOut, hashSize)`](#ssfsha3spongesqueeze) | Squeeze output |
| [`void SSFSHA3SpongeDeInit(context)`](#ssfsha3spongedeinit) | Wipe a context |
| [`void SSFSHA3KeccakF1600(stateInOut)`](#ssfsha3keccakf1600) | Permute a state in place |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-sha3-state-lanes"></a>`SSF_SHA3_STATE_LANES` | Constant | `25` — lanes in the Keccak state |
| <a id="ssf-sha3-state-byte-size"></a>`SSF_SHA3_STATE_BYTE_SIZE` | Constant | `200` — bytes in the Keccak state |
| `SSF_SHA3_224_BYTE_SIZE` / `_256_` / `_384_` / `_512_` | Constant | `28` / `32` / `48` / `64` — SHA-3 digest sizes in bytes |
| `SSF_SHA3_224_RATE_BYTE_SIZE` / `_256_` / `_384_` / `_512_` | Constant | `144` / `136` / `104` / `72` — SHA-3 rates (block sizes) in bytes |
| `SSF_SHAKE128_RATE_BYTE_SIZE` / `SSF_SHAKE256_RATE_BYTE_SIZE` | Constant | `168` / `136` — SHAKE rates in bytes |
| `SSF_SHA3_DOMAIN_SHA3` / `SSF_SHA3_DOMAIN_SHAKE` | Constant | `0x06` / `0x1F` — sponge domain bytes for SHA-3 and SHAKE |
| <a id="ssf-sha3-sponge-max-rate-byte-size"></a>`SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE` | Constant | `192` — largest sponge rate in bytes |
| <a id="ssfsha3context-t"></a>`SSFSHA3Context_t` | Struct | Context for every layer; opaque, copyable. 216 bytes (212 on i386, 210 on m68k). |

<a id="usage-examples"></a>

## [↑](#ssfsha3--sha-3-and-shake) Usage Examples

### Hash a shared prefix once

Absorb the prefix once and copy the context for each message; wipe the never-ended prefix with
`SSFSHA3SpongeDeInit()`.

<!-- doccheck: body -->
```c
SSFSHA3Context_t prefix;
SSFSHA3Context_t ctx;
uint8_t mdA[SSF_SHA3_256_BYTE_SIZE];
uint8_t mdB[SSF_SHA3_256_BYTE_SIZE];

SSFSHA3_256Begin(&prefix);
SSFSHA3_256Update(&prefix, (const uint8_t *)"header|", 7);

ctx = prefix;
SSFSHA3_256Update(&ctx, (const uint8_t *)"A", 1);
SSFSHA3_256End(&ctx, mdA, sizeof(mdA));
/* mdA == SHA3-256("header|A") */

ctx = prefix;
SSFSHA3_256Update(&ctx, (const uint8_t *)"B", 1);
SSFSHA3_256End(&ctx, mdB, sizeof(mdB));
/* mdB == SHA3-256("header|B") */

SSFSHA3SpongeDeInit(&prefix);
```

### Read a SHAKE128 stream block by block

Rejection sampling (FIPS 203 SampleNTT) needs an unknown amount of output. Squeezing one
rate-sized block at a time is fastest and needs one block of buffer.

<!-- doccheck: body -->
```c
uint8_t seed[34] = { 0u };   /* 32-byte seed, then two index bytes */
SSFSHA3Context_t xof;
uint8_t block[SSF_SHAKE128_RATE_BYTE_SIZE];
uint16_t coeffs[256];
uint16_t d1;
uint16_t d2;
size_t n = 0;
size_t i;

SSFSHAKE128Begin(&xof);
SSFSHAKEAbsorb(&xof, seed, 32);
SSFSHAKEAbsorb(&xof, &seed[32], 2);
while (n < 256u)
{
    SSFSHAKESqueeze(&xof, block, sizeof(block));
    for (i = 0; ((i + 3u) <= sizeof(block)) && (n < 256u); i += 3u)
    {
        /* Two 12-bit candidates from three bytes; keep those below q = 3329 */
        d1 = (uint16_t)(block[i] | ((block[i + 1u] & 0x0Fu) << 8));
        d2 = (uint16_t)((block[i + 1u] >> 4) | (block[i + 2u] << 4));
        if (d1 < 3329u) coeffs[n++] = d1;
        if ((d2 < 3329u) && (n < 256u)) coeffs[n++] = d2;
    }
}
SSFSHAKEDeInit(&xof);
/* coeffs[] holds 256 values below 3329, as many blocks as it took */
```

<a id="ex-custom-sponge"></a>

### Build another Keccak function on the sponge layer

cSHAKE, KMAC and TurboSHAKE are the sponge with their own rate, domain byte and input
encoding, which the caller implements. cSHAKE128 (SP 800-185) with customization
"Email Signature": rate 168, domain byte `0x04`, and
`bytepad(encode_string(N) || encode_string(S), 168)` before the data.

<!-- doccheck: body -->
```c
/* bytepad header: left_encode(168), encode_string(""), left_encode(15 * 8) for S */
static const uint8_t header[6] = { 0x01u, 0xA8u, 0x01u, 0x00u, 0x01u, 0x78u };
static const uint8_t zeros[SSF_SHAKE128_RATE_BYTE_SIZE] = { 0u };
static const uint8_t data[4] = { 0x00u, 0x01u, 0x02u, 0x03u };
SSFSHA3Context_t ctx;
uint8_t out[32];

SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, 0x04u);
SSFSHA3SpongeAbsorb(&ctx, header, sizeof(header));
SSFSHA3SpongeAbsorb(&ctx, (const uint8_t *)"Email Signature", 15);
SSFSHA3SpongeAbsorb(&ctx, zeros, sizeof(zeros) - (sizeof(header) + 15u));  /* pad to 168 */
SSFSHA3SpongeAbsorb(&ctx, data, sizeof(data));
SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out));
SSFSHA3SpongeDeInit(&ctx);
/* out == c1c36925b6409a04 f1b504fcbca9d82b 4017277cb5ed2b20 65fc1d3814d5aaf5 */
```

<a id="function-reference"></a>

## [↑](#ssfsha3--sha-3-and-shake) Function Reference

<a id="ssfsha3"></a>

### [↑](#functions) [`void SSFSHA3()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3(const uint8_t *msg, size_t msgLen, uint8_t *hashOut, size_t hashSize,
             uint16_t hashBitSize);
#define SSFSHA3_224(in, inLen, out, outSize) /* hashBitSize 224 */
#define SSFSHA3_256(in, inLen, out, outSize) /* hashBitSize 256 */
#define SSFSHA3_384(in, inLen, out, outSize) /* hashBitSize 384 */
#define SSFSHA3_512(in, inLen, out, outSize) /* hashBitSize 512 */
```

Computes a SHA-3 digest in one call. Prefer the named macros.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Message. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Message length |
| `hashOut` | out | `uint8_t *` | Digest. Non-`NULL`. |
| `hashSize` | in | `size_t` | `>=` the digest size (`SSF_SHA3_*_BYTE_SIZE`) |
| `hashBitSize` | in | `uint16_t` | `224`, `256`, `384` or `512` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t md[SSF_SHA3_256_BYTE_SIZE];

SSFSHA3_256((const uint8_t *)"abc", 3, md, sizeof(md));
/* md == 3a985da74fe225b2 045c172d6bd390bd 855f086e3e9d525b 46bfe24511431532 */
```

---

<a id="ssfsha3begin"></a>

### [↑](#functions) [`void SSFSHA3Begin()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3Begin(SSFSHA3Context_t *context, uint16_t hashBitSize);
```

Starts (or restarts) an incremental hash. `SSFSHA3_224Begin()`..`SSFSHA3_512Begin()` select the
size.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFSHA3Context_t *` | Context. Non-`NULL`. |
| `hashBitSize` | in | `uint16_t` | `224`, `256`, `384` or `512` |

**Returns:** nothing.

<a id="ssfsha3update"></a>

### [↑](#functions) [`void SSFSHA3Update()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3Update(SSFSHA3Context_t *context, const uint8_t *msg, size_t msgLen);
```

Feeds input; any split gives the one-shot digest.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA3Context_t *` | Context after `SSFSHA3Begin()`. Non-`NULL`. |
| `msg` | in | `const uint8_t *` | Input. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Input length |

**Returns:** nothing.

<a id="ssfsha3end"></a>

### [↑](#functions) [`void SSFSHA3End()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3End(SSFSHA3Context_t *context, uint8_t *hashOut, size_t hashSize);
```

Writes the digest and wipes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA3Context_t *` | Context after `SSFSHA3Begin()`. Non-`NULL`. |
| `hashOut` | out | `uint8_t *` | Digest. Non-`NULL`. |
| `hashSize` | in | `size_t` | `>=` the digest size |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFSHA3Context_t ctx;
uint8_t md[SSF_SHA3_512_BYTE_SIZE];

SSFSHA3_512Begin(&ctx);
SSFSHA3_512Update(&ctx, (const uint8_t *)"a", 1);
SSFSHA3_512Update(&ctx, (const uint8_t *)"bc", 2);
SSFSHA3_512End(&ctx, md, sizeof(md));
/* md == SHA3-512("abc"); ctx is now zeroed */
```

---

<a id="ssfsha3shake"></a>

### [↑](#functions) [`void SSFSHA3Shake()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3Shake(const uint8_t *msg, size_t msgLen, uint8_t *hashOut, size_t hashLen,
                  uint16_t securityBits);
#define SSFSHAKE128(in, inLen, out, outLen) /* securityBits 128 */
#define SSFSHAKE256(in, inLen, out, outLen) /* securityBits 256 */
```

Computes `hashLen` bytes of SHAKE in one call. Prefer the named macros.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Message. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Message length |
| `hashOut` | out | `uint8_t *` | Output. Non-`NULL`. |
| `hashLen` | in | `size_t` | Output length, `>= 1` |
| `securityBits` | in | `uint16_t` | `128` or `256` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t out[32];

SSFSHAKE128((const uint8_t *)"abc", 3, out, sizeof(out));
/* out == 5881092dd818bf5c f8a3ddb793fbcba7 4097d5c526a6d35f 97b83351940f2cc8 */
```

<a id="ssfshake-macros"></a>

### [↑](#functions) [Incremental SHAKE macros](#functions)

<!-- doccheck: skip the macros from ssfsha3.h, shown for reference -->
```c
#define SSFSHAKE128Begin(context) \
    SSFSHA3SpongeBegin((context), SSF_SHAKE128_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE)
#define SSFSHAKE256Begin(context) \
    SSFSHA3SpongeBegin((context), SSF_SHAKE256_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE)
#define SSFSHAKEAbsorb(context, in, inLen) SSFSHA3SpongeAbsorb((context), (in), (inLen))
#define SSFSHAKESqueeze(context, out, outLen) SSFSHA3SpongeSqueeze((context), (out), (outLen))
#define SSFSHAKEDeInit(context) SSFSHA3SpongeDeInit(context)
```

The sponge functions with the SHAKE rate and domain byte; parameters, returns and
[rules](#notes) are the sponge functions'.

**Example:**

<!-- doccheck: body -->
```c
SSFSHA3Context_t ctx;
uint8_t out[64];

SSFSHAKE256Begin(&ctx);
SSFSHAKEAbsorb(&ctx, (const uint8_t *)"ab", 2);
SSFSHAKEAbsorb(&ctx, (const uint8_t *)"c", 1);
SSFSHAKESqueeze(&ctx, out, 10);
SSFSHAKESqueeze(&ctx, &out[10], 54);
SSFSHAKEDeInit(&ctx);
/* out == the first 64 bytes of SHAKE256("abc"), 483366601360a877 ... */
```

---

<a id="ssfsha3spongebegin"></a>

### [↑](#functions) [`void SSFSHA3SpongeBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeBegin(SSFSHA3Context_t *context, size_t rateSize, uint8_t domain);
```

Starts (or restarts) a Keccak sponge (FIPS 202 §4).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFSHA3Context_t *` | Context. Non-`NULL`. |
| `rateSize` | in | `size_t` | Rate in bytes: a multiple of 8, from 8 to [`SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE`](#ssf-sha3-sponge-max-rate-byte-size) |
| `domain` | in | `uint8_t` | Domain bits plus the first pad bit (FIPS 202 B.2), `0x01`..`0x7F`: `0x06` SHA-3, `0x1F` SHAKE |

**Returns:** nothing.

<a id="ssfsha3spongeabsorb"></a>

### [↑](#functions) [`void SSFSHA3SpongeAbsorb()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeAbsorb(SSFSHA3Context_t *context, const uint8_t *msg, size_t msgLen);
```

Absorbs input. Not after the first squeeze.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA3Context_t *` | Context after `SSFSHA3SpongeBegin()`. Non-`NULL`. |
| `msg` | in | `const uint8_t *` | Input. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Input length |

**Returns:** nothing.

<a id="ssfsha3spongesqueeze"></a>

### [↑](#functions) [`void SSFSHA3SpongeSqueeze()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeSqueeze(SSFSHA3Context_t *context, uint8_t *hashOut, size_t hashSize);
```

Writes the next `hashSize` bytes of output, padding the input on the first call.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA3Context_t *` | Context after `SSFSHA3SpongeBegin()`. Non-`NULL`. |
| `hashOut` | out | `uint8_t *` | Output. May be `NULL` if `hashSize` is `0`. |
| `hashSize` | in | `size_t` | Output length, any size |

**Returns:** nothing.

<a id="ssfsha3spongedeinit"></a>

### [↑](#functions) [`void SSFSHA3SpongeDeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeDeInit(SSFSHA3Context_t *context);
```

Wipes a sponge context, or an abandoned hash context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSHA3Context_t *` | Begun context of either layer. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFSHA3Context_t ctx;
uint8_t out[64];

/* SHAKE128 through the sponge layer */
SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE);
SSFSHA3SpongeAbsorb(&ctx, (const uint8_t *)"abc", 3);
SSFSHA3SpongeSqueeze(&ctx, out, 32);
SSFSHA3SpongeSqueeze(&ctx, &out[32], 32);
SSFSHA3SpongeDeInit(&ctx);
/* out == the first 64 bytes of SHAKE128("abc") */
```

---

<a id="ssfsha3keccakf1600"></a>

### [↑](#functions) [`void SSFSHA3KeccakF1600()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3KeccakF1600(uint64_t stateInOut[SSF_SHA3_STATE_LANES]);
```

Applies Keccak-f[1600] (FIPS 202 §3.4) in place. The result does not depend on host byte
order.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `stateInOut` | in-out | `uint64_t[25]` | Lane (x, y) at index `x + 5 * y`, bit z as bit z; lanes are little-endian when converted to bytes. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint64_t state[SSF_SHA3_STATE_LANES];

memset(state, 0, sizeof(state));
SSFSHA3KeccakF1600(state);
/* state[0] == 0xF1258F7940E1DDE7 (Keccak team intermediate values) */
```
