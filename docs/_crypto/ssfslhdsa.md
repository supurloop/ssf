# ssfslhdsa — SLH-DSA signature verification

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

SLH-DSA (FIPS 205) hash-based, post-quantum signature verification for all twelve parameter
sets (SHA2 and SHAKE, 128s to 256f), whole or streamed. Verify only: pure SLH-DSA with a
context string (Algorithm 24); no key generation or signing.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<!-- doccheck: include ssfslhdsa.h -->

<a id="dependencies"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfsha2`](ssfsha2.md) — SHA-256 and SHA-512, for the SHA2 sets
- [`ssfsha3`](ssfsha3.md) — SHAKE256, for the SHAKE sets
- [`ssfcrypt`](ssfcrypt.md) — `SSFCryptSecureZero()`

<a id="notes"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Notes

<a id="sets"></a>

| Set (SHA2 or SHAKE) | Category | Public key (bytes) | Signature (bytes) |
|-----|----------|------------|-----------|
| 128s | 1 (AES-128) | 32 | 7,856 |
| 128f | 1 (AES-128) | 32 | 17,088 |
| 192s | 3 (AES-192) | 48 | 16,224 |
| 192f | 3 (AES-192) | 48 | 35,664 |
| 256s | 5 (AES-256) | 64 | 29,792 |
| 256f | 5 (AES-256) | 64 | 49,856 |

- The signer or a standard picks the set: "s" sets have smaller signatures and verify faster,
  "f" sets sign faster. Signer and verifier must use the same set; nothing in a raw key or
  signature identifies it. CNSA 2.0 names LMS / XMSS for firmware, not SLH-DSA
  ([ssflms](ssflms.md)).
- Any byte string of the right length is a public key, so
  [`SSFSLHDSACheckPublicKey()`](#ssfslhdsacheckpublickey) checks only the length. Keys,
  signatures and context strings may come from an untrusted source.
- **Context string:** 0 to 255 bytes, and it must be the signer's. Use an empty one unless a
  protocol defines it.
- **Streaming:** `Begin` takes the key and signature (H_msg starts with R and the key); `End`
  is given them again and returns `false` unless the key and R are the ones `Begin` saw. The
  rest of the signature is read only at `End`.
- Verification is not constant-time; its inputs are public. Every return path wipes the
  module's buffers, hash states and context (FIPS 205 section 3.1).
- **No DBC in per-hash and per-word helpers:** `_SSFSLHDSAGet32`, `_SSFSLHDSAPut32`,
  `_SSFSLHDSAAdrsSet32`, `_SSFSLHDSAAdrsSetTree`, `_SSFSLHDSAAdrsSetType`, `_SSFSLHDSAAdrsC`,
  `_SSFSLHDSABase2b`, `_SSFSLHDSAWotsCsum`, `_SSFSLHDSAWotsDigit`, `_SSFSLHDSAThBegin`,
  `_SSFSLHDSAThUpdate`, `_SSFSLHDSAThEnd`, `_SSFSLHDSAF`, `_SSFSLHDSAH`, `_SSFSLHDSATBegin` and
  `_SSFSLHDSAChain` run once per tweakable-hash call, chain, digit or ADRS word for callers that
  have already checked their parameters.
- Not provided: HashSLH-DSA (pre-hash, section 10.2) and the SP 800-230 "-24" sets. The module
  implements FIPS 205 exactly, with no SPHINCS+ round-3 variants. Not legal advice; not a FIPS
  (CMVP) validation.
- Used by: [`ssfx509`](../_codec/ssfx509.md) (certificates and chains, RFC 9909, empty context
  string, and "PUBLIC KEY" files for
  [`SSFX509VerifySignatureKey()`](../_codec/ssfx509.md#ssfx509verifysignaturekey); a certificate
  is 8 KB for a 128s set up to 50 KB for 256f) and [`ssfcms`](ssfcms.md#slh-dsa) (SignedData
  signers, RFC 9814, with or without signed attributes; without them detached content streams
  through Begin / Update / End).

<a id="cost"></a>

### Cost

Millions of instructions per verification (qemu-arm, gcc `-Os`; Thumb-2 = Cortex-M4, ARMv6-M =
Cortex-M0+); SHAKE with `ssfsha3`'s compact / fast permutation
(`SSF_SHA3_CONFIG_FAST_PERMUTATION`, [ssfsha3 Cost](ssfsha3.md#cost)):

| Set | SHA2, Thumb-2 | SHAKE, Thumb-2 | SHA2, ARMv6-M | SHAKE, ARMv6-M |
|-----|---------------|----------------|---------------|----------------|
| 128s | 12.7 | 65.4 / 29.8 | 20.1 | 101.7 / 52.6 |
| 128f | 37.7 | 178.1 / 81.2 | 59.6 | 277.1 / 143.1 |
| 192s | 22.6 | 98.8 / 45.2 | 35.2 | 153.8 / 79.6 |
| 192f | 61.0 | 272.9 / 124.8 | 95.5 | 424.8 / 219.8 |
| 256s | 32.5 | 139.8 / 64.1 | 50.5 | 217.7 / 112.9 |
| 256f | 61.2 | 281.0 / 128.7 | 95.4 | 437.4 / 226.8 |

x86-64 (gcc `-O2`, desktop CPU), microseconds per verification, SHAKE compact / fast:

| Set | SHA2 | SHAKE |
|-----|------|-------|
| 128s | 353 | 1,771 / 407 |
| 128f | 1,047 | 4,815 / 1,107 |
| 192s | 525 | 2,680 / 620 |
| 192f | 1,521 | 7,368 / 1,705 |
| 256s | 779 | 3,779 / 884 |
| 256f | 1,535 | 7,578 / 1,765 |

SLH-DSA-SHA2-128s is about 75 ms at 168 MHz on Cortex-M4, close to one ECDSA P-256
verification ([ssfecdsa](ssfecdsa.md)). The cost is almost all hashing and about the same for
every signature of a set. Where SHAKE sets run often, the fast permutation (about 1 KB more
flash in ssfsha3) halves their cost.

<a id="test-data"></a>

### Test data

- FIPS 205 spec-derived checks written out again in the test: the set table, ADRS, base_2b,
  F / H / T_l / H_msg of each family and category, the chain function and wots_pkFromSig.
- NIST ACVP SLH-DSA-sigVer-FIPS205 and sigGen-FIPS205-tr1, 9 tests per set
  ([`acvp_slhdsa.h`](../../unittest/_crypto/acvp_slhdsa.h)), of which only 2 per set are
  must-accept signatures. All 672 pure and internal tests run with `SSF_SLHDSA_UT_ACVP_FULL`;
  they are opt-in for their run time, so run them natively after a change to the signing or
  verification path.
- With OpenSSL 3.5 or later linked: fresh OpenSSL keys and signatures for every enabled set,
  context strings of 0, 1 and 255 bytes, messages up to 1 MB, each also with one bit flipped.
- Refusals for a change to each signature part and every key byte, wrong lengths and sets, six
  stream chunkings, key or signature changes between `Begin` and `End`, 22 deliberate defects,
  wipe counts on each return path, and a libFuzzer harness
  ([`fuzz_slhdsa`](../../unittest/tools/fuzz/README.md)).

<a id="configuration"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Configuration

Options are in [`_opt/ssfslhdsa_opt.h`](../../_opt/ssfslhdsa_opt.h). With both `0` the module
compiles to nothing and the functions are not declared.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_SLHDSA_CONFIG_ENABLE_SHA2` | `1` | `1` builds the six SHA2 sets. |
| `SSF_SLHDSA_CONFIG_ENABLE_SHAKE` | `1` | `1` builds the six SHAKE sets; needs `SSF_SHA3_CONFIG_ENABLE` `1`. |

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_SLHDSA_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Define a
switch when compiling `ssfslhdsa_ut.c` to change it.

| Option | Default | What it runs |
|--------|---------|--------------|
| `SSF_SLHDSA_UT_ACVP` | `1` | The stored ACVP tests, 9 per enabled set |
| `SSF_SLHDSA_UT_ACVP_FULL` | `0` | `1` adds every ACVP test from `unittest/build/acvp_slhdsa_full.h` (`gen_acvp_slhdsa.py --full` writes it) |
| `SSF_SLHDSA_UT_ORACLE` | `1` | The OpenSSL comparison (OpenSSL 3.5 or later): about 18 s of the 21 s default run on a PC |
| `SSF_SLHDSA_UT_ORACLE_SCALE` | `1` | Multiplies the OpenSSL comparison's key counts |

<a id="resources"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.9–3.0 KB | — | 2.5 KB | — |

- **Flash:** 2.9 KB SHA2 only, 2.3 KB SHAKE only, 3.0 KB both. Speed: [Cost](#cost).
- **Peak Stack**, bytes, by function and set:

  | Function | SHA2-128s/f | SHA2-192s/f, 256s/f | SHAKE, every set |
  |----------|-------------|---------------------|------------------|
  | `SSFSLHDSAVerify()` | 2,008 | 2,536 | 1,776 |
  | `SSFSLHDSAVerifyEnd()` | 1,608 | 2,136 | 1,376 |
  | `SSFSLHDSAVerifyBegin()`, `SSFSLHDSAVerifyUpdate()` | 496 | 960 | 288 |
  | `SSFSLHDSACheckPublicKey()`, the size functions | under 64 | under 64 | under 64 |

  A build with both families peaks at the SHA2 figure of the largest set it uses.
- The caller also holds the key, the signature ([sizes](#sets)) and, when streaming, an
  `SSFSLHDSAContext_t` (336 B; 328 B SHAKE only).
- Cortex-M0+: flash 3.0 / 2.4 / 3.1 KB; stack within 40 B of Cortex-M4.

<a id="api-summary"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFSLHDSAVerify(p, pk, pkLen, msgOpt, msgLen, ctxOpt, ctxLen, sig, sigLen)`](#ssfslhdsaverify) | Verify a whole message |
| [`bool SSFSLHDSAVerifyBegin(context, p, pk, pkLen, ctxOpt, ctxLen, sig, sigLen)`](#ssfslhdsaverifybegin) | Start a streamed verification |
| [`void SSFSLHDSAVerifyUpdate(context, msgOpt, msgLen)`](#ssfslhdsaverifyupdate) | Add a piece of the message |
| [`bool SSFSLHDSAVerifyEnd(context, pk, pkLen, sig, sigLen)`](#ssfslhdsaverifyend) | Verdict of a streamed verification |
| [`void SSFSLHDSADeInit(context)`](#ssfslhdsadeinit) | Abandon a begun context |
| [`bool SSFSLHDSACheckPublicKey(p, pk, pkLen)`](#ssfslhdsacheckpublickey) | Check a public key's length |
| [`size_t SSFSLHDSAGetPKSize(p)`](#ssfslhdsagetpksize) | Public-key size of a set |
| [`size_t SSFSLHDSAGetSigSize(p)`](#ssfslhdsagetsigsize) | Signature size of a set |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_SLHDSA_CTX_MAX_SIZE` | Constant | `255` — longest context string |
| `SSF_SLHDSA_SHA2_128S_PK_SIZE` ... `SSF_SLHDSA_SHAKE_256F_PK_SIZE` | Constant | Public-key size of each set ([sets](#sets)) |
| `SSF_SLHDSA_SHA2_128S_SIG_SIZE` ... `SSF_SLHDSA_SHAKE_256F_SIG_SIZE` | Constant | Signature size of each set ([sets](#sets)) |
| `SSF_SLHDSA_PK_SIZE_MAX` / `SSF_SLHDSA_SIG_SIZE_MAX` | Constant | `64` / `49856` — the largest of each |
| <a id="ssfslhdsaparam-t"></a>`SSFSLHDSAParam_t` | Enum | `SSF_SLHDSA_PARAM_SHA2_128S` ... `_SHA2_256F`, `_SHAKE_128S` ... `_SHAKE_256F`; only sets of an [enabled](#configuration) family |
| <a id="ssfslhdsacontext-t"></a>`SSFSLHDSAContext_t` | Struct | Streaming context; opaque, zero it before its first `Begin` |

<a id="usage-examples"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Usage Examples

<a id="ex-image"></a>

### Verify a firmware image as it arrives

The signature and the trusted key are at hand before the first block.

<!-- doccheck: body -->
```c
extern const uint8_t rootPk[SSF_SLHDSA_SHA2_128S_PK_SIZE];    /* Built into the bootloader */
extern const uint8_t imageSig[SSF_SLHDSA_SHA2_128S_SIG_SIZE]; /* From the image header */
extern size_t ReadImageBlock(uint8_t *buf, size_t size);      /* 0 at the end */
static const uint8_t ctx[] = "fw-image";
SSFSLHDSAContext_t context = { 0 };
uint8_t block[512];
size_t n;
bool ok = false;

if (SSFSLHDSAVerifyBegin(&context, SSF_SLHDSA_PARAM_SHA2_128S, rootPk, sizeof(rootPk), ctx,
                         sizeof(ctx) - 1u, imageSig, sizeof(imageSig)))
{
    while ((n = ReadImageBlock(block, sizeof(block))) != 0u)
    {
        SSFSLHDSAVerifyUpdate(&context, block, n);
    }
    ok = SSFSLHDSAVerifyEnd(&context, rootPk, sizeof(rootPk), imageSig, sizeof(imageSig));
}
if (ok)
{
    /* Boot the image */
}
```

<a id="function-reference"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Function Reference

<a id="ssfslhdsaverify"></a>

### [↑](#functions) [`bool SSFSLHDSAVerify()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSAVerify(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen,
                     const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen,
                     const uint8_t *sig, size_t sigLen);
```

Verifies a signature over a whole message (slh_verify, FIPS 205 Algorithm 24).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Set of an [enabled](#configuration) family |
| `pk` | in | `const uint8_t *` | Public key. Non-`NULL`. |
| `pkLen` | in | `size_t` | Key length; must be the set's |
| `msgOpt` | in | `const uint8_t *` | Message. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Message length |
| `ctxOpt` | in | `const uint8_t *` | Context string. May be `NULL` if `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255 |
| `sig` | in | `const uint8_t *` | Signature. Non-`NULL`. |
| `sigLen` | in | `size_t` | Signature length; must be the set's |

**Returns:** `true` if the signature is valid; `false` otherwise, including a wrong `pkLen` or
`sigLen` or a `ctxLen` over 255.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_SLHDSA_SHAKE_128S_PK_SIZE];     /* The signer's public key */
extern const uint8_t sig[SSF_SLHDSA_SHAKE_128S_SIG_SIZE];   /* Received */
static const uint8_t msg[] = "received message";

if (SSFSLHDSAVerify(SSF_SLHDSA_PARAM_SHAKE_128S, pk, sizeof(pk), msg, sizeof(msg) - 1u, NULL,
                    0, sig, sizeof(sig)))
{
    /* Accept the message */
}
```

---

<a id="ssfslhdsaverifybegin"></a>

### [↑](#functions) [`bool SSFSLHDSAVerifyBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSAVerifyBegin(SSFSLHDSAContext_t *context, SSFSLHDSAParam_t p, const uint8_t *pk,
                          size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen,
                          const uint8_t *sig, size_t sigLen);
```

Starts a streamed verification; copies the key and R into the context. Whatever it returns,
call `Update` any number of times, then exactly one of `End` or `DeInit`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFSLHDSAContext_t *` | Zeroed, ended or abandoned context, or one a `false` Begin left. Non-`NULL`. |
| `p` | in | `SSFSLHDSAParam_t` | Set of an [enabled](#configuration) family |
| `pk` | in | `const uint8_t *` | Public key. Non-`NULL`. |
| `pkLen` | in | `size_t` | Key length; must be the set's |
| `ctxOpt` | in | `const uint8_t *` | Context string. May be `NULL` if `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255 |
| `sig` | in | `const uint8_t *` | Signature. Non-`NULL`. |
| `sigLen` | in | `size_t` | Signature length; must be the set's |

**Returns:** `true` if started; `false` for a wrong `pkLen` or `sigLen` or a `ctxLen` over 255.
After a `false` Begin, `Update` ignores its data, `End` returns `false`, and `DeInit` or another
`Begin` may follow in place of `End`.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_SLHDSA_SHA2_192S_PK_SIZE];
extern const uint8_t sig[SSF_SLHDSA_SHA2_192S_SIG_SIZE];
extern size_t ReadNextBlock(uint8_t *buf, size_t size);   /* 0 at the end */
SSFSLHDSAContext_t context = { 0 };
uint8_t block[256];
size_t n;

if (SSFSLHDSAVerifyBegin(&context, SSF_SLHDSA_PARAM_SHA2_192S, pk, sizeof(pk), NULL, 0, sig,
                         sizeof(sig)))
{
    while ((n = ReadNextBlock(block, sizeof(block))) != 0u)
    {
        SSFSLHDSAVerifyUpdate(&context, block, n);
    }
    if (SSFSLHDSAVerifyEnd(&context, pk, sizeof(pk), sig, sizeof(sig)))
    {
        /* The whole stream is authentic */
    }
}
```

---

<a id="ssfslhdsaverifyupdate"></a>

### [↑](#functions) [`void SSFSLHDSAVerifyUpdate()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
void SSFSLHDSAVerifyUpdate(SSFSLHDSAContext_t *context, const uint8_t *msgOpt, size_t msgLen);
```

Adds the next piece of the message. Pieces may be cut anywhere. Ignored after a `false` `Begin`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSLHDSAContext_t *` | Begun context. Non-`NULL`. |
| `msgOpt` | in | `const uint8_t *` | Piece. May be `NULL` if `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Piece length |

**Returns:** nothing.

**Example:** see [`SSFSLHDSAVerifyBegin()`](#ssfslhdsaverifybegin).

---

<a id="ssfslhdsaverifyend"></a>

### [↑](#functions) [`bool SSFSLHDSAVerifyEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSAVerifyEnd(SSFSLHDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                        const uint8_t *sig, size_t sigLen);
```

Returns the verdict and zeroes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSLHDSAContext_t *` | Begun context; zeroed on return. Non-`NULL`. |
| `pk` | in | `const uint8_t *` | The key given to `Begin`. Non-`NULL`. |
| `pkLen` | in | `size_t` | Key length |
| `sig` | in | `const uint8_t *` | The signature given to `Begin`. Non-`NULL`. |
| `sigLen` | in | `size_t` | Signature length |

**Returns:** `true` if the signature is valid; `false` otherwise, including a key or R other
than `Begin`'s.

**Example:** see [`SSFSLHDSAVerifyBegin()`](#ssfslhdsaverifybegin).

---

<a id="ssfslhdsadeinit"></a>

### [↑](#functions) [`void SSFSLHDSADeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
void SSFSLHDSADeInit(SSFSLHDSAContext_t *context);
```

Abandons a begun context and zeroes it, for example when the message stops arriving.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSLHDSAContext_t *` | Begun context; zeroed on return. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_SLHDSA_SHAKE_256F_PK_SIZE];
extern const uint8_t sig[SSF_SLHDSA_SHAKE_256F_SIG_SIZE];
extern bool TransferFailed(void);
SSFSLHDSAContext_t context = { 0 };

if (SSFSLHDSAVerifyBegin(&context, SSF_SLHDSA_PARAM_SHAKE_256F, pk, sizeof(pk), NULL, 0, sig,
                         sizeof(sig)))
{
    if (TransferFailed())
    {
        SSFSLHDSADeInit(&context);
    }
}
```

---

<a id="ssfslhdsacheckpublickey"></a>

### [↑](#functions) [`bool SSFSLHDSACheckPublicKey()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSACheckPublicKey(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen);
```

Checks a public key for the set; only its length can be wrong.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Set of an [enabled](#configuration) family |
| `pk` | in | `const uint8_t *` | Public key. Non-`NULL`. |
| `pkLen` | in | `size_t` | Key length |

**Returns:** `true` if `pkLen` is the set's public-key size; `false` otherwise.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t key[];
extern size_t keyLen;

if (!SSFSLHDSACheckPublicKey(SSF_SLHDSA_PARAM_SHA2_256S, key, keyLen))
{
    /* Not an SLH-DSA-SHA2-256s key */
}
```

---

<a id="ssfslhdsagetpksize"></a>

### [↑](#functions) [`size_t SSFSLHDSAGetPKSize()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
size_t SSFSLHDSAGetPKSize(SSFSLHDSAParam_t p);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Set of an [enabled](#configuration) family |

**Returns:** the set's public-key size in bytes ([sets](#sets)).

**Example:**

<!-- doccheck: body -->
```c
SSFSLHDSAParam_t p = SSF_SLHDSA_PARAM_SHA2_128F;
size_t pkSize = SSFSLHDSAGetPKSize(p);     /* 32 */
size_t sigSize = SSFSLHDSAGetSigSize(p);   /* 17088 */

(void)pkSize;
(void)sigSize;
```

---

<a id="ssfslhdsagetsigsize"></a>

### [↑](#functions) [`size_t SSFSLHDSAGetSigSize()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
size_t SSFSLHDSAGetSigSize(SSFSLHDSAParam_t p);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Set of an [enabled](#configuration) family |

**Returns:** the set's signature size in bytes ([sets](#sets)).

**Example:** see [`SSFSLHDSAGetPKSize()`](#ssfslhdsagetpksize).
