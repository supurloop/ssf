# ssfmldsa — ML-DSA digital signatures

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

ML-DSA (FIPS 204) post-quantum signatures, ML-DSA-44/65/87: key generation, hedged and
deterministic signing, and verification of pure ML-DSA with a context string, including the
"external mu" form. HashML-DSA (FIPS 204 section 5.4) is not implemented.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<!-- doccheck: include ssfmldsa.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Dependencies

- [`ssfport.h`](../../ssfport.h) — also the entropy source, `SSFPortGetEntropy()`
- [`ssfsha3`](ssfsha3.md) — SHAKE128 / SHAKE256, the FIPS 204 hash functions
- [`ssfcrypt`](ssfcrypt.md) — `SSFCryptSecureZero()`, `SSFCryptCTMemEq()`

<a id="notes"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Notes

<a id="sets"></a>

| Set | Category | Public key (bytes) | Expanded secret key (bytes) | Signature (bytes) | Seed (bytes) |
|-----|----------|--------------------|-----------------------------|-------------------|--------------|
| ML-DSA-44 | 2 (SHA-256 collision) | 1312 | 2560 | 2420 | 32 |
| ML-DSA-65 | 3 (AES-192) | 1952 | 4032 | 3309 | 32 |
| ML-DSA-87 | 5 (AES-256) | 2592 | 4896 | 4627 | 32 |

- ML-DSA-65 is the usual choice; CNSA 2.0 requires ML-DSA-87. Signer and verifier must use the
  same set; nothing in a raw key or signature identifies it (a certificate's algorithm
  identifier does).
- <a id="key-forms"></a>**Key forms:** [`SSFMLDSAKeyGen()`](#ssfmldsakeygen) returns the public
  key and the 32-byte seed, which stands in for the secret key (FIPS 204 section 3.6.3);
  protect it as one. The expanded secret key is the FIPS 204 `sk` encoding (the "expanded"
  private key of PKCS #8); check one from outside with
  [`SSFMLDSACheckSecretKey()`](#ssfmldsachecksecretkey).

  | Sign with | Stored secret | Extra work per signature | Extra stack |
  |---|---|---|---|
  | Seed, [`SSFMLDSASignFromSeed()`](#ssfmldsasignfromseed) | 32 B | one key expansion (a fifth to a third more) | 2.6 / 4.0 / 4.9 KB |
  | Expanded key, [`SSFMLDSAExpandKey()`](#ssfmldsaexpandkey) once, then [`SSFMLDSASign()`](#ssfmldsasign) | `sk` size | — | — |

- **Hedged vs deterministic** (FIPS 204 section 3.4): functions without `Deterministic` in the
  name mix 32 fresh random bytes into each signature, so a fault or weak randomness at signing
  is less harmful; prefer them. The `Deterministic` functions need no entropy and repeat the
  signature for the same input; FIPS 204 advises against them where side-channel or fault
  attacks are a concern. Both verify with the same function.
- **Context string:** 0 to 255 bytes, given identically by signer and verifier, so a protocol's
  signatures are not accepted elsewhere. X.509, CMS and TLS use the empty string: `NULL`, `0`.
- **Message forms:** whole ([`SSFMLDSASign()`](#ssfmldsasign),
  [`SSFMLDSAVerify()`](#ssfmldsaverify)), in pieces (Begin, [`SSFMLDSAUpdate()`](#ssfmldsaupdate),
  End), or as the 64-byte representative mu computed elsewhere
  ([`SSFMLDSASignMu()`](#ssfmldsasignmu), [`SSFMLDSAVerifyMu()`](#ssfmldsaverifymu);
  [`SSFMLDSAMuEnd()`](#ssfmldsamuend) makes it). mu = SHAKE256(tr || 0 || len(ctx) || ctx || M,
  64) with tr = SHAKE256(pk, 64), so a mu belongs to one key. All forms give the same signatures.
- **End takes the key again** and returns `false` if its hash differs from the key given at
  Begin. A signing context reads only the key's stored public-key hash at Begin.
- **Port `SSFPortGetEntropy()` to a cryptographic source.** Key generation and each hedged
  signature draw 32 bytes; FIPS 204 section 3.6.1 asks for at least 192-bit strength for an
  ML-DSA-65 key seed and 256-bit for ML-DSA-87; for ML-DSA-44, 128-bit is required and 192-bit
  advised. The POSIX port reads `/dev/urandom`.
- Every function that returns `false` zeroes its outputs first, so a partial signature is never
  left behind.
- **Outputs must not overlap inputs or each other**; overlap is not detected.
  `SSFMLDSASignMu()` with `mu` inside `sig` returns `true` with a signature that does not verify.
- **`sig` must be private memory until signing returns:** each rejected attempt is built there,
  so other code or hardware that can read it during the call sees intermediate values. On
  return it holds the signature, or zeros.
- **Signing time varies:** 4.36 / 5.14 / 3.91 attempts on average (44 / 65 / 87). After 821
  attempts (FIPS 204 Appendix C asks for at least 814, which NIST plans to raise to 821) signing
  wipes its workspace and returns `false`; the chance is
  below 2^-256, so in practice `false` means a bad key or no entropy. Allow for the tail in
  watchdogs and timeouts ([Cost](#cost)).
- Constant time: no secret value is divided, used as a table index or branched on (checked in
  the compiled code: gcc for Cortex-M0+, Cortex-M4 and x86-64; clang 23 for Cortex-M0+ at `-Os`
  and `-O2`, and x86-64). Timing shows only what the
  algorithm makes public: the attempt count and which test rejected each, the bytes the
  samplers discarded, the challenge positions, and where a passing candidate's hints were
  stored. Verification handles only public data and is not constant time. This assumes a
  32 × 32 → 64-bit multiply whose time does not depend on its operands: true of those cores
  and common hosts, not of cores whose multiply finishes early for small operands, such as
  Cortex-M3 (its 64-bit `UMULL` / `SMULL`): set
  [`SSF_CRYPT_CONFIG_CT_MUL32`](ssfcrypt.md#ssf-crypt-config-ct-mul32) to `HELPER` there.
- Every function, verification included, wipes its intermediate values on every path (FIPS 204
  section 3.6.3); End functions and [`SSFMLDSADeInit()`](#ssfmldsadeinit) zero the context.
- The signing stack is set by the largest *enabled* set, so enable only the sets you need
  ([Resources](#resources)).
- Reentrant: no static state. A context belongs to one message.
- `SSF_REQUIRE` traps `NULL` pointers, an unknown or disabled set, an output buffer too small,
  and a context not begun or begun for the other role. Wrong key or signature lengths and a
  context string over 255 bytes return `false` instead.
- **No DBC in per-coefficient and per-polynomial helpers:** `_SSFMLDSAMontReduce`,
  `_SSFMLDSAMontMul`, `_SSFMLDSAReduce32`, `_SSFMLDSASignMask`, `_SSFMLDSAFreeze`,
  `_SSFMLDSACentre`, `_SSFMLDSAPower2Round`, `_SSFMLDSADecompose`, `_SSFMLDSAHighBits`,
  `_SSFMLDSALowBits`, `_SSFMLDSAMakeHint`, `_SSFMLDSAUseHint`, `_SSFMLDSANTT`, `_SSFMLDSAInvNTT`,
  `_SSFMLDSAPack`, `_SSFMLDSAUnpack` and `_SSFMLDSANormExceeds` run once per coefficient or
  polynomial for callers that have already checked their parameters.
- Portability: 32-bit coefficients, no division and no library calls on Cortex-M0+ / M4.
  Two's complement and an arithmetic right shift of negative values are required and checked
  at compile time.
- Implements FIPS 204 exactly (no pre-standard Dilithium), written from the standard alone;
  other implementations were used only as black-box test oracles. No statement about patents;
  not a FIPS (CAVP / CMVP) validation.
- Used by: [`ssfcms`](ssfcms.md) (CMS SignedData, RFC 9882, streamed detached content);
  [`ssfx509`](../_codec/ssfx509.md) (certificates and chains, RFC 9881, and "PUBLIC KEY" files
  for [`SSFX509VerifySignatureKey()`](../_codec/ssfx509.md#ssfx509verifysignaturekey); an
  ML-DSA-65 certificate is about 5.5 KB); [`ssfpkey`](../_codec/ssfpkey.md) (private key files:
  seed, expanded key or both; keep the seed and use `SSFMLDSASignFromSeed()`);
  [`ssftlsc`](../../_net/README.md#ssftlsc-tls-13-client) (server certificates and the client's
  CertificateVerify, draft-ietf-tls-mldsa, empty context string).

<a id="cost"></a>

### Cost

Millions of instructions per call (qemu-arm, gcc `-Os`; Thumb-2 = Cortex-M4, ARMv6-M =
Cortex-M0+), with `ssfsha3`'s compact / fast permutation
(`SSF_SHA3_CONFIG_FAST_PERMUTATION`, [ssfsha3 Cost](ssfsha3.md#cost)):

| Set | KeyGen | Sign, one attempt | Sign, mean | Verify | CheckSecretKey |
|-----|--------|-------------------|------------|--------|----------------|
| ML-DSA-44, Thumb-2 | 4.7 / 2.5 | 5.4 / 3.3 | 22.0 / 12.5 | 4.0 / 2.3 | 3.5 / 2.0 |
| ML-DSA-65, Thumb-2 | 8.6 / 4.7 | 8.5 / 5.0 | 40.0 / 22.2 | 6.9 / 4.1 | 6.3 / 3.6 |
| ML-DSA-87, Thumb-2 | 15.2 / 8.1 | 13.9 / 7.9 | 40.9 / 22.3 | 12.2 / 7.1 | 11.3 / 6.4 |
| ML-DSA-44, ARMv6-M | 9.0 / 6.0 | 11.4 / 8.4 | 43.7 / 30.6 | 8.2 / 6.0 | 7.1 / 5.0 |
| ML-DSA-65, ARMv6-M | 16.3 / 10.9 | 17.5 / 12.7 | 78.2 / 53.6 | 14.3 / 10.4 | 12.9 / 9.1 |
| ML-DSA-87, ARMv6-M | 29.1 / 19.4 | 27.6 / 19.4 | 78.5 / 52.7 | 25.0 / 18.0 | 23.1 / 16.2 |

x86-64 (gcc `-O2`, desktop CPU), microseconds per call, compact / fast:

| Set | KeyGen | Sign, mean | Verify | CheckSecretKey |
|-----|--------|------------|--------|----------------|
| ML-DSA-44 | 128 / 50 | 584 / 238 | 107 / 49 | 93 / 40 |
| ML-DSA-65 | 250 / 110 | 1,079 / 419 | 188 / 85 | 169 / 73 |
| ML-DSA-87 | 411 / 155 | 1,109 / 416 | 332 / 148 | 305 / 127 |

- On a 168 MHz Cortex-M4, an ML-DSA-65 verification takes about 40 ms (compact) or 25 ms
  (fast), a signature about 250 ms or 130 ms on average. An ECDSA P-256 verification
  ([ssfecdsa](ssfecdsa.md)) is about 15.6 M instructions.
- "Sign, mean" is over 100 keys (the ML-DSA-87 sample ran low; its long-run mean is about a
  fifth higher). Each rejected attempt adds 75% to 95% of "one attempt"; about one signature in
  a hundred takes four times the mean or more. `SSFMLDSASignFromSeed()` adds about the KeyGen
  column.
- The matrix A is regenerated as it is used instead of stored (which would take 16, 30 or 56 KB
  of RAM), trading speed for stack. The fast permutation costs about 1 KB more flash in
  `ssfsha3` and takes about 40% off every operation on Cortex-M4; prefer it where ML-DSA runs
  often.

<a id="test-data"></a>

### Test data

- FIPS 204 spec-derived checks computed independently in the test: NTT, multiplication,
  reductions over their input ranges, the rounding functions for every r in [0, q), the
  samplers and encodings, and every malformed hint encoding.
- NIST ACVP keyGen, sigGen (with seeds) and sigVer for pure ML-DSA, external mu and the
  internal interface ([`acvp_mldsa.h`](../../unittest/_crypto/acvp_mldsa.h)).
- Wycheproof `mldsa_<n>_verify_test`, `_sign_seed_test` and `_sign_noseed_test`
  ([`wycheproof_mldsa.h`](../../unittest/_crypto/wycheproof_mldsa.h)), including context strings
  over 255 bytes.
- C2SP CCTV accumulated test and, optionally, the exhaustive field-operation vector.
- Interface tests: every signing form against every other, a simulated entropy failure, a
  lowered attempt limit, every `SSFMLDSACheckSecretKey()` refusal, wrong lengths, a key
  changed between Begin and End, and the workspaces wiped on each return path.
- With OpenSSL linked: 100 random cases per set; identical keys and deterministic signatures,
  and each verifies the other's hedged signatures.

<a id="configuration"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Configuration

Options are in [`_opt/ssfmldsa_opt.h`](../../_opt/ssfmldsa_opt.h). Enabling any set requires
`SSF_SHA3_CONFIG_ENABLE` `1`; with all three `0` the module compiles to nothing.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_MLDSA_CONFIG_ENABLE_44` | `0` | `1` builds ML-DSA-44. |
| `SSF_MLDSA_CONFIG_ENABLE_65` | `1` | `1` builds ML-DSA-65. |
| `SSF_MLDSA_CONFIG_ENABLE_87` | `1` | `1` builds ML-DSA-87; the largest enabled set sets the signing stack. |
| `SSF_MLDSA_CONFIG_ENABLE_SIGN` | `1` | `1` builds key generation, key expansion, the secret-key check and signing; `0` builds verification only, at half the flash. |

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_MLDSA_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Define a
switch when compiling `ssfmldsa_ut.c` to change a vector source. With the defaults the test
takes about 5 s on a PC. Only enabled sets are tested: ML-DSA-44 is off by default, so the
`mldsa44` row of [`features.sh`](../../unittest/tools/config-matrix/features.sh) runs it.

| Option | Default | What it runs |
|--------|---------|--------------|
| `SSF_MLDSA_UT_ACVP` | `1` | NIST ACVP vectors per set: keyGen (25), sigGen (180), sigVer (45) |
| `SSF_MLDSA_UT_WYCHEPROOF` | `1` | Wycheproof verify (180 / 210 / 241) and sign (156 / 180 / 162) vectors per set |
| `SSF_MLDSA_UT_CCTV_ITERATIONS` | `100` | CCTV accumulated iterations per set: `100` or `10000` (about 100 times the work) |
| `SSF_MLDSA_UT_CCTV_FIELD` | `0` | `1` adds the CCTV exhaustive field-operation vector |

<a id="resources"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.8–8.2 KB | — | 4.5–17.0 KB | — |

- **Flash:** 3.8 KB verify-only, 8.0 to 8.2 KB with signing; the enabled sets change it by
  about 150 B.
- **Peak Stack**, bytes, by function and largest enabled set:

  | Function | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
  |----------|-----------|-----------|-----------|
  | `SSFMLDSAVerify()` | 4,456 | 4,456 | 4,456 |
  | `SSFMLDSAKeyGen()`, `SSFMLDSAExpandKey()` | 3,376 | 3,376 | 3,376 |
  | `SSFMLDSACheckSecretKey()` | 3,320 | 3,320 | 3,320 |
  | `SSFMLDSASign()` | 7,808 | 9,856 | 11,904 |
  | `SSFMLDSASignFromSeed()` | 10,392 | 13,912 | 16,824 |

  The other verify functions need up to 330 B less than `SSFMLDSAVerify()`, the other signing
  functions up to 340 B less than `SSFMLDSASign()`. The fast permutation adds 144 B.
- The caller also holds the keys and signature ([sizes](#sets)) and, for a message in pieces,
  an `SSFMLDSAContext_t` (288 B).
- Cortex-M0+: flash 4.0 KB verify-only, 8.5 to 8.7 KB with signing; stack within 32 B of
  Cortex-M4 (about 50 B more with the fast permutation). Speed is in [Cost](#cost).

<a id="api-summary"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) API Summary

<a id="functions"></a>

### Functions

Always built:

| Function | Description |
|----------|-------------|
| [`bool SSFMLDSAVerify(p, pk, pkLen, msgOpt, msgLen, ctxOpt, ctxLen, sig, sigLen)`](#ssfmldsaverify) | Verify a whole message |
| [`void SSFMLDSAVerifyBegin(context, p, pk, pkLen, ctxOpt, ctxLen)`](#ssfmldsaverifybegin) | Start verifying a message in pieces |
| [`void SSFMLDSAUpdate(context, dataOpt, dataLen)`](#ssfmldsaupdate) | Add a piece (verifying or signing) |
| [`bool SSFMLDSAVerifyEnd(context, pk, pkLen, sig, sigLen)`](#ssfmldsaverifyend) | End a verification |
| [`bool SSFMLDSAMuEnd(context, muOut[64])`](#ssfmldsamuend) | End a context by returning mu |
| [`bool SSFMLDSAVerifyMu(p, pk, pkLen, mu[64], sig, sigLen)`](#ssfmldsaverifymu) | Verify given mu |
| [`bool SSFMLDSACheckPublicKey(p, pk, pkLen)`](#ssfmldsacheckpublickey) | Check a public key's length |
| [`void SSFMLDSADeInit(context)`](#ssfmldsadeinit) | Abandon a begun context |

With `SSF_MLDSA_CONFIG_ENABLE_SIGN` `1`:

| Function | Description |
|----------|-------------|
| [`bool SSFMLDSAKeyGen(p, pkOut, pkSize, seedOut[32])`](#ssfmldsakeygen) | Generate the public key and seed |
| [`void SSFMLDSAExpandKey(p, seed[32], pkOutOpt, pkSize, skOutOpt, skSize)`](#ssfmldsaexpandkey) | Expand a seed to the public and/or expanded secret key |
| [`bool SSFMLDSACheckSecretKey(p, sk, skLen)`](#ssfmldsachecksecretkey) | Check an expanded secret key |
| [`bool SSFMLDSASign(p, sk, skLen, msgOpt, msgLen, ctxOpt, ctxLen, sigOut, sigSize)`](#ssfmldsasign) | Sign a whole message, hedged |
| [`bool SSFMLDSASignDeterministic(p, sk, skLen, msgOpt, msgLen, ctxOpt, ctxLen, sigOut, sigSize)`](#ssfmldsasigndeterministic) | Sign a whole message, deterministic |
| [`bool SSFMLDSASignFromSeed(p, seed[32], msgOpt, msgLen, ctxOpt, ctxLen, sigOut, sigSize)`](#ssfmldsasignfromseed) | Sign a whole message with the seed, hedged |
| [`void SSFMLDSASignBegin(context, p, sk, skLen, ctxOpt, ctxLen)`](#ssfmldsasignbegin) | Start signing a message in pieces |
| [`bool SSFMLDSASignEnd(context, sk, skLen, sigOut, sigSize)`](#ssfmldsasignend) | End a signature, hedged |
| [`bool SSFMLDSASignEndDeterministic(context, sk, skLen, sigOut, sigSize)`](#ssfmldsasignenddeterministic) | End a signature, deterministic |
| [`bool SSFMLDSASignMu(p, sk, skLen, mu[64], sigOut, sigSize)`](#ssfmldsasignmu) | Sign mu, hedged |
| [`bool SSFMLDSASignMuDeterministic(p, sk, skLen, mu[64], sigOut, sigSize)`](#ssfmldsasignmudeterministic) | Sign mu, deterministic |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_MLDSA_N` | Constant | `256` — coefficients per polynomial |
| `SSF_MLDSA_Q` | Constant | `8380417` — the modulus q |
| <a id="ssf-mldsa-seed-size"></a>`SSF_MLDSA_SEED_SIZE` | Constant | `32` — seed bytes |
| <a id="ssf-mldsa-mu-size"></a>`SSF_MLDSA_MU_SIZE` | Constant | `64` — mu bytes |
| `SSF_MLDSA_CTX_MAX_SIZE` | Constant | `255` — longest context string |
| `SSF_MLDSA_44_PK_SIZE` / `_65_` / `_87_` | Constant | Public-key bytes ([sizes](#sets)) |
| `SSF_MLDSA_44_SK_SIZE` / `_65_` / `_87_` | Constant | Expanded secret-key bytes |
| `SSF_MLDSA_44_SIG_SIZE` / `_65_` / `_87_` | Constant | Signature bytes |
| `SSF_MLDSA_MAX_PK_SIZE` / `_SK_` / `_SIG_` | Constant | Largest of each over the [enabled](#configuration) sets |
| <a id="ssfmldsaparam-t"></a>`SSFMLDSAParam_t` | Enum | `SSF_MLDSA_PARAM_44`, `_65`, `_87`; only [enabled](#configuration) sets may be used |
| <a id="ssfmldsacontext-t"></a>`SSFMLDSAContext_t` | Struct | Context for a message in pieces; opaque |

<a id="usage-examples"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Usage Examples

<a id="ex-roundtrip"></a>

### Generate a key, sign, verify

Both sides in one place; the signer keeps only the seed.

<!-- doccheck: body -->
```c
static const uint8_t msg[] = "firmware image 4.2.1";
uint8_t seed[SSF_MLDSA_SEED_SIZE];
uint8_t pk[SSF_MLDSA_65_PK_SIZE];
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

/* Signer, once: keep the seed secret, publish pk */
if (!SSFMLDSAKeyGen(SSF_MLDSA_PARAM_65, pk, sizeof(pk), seed)) return; /* No entropy */

if (!SSFMLDSASignFromSeed(SSF_MLDSA_PARAM_65, seed, msg, sizeof(msg) - 1u, NULL, 0, sig,
                          sizeof(sig)))
{
    return; /* No entropy */
}

/* Verifier: pk, the message and the signature */
if (SSFMLDSAVerify(SSF_MLDSA_PARAM_65, pk, sizeof(pk), msg, sizeof(msg) - 1u, NULL, 0, sig,
                   sizeof(sig)))
{
    /* The holder of the seed signed exactly this message */
}
SSFCryptSecureZero(seed, sizeof(seed));
```

<a id="ex-expanded"></a>

### Keeping the expanded key

A signer that signs often expands the seed once; each signature then skips the expansion and
needs 4 KB less stack (ML-DSA-65).

<!-- doccheck: body -->
```c
static uint8_t sk[SSF_MLDSA_65_SK_SIZE];    /* Secret: wipe when no longer needed */
static const uint8_t ctx[] = "example.com/update/v1";
static const uint8_t msg[] = "release notes";
uint8_t seed[SSF_MLDSA_SEED_SIZE];
uint8_t pk[SSF_MLDSA_65_PK_SIZE];
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

if (!SSFMLDSAKeyGen(SSF_MLDSA_PARAM_65, pk, sizeof(pk), seed)) return;

SSFMLDSAExpandKey(SSF_MLDSA_PARAM_65, seed, NULL, 0, sk, sizeof(sk));   /* Once, at start-up */
SSFCryptSecureZero(seed, sizeof(seed));

if (SSFMLDSASign(SSF_MLDSA_PARAM_65, sk, sizeof(sk), msg, sizeof(msg) - 1u, ctx,
                 sizeof(ctx) - 1u, sig, sizeof(sig)))
{
    /* The verifier must give the same context string */
    if (SSFMLDSAVerify(SSF_MLDSA_PARAM_65, pk, sizeof(pk), msg, sizeof(msg) - 1u, ctx,
                       sizeof(ctx) - 1u, sig, sizeof(sig)))
    {
        /* Valid */
    }
}
SSFCryptSecureZero(sk, sizeof(sk));
```

<a id="function-reference"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Function Reference

Rules for every function: `p` must be an [enabled](#configuration) set and every pointer
non-`NULL` (`SSF_REQUIRE`), except an `Opt` pointer, which may be `NULL` when its length is `0`.
A buffer the function writes comes with its `Size`, at least the set's size (`SSF_REQUIRE`;
only that many bytes are written). A key or signature it reads comes with its `Len`, which must
equal the set's size, else the function returns `false`. A `ctxLen` over 255 also gives
`false`; a Begin function notes it, so its End and [`SSFMLDSAMuEnd()`](#ssfmldsamuend) return
`false`.

<a id="ssfmldsaverify"></a>

### [↑](#functions) [`bool SSFMLDSAVerify()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAVerify(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen, const uint8_t *msgOpt,
                    size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                    size_t sigLen);
```

Verifies a signature over a whole message (FIPS 204 Algorithm 3). Every input may be untrusted.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `pk` | in | `const uint8_t *` | Public key |
| `pkLen` | in | `size_t` | Length of `pk` |
| `msgOpt` | in | `const uint8_t *` | Message |
| `msgLen` | in | `size_t` | Message length |
| `ctxOpt` | in | `const uint8_t *` | Context string |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255 |
| `sig` | in | `const uint8_t *` | Signature |
| `sigLen` | in | `size_t` | Length of `sig` |

**Returns:** `true` if the signature is valid for this key, message and context string; `false`
otherwise, including wrong lengths and a malformed signature.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];      /* The signer's public key */
extern const uint8_t sig[SSF_MLDSA_65_SIG_SIZE];    /* Received */
static const uint8_t msg[] = "received message";

if (SSFMLDSAVerify(SSF_MLDSA_PARAM_65, pk, sizeof(pk), msg, sizeof(msg) - 1u, NULL, 0, sig,
                   sizeof(sig)))
{
    /* Accept the message */
}
```

---

<a id="ssfmldsaverifybegin"></a>

### [↑](#functions) [`void SSFMLDSAVerifyBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSAVerifyBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *pk,
                         size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen);
```

Starts verifying a message in pieces and hashes the public key. Follow with
[`SSFMLDSAUpdate()`](#ssfmldsaupdate) calls, then [`SSFMLDSAVerifyEnd()`](#ssfmldsaverifyend),
[`SSFMLDSAMuEnd()`](#ssfmldsamuend) or [`SSFMLDSADeInit()`](#ssfmldsadeinit).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFMLDSAContext_t *` | Context; earlier state is overwritten |
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `pk` | in | `const uint8_t *` | Public key |
| `pkLen` | in | `size_t` | Length of `pk`; a wrong length makes End return `false` |
| `ctxOpt` | in | `const uint8_t *` | Context string |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255; over 255 makes End return `false` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
extern const uint8_t sig[SSF_MLDSA_65_SIG_SIZE];
extern size_t ReadNextBlock(uint8_t *buf, size_t size);   /* 0 at the end */
SSFMLDSAContext_t context;
uint8_t block[256];
size_t n;

SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
while ((n = ReadNextBlock(block, sizeof(block))) != 0u)
{
    SSFMLDSAUpdate(&context, block, n);
}
if (SSFMLDSAVerifyEnd(&context, pk, sizeof(pk), sig, sizeof(sig)))
{
    /* The whole stream is authentic */
}
```

---

<a id="ssfmldsaupdate"></a>

### [↑](#functions) [`void SSFMLDSAUpdate()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSAUpdate(SSFMLDSAContext_t *context, const uint8_t *dataOpt, size_t dataLen);
```

Adds the next piece of the message to a context begun for verifying or signing. The result
depends only on the concatenation of the pieces.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | Begun context |
| `dataOpt` | in | `const uint8_t *` | Next piece |
| `dataLen` | in | `size_t` | Piece length |

**Returns:** nothing.

**Example:** see [`SSFMLDSAVerifyBegin()`](#ssfmldsaverifybegin).

---

<a id="ssfmldsaverifyend"></a>

### [↑](#functions) [`bool SSFMLDSAVerifyEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAVerifyEnd(SSFMLDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                       const uint8_t *sig, size_t sigLen);
```

Ends a verification begun with [`SSFMLDSAVerifyBegin()`](#ssfmldsaverifybegin) and zeroes the
context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | Context begun for verifying; zeroed on return |
| `pk` | in | `const uint8_t *` | The public key given at Begin |
| `pkLen` | in | `size_t` | Length of `pk` |
| `sig` | in | `const uint8_t *` | Signature |
| `sigLen` | in | `size_t` | Length of `sig` |

**Returns:** `true` if the signature is valid; `false` otherwise, including a key that is not
the one given at Begin.

**Example:** see [`SSFMLDSAVerifyBegin()`](#ssfmldsaverifybegin).

---

<a id="ssfmldsamuend"></a>

### [↑](#functions) [`bool SSFMLDSAMuEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAMuEnd(SSFMLDSAContext_t *context, uint8_t muOut[SSF_MLDSA_MU_SIZE]);
```

Ends a context begun for verifying or signing by returning mu, and zeroes the context. Give mu
to [`SSFMLDSAVerifyMu()`](#ssfmldsaverifymu) or [`SSFMLDSASignMu()`](#ssfmldsasignmu), here or
on another device, with the key given at Begin.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | Begun context; zeroed on return |
| `muOut` | out | `uint8_t[64]` | Message representative; zeroed on `false` |

**Returns:** `true` with mu; `false` if Begin was given a key of the wrong length or a
`ctxLen` over 255.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
extern const uint8_t sig[SSF_MLDSA_65_SIG_SIZE];
static const uint8_t msg[] = "message";
SSFMLDSAContext_t context;
uint8_t mu[SSF_MLDSA_MU_SIZE];

SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
SSFMLDSAUpdate(&context, msg, sizeof(msg) - 1u);

if (SSFMLDSAMuEnd(&context, mu) &&
    SSFMLDSAVerifyMu(SSF_MLDSA_PARAM_65, pk, sizeof(pk), mu, sig, sizeof(sig)))
{
    /* Valid */
}
```

---

<a id="ssfmldsaverifymu"></a>

### [↑](#functions) [`bool SSFMLDSAVerifyMu()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAVerifyMu(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                      const uint8_t mu[SSF_MLDSA_MU_SIZE], const uint8_t *sig, size_t sigLen);
```

Verifies a signature given mu in place of the message ("external mu", FIPS 204 Algorithm 7
line 6). A mu computed for another key is not detected; it just fails to verify.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `pk` | in | `const uint8_t *` | Public key |
| `pkLen` | in | `size_t` | Length of `pk` |
| `mu` | in | `const uint8_t[64]` | Message representative, computed with `pk` |
| `sig` | in | `const uint8_t *` | Signature |
| `sigLen` | in | `size_t` | Length of `sig` |

**Returns:** `true` if the signature is valid for this key and mu; `false` otherwise.

**Example:** see [`SSFMLDSAMuEnd()`](#ssfmldsamuend).

---

<a id="ssfmldsacheckpublickey"></a>

### [↑](#functions) [`bool SSFMLDSACheckPublicKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSACheckPublicKey(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen);
```

Checks a public key's length, the only check FIPS 204 defines: every byte string of that length
is a key. Whether the key belongs to anyone is for a certificate to say.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `pk` | in | `const uint8_t *` | Public key |
| `pkLen` | in | `size_t` | Length of `pk` |

**Returns:** `true` if `pkLen` is the set's public-key size.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t *receivedKey;
extern size_t receivedKeyLen;

if (!SSFMLDSACheckPublicKey(SSF_MLDSA_PARAM_65, receivedKey, receivedKeyLen))
{
    /* Not an ML-DSA-65 public key */
}
```

---

<a id="ssfmldsadeinit"></a>

### [↑](#functions) [`void SSFMLDSADeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSADeInit(SSFMLDSAContext_t *context);
```

Abandons and zeroes a begun context. Not after an End function or `SSFMLDSAMuEnd()`, which
already zeroed it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | Begun context; zeroed on return |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
extern bool transferFailed;
SSFMLDSAContext_t context;

SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
if (transferFailed)
{
    SSFMLDSADeInit(&context);   /* The message never completed */
}
```

---

<a id="ssfmldsakeygen"></a>

### [↑](#functions) [`bool SSFMLDSAKeyGen()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAKeyGen(SSFMLDSAParam_t p, uint8_t *pkOut, size_t pkSize,
                    uint8_t seedOut[SSF_MLDSA_SEED_SIZE]);
```

Generates a key pair (FIPS 204 Algorithm 1): a seed from `SSFPortGetEntropy()` and its public
key. Sign with the seed or expand it ([Key forms](#key-forms)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `pkOut` | out | `uint8_t *` | Public key |
| `pkSize` | in | `size_t` | Size of `pkOut`; at least the set's public-key size |
| `seedOut` | out | `uint8_t[32]` | Seed. Secret: protect it and wipe it when done. |

**Returns:** `true` on success; `false`, with `pkOut` and `seedOut` zeroed, if the entropy source
fails.

**Example:**

<!-- doccheck: body -->
```c
uint8_t pk[SSF_MLDSA_65_PK_SIZE];
uint8_t seed[SSF_MLDSA_SEED_SIZE];

if (SSFMLDSAKeyGen(SSF_MLDSA_PARAM_65, pk, sizeof(pk), seed))
{
    /* Store seed in secure storage; publish pk */
}
else
{
    /* No entropy: port SSFPortGetEntropy() to a TRNG */
}
```

---

<a id="ssfmldsaexpandkey"></a>

### [↑](#functions) [`void SSFMLDSAExpandKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSAExpandKey(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                       uint8_t *pkOutOpt, size_t pkSize, uint8_t *skOutOpt, size_t skSize);
```

Expands a seed to its public key, expanded secret key, or both (FIPS 204 Algorithm 6). Also
recovers a stored seed's public key and imports a seed made elsewhere.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `seed` | in | `const uint8_t[32]` | Seed |
| `pkOutOpt` | out | `uint8_t *` | Public key, or `NULL`. At least one of `pkOutOpt` and `skOutOpt` is non-`NULL`. |
| `pkSize` | in | `size_t` | Size of `pkOutOpt`; at least the set's public-key size if given |
| `skOutOpt` | out | `uint8_t *` | Expanded secret key (secret), or `NULL` |
| `skSize` | in | `size_t` | Size of `skOutOpt`; at least the set's secret-key size if given |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t storedSeed[SSF_MLDSA_SEED_SIZE];
uint8_t pk[SSF_MLDSA_87_PK_SIZE];

SSFMLDSAExpandKey(SSF_MLDSA_PARAM_87, storedSeed, pk, sizeof(pk), NULL, 0);
```

---

<a id="ssfmldsachecksecretkey"></a>

### [↑](#functions) [`bool SSFMLDSACheckSecretKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSACheckSecretKey(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen);
```

Checks an expanded secret key from outside: its length, s1 and s2 in range, and t0 and the
public-key hash matching what its rho, s1 and s2 give. Costs about a key generation. K cannot
be checked (any value is valid). The signing functions check the ranges themselves, not the
consistency.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `sk` | in | `const uint8_t *` | Expanded secret key |
| `skLen` | in | `size_t` | Length of `sk` |

**Returns:** `true` if the key is well formed and consistent; `false` otherwise.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t *importedKey;
extern size_t importedKeyLen;

if (!SSFMLDSACheckSecretKey(SSF_MLDSA_PARAM_65, importedKey, importedKeyLen))
{
    /* Damaged or not an ML-DSA-65 secret key: do not use it */
}
```

---

<a id="ssfmldsasign"></a>

### [↑](#functions) [`bool SSFMLDSASign()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASign(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen, const uint8_t *msgOpt,
                  size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, uint8_t *sigOut,
                  size_t sigSize);
```

Signs a whole message with an expanded secret key, hedged (FIPS 204 Algorithm 2): signing
again gives a different, equally valid signature.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `sk` | in | `const uint8_t *` | Expanded secret key |
| `skLen` | in | `size_t` | Length of `sk` |
| `msgOpt` | in | `const uint8_t *` | Message |
| `msgLen` | in | `size_t` | Message length |
| `ctxOpt` | in | `const uint8_t *` | Context string |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255 |
| `sigOut` | out | `uint8_t *` | Signature |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the set's signature size |

**Returns:** `true` on success; `false`, with `sigOut` zeroed, for a wrong `skLen` or `ctxLen`, s1
or s2 out of range, an entropy failure, or (never in practice) the attempt limit.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];      /* From SSFMLDSAExpandKey() */
static const uint8_t msg[] = "message to sign";
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

if (SSFMLDSASign(SSF_MLDSA_PARAM_65, sk, sizeof(sk), msg, sizeof(msg) - 1u, NULL, 0, sig,
                 sizeof(sig)))
{
    /* Send msg and sig */
}
```

---

<a id="ssfmldsasigndeterministic"></a>

### [↑](#functions) [`bool SSFMLDSASignDeterministic()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                               const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                               size_t ctxLen, uint8_t *sigOut, size_t sigSize);
```

As [`SSFMLDSASign()`](#ssfmldsasign), deterministic: no entropy, and the same input always gives
the same signature. Prefer the hedged form unless there is no entropy at signing or
reproducibility is required ([Notes](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `sk` | in | `const uint8_t *` | Expanded secret key |
| `skLen` | in | `size_t` | Length of `sk` |
| `msgOpt` | in | `const uint8_t *` | Message |
| `msgLen` | in | `size_t` | Message length |
| `ctxOpt` | in | `const uint8_t *` | Context string |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255 |
| `sigOut` | out | `uint8_t *` | Signature |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the set's signature size |

**Returns:** as [`SSFMLDSASign()`](#ssfmldsasign), without the entropy failure.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];
static const uint8_t msg[] = "message to sign";
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

if (SSFMLDSASignDeterministic(SSF_MLDSA_PARAM_65, sk, sizeof(sk), msg, sizeof(msg) - 1u, NULL,
                              0, sig, sizeof(sig)))
{
    /* The same sig every time for this key and message */
}
```

---

<a id="ssfmldsasignfromseed"></a>

### [↑](#functions) [`bool SSFMLDSASignFromSeed()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignFromSeed(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                          const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                          size_t ctxLen, uint8_t *sigOut, size_t sigSize);
```

As [`SSFMLDSASign()`](#ssfmldsasign), from the seed: the expanded key is made on the stack, used
and wiped ([Key forms](#key-forms)). Arguments are checked before the key is made.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `seed` | in | `const uint8_t[32]` | Seed from [`SSFMLDSAKeyGen()`](#ssfmldsakeygen) |
| `msgOpt` | in | `const uint8_t *` | Message |
| `msgLen` | in | `size_t` | Message length |
| `ctxOpt` | in | `const uint8_t *` | Context string |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255 |
| `sigOut` | out | `uint8_t *` | Signature |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the set's signature size |

**Returns:** `true` on success; `false`, with `sigOut` zeroed, for a `ctxLen` over 255, an entropy
failure, or (never in practice) the attempt limit.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t seed[SSF_MLDSA_SEED_SIZE];     /* From secure storage */
static const uint8_t msg[] = "message to sign";
uint8_t sig[SSF_MLDSA_87_SIG_SIZE];

if (SSFMLDSASignFromSeed(SSF_MLDSA_PARAM_87, seed, msg, sizeof(msg) - 1u, NULL, 0, sig,
                         sizeof(sig)))
{
    /* Send msg and sig */
}
```

---

<a id="ssfmldsasignbegin"></a>

### [↑](#functions) [`void SSFMLDSASignBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSASignBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *sk,
                       size_t skLen, const uint8_t *ctxOpt, size_t ctxLen);
```

Starts signing a message in pieces; reads only the public-key hash stored in `sk`. Follow with
[`SSFMLDSAUpdate()`](#ssfmldsaupdate) calls, then [`SSFMLDSASignEnd()`](#ssfmldsasignend),
[`SSFMLDSASignEndDeterministic()`](#ssfmldsasignenddeterministic),
[`SSFMLDSAMuEnd()`](#ssfmldsamuend) or [`SSFMLDSADeInit()`](#ssfmldsadeinit).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFMLDSAContext_t *` | Context; earlier state is overwritten |
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `sk` | in | `const uint8_t *` | Expanded secret key |
| `skLen` | in | `size_t` | Length of `sk`; a wrong length makes End return `false` |
| `ctxOpt` | in | `const uint8_t *` | Context string |
| `ctxLen` | in | `size_t` | Context string length, 0 to 255; over 255 makes End return `false` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];
extern size_t ReadNextBlock(uint8_t *buf, size_t size);   /* 0 at the end */
SSFMLDSAContext_t context;
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];
uint8_t block[256];
size_t n;

SSFMLDSASignBegin(&context, SSF_MLDSA_PARAM_65, sk, sizeof(sk), NULL, 0);
while ((n = ReadNextBlock(block, sizeof(block))) != 0u)
{
    SSFMLDSAUpdate(&context, block, n);
}
if (SSFMLDSASignEnd(&context, sk, sizeof(sk), sig, sizeof(sig)))
{
    /* sig signs the whole stream */
}
```

---

<a id="ssfmldsasignend"></a>

### [↑](#functions) [`bool SSFMLDSASignEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignEnd(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen, uint8_t *sigOut,
                     size_t sigSize);
```

Ends a signature begun with [`SSFMLDSASignBegin()`](#ssfmldsasignbegin), hedged, and zeroes the
context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | Context begun for signing; zeroed on return |
| `sk` | in | `const uint8_t *` | The expanded secret key given at Begin |
| `skLen` | in | `size_t` | Length of `sk` |
| `sigOut` | out | `uint8_t *` | Signature |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the set's signature size |

**Returns:** as [`SSFMLDSASign()`](#ssfmldsasign), and `false` also for a key that is not the
one given at Begin.

**Example:** see [`SSFMLDSASignBegin()`](#ssfmldsasignbegin).

---

<a id="ssfmldsasignenddeterministic"></a>

### [↑](#functions) [`bool SSFMLDSASignEndDeterministic()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignEndDeterministic(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen,
                                  uint8_t *sigOut, size_t sigSize);
```

As [`SSFMLDSASignEnd()`](#ssfmldsasignend), deterministic: the signature
[`SSFMLDSASignDeterministic()`](#ssfmldsasigndeterministic) gives for the whole message.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | Context begun for signing; zeroed on return |
| `sk` | in | `const uint8_t *` | The expanded secret key given at Begin |
| `skLen` | in | `size_t` | Length of `sk` |
| `sigOut` | out | `uint8_t *` | Signature |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the set's signature size |

**Returns:** as [`SSFMLDSASignDeterministic()`](#ssfmldsasigndeterministic), and `false` also
for a key that is not the one given at Begin.

**Example:** see [`SSFMLDSASignBegin()`](#ssfmldsasignbegin), with this function in place of
`SSFMLDSASignEnd()`.

---

<a id="ssfmldsasignmu"></a>

### [↑](#functions) [`bool SSFMLDSASignMu()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignMu(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                    const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sigOut, size_t sigSize);
```

Signs mu in place of the message, hedged ("external mu", FIPS 204 Algorithm 7 line 6), for a
signer that holds the key but not the message. A mu made for another key is not detected; the
signature then verifies under neither key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `sk` | in | `const uint8_t *` | Expanded secret key |
| `skLen` | in | `size_t` | Length of `sk` |
| `mu` | in | `const uint8_t[64]` | Message representative, computed with this key's public key. Must not overlap `sigOut`. |
| `sigOut` | out | `uint8_t *` | Signature |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the set's signature size |

**Returns:** `true` on success; `false`, with `sigOut` zeroed, for a wrong `skLen`, s1 or s2 out of
range, an entropy failure, or (never in practice) the attempt limit.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
static const uint8_t msg[] = "message";
SSFMLDSAContext_t context;
uint8_t mu[SSF_MLDSA_MU_SIZE];
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

/* Anyone with the public key can compute mu ... */
SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
SSFMLDSAUpdate(&context, msg, sizeof(msg) - 1u);

/* ... and the holder of the secret key signs it */
if (SSFMLDSAMuEnd(&context, mu) &&
    SSFMLDSASignMu(SSF_MLDSA_PARAM_65, sk, sizeof(sk), mu, sig, sizeof(sig)))
{
    /* sig verifies with SSFMLDSAVerify() over msg */
}
```

---

<a id="ssfmldsasignmudeterministic"></a>

### [↑](#functions) [`bool SSFMLDSASignMuDeterministic()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignMuDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                                 const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sigOut,
                                 size_t sigSize);
```

As [`SSFMLDSASignMu()`](#ssfmldsasignmu), deterministic.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set |
| `sk` | in | `const uint8_t *` | Expanded secret key |
| `skLen` | in | `size_t` | Length of `sk` |
| `mu` | in | `const uint8_t[64]` | Message representative, computed with this key's public key. Must not overlap `sigOut`. |
| `sigOut` | out | `uint8_t *` | Signature |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the set's signature size |

**Returns:** as [`SSFMLDSASignMu()`](#ssfmldsasignmu), without the entropy failure.

**Example:** see [`SSFMLDSASignMu()`](#ssfmldsasignmu), with this function in place of
`SSFMLDSASignMu()`.
