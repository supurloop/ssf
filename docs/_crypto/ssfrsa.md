# ssfrsa — RSA Signatures and Key Generation

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

RSA signatures (RSASSA-PSS and PKCS#1 v1.5, RFC 8017) and key generation (FIPS 186-5) for
2048-, 3072- and 4096-bit keys in PKCS#1 DER. Much larger and slower than
[ECDSA](ssfecdsa.md) or [Ed25519](ssfed25519.md); use it where interop requires RSA.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfrsa.h ssfsha2.h -->

<a id="dependencies"></a>

## [↑](#ssfrsa--rsa-signatures-and-key-generation) Dependencies

- [`ssfport.h`](../../ssfport.h) — platform entropy (`SSFPortGetEntropy()`), which also gives
  the PSS salt
- [`ssfbn`](ssfbn.md) — big-number arithmetic
- [`ssfasn1`](../../_codec/ssfasn1.h) — PKCS#1 DER
- [`ssfsha2`](ssfsha2.md) — DigestInfo, MGF1, PSS
- [`ssfprng`](ssfprng.md) — prime generation, blinding
- [`ssfcrypt`](ssfcrypt.md) — secure zeroing and constant-time compares

<a id="notes"></a>

## [↑](#ssfrsa--rsa-signatures-and-key-generation) Notes

- **One key, one scheme:** do not sign with both PSS and PKCS#1 v1.5 under one key (RFC 8017 §6).
- **Prefer PSS;** use PKCS#1 v1.5 only where the wire format requires it (its verifiers have
  a history of forgery bugs).
- **Signing and key generation need entropy** from `SSFPortGetEntropy()` (`/dev/urandom` or
  `BCryptGenRandom` on hosts; a hardware TRNG on bare metal), and return `false` without it.
  Every private-key operation is blinded with fresh randomness; PSS also draws a salt. PKCS#1
  v1.5 signatures are still deterministic in value. **Never ship key generation on a target
  without a genuine entropy source**; provision keys off-device instead.
- **Key generation takes seconds on a PC, minutes on a Cortex-M;** keep it out of real-time
  loops and watchdog-guarded startup.
- **Keys are PKCS#1 DER only** (`RSAPublicKey`, two-prime `RSAPrivateKey` v0), not PKCS#8 or
  PEM ([`ssfpkey`](../_codec/ssfpkey.md) unwraps those). Pass the exact DER length: trailing
  bytes are refused.
- **Private keys need balanced primes:** `p` must fill half the modulus's 32-bit limbs
  (rounded up) and `q` fit in as many. Every mainstream generator makes keys like that; a rare
  unbalanced one (say a 2049-bit modulus with a 1009-bit `p`) is refused with `false`.
- **Untrusted keys are safe to pass:** malformed or hostile DER makes every function return
  `false`, never trap. Verify refuses a modulus below
  [`SSF_RSA_CONFIG_VERIFY_MIN_BITS`](#configuration) (default 2048) and an even `e` or one
  below 3, and checks `e < 2^256`. The stricter policy (an enabled size, odd `e >= 65537`) is
  in [`SSFRSAPubKeyIsValid()`](#ssfrsapubkeyisvalid); [`ssfx509`](../_codec/ssfx509.md#ssfx509verifysignature)
  applies its own rule.
- Key generation always uses `e = 65537`.
- **Hash size:** `hashLen` must match the `SSFRSAHash_t` selector (traps otherwise). Key size is
  not cross-checked; SP 800-57 pairs SHA-256 with RSA-2048, SHA-256/384 with RSA-3072, and any
  with RSA-4096.
- **PSS salt:** signing uses `sLen = hashLen`; verify accepts a salt of `0..hashLen` bytes, the
  range TLS 1.3, X.509 and CMS signers use. A longer salt is not supported: OpenSSL before 3.1
  (its default, the maximum) and Python `cryptography`'s `PSS.MAX_LENGTH` make such signatures.
  Sign for SSF with `-sigopt rsa_pss_saltlen:digest` or `PSS.DIGEST_LENGTH`.
  [`ssfx509`](../_codec/ssfx509.md) and [`ssfcms`](ssfcms.md) return `false` for a declared
  `saltLength` above the hash length; passing one to `SSFRSAVerifyPSS()` directly traps.
- **Side channels:** private-key operations use CRT with constant-time recombination and
  constant-time blinding inverse, plus message and exponent blinding. Every signature is
  verified before it is returned, defeating CRT fault attacks. PSS and PKCS#1 v1.5 verify are
  constant-time in the padding check. Key generation's derivation of `d`, `dp`, `dq` and
  [`SSFRSAPrivKeyIsValid()`](#ssfrsaprivkeyisvalid) use only constant-time arithmetic; the
  check's timing shows which test failed and the DER field lengths.
- **Secrets are wiped** on every return path of sign and key generation, including a stack
  scrub below the call ([`SSF_RSA_SIGN_STACK_SCRUB_BYTES`](#ssf-rsa-stack-scrub-bytes)),
  sized for Cortex-M4 GCC `-Os`; other compilers or flags need
  [`SSF_RSA_CONFIG_STACK_SCRUB_MARGIN`](#configuration).
- **Stack is set by the largest enabled size,** for every key size; enable only the sizes your
  peers use. Verify peak stack, Cortex-M4 `-Os`:

  | Largest enabled size | `e = 2^k + 1` (3, 17, 65537) | Any other `e` |
  |---|---|---|
  | 4096 (default) | ~3.7 KB | ~4.2 KB |
  | 3072 | ~2.9 KB | ~3.4 KB |
  | 2048 | ~2.2 KB | ~2.5 KB |

- Each call re-parses the DER key; there is no parsed-key handle.

<a id="configuration"></a>

## [↑](#ssfrsa--rsa-signatures-and-key-generation) Configuration

Options are in [`ssfrsa_opt.h`](../../_opt/ssfrsa_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_RSA_CONFIG_ENABLE_2048` | `1` | 2048-bit keys. Needs `SSF_BN_CONFIG_MAX_BITS ≥ 4096`. |
| `SSF_RSA_CONFIG_ENABLE_3072` | `1` | 3072-bit keys. Needs `SSF_BN_CONFIG_MAX_BITS ≥ 6144`. |
| `SSF_RSA_CONFIG_ENABLE_4096` | `1` | 4096-bit keys. Needs `SSF_BN_CONFIG_MAX_BITS ≥ 8192`. With all three sizes `0`, the module compiles to nothing but `SSFRSAHash_t`. |
| `SSF_RSA_CONFIG_ENABLE_KEYGEN` | `1` | `SSFRSAKeyGen()`; ~3 KB of code. Its peak stack is signing's plus ~0.5 KB (its consistency test runs a private operation one frame deeper): 9.6 KB at RSA-4096. |
| `SSF_RSA_CONFIG_ENABLE_PKCS1_V15` | `1` | `SSFRSASignPKCS1()` / `SSFRSAVerifyPKCS1()` |
| `SSF_RSA_CONFIG_ENABLE_PSS` | `1` | `SSFRSASignPSS()` / `SSFRSAVerifyPSS()` |
| `SSF_RSA_CONFIG_STACK_SCRUB_MARGIN` | `0` | Bytes added to the stack scrub, and to peak stack. Set it when not using Cortex-M4 GCC `-Os`: up to 96 B (sign) / 216 B (keygen) on Cortex-M0+, up to 648 B with `-flto`. |
| `SSF_RSA_CONFIG_VERIFY_MIN_BITS` | `2048` | Smallest modulus the verify functions accept, `1024` to the largest enabled size; lower it only to check trusted legacy signatures. `SSF_X509_CONFIG_RSA_MIN_BITS` must not be below it. |
| `SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS` | `5` | Miller-Rabin rounds per prime candidate; 5 meets FIPS 186-5 Table B.1 (Miller-Rabin only, the higher-strength column) for every size. More only slows key generation. Below 5 (4 with 2048 disabled) is a build error. |

<a id="resources"></a>

## [↑](#ssfrsa--rsa-signatures-and-key-generation) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.7–7.4 KB | — | 4.8–13 KB | — |

- **Flash:** low end is PKCS#1 v1.5 at 2048 only, no key generation.
- **Peak Stack:** signing at the largest enabled size: RSA-2048 4.8 KB, RSA-4096 9.1 KB (13 KB
  with `SSF_BN_MODEXP_WIN_K` 5; see [ssfbn](ssfbn.md#resources)). Key generation adds ~0.5 KB.

<a id="api-summary"></a>

## [↑](#ssfrsa--rsa-signatures-and-key-generation) API Summary

<a id="functions"></a>

### Functions

**[Key management](#key-management)**

| Function | Description |
|----------|-------------|
| [`bool SSFRSAKeyGen(bits, privKeyDerOut, privKeyDerSize, privKeyDerLenOut, pubKeyDerOut, pubKeyDerSize, pubKeyDerLenOut)`](#ssfrsakeygen) | Generate a key pair |
| [`bool SSFRSAPubKeyIsValid(pubKeyDer, pubKeyDerLen)`](#ssfrsapubkeyisvalid) | Validate a public key |
| [`bool SSFRSAPrivKeyIsValid(privKeyDer, privKeyDerLen)`](#ssfrsaprivkeyisvalid) | Validate a private key |

**[FIPS 186-5 keygen post-condition helpers](#fips-helpers)**

| Function | Description |
|----------|-------------|
| [`bool SSFRSAFipsPrimeDistanceOK(p, q, halfBits)`](#fips-helpers) | Check `\|p − q\| > 2^(halfBits − 100)` |
| [`bool SSFRSAFipsDLowerBoundOK(d, halfBits)`](#fips-helpers) | Check `d > 2^halfBits` |
| [`bool SSFRSAFipsECoprimeOK(e, pMinus1, qMinus1)`](#fips-helpers) | Check `gcd(e, λ(n)) == 1` |

**[PKCS#1 v1.5 signatures](#pkcs1-v15)**

| Function | Description |
|----------|-------------|
| [`bool SSFRSASignPKCS1(privKeyDer, ..., hash, hashVal, hashLen, sigOut, sigSize, sigLenOut)`](#ssfrsasignpkcs1) | Sign a hash |
| [`bool SSFRSAVerifyPKCS1(pubKeyDer, ..., hash, hashVal, hashLen, sig, sigLen)`](#ssfrsaverifypkcs1) | Verify a signature |

**[PSS signatures](#pss)**

| Function | Description |
|----------|-------------|
| [`bool SSFRSASignPSS(privKeyDer, ..., hash, hashVal, hashLen, sigOut, sigSize, sigLenOut)`](#ssfrsasignpss) | Sign a hash |
| [`bool SSFRSAVerifyPSS(pubKeyDer, ..., hash, hashVal, hashLen, saltLen, sig, sigLen)`](#ssfrsaverifypss) | Verify a signature |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-rsa-max-key-bits"></a>`SSF_RSA_MAX_KEY_BITS` | Constant | Largest enabled key size in bits |
| <a id="ssf-rsa-max-key-bytes"></a>`SSF_RSA_MAX_KEY_BYTES` | Constant | `SSF_RSA_MAX_KEY_BITS / 8` |
| <a id="ssf-rsa-max-sig-size"></a>`SSF_RSA_MAX_SIG_SIZE` | Constant | `SSF_RSA_MAX_KEY_BYTES`; a signature is exactly the key size |
| <a id="ssf-rsa-max-pub-key-der-size"></a>`SSF_RSA_MAX_PUB_KEY_DER_SIZE` | Constant | Largest `RSAPublicKey` DER |
| <a id="ssf-rsa-max-priv-key-der-size"></a>`SSF_RSA_MAX_PRIV_KEY_DER_SIZE` | Constant | Largest `RSAPrivateKey` DER |
| <a id="ssf-rsa-stack-scrub-bytes"></a>`SSF_RSA_SIGN_STACK_SCRUB_BYTES`, `SSF_RSA_KEYGEN_STACK_SCRUB_BYTES` | Constant | Stack scrubbed below sign / keygen on return, plus the margin: 7,864 / 7,184 at RSA-4096 (6,032 / 5,520 at 3072, 4,200 / 3,856 at 2048) |
| <a id="ssfrsahash-t"></a>`SSFRSAHash_t` | Enum | `SSF_RSA_HASH_SHA256`, `_SHA384`, `_SHA512`; `MIN` / `MAX` are bounds, not selectors |

<a id="function-reference"></a>

## [↑](#ssfrsa--rsa-signatures-and-key-generation) Function Reference

<a id="key-management"></a>

### [↑](#functions) Key Management

<a id="ssfrsakeygen"></a>

#### [`bool SSFRSAKeyGen()`](#functions)

```c
bool SSFRSAKeyGen(uint16_t bits,
                  uint8_t *privKeyDerOut, size_t privKeyDerSize, size_t *privKeyDerLenOut,
                  uint8_t *pubKeyDerOut,  size_t pubKeyDerSize,  size_t *pubKeyDerLenOut);
```

Generates a key pair with `e = 65537` by FIPS 186-5 A.1.3 (probable primes), then runs a pairwise
consistency test: one private-key operation on the encoded key, checked with `e`. The test does not
cover the private key's `d` field (the operation uses the CRT fields) or the public key encoding.
Where a fault there matters, check the private key with
[`SSFRSAPrivKeyIsValid()`](#ssfrsaprivkeyisvalid), and the public key by verifying with it a
signature made with the private key. Slow: see [Notes](#notes). Differences from FIPS 186-5: each
prime gets a fixed budget of 50,000 candidates rather than `5·nlen` / `10·nlen`; a failed
post-condition regenerates both primes; random bits come from [`ssfprng`](ssfprng.md), which is not
an SP 800-90A generator.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bits` | in | `uint16_t` | 2048, 3072 or 4096, enabled; others trap (validate an external value first, below) |
| `privKeyDerOut` | out | `uint8_t *` | `RSAPrivateKey` DER. Non-`NULL`. |
| `privKeyDerSize` | in | `size_t` | `>=` [`SSF_RSA_MAX_PRIV_KEY_DER_SIZE`](#ssf-rsa-max-priv-key-der-size), whatever `bits` is |
| `privKeyDerLenOut` | out | `size_t *` | Bytes written. Non-`NULL`. |
| `pubKeyDerOut` | out | `uint8_t *` | `RSAPublicKey` DER. Non-`NULL`. |
| `pubKeyDerSize` | in | `size_t` | `>=` [`SSF_RSA_MAX_PUB_KEY_DER_SIZE`](#ssf-rsa-max-pub-key-der-size), whatever `bits` is |
| `pubKeyDerLenOut` | out | `size_t *` | Bytes written. Non-`NULL`. |

**Returns:** `true` on success; `false` if entropy is unavailable, (vanishingly rarely) the
bounded prime search fails, or the consistency test fails (a fault or a bug). After a failed
consistency test both buffers are zeroed and both lengths are `0`.

```c
static bool AppRSAKeyGenBitsOK(uint16_t bits)
{
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    if (bits == 2048u) return true;
#endif
#if SSF_RSA_CONFIG_ENABLE_3072 == 1
    if (bits == 3072u) return true;
#endif
#if SSF_RSA_CONFIG_ENABLE_4096 == 1
    if (bits == 4096u) return true;
#endif
    return false;
}
```

**Example:**

<!-- doccheck: body -->
```c
uint8_t priv[SSF_RSA_MAX_PRIV_KEY_DER_SIZE];
uint8_t pub[SSF_RSA_MAX_PUB_KEY_DER_SIZE];
size_t  privLen, pubLen;

if (!SSFRSAKeyGen(2048,
                  priv, sizeof(priv), &privLen,
                  pub,  sizeof(pub),  &pubLen))
{
    /* Entropy unavailable, or the bounded key search failed. */
}
/* priv[0..privLen) is secret; pub[0..pubLen) is public */
```

<a id="ssfrsapubkeyisvalid"></a>

#### [`bool SSFRSAPubKeyIsValid()`](#functions)

```c
bool SSFRSAPubKeyIsValid(const uint8_t *pubKeyDer, size_t pubKeyDerLen);
```

Checks that a public key is well-formed, of an enabled size, with an odd `e >= 65537`. Does not
check that `n` has no small factor.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pubKeyDer` | in | `const uint8_t *` | `RSAPublicKey` DER. Non-`NULL`. |
| `pubKeyDerLen` | in | `size_t` | Exact DER length; `0` returns `false` |

**Returns:** `true` if valid.

<a id="ssfrsaprivkeyisvalid"></a>

#### [`bool SSFRSAPrivKeyIsValid()`](#functions)

```c
bool SSFRSAPrivKeyIsValid(const uint8_t *privKeyDer, size_t privKeyDerLen);
```

Checks a private key as [`SSFRSAPubKeyIsValid()`](#ssfrsapubkeyisvalid) does, and that
`1 < d < n`, and `n = p·q`, `dp`, `dq` and `qInv` (reduced, below `p`) are consistent; `p` and `q`
may be in
either order. Its arithmetic is constant-time; timing shows which test failed and the DER field
lengths. It does not test `p` and `q` for primality or for the FIPS 186-5 distance and
`d` bounds; use the [post-condition helpers](#fips-helpers) for those.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `privKeyDer` | in | `const uint8_t *` | `RSAPrivateKey` DER. Non-`NULL`. |
| `privKeyDerLen` | in | `size_t` | Exact DER length; `0` returns `false` |

**Returns:** `true` if valid.

---

<a id="fips-helpers"></a>

### [↑](#functions) FIPS 186-5 Keygen Post-Condition Helpers

```c
bool SSFRSAFipsPrimeDistanceOK(const SSFBN_t *p, const SSFBN_t *q, uint16_t halfBits);
bool SSFRSAFipsDLowerBoundOK(const SSFBN_t *d, uint16_t halfBits);
bool SSFRSAFipsECoprimeOK(const SSFBN_t *e, const SSFBN_t *pMinus1, const SSFBN_t *qMinus1);
```

The FIPS 186-5 §A.1.1 key-pair criteria [`SSFRSAKeyGen()`](#ssfrsakeygen) applies, exposed
for custom key generation on [`ssfbn`](ssfbn.md) and for compliance tests.

| Function | Returns `true` if | Defends against |
|----------|-------------------|-----------------|
| `SSFRSAFipsPrimeDistanceOK` | `\|p − q\| > 2^(halfBits − 100)`, strictly: equal fails | Fermat factoring |
| `SSFRSAFipsDLowerBoundOK` | `d > 2^halfBits`, strictly: equal fails | small-`d` lattice attacks |
| `SSFRSAFipsECoprimeOK` | `gcd(e, λ(n)) == 1` | `d` not existing |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p`, `q` | in | `const SSFBN_t *` | The primes. Non-`NULL`. |
| `d` | in | `const SSFBN_t *` | Private exponent. Non-`NULL`. |
| `e` | in | `const SSFBN_t *` | Public exponent. Non-`NULL`. |
| `pMinus1`, `qMinus1` | in | `const SSFBN_t *` | `p − 1`, `q − 1`. Non-`NULL`. |
| `halfBits` | in | `uint16_t` | Key bits / 2: 1024, 1536 or 2048 |

**Returns:** as in the table.

---

<a id="pkcs1-v15"></a>

### [↑](#functions) PKCS#1 v1.5 Signatures

Gated on `SSF_RSA_CONFIG_ENABLE_PKCS1_V15`.

<a id="ssfrsasignpkcs1"></a>

#### [`bool SSFRSASignPKCS1()`](#functions)

```c
bool SSFRSASignPKCS1(const uint8_t *privKeyDer, size_t privKeyDerLen,
                     SSFRSAHash_t hash, const uint8_t *hashVal, size_t hashLen,
                     uint8_t *sigOut, size_t sigSize, size_t *sigLenOut);
```

Signs a hash (RFC 8017 §8.2). The value is deterministic, but signing still needs entropy for
blinding.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `privKeyDer` | in | `const uint8_t *` | `RSAPrivateKey` DER. Non-`NULL`; must not change during the call. Overlapping `sigOut` traps. |
| `privKeyDerLen` | in | `size_t` | Exact DER length; `0` returns `false` |
| `hash` | in | `SSFRSAHash_t` | Hash used for `hashVal` |
| `hashVal` | in | `const uint8_t *` | Hash of the message; may lie in `sigOut`. Non-`NULL`. |
| `hashLen` | in | `size_t` | Must match `hash` (32, 48, 64) |
| `sigOut` | out | `uint8_t *` | Signature; also working storage. Non-`NULL`. |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the key size |
| `sigLenOut` | out | `size_t *` | Signature length (the key size), set only on success. Non-`NULL`. |

**Returns:** `true` on success; `false` for a bad key, a small `sigOut`, no entropy, or a failed
self-check, with `sig[0..keyBytes)` zeroed if it was written. Sign checks only what is cheap:
malformed DER, a key size the build does not enable, and `e` even or below 3. Check a key from
outside with [`SSFRSAPrivKeyIsValid()`](#ssfrsaprivkeyisvalid) once, when it is loaded.

<a id="ssfrsaverifypkcs1"></a>

#### [`bool SSFRSAVerifyPKCS1()`](#functions)

```c
bool SSFRSAVerifyPKCS1(const uint8_t *pubKeyDer, size_t pubKeyDerLen,
                       SSFRSAHash_t hash, const uint8_t *hashVal, size_t hashLen,
                       const uint8_t *sig, size_t sigLen);
```

Verifies a signature over a hash.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pubKeyDer` | in | `const uint8_t *` | `RSAPublicKey` DER. Non-`NULL`. |
| `pubKeyDerLen` | in | `size_t` | Exact DER length; `0` returns `false` |
| `hash` | in | `SSFRSAHash_t` | Hash used for `hashVal` |
| `hashVal` | in | `const uint8_t *` | Hash of the message. Non-`NULL`. |
| `hashLen` | in | `size_t` | Must match `hash` |
| `sig` | in | `const uint8_t *` | Signature. Non-`NULL`. |
| `sigLen` | in | `size_t` | Signature length |

**Returns:** `true` if the signature is valid; `false` for any failure, a key below
`SSF_RSA_CONFIG_VERIFY_MIN_BITS` or with an even or too small `e` included, all alike.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t msg[], privDer[], pubDer[];
extern size_t msgLen, privLen, pubLen;
uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
SSFSHA256(msg, (uint32_t)msgLen, hash, sizeof(hash));

uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
size_t  sigLen;
if (!SSFRSASignPKCS1(privDer, privLen,
                     SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                     sig, sizeof(sig), &sigLen))
{
    /* No entropy, or a bad key */
}

if (!SSFRSAVerifyPKCS1(pubDer, pubLen,
                       SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                       sig, sigLen))
{
    /* Reject. */
}
```

---

<a id="pss"></a>

### [↑](#functions) RSA-PSS Signatures

Gated on `SSF_RSA_CONFIG_ENABLE_PSS`.

<a id="ssfrsasignpss"></a>

#### [`bool SSFRSASignPSS()`](#functions)

```c
bool SSFRSASignPSS(const uint8_t *privKeyDer, size_t privKeyDerLen,
                   SSFRSAHash_t hash, const uint8_t *hashVal, size_t hashLen,
                   uint8_t *sigOut, size_t sigSize, size_t *sigLenOut);
```

Signs a hash (RFC 8017 §8.1) with a random salt of `hashLen` bytes, so each call gives a
different valid signature.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `privKeyDer` | in | `const uint8_t *` | `RSAPrivateKey` DER. Non-`NULL`; must not change during the call. Overlapping `sigOut` traps. |
| `privKeyDerLen` | in | `size_t` | Exact DER length; `0` returns `false` |
| `hash` | in | `SSFRSAHash_t` | Hash used for `hashVal` |
| `hashVal` | in | `const uint8_t *` | Hash of the message; may lie in `sigOut`. Non-`NULL`. |
| `hashLen` | in | `size_t` | Must match `hash` |
| `sigOut` | out | `uint8_t *` | Signature; also working storage. Non-`NULL`. |
| `sigSize` | in | `size_t` | Size of `sigOut`; at least the key size |
| `sigLenOut` | out | `size_t *` | Signature length, set only on success. Non-`NULL`. |

**Returns:** as [`SSFRSASignPKCS1()`](#ssfrsasignpkcs1).

<a id="ssfrsaverifypss"></a>

#### [`bool SSFRSAVerifyPSS()`](#functions)

```c
bool SSFRSAVerifyPSS(const uint8_t *pubKeyDer, size_t pubKeyDerLen,
                     SSFRSAHash_t hash, const uint8_t *hashVal, size_t hashLen, size_t saltLen,
                     const uint8_t *sig, size_t sigLen);
```

Verifies a PSS signature over a hash, in constant time.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pubKeyDer` | in | `const uint8_t *` | `RSAPublicKey` DER. Non-`NULL`. |
| `pubKeyDerLen` | in | `size_t` | Exact DER length; `0` returns `false` |
| `hash` | in | `SSFRSAHash_t` | Hash used for `hashVal` |
| `hashVal` | in | `const uint8_t *` | Hash of the message. Non-`NULL`. |
| `hashLen` | in | `size_t` | Must match `hash` |
| `saltLen` | in | `size_t` | Signer's salt length, `0..hashLen` (usually `hashLen`, as `SSFRSASignPSS()` uses) |
| `sig` | in | `const uint8_t *` | Signature. Non-`NULL`. |
| `sigLen` | in | `size_t` | Signature length |

**Returns:** `true` if the signature is valid; `false` for any failure, a key below
`SSF_RSA_CONFIG_VERIFY_MIN_BITS` or with an even or too small `e` included, all alike.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t msg[], privDer[], pubDer[];
extern size_t msgLen, privLen, pubLen;
uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
SSFSHA256(msg, (uint32_t)msgLen, hash, sizeof(hash));

uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
size_t  sigLen;

if (!SSFRSASignPSS(privDer, privLen,
                   SSF_RSA_HASH_SHA256, hash, sizeof(hash),
                   sig, sizeof(sig), &sigLen))
{
    /* No entropy, or a bad key */
}

if (!SSFRSAVerifyPSS(pubDer, pubLen,
                     SSF_RSA_HASH_SHA256, hash, sizeof(hash), sizeof(hash),
                     sig, sigLen))
{
    /* Reject. */
}
```
