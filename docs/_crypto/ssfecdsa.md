# ssfecdsa — ECDSA Signatures and ECDH Key Agreement

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

ECDSA signatures (FIPS 186-5) with deterministic RFC 6979 nonces, and ECDH key agreement
(SP 800-56A rev. 3, SEC 1), over NIST P-256 and P-384. The caller hashes the message.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfecdsa.h ssfsha2.h ssfhkdf.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfecdsa--ecdsa-signatures-and-ecdh-key-agreement) Dependencies

- [`ssfport.h`](../../ssfport.h) — `SSFPortGetEntropy()` for key generation
- [`ssfec`](ssfec.md) — curve arithmetic
- [`ssfbn`](ssfbn.md) — big numbers
- [`ssfhmac`](ssfhmac.md) — RFC 6979 nonces
- [`ssfprng`](ssfprng.md) — key generation only
- [`ssfcrypt`](ssfcrypt.md) — constant-time helpers
- [`ssfasn1`](../_codec/ssfasn1.md) — DER encoding, only when [`SSF_ECDSA_CONFIG_ENABLE_SIGN`](#configuration) is `1`

<a id="notes"></a>

## [↑](#ssfecdsa--ecdsa-signatures-and-ecdh-key-agreement) Notes

- **`KeyGen` needs real entropy.** It seeds from `SSFPortGetEntropy()` (`/dev/urandom` on
  POSIX, `BCryptGenRandom` on Windows). On bare metal port it to a TRNG, or generate keys off
  device and use [`SSFECDSAPubKeyFromPrivKey()`](#ssfecdsapubkeyfromprivkey). Predictable keys
  break everything.
- **Signing needs no RNG** and is deterministic (RFC 6979): the same key and hash give the same
  signature. The nonce HMAC uses the digest's own hash, chosen from `hashLen` (20, 32, 48, 64 →
  SHA-1, -256, -384, -512); other lengths use the curve's hash. A SHA-3 or SHA-512/256 digest
  therefore gets a SHA-2 HMAC: still safe, but the signature differs from RFC 6979's.
- **Fault attacks:** with deterministic nonces, one faulty signature plus a correct one of the
  same hash reveals the private key. If an attacker can glitch the device and it may sign a hash
  twice, set [`SSF_ECDSA_CONFIG_VERIFY_AFTER_SIGN`](#configuration) `1`, or pass selected
  signatures to [`SSFECDSAVerify()`](#ssfecdsaverify) before releasing them.
- **Hash per curve:** use SHA-256 with P-256 and SHA-384 with P-384. Any `hashLen` from 1 to 64
  is accepted; a longer digest is truncated to the curve size (FIPS 186-5 §6.4.1 step 2), a shorter one
  lowers security. Sign and verify must use the same hash algorithm.
- Formats ([sizes](#ssf-ecdsa-max-priv-key-size)): private key is a raw big-endian integer of
  exactly `coordBytes` (32 / 48); public key is SEC 1 uncompressed `0x04 ‖ X ‖ Y` (65 / 97);
  compressed keys are rejected. Signature is DER `SEQUENCE { INTEGER r, INTEGER s }`, at
  most 72 bytes for P-256 and 104 for P-384. Most are within a few bytes of that, but any shorter
  valid one (8 bytes at least) is accepted.
- **`Verify` accepts only strict DER** (canonical lengths, minimal positive integers, no
  trailing data) and `r`, `s` in `[1, n−1]`, so the encoding is not malleable. The value is, as
  in any ECDSA: `(r, n − s)` also verifies (there is no low-S rule). Do not use a signature's
  bytes as a unique identifier for the message.
- **ECDH output is not a key.** Derive keys from it with [`ssfhkdf`](ssfhkdf.md).
- `Verify` and `ECDHComputeSecret` validate the peer public key (on curve, in range, not
  identity) before any arithmetic, which blocks invalid-curve attacks.
- Signing and ECDH are constant-time and wipe their secret intermediates; verification is
  variable-time, on public data only. Erase your own `privKey` buffer when done.

<a id="configuration"></a>

## [↑](#ssfecdsa--ecdsa-signatures-and-ecdh-key-agreement) Configuration

Options are in [`_opt/ssfecdsa_opt.h`](../../_opt/ssfecdsa_opt.h). Curves are enabled in
[`ssfec`](ssfec.md#configuration).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_ECDSA_CONFIG_VERIFY_AFTER_SIGN` | `0` | `1`: `Sign` verifies each signature before releasing it, so a fault returns `false` instead of leaking the key ([Notes](#notes)). Makes signing about 5× slower. Ignored without `ENABLE_SIGN`. |
| `SSF_ECDSA_CONFIG_ENABLE_SIGN` | `1` | `0` removes `SSFECDSASign()` and the module's only use of `ssfasn1`, for verify-only builds. [`SSF_CRYPT_PROFILE_MIN_MEMORY`](ssfcrypt.md#configuration) defaults it to `0`. |
| `SSF_ECDSA_CONFIG_ENABLE_STACK_SCRUB` | `1` | `1`: `Sign`, `KeyGen`, `PubKeyFromPrivKey` and `SSFECDHComputeSecret` zero the freed stack below them before returning, where the ssfbn and ssfec calls left secret-dependent values. |
| `SSF_ECDSA_CONFIG_SIGN_STACK_SCRUB_SIZE` | `4608`; `7168` with `VERIFY_AFTER_SIGN`; else `5120` if an enabled curve has no [fixed-base table](ssfec.md#configuration) | Bytes `Sign`, `KeyGen` and `PubKeyFromPrivKey` zero below their frame; their peak stack is at least this plus that frame. `Sign` needs, on Cortex-M / x86-64: 4 KB with the default options; 6.8 / 7.0 KB with `VERIFY_AFTER_SIGN`; 4.8 / 6.8 KB without the tables; up to 7.8 KB on x86-64 with both. On a 64-bit host without the tables, set `7168`, or `8192` with `VERIFY_AFTER_SIGN`. |
| `SSF_ECDSA_CONFIG_ECDH_STACK_SCRUB_SIZE` | `6656` | Bytes `SSFECDHComputeSecret` zeroes. Measured need on x86-64: about 6.1 KB. |

<a id="resources"></a>

## [↑](#ssfecdsa--ecdsa-signatures-and-ecdh-key-agreement) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.8–3.8 KB | — | 3.6–8.3 KB | — |

- **Flash and Peak Stack:** `SSF_ECDSA_CONFIG_ENABLE_SIGN` (signing, RFC 6979 nonces), `SSF_ECDSA_CONFIG_VERIFY_AFTER_SIGN`, the stack scrub sizes and P-384 in ssfec. Verify and ECDH on P-256 only is the low end.

<a id="api-summary"></a>

## [↑](#ssfecdsa--ecdsa-signatures-and-ecdh-key-agreement) API Summary

<a id="functions"></a>

### Functions

**[Key management](#key-management)**

| Function | Description |
|----------|-------------|
| [`bool SSFECDSAKeyGen(curve, privKeyOut, privKeySize, pubKeyOut, pubKeySize, pubKeyLenOut)`](#ssfecdsakeygen) | Generate a key pair |
| [`bool SSFECDSAPubKeyFromPrivKey(curve, privKey, privKeyLen, pubKeyOut, pubKeySize, pubKeyLenOut)`](#ssfecdsapubkeyfromprivkey) | Public key from a private key |
| [`bool SSFECDSAPubKeyIsValid(curve, pubKey, pubKeyLen)`](#ssfecdsapubkeyisvalid) | Validate a public key |

**[ECDSA sign / verify](#sign-verify)**

| Function | Description |
|----------|-------------|
| [`bool SSFECDSASign(curve, privKey, privKeyLen, hash, hashLen, sigOut, sigSize, sigLenOut)`](#ssfecdsasign) | Sign a hash (DER) |
| [`bool SSFECDSAVerify(curve, pubKey, pubKeyLen, hash, hashLen, sig, sigLen)`](#ssfecdsaverify) | Verify a signature |

**[ECDH key agreement](#ecdh)**

| Function | Description |
|----------|-------------|
| [`bool SSFECDHComputeSecret(curve, privKey, privKeyLen, peerPubKey, peerPubKeyLen, secretOut, secretSize, secretLenOut)`](#ssfecdhcomputesecret) | Raw ECDH shared secret |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-ecdsa-max-priv-key-size"></a>`SSF_ECDSA_MAX_PRIV_KEY_SIZE` | Constant | Largest private key: `48` with P-384 enabled, else `32` ([`SSF_EC_MAX_COORD_BYTES`](ssfec.md#ssf-ec-max-coord-bytes)) |
| <a id="ssf-ecdsa-max-pub-key-size"></a>`SSF_ECDSA_MAX_PUB_KEY_SIZE` | Constant | Largest public key: `97`, else `65` |
| <a id="ssf-ecdsa-max-sig-size"></a>`SSF_ECDSA_MAX_SIG_SIZE` | Constant | Largest signature: `104`, else `72` |
| <a id="ssf-ecdh-max-secret-size"></a>`SSF_ECDH_MAX_SECRET_SIZE` | Constant | Largest shared secret; same as the private key |

<a id="function-reference"></a>

## [↑](#ssfecdsa--ecdsa-signatures-and-ecdh-key-agreement) Function Reference

<a id="key-management"></a>

### [↑](#functions) Key Management

<a id="ssfecdsakeygen"></a>
```c
bool SSFECDSAKeyGen(SSFECCurve_t curve,
                    uint8_t *privKeyOut, size_t privKeySize,
                    uint8_t *pubKeyOut,  size_t pubKeySize, size_t *pubKeyLenOut);
```
Generates a private key in `[1, n−1]` from a PRNG seeded with
[`SSF_PRNG_ENTROPY_SIZE`](ssfprng.md#ssf-prng-entropy-size) entropy bytes, and its public key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Curve |
| `privKeyOut` | out | `uint8_t *` | Private key. Non-`NULL`. |
| `privKeySize` | in | `size_t` | `≥ coordBytes`; exactly `coordBytes` are written |
| `pubKeyOut` | out | `uint8_t *` | Public key. Non-`NULL`. |
| `pubKeySize` | in | `size_t` | `≥ 1 + 2·coordBytes` |
| `pubKeyLenOut` | out | `size_t *` | Public key length. Non-`NULL`. |

**Returns:** `true` on success; `false` if entropy is unavailable. Undersized buffers trap via
`SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t priv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];   /* 32 B for P-256 */
uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];     /* 65 B for P-256 */
size_t  pubLen;

if (!SSFECDSAKeyGen(SSF_EC_CURVE_P256,
                    priv, sizeof(priv),
                    pub,  sizeof(pub), &pubLen))
{
    /* no entropy: port SSFPortGetEntropy() */
}
```

<a id="ssfecdsapubkeyfromprivkey"></a>
```c
bool SSFECDSAPubKeyFromPrivKey(SSFECCurve_t curve,
                               const uint8_t *privKey, size_t privKeyLen,
                               uint8_t *pubKeyOut, size_t pubKeySize, size_t *pubKeyLenOut);
```
Derives the public key from a private key, e.g. one provisioned at manufacture.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Curve |
| `privKey` | in | `const uint8_t *` | Private key. Non-`NULL`. |
| `privKeyLen` | in | `size_t` | Exactly `coordBytes` |
| `pubKeyOut` | out | `uint8_t *` | Public key. Non-`NULL`. |
| `pubKeySize` | in | `size_t` | `≥ 1 + 2·coordBytes` |
| `pubKeyLenOut` | out | `size_t *` | Public key length. Non-`NULL`. |

**Returns:** `true` on success; `false` if the key is not in `[1, n−1]`. Wrong lengths trap via
`SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t provisioned_priv[32];

uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
size_t  pubLen;

SSFECDSAPubKeyFromPrivKey(SSF_EC_CURVE_P256,
                          provisioned_priv, 32,
                          pub, sizeof(pub), &pubLen);
/* pub is the device's public key */
```

<a id="ssfecdsapubkeyisvalid"></a>
```c
bool SSFECDSAPubKeyIsValid(SSFECCurve_t curve, const uint8_t *pubKey, size_t pubKeyLen);
```
Checks that a SEC 1 uncompressed public key decodes to a valid point (on curve, in range, not
identity). Use it before storing a key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Curve |
| `pubKey` | in | `const uint8_t *` | Public key. Non-`NULL`. |
| `pubKeyLen` | in | `size_t` | Public key length |

**Returns:** `true` if valid.

---

<a id="sign-verify"></a>

### [↑](#functions) ECDSA Sign and Verify

<a id="ssfecdsasign"></a>
```c
bool SSFECDSASign(SSFECCurve_t curve,
                  const uint8_t *privKey, size_t privKeyLen,
                  const uint8_t *hash,    size_t hashLen,
                  uint8_t *sigOut, size_t sigSize, size_t *sigLenOut);
```
Signs `hash` with a deterministic RFC 6979 nonce ([Notes](#notes)). Present only when
`SSF_ECDSA_CONFIG_ENABLE_SIGN` is `1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Curve |
| `privKey` | in | `const uint8_t *` | Private key. Non-`NULL`. |
| `privKeyLen` | in | `size_t` | Exactly `coordBytes` |
| `hash` | in | `const uint8_t *` | Digest. Non-`NULL`. |
| `hashLen` | in | `size_t` | `1`–`64`; see [hash per curve](#notes) |
| `sigOut` | out | `uint8_t *` | DER signature. Non-`NULL`. |
| `sigSize` | in | `size_t` | Size of `sigOut`; [`SSF_ECDSA_MAX_SIG_SIZE`](#ssf-ecdsa-max-sig-size) always fits |
| `sigLenOut` | out | `size_t *` | Signature length. Non-`NULL`. |

**Returns:** `true` on success; `false` if the private key is not in `[1, n−1]`, `sigOut` is too
small, or the verify-after-sign check failed (nothing is written then).

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t priv[32], msg[];
extern size_t        msgLen;

uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
SSFSHA256(msg, (uint32_t)msgLen, hash, sizeof(hash));

uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
size_t  sigLen;

if (!SSFECDSASign(SSF_EC_CURVE_P256,
                  priv, 32,
                  hash, sizeof(hash),
                  sig,  sizeof(sig), &sigLen))
{
    /* invalid privKey */
}
```

<a id="ssfecdsaverify"></a>
```c
bool SSFECDSAVerify(SSFECCurve_t curve,
                    const uint8_t *pubKey, size_t pubKeyLen,
                    const uint8_t *hash,   size_t hashLen,
                    const uint8_t *sig,    size_t sigLen);
```
Validates the public key and the [strict DER](#notes) signature, then checks it against
`hash`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Curve |
| `pubKey` | in | `const uint8_t *` | Signer's public key. Non-`NULL`. |
| `pubKeyLen` | in | `size_t` | Public key length |
| `hash` | in | `const uint8_t *` | Digest. Non-`NULL`. |
| `hashLen` | in | `size_t` | `1`–`64`; same algorithm as the signer |
| `sig` | in | `const uint8_t *` | DER signature. Non-`NULL`. |
| `sigLen` | in | `size_t` | Signature length |

**Returns:** `true` if the signature is valid; `false` otherwise. Treat every `false` alike.

**Example:**

<!-- doccheck: skip continues the example above -->
```c
if (!SSFECDSAVerify(SSF_EC_CURVE_P256,
                    peerPub, peerPubLen,
                    hash,    sizeof(hash),
                    sig,     sigLen))
{
    return;   /* reject */
}
```

---

<a id="ecdh"></a>

### [↑](#functions) ECDH Key Agreement

<a id="ssfecdhcomputesecret"></a>
```c
bool SSFECDHComputeSecret(SSFECCurve_t curve,
                          const uint8_t *privKey,    size_t privKeyLen,
                          const uint8_t *peerPubKey, size_t peerPubKeyLen,
                          uint8_t *secretOut, size_t secretSize, size_t *secretLenOut);
```
Computes the X coordinate of `privKey · peerPubKey`, big-endian, after validating the peer key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Curve |
| `privKey` | in | `const uint8_t *` | Our private key. Non-`NULL`. |
| `privKeyLen` | in | `size_t` | Exactly `coordBytes` |
| `peerPubKey` | in | `const uint8_t *` | Peer's public key. Non-`NULL`. |
| `peerPubKeyLen` | in | `size_t` | Peer key length |
| `secretOut` | out | `uint8_t *` | Shared secret. Non-`NULL`. |
| `secretSize` | in | `size_t` | `≥ coordBytes` |
| `secretLenOut` | out | `size_t *` | `coordBytes`. Non-`NULL`. |

**Returns:** `true` on success; `false` if the peer key is invalid, the private key is not in
`[1, n−1]`, or the shared point is the identity. Wrong lengths trap via `SSF_REQUIRE`. Derive
keys from the output with [`SSFHKDF()`](ssfhkdf.md#ssfhkdf).

**Example:**

<!-- doccheck: body -->
```c
/* ECDH, then HKDF to two 32-byte keys */
extern const uint8_t myPriv[32], peerPub[65];  /* our key; the peer's SEC 1 key */
size_t peerPubLen = sizeof(peerPub);
uint8_t shared[SSF_ECDH_MAX_SECRET_SIZE];
size_t  sharedLen;

if (!SSFECDHComputeSecret(SSF_EC_CURVE_P256,
                          myPriv, 32,
                          peerPub, peerPubLen,
                          shared, sizeof(shared), &sharedLen))
{
    return;   /* invalid peer key */
}

uint8_t clientKey[32];
uint8_t serverKey[32];
const uint8_t salt[] = "session-salt";

SSFHKDF(SSF_HMAC_HASH_SHA256,
        salt, sizeof(salt) - 1,
        shared, sharedLen,
        (const uint8_t *)"client write key", 16,
        clientKey, sizeof(clientKey));

SSFHKDF(SSF_HMAC_HASH_SHA256,
        salt, sizeof(salt) - 1,
        shared, sharedLen,
        (const uint8_t *)"server write key", 16,
        serverKey, sizeof(serverKey));

SSFCryptSecureZero(shared, sizeof(shared));
```
