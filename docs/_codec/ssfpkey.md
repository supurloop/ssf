# ssfpkey — Private Key Codec

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Decodes an unencrypted private key file, PEM or DER, into the form the SSF signing functions
take: a PKCS#1 `RSAPrivateKey` for [`SSFRSASignPSS()`](../_crypto/ssfrsa.md), a curve-size
scalar for [`SSFECDSASign()`](../_crypto/ssfecdsa.md), a seed and public key for
[`SSFEd25519Sign()`](../_crypto/ssfed25519.md), or an ML-DSA seed or expanded key for
[`SSFMLDSASignFromSeed()` / `SSFMLDSASign()`](../_crypto/ssfmldsa.md). Every key is validated
before it is returned.
No filesystem access: the input is a buffer the caller supplies. A P-256 / P-384 key can also
be rebuilt from its raw scalar alone with [`SSFPKeyFromECPriv()`](#ssfpkeyfromecpriv), so a
device can store just the 32 or 48 bytes that [`SSFECDSAKeyGen()`](../_crypto/ssfecdsa.md)
produced, and an ML-DSA key from its 32-byte seed or its expanded key with
[`SSFPKeyFromMLDSA()`](#ssfpkeyfrommldsa). It also writes a key back out, as DER or PEM, in the layouts OpenSSL writes
([`SSFPKeyEncodeDER()`](#ssfpkeyencodeder), [`SSFPKeyEncodePEM()`](#ssfpkeyencodepem)), so a
key generated on the device can be stored in a standard format or exported for tools.
Public key files ("PUBLIC KEY") are decoded by [`ssfx509`](ssfx509.md#ssfx509decodepubkeypem),
for verification.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfpkey.h ssfecdsa.h ssfsha2.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfpkey--private-key-codec) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfasn1`](ssfasn1.md) — DER parsing
- [`ssfpem`](ssfpem.md) — PEM blocks (only `SSFPKeyDecodePEM()` and `SSFPKeyEncodePEM()`)
- [`ssfecdsa`](../_crypto/ssfecdsa.md), [`ssfed25519`](../_crypto/ssfed25519.md),
  [`ssfrsa`](../_crypto/ssfrsa.md), [`ssfmldsa`](../_crypto/ssfmldsa.md) — key validation and
  public-key derivation
- [`ssfcrypt`](../_crypto/ssfcrypt.md) — `SSFCryptSecureZero()`

<a id="notes"></a>

## [↑](#ssfpkey--private-key-codec) Notes

- **Formats.**

  | Format | PEM label | Keys | Encoder `SSFPKeyFormat_t` |
  |---|---|---|---|
  | PKCS#8 `PrivateKeyInfo` v1 / `OneAsymmetricKey` v2 (RFC 5208, RFC 5958) | `PRIVATE KEY` | RSA, P-256, P-384, Ed25519 (RFC 8410), ML-DSA-44 / 65 / 87 (RFC 9881; decoded only) | `SSF_PKEY_FORMAT_PKCS8` (writes v1) |
  | SEC 1 `ECPrivateKey` (RFC 5915) | `EC PRIVATE KEY` | P-256, P-384 | `SSF_PKEY_FORMAT_SEC1` |
  | PKCS#1 `RSAPrivateKey` (RFC 8017) | `RSA PRIVATE KEY` | RSA 2048 to 4096 bits ([`ssfrsa`](../_crypto/ssfrsa.md)) | `SSF_PKEY_FORMAT_PKCS1` |

  In PEM the label decides the format; a body that does not match its label is refused. In DER
  the format is recognised from the structure.
- **Refused.** Encrypted keys (`ENCRYPTED PRIVATE KEY`, and legacy PEM with `Proc-Type`
  headers): decrypting needs PBKDF2 and AES-CBC, which SSF does not carry for this. X25519 /
  X448 keys, other curves, explicit curve parameters, multi-prime RSA and any version number
  other than the ones the formats define. Also refused, though some tools write them: RSA-PSS
  keys under the `id-RSASSA-PSS` OID (`openssl genpkey -algorithm RSA-PSS`; generate an
  `rsaEncryption` key instead, which signs RSA-PSS just the same), a compressed EC public key in
  the file (`-conv_form compressed`; the match check compares uncompressed points), and RSA
  PKCS#8 whose AlgorithmIdentifier omits the NULL parameters (RFC 8017 requires it). A PEM buffer must hold exactly one key block; other
  blocks (`EC PARAMETERS`, `CERTIFICATE`, ...) are checked and skipped, so a malformed one still
  fails the decode.
- **Validation.** EC: the scalar must be in [1, n − 1]; a scalar shorter than the curve size
  (leading zero bytes dropped by some encoders) is left-padded, a longer one refused. RSA:
  [`SSFRSAPrivKeyIsValid()`](../_crypto/ssfrsa.md) (n = p·q, exponents and CRT values
  consistent). Ed25519: a 32-byte seed. A standalone SEC 1 key must name its curve; under
  PKCS#8 the curve may come from the wrapper, and if both name one they must agree. Framing is
  exact: no trailing bytes at any level.
- **ML-DSA keys** (RFC 9881 6; a build of [`ssfmldsa`](../_crypto/ssfmldsa.md) with signing,
  and the key's parameter set enabled). The PKCS#8 `privateKey` holds one of three forms, all
  decoded:

  | Form | Content | DER size, ML-DSA-44 / 65 / 87 | Result |
  |---|---|---|---|
  | `seed` | the 32-byte seed | 54 | the seed in `priv` |
  | `expandedKey` | the FIPS 204 private key | 2,588 / 4,060 / 4,924 | `mldsaSk` points at it in the DER |
  | `both` | the seed, then the expanded key | 2,626 / 4,098 / 4,962 | the seed in `priv` |

  A `both` key is expanded from its seed and compared with the expanded key in the file; one
  that differs is refused (RFC 9881 8.2). An expanded key alone is checked with
  [`SSFMLDSACheckSecretKey()`](../_crypto/ssfmldsa.md): its length, the range of its secret
  vectors and that its public-key hash and `t0` follow from the rest. The AlgorithmIdentifier
  must have no parameters, and a PKCS#8 v2 public key is refused. `pub` holds `tr`, the 64-byte
  SHAKE256 hash of the public key (FIPS 204 Algorithm 6), not the public key itself, which is
  1,312 to 2,592 bytes: a certificate is matched to the key by hashing its public key. Prefer
  the seed form: it is the smallest, it is what `openssl genpkey` can write
  (`-provparam ml-dsa.output_formats=seed-only`), and the key then needs no memory outside the
  `SSFPKey_t`. ML-DSA keys are not encoded: `SSFPKeyEncodeDER()` returns `false` for one.
- **Public key check.** EC and Ed25519 keys always come back with their public key, derived
  from the private key. If the file also holds one (SEC 1 `[1]`, PKCS#8 v2 `[1]`) it must be
  equal, uncompressed for EC; a mismatched or corrupted file fails at load rather than at first
  use. RSA files carrying a PKCS#8 v2 public key are refused, since checking it would need it
  re-encoded; no common tool writes one.
- **Where the key lives.** For EC, Ed25519 and an ML-DSA seed the key is copied into the
  `SSFPKey_t`. For RSA, `rsaDer` points into the DER that was decoded (the input for
  `SSFPKeyDecodeDER()`, `derBuf` for `SSFPKeyDecodePEM()`), so that buffer must outlive the key;
  so does `mldsaSk` for an ML-DSA key given as its expanded key alone (for
  `SSFPKeyFromMLDSA()`, the caller's own buffer). After a failed decode, or
  `SSFPKeyWipe()`, `type` is `SSF_PKEY_TYPE_NONE`.
- **Secret handling.** On any failure the `SSFPKey_t` is zeroed, and `SSFPKeyDecodePEM()`
  zeroes all of `derBuf`. On success `derBuf` holds the key's DER; wipe it with
  `SSFCryptSecureZero()` when it is no longer needed, and the key with
  [`SSFPKeyWipe()`](#ssfpkeywipe). Key bytes are never traced.
- **Encoding.** The output is what OpenSSL writes for the same key (`openssl pkey`, `openssl
  ec`, `openssl rsa -traditional`), byte for byte, and decodes back to an equal key:
  - PKCS#8 v1 with no public key: EC as `id-ecPublicKey` with the named curve and the SEC 1
    key inside without its curve but with its public key; Ed25519 as `id-Ed25519` with the
    32-byte seed; RSA as `rsaEncryption` with NULL parameters and the PKCS#1 key inside.
  - SEC 1 with both the curve (`[0]`) and the public key (`[1]`).
  - PKCS#1: the key's own DER, copied.
  - The EC scalar is always written at the curve size (32 or 48 bytes), leading zero bytes
    kept, so the length of the output never depends on the key's value.
- **What the encoder checks.** Only the structure: the lengths agree with `type` (an EC scalar
  and an uncompressed point of the curve size, a 32-byte Ed25519 seed and public key, a
  non-empty `rsaDer` of at most 64 KB) and no field of another key type is set. The key is not
  validated again, so encode keys made by the decoders or
  [`SSFPKeyFromECPriv()`](#ssfpkeyfromecpriv). A format the key type has no encoding in (SEC 1
  for RSA or Ed25519, PKCS#1 for an EC or Ed25519 key) returns `false`; a key of type `NONE`, an
  out-of-range type or format, and output overlapping the key are programming errors
  (`SSF_REQUIRE`).
- **Encoder output.** As [`SSFPEMEncode()`](ssfpem.md): a `NULL` output only measures;
  `*derLenOut` / `*pemLenOut` is always the length needed, NUL not counted (0 when the format
  has no encoding for the key); on any failure the whole output buffer is zeroed. The key is
  written straight into the output, with no other copy. `SSFPKeyEncodePEM()` writes the DER into
  the caller's `derBuf` first and zeroes all of it on every return. Both are constant-time in
  the key's value: checked as compiled for EC and Ed25519 keys as for
  [`ssfbase64`](ssfbase64.md).
- **Encoder sizes.** [`SSF_PKEY_EC_DER_MAX_SIZE`](#api-summary) (185) and
  `SSF_PKEY_EC_PEM_MAX_SIZE` (307, NUL included) fit any EC or Ed25519 key in any format (the
  largest is P-384 PKCS#8). An RSA key's PKCS#8 DER is its PKCS#1 DER (`rsaDerLen`) plus 26
  bytes for 2048 to 4096-bit keys; measure first to size a buffer exactly.
- **Cost.** EC and RSA loading each cost one private-key-sized operation, a load-time cost,
  not a per-signature one. An ML-DSA key costs one key expansion (seed, `both`) or one
  `SSFMLDSACheckSecretKey()` (expanded key): [ssfmldsa Cost](../_crypto/ssfmldsa.md#cost). [`SSFPKeyFromECPriv()`](#ssfpkeyfromecpriv) costs the same as
  loading an EC key: one public-key derivation (a fixed-base scalar multiplication, about the
  cost of one key generation). Encoding needs no key operation. Sizes: [Resources](#resources).

<a id="configuration"></a>

## [↑](#ssfpkey--private-key-codec) Configuration

No options file. The curves follow `SSF_EC_CONFIG_ENABLE_P256` / `_P384`
([`ssfec`](../_crypto/ssfec.md)); a key on a disabled curve is refused as unknown, and
`SSFPKeyFromECPriv()` returns false for one. RSA
follows the `SSF_RSA_CONFIG_ENABLE_*` key sizes ([`ssfrsa`](../_crypto/ssfrsa.md)): with none
built, an RSA key is refused, and one of a size not built fails validation. ML-DSA follows
`SSF_MLDSA_CONFIG_ENABLE_44` / `_65` / `_87` and `SSF_MLDSA_CONFIG_ENABLE_SIGN`
([`ssfmldsa`](../_crypto/ssfmldsa.md)): a key of a set not built, or any ML-DSA key in a
verify-only build, is refused, and `SSFPKeyFromMLDSA()` returns false for one. The
unit-test entry point is gated by `SSF_CONFIG_PKEY_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfpkey--private-key-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.5–4.3 KB | — | 4.6–8.5 KB | — |

- **Flash:** 3.6 KB without ML-DSA keys, 4.3 KB with them (measured 2026-12-06).
- **Peak Stack:** loading a private key. An RSA key is checked at the largest RSA size enabled in ssfrsa (8.4 KB at RSA-4096); an EC key costs a public-key derivation. An RSA-2048-only build peaks at 4.6 KB. An ML-DSA key needs about 8.5 KB whatever its form: a 4.9 KB copy of the expanded key (the largest set's size) over the key expansion.
- Encoding needs no key operation and stays under 0.5 KB.

<a id="api-summary"></a>

## [↑](#ssfpkey--private-key-codec) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_PKEY_MAX_PRIV_SIZE` | Constant | `48`: the largest `priv` (P-384 scalar). |
| `SSF_PKEY_MAX_PUB_SIZE` | Constant | `97`: the largest `pub` (P-384 uncompressed point). |
| `SSF_PKEY_MLDSA_TR_SIZE` | Constant | `64`: the `pub` of an ML-DSA key (`tr`). |
| `SSF_PKEY_EC_DER_MAX_SIZE` | Constant | `185`: fits the DER of any EC or Ed25519 key in any format. |
| `SSF_PKEY_EC_PEM_MAX_SIZE` | Constant | `307`: fits its PEM, NUL included. |
| `SSFPKeyFormat_t` | Enum | `SSF_PKEY_FORMAT_PKCS8`, `_SEC1`, `_PKCS1`: the encodings the encoder writes. |
| `SSFPKeyType_t` | Enum | `SSF_PKEY_TYPE_NONE` (`0`: no key; what a zeroed, wiped or failed-decode `SSFPKey_t` holds), `SSF_PKEY_TYPE_RSA`, `_P256`, `_P384`, `_ED25519`, `_MLDSA44`, `_MLDSA65`, `_MLDSA87`. |
| `SSFPKey_t` | Struct | `type`; RSA: `rsaDer`, `rsaDerLen`; EC: `priv` / `privLen` (32 or 48-byte scalar), `pub` / `pubLen` (65 or 97-byte uncompressed point); Ed25519: `priv` (32-byte seed), `pub` (32 bytes); ML-DSA: `priv` (32-byte seed) or, with `privLen` 0, `mldsaSk` / `mldsaSkLen` (the expanded key, in caller memory), and `pub` (`tr`, 64 bytes). |

<a id="functions"></a>

### Functions

| | Function / Macro | Description |
|---|-----------------|-------------|
| [e.g.](#ex-pem) | [`bool SSFPKeyDecodePEM(pem, pemLen, derBuf, derBufSize, keyOut)`](#ssfpkeydecodepem) | Decode the one private key block of a PEM buffer |
| | [`bool SSFPKeyDecodeDER(der, derLen, keyOut)`](#ssfpkeydecodeder) | Decode a DER private key |
| [e.g.](#ex-fromecpriv) | [`bool SSFPKeyFromECPriv(type, priv, privLen, keyOut)`](#ssfpkeyfromecpriv) | Build a P-256 / P-384 key from its raw scalar |
| [e.g.](#ex-frommldsa) | [`bool SSFPKeyFromMLDSA(type, key, keyLen, keyOut)`](#ssfpkeyfrommldsa) | Build an ML-DSA key from its seed or expanded key |
| | [`void SSFPKeyWipe(key)`](#ssfpkeywipe) | Zero a key |
| | [`bool SSFPKeyEncodeDER(key, format, derOpt, derSize, derLenOut)`](#ssfpkeyencodeder) | Encode a key as DER |
| [e.g.](#ex-encodepem) | [`bool SSFPKeyEncodePEM(key, format, derBuf, derBufSize, pemOpt, pemSize, pemLenOut)`](#ssfpkeyencodepem) | Encode a key as one PEM block |

<a id="function-reference"></a>

## [↑](#ssfpkey--private-key-codec) Function Reference

<a id="ssfpkeydecodepem"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyDecodePEM()`](#functions)

```c
bool SSFPKeyDecodePEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                      SSFPKey_t *keyOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pem` | in | `const char *` | PEM text. Need not be null-terminated. Must not be `NULL`. |
| `pemLen` | in | `size_t` | Length of `pem`. |
| `derBuf` | out | `uint8_t *` | Receives the key block's DER. Must not be `NULL` and must not overlap `pem`. About 1.2 KB fits an RSA-2048 key, 2.4 KB RSA-4096; 200 bytes fits any EC or Ed25519 key. |
| `derBufSize` | in | `size_t` | Size of `derBuf`. |
| `keyOut` | out | `SSFPKey_t *` | Receives the key. Must not be `NULL`. |

**Returns:** `true` if exactly one supported, valid, unencrypted key block was found. On
`false`, `*keyOut` and all of `derBuf` are zeroed.

<a id="ex-pem"></a>

<!-- doccheck: skip fragment: keyPem, keyPemLen, msg and msgLen come from the application -->
```c
static uint8_t der[1300];
SSFPKey_t key;
uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
size_t sigLen;

if (SSFPKeyDecodePEM(keyPem, keyPemLen, der, sizeof(der), &key) &&
    (key.type == SSF_PKEY_TYPE_P256))
{
    SSFSHA256(msg, msgLen, hash, sizeof(hash));
    SSFECDSASign(SSF_EC_CURVE_P256, key.priv, key.privLen, hash, sizeof(hash),
                 sig, sizeof(sig), &sigLen);
}
SSFPKeyWipe(&key);
SSFCryptSecureZero(der, sizeof(der));
```

---

<a id="ssfpkeydecodeder"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyDecodeDER()`](#functions)

```c
bool SSFPKeyDecodeDER(const uint8_t *der, size_t derLen, SSFPKey_t *keyOut);
```

Decodes PKCS#8, SEC 1 or PKCS#1 DER, recognised from the structure, with the same validation
as [`SSFPKeyDecodePEM()`](#ssfpkeydecodepem). `der` and `keyOut` must not be `NULL`. For RSA,
`keyOut->rsaDer` points into `der`.

**Returns:** `true` for a supported, valid key; on `false`, `*keyOut` is zeroed.

---

<a id="ssfpkeyfromecpriv"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyFromECPriv()`](#functions)

```c
bool SSFPKeyFromECPriv(SSFPKeyType_t type, const uint8_t *priv, size_t privLen,
                       SSFPKey_t *keyOut);
```

Builds the key from its big-endian private scalar and derives its public key. The result is
the same, byte for byte, as [`SSFPKeyDecodeDER()`](#ssfpkeydecodeder) of the SEC 1 DER of that
key, so it can go anywhere a decoded key can, e.g.
[`SSFTLSCSetClientCert()`](../../_net/README.md).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `type` | in | `SSFPKeyType_t` | `SSF_PKEY_TYPE_P256` or `SSF_PKEY_TYPE_P384`; any other type asserts. |
| `priv` | in | `const uint8_t *` | The scalar, fixed width: leading zero bytes are kept, not dropped. Must not be `NULL` and must not overlap `*keyOut`. |
| `privLen` | in | `size_t` | Must equal the curve size, 32 for P-256 or 48 for P-384, or it asserts, as in [`ssfecdsa`](../_crypto/ssfecdsa.md). A length read from storage must be checked by the caller first. |
| `keyOut` | out | `SSFPKey_t *` | Receives the key. Must not be `NULL`. |

**Returns:** `true` if the scalar is in [1, n − 1]. `false` if it is not (0, n or more), or if
the curve is compiled out; `*keyOut` is then zeroed (`SSF_PKEY_TYPE_NONE`).

<a id="ex-fromecpriv"></a>

<!-- doccheck: skip fragment: session, chain and chainLens come from the application -->
```c
/* Once, at provisioning: generate the key and store only its scalar */
uint8_t scalar[32];
uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
size_t pubLen;
SSFECDSAKeyGen(SSF_EC_CURVE_P256, scalar, sizeof(scalar), pub, sizeof(pub), &pubLen);
/* ... write scalar to secure storage, wipe it ... */

/* At every boot: read the scalar back, rebuild the key, present it with the certificate */
static SSFPKey_t key;
/* ... read scalar from secure storage ... */
if (SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, scalar, sizeof(scalar), &key))
{
    SSFTLSCSetClientCert(&session, chain, chainLens, 1u, &key);
}
SSFCryptSecureZero(scalar, sizeof(scalar));
```

---

<a id="ssfpkeyfrommldsa"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyFromMLDSA()`](#functions)

```c
bool SSFPKeyFromMLDSA(SSFPKeyType_t type, const uint8_t *key, size_t keyLen,
                      SSFPKey_t *keyOut);
```

Builds an ML-DSA key from its 32-byte seed, as [`SSFMLDSAKeyGen()`](../_crypto/ssfmldsa.md)
returned it, or from its expanded key. The result equals
[`SSFPKeyDecodeDER()`](#ssfpkeydecodeder) of the same key's PKCS#8 file (`seed` or
`expandedKey` form), so it can go anywhere a decoded key can, e.g.
[`SSFTLSCSetClientCert()`](../../_net/README.md).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `type` | in | `SSFPKeyType_t` | `SSF_PKEY_TYPE_MLDSA44`, `_MLDSA65` or `_MLDSA87`; any other type asserts. |
| `key` | in | `const uint8_t *` | The seed (copied) or the expanded key (checked, then kept by pointer: it must outlive `*keyOut`). Must not be `NULL` and must not overlap `*keyOut`. |
| `keyLen` | in | `size_t` | 32 for a seed, or the set's expanded key size (2,560 / 4,032 / 4,896). |
| `keyOut` | out | `SSFPKey_t *` | Receives the key. Must not be `NULL`. |

**Returns:** `true` if the key was built. `false` if `keyLen` is neither size, the expanded key
fails [`SSFMLDSACheckSecretKey()`](../_crypto/ssfmldsa.md), or the set or ML-DSA signing is
compiled out; `*keyOut` is then zeroed (`SSF_PKEY_TYPE_NONE`).

<a id="ex-frommldsa"></a>

<!-- doccheck: body -->
```c
/* A device key kept as its 32-byte seed */
uint8_t seed[32] = { 0x01u };   /* read from secure storage */
SSFPKey_t key;

if (SSFPKeyFromMLDSA(SSF_PKEY_TYPE_MLDSA65, seed, sizeof(seed), &key))
{
    /* key.type == SSF_PKEY_TYPE_MLDSA65, key.privLen == 32, key.pubLen == 64 */
    SSFPKeyWipe(&key);
}
SSFCryptSecureZero(seed, sizeof(seed));
```

<a id="ssfpkeywipe"></a>

### [↑](#ssfpkey--private-key-codec) [`void SSFPKeyWipe()`](#functions)

```c
void SSFPKeyWipe(SSFPKey_t *key);
```

Zeroes the whole structure with `SSFCryptSecureZero()`. For RSA it does not touch the DER that
`rsaDer` points into; wipe that buffer separately.

---

<a id="ssfpkeyencodeder"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyEncodeDER()`](#functions)

```c
bool SSFPKeyEncodeDER(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derOpt,
                      size_t derSize, size_t *derLenOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const SSFPKey_t *` | The key. Must not be `NULL` or of type `SSF_PKEY_TYPE_NONE`. |
| `format` | in | `SSFPKeyFormat_t` | `SSF_PKEY_FORMAT_PKCS8` (any key), `_SEC1` (P-256, P-384) or `_PKCS1` (RSA). |
| `derOpt` | out | `uint8_t *` | Receives the DER, or `NULL` to measure only. Must not overlap `*key` or, for RSA, the DER `rsaDer` points at. |
| `derSize` | in | `size_t` | Size of `derOpt`. |
| `derLenOut` | out | `size_t *` | Receives the length the DER needs, even on failure; 0 if `format` has no encoding for the key. Must not be `NULL`. |

**Returns:** `true` if the key was written (or, measuring, has an encoding in `format`). On
`false` with `derOpt` given, all `derSize` bytes are zeroed.

---

<a id="ssfpkeyencodepem"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyEncodePEM()`](#functions)

```c
bool SSFPKeyEncodePEM(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derBuf,
                      size_t derBufSize, char *pemOpt, size_t pemSize, size_t *pemLenOut);
```

Encodes as [`SSFPKeyEncodeDER()`](#ssfpkeyencodeder), then writes one PEM block with the
format's label, in the layout of [`SSFPEMEncode()`](ssfpem.md) (OpenSSL's), and a NUL.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key`, `format` | in | | As for [`SSFPKeyEncodeDER()`](#ssfpkeyencodeder). |
| `derBuf` | scratch | `uint8_t *` | Holds the DER while the PEM is written; zeroed on every return. Must fit the DER (`SSF_PKEY_EC_DER_MAX_SIZE` for any EC or Ed25519 key). May be `NULL` only when `pemOpt` is `NULL`. Must not overlap `pemOpt` or the key. |
| `derBufSize` | in | `size_t` | Size of `derBuf`. |
| `pemOpt` | out | `char *` | Receives the PEM text and its NUL, or `NULL` to measure only. Must not overlap the key. |
| `pemSize` | in | `size_t` | Size of `pemOpt`. |
| `pemLenOut` | out | `size_t *` | Receives the PEM length needed, NUL not counted, even on failure; 0 if `format` has no encoding for the key. Must not be `NULL`. |

**Returns:** `true` if the block was written (or, measuring, the key has an encoding in
`format`). On `false`, all of `pemOpt` and `derBuf` are zeroed.

<a id="ex-encodepem"></a>

<!-- doccheck: body -->
```c
/* Generate a P-256 key and store it as a PKCS#8 PEM file other tools can read */
uint8_t scalar[32];
uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
size_t pubLen;
uint8_t der[SSF_PKEY_EC_DER_MAX_SIZE];
char pem[SSF_PKEY_EC_PEM_MAX_SIZE];
size_t pemLen;
SSFPKey_t key;

if (SSFECDSAKeyGen(SSF_EC_CURVE_P256, scalar, sizeof(scalar), pub, sizeof(pub), &pubLen) &&
    SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, scalar, sizeof(scalar), &key) &&
    SSFPKeyEncodePEM(&key, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), pem, sizeof(pem), &pemLen))
{
    /* ... write pem[0..pemLen) to storage ... */
}
SSFCryptSecureZero(scalar, sizeof(scalar));
SSFCryptSecureZero(pem, sizeof(pem));
SSFPKeyWipe(&key);
```
