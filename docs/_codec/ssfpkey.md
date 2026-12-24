# ssfpkey — Private Key Codec

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Decodes and validates unencrypted private key files (PEM or DER) into the form the SSF signing
functions take, builds keys from raw EC scalars or ML-DSA seeds, and encodes keys back to DER
or PEM in OpenSSL's layouts. Public key files are decoded by
[`ssfx509`](ssfx509.md#ssfx509decodepubkeypem).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfpkey.h ssfecdsa.h ssfsha2.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfpkey--private-key-codec) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfasn1`](ssfasn1.md) — DER parsing
- [`ssfpem`](ssfpem.md) — PEM blocks (only `SSFPKeyDecodePEM()` and `SSFPKeyEncodePEM()`)
- [`ssfecdsa`](../_crypto/ssfecdsa.md), [`ssfed25519`](../_crypto/ssfed25519.md),
  [`ssfrsa`](../_crypto/ssfrsa.md), [`ssfmldsa`](../_crypto/ssfmldsa.md) — key validation
- [`ssfsha3`](../_crypto/ssfsha3.md) — hash of an ML-DSA public key
- [`ssfstr`](ssfstr.md) — bounded string length
- [`ssfcrypt`](../_crypto/ssfcrypt.md) — secure zeroing

<a id="notes"></a>

## [↑](#ssfpkey--private-key-codec) Notes

<a id="formats"></a>

| Format | PEM label | Keys | `SSFPKeyFormat_t` |
|---|---|---|---|
| PKCS#8 v1 / v2 (RFC 5208, RFC 5958) | `PRIVATE KEY` | RSA, P-256, P-384, Ed25519 (RFC 8410), ML-DSA-44/65/87 (RFC 9881; decode only) | `SSF_PKEY_FORMAT_PKCS8` (writes v1) |
| SEC 1 `ECPrivateKey` (RFC 5915) | `EC PRIVATE KEY` | P-256, P-384 | `SSF_PKEY_FORMAT_SEC1` |
| PKCS#1 `RSAPrivateKey` (RFC 8017) | `RSA PRIVATE KEY` | RSA 2048..4096 bits | `SSF_PKEY_FORMAT_PKCS1` |

- In PEM the label decides the format and the body must match it; in DER the structure does.
  A PEM buffer must hold exactly one key block; other blocks are checked and skipped. A block
  that is indented or commented out is [text](ssfpem.md#notes), so it is not counted.
- **PKCS#8 attributes** are skipped without a look at their contents, even malformed ones.
- **Refused:** encrypted keys (`ENCRYPTED PRIVATE KEY`, `Proc-Type` headers); X25519/X448,
  other curves, explicit curve parameters, multi-prime RSA, unknown versions; `id-RSASSA-PSS`
  keys (use an `rsaEncryption` key, which signs RSA-PSS too); EC keys under `id-ecDH` or `id-ecMQV`; compressed EC public keys; RSA
  PKCS#8 without NULL AlgorithmIdentifier parameters; any trailing bytes.
- **DER only:** a key in any other BER form (indefinite or non-minimal lengths, constructed
  strings) is refused, in PEM too. This is a deliberate limit: RFC 5958 section 3 has receivers
  support BER, and RFC 5915 section 4 recommends it. Convert such a key with `openssl pkey`.
- **Validation:** EC scalar in [1, n − 1] and exactly the curve's size (32 / 48 bytes, RFC 5915
  section 3; a shorter one is refused, since it could be a smaller curve's key); RSA by
  [`SSFRSAPrivKeyIsValid()`](../_crypto/ssfrsa.md); a SEC 1 key must name its curve, and the
  PKCS#8 curve, if also given, must agree. EC and Ed25519 keys always return their derived
  public key; one stored in the file must equal it. RSA PKCS#8 v2 with a public key is refused.
- **ML-DSA** (needs [`ssfmldsa`](../_crypto/ssfmldsa.md) signing and the set enabled): the
  PKCS#8 key may be any of three forms. `pub` holds `tr` (the 64-byte hash of the public key),
  not the public key. The AlgorithmIdentifier must have no parameters; a v2 public key
  must hash to `tr`. Prefer the seed form: smallest, and `openssl genpkey -provparam
  ml-dsa.output_formats=seed-only` writes it. ML-DSA keys are not encoded.

  | Form | DER size, ML-DSA-44 / 65 / 87 | Check | Result |
  |---|---|---|---|
  | `seed` | 54 | — | seed in `priv` |
  | `expandedKey` | 2,588 / 4,060 / 4,924 | [`SSFMLDSACheckSecretKey()`](../_crypto/ssfmldsa.md) | `mldsaSk` points into the DER |
  | `both` | 2,626 / 4,098 / 4,962 | expanded from the seed, must match | seed in `priv` |

- **Buffer lifetime:** for RSA, `rsaDer` points into the decoded DER (`der`, or `derBuf` for
  PEM), and for an expanded ML-DSA key `mldsaSk` points into the DER or the caller's buffer;
  that buffer must outlive the key. Other keys are copied into the `SSFPKey_t`.
- **Secrets:** on any failure the key (type `SSF_PKEY_TYPE_NONE`) and all output buffers are
  zeroed. On success wipe `derBuf` with `SSFCryptSecureZero()` and the key with
  [`SSFPKeyWipe()`](#ssfpkeywipe) when done.
- **RFC details:** a v2 PKCS#8 key without its public key is accepted, though RFC 5958 §2 gives
  it version 1, as OpenSSL does. An EC key is written into PKCS#8 without the inner `parameters`,
  which RFC 5915 §3 requires but which only repeat the PKCS#8 algorithm (see its erratum 5008).
- **Encoder output** matches OpenSSL (`openssl pkey`, `openssl ec`, `openssl rsa -traditional`)
  byte for byte and decodes back to the same key. EC scalars are written at full curve size,
  so output length does not depend on the key value; encoding is constant-time in the key.
- **The encoder checks only structure** (lengths match `type`, no stray fields), not the key:
  encode keys from the decoders or [`SSFPKeyFromECPriv()`](#ssfpkeyfromecpriv). A format with
  no encoding for the key type returns `false`.
- **Sizing:** `SSF_PKEY_EC_DER_MAX_SIZE` / `SSF_PKEY_EC_PEM_MAX_SIZE` fit any EC or Ed25519
  key in any format. RSA PKCS#8 DER is `rsaDerLen` + 26; or measure first with a `NULL` output.
- **Cost:** loading an EC or RSA key costs one private-key-sized operation (load time only);
  an ML-DSA key one expansion or check ([cost](../_crypto/ssfmldsa.md#cost)). Encoding costs no
  key operation.

<a id="configuration"></a>

## [↑](#ssfpkey--private-key-codec) Configuration

No options. Key types follow other modules' options; a key of a type not built is refused
(the `From` functions return `false`):

- P-256 / P-384: `SSF_EC_CONFIG_ENABLE_P256` / `_P384` ([`ssfec`](../_crypto/ssfec.md)).
- RSA: `SSF_RSA_CONFIG_ENABLE_*` ([`ssfrsa`](../_crypto/ssfrsa.md)).
- ML-DSA: `SSF_MLDSA_CONFIG_ENABLE_44` / `_65` / `_87` and `SSF_MLDSA_CONFIG_ENABLE_SIGN`
  ([`ssfmldsa`](../_crypto/ssfmldsa.md)).

The unit test is gated by `SSF_CONFIG_PKEY_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfpkey--private-key-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.6–4.4 KB | — | 4.6–8.5 KB | — |

- **Flash:** 3.6 KB without ML-DSA keys, 4.3 KB with them (measured 2026-12-06).
- **Peak Stack:** loading a key: RSA at the largest enabled size (8.4 KB at RSA-4096, 4.6 KB
  RSA-2048 only); ML-DSA about 8.5 KB in any form. Encoding stays under 0.5 KB.

<a id="api-summary"></a>

## [↑](#ssfpkey--private-key-codec) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`bool SSFPKeyDecodePEM(pem, pemLen, derBuf, derBufSize, keyOut)`](#ssfpkeydecodepem) | Decode a PEM key |
| [`bool SSFPKeyDecodeDER(der, derLen, keyOut)`](#ssfpkeydecodeder) | Decode a DER key |
| [`bool SSFPKeyFromECPriv(type, priv, privLen, keyOut)`](#ssfpkeyfromecpriv) | Key from a P-256 / P-384 scalar |
| [`bool SSFPKeyFromMLDSA(type, key, keyLen, keyOut)`](#ssfpkeyfrommldsa) | Key from an ML-DSA seed or expanded key |
| [`void SSFPKeyWipe(key)`](#ssfpkeywipe) | Zero a key |
| [`bool SSFPKeyEncodeDER(key, format, derOutOpt, derSize, derLenOut)`](#ssfpkeyencodeder) | Encode a key as DER |
| [`bool SSFPKeyEncodePEM(key, format, derBufOpt, derBufSize, pemOutOpt, pemSize, pemLenOut)`](#ssfpkeyencodepem) | Encode a key as PEM |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_PKEY_MAX_PRIV_SIZE` | Constant | `48` — largest `priv` |
| `SSF_PKEY_MAX_PUB_SIZE` | Constant | `97` — largest `pub` |
| `SSF_PKEY_MLDSA_TR_SIZE` | Constant | `64` — ML-DSA `pub` (`tr`) |
| `SSF_PKEY_EC_DER_MAX_SIZE` | Constant | `185` — fits any EC or Ed25519 DER |
| `SSF_PKEY_EC_PEM_MAX_SIZE` | Constant | `307` — fits its PEM, NUL included |
| `SSFPKeyFormat_t` | Enum | Encoder output: [formats](#formats) |
| `SSFPKeyType_t` | Enum | `SSF_PKEY_TYPE_NONE` (`0`, no key), `_RSA`, `_P256`, `_P384`, `_ED25519`, `_MLDSA44`, `_MLDSA65`, `_MLDSA87` |
| `SSFPKey_t` | Struct | `type`; RSA: `rsaDer`/`rsaDerLen`; EC: `priv` (32/48-byte scalar), `pub` (65/97-byte uncompressed point); Ed25519: `priv` (seed), `pub` (32 bytes each); ML-DSA: `priv` (seed) or, with `privLen` 0, `mldsaSk`/`mldsaSkLen`, and `pub` (`tr`). Lengths in `privLen`/`pubLen`. |

<a id="function-reference"></a>

## [↑](#ssfpkey--private-key-codec) Function Reference

<a id="ssfpkeydecodepem"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyDecodePEM()`](#functions)

```c
bool SSFPKeyDecodePEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                      SSFPKey_t *keyOut);
```

Decodes the one key block in a PEM buffer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pem` | in | `const char *` | PEM text; need not be NUL-terminated. Non-`NULL`. |
| `pemLen` | in | `size_t` | Length of `pem` |
| `derBuf` | out | `uint8_t *` | The key's DER; ~1.2 KB fits RSA-2048, 2.4 KB RSA-4096, 300 B any EC or Ed25519 key. Non-`NULL`; must not overlap `pem`. |
| `derBufSize` | in | `size_t` | Size of `derBuf` |
| `keyOut` | out | `SSFPKey_t *` | Key. Non-`NULL`. |

**Returns:** `true` if exactly one supported, valid key block was found.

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

Decodes PKCS#8, SEC 1 or PKCS#1 DER, recognised from the structure.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in | `const uint8_t *` | DER key; must outlive an RSA or expanded ML-DSA key. Non-`NULL`. |
| `derLen` | in | `size_t` | Length of `der` |
| `keyOut` | out | `SSFPKey_t *` | Key. Non-`NULL`. |

**Returns:** `true` for a supported, valid key.

---

<a id="ssfpkeyfromecpriv"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyFromECPriv()`](#functions)

```c
bool SSFPKeyFromECPriv(SSFPKeyType_t type, const uint8_t *priv, size_t privLen,
                       SSFPKey_t *keyOut);
```

Builds a key from its big-endian scalar (as [`SSFECDSAKeyGen()`](../_crypto/ssfecdsa.md)
produces) and derives its public key, so a device need store only the scalar. Same result as
decoding the key's SEC 1 DER.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `type` | in | `SSFPKeyType_t` | `SSF_PKEY_TYPE_P256` or `_P384`; others trap |
| `priv` | in | `const uint8_t *` | Scalar, full width. Non-`NULL`; must not overlap `*keyOut`. |
| `privLen` | in | `size_t` | Curve size, 32 or 48; others trap (check a stored length first) |
| `keyOut` | out | `SSFPKey_t *` | Key. Non-`NULL`. |

**Returns:** `true` if the scalar is in [1, n − 1]; `false` if not, or the curve is compiled
out.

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

Builds an ML-DSA key from its seed (as [`SSFMLDSAKeyGen()`](../_crypto/ssfmldsa.md) returns
it) or its expanded key. Same result as decoding the key's PKCS#8 DER.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `type` | in | `SSFPKeyType_t` | `SSF_PKEY_TYPE_MLDSA44`, `_MLDSA65` or `_MLDSA87`; others trap |
| `key` | in | `const uint8_t *` | Seed (copied) or expanded key (kept by pointer; must outlive `*keyOut`). Non-`NULL`; must not overlap `*keyOut`. |
| `keyLen` | in | `size_t` | 32 (seed) or the expanded key size: 2,560 / 4,032 / 4,896 |
| `keyOut` | out | `SSFPKey_t *` | Key. Non-`NULL`. |

**Returns:** `true` if built; `false` for a bad `keyLen`, an expanded key that fails
[`SSFMLDSACheckSecretKey()`](../_crypto/ssfmldsa.md), or the set or signing compiled out.

<!-- doccheck: body -->
```c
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

Securely zeroes the key. Does not touch the buffer `rsaDer` or `mldsaSk` points into; wipe that
separately.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in-out | `SSFPKey_t *` | Key. Non-`NULL`. |

**Returns:** nothing.

---

<a id="ssfpkeyencodeder"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyEncodeDER()`](#functions)

```c
bool SSFPKeyEncodeDER(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derOutOpt,
                      size_t derSize, size_t *derLenOut);
```

Encodes a key as DER in `format`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const SSFPKey_t *` | Key, not `SSF_PKEY_TYPE_NONE`. Non-`NULL`. |
| `format` | in | `SSFPKeyFormat_t` | `SSF_PKEY_FORMAT_PKCS8` (any key except ML-DSA), `_SEC1` (EC) or `_PKCS1` (RSA) |
| `derOutOpt` | out | `uint8_t *` | DER, or `NULL` to measure. Must not overlap `*key` or the RSA DER. |
| `derSize` | in | `size_t` | Size of `derOutOpt` |
| `derLenOut` | out | `size_t *` | Length needed, set even on failure; 0 if `format` has no encoding for the key. Non-`NULL`. |

**Returns:** `true` if written (or measured); `false` if `derOutOpt` is too small or `format` has
no encoding for the key.

---

<a id="ssfpkeyencodepem"></a>

### [↑](#ssfpkey--private-key-codec) [`bool SSFPKeyEncodePEM()`](#functions)

```c
bool SSFPKeyEncodePEM(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derBufOpt,
                      size_t derBufSize, char *pemOutOpt, size_t pemSize, size_t *pemLenOut);
```

Encodes as [`SSFPKeyEncodeDER()`](#ssfpkeyencodeder), then as one PEM block with the format's
label ([`SSFPEMEncode()`](ssfpem.md)) and a NUL.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | `const SSFPKey_t *` | As for [`SSFPKeyEncodeDER()`](#ssfpkeyencodeder) |
| `format` | in | `SSFPKeyFormat_t` | As for [`SSFPKeyEncodeDER()`](#ssfpkeyencodeder) |
| `derBufOpt` | scratch | `uint8_t *` | Holds the DER; zeroed on every return. May be `NULL` only if `pemOutOpt` is. Must not overlap `pemOutOpt` or the key. |
| `derBufSize` | in | `size_t` | Size of `derBufOpt`; must fit the DER |
| `pemOutOpt` | out | `char *` | PEM and NUL, or `NULL` to measure. Must not overlap the key. |
| `pemSize` | in | `size_t` | Size of `pemOutOpt` |
| `pemLenOut` | out | `size_t *` | Length needed without the NUL, set even on failure; 0 if no encoding. Non-`NULL`. |

**Returns:** `true` if written (or measured); `false` if a buffer is too small or `format` has
no encoding for the key.

<!-- doccheck: body -->
```c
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
