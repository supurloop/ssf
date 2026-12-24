# ssfhkdf — HKDF Key Derivation

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

HKDF (RFC 5869) key derivation: Extract (`PRK = HMAC(salt, IKM)`) and Expand (PRK and `info` to
any length of output key), separately or in one call. Hashes are the [`ssfhmac`](ssfhmac.md#hashes)
selectors, SHA-3 included when enabled there.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Test Data](#test-data)

<!-- doccheck: include ssfhkdf.h -->

<a id="dependencies"></a>

## [↑](#ssfhkdf--hkdf-key-derivation) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfhmac`](ssfhmac.md) — HMAC, and through it the hash modules

<a id="notes"></a>

## [↑](#ssfhkdf--hkdf-key-derivation) Notes

- Use Extract + Expand (or [`SSFHKDF()`](#ssfhkdf)) for a raw shared secret such as an ECDH
  output; use Expand alone only on a uniformly random PRK of at least `HashLen` bytes.
- `ikm` must hold the full entropy the keys need: HKDF cannot add any (RFC 5869 §4), so keys from
  a password or serial number can be guessed offline. HKDF does not slow guessing down.
- `ikm` is secret; `salt` is public, ideally random (omitted means `HashLen` zero bytes,
  RFC 5869 §2.2); `info` is public context that separates keys derived from one PRK. An attacker
  must not be able to choose the salt (§3.1: authenticate it), and `info` must not depend on
  `ikm` (§3.2).
- Do not use the PRK itself as a key, even if `HashLen` bytes are enough: run Expand (§3.3).
- `okmLen` is at most `255 × HashLen` ([`HashLen`](ssfhmac.md#hashes) is the MAC size); more
  traps. `0` is a no-op.
- **Outputs must not overlap any input**; Expand re-reads `prk` and `info` for every block.
  Not checked.
- The OKM is a key: wipe it after use and compare with [`SSFCryptCTMemEq()`](ssfcrypt.md).
- Prefer SHA-256 or stronger; SHA-1 is for legacy interop.

<a id="configuration"></a>

## [↑](#ssfhkdf--hkdf-key-derivation) Configuration

None; HKDF-SHA3 follows [`SSF_HMAC_CONFIG_ENABLE_SHA3`](ssfhmac.md#configuration).

<a id="resources"></a>

## [↑](#ssfhkdf--hkdf-key-derivation) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 570 B | — | 2.1–2.2 KB | — |

- **Peak Stack:** follows [ssfhmac](ssfhmac.md#resources): HMAC-SHA3 adds 48 B.

<a id="api-summary"></a>

## [↑](#ssfhkdf--hkdf-key-derivation) API Summary

No types of its own: it uses [`SSFHMACHash_t`](ssfhmac.md#ssfhmachash-t) and
[`SSF_HMAC_MAX_HASH_SIZE`](ssfhmac.md#ssf-hmac-max-hash-size).

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFHKDF(hash, salt, saltLen, ikm, ikmLen, info, infoLen, okmOut, okmLen)`](#ssfhkdf) | One-shot Extract-then-Expand |
| [`bool SSFHKDFExtract(hash, salt, saltLen, ikm, ikmLen, prkOut, prkSize)`](#ssfhkdfextract) | Extract: IKM to a `HashLen`-byte PRK |
| [`bool SSFHKDFExpand(hash, prk, prkLen, info, infoLen, okmOut, okmLen)`](#ssfhkdfexpand) | Expand: PRK to `okmLen` bytes of key |

<a id="function-reference"></a>

## [↑](#ssfhkdf--hkdf-key-derivation) Function Reference

<a id="ssfhkdf"></a>

### [↑](#functions) [`bool SSFHKDF()`](#functions)

<!-- doccheck: skip the prototype from ssfhkdf.h, shown for reference -->
```c
bool SSFHKDF(SSFHMACHash_t hash,
             const uint8_t *salt, size_t saltLen,
             const uint8_t *ikm,  size_t ikmLen,
             const uint8_t *info, size_t infoLen,
             uint8_t *okmOut, size_t okmLen);
```

Extract then Expand, writing `okmLen` bytes of key to `okmOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | [Hash selector](ssfhmac.md#hashes) |
| `salt` | in | `const uint8_t *` | Salt. May be `NULL` if `saltLen` is `0` (zero salt). |
| `saltLen` | in | `size_t` | Salt length |
| `ikm` | in | `const uint8_t *` | Input keying material. May be `NULL` if `ikmLen` is `0`. |
| `ikmLen` | in | `size_t` | IKM length |
| `info` | in | `const uint8_t *` | Context. May be `NULL` if `infoLen` is `0`. |
| `infoLen` | in | `size_t` | Context length |
| `okmOut` | out | `uint8_t *` | Output key. Non-`NULL`. |
| `okmLen` | in | `size_t` | Output length, `≤ 255 × HashLen` |

**Returns:** always `true`; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
/* RFC 5869 Test Case 1: HKDF-SHA-256, 42-byte OKM. */
const uint8_t ikm[22]  = { 0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
                           0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
                           0x0b,0x0b,0x0b,0x0b,0x0b,0x0b };
const uint8_t salt[13] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                           0x08,0x09,0x0a,0x0b,0x0c };
const uint8_t info[10] = { 0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,
                           0xf8,0xf9 };
uint8_t okm[42];

SSFHKDF(SSF_HMAC_HASH_SHA256,
        salt, sizeof(salt),
        ikm,  sizeof(ikm),
        info, sizeof(info),
        okm,  sizeof(okm));
/* okm ==
   3c b2 5f 25 fa ac d5 7a 90 43 4f 64 d0 36 2f 2a
   2d 2d 0a 90 cf 1a 5a 4c 5d b0 2d 56 ec c4 c5 bf
   34 00 72 08 d5 b8 87 18 58 65                    */

/* Separate keys from one IKM by varying info */
uint8_t clientWriteKey[16];
uint8_t serverWriteKey[16];
SSFHKDF(SSF_HMAC_HASH_SHA256, salt, sizeof(salt), ikm, sizeof(ikm),
        (const uint8_t *)"client write key", 16,
        clientWriteKey, sizeof(clientWriteKey));
SSFHKDF(SSF_HMAC_HASH_SHA256, salt, sizeof(salt), ikm, sizeof(ikm),
        (const uint8_t *)"server write key", 16,
        serverWriteKey, sizeof(serverWriteKey));
```

---

<a id="ssfhkdfextract"></a>

### [↑](#functions) [`bool SSFHKDFExtract()`](#functions)

<!-- doccheck: skip the prototype from ssfhkdf.h, shown for reference -->
```c
bool SSFHKDFExtract(SSFHMACHash_t hash,
                    const uint8_t *salt, size_t saltLen,
                    const uint8_t *ikm,  size_t ikmLen,
                    uint8_t *prkOut, size_t prkSize);
```

RFC 5869 §2.2: writes the `HashLen`-byte PRK to `prkOut`. Keep the PRK to run several Expands
without repeating Extract.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | [Hash selector](ssfhmac.md#hashes) |
| `salt` | in | `const uint8_t *` | Salt. May be `NULL` if `saltLen` is `0` (zero salt). |
| `saltLen` | in | `size_t` | Salt length |
| `ikm` | in | `const uint8_t *` | Input keying material. May be `NULL` if `ikmLen` is `0`. |
| `ikmLen` | in | `size_t` | IKM length |
| `prkOut` | out | `uint8_t *` | PRK; the first `HashLen` bytes are written. Non-`NULL`. |
| `prkSize` | in | `size_t` | Size of `prkOut`, `≥` [`SSFHMACGetHashSize(hash)`](ssfhmac.md#ssfhmacgethashsize) |

**Returns:** always `true`; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: skip fragment: salt, saltLen, sharedSecret and secretLen stand for the caller's data -->
```c
uint8_t prk[SSF_HMAC_MAX_HASH_SIZE];

SSFHKDFExtract(SSF_HMAC_HASH_SHA256,
               salt, saltLen, sharedSecret, secretLen,
               prk, sizeof(prk));
/* prk[0..31] is the PRK */
```

---

<a id="ssfhkdfexpand"></a>

### [↑](#functions) [`bool SSFHKDFExpand()`](#functions)

<!-- doccheck: skip the prototype from ssfhkdf.h, shown for reference -->
```c
bool SSFHKDFExpand(SSFHMACHash_t hash,
                   const uint8_t *prk, size_t prkLen,
                   const uint8_t *info, size_t infoLen,
                   uint8_t *okmOut, size_t okmLen);
```

RFC 5869 §2.3: expands `prk` and `info` into `okmLen` bytes of key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | [Hash selector](ssfhmac.md#hashes) |
| `prk` | in | `const uint8_t *` | Pseudorandom key. Non-`NULL`. |
| `prkLen` | in | `size_t` | PRK length, `≥` [`SSFHMACGetHashSize(hash)`](ssfhmac.md#ssfhmacgethashsize). Pass exactly `HashLen`; extra bytes are used as HMAC key bytes. |
| `info` | in | `const uint8_t *` | Context. May be `NULL` if `infoLen` is `0`. |
| `infoLen` | in | `size_t` | Context length |
| `okmOut` | out | `uint8_t *` | Output key. Non-`NULL`. |
| `okmLen` | in | `size_t` | Output length, `≤ 255 × HashLen` |

**Returns:** always `true`; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t prk[32];            /* HashLen for SHA-256 */
uint8_t encKey[32];
uint8_t macKey[32];
uint8_t ivSeed[16];

static const uint8_t ikm[] = "input keying material";

SSFHKDFExtract(SSF_HMAC_HASH_SHA256, NULL, 0, ikm, sizeof(ikm) - 1u, prk, sizeof(prk));

SSFHKDFExpand(SSF_HMAC_HASH_SHA256, prk, sizeof(prk),
              (const uint8_t *)"enc key", 7, encKey, sizeof(encKey));
SSFHKDFExpand(SSF_HMAC_HASH_SHA256, prk, sizeof(prk),
              (const uint8_t *)"mac key", 7, macKey, sizeof(macKey));
SSFHKDFExpand(SSF_HMAC_HASH_SHA256, prk, sizeof(prk),
              (const uint8_t *)"iv seed", 7, ivSeed, sizeof(ivSeed));
/* independent keys */
```

<a id="test-data"></a>

## [↑](#ssfhkdf--hkdf-key-derivation) Test Data

- All seven RFC 5869 Appendix A test cases, HKDF-SHA-256 and HKDF-SHA-1
  ([`rfc_kat.h`](../../unittest/_crypto/rfc_kat.h)).
- HKDF-SHA3 (run by `unittest/tools/config-matrix/features.sh hmacsha3`):
  [`hkdf_sha3_kat.h`](../../unittest/_crypto/hkdf_sha3_kat.h), all four sizes, varied salt, IKM
  and output lengths up to the limit.
- With OpenSSL linked: every hash against OpenSSL's HKDF over a sweep of lengths.
