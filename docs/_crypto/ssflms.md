# ssflms — LMS / HSS signature verification

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Verification of LMS and HSS hash-based, post-quantum signatures (RFC 8554, with the RFC 9858 and
NIST SP 800-208 parameter sets), typically for firmware images. All four hash families, every
height and width, HSS up to 8 levels, and a streaming interface. Verify only: no key generation
or signing.

X.509 certificates with HSS keys (RFC 9802) are verified through
[`ssfx509`](../_codec/ssfx509.md#notes), and CMS `SignedData` with HSS signers (RFC 9708) through
[`ssfcms`](ssfcms.md#notes); both call this module.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary)

<a id="dependencies"></a>

## [↑](#ssflms--lms--hss-signature-verification) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfsha2`](ssfsha2.md) — SHA-256, for the SHA-256 families
- [`ssfsha3`](ssfsha3.md) — SHAKE256, for the SHAKE families

<a id="notes"></a>

## [↑](#ssflms--lms--hss-signature-verification) Notes

<a id="families"></a>

| Family | Hash | n = m | LMS types (H5..H25) | LM-OTS types (W1..W8) |
|---|---|---|---|---|
| SHA-256 M32 | SHA-256 | 32 | 0x05..0x09 | 0x01..0x04 |
| SHA-256 M24 | SHA-256/192 (SHA-256 truncated, not SHA-224) | 24 | 0x0A..0x0E | 0x05..0x08 |
| SHAKE M32 | SHAKE256/256 | 32 | 0x0F..0x13 | 0x09..0x0C |
| SHAKE M24 | SHAKE256/192 | 24 | 0x14..0x18 | 0x0D..0x10 |

- Formats are RFC 8554's, integers big-endian. An HSS public key is the level count L (1..8)
  then the top LMS public key; an HSS signature is L - 1, then per lower level its LMS signature
  and the public key it signs, then the bottom signature.
- **Every level must use the same hash function** (SP 800-208 §4); heights and widths may
  differ. Mixed hashes are rejected even though RFC 8554 allows them.
- A signature is also rejected for: a typecode of a disabled or unknown family, an LMS/LM-OTS
  hash mismatch, signature types that differ from the key's, a leaf index `q` outside the tree,
  L above [`SSF_LMS_CONFIG_MAX_LEVELS`](#configuration) or different from the signature's, and
  any wrong length, including trailing bytes.
- **Streaming:** `Begin` checks the key, all types and lengths, and every level but the last, so
  a bad signature fails before the message is read. After a `false` `Begin`, `Update` ignores
  its data and `End` returns `false`.
- **Keep `sig` readable and unchanged until `End` or `DeInit`;** `End` reads the last level from
  it. A change makes a genuine message fail (it cannot make a forged one pass). Do not reuse the
  signature buffer for image chunks. `pub` is copied and not needed after `Begin`.
- Verification is not constant-time; signatures and keys are public.
- Cost rises with the Winternitz width (up to 2^w - 1 hashes per chain): W8 gives the smallest
  signatures and slowest verification, and SHAKE is about 13× slower than SHA-256 ([Cost](#cost)).
- The LMS base patent (US 5,432,852) has expired. Using this module does not make a product FIPS
  validated; that needs CAVP / CMVP certification.

<a id="cost"></a>

### Cost

Instructions per verification (ARMv7-A Thumb-2 under qemu-arm, standing in for Cortex-M4; not
cycles):

| Case | Instructions |
|---|---|
| One H5 W8 level, SHA-256 (RFC 8554 Test Case 1, level 1) | 18.7 M |
| One H5 W8 level, SHA-256/192 (RFC 9858 A.1) | 14.0 M |
| One H5 W8 level, SHAKE256/256 (RFC 9858 A.3) | 237.6 M |
| One H5 W8 level, SHAKE256/192 (RFC 9858 A.2) | 157.8 M |
| RFC 8554 Test Case 2 (HSS, H10/W4 over H5/W8) | 22.5 M |

<a id="configuration"></a>

## [↑](#ssflms--lms--hss-signature-verification) Configuration

In [`_opt/ssflms_opt.h`](../../_opt/ssflms_opt.h):

| Option | Default | Meaning |
|---|---|---|
| `SSF_LMS_CONFIG_ENABLE_SHA256_M32` | 1 | Accept the SHA-256 [family](#families) |
| `SSF_LMS_CONFIG_ENABLE_SHA256_M24` | 1 | Accept the SHA-256/192 family |
| `SSF_LMS_CONFIG_ENABLE_SHAKE_M32` | 1 | Accept the SHAKE256/256 family; needs `SSF_SHA3_CONFIG_ENABLE` `1` |
| `SSF_LMS_CONFIG_ENABLE_SHAKE_M24` | 1 | Accept the SHAKE256/192 family; needs `SSF_SHA3_CONFIG_ENABLE` `1` |
| `SSF_LMS_CONFIG_MAX_LEVELS` | 8 | Most HSS levels accepted, 1..8; sets `SSF_LMS_HSS_SIG_SIZE_MAX` |

With every family `0` the module compiles to nothing.

<a id="resources"></a>

## [↑](#ssflms--lms--hss-signature-verification) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.7–2.4 KB | — | 1.1–1.4 KB | — |

- **Levers:** the family switches. SHA-256 alone gives the low end (1,699 B, 1,144 B stack);
  all four the high end. `SSF_LMS_CONFIG_MAX_LEVELS` changes neither.
- **Peak Stack** is `SSFLMSVerify()` / `SSFLMSVerifyTree()`, which hold an `SSFLMSContext_t`
  (288 B, or 192 B without SHAKE). The streaming calls use the caller's context: `Begin`
  1,040 B, `Update` 416 B, `End` 968 B.
- On Cortex-M0+ flash is about 5% larger and stack within 16 B.

<a id="api-summary"></a>

## [↑](#ssflms--lms--hss-signature-verification) API Summary

<!-- doccheck: include ssflms.h string.h -->

```c
bool SSFLMSVerify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                  const uint8_t *msgOpt, size_t msgLen);
```

Returns `true` if `sig` is a valid HSS signature of `msgOpt` under HSS public key `pub`. `pub`
and `sig` are non-`NULL`; `msgOpt` may be `NULL` if `msgLen` is `0`.

```c
bool SSFLMSVerifyTree(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                      const uint8_t *msgOpt, size_t msgLen);
```

The same for a single LMS tree (bare LMS key and signature, no level count), as in SP 800-208.

```c
bool SSFLMSVerifyBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                       const uint8_t *sig, size_t sigLen);
bool SSFLMSVerifyTreeBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                           const uint8_t *sig, size_t sigLen);
void SSFLMSVerifyUpdate(SSFLMSContext_t *ctx, const uint8_t *msgOpt, size_t msgLen);
bool SSFLMSVerifyEnd(SSFLMSContext_t *ctx);
void SSFLMSVerifyDeInit(SSFLMSContext_t *ctx);
```

Streaming, for a message never held whole. Zero the context before its first `Begin`. `Begin`
returns `false` for a key or signature that cannot verify (`Update` and `End` may still be
called). `Update` takes pieces of any size. `End` returns the verdict and wipes the context for
reuse; `DeInit` abandons and wipes it. `Begin` on a context in use, or the others on one not
begun, traps. See [Notes](#notes) for the `sig` lifetime.

```c
size_t ReadImage(uint8_t *buf, size_t bufSize);  /* 0 at the end */

void Verify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen)
{
    SSFLMSContext_t ctx;
    uint8_t chunk[256];
    size_t len;

    memset(&ctx, 0, sizeof(ctx));
    if (SSFLMSVerifyBegin(&ctx, pub, pubLen, sig, sigLen) == false)
    {
        SSFLMSVerifyDeInit(&ctx);
        return;                                  /* bad key or signature */
    }
    while ((len = ReadImage(chunk, sizeof(chunk))) > 0u)
    {
        SSFLMSVerifyUpdate(&ctx, chunk, len);
    }
    if (SSFLMSVerifyEnd(&ctx)) { /* authentic */ }
}
```

Size macros:

| Macro | Value |
|---|---|
| `SSF_LMS_TREE_SIG_SIZE(n, p, m, h)` | 12 + n (p + 1) + m h, one LMS signature |
| `SSF_LMS_TREE_PUB_SIZE(m)` | 24 + m, one LMS public key |
| `SSF_LMS_TREE_SIG_SIZE_MAX` | Largest LMS signature of the enabled families: 9,324 B, or 5,436 B with only n = 24 |
| `SSF_LMS_TREE_PUB_SIZE_MAX` | 56 B, or 48 B with only n = 24 |
| `SSF_LMS_HSS_PUB_SIZE_MAX` | 4 + `SSF_LMS_TREE_PUB_SIZE_MAX` |
| `SSF_LMS_HSS_SIG_SIZE_MAX` | Largest HSS signature at `SSF_LMS_CONFIG_MAX_LEVELS`: 74,988 B at 8 levels, n = 32 |

<a id="test-data"></a>

## [↑](#ssflms--lms--hss-signature-verification) Test data

- RFC 8554 Appendix F Test Cases 1 and 2, whole and level by level
  ([`ssflms_ut_rfc8554.h`](../../unittest/_crypto/ssflms_ut_rfc8554.h)).
- RFC 9858 Appendix A, all four cases, as HSS and bare trees
  ([`ssflms_ut_rfc9858.h`](../../unittest/_crypto/ssflms_ut_rfc9858.h)).
- NIST ACVP LMS sigVer: 16 SHA-256/192 cases, 4 valid
  ([`ssflms_ut_acvp.h`](../../unittest/_crypto/ssflms_ut_acvp.h)).
- pyhsslms as a black-box oracle: every family and width, H5 to H15 trees, HSS of 1 to 8 levels,
  a streamed 1 MB message, and signatures it accepts that the family rules must refuse
  ([`ssflms_ut_oracle.h`](../../unittest/_crypto/ssflms_ut_oracle.h)).
- One-leaf H5 and H25 keys per family, built into every configuration
  ([`ssflms_ut_oneleaf.h`](../../unittest/_crypto/ssflms_ut_oneleaf.h)), and attacks that rewrite
  `sig` between `Begin` and `End`.
- Every rejection rule, bit flips, uneven streaming pieces, and truncated inputs at buffer ends
  for AddressSanitizer.
