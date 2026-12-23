# ssfcrypt — Cryptographic Helpers

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Constant-time comparison and secure zeroization for the cryptographic modules, in place of
`memcmp()` (leaks timing) and `memset()` (may be optimized away). The opt file also holds the
`_crypto`-wide [profile](#configuration).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfcrypt--cryptographic-helpers) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfcrypt--cryptographic-helpers) Notes

- **Compare secrets with [`SSFCryptCTMemEq()`](#ssfcryptctmemeq), not `memcmp()`** (tags,
  signatures, tokens). Its run time depends only on `n`.
- **Wipe secrets with [`SSFCryptSecureZero()`](#ssfcryptsecurezero)** before the buffer leaves
  scope. A port may replace its body with `explicit_bzero` / `memset_s`.
- `SSFCryptCTNonZero(x)`, `SSFCryptCTIsZero(x)`, `SSFCryptCTEq(a, b)` and `SSFCryptCTLt(a, b)`
  (`static inline`, `uint32_t`) return 1 or 0 with no comparison operator, for constant-time
  masks (`0u - bit`). Use them instead of `==`, `!=` or `<` on secrets, which can compile to a
  branch; they use [`SSF_CT_VALUE_BARRIER`](../ssfport.md#notes) so the optimizer cannot
  restore one.
- `SSF_CT_MUL32(a, b)` (`uint64_t`) and `SSF_CT_SMUL32(a, b)` (`int64_t`) give the 64-bit
  product of two 32-bit values in constant time, by a branch-free helper or the plain C
  product as [`SSF_CRYPT_CONFIG_CT_MUL32`](#ssf-crypt-config-ct-mul32) selects. The C product
  is constant-time only where it compiles to a widening multiply instruction whose time does not
  depend on the operands. Operands are converted to 32 bits, so pass only values that fit.
  Users: ssfbn, ssfrsa, ssfmldsa, ssfpoly1305, ssfaesgcm, ssffe25519, ssfx25519, ssfed25519.

<a id="configuration"></a>

## [↑](#ssfcrypt--cryptographic-helpers) Configuration

Options are in [`ssfcrypt_opt.h`](../../_opt/ssfcrypt_opt.h): the multiply the constant-time
code uses, and the `_crypto`-wide profile, which sets defaults for
[`ssfbn`](ssfbn.md#configuration), [`ssfec`](ssfec.md#configuration) and
[`ssfecdsa`](ssfecdsa.md#configuration). Any knob set explicitly still wins.

| Option | Default | Description |
|--------|---------|-------------|
| <a id="ssf-crypt-config-ct-mul32"></a>`SSF_CRYPT_CONFIG_CT_MUL32` | `SSF_CRYPT_CT_MUL32_AUTO` | `SSF_CT_MUL32` / `SSF_CT_SMUL32`: `SSF_CRYPT_CT_MUL32_NATIVE` the C product, `SSF_CRYPT_CT_MUL32_HELPER` branch-free 16 × 16 pieces (no library call), `SSF_CRYPT_CT_MUL32_AUTO` `HELPER` when the compiler defines `__ARM_ARCH_6M__` or `__ARM_ARCH_8M_BASE__` (Cortex-M0 / M0+ / M23), else `NATIVE`. Set `HELPER` on cores whose 32 × 32 → 64 multiply is a library call (RV32I / RV32E without M, MSP430, AVR, other 8 / 16-bit cores) or takes operand-dependent time (Cortex-M3's `UMULL` / `SMULL`), and on ARMv6-M / ARMv8-M Baseline with a compiler that does not define those ACLE macros. Any other value, or a misspelled name, is a compile error. |
| `SSF_CRYPT_CONFIG_PROFILE` | `SSF_CRYPT_PROFILE_CUSTOM` | `MIN_MEMORY`, `CUSTOM` or `MAX_PERF`; see the table below. |

| Profile | Sets | Effect |
|---------|------|--------|
| `SSF_CRYPT_PROFILE_MIN_MEMORY` | `SSF_EC_CONFIG_FIXED_BASE_P256` / `P384` `0`, `SSF_ECDSA_CONFIG_ENABLE_SIGN` `0`, `SSF_BN_MODEXP_WIN_K` `3` | No comb tables (~12 KB less rodata; `[k]G` ~3-4× slower); verify-only ECDSA, so `ssfasn1` can be omitted (ssftlsc then refuses a P-256 / P-384 [client certificate key](../../_net/README.md#ssftlsc-tls-13-client)); RSA-4096 keygen peak -4.2 KB, sign peak -1.1 KB, private ops ~5% slower. For verify-only Cortex-M0/M3-class targets. |
| `SSF_CRYPT_PROFILE_CUSTOM` | nothing | Each module's own defaults (both comb tables, 4-bit ModExp window). For networked 32-bit MCUs. |
| `SSF_CRYPT_PROFILE_MAX_PERF` | `SSF_BN_KARATSUBA_THRESHOLD` `16`, `SSF_BN_MODEXP_WIN_K` `5` | RSA private ops 0 to 3% faster; RSA-4096 keygen peak +8.3 KB, sign peak +4.2 KB. For hosts. |

<a id="resources"></a>

## [↑](#ssfcrypt--cryptographic-helpers) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 160 B | — | 24 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfcrypt--cryptographic-helpers) API Summary

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFCryptCTMemEq(a, b, n)`](#ssfcryptctmemeq) | Constant-time buffer equality |
| [`void SSFCryptSecureZero(bufOut, bufSize)`](#ssfcryptsecurezero) | Zero a buffer; never optimized away |

<a id="function-reference"></a>

## [↑](#ssfcrypt--cryptographic-helpers) Function Reference

<a id="ssfcryptctmemeq"></a>

### [↑](#functions) [`bool SSFCryptCTMemEq()`](#functions)

```c
bool SSFCryptCTMemEq(const void *a, const void *b, size_t n);
```

Compares `n` bytes at `a` and `b`, inspecting every byte so the run time does not reveal
where they differ.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const void *` | First buffer. Non-`NULL`, even if `n` is `0`. |
| `b` | in | `const void *` | Second buffer. Non-`NULL`, even if `n` is `0`. |
| `n` | in | `size_t` | Length. `0` returns `true`. |

**Returns:** `true` if the buffers are equal, else `false`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t computedTag[16] = { 0 };
uint8_t receivedTag[16] = { 0 };

/* ... compute computedTag; receive receivedTag ... */

if (SSFCryptCTMemEq(computedTag, receivedTag, sizeof(computedTag)))
{
    /* accept */
}
else
{
    /* reject */
}

const char *expected = "session-token-abc";
const char *supplied = "session-token-xyz";
bool tokenOk = SSFCryptCTMemEq(expected, supplied, 17u);  /* false */

bool emptyEq = SSFCryptCTMemEq(expected, supplied, 0u);   /* true */
```

<a id="ssfcryptsecurezero"></a>

### [↑](#functions) [`void SSFCryptSecureZero()`](#functions)

```c
void SSFCryptSecureZero(void *bufOut, size_t bufSize);
```

Writes `bufSize` zero bytes at `bufOut` through `volatile` stores, which the compiler cannot remove.
Any alignment is accepted.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `void *` | Buffer. Non-`NULL`, even if `bufSize` is `0`. |
| `bufSize` | in | `size_t` | Length. May be `0`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
uint8_t prk[32];

/* ... derive and use the PRK ... */

SSFCryptSecureZero(prk, sizeof(prk));
```
