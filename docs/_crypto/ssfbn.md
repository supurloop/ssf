# ssfbn — Multi-Precision Big Number Arithmetic

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Fixed-capacity unsigned big-number arithmetic on 32-bit limbs, with no heap: the back end of
[`ssfrsa`](ssfrsa.md), [`ssfec`](ssfec.md) and [`ssfecdsa`](ssfecdsa.md). Use it directly only for
a protocol SSF does not cover, such as a custom Diffie-Hellman group.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfbn.h -->

<a id="dependencies"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfprng.h`](../../_crypto/ssfprng.h) — for [`SSFBNRandom`](#ssfbnrandom), [`SSFBNRandomBelow`](#ssfbnrandombelow), [`SSFBNIsProbablePrime`](#ssfbnisprobableprime), [`SSFBNGenPrime`](#ssfbngenprime)

<a id="notes"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Notes

- **Storage:** an [`SSFBN_t`](#ssfbn-t) points at caller-owned limbs. Declare one with
  [`SSFBN_DEFINE`](#ssfbn-define) (or [`SSFBNMONT_DEFINE`](#ssfbnmont-define)). The limbs start
  uninitialized: write every limb below `len` (`SetZero`, `SetUint32`, `FromBytes`, `Copy`)
  before reading it.
- **Operands share one length.** Two-operand functions require `a->len == b->len`, and modular
  ones `== m->len` as well, or they trap; zero-pad shorter values first. The `*Uint32` variants
  take a 32-bit scalar instead.
- **`ModAdd` / `ModSub` need `a, b < m`**, which is not checked: larger operands give wrong
  results. Reduce with [`SSFBNMod()`](#ssfbnmod) first. `ModMul` and `ModSquare` take any value.
- **`Mul`, `MulUint32` and `Square` widen `r`** and `r` must not alias an operand; other
  functions allow `r == a` or `r == b` unless stated.
- **Montgomery needs an odd modulus** ([`SSFBNMontInit()`](#montinit) traps on even `m`). Reuse
  an `SSFBNMont_t` for many operations under one modulus.
- **Use only constant-time functions on secrets** (keys, nonces, primes):

  | Timing | Functions |
  |---|---|
  | **Constant-time** | [`Cmp`](#ssfbncmp), [`IsZero`/`IsOne`/`IsEven`/`IsOdd`](#predicates) (the result is one bit), [`TrailingZerosCT`, `ShiftRightCT`](#ct-helpers), [`Add`](#ssfbnadd), [`Sub`](#ssfbnsub), [`Mul`](#ssfbnmul), [`Square`](#ssfbnsquare), [`ModAdd`/`ModSub`](#modaddsub), [`ModMulCT`/`ModMulCTOdd`](#ssfbnmodmulct), [`ModMulNISTPrime`](#modmulnist), [`ModInvCT`](#modinvct), [`ModInvSmall`/`ModMulSmall`](#modinvsmall), [`ModInvOdd`](#modinv), [`Mont*`](#mont), [`ModExp`/`ModExpMont`/`ModExpHalf`](#modexp), [`ModSmallCT`](#ct-helpers), [`CondSwap`/`CondCopy`](#condswap) |
  | **Constant-time for odd `m` of at most [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs** | [`Mod`](#ssfbnmod), [`ModMul`](#ssfbnmodmul), [`ModSquare`](#ssfbnmodsquare), [`ModInvExt`](#modinv) (odd `m` only), [`ModMulNIST`](#modmulnist) (the NIST primes, or the fallback) |
  | **Constant-time for prime `m`** | [`ModInv`](#modinv) (Fermat; fails for composite `m`) |
  | **Variable-time** (public data only) | [`DivMod`](#ssfbndivmod), [`Gcd`](#ssfbngcd), [`ModInvExt`](#modinv) with even `m`, [`ModExpPub`/`ModExpMontPub`](#modexppub), [`BitLen`](#bitlen), [`TrailingZeros`](#trailingzeros), [`ShiftLeft1`/`Right1`](#shift), [`ShiftLeft`/`Right`](#shift-multi), [`ModUint32`](#ssfbnmoduint32), [`IsProbablePrime`](#ssfbnisprobableprime), [`GenPrime`](#ssfbngenprime) |

- [`SSFBNZeroize()`](#ssfbnzeroize) every number that held a secret before it goes out of scope.
- Byte conversion is big-endian ([`FromBytes`/`ToBytes`](#serialization): ASN.1, PKCS#1, SEC1)
  or little-endian ([`FromBytesLE`/`ToBytesLE`](#serialization-le): RFC 7748 / 8032).

<a id="configuration"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Configuration

Options live in [`_opt/ssfbn_opt.h`](../../_opt/ssfbn_opt.h). The two width limits are derived
from the enabled algorithms; override them (multiples of 32) only for an out-of-tree modulus, for
example `SSF_BN_CONFIG_MAX_BITS` `(1024u)` and `SSF_BN_MAX_MOD_LIMBS` `(32u)`. Compile-time checks
catch an override too small for an enabled algorithm.

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="ssf-bn-config-max-bits"></a>`SSF_BN_CONFIG_MAX_BITS` | auto | Largest number in bits: twice the widest enabled [EC](ssfec.md#configuration) or [RSA](ssfrsa.md#configuration) operand, for products. `512` P-256, `768` P-384, `4096` / `6144` / `8192` RSA-2048 / 3072 / 4096; `256` if none. Sets the size of every `SSF_BN_MAX_LIMBS` number, and so stack. |
| <a id="ssf-bn-max-mod-limbs"></a>`SSF_BN_MAX_MOD_LIMBS` | `(SSF_BN_MAX_LIMBS + 1) / 2` | Widest modulus in limbs for Montgomery, `ModExp*`, `ModInv*` and primality; sizes their buffers. Override only with a non-derived `SSF_BN_CONFIG_MAX_BITS`. |
| <a id="ssf-bn-karatsuba-threshold-opt"></a>`SSF_BN_KARATSUBA_THRESHOLD` | `32` | Operand limbs from which `SSFBNMul` uses Karatsuba (same, even lengths). `SSF_CRYPT_PROFILE_MAX_PERF` sets `16`. `>= 4`. |
| <a id="ssf-bn-config-asm"></a>`SSF_BN_CONFIG_ASM` | `1` | `1` uses one inline ARM `UMAAL` per limb in the multiply inner loop where available (GCC, Clang or armclang for Cortex-M4 / M7 / M33 / M55, or ARMv6+ A / R); about 25% faster RSA, same results and constant time. Other targets use portable C. `0` forces portable C, e.g. for MISRA (Rule 1.2). |
| <a id="ssf-bn-modexp-win-k"></a>`SSF_BN_MODEXP_WIN_K` | `4` | [`ModExp`](#modexp) window in bits, `1`..`8`; its stack table has `2^k` entries. At the RSA-4096 cap: `2` saves 6.2 KB keygen peak for 16–19% slower signing; `3` (`SSF_CRYPT_PROFILE_MIN_MEMORY`) saves 4.2 KB for 5%; `5` (`SSF_CRYPT_PROFILE_MAX_PERF`) costs 8.3 KB for up to 3% faster. |

<a id="resources"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 18–19 KB | — | 4.9–21 KB | — |

- **Peak Stack:** set by the largest RSA size enabled in ssfrsa (the big-number width) and by [`SSF_BN_MODEXP_WIN_K`](#ssf-bn-modexp-win-k), whose table holds 2^k numbers of that width. Min: RSA-2048 only, window 1. Default: RSA-4096 with key generation, window 4 (12.5 KB). Max: window 5 (21 KB).
- **Flash:** nearly fixed; `SSF_BN_KARATSUBA_THRESHOLD` and key generation move it by about 0.3 KB.

<a id="api-summary"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) API Summary

<a id="functions"></a>

### Functions

**[Initialization and conversion](#init-conversion)**

| Function | Description |
|----------|-------------|
| [`void SSFBNSetZero(a, numLimbs)`](#ssfbnsetzero) | `a = 0` |
| [`void SSFBNSetUint32(a, val, numLimbs)`](#ssfbnsetuint32) | `a = val` |
| [`void SSFBNSetOne(a, numLimbs)`](#ssfbnsetone) | `a = 1` |
| [`void SSFBNCopy(dst, src)`](#ssfbncopy) | `dst = src` |
| [`bool SSFBNFromBytes(a, data, dataLen, numLimbs)`](#serialization) | From big-endian bytes |
| [`bool SSFBNToBytes(a, out, outSize)`](#serialization) | To big-endian bytes |
| [`bool SSFBNFromBytesLE(a, data, dataLen, numLimbs)`](#serialization-le) | From little-endian bytes |
| [`bool SSFBNToBytesLE(a, out, outSize)`](#serialization-le) | To little-endian bytes |

**[Comparison and predicates](#predicates)**

| Function | Description |
|----------|-------------|
| [`bool SSFBNIsZero(a)`](#predicates) | `a == 0`? |
| [`bool SSFBNIsOne(a)`](#predicates) | `a == 1`? |
| [`SSFBNIsEven(a)`](#predicates) | Macro: `a` even? |
| [`SSFBNIsOdd(a)`](#predicates) | Macro: `a` odd? |
| [`int8_t SSFBNCmp(a, b)`](#ssfbncmp) | Compare: `-1`, `0`, `1` |
| [`int8_t SSFBNCmpUint32(a, val)`](#ssfbncmpuint32) | Compare with a 32-bit value |

**[Bit-level operations](#bit-ops)**

| Function | Description |
|----------|-------------|
| [`uint32_t SSFBNBitLen(a)`](#bitlen) | Bit length |
| [`uint32_t SSFBNTrailingZeros(a)`](#trailingzeros) | Index of the lowest set bit |
| [`uint32_t SSFBNTrailingZerosCT(a)`](#ct-helpers) | The same, constant-time |
| [`SSFBNGetBit(a, pos)`](#getbit) | Macro: bit `pos` |
| [`SSFBNSetBit(a, pos)`](#setbit) | Macro: set bit `pos` |
| [`SSFBNClearBit(a, pos)`](#setbit) | Macro: clear bit `pos` |
| [`void SSFBNShiftLeft1(a)`](#shift) | `a <<= 1` |
| [`void SSFBNShiftRight1(a)`](#shift) | `a >>= 1` |
| [`void SSFBNShiftLeft(a, nBits)`](#shift-multi) | `a <<= nBits` |
| [`void SSFBNShiftRight(a, nBits)`](#shift-multi) | `a >>= nBits` |
| [`void SSFBNShiftRightCT(a, nBits)`](#ct-helpers) | The same, constant-time |

**[Unsigned arithmetic](#arith)**

| Function | Description |
|----------|-------------|
| [`SSFBNLimb_t SSFBNAdd(r, a, b)`](#ssfbnadd) | `r = a + b`; returns the carry |
| [`SSFBNLimb_t SSFBNSub(r, a, b)`](#ssfbnsub) | `r = a − b`; returns the borrow |
| [`SSFBNLimb_t SSFBNAddUint32(r, a, b)`](#ssfbnaddsubuint32) | `r = a + b`, 32-bit `b` |
| [`SSFBNLimb_t SSFBNSubUint32(r, a, b)`](#ssfbnaddsubuint32) | `r = a − b`, 32-bit `b` |
| [`void SSFBNMul(r, a, b)`](#ssfbnmul) | `r = a × b` (widening) |
| [`void SSFBNMulUint32(r, a, b)`](#ssfbnmuluint32) | `r = a × b`, 32-bit `b` |
| [`void SSFBNSquare(r, a)`](#ssfbnsquare) | `r = a²` (widening) |

**[Modular arithmetic](#modarith)**

| Function | Description |
|----------|-------------|
| [`void SSFBNMod(r, a, m)`](#ssfbnmod) | `r = a mod m` |
| [`void SSFBNDivMod(q, rem, a, b)`](#ssfbndivmod) | `q = a / b`, `rem = a mod b` |
| [`void SSFBNModAdd(r, a, b, m)`](#modaddsub) | `r = (a + b) mod m` |
| [`void SSFBNModSub(r, a, b, m)`](#modaddsub) | `r = (a − b) mod m` |
| [`void SSFBNModMul(r, a, b, m)`](#ssfbnmodmul) | `r = a × b mod m` |
| [`void SSFBNModMulCT(r, a, b, m)`](#ssfbnmodmulct) | `r = a × b mod m`, constant-time |
| [`void SSFBNModMulCTOdd(r, a, b, m)`](#ssfbnmodmulct) | The same, odd `m` only |
| [`void SSFBNModSquare(r, a, m)`](#ssfbnmodsquare) | `r = a² mod m` |
| [`void SSFBNModMulNIST(r, a, b, m)`](#modmulnist) | `r = a × b mod m`, fast for P-256 / P-384 |
| [`void SSFBNModMulNISTPrime(r, a, b, m)`](#modmulnist) | The same, NIST primes only |
| [`bool SSFBNModInv(r, a, m)`](#modinv) | `r = a⁻¹ mod m`, prime `m` |
| [`bool SSFBNModInvSmall(r, a, m)`](#modinvsmall) | `r = a⁻¹ mod m` at curve width |
| [`void SSFBNModMulSmall(r, a, b, m)`](#modinvsmall) | `r = a × b mod m` at curve width |
| [`bool SSFBNModInvExt(r, a, m)`](#modinv) | `r = a⁻¹ mod m`, any `m` |
| [`bool SSFBNModInvOdd(r, a, m)`](#modinv) | `r = a⁻¹ mod m`, odd `m`, `a < m` |
| [`bool SSFBNModInvCT(r, a, m)`](#modinvct) | `r = a⁻¹ mod m`, odd `m` |
| [`void SSFBNGcd(r, a, b)`](#ssfbngcd) | `r = gcd(a, b)` |

**[Montgomery multiplication](#mont)**

| Function | Description |
|----------|-------------|
| [`void SSFBNMontInit(ctx, m)`](#montinit) | Context for odd `m` |
| [`void SSFBNMontMul(r, a, b, ctx)`](#montmul) | `r = a × b × R⁻¹ mod m` |
| [`void SSFBNMontSquare(r, a, ctx)`](#montsquare) | `r = a² × R⁻¹ mod m` |
| [`void SSFBNMontConvertIn(aR, a, ctx)`](#montconv) | To Montgomery form |
| [`void SSFBNMontConvertOut(a, aR, ctx)`](#montconv) | From Montgomery form |

**[Modular exponentiation](#modexp)**

| Function | Description |
|----------|-------------|
| [`void SSFBNModExp(r, a, e, m)`](#modexp) | `r = aᵉ mod m`, constant-time |
| [`void SSFBNModExpMont(r, a, e, ctx)`](#modexp) | The same with a context |
| [`void SSFBNModExpHalf(r, a, e, m)`](#modexp) | The same for half-width `m`, half the stack |
| [`void SSFBNModExpPub(r, a, e, m)`](#modexppub) | `r = aᵉ mod m`, public `e` only |
| [`void SSFBNModExpMontPub(r, a, e, ctx)`](#modexppub) | The same with a context |

**[Primality and randomness](#prime-rand)**

| Function | Description |
|----------|-------------|
| [`uint32_t SSFBNModUint32(a, d)`](#ssfbnmoduint32) | `a mod d`, 32-bit `d` |
| [`uint32_t SSFBNModSmallCT(a, d)`](#ct-helpers) | `a mod d`, odd 16-bit `d`, constant-time |
| [`void SSFBNRandom(a, numLimbs, prng)`](#ssfbnrandom) | Random `numLimbs` limbs |
| [`bool SSFBNRandomBelow(a, bound, prng)`](#ssfbnrandombelow) | Uniform random below `bound` |
| [`bool SSFBNIsProbablePrime(n, rounds, prng)`](#ssfbnisprobableprime) | Miller-Rabin test |
| [`bool SSFBNGenPrime(p, bitLen, rounds, prng)`](#ssfbngenprime) | Random `bitLen`-bit prime |
| [`bool SSFBNGenPrimeHalf(p, bitLen, rounds, prng)`](#ssfbngenprime) | The same for half-width primes, half the stack |

**[Utility](#utility)**

| Function | Description |
|----------|-------------|
| [`void SSFBNCondSwap(a, b, swap)`](#condswap) | Swap if `swap != 0` |
| [`void SSFBNCondCopy(dst, src, sel)`](#condswap) | Copy if `sel != 0` |
| [`void SSFBNZeroize(a)`](#ssfbnzeroize) | Wipe all limbs |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-bn-limb-bits"></a>`SSF_BN_LIMB_BITS` | Constant | `32` — bits per limb |
| `SSF_BN_LIMB_MAX` | Constant | `0xFFFFFFFF` |
| `SSF_BN_BITS_TO_LIMBS(bits)` | Macro | Limbs for `bits` bits, rounded up |
| <a id="ssf-bn-max-limbs"></a>`SSF_BN_MAX_LIMBS` | Constant | Limbs of [`SSF_BN_CONFIG_MAX_BITS`](#ssf-bn-config-max-bits): the largest `len` |
| `SSF_BN_MAX_MOD_LIMBS` | Constant | Widest modulus in limbs ([Configuration](#configuration)) |
| <a id="ssf-bn-half-mod-limbs"></a>`SSF_BN_HALF_MOD_LIMBS` | Constant | `(SSF_BN_MAX_MOD_LIMBS + 1) / 2` — widest modulus for the `*Half` functions (an RSA prime) |
| `SSF_BN_MAX_BYTES` | Constant | Bytes of `SSF_BN_CONFIG_MAX_BITS` |
| `SSF_BN_SMALL_MAX_LIMBS` | Constant | `12` (or `SSF_BN_MAX_LIMBS` if smaller) — widest modulus for [`ModInvSmall`/`ModMulSmall`](#modinvsmall) |
| `SSFBNLimb_t` | Typedef | `uint32_t` — one limb |
| `SSFBNDLimb_t` | Typedef | `uint64_t` — two limbs |
| <a id="ssfbn-t"></a>`SSFBN_t` | Struct | `{ SSFBNLimb_t *limbs; uint16_t len; uint16_t cap; }`: caller-owned limbs, least significant first; `len` limbs in use (`1 ≤ len ≤ cap`) |
| <a id="ssfbnmont-t"></a>`SSFBNMont_t` | Struct | Montgomery context (`mod`, `rr` = `R² mod m`, `mp`, `len`); opaque. Declare with [`SSFBNMONT_DEFINE`](#ssfbnmont-define), set up with [`SSFBNMontInit()`](#montinit). |
| <a id="ssfbn-define"></a>`SSFBN_DEFINE(name, nlimbs)` | Macro | Declares `SSFBN_t name` with uninitialized storage of `nlimbs` limbs (`len` 0). Two declarations, so only where declarations may go. Size it for the widest value, e.g. `SSF_BN_MAX_LIMBS` for RSA. |
| <a id="ssfbnmont-define"></a>`SSFBNMONT_DEFINE(name, nlimbs)` | Macro | The same for an `SSFBNMont_t` |
| <a id="nist-constants"></a>`SSF_BN_NIST_P256`, `SSF_BN_NIST_P384` | `extern const SSFBN_t` | The P-256 and P-384 primes, for [`SSFBNModMulNIST()`](#modmulnist); defined when `SSF_BN_CONFIG_MAX_BITS` is at least 512 / 768 |
| `SSF_BN_NIST_P256_LIMBS`, `SSF_BN_NIST_P384_LIMBS` | `extern const SSFBNLimb_t[8]` / `[12]` | Their limbs. A modulus pointing here is recognized without a full compare. |

<a id="function-reference"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Function Reference

<a id="init-conversion"></a>

### [↑](#functions) Initialization and Conversion

<a id="ssfbnsetzero"></a>
```c
void SSFBNSetZero(SSFBN_t *a, uint16_t numLimbs);
```
Sets `a = 0` with `len = numLimbs` (`1..a->cap`).

<a id="ssfbnsetuint32"></a>
```c
void SSFBNSetUint32(SSFBN_t *a, uint32_t val, uint16_t numLimbs);
```
Sets `a = val` with `len = numLimbs`.

<a id="ssfbnsetone"></a>
```c
void SSFBNSetOne(SSFBN_t *a, uint16_t numLimbs);
```
Sets `a = 1` with `len = numLimbs`.

<a id="ssfbncopy"></a>
```c
void SSFBNCopy(SSFBN_t *dst, const SSFBN_t *src);
```
Copies `src`, including `len`, to `dst`; `src->len ≤ dst->cap`.

<a id="serialization"></a>
```c
bool SSFBNFromBytes(SSFBN_t *a, const uint8_t *data, size_t dataLen, uint16_t numLimbs);
bool SSFBNToBytes(const SSFBN_t *a, uint8_t *out, size_t outSize);
```
Big-endian conversion. `FromBytes` sets `len = numLimbs`, zero-padding short input; returns
`false` if `data` does not fit. `ToBytes` writes exactly `outSize` bytes, zero-padded at the
front; returns `false` if the value does not fit. With `outSize ≥ a->len × 4` it is
constant-time; a narrower buffer scans for the top nonzero byte.

<a id="serialization-le"></a>
```c
bool SSFBNFromBytesLE(SSFBN_t *a, const uint8_t *data, size_t dataLen, uint16_t numLimbs);
bool SSFBNToBytesLE(const SSFBN_t *a, uint8_t *out, size_t outSize);
```
Little-endian versions (`data[0]` is the least significant byte), with the same rules.

**Example:**

<!-- doccheck: body -->
```c
SSFBN_DEFINE(a, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(b, SSF_BN_BITS_TO_LIMBS(256));
const uint16_t nLimbs = SSF_BN_BITS_TO_LIMBS(256);

SSFBNSetZero(&a, nLimbs);            /* a = 0 */
SSFBNSetUint32(&b, 65537u, nLimbs);  /* b = 65537 */

SSFBNCopy(&a, &b);                   /* a = b */
```

**Example:**

<!-- doccheck: body -->
```c
uint8_t  wire[32] = { 0u /* ... big-endian octets ... */ };
SSFBN_DEFINE(x, SSF_BN_BITS_TO_LIMBS(256));
bool     ok = SSFBNFromBytes(&x, wire, sizeof(wire), SSF_BN_BITS_TO_LIMBS(256));
/* ok == true, x.len == 8 */

uint8_t out[32];
SSFBNToBytes(&x, out, sizeof(out));   /* out == wire */
```

---

<a id="predicates"></a>

### [↑](#functions) Predicates and Comparison

<a id="ssfbncmp"></a>
<!-- doccheck: skip the prototypes and macros from ssfbn.h, shown for reference -->
```c
bool   SSFBNIsZero(const SSFBN_t *a);
bool   SSFBNIsOne (const SSFBN_t *a);
#define SSFBNIsEven(a)  /* nonzero iff (a)->limbs[0] & 1 == 0 */
#define SSFBNIsOdd(a)   /* nonzero iff (a)->limbs[0] & 1 != 0 */
int8_t SSFBNCmp  (const SSFBN_t *a, const SSFBN_t *b);
```

`IsZero` / `IsOne` read every limb, so their time depends only on `a->len`. `IsEven` / `IsOdd`
are macros reading the low bit of `limbs[0]`; `a` must be non-`NULL` with `len ≥ 1`.

`SSFBNCmp` returns `-1`, `0` or `1` for `a <` / `==` / `> b`, reading every limb
(constant-time). Same `len` required.

<a id="ssfbncmpuint32"></a>
```c
int8_t SSFBNCmpUint32(const SSFBN_t *a, uint32_t val);
```
Returns `-1`, `0` or `1` comparing `a` with `val`.

---

<a id="bit-ops"></a>

### [↑](#functions) Bit-level Operations

<a id="bitlen"></a>
```c
uint32_t SSFBNBitLen(const SSFBN_t *a);
```
Returns the number of significant bits, `0` for `a == 0`. Variable-time.

<a id="trailingzeros"></a>
```c
uint32_t SSFBNTrailingZeros(const SSFBN_t *a);
```
Returns the index of the lowest set bit; `a` must be nonzero (traps). Variable-time; see
[`SSFBNTrailingZerosCT()`](#ct-helpers).

<a id="getbit"></a>
<!-- doccheck: skip the macro from ssfbn.h, shown for reference -->
```c
#define SSFBNGetBit(a, pos)  /* value of bit pos (0 = LSB), 0 if pos beyond the limb count */
```
Evaluates `a` and `pos` more than once: no side effects in either.

<a id="setbit"></a>
<!-- doccheck: skip the macros from ssfbn.h, shown for reference -->
```c
#define SSFBNSetBit(a, pos)    /* set bit pos to 1 */
#define SSFBNClearBit(a, pos)  /* set bit pos to 0 */
```
Statement macros. `pos < a->len * 32`, unchecked; arguments are evaluated more than once.

<a id="shift"></a>
```c
void SSFBNShiftLeft1(SSFBN_t *a);
void SSFBNShiftRight1(SSFBN_t *a);
```
Shift by one bit in place; bits shifted out of `len` limbs are lost. Variable-time.

<a id="shift-multi"></a>
```c
void SSFBNShiftLeft (SSFBN_t *a, uint32_t nBits);
void SSFBNShiftRight(SSFBN_t *a, uint32_t nBits);
```
Shift by `nBits` in place; bits shifted out are lost, and `nBits ≥ a->len * 32` gives zero.
Variable-time in `nBits`; see [`SSFBNShiftRightCT()`](#ct-helpers).

<a id="ct-helpers"></a>
```c
uint32_t SSFBNTrailingZerosCT(const SSFBN_t *a);
void     SSFBNShiftRightCT(SSFBN_t *a, uint32_t nBits);
uint32_t SSFBNModSmallCT(const SSFBN_t *a, uint32_t d);
```
Constant-time versions for secret values (Miller-Rabin and trial division use them).
`TrailingZerosCT` returns `a->len * 32` for `a == 0`. `ShiftRightCT` needs
`nBits < a->len * 32`. `ModSmallCT` returns `a mod d` for odd `d` from 3 to 65535 (traps
otherwise).

---

<a id="arith"></a>

### [↑](#functions) Unsigned Arithmetic

Two-operand functions require `a->len == b->len` and set `r->len` to it, unless stated.

<a id="ssfbnadd"></a>
```c
SSFBNLimb_t SSFBNAdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
`r = a + b`; returns the carry (`0` or `1`).

<a id="ssfbnsub"></a>
```c
SSFBNLimb_t SSFBNSub(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
`r = a − b`; returns the borrow (`1` if `a < b`, the result then wrapped).

<a id="ssfbnaddsubuint32"></a>
```c
SSFBNLimb_t SSFBNAddUint32(SSFBN_t *r, const SSFBN_t *a, uint32_t b);
SSFBNLimb_t SSFBNSubUint32(SSFBN_t *r, const SSFBN_t *a, uint32_t b);
```
`r = a ± b` for a 32-bit `b`, `r->len = a->len`; returns the carry or borrow.

<a id="ssfbnmul"></a>
```c
void SSFBNMul(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
`r = a × b`, `r->len = a->len + b->len`, which must be `≤ r->cap` and `≤ SSF_BN_MAX_LIMBS`.
`r` must not alias `a` or `b`. Same, even lengths from
[`SSF_BN_KARATSUBA_THRESHOLD`](#ssf-bn-karatsuba-threshold-opt) use Karatsuba. Time depends only
on the lengths.

<a id="ssfbnmuluint32"></a>
```c
void SSFBNMulUint32(SSFBN_t *r, const SSFBN_t *a, uint32_t b);
```
`r = a × b` for a 32-bit `b`, `r->len = a->len + 1`. `r` must not alias `a`.

<a id="ssfbnsquare"></a>
```c
void SSFBNSquare(SSFBN_t *r, const SSFBN_t *a);
```
`r = a²`, faster than `Mul`; `r->len = 2 × a->len` (`≤ r->cap`, `≤ SSF_BN_MAX_LIMBS`). `r`
must not alias `a`. Constant-time.

**Example:**

<!-- doccheck: body -->
```c
SSFBN_DEFINE(a, 8);
SSFBN_DEFINE(b, 8);
SSFBN_DEFINE(r, 8);
SSFBN_DEFINE(product, 16);  /* 2 × operand width */
const uint16_t nLimbs = 8;  /* 256-bit working width */

SSFBNSetUint32(&a, 100u, nLimbs);
SSFBNSetUint32(&b,  50u, nLimbs);

SSFBNLimb_t carry  = SSFBNAdd(&r, &a, &b);   /* r = 150, carry = 0 */
SSFBNLimb_t borrow = SSFBNSub(&r, &a, &b);   /* r = 50,  borrow = 0 */

SSFBNMul(&product, &a, &b);                  /* product = 5000, product.len = 16 */
```

---

<a id="modarith"></a>

### [↑](#functions) Modular Arithmetic

Results are `< m`. Operands have `m->len` limbs.

<a id="ssfbnmod"></a>
```c
void SSFBNMod(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a mod m` for `a->len` up to `2 × m->len` (a product); `r->len = m->len`, `r` may alias
`a`. Constant-time (Montgomery reduction) for odd `m` of at most
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs; otherwise shift-and-subtract,
variable-time.

<a id="ssfbndivmod"></a>
```c
void SSFBNDivMod(SSFBN_t *q, SSFBN_t *rem, const SSFBN_t *a, const SSFBN_t *b);
```
`q = a / b`, `rem = a mod b`, both `max(a->len, b->len)` limbs. No aliasing among `q`, `rem`,
`a`, `b`; `b ≠ 0` (traps). Variable-time.

<a id="modaddsub"></a>
```c
void SSFBNModAdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModSub(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
`r = (a ± b) mod m`. **`a, b < m` required, unchecked.** Constant-time.

<a id="ssfbnmodmul"></a>
```c
void SSFBNModMul(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
`r = a × b mod m` (`Mul`, then `Mod`), any modulus, with `Mod`'s timing. For secrets use
[`ModMulCT`](#ssfbnmodmulct) or the [Montgomery functions](#mont).

<a id="ssfbnmodmulct"></a>
```c
void SSFBNModMulCT   (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModMulCTOdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
`r = a × b mod m`, constant-time for any modulus. **`a < m` or `b < m` required** (traps). `r`
may be `a`, `b` or `m`, but must not otherwise overlap `m`'s limbs. `ModMulCTOdd` also requires
odd `m` and links only the faster Montgomery path; the even-`m` path of `ModMulCT` has a 3 KB
frame at the RSA-4096 cap.

<a id="ssfbnmodsquare"></a>
```c
void SSFBNModSquare(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a² mod m` (`Square`, then `Mod`), with `Mod`'s timing. `r` may alias `a`.

**Example:**

<!-- doccheck: body -->
```c
SSFBN_DEFINE(a, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(b, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(m, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(r, SSF_BN_BITS_TO_LIMBS(256));
const uint16_t nLimbs = SSF_BN_BITS_TO_LIMBS(256);

/* ... load a, b and m (nLimbs limbs each) ... */
SSFBNModMul(&r, &a, &b, &m);  /* r = (a * b) mod m */
```

<a id="modmulnist"></a>
```c
void SSFBNModMulNIST     (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModMulNISTPrime(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
`r = a × b mod m` with fast reduction when `m` is the P-256 or P-384 prime
([`SSF_BN_NIST_P256` / `P384`](#nist-constants)): constant-time, with curve-width stack. Any
other `m` falls back to [`SSFBNModMul()`](#ssfbnmodmul). `ModMulNISTPrime` has no fallback (traps
unless `m` is one of the two primes), so it does not link `ModMul` (about 1 KB on Cortex-M4);
ssfec and ssfecdsa use it.

<a id="modinv"></a>
```c
bool SSFBNModInv   (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
bool SSFBNModInvExt(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
bool SSFBNModInvOdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a⁻¹ mod m`. Each returns `false` if there is no inverse (`gcd(a, m) ≠ 1`). `m->len` at
most [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs).

- `ModInv`: Fermat (`a^(m−2)`, constant-time), checked by `a · r ≡ 1`. Only useful for prime
  `m`: composite or even `m` returns `false`.
- `ModInvExt`: any coprime `a` and `m`. Odd `m` is [`ModInvCT`](#modinvct); even `m` uses
  extended Euclid, **variable-time** (5.2 KB stack at the RSA-4096 cap).
- `ModInvOdd`: [`ModInvCT`](#modinvct) with `m` odd and `a < m` required (traps).

<a id="modinvct"></a>
```c
bool SSFBNModInvCT(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a⁻¹ mod m`, constant-time, for any odd `m` (Bernstein–Yang safegcd). `a` need not be
reduced. Returns `false` if there is no inverse, for `m = 1`, for even `m`, or if the built-in
`a · r ≡ 1` fault check fails; `r` is written only on success and may alias `a`. Time depends
only on `m->len`. Working values are wiped. Needs two's-complement arithmetic shifts (checked at
compile time). Frame 3.8 KB at the RSA-4096 cap.

| Width | Instructions (ARMv7-A Thumb-2 `-Os`) |
|---|---:|
| 256-bit | 49 K |
| 384-bit | 85 K |
| 2048-bit | 1.25 M |
| 4096-bit | 4.51 M |

<a id="modinvsmall"></a>
```c
bool SSFBNModInvSmall(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
void SSFBNModMulSmall(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
[`ModInvCT`](#modinvct) and [`ModMulCT`](#ssfbnmodmulct) for moduli of at most
`SSF_BN_SMALL_MAX_LIMBS` limbs (P-384), with stack sized for that width (568 B against 3.8 KB in
an RSA-4096 build). Constant-time; working values wiped. ssfec and ssfecdsa use them. Operands
have `m->len` limbs, and `m->len ≤ r->cap`.

- `ModInvSmall`: as `ModInvCT` (any odd `m`, `a` need not be reduced, fault check, `false` on
  failure, `r` written only on success, may alias `a`).
- `ModMulSmall`: `r = a × b mod m` for odd `m` (traps otherwise) and `b < m`; `a` need not be
  reduced. `r` may alias `a` or `b`.

<a id="ssfbngcd"></a>
```c
void SSFBNGcd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
`r = gcd(a, b)` (binary GCD). Variable-time; its working copies are not wiped. `r` may alias
either operand.

---

<a id="mont"></a>

### [↑](#functions) Montgomery Multiplication

Montgomery form holds `aR mod m` (`R = 2^(32 × len)`), making repeated multiplies under one odd
modulus cheap. Set up a context once and reuse it. Operands in Montgomery form have `ctx->len`
limbs (checked).

<a id="montinit"></a>
```c
void SSFBNMontInit(SSFBNMont_t *ctx, const SSFBN_t *m);
```
Sets up `ctx` for odd `m` (traps on even `m`) of at most
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs (traps). `m` may be `&ctx->mod` or
`&ctx->rr`. Constant-time; costs about three Montgomery squarings when `m`'s top bit is set,
about six otherwise. `m == 1` gives `rr == 0`.

<a id="montmul"></a>
```c
void SSFBNMontMul(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBNMont_t *ctx);
```
`r = a × b × R⁻¹ mod m`, all in Montgomery form. Constant-time; scratch wiped. `r` may alias
`a` or `b`.

<a id="montsquare"></a>
```c
void SSFBNMontSquare(SSFBN_t *r, const SSFBN_t *a, const SSFBNMont_t *ctx);
```
`r = a² × R⁻¹ mod m`, faster than `MontMul(r, a, a, ctx)`. Constant-time; scratch wiped. `r`
may alias `a`.

<a id="montconv"></a>
```c
void SSFBNMontConvertIn (SSFBN_t *aR, const SSFBN_t *a,  const SSFBNMont_t *ctx);
void SSFBNMontConvertOut(SSFBN_t *a,  const SSFBN_t *aR, const SSFBNMont_t *ctx);
```
`ConvertIn`: `aR = a × R mod m`; `a` may be shorter than `ctx->len` and is zero-extended.
`ConvertOut`: the reverse. Constant-time.

**Example:**

<!-- doccheck: body -->
```c
SSFBNMONT_DEFINE(ctx, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(m,        SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(base,     SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(baseMont, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(accMont,  SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(result,   SSF_BN_MAX_LIMBS);

/* ... load m (odd) and base ... */

SSFBNMontInit(&ctx, &m);                /* once per modulus */

SSFBNMontConvertIn(&baseMont, &base, &ctx);

SSFBNCopy(&accMont, &baseMont);
for (int i = 0; i < 16; i++)
{
    SSFBNMontSquare(&accMont, &accMont, &ctx);  /* acc <- acc^2 */
}

SSFBNMontConvertOut(&result, &accMont, &ctx);   /* result = base^(2^16) mod m */
```

---

<a id="modexp"></a>

### [↑](#functions) Modular Exponentiation

```c
void SSFBNModExp    (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m);
void SSFBNModExpMont(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *e, const SSFBNMont_t *ctx);
void SSFBNModExpHalf(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m);
```

`r = aᵉ mod m`, constant-time: a fixed-window method ([`SSF_BN_MODEXP_WIN_K`](#ssf-bn-modexp-win-k)
bits, default 4) whose window count, table scan and timing depend only on the lengths. `m` odd,
at most [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs (traps). `a` should be `< m`.
`e == 0` gives `1 mod m`. Table and working values are wiped.

- `ModExp` builds and wipes its own context; `ModExpMont` takes the caller's, for many
  exponentiations under one modulus.
- `ModExpHalf`: `m` of at most [`SSF_BN_HALF_MOD_LIMBS`](#ssf-bn-half-mod-limbs) limbs (traps),
  on about half the stack (6.0 KB against 11.6 KB at the RSA-4096 cap); RSA CRT uses it. `e`
  may be longer than `m`. `r` may be `a` but not `e` or `m` (traps), nor overlap their limbs.

<a id="modexppub"></a>
```c
void SSFBNModExpPub    (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m);
void SSFBNModExpMontPub(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *e, const SSFBNMont_t *ctx);
```
`r = aᵉ mod m`, **variable-time: public `e` only** (RSA verify). Faster than `ModExp`, especially
for `e = 2^k + 1` such as 65537. `e == 0` gives `1 mod m`. `m->len` at most
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs). `r` may be `a` but not `e` (traps). With
`ModExpMontPub`, `r` must not be `&ctx->mod` (traps); if it is `&ctx->rr`, re-init the context
before reuse.

**Example:**

<!-- doccheck: body -->
```c
/* Public exponent: s = c^e mod n */
SSFBN_DEFINE(c, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(e, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(n, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(s, SSF_BN_MAX_LIMBS);
/* ... load c, e, n ... */
SSFBNModExpPub(&s, &c, &e, &n);

/* Secret exponent, many operations under one modulus: reuse a context */
SSFBNMONT_DEFINE(ctx, SSF_BN_MAX_LIMBS);
SSFBNMontInit(&ctx, &n);

SSFBN_DEFINE(d,  SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(y1, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(y2, SSF_BN_MAX_LIMBS);
SSFBNModExpMont(&y1, &c, &d, &ctx);
SSFBNModExpMont(&y2, &c, &d, &ctx);

```

---

<a id="prime-rand"></a>

### [↑](#functions) Primality and Randomness

For [`ssfrsa`](ssfrsa.md) key generation; the random functions take an [`ssfprng`](ssfprng.md)
context.

<a id="ssfbnmoduint32"></a>
```c
uint32_t SSFBNModUint32(const SSFBN_t *a, uint32_t d);
```
Returns `a mod d`; `d ≠ 0` (traps). Uses 64-bit division, so variable-time and, on 32-bit
targets, a library divide; see [`SSFBNModSmallCT()`](#ct-helpers).

<a id="ssfbnrandom"></a>
```c
void SSFBNRandom(SSFBN_t *a, uint16_t numLimbs, SSFPRNGContext_t *prng);
```
Fills `numLimbs` limbs (`≤ a->cap`) from `prng` and sets `a->len = numLimbs`.

<a id="ssfbnrandombelow"></a>
```c
bool SSFBNRandomBelow(SSFBN_t *a, const SSFBN_t *bound, SSFPRNGContext_t *prng);
```
Sets `a` to a uniform value in `[0, bound)`, `a->len = bound->len`; `bound ≠ 0`. Returns
`false` after 100 rejected draws (practically never).

<a id="ssfbnisprobableprime"></a>
```c
bool SSFBNIsProbablePrime(const SSFBN_t *n, uint16_t rounds, SSFPRNGContext_t *prng);
```
Miller-Rabin with `rounds` random witnesses (use `≥ 5`). Returns `true` if `n` is probably
prime; `n ≤ 3` and even `n` are answered directly. `n->len` at most
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs). Values derived from `n` are wiped.

<a id="ssfbngenprime"></a>
```c
bool SSFBNGenPrime(SSFBN_t *p, uint16_t bitLen, uint16_t rounds, SSFPRNGContext_t *prng);
bool SSFBNGenPrimeHalf(SSFBN_t *p, uint16_t bitLen, uint16_t rounds, SSFPRNGContext_t *prng);
```
Writes a random prime of exactly `bitLen` bits to `p`, with the top two bits set (so a product
of two has `2 × bitLen` bits): trial division by the odd primes to 1613, then `rounds`
Miller-Rabin rounds. Returns `false` after 50,000 candidates, with `p` zeroed. `p` must hold
`⌈bitLen / 32⌉` limbs; `16 ≤ bitLen ≤ SSF_BN_MAX_MOD_LIMBS × 32` and
`≤ SSF_BN_CONFIG_MAX_BITS / 2` (traps). Frame about 11.3 KB at the RSA-4096 cap.

`GenPrimeHalf` is the same for `bitLen ≤ SSF_BN_HALF_MOD_LIMBS × 32` in about 5.7 KB, and gives
the same prime from the same generator state; RSA key generation uses it.

---

<a id="utility"></a>

### [↑](#functions) Utility

<a id="condswap"></a>
```c
void SSFBNCondSwap(SSFBN_t *a, SSFBN_t *b, SSFBNLimb_t swap);
void SSFBNCondCopy(SSFBN_t *dst, const SSFBN_t *src, SSFBNLimb_t sel);
```
Swap `a` and `b`, or copy `src` to `dst`, when the control is nonzero, in constant time
([checked compiled](../../_crypto/README.md#constant-time)). Same `len` required.

<a id="ssfbnzeroize"></a>
```c
void SSFBNZeroize(SSFBN_t *a);
```
Zeroes all `cap` limbs and sets `len = 0`, in a way the compiler cannot remove; `a` stays
usable. Call before a secret goes out of scope.
