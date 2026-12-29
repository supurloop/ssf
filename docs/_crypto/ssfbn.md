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
- **Operands share one length** unless an entry says otherwise: two-operand functions trap
  unless `a->len == b->len`, and modular ones unless `== m->len` as well. Zero-pad shorter
  values first.
- **`r` may alias an input only where its entry says so.**
- Reuse one [`SSFBNMont_t`](#ssfbnmont-t) for many operations under one odd modulus.
- **Use only constant-time functions on secrets** (keys, nonces, primes):

  | Timing | Functions |
  |---|---|
  | **Constant-time** | [`Copy`](#ssfbncopy), [`FromBytes`](#ssfbnfrombytes), [`ToBytes`](#ssfbntobytes) into at least `a->len × 4` bytes, [`GetBit`](#getbit) (for a public `pos`), [`Random`](#ssfbnrandom), [`Cmp`](#ssfbncmp), [`IsZero`/`IsOne`](#ssfbniszero), [`IsEven`/`IsOdd`](#ssfbniseven) (the result is one bit), [`TrailingZerosCT`](#trailingzeros), [`ShiftRightCT`](#ssfbnshiftrightct), [`ShiftLeft1`/`Right1`](#shift), [`Add`/`Sub`](#ssfbnadd), [`AddUint32`/`SubUint32`](#ssfbnaddsubuint32), [`MulUint32`](#ssfbnmuluint32), [`Mul`](#ssfbnmul), [`Square`](#ssfbnsquare), [`ModAdd`/`ModSub`](#modaddsub), [`ModMulCT`/`ModMulCTOdd`](#ssfbnmodmulct), [`ModMulNISTPrime`](#modmulnist), [`ModInvCT`](#modinvct), [`ModInvSmall`](#modinvsmall), [`ModMulSmall`](#ssfbnmodmulsmall), [`ModInvOdd`](#ssfbnmodinvodd), [`Mont*`](#mont) ([`MontInit`](#montinit): except `m`'s bit length), [`ModExp`](#modexp), [`ModExpMont`](#ssfbnmodexpmont), [`ModExpHalf`](#ssfbnmodexphalf), [`ModSmallCT`](#ssfbnmodsmallct), [`CondSwap`](#condswap), [`CondCopy`](#ssfbncondcopy), [`Mod`](#ssfbnmod), [`ModMul`](#ssfbnmodmul), [`ModSquare`](#ssfbnmodsquare), [`DivMod`](#ssfbndivmod), [`Gcd`](#ssfbngcd) (whether an operand is zero shows) |
  | **Constant-time for odd `m` of at most [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs** | [`ModInvExt`](#ssfbnmodinvext) (odd `m` only), [`ModMulNIST`](#modmulnist) (the NIST primes, or the fallback) |
  | **Constant-time for prime `m`** | [`ModInv`](#modinv) (Fermat) |
  | **Constant-time for what is kept** (rejected draws and composites, which are discarded, show) | [`RandomBelow`](#ssfbnrandombelow), [`IsProbablePrime`](#ssfbnisprobableprime) and [`GenPrime`](#ssfbngenprime) for a candidate that passes (only the verdict is branched on) |
  | **Variable-time** (public data only) | [`ModInvExt`](#ssfbnmodinvext) with even `m`, [`ModExpPub`](#modexppub), [`ModExpMontPub`](#ssfbnmodexpmontpub), [`BitLen`](#bitlen), [`TrailingZeros`](#trailingzeros), [`ShiftLeft`/`Right`](#shift-multi), [`ModUint32`](#ssfbnmoduint32), [`CmpUint32`](#ssfbncmpuint32), [`ToBytes`](#ssfbntobytes) into fewer than `a->len × 4` bytes |

- [`SSFBNZeroize()`](#ssfbnzeroize) every number that held a secret before it goes out of scope.
- **Stack residue.** For speed, some functions leave secret-dependent temporaries in freed stack
  frames: [`Mul`](#ssfbnmul) / [`Square`](#ssfbnsquare) (Karatsuba sums and middle product),
  [`ModMul`](#ssfbnmodmul), [`ModSquare`](#ssfbnmodsquare), [`ModMulNIST`](#modmulnist) (the
  double-width product) and [`ModMulCT`](#ssfbnmodmulct) with even `m`. [`Mod`](#ssfbnmod),
  [`DivMod`](#ssfbndivmod) and [`Gcd`](#ssfbngcd) wipe their temporary arrays, but not what the
  compiler spills. Where any of these run on secrets, scrub the stack before returning to
  untrusted code, as ssfrsa, ssfecdsa, ssfed25519 and ssfx25519 do at their entry points.
- Byte conversion is big-endian ([`FromBytes`](#ssfbnfrombytes) / [`ToBytes`](#ssfbntobytes):
  ASN.1, PKCS#1, SEC1) or little-endian (the `LE` forms: RFC 7748 / 8032).
- **No DBC in limb-loop helpers:** `_SSFBNMulAddRow`, `_SSFBNMulCore`,
  `_SSFBNSquareDoubleAddDiag`, `_SSFBNMontFinish`, `_SSFBNModExpSelect`, `_SSFBNModSmallStep`,
  `_SSFBNEqMask`, `_SSFBNS30Divsteps`, `_SSFBNS30UpdateFG`, `_SSFBNS30UpdateDE`,
  `_SSFBNS30Carry`, `_SSFBNS30AddIfNeg`, `_SSFBNToS30` and `_SSFBNFromS30` run once per limb
  row, multiply, window, digit, squaring or divstep batch for callers that have already checked
  their parameters.

<a id="configuration"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Configuration

Options live in [`_opt/ssfbn_opt.h`](../../_opt/ssfbn_opt.h). The two width limits are derived
from the enabled algorithms; override them (multiples of 32) only for an out-of-tree modulus, for
example `SSF_BN_CONFIG_MAX_BITS` `(1024u)` and `SSF_BN_MAX_MOD_LIMBS` `(32u)`. Compile-time checks
catch an override too small for an enabled algorithm. With such an override,
[`ModInvExt`](#ssfbnmodinvext) still takes an even modulus only up to half of `SSF_BN_MAX_LIMBS`;
an application that inverts modulo untrusted numbers should reject wider even ones itself.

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
| [`void SSFBNSetZero(aOut, numLimbs)`](#ssfbnsetzero) | `aOut = 0` |
| [`void SSFBNSetUint32(aOut, val, numLimbs)`](#ssfbnsetuint32) | `aOut = val` |
| [`void SSFBNSetOne(aOut, numLimbs)`](#ssfbnsetone) | `aOut = 1` |
| [`void SSFBNCopy(dstOut, src)`](#ssfbncopy) | `dstOut = src` |
| [`bool SSFBNFromBytes(aOut, data, dataLen, numLimbs)`](#ssfbnfrombytes) | From big-endian bytes |
| [`bool SSFBNFromBytesLE(aOut, data, dataLen, numLimbs)`](#ssfbnfrombytes) | From little-endian bytes |
| [`bool SSFBNToBytes(a, bytesOut, bytesSize)`](#ssfbntobytes) | To big-endian bytes |
| [`bool SSFBNToBytesLE(a, bytesOut, bytesSize)`](#ssfbntobytes) | To little-endian bytes |

**[Comparison and predicates](#predicates)**

| Function | Description |
|----------|-------------|
| [`bool SSFBNIsZero(a)`](#ssfbniszero) | `a == 0`? |
| [`bool SSFBNIsOne(a)`](#ssfbniszero) | `a == 1`? |
| [`SSFBNIsEven(a)`](#ssfbniseven) | Macro: `a` even? |
| [`SSFBNIsOdd(a)`](#ssfbniseven) | Macro: `a` odd? |
| [`int8_t SSFBNCmp(a, b)`](#ssfbncmp) | Compare: `-1`, `0`, `1` |
| [`int8_t SSFBNCmpUint32(a, val)`](#ssfbncmpuint32) | Compare with a 32-bit value |

**[Bit-level operations](#bit-ops)**

| Function | Description |
|----------|-------------|
| [`uint32_t SSFBNBitLen(a)`](#bitlen) | Bit length |
| [`uint32_t SSFBNTrailingZeros(a)`](#trailingzeros) | Index of the lowest set bit |
| [`uint32_t SSFBNTrailingZerosCT(a)`](#trailingzeros) | The same, constant-time |
| [`SSFBNGetBit(a, pos)`](#getbit) | Macro: bit `pos` |
| [`SSFBNSetBit(a, pos)`](#setbit) | Macro: set bit `pos` |
| [`SSFBNClearBit(a, pos)`](#setbit) | Macro: clear bit `pos` |
| [`void SSFBNShiftLeft1(aInOut)`](#shift) | `aInOut <<= 1` |
| [`void SSFBNShiftRight1(aInOut)`](#shift) | `aInOut >>= 1` |
| [`void SSFBNShiftLeft(aInOut, nBits)`](#shift-multi) | `aInOut <<= nBits` |
| [`void SSFBNShiftRight(aInOut, nBits)`](#shift-multi) | `aInOut >>= nBits` |
| [`void SSFBNShiftRightCT(aInOut, nBits)`](#ssfbnshiftrightct) | `aInOut >>= nBits`, constant-time |

**[Unsigned arithmetic](#arith)**

| Function | Description |
|----------|-------------|
| [`SSFBNLimb_t SSFBNAdd(rOut, a, b)`](#ssfbnadd) | `rOut = a + b`; returns the carry |
| [`SSFBNLimb_t SSFBNSub(rOut, a, b)`](#ssfbnadd) | `rOut = a − b`; returns the borrow |
| [`SSFBNLimb_t SSFBNAddUint32(rOut, a, b)`](#ssfbnaddsubuint32) | `rOut = a + b`, 32-bit `b` |
| [`SSFBNLimb_t SSFBNSubUint32(rOut, a, b)`](#ssfbnaddsubuint32) | `rOut = a − b`, 32-bit `b` |
| [`void SSFBNMul(rOut, a, b)`](#ssfbnmul) | `rOut = a × b` (widening) |
| [`void SSFBNMulUint32(rOut, a, b)`](#ssfbnmuluint32) | `rOut = a × b`, 32-bit `b` |
| [`void SSFBNSquare(rOut, a)`](#ssfbnsquare) | `rOut = a²` (widening) |

**[Modular arithmetic](#modarith)**

| Function | Description |
|----------|-------------|
| [`void SSFBNMod(rOut, a, m)`](#ssfbnmod) | `rOut = a mod m` |
| [`void SSFBNDivMod(qOut, remOut, a, b)`](#ssfbndivmod) | `qOut = a / b`, `remOut = a mod b` |
| [`void SSFBNModAdd(rOut, a, b, m)`](#modaddsub) | `rOut = (a + b) mod m` |
| [`void SSFBNModSub(rOut, a, b, m)`](#modaddsub) | `rOut = (a − b) mod m` |
| [`void SSFBNModMul(rOut, a, b, m)`](#ssfbnmodmul) | `rOut = a × b mod m` |
| [`void SSFBNModMulCT(rOut, a, b, m)`](#ssfbnmodmulct) | `rOut = a × b mod m`, constant-time |
| [`void SSFBNModMulCTOdd(rOut, a, b, m)`](#ssfbnmodmulct) | The same, odd `m` only |
| [`void SSFBNModSquare(rOut, a, m)`](#ssfbnmodsquare) | `rOut = a² mod m` |
| [`void SSFBNModMulNIST(rOut, a, b, m)`](#modmulnist) | `rOut = a × b mod m`, fast for P-256 / P-384 |
| [`void SSFBNModMulNISTPrime(rOut, a, b, m)`](#modmulnist) | The same, NIST primes only |
| [`bool SSFBNModInv(rOut, a, m)`](#modinv) | `rOut = a⁻¹ mod m`, prime `m` |
| [`bool SSFBNModInvExt(rOut, a, m)`](#ssfbnmodinvext) | `rOut = a⁻¹ mod m`, any `m` |
| [`bool SSFBNModInvOdd(rOut, a, m)`](#ssfbnmodinvodd) | `rOut = a⁻¹ mod m`, odd `m`, `a < m` |
| [`bool SSFBNModInvCT(rOut, a, m)`](#modinvct) | `rOut = a⁻¹ mod m`, odd `m` |
| [`bool SSFBNModInvSmall(rOut, a, m)`](#modinvsmall) | `rOut = a⁻¹ mod m` at curve width |
| [`void SSFBNModMulSmall(rOut, a, b, m)`](#ssfbnmodmulsmall) | `rOut = a × b mod m` at curve width |
| [`void SSFBNGcd(rOut, a, b)`](#ssfbngcd) | `rOut = gcd(a, b)` |

**[Montgomery multiplication](#mont)**

| Function | Description |
|----------|-------------|
| [`void SSFBNMontInit(ctx, m)`](#montinit) | Context for odd `m` |
| [`void SSFBNMontMul(rOut, a, b, ctx)`](#montmul) | `rOut = a × b × R⁻¹ mod m` |
| [`void SSFBNMontSquare(rOut, a, ctx)`](#montsquare) | `rOut = a² × R⁻¹ mod m` |
| [`void SSFBNMontConvertIn(aROut, a, ctx)`](#montconv) | To Montgomery form |
| [`void SSFBNMontConvertOut(aOut, aR, ctx)`](#montconv) | From Montgomery form |

**[Modular exponentiation](#modexp)**

| Function | Description |
|----------|-------------|
| [`void SSFBNModExp(rOut, a, e, m)`](#modexp) | `rOut = aᵉ mod m`, constant-time |
| [`void SSFBNModExpMont(rOut, a, e, ctx)`](#ssfbnmodexpmont) | The same with a context |
| [`void SSFBNModExpHalf(rOut, a, e, m)`](#ssfbnmodexphalf) | The same for half-width `m`, half the stack |
| [`void SSFBNModExpPub(rOut, a, e, m)`](#modexppub) | `rOut = aᵉ mod m`, public `e` only |
| [`void SSFBNModExpMontPub(rOut, a, e, ctx)`](#ssfbnmodexpmontpub) | The same with a context |

**[Primality and randomness](#prime-rand)**

| Function | Description |
|----------|-------------|
| [`uint32_t SSFBNModUint32(a, d)`](#ssfbnmoduint32) | `a mod d`, 32-bit `d` |
| [`uint32_t SSFBNModSmallCT(a, d)`](#ssfbnmodsmallct) | `a mod d`, odd 16-bit `d`, constant-time |
| [`void SSFBNRandom(aOut, numLimbs, prngInOut)`](#ssfbnrandom) | Random `numLimbs` limbs |
| [`bool SSFBNRandomBelow(aOut, bound, prngInOut)`](#ssfbnrandombelow) | Uniform random below `bound` |
| [`bool SSFBNIsProbablePrime(n, rounds, prngInOut)`](#ssfbnisprobableprime) | Miller-Rabin test |
| [`bool SSFBNGenPrime(primeOut, bitLen, rounds, prngInOut)`](#ssfbngenprime) | Random `bitLen`-bit prime |
| [`bool SSFBNGenPrimeHalf(primeOut, bitLen, rounds, prngInOut)`](#ssfbngenprime) | The same for half-width primes, half the stack |

**[Utility](#utility)**

| Function | Description |
|----------|-------------|
| [`void SSFBNCondSwap(aInOut, bInOut, swap)`](#condswap) | Swap if `swap != 0` |
| [`void SSFBNCondCopy(dstInOut, src, sel)`](#ssfbncondcopy) | Copy if `sel != 0` |
| [`void SSFBNZeroize(aOut)`](#ssfbnzeroize) | Wipe all limbs |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-bn-limb-bits"></a>`SSF_BN_LIMB_BITS` | Constant | `32` — bits per limb |
| `SSF_BN_LIMB_MAX` | Constant | `0xFFFFFFFF` |
| `SSF_BN_BITS_TO_LIMBS(bits)` | Macro | Limbs for `bits` bits, rounded up; a constant expression |
| <a id="ssf-bn-max-limbs"></a>`SSF_BN_MAX_LIMBS` | Constant | Limbs of [`SSF_BN_CONFIG_MAX_BITS`](#ssf-bn-config-max-bits): the largest `len` |
| `SSF_BN_MAX_MOD_LIMBS` | Constant | Widest modulus in limbs ([Configuration](#configuration)) |
| <a id="ssf-bn-half-mod-limbs"></a>`SSF_BN_HALF_MOD_LIMBS` | Constant | `(SSF_BN_MAX_MOD_LIMBS + 1) / 2` — widest modulus for the `*Half` functions (an RSA prime) |
| `SSF_BN_MAX_BYTES` | Constant | Bytes of `SSF_BN_CONFIG_MAX_BITS` |
| <a id="ssf-bn-small-max-limbs"></a>`SSF_BN_SMALL_MAX_LIMBS` | Constant | `12` (or [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) if smaller) — widest modulus for [`ModInvSmall`](#modinvsmall) / [`ModMulSmall`](#ssfbnmodmulsmall) |
| `SSFBNLimb_t` | Typedef | `uint32_t` — one limb |
| `SSFBNDLimb_t` | Typedef | `uint64_t` — two limbs |
| <a id="ssfbn-t"></a>`SSFBN_t` | Struct | `{ SSFBNLimb_t *limbs; uint16_t len; uint16_t cap; }`: caller-owned limbs, least significant first; `len` limbs in use (`1 ≤ len ≤ cap`) |
| <a id="ssfbnmont-t"></a>`SSFBNMont_t` | Struct | Montgomery context (`mod`, `rr` = `R² mod m`, `mp`, `len`); opaque. Declare with [`SSFBNMONT_DEFINE`](#ssfbnmont-define), set up with [`SSFBNMontInit()`](#montinit). |
| <a id="ssfbn-define"></a>`SSFBN_DEFINE(name, nlimbs)` | Macro | Declares `SSFBN_t name` with uninitialized storage of `nlimbs` limbs (`len` 0). Two declarations, so only where declarations may go. Size it for the widest value, e.g. `SSF_BN_MAX_LIMBS` for RSA. |
| <a id="ssfbnmont-define"></a>`SSFBNMONT_DEFINE(name, nlimbs)` | Macro | The same for an `SSFBNMont_t` |
| <a id="nist-constants"></a>`SSFBNNistP256`, `SSFBNNistP384` | `extern const SSFBN_t` | The P-256 and P-384 primes, for [`SSFBNModMulNIST()`](#modmulnist); defined when `SSF_BN_CONFIG_MAX_BITS` is at least 512 / 768. Read-only (flash): `Copy`, `FromBytes`, `FromBytesLE`, `SetZero`, `SetUint32`, `SetOne` and `Zeroize` trap on one as the output. |
| `SSFBNNistP256Limbs`, `SSFBNNistP384Limbs` | `extern const SSFBNLimb_t[8]` / `[12]` | Their limbs. A modulus pointing here is recognized without a full compare. |

<a id="function-reference"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Function Reference

<a id="init-conversion"></a>
<a id="ssfbnsetzero"></a>

### [↑](#functions) [`void SSFBNSetZero()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNSetZero(SSFBN_t *aOut, uint16_t numLimbs);
```

Sets `aOut = 0` with `len = numLimbs`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Number. Non-`NULL`. |
| `numLimbs` | in | `uint16_t` | New `len`. `1`..`aOut->cap`, `≤ SSF_BN_MAX_LIMBS`. |

**Returns:** nothing.

---

<a id="ssfbnsetuint32"></a>

### [↑](#functions) [`void SSFBNSetUint32()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNSetUint32(SSFBN_t *aOut, uint32_t val, uint16_t numLimbs);
```

Sets `aOut = val` with `len = numLimbs`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Number. Non-`NULL`. |
| `val` | in | `uint32_t` | Value |
| `numLimbs` | in | `uint16_t` | New `len`. `1`..`aOut->cap`, `≤ SSF_BN_MAX_LIMBS`. |

**Returns:** nothing.

---

<a id="ssfbnsetone"></a>

### [↑](#functions) [`void SSFBNSetOne()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNSetOne(SSFBN_t *aOut, uint16_t numLimbs);
```

Sets `aOut = 1` with `len = numLimbs`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Number. Non-`NULL`. |
| `numLimbs` | in | `uint16_t` | New `len`. `1`..`aOut->cap`, `≤ SSF_BN_MAX_LIMBS`. |

**Returns:** nothing.

---

<a id="ssfbncopy"></a>

### [↑](#functions) [`void SSFBNCopy()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNCopy(SSFBN_t *dstOut, const SSFBN_t *src);
```

Copies `src`, including `len`, to `dstOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `dstOut` | out | `SSFBN_t *` | Copy. Non-`NULL`; `cap ≥ src->len`. |
| `src` | in | `const SSFBN_t *` | Source. Non-`NULL`. |

**Returns:** nothing.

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

---

<a id="serialization"></a>
<a id="serialization-le"></a>
<a id="ssfbnfrombytes"></a>

### [↑](#functions) [`bool SSFBNFromBytes() / bool SSFBNFromBytesLE()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
bool SSFBNFromBytes(SSFBN_t *aOut, const uint8_t *data, size_t dataLen, uint16_t numLimbs);
bool SSFBNFromBytesLE(SSFBN_t *aOut, const uint8_t *data, size_t dataLen, uint16_t numLimbs);
```

Loads `aOut` from big-endian (`FromBytes`) or little-endian (`FromBytesLE`, `data[0]` least
significant) bytes, with `len = numLimbs`; short input is zero-extended.

**`SSFBNFromBytes()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Number. Non-`NULL`. |
| `data` | in | `const uint8_t *` | Big-endian bytes. May be `NULL` if `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Byte count |
| `numLimbs` | in | `uint16_t` | New `len`. `1`..`aOut->cap`, `≤ SSF_BN_MAX_LIMBS`. |

**`SSFBNFromBytesLE()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Number. Non-`NULL`. |
| `data` | in | `const uint8_t *` | Little-endian bytes. May be `NULL` if `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Byte count |
| `numLimbs` | in | `uint16_t` | New `len`. `1`..`aOut->cap`, `≤ SSF_BN_MAX_LIMBS`. |

**Returns:** `true`; `false` if `dataLen > numLimbs × 4` (leading zero bytes count), `aOut`
unchanged.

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

<a id="ssfbntobytes"></a>

### [↑](#functions) [`bool SSFBNToBytes() / bool SSFBNToBytesLE()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
bool SSFBNToBytes(const SSFBN_t *a, uint8_t *bytesOut, size_t bytesSize);
bool SSFBNToBytesLE(const SSFBN_t *a, uint8_t *bytesOut, size_t bytesSize);
```

Writes `a` as exactly `bytesSize` big-endian (`ToBytes`, zero-padded at the front) or
little-endian (`ToBytesLE`, zero-padded at the end) bytes. Constant-time when
`bytesSize ≥ a->len × 4`; a narrower buffer scans for the top nonzero byte.

**`SSFBNToBytes()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; `len ≥ 1`. |
| `bytesOut` | out | `uint8_t *` | Big-endian bytes. Non-`NULL`. |
| `bytesSize` | in | `size_t` | Bytes to write |

**`SSFBNToBytesLE()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; `len ≥ 1`. |
| `bytesOut` | out | `uint8_t *` | Little-endian bytes. Non-`NULL`. |
| `bytesSize` | in | `size_t` | Bytes to write |

**Returns:** `true`; `false` if the value does not fit in `bytesSize` bytes.

---

<a id="predicates"></a>
<a id="ssfbniszero"></a>

### [↑](#functions) [`bool SSFBNIsZero() / bool SSFBNIsOne()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
bool SSFBNIsZero(const SSFBN_t *a);
bool SSFBNIsOne(const SSFBN_t *a);
```

Tests `a == 0` or `a == 1`, reading every limb, so the time depends only on `a->len`.

**`SSFBNIsZero()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`. |

**`SSFBNIsOne()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; `len ≥ 1`. |

**Returns:** `true` if `a` has the tested value.

---

<a id="ssfbniseven"></a>

### [↑](#functions) [`SSFBNIsEven() / SSFBNIsOdd()`](#functions)

<!-- doccheck: skip the macros from ssfbn.h, shown for reference -->
```c
#define SSFBNIsEven(a)  /* nonzero iff (a)->limbs[0] & 1 == 0 */
#define SSFBNIsOdd(a)   /* nonzero iff (a)->limbs[0] & 1 != 0 */
```

Macros reading the low bit of `limbs[0]`; unchecked.

**`SSFBNIsEven()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; `len ≥ 1`. |

**`SSFBNIsOdd()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; `len ≥ 1`. |

**Returns:** nonzero if `a` is even (`IsEven`) or odd (`IsOdd`), else `0`.

---

<a id="ssfbncmp"></a>

### [↑](#functions) [`int8_t SSFBNCmp()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
int8_t SSFBNCmp(const SSFBN_t *a, const SSFBN_t *b);
```

Compares `a` with `b`, reading every limb (constant-time).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Left operand. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `const SSFBN_t *` | Right operand. Non-`NULL`; `len == a->len`. |

**Returns:** `-1`, `0` or `1` for `a <`, `==` or `> b`.

---

<a id="ssfbncmpuint32"></a>

### [↑](#functions) [`int8_t SSFBNCmpUint32()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
int8_t SSFBNCmpUint32(const SSFBN_t *a, uint32_t val);
```

Compares `a` with a 32-bit value.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; `len ≥ 1`. |
| `val` | in | `uint32_t` | Value |

**Returns:** `-1`, `0` or `1` for `a <`, `==` or `> val`.

---

<a id="bit-ops"></a>
<a id="bitlen"></a>

### [↑](#functions) [`uint32_t SSFBNBitLen()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
uint32_t SSFBNBitLen(const SSFBN_t *a);
```

Counts the significant bits of `a`. Variable-time.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`. |

**Returns:** the bit length; `0` for `a == 0`.

---

<a id="ct-helpers"></a>
<a id="trailingzeros"></a>

### [↑](#functions) [`uint32_t SSFBNTrailingZeros() / uint32_t SSFBNTrailingZerosCT()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
uint32_t SSFBNTrailingZeros(const SSFBN_t *a);
uint32_t SSFBNTrailingZerosCT(const SSFBN_t *a);
```

Finds the index of the lowest set bit. `TrailingZeros` is variable-time; `TrailingZerosCT` is
constant-time, for secret values (Miller-Rabin uses it).

**`SSFBNTrailingZeros()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; nonzero (traps). |

**`SSFBNTrailingZerosCT()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`; may be `0`. |

**Returns:** the bit index; `TrailingZerosCT` returns `a->len × 32` for `a == 0`.

---

<a id="getbit"></a>

### [↑](#functions) [`SSFBNGetBit()`](#functions)

<!-- doccheck: skip the macro from ssfbn.h, shown for reference -->
```c
#define SSFBNGetBit(a, pos)  /* value of bit pos (0 = LSB), 0 if pos beyond the limb count */
```

Macro reading one bit. Evaluates `a` and `pos` more than once: no side effects in either.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Number. Non-`NULL`. |
| `pos` | in | `uint32_t` | Bit index, `0` = least significant |

**Returns:** `(uint8_t)` `0` or `1`; `0` when `pos ≥ a->len × 32`.

---

<a id="setbit"></a>

### [↑](#functions) [`SSFBNSetBit() / SSFBNClearBit()`](#functions)

<!-- doccheck: skip the macros from ssfbn.h, shown for reference -->
```c
#define SSFBNSetBit(a, pos)    /* set bit pos to 1 */
#define SSFBNClearBit(a, pos)  /* set bit pos to 0 */
```

Statement macros setting or clearing one bit; `len` is unchanged. Arguments are evaluated more
than once.

**`SSFBNSetBit()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |
| `pos` | in | `uint32_t` | Bit index. `< a->len × 32`, unchecked. |

**`SSFBNClearBit()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |
| `pos` | in | `uint32_t` | Bit index. `< a->len × 32`, unchecked. |

**Returns:** nothing.

---

<a id="shift"></a>

### [↑](#functions) [`void SSFBNShiftLeft1() / void SSFBNShiftRight1()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
void SSFBNShiftLeft1(SSFBN_t *aInOut);
void SSFBNShiftRight1(SSFBN_t *aInOut);
```

Shifts `aInOut` by one bit in place; bits shifted out of `len` limbs are lost. Constant-time.

**`SSFBNShiftLeft1()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aInOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |

**`SSFBNShiftRight1()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aInOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |

**Returns:** nothing.

---

<a id="shift-multi"></a>

### [↑](#functions) [`void SSFBNShiftLeft() / void SSFBNShiftRight()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
void SSFBNShiftLeft(SSFBN_t *aInOut, uint32_t nBits);
void SSFBNShiftRight(SSFBN_t *aInOut, uint32_t nBits);
```

Shifts `aInOut` by `nBits` in place; bits shifted out are lost. Variable-time in `nBits`; for a
secret shift use [`SSFBNShiftRightCT()`](#ssfbnshiftrightct).

**`SSFBNShiftLeft()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aInOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |
| `nBits` | in | `uint32_t` | Shift. `≥ aInOut->len × 32` gives zero. |

**`SSFBNShiftRight()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aInOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |
| `nBits` | in | `uint32_t` | Shift. `≥ aInOut->len × 32` gives zero. |

**Returns:** nothing.

---

<a id="ssfbnshiftrightct"></a>

### [↑](#functions) [`void SSFBNShiftRightCT()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNShiftRightCT(SSFBN_t *aInOut, uint32_t nBits);
```

`aInOut >>= nBits` in place, in time independent of `nBits`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aInOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |
| `nBits` | in | `uint32_t` | Shift. `< aInOut->len × 32` (traps). |

**Returns:** nothing.

---

<a id="arith"></a>
<a id="ssfbnadd"></a>
<a id="ssfbnsub"></a>

### [↑](#functions) [`SSFBNLimb_t SSFBNAdd() / SSFBNLimb_t SSFBNSub()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
SSFBNLimb_t SSFBNAdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b);
SSFBNLimb_t SSFBNSub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b);
```

`rOut = a + b` or `rOut = a − b`, with `rOut->len = a->len`; a borrow leaves the result wrapped.
Constant-time. `rOut` may alias `a` or `b`.

**`SSFBNAdd()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Sum. Non-`NULL`; `cap ≥ a->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == a->len`. |

**`SSFBNSub()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Difference. Non-`NULL`; `cap ≥ a->len`. |
| `a` | in | `const SSFBN_t *` | Minuend. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `const SSFBN_t *` | Subtrahend. Non-`NULL`; `len == a->len`. |

**Returns:** the carry (`Add`) or borrow (`Sub`, `1` if `a < b`): `0` or `1`.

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

<a id="ssfbnaddsubuint32"></a>

### [↑](#functions) [`SSFBNLimb_t SSFBNAddUint32() / SSFBNLimb_t SSFBNSubUint32()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
SSFBNLimb_t SSFBNAddUint32(SSFBN_t *rOut, const SSFBN_t *a, uint32_t b);
SSFBNLimb_t SSFBNSubUint32(SSFBN_t *rOut, const SSFBN_t *a, uint32_t b);
```

`rOut = a + b` or `rOut = a − b` for a 32-bit `b`, with `rOut->len = a->len`.

**`SSFBNAddUint32()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Sum. Non-`NULL`; `cap ≥ a->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `uint32_t` | Addend |

**`SSFBNSubUint32()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Difference. Non-`NULL`; `cap ≥ a->len`. |
| `a` | in | `const SSFBN_t *` | Minuend. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `uint32_t` | Subtrahend |

**Returns:** the carry or borrow, `0` or `1`.

---

<a id="ssfbnmul"></a>

### [↑](#functions) [`void SSFBNMul()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNMul(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b);
```

`rOut = a × b`, widening: `rOut->len = a->len + b->len`. The lengths may differ; same, even lengths
from [`SSF_BN_KARATSUBA_THRESHOLD`](#ssf-bn-karatsuba-threshold-opt) use Karatsuba. Time depends
only on the lengths.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; not `a` or `b`; `cap ≥ a->len + b->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len ≥ 1`; `a->len + b->len ≤ SSF_BN_MAX_LIMBS`. |

**Returns:** nothing.

---

<a id="ssfbnmuluint32"></a>

### [↑](#functions) [`void SSFBNMulUint32()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNMulUint32(SSFBN_t *rOut, const SSFBN_t *a, uint32_t b);
```

`rOut = a × b` for a 32-bit `b`, with `rOut->len = a->len + 1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; not `a`; `cap ≥ a->len + 1`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `1 ≤ len < SSF_BN_MAX_LIMBS`. |
| `b` | in | `uint32_t` | Multiplier |

**Returns:** nothing.

---

<a id="ssfbnsquare"></a>

### [↑](#functions) [`void SSFBNSquare()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNSquare(SSFBN_t *rOut, const SSFBN_t *a);
```

`rOut = a²`, faster than `Mul`, with `rOut->len = 2 × a->len`. Constant-time.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Square. Non-`NULL`; not `a`; `cap ≥ 2 × a->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `1 ≤ len ≤ SSF_BN_MAX_LIMBS / 2`. |

**Returns:** nothing.

---

<a id="modarith"></a>
<a id="ssfbnmod"></a>

### [↑](#functions) [`void SSFBNMod()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNMod(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m);
```

`rOut = a mod m`, with `rOut->len = m->len`; `a` may be up to twice as long (a product).
Constant-time: Montgomery reduction for odd `m` of at most
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs, otherwise shift-and-subtract with one
masked step per bit of `a`'s width.
`rOut` may alias `a`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Remainder. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Dividend. Non-`NULL`; `len ≤ 2 × m->len`, `≤ SSF_BN_MAX_LIMBS`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; nonzero. |

**Returns:** nothing.

---

<a id="ssfbndivmod"></a>

### [↑](#functions) [`void SSFBNDivMod()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNDivMod(SSFBN_t *qOut, SSFBN_t *remOut, const SSFBN_t *a, const SSFBN_t *b);
```

`qOut = a / b` and `remOut = a mod b`, both `max(a->len, b->len)` limbs; the lengths may differ.
Constant-time: one masked shift-and-subtract step per bit of `a`'s width, in `b`'s width, so
neither operand's bit length shows.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `qOut` | out | `SSFBN_t *` | Quotient. Non-`NULL`; not `remOut`, `a` or `b`; `cap ≥ max(a->len, b->len)`. |
| `remOut` | out | `SSFBN_t *` | Remainder. Non-`NULL`; not `a` or `b`; `cap ≥ max(a->len, b->len)`. |
| `a` | in | `const SSFBN_t *` | Dividend. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `const SSFBN_t *` | Divisor. Non-`NULL`; `len ≥ 1`; nonzero. |

**Returns:** nothing.

---

<a id="modaddsub"></a>

### [↑](#functions) [`void SSFBNModAdd() / void SSFBNModSub()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
void SSFBNModAdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModSub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```

`rOut = (a + b) mod m` or `rOut = (a − b) mod m`. Constant-time. **`a` and `b` must be `< m`; this
is not checked and larger operands give wrong results** (reduce with [`SSFBNMod()`](#ssfbnmod)
first). `rOut` may alias `a` or `b`.

**`SSFBNModAdd()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Sum. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`; `< m`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`; `< m`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; `len ≥ 1`. |

**`SSFBNModSub()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Difference. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Minuend. Non-`NULL`; `len == m->len`; `< m`. |
| `b` | in | `const SSFBN_t *` | Subtrahend. Non-`NULL`; `len == m->len`; `< m`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; `len ≥ 1`. |

**Returns:** nothing.

---

<a id="ssfbnmodmul"></a>

### [↑](#functions) [`void SSFBNModMul()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModMul(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```

`rOut = a × b mod m` (`Mul`, then `Mod`) for any modulus and any operand values, with `Mod`'s
timing (constant-time). For speed on secrets with odd `m` prefer
[`ModMulCTOdd`](#ssfbnmodmulct) or the [Montgomery functions](#mont). `rOut` may alias `a` or `b`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; nonzero; `2 × len ≤ SSF_BN_MAX_LIMBS`. |

**Returns:** nothing.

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

---

<a id="ssfbnmodmulct"></a>

### [↑](#functions) [`void SSFBNModMulCT() / void SSFBNModMulCTOdd()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
void SSFBNModMulCT(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModMulCTOdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```

`rOut = a × b mod m`, constant-time. **`a < m` or `b < m` is required** (traps). `rOut` may be `a`,
`b` or `m`, but must not otherwise overlap `m`'s limbs. `ModMulCTOdd` links only the faster
Montgomery path; the even-`m` path of `ModMulCT` has a 3 KB frame at the RSA-4096 cap.

**`SSFBNModMulCT()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; nonzero; `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS` if odd, `2 × len ≤ SSF_BN_MAX_LIMBS` if even. |

**`SSFBNModMulCTOdd()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; odd (traps); `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`. |

**Returns:** nothing.

---

<a id="ssfbnmodsquare"></a>

### [↑](#functions) [`void SSFBNModSquare()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModSquare(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m);
```

`rOut = a² mod m` (`Square`, then `Mod`) for any `a`, with `Mod`'s timing. `rOut` may alias `a`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Result. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; nonzero; `2 × len ≤ SSF_BN_MAX_LIMBS`. |

**Returns:** nothing.

---

<a id="modmulnist"></a>

### [↑](#functions) [`void SSFBNModMulNIST() / void SSFBNModMulNISTPrime()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
void SSFBNModMulNIST(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModMulNISTPrime(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```

`rOut = a × b mod m` with fast reduction when `m` is the P-256 or P-384 prime
([`SSFBNNistP256` / `P384`](#nist-constants)): constant-time, with curve-width stack.
`ModMulNIST` falls back to [`SSFBNModMul()`](#ssfbnmodmul) for any other `m`; `ModMulNISTPrime`
has no fallback, so it does not link `ModMul` (about 1 KB on Cortex-M4). ssfec and ssfecdsa use
`ModMulNISTPrime`. `rOut` may alias `a` or `b`.

**`SSFBNModMulNIST()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; any, NIST primes fast. |

**`SSFBNModMulNISTPrime()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. The P-256 or P-384 prime (traps otherwise). |

**Returns:** nothing.

---

<a id="modinv"></a>
<a id="ssfbnmodinv"></a>

### [↑](#functions) [`bool SSFBNModInv()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
bool SSFBNModInv(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m);
```

`rOut = a⁻¹ mod m` by Fermat (`a^(m−2)`, constant-time), checked by `a · rOut ≡ 1`. Only for prime
`m`: a composite `m` can fail even when an inverse exists. `rOut` may alias `a` or `m`; it is
written only on success.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Inverse. Non-`NULL`; may be `a` or `m`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus, prime. Non-`NULL`; `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`. |

**Returns:** `true` on success; `false` for `a == 0`, even `m`, or a failed check.

---

<a id="ssfbnmodinvext"></a>

### [↑](#functions) [`bool SSFBNModInvExt()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
bool SSFBNModInvExt(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m);
```

`rOut = a⁻¹ mod m` for any coprime `a` and `m`. Odd `m` runs [`ModInvCT`](#modinvct); even `m` uses
extended Euclid, **variable-time** (5.2 KB stack at the RSA-4096 cap). `rOut` may alias `a` or `m`;
with even `m` it is written only on success.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Inverse. Non-`NULL`; may be `a` or `m`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`; even `m` also `2 × len ≤ SSF_BN_MAX_LIMBS`. |

**Returns:** `true` on success; `false` if `gcd(a, m) ≠ 1` or `m = 1`, or if an odd `m`'s fault check
fails.

---

<a id="ssfbnmodinvodd"></a>

### [↑](#functions) [`bool SSFBNModInvOdd()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
bool SSFBNModInvOdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m);
```

[`ModInvCT`](#modinvct) with odd `m` and `a < m` enforced. `rOut` may alias `a` or `m`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Inverse. Non-`NULL`; `cap ≥ m->len`. May be `a`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`; `< m` (traps). |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; odd (traps); `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`. |

**Returns:** as [`ModInvCT`](#modinvct).

---

<a id="modinvct"></a>

### [↑](#functions) [`bool SSFBNModInvCT()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
bool SSFBNModInvCT(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m);
```

`rOut = a⁻¹ mod m`, constant-time, for any odd `m` (Bernstein–Yang safegcd), with a built-in
`a · rOut ≡ 1` fault check. Time depends only on `m->len`; working values are wiped. Needs
two's-complement arithmetic shifts (checked at compile time). Frame 3.8 KB at the RSA-4096 cap.
`rOut` may alias `a` or `m`.

| Width | Instructions (ARMv7-A Thumb-2 `-Os`) |
|---|---:|
| 256-bit | 49 K |
| 384-bit | 85 K |
| 2048-bit | 1.25 M |
| 4096-bit | 4.51 M |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Inverse, written only on success. Non-`NULL`; `cap ≥ m->len`. May be `a`. |
| `a` | in | `const SSFBN_t *` | Operand, need not be reduced. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`. |

**Returns:** `true` on success; `false` if there is no inverse, for even `m` or `m = 1`, or if
the fault check fails.

---

<a id="modinvsmall"></a>

### [↑](#functions) [`bool SSFBNModInvSmall()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
bool SSFBNModInvSmall(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m);
```

[`ModInvCT`](#modinvct) for moduli of at most
[`SSF_BN_SMALL_MAX_LIMBS`](#ssf-bn-small-max-limbs) limbs (P-384), with stack sized for that
width (568 B against 3.8 KB in an RSA-4096 build). Constant-time; working values wiped. ssfec and
ssfecdsa use it. `rOut` may alias `a` or `m`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Inverse, written only on success. Non-`NULL`; `cap ≥ m->len`. May be `a`. |
| `a` | in | `const SSFBN_t *` | Operand, need not be reduced. Non-`NULL`; `len == m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; `1 ≤ len ≤ SSF_BN_SMALL_MAX_LIMBS`. |

**Returns:** as [`ModInvCT`](#modinvct).

---

<a id="ssfbnmodmulsmall"></a>

### [↑](#functions) [`void SSFBNModMulSmall()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModMulSmall(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```

[`ModMulCTOdd`](#ssfbnmodmulct) for moduli of at most
[`SSF_BN_SMALL_MAX_LIMBS`](#ssf-bn-small-max-limbs) limbs, on curve-width stack. Constant-time;
working values wiped. `rOut` may alias `a` or `b`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Operand, need not be reduced. Non-`NULL`; `len == m->len`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == m->len`; `< m`, unchecked. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; odd (traps); `1 ≤ len ≤ SSF_BN_SMALL_MAX_LIMBS`. |

**Returns:** nothing.

---

<a id="ssfbngcd"></a>

### [↑](#functions) [`void SSFBNGcd()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNGcd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b);
```

`rOut = gcd(a, b)` (binary GCD). Constant-time but for whether `a` or `b` is zero: a fixed
`64 × a->len` masked steps; its working copies are wiped. `rOut` may alias either operand.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | GCD. Non-`NULL`; `cap ≥ a->len`. |
| `a` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len ≥ 1`. |
| `b` | in | `const SSFBN_t *` | Operand. Non-`NULL`; `len == a->len`. |

**Returns:** nothing.

---

<a id="mont"></a>
<a id="montinit"></a>

### [↑](#functions) [`void SSFBNMontInit()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNMontInit(SSFBNMont_t *ctx, const SSFBN_t *m);
```

Sets up a Montgomery context for `m`. Montgomery form holds `aR mod m` (`R = 2^(32 × len)`),
making repeated multiplies under one modulus cheap; operands in that form have `ctx->len` limbs
(checked). Constant-time in `m`'s value, but not its bit length (public for RSA and the curves),
which sets the path: about three Montgomery squarings when `m`'s top bit is set, about six
otherwise. `m == 1` gives `rr == 0`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFBNMont_t *` | Context from [`SSFBNMONT_DEFINE`](#ssfbnmont-define). Non-`NULL`; `mod.cap`, `rr.cap ≥ m->len`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; odd (traps); `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`. May be `&ctx->mod` or `&ctx->rr`. |

**Returns:** nothing.

---

<a id="montmul"></a>

### [↑](#functions) [`void SSFBNMontMul()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNMontMul(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBNMont_t *ctx);
```

`rOut = a × b × R⁻¹ mod m`, all in Montgomery form. Constant-time; scratch wiped. `rOut` may alias
`a` or `b`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Product. Non-`NULL`; `cap ≥ ctx->len`. |
| `a` | in | `const SSFBN_t *` | Operand, `< m`. Non-`NULL`; `len == ctx->len`. |
| `b` | in | `const SSFBN_t *` | Operand, `< m`. Non-`NULL`; `len == ctx->len`. |
| `ctx` | in | `const SSFBNMont_t *` | Context after [`MontInit`](#montinit). Non-`NULL`. |

**Returns:** nothing.

---

<a id="montsquare"></a>

### [↑](#functions) [`void SSFBNMontSquare()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNMontSquare(SSFBN_t *rOut, const SSFBN_t *a, const SSFBNMont_t *ctx);
```

`rOut = a² × R⁻¹ mod m`, faster than `MontMul(rOut, a, a, ctx)`. Constant-time; scratch wiped.
`rOut` may alias `a`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Result. Non-`NULL`; `cap ≥ ctx->len`. |
| `a` | in | `const SSFBN_t *` | Operand, `< m`. Non-`NULL`; `len == ctx->len`. |
| `ctx` | in | `const SSFBNMont_t *` | Context after [`MontInit`](#montinit). Non-`NULL`. |

**Returns:** nothing.

---

<a id="montconv"></a>

### [↑](#functions) [`void SSFBNMontConvertIn() / void SSFBNMontConvertOut()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
void SSFBNMontConvertIn(SSFBN_t *aROut, const SSFBN_t *a, const SSFBNMont_t *ctx);
void SSFBNMontConvertOut(SSFBN_t *aOut, const SSFBN_t *aR, const SSFBNMont_t *ctx);
```

`ConvertIn` sets `aROut = a × R mod m`; `ConvertOut` sets `aOut = aR × R⁻¹ mod m`. Constant-time.
The output may alias the input.

**`SSFBNMontConvertIn()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aROut` | out | `SSFBN_t *` | Montgomery form, `ctx->len` limbs. Non-`NULL`; `cap ≥ ctx->len`. |
| `a` | in | `const SSFBN_t *` | Value. Non-`NULL`; `len ≤ ctx->len`, zero-extended. |
| `ctx` | in | `const SSFBNMont_t *` | Context after [`MontInit`](#montinit). Non-`NULL`. |

**`SSFBNMontConvertOut()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Value, `ctx->len` limbs. Non-`NULL`; `cap ≥ ctx->len`. |
| `aR` | in | `const SSFBN_t *` | Montgomery form. Non-`NULL`; `len == ctx->len`. |
| `ctx` | in | `const SSFBNMont_t *` | Context after [`MontInit`](#montinit). Non-`NULL`. |

**Returns:** nothing.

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
<a id="ssfbnmodexp"></a>

### [↑](#functions) [`void SSFBNModExp()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModExp(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m);
```

`rOut = aᵉ mod m`, constant-time: a fixed window of [`SSF_BN_MODEXP_WIN_K`](#ssf-bn-modexp-win-k)
bits whose window count, table scan and timing depend only on the lengths. Builds and wipes its
own Montgomery context; table and working values are wiped.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Result. Non-`NULL`; `cap ≥ m->len`. |
| `a` | in | `const SSFBN_t *` | Base. Non-`NULL`; `len ≤ m->len`. |
| `e` | in | `const SSFBN_t *` | Exponent, secret allowed. Non-`NULL`; any length. `0` gives `1 mod m`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; odd (traps); `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`. |

**Returns:** nothing.

---

<a id="ssfbnmodexpmont"></a>

### [↑](#functions) [`void SSFBNModExpMont()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModExpMont(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBNMont_t *ctx);
```

[`ModExp`](#modexp) with the caller's context, for many exponentiations under one modulus.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Result. Non-`NULL`; `cap ≥ ctx->len`. |
| `a` | in | `const SSFBN_t *` | Base. Non-`NULL`; `len ≤ ctx->len`. |
| `e` | in | `const SSFBN_t *` | Exponent, secret allowed. Non-`NULL`; any length. |
| `ctx` | in | `const SSFBNMont_t *` | Context after [`MontInit`](#montinit). Non-`NULL`. |

**Returns:** nothing.

---

<a id="ssfbnmodexphalf"></a>

### [↑](#functions) [`void SSFBNModExpHalf()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModExpHalf(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m);
```

[`ModExp`](#modexp) for a half-width modulus on about half the stack (6.0 KB against 11.6 KB at
the RSA-4096 cap); RSA CRT uses it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Result. Non-`NULL`; not `e` or `m` (traps), nor overlapping their limbs; `cap ≥ m->len`. May be `a`. |
| `a` | in | `const SSFBN_t *` | Base. Non-`NULL`; `len ≤ m->len`. |
| `e` | in | `const SSFBN_t *` | Exponent, secret allowed. Non-`NULL`; may be longer than `m`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; odd (traps); `1 ≤ len ≤` [`SSF_BN_HALF_MOD_LIMBS`](#ssf-bn-half-mod-limbs). |

**Returns:** nothing.

---

<a id="modexppub"></a>

### [↑](#functions) [`void SSFBNModExpPub()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModExpPub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m);
```

`rOut = aᵉ mod m`, **variable-time: public `e` only** (RSA verify). Faster than `ModExp`, especially
for `e = 2^k + 1` such as 65537.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Result. Non-`NULL`; not `e` (traps); `cap ≥ m->len`. May be `a`. |
| `a` | in | `const SSFBN_t *` | Base. Non-`NULL`; `len ≤ m->len`. |
| `e` | in | `const SSFBN_t *` | Public exponent. Non-`NULL`. `0` gives `1 mod m`. |
| `m` | in | `const SSFBN_t *` | Modulus. Non-`NULL`; odd (traps); `1 ≤ len ≤ SSF_BN_MAX_MOD_LIMBS`. |

**Returns:** nothing.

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

<a id="ssfbnmodexpmontpub"></a>

### [↑](#functions) [`void SSFBNModExpMontPub()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNModExpMontPub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBNMont_t *ctx);
```

[`ModExpPub`](#modexppub) with the caller's context. **Variable-time: public `e` only.**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFBN_t *` | Result. Non-`NULL`; not `e` or `&ctx->mod` (traps); `cap ≥ ctx->len`. May be `a`; if `&ctx->rr`, re-init the context before reuse. |
| `a` | in | `const SSFBN_t *` | Base. Non-`NULL`; `len ≤ ctx->len`. |
| `e` | in | `const SSFBN_t *` | Public exponent. Non-`NULL`. `0` gives `1 mod m`. |
| `ctx` | in | `const SSFBNMont_t *` | Context after [`MontInit`](#montinit). Non-`NULL`. |

**Returns:** nothing.

---

<a id="prime-rand"></a>
<a id="ssfbnmoduint32"></a>

### [↑](#functions) [`uint32_t SSFBNModUint32()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
uint32_t SSFBNModUint32(const SSFBN_t *a, uint32_t d);
```

Computes `a mod d` by 64-bit division: variable-time and, on 32-bit targets, a library divide.
For secrets use [`SSFBNModSmallCT()`](#ssfbnmodsmallct).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Dividend. Non-`NULL`. |
| `d` | in | `uint32_t` | Divisor. Nonzero (traps). |

**Returns:** `a mod d`.

---

<a id="ssfbnmodsmallct"></a>

### [↑](#functions) [`uint32_t SSFBNModSmallCT()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
uint32_t SSFBNModSmallCT(const SSFBN_t *a, uint32_t d);
```

Computes `a mod d` in constant time, for secret values (trial division uses it).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `a` | in | `const SSFBN_t *` | Dividend. Non-`NULL`. |
| `d` | in | `uint32_t` | Divisor. Odd, `3`..`65535` (traps). |

**Returns:** `a mod d`.

---

<a id="ssfbnrandom"></a>

### [↑](#functions) [`void SSFBNRandom()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNRandom(SSFBN_t *aOut, uint16_t numLimbs, SSFPRNGContext_t *prngInOut);
```

Fills `numLimbs` limbs of `aOut` from `prngInOut` and sets `aOut->len = numLimbs`. The PRNG
output is copied into the limb storage as bytes, so the same seed gives different numbers on
little- and big-endian hosts (and so different keys from seeded key generation).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Number. Non-`NULL`. |
| `numLimbs` | in | `uint16_t` | New `len`. `1`..`aOut->cap`. |
| `prngInOut` | in-out | `SSFPRNGContext_t *` | Initialized [`ssfprng`](ssfprng.md) context. Non-`NULL`. |

**Returns:** nothing.

---

<a id="ssfbnrandombelow"></a>

### [↑](#functions) [`bool SSFBNRandomBelow()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
bool SSFBNRandomBelow(SSFBN_t *aOut, const SSFBN_t *bound, SSFPRNGContext_t *prngInOut);
```

Sets `aOut` to a uniform value in `[0, bound)` by rejection sampling, with `aOut->len = bound->len`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | out | `SSFBN_t *` | Number. Non-`NULL`; `cap ≥ bound->len`. |
| `bound` | in | `const SSFBN_t *` | Exclusive bound. Non-`NULL`; `len ≥ 1`; nonzero. |
| `prngInOut` | in-out | `SSFPRNGContext_t *` | Initialized [`ssfprng`](ssfprng.md) context. Non-`NULL`. |

**Returns:** `true`; `false` after 100 rejected draws (practically never).

---

<a id="ssfbnisprobableprime"></a>

### [↑](#functions) [`bool SSFBNIsProbablePrime()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
bool SSFBNIsProbablePrime(const SSFBN_t *n, uint16_t rounds, SSFPRNGContext_t *prngInOut);
```

Miller-Rabin test with `rounds` random witnesses; `n ≤ 3` and even `n` are answered directly.
Witnesses come from `[2, 2^(bitLen(n)-1) + 1]`, not FIPS 186-5 B.3.1's `[2, n-2]`: `a` and `n-a`
give the same verdict, so none is lost.
Values derived from `n` are wiped.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `n` | in | `const SSFBN_t *` | Candidate. Non-`NULL`; `len ≤ SSF_BN_MAX_MOD_LIMBS`. |
| `rounds` | in | `uint16_t` | Witnesses. `≥ 1` (traps). `≥ 5` for a random candidate; 40 to 64 when `n` may be chosen by an attacker. |
| `prngInOut` | in-out | `SSFPRNGContext_t *` | Initialized [`ssfprng`](ssfprng.md) context. Non-`NULL`. |

**Returns:** `true` if `n` is probably prime; `false` if it is composite, or (chance at most
2⁻¹⁰⁰) if no witness in range was drawn in 100 tries.

---

<a id="ssfbngenprime"></a>

### [↑](#functions) [`bool SSFBNGenPrime() / bool SSFBNGenPrimeHalf()`](#functions)

<!-- doccheck: skip the prototypes from ssfbn.h, shown for reference -->
```c
bool SSFBNGenPrime(SSFBN_t *primeOut, uint16_t bitLen, uint16_t rounds,
                   SSFPRNGContext_t *prngInOut);
bool SSFBNGenPrimeHalf(SSFBN_t *primeOut, uint16_t bitLen, uint16_t rounds,
                       SSFPRNGContext_t *prngInOut);
```

Writes a random prime of exactly `bitLen` bits with the top two bits set (so a product of two has
`2 × bitLen` bits): trial division by the odd primes to 1613, a base-2 test, then `rounds`
Miller-Rabin rounds. Frame about 11.3 KB at the RSA-4096 cap; `GenPrimeHalf` takes about 5.7 KB
for half-width primes and gives the same prime from the same generator state (RSA key generation
uses it).

**`SSFBNGenPrime()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `primeOut` | out | `SSFBN_t *` | Prime, `⌈bitLen / 32⌉` limbs. Non-`NULL`; `cap` at least that. |
| `bitLen` | in | `uint16_t` | Bits. `≥ 16`, `≤ SSF_BN_MAX_MOD_LIMBS × 32`, `≤ SSF_BN_CONFIG_MAX_BITS / 2` (traps). |
| `rounds` | in | `uint16_t` | Miller-Rabin rounds. `≥ 1` (traps); 5 meets FIPS 186-5 Table B.1 for RSA primes. |
| `prngInOut` | in-out | `SSFPRNGContext_t *` | Initialized [`ssfprng`](ssfprng.md) context. Non-`NULL`. |

**`SSFBNGenPrimeHalf()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `primeOut` | out | `SSFBN_t *` | Prime, `⌈bitLen / 32⌉` limbs. Non-`NULL`; `cap` at least that. |
| `bitLen` | in | `uint16_t` | Bits. `≥ 16`, `≤ SSF_BN_HALF_MOD_LIMBS × 32`, `≤ SSF_BN_CONFIG_MAX_BITS / 2` (traps). |
| `rounds` | in | `uint16_t` | Miller-Rabin rounds. `≥ 1` (traps); 5 meets FIPS 186-5 Table B.1 for RSA primes. |
| `prngInOut` | in-out | `SSFPRNGContext_t *` | Initialized [`ssfprng`](ssfprng.md) context. Non-`NULL`. |

**Returns:** `true`; `false` after 50,000 candidates, with `primeOut` zeroed.

---

<a id="utility"></a>
<a id="condswap"></a>
<a id="ssfbncondswap"></a>

### [↑](#functions) [`void SSFBNCondSwap()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNCondSwap(SSFBN_t *aInOut, SSFBN_t *bInOut, SSFBNLimb_t swap);
```

Swaps `aInOut` and `bInOut` when `swap` is nonzero, in constant time
([checked compiled](../../_crypto/README.md#constant-time)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aInOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |
| `bInOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`; `len == aInOut->len`. |
| `swap` | in | `SSFBNLimb_t` | Nonzero to swap |

**Returns:** nothing.

---

<a id="ssfbncondcopy"></a>

### [↑](#functions) [`void SSFBNCondCopy()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNCondCopy(SSFBN_t *dstInOut, const SSFBN_t *src, SSFBNLimb_t sel);
```

Copies `src` to `dstInOut` when `sel` is nonzero, in constant time
([checked compiled](../../_crypto/README.md#constant-time)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `dstInOut` | in-out | `SSFBN_t *` | Destination. Non-`NULL`. |
| `src` | in | `const SSFBN_t *` | Source. Non-`NULL`; `len == dstInOut->len`. |
| `sel` | in | `SSFBNLimb_t` | Nonzero to copy |

**Returns:** nothing.

---

<a id="ssfbnzeroize"></a>

### [↑](#functions) [`void SSFBNZeroize()`](#functions)

<!-- doccheck: skip the prototype from ssfbn.h, shown for reference -->
```c
void SSFBNZeroize(SSFBN_t *aOut);
```

Zeroes all `cap` limbs and sets `len = 0`, in a way the compiler cannot remove; `aOut` stays usable.
Call before a secret goes out of scope.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aOut` | in-out | `SSFBN_t *` | Number. Non-`NULL`. |

**Returns:** nothing.
