# ssfbn — Multi-Precision Big Number Arithmetic

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Fixed-capacity multi-precision integer arithmetic over a 32-bit limb (4096-bit default).
Provides the primitives that [`ssfrsa`](../../_crypto/ssfrsa.h), [`ssfec`](../../_crypto/ssfec.h),
[`ssfecdsa`](../../_crypto/ssfecdsa.h), and related public-key modules are built on: unsigned add / subtract
/ multiply / square (with Karatsuba dispatch above 32 limbs), modular reduction and arithmetic,
modular inverse, extended Euclidean GCD, full division (`SSFBNDivMod`), a constant-time
fixed-window `ModExp`, the Montgomery multiplication / conversion / square primitives that make
large-modulus exponentiation affordable on a microcontroller, and primality / random-prime
generation for RSA key creation.

Numbers are stored as a struct ([`SSFBN_t`](#ssfbn-t)) carrying a *pointer* to caller-supplied
limb storage plus `len` (active limb count) and `cap` (storage capacity in limbs). The
[`SSFBN_DEFINE`](#ssfbn-define) macro is the normal way to declare a local: it pairs an
uninitialized limb array with the struct in one expansion, sized exactly for the working
width. There is no dynamic allocation.

This module is intended as a back-end — most callers will use it indirectly through the
higher-level modules. Direct use is appropriate when implementing a protocol not already
covered by SSF (e.g., a custom Diffie-Hellman group) or when porting algorithms out of
other big-integer libraries.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfbn.h -->

<a id="dependencies"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfprng.h`](../../_crypto/ssfprng.h) — for [`SSFBNRandom`](#ssfbnrandom), [`SSFBNRandomBelow`](#ssfbnrandombelow), [`SSFBNIsProbablePrime`](#ssfbnisprobableprime), [`SSFBNGenPrime`](#ssfbngenprime)

<a id="notes"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Notes

- **`SSFBN_t` carries a pointer, not an embedded limb array.** Each `SSFBN_t` holds
  `{ SSFBNLimb_t *limbs; uint16_t len; uint16_t cap; }` — `limbs` points at a caller-owned
  limb buffer, `len` is the working limb count for the current operation, and `cap` is the
  size of the buffer. Use the [`SSFBN_DEFINE`](#ssfbn-define) macro (or
  [`SSFBNMONT_DEFINE`](#ssfbnmont-define) for a Montgomery context) to declare a local
  paired with its storage in one step. The storage is not initialized: every limb below
  `len` must be written (for example by `SSFBNSetZero`, `SSFBNSetUint32`, `SSFBNFromBytes` or
  `SSFBNCopy`) before it is read. Unit-test builds fill it with `SSF_BN_UT_UNINIT_FILL` so code
  that relies on zeroed limbs fails its tests. Static constants (the NIST primes,
  curve parameters) declare a separate `SSFBNLimb_t[]` array and point at it from the
  struct initialiser.
- **`len`-matching is mandatory for two-operand arithmetic.** Every same-length
  two-operand function (`Add`, `Sub`, `Cmp`, `ModAdd`, `ModSub`, `ModMul`, `ModSquare`,
  `ModInv*`, `CondSwap`, `CondCopy`, `Gcd`) requires `a->len == b->len` — and, for modular
  operations, equal to `m->len` as well. The caller is responsible for zero-padding shorter
  inputs up to the working limb count before calling. Passing mismatched `len` values
  produces silently-wrong results, not a `SSF_REQUIRE` failure. The `*Uint32` variants
  (`AddUint32`, `SubUint32`, `MulUint32`, `CmpUint32`, `ModUint32`) take a single 32-bit
  scalar and have no corresponding constraint.
- **The Montgomery family checks lengths.** `SSFBNMontMul`, `SSFBNMontSquare` and
  `SSFBNMontConvertOut` take Montgomery-form operands, which are always `ctx->len` limbs, and
  `SSF_REQUIRE` exactly that. `SSFBNMontConvertIn` accepts an ordinary-form `a` with
  `a->len <= ctx->len` and zero-extends it into `aR`, so a shorter value (including the base
  passed to `SSFBNModExp` / `SSFBNModExpMont`) is used at its logical length and never picks up
  stale limbs above `a->len`.
- **`ModAdd` / `ModSub` require pre-reduced operands.** Both expect `a, b < m` on input —
  their post-correction is a single conditional subtract (Add) or add (Sub) of `m`, so
  operands further out of range produce silently-wrong results. If operands may exceed
  the modulus, reduce them first with [`SSFBNMod()`](#ssfbnmod). `ModMul` and `ModSquare`
  are not constrained this way; they reduce the full unreduced product internally via
  `SSFBNMod`.
- **Not all functions are constant time.** Callers who handle secret data (private keys,
  nonces, ephemeral scalars) must restrict themselves to the constant-time primitives:

  | Status | Functions |
  |---|---|
  | **Constant-time** (safe on secrets) | [`SSFBNCmp`](#ssfbncmp), [`SSFBNModExp`/`SSFBNModExpMont`/`SSFBNModExpHalf`](#modexp), [`SSFBNMontMul`](#montmul), [`SSFBNMontSquare`](#montsquare), [`SSFBNMontConvertIn`/`Out`](#montconv), [`SSFBNCondSwap`](#condswap), [`SSFBNCondCopy`](#condswap), [`SSFBNAdd`](#ssfbnadd), [`SSFBNSub`](#ssfbnsub), [`SSFBNModAdd`](#modaddsub), [`SSFBNModSub`](#modaddsub), [`SSFBNModMulCT`/`SSFBNModMulCTOdd`](#ssfbnmodmulct), [`SSFBNModMulNISTPrime`](#modmulnist), [`SSFBNMul`](#ssfbnmul), [`SSFBNSquare`](#ssfbnsquare), [`SSFBNIsEven`/`SSFBNIsOdd`](#predicates), [`SSFBNIsZero`/`IsOne`](#predicates) (the returned bool is itself one bit; branching on it reveals that bit), [`SSFBNModInvCT`](#modinvct) / [`SSFBNModInvSmall`](#modinvsmall) / [`SSFBNModInvOdd`](#modinv) (any odd `m`; whether an inverse exists is the returned bool) |
  | **Constant-time when `m` is odd and at most [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs** (variable-time otherwise; parity and length are public) | [`SSFBNMod`](#ssfbnmod), [`SSFBNModMul`](#ssfbnmodmul), [`SSFBNModSquare`](#ssfbnmodsquare) |
  | **Variable-time** (do not use on secrets) | [`SSFBNDivMod`](#ssfbndivmod), [`SSFBNGcd`](#ssfbngcd), [`SSFBNModInvExt`](#modinv) (constant-time for odd `m`; extended Euclid for even `m`), [`SSFBNModMulNIST`](#modmulnist) (constant-time only for the P-256 / P-384 primes), [`SSFBNModExpPub`/`SSFBNModExpMontPub`](#modexppub), [`SSFBNBitLen`](#bitlen), [`SSFBNTrailingZeros`](#trailingzeros), [`SSFBNShiftLeft1`/`Right1`](#shift), [`SSFBNShiftLeft`/`Right`](#shift-multi), [`SSFBNIsProbablePrime`](#ssfbnisprobableprime), [`SSFBNGenPrime`](#ssfbngenprime) |
  | **Constant-time only when `m` is prime** | [`SSFBNModInv`](#modinv) — uses Fermat's little theorem (`a^(m-2) mod m`), which is constant-time but yields the correct answer only for prime `m`. After computing it, the function verifies `a · r ≡ 1 (mod m)` with the constant-time [`SSFBNModMulCT`](#ssfbnmodmulct) and returns `false` if it does not hold, so non-prime moduli are rejected (even when an inverse exists). |
- **Secret scalars go through `SSFBNModInvCT` / `SSFBNModInvSmall` / `SSFBNModInvOdd` (any odd
  `m`), `SSFBNModInv` (prime `m`) or the ModExp path, never `SSFBNModInvExt` with an even `m`
  or `SSFBNModExpPub`.** ECDSA signing, for instance, computes
  `k⁻¹ mod n` where `n` is the curve order (prime); ssfecdsa uses `SSFBNModInvSmall` there.
  Reserve `SSFBNModInvExt` with an even modulus for cases where none of the inputs are secret.
  Reserve `SSFBNModExpPub` / `SSFBNModExpMontPub` for public-exponent operations such as
  RSA verify (`e = 65537`).
- **`SSFBNMul` and `SSFBNSquare` expand; the caller must size the destination.** For
  `SSFBNMul`, `r->len` is set to `a->len + b->len`, which must satisfy
  `r->len ≤ r->cap` and `r->len ≤ SSF_BN_MAX_LIMBS`. `SSFBNSquare` sets `r->len = 2 *
  a->len`. Both require `r` to not alias either operand. All other two-operand functions
  permit `r == a` or `r == b`. `SSFBNMul` dispatches to a one-level Karatsuba implementation
  for same-size, even-length operands at or above
  [`SSF_BN_KARATSUBA_THRESHOLD`](#functions) (32 limbs) and falls back to schoolbook
  otherwise; the inner schoolbook loop deliberately performs no zero-limb skipping so
  timing is independent of operand bit pattern on secret-data paths.
- **`SSFBNDivMod` is the full division.** `SSFBNMod` is the right primitive when only the
  remainder is wanted; `SSFBNDivMod` produces both quotient and remainder via shift-and-
  subtract long division and is variable-time. `SSFBNMod` is constant-time for an odd
  modulus of at most `SSF_BN_MAX_MOD_LIMBS` limbs and variable-time otherwise.
- **`SSFBNModExp` uses a constant-time fixed-window (k=4) algorithm**, not a Montgomery
  ladder. It precomputes a 16-entry table of Montgomery powers, then for each 4-bit window
  of the exponent: squares the running result four times, decodes the window, scans the
  full 16-entry table with constant-time masked copies to fetch the matching power, and
  multiplies. The table-scan address pattern and per-window timing are independent of the
  secret exponent value. Window count is fixed at `max(e->len, ctx->len) * 32 / 4` so
  total iterations depend only on public lengths. Cost is ~1.25 multiplications per bit
  (4 squares + 1 multiply per 4 bits) versus 2 per bit for a bit-by-bit ladder, after
  amortising the 14-MontMul precompute.
- **Montgomery context reuse is an important optimisation.** Initializing a `SSFBNMont_t`
  with [`SSFBNMontInit()`](#montinit) costs about three Montgomery squarings for a modulus
  whose top bit is set, about six otherwise (it computes `R² mod m`). For
  repeated operations against the same modulus — RSA sign/verify loops, DH key rotation,
  Miller-Rabin witness rounds — initialise once and reuse the context across
  [`SSFBNModExpMont()`](#modexp) / [`SSFBNMontMul()`](#montmul) /
  [`SSFBNMontSquare()`](#montsquare) calls.
- **Modulus parity — Montgomery requires odd `m`.** `SSFBNMontInit` will not produce a
  correct context for even `m` (the `-m⁻¹ mod 2³²` precomputation assumes odd `m`). Every
  cryptographic modulus used with this module (RSA modulus, ECC curve prime, DH prime) is
  odd, so this is not a practical limitation — but it is a silent correctness hazard if
  you reach for this module outside those contexts.
- **Byte serialization is available in both endiannesses.** [`SSFBNFromBytes()` /
  `SSFBNToBytes()`](#serialization) read/write big-endian buffers, matching the wire format
  of ASN.1 `INTEGER`, X.509, PKCS#1, and SEC1. [`SSFBNFromBytesLE()` /
  `SSFBNToBytesLE()`](#serialization-le) are the little-endian counterparts used by
  RFC 8032 / X25519 / Ed25519 scalar encoding.
- **NIST-specific fast reduction** is available via [`SSFBNModMulNIST()`](#modmulnist) for
  the P-256 and P-384 primes (exposed as [`SSF_BN_NIST_P256`](#nist-constants) and
  [`SSF_BN_NIST_P384`](#nist-constants)). Replaces the general Barrett-style reduction with
  a few add/sub steps using the sparse structure of those primes. Constant-time for those two
  primes (fixed-count, mask-committed correction); falls back to the variable-time general
  `SSFBNModMul` if the modulus is neither. [`SSFBNModMulNISTPrime()`](#modmulnist) is the
  same reduction without the fallback (a NIST prime is required), which ssfec and ssfecdsa
  use so they do not link `SSFBNModMul`.
- **Primality testing and random-prime generation are first-class.**
  [`SSFBNIsProbablePrime()`](#ssfbnisprobableprime) is a Miller-Rabin test (fast paths
  for `n ≤ 3` and even `n`); [`SSFBNGenPrime()`](#ssfbngenprime) draws random
  candidates with the top two bits forced (so `p · q` reaches the full `2 · bitLen`
  width) and the low bit forced (odd), screens against the 254 odd primes up to 1613 (with
  32-bit divides only on 32-bit targets, see [`SSFBNModUint32()`](#ssfbnmoduint32)), then
  confirms with Miller-Rabin. Both are
  variable-time and require an [`ssfprng`](ssfprng.md) context. Used by
  [`ssfrsa`](ssfrsa.md) key generation.
- **`SSFBNZeroize` clears limb storage but preserves the descriptor.** It writes through a
  `volatile` pointer so the compiler cannot elide the clear via dead-store elimination,
  zeros all `cap` limbs (not just `len`) plus the `len` field, but leaves `limbs` and
  `cap` intact — the `SSFBN_t` remains usable for subsequent operations. Use before any
  bignum that held secret material goes out of scope (private-key scalar, DH exponent, RSA
  decryption intermediate).
- DBC exception (timing-critical): `_SSFBNModShift` and `_SSFBNModMulCTShift` run per block or
  per arithmetic step and carry no parameter asserts; their callers validate every argument.
  `_SSFBNMulCore` is the body of [`SSFBNMul()`](#ssfbnmul) without its checks; `SSFBNMul()`
  and the P-256 / P-384 fast multiply call it after checking (measured in wip/dbc_hot_audit.txt).
  `_SSFBNMulAddRow` (one row of `r[j] = low(a × b[j] + x[j] + carry)`) is the innermost loop
  of `SSFBNMontMul`, `SSFBNMontSquare` and the schoolbook multiply and carries no parameter
  asserts; every caller passes limb arrays and lengths it has already checked. It is also the
  only place ssfbn uses inline assembly (one ARM `UMAAL` per limb, see
  [`SSF_BN_CONFIG_ASM`](#ssf-bn-config-asm)).
  `_SSFBNSquareDoubleAddDiag` (the double-and-add-diagonal pass of a square) and
  `_SSFBNMontFinish` (the final conditional subtract of every Montgomery multiply, square and
  conversion out) run once per multiply or square on the caller's checked arrays and carry no
  parameter asserts.
  `_SSFBNModExpSelect` (the constant-time table select) runs once per exponent window on
  `_SSFBNModExpMontCore`'s own table storage and carries no parameter asserts.
  `_SSFBNS30Divsteps`, `_SSFBNS30UpdateFG` and `_SSFBNS30UpdateDE` run once per 30-divstep
  batch of [`SSFBNModInvCT()`](#modinvct), on its own local arrays, and carry no parameter
  asserts.

<a id="configuration"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Configuration

Options live in [`_opt/ssfbn_opt.h`](../../_opt/ssfbn_opt.h). `SSF_BN_CONFIG_MAX_BITS` caps the
limb storage callers can request; pick the smallest width that accommodates the largest modulus
you will operate on. To override either auto-derived value, define it to a multiple of 32 (the
limb width) in `_opt/ssfbn_opt.h`; for example, an out-of-tree consumer with a 1024-bit modulus
and no algorithm flags enabled sets `SSF_BN_CONFIG_MAX_BITS` to `(1024u)` and
`SSF_BN_MAX_MOD_LIMBS` to `(32u)`. Per-algorithm static asserts in `ssfbn.h` plus a runtime
`SSF_REQUIRE` in `SSFBNModExpMont` catch a too-small override.

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="ssf-bn-config-max-bits"></a>`SSF_BN_CONFIG_MAX_BITS` | auto | Maximum big-number width in bits. **Auto-derived in `ssfbn.h`** as `2 × largest enabled operand` from [`SSF_EC_CONFIG_ENABLE_P256/P384`](ssfec.md#configuration) and [`SSF_RSA_CONFIG_ENABLE_2048/3072/4096`](ssfrsa.md#configuration). The doubling is mandatory: multiplication produces a `2N`-limb intermediate, and `SSFBNMul` / `SSFBNModMul` / `SSFBNModMulNIST` / `SSFBNModInvExt` all gate on `2N <= MAX_LIMBS`. Resulting values: `512` for P-256-only, `768` for P-256+P-384, `4096` for RSA-2048, `6144` for RSA-3072, `8192` for RSA-4096 — the maximum across all enabled algorithms wins; `256` when none is enabled. Override in [`_opt/ssfbn_opt.h`](../../_opt/ssfbn_opt.h) only when an out-of-tree consumer needs a wider cap; the in-tree consumers self-size correctly. |
| <a id="ssf-bn-max-mod-limbs"></a>`SSF_BN_MAX_MOD_LIMBS` | `(SSF_BN_MAX_LIMBS + 1) / 2` | Upper bound on `SSFBNMont_t::len` — the cap needed to hold a Montgomery residue (mod `m`). The `2N` derivation of `SSF_BN_CONFIG_MAX_BITS` makes `MAX_LIMBS / 2` exactly the largest possible modulus for any enabled algorithm; per-algo static asserts in `ssfbn.h` enforce this. [`SSFBNMontInit`](#montinit) rejects a wider modulus (`SSF_REQUIRE`), so every Montgomery buffer is sized at this width: [`SSFBNModExpMont`](#modexp)'s 16-entry window table and residue locals, the `SSFBNMontMul` / `SSFBNMontSquare` scratch, the `SSFBNModExp` / `SSFBNModExpPub` contexts, `SSFBNMontConvertOut` and `SSFBNIsProbablePrime`. Sizing them at `SSF_BN_MAX_LIMBS` would double their stack without ever using the extra capacity. Override in [`_opt/ssfbn_opt.h`](../../_opt/ssfbn_opt.h) only when pinning `SSF_BN_CONFIG_MAX_BITS` to a non-`2N` value (no algorithm flags enabled, or an out-of-tree modulus wider than `MAX_LIMBS / 2`). |
| <a id="ssf-bn-karatsuba-threshold-opt"></a>`SSF_BN_KARATSUBA_THRESHOLD` | `32` | `SSFBNMul` limb count at or above which same-length, even-length operands take one-level Karatsuba; schoolbook is used below. Both code paths always link; the threshold only steers the runtime dispatch. The default is the RSA-1024 boundary; the `SSF_CRYPT_PROFILE_MAX_PERF` profile lowers it to `16` so RSA-2048 multiplies enter Karatsuba sooner. Must be `>= 4` (compile-time `#error` otherwise). |
| <a id="ssf-bn-config-asm"></a>`SSF_BN_CONFIG_ASM` | `1` | `1`: the multiply row kernel (the inner loop of [`SSFBNMontMul`](#montmul), [`SSFBNMontSquare`](#montsquare) and the schoolbook [`SSFBNMul`](#ssfbnmul)) computes each limb's `a × b + x + carry` with one inline ARM `UMAAL` where the target has it: GCC, Clang or armclang (AC6) building for ARMv7E-M (Cortex-M4 / M7), ARMv8-M Mainline with the DSP extension (M33 / M55), or AArch32 ARMv6+ A / R profile in ARM or Thumb-2 state. Every other target (Cortex-M0 / M0+ / M23 / M3, Thumb-1, AArch64, IAR, Arm Compiler 5, non-ARM hosts) uses portable C: a 64-bit product per limb, or, on cores with no widening multiply (ARMv6-M: Cortex-M0 / M0+; ARMv8-M Baseline: M23), the same sum built from the 16-bit halves of the operands in 32-bit arithmetic, which is not affected by this option. Results are identical either way, and `UMAAL` has fixed timing, so constant time is kept. Measured (ARMv7-A Thumb-2 `-Os` instructions): RSA-2048 sign -22.6%, verify -25.1%; RSA-4096 sign -26.4%, verify -26.9%; P-256 under 0.2% (its field arithmetic does not use the row kernel). Code: Cortex-M4 client image -32 B; RAM unchanged. `0` forces the portable C everywhere: for MISRA builds (inline assembly is a Rule 1.2 language extension; Dir 4.3 is met by the encapsulating macro), for a compiler that mishandles the assembly, or to cross-check results. |
| <a id="ssf-bn-modexp-win-k"></a>`SSF_BN_MODEXP_WIN_K` | `4` | `SSFBNModExp` fixed-window size in bits, `1` to `8` (compile-time `#error` otherwise). The constant-time Montgomery exponentiation precomputes a `2^k`-entry table of Montgomery powers, then squares and multiplies through the exponent in `k`-bit windows; the top window may be partial. Each step of `k` halves or doubles the stack-resident table. Measured for RSA at the 4096 cap (Cortex-M4 `-Os` stack; host `-O2` time, RSA-2048 / 4096 sign): `k = 2`: keygen peak -6.2 KB, sign peak -1.1 KB, sign +16 to +19%; `k = 3` (`SSF_CRYPT_PROFILE_MIN_MEMORY`): keygen peak -4.2 KB, sign peak -1.1 KB, sign +5%; `k = 4`: the default; `k = 5` (`SSF_CRYPT_PROFILE_MAX_PERF`): keygen peak +8.3 KB, sign peak +4.2 KB, sign 0 to -3%. |

The `SSFBN_t` struct itself is small (a pointer plus two `uint16_t` fields); the actual
limb storage lives in whatever array the caller supplies. Dropping `SSF_BN_CONFIG_MAX_BITS`
from `8192` to `768` cuts the per-array storage that `SSFBN_DEFINE(name, SSF_BN_MAX_LIMBS)`
allocates from 1024 bytes to 96 bytes, which directly reduces every caller's stack frame.
The `ssfrsa` and `ssfbn` modules sanity-check against this macro at compile time
(`SSF_BN_MAX_LIMBS <= 32767` so `a->len + b->len` cannot wrap `uint16_t` in `SSFBNMul` /
`SSFBNSquare`).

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

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-bn-limb-bits"></a>`SSF_BN_LIMB_BITS` | Constant | `32` — width of one limb in bits. |
| `SSF_BN_LIMB_MAX` | Constant | `0xFFFFFFFF` — largest single-limb value. |
| `SSF_BN_BITS_TO_LIMBS(bits)` | Macro | Number of limbs needed to represent `bits` bits (rounded up). |
| <a id="ssf-bn-max-limbs"></a>`SSF_BN_MAX_LIMBS` | Constant | `SSF_BN_BITS_TO_LIMBS(SSF_BN_CONFIG_MAX_BITS)` — the maximum limb count any `SSFBN_t` may hold. |
| <a id="ssf-bn-max-mod-limbs"></a>`SSF_BN_MAX_MOD_LIMBS` | Constant | Upper bound on `SSFBNMont_t::len` — the cap needed to hold a Montgomery residue mod `m`. See [Configuration](#configuration). |
| <a id="ssf-bn-half-mod-limbs"></a>`SSF_BN_HALF_MOD_LIMBS` | Constant | `(SSF_BN_MAX_MOD_LIMBS + 1) / 2` — the widest modulus [`SSFBNModExpHalf`](#modexp) accepts: an RSA CRT prime. |
| `SSF_BN_MAX_BYTES` | Constant | `(SSF_BN_CONFIG_MAX_BITS + 7) / 8` — the maximum byte width for [serialization](#serialization). |
| `SSF_BN_KARATSUBA_THRESHOLD` | Constant | `32` — limb count at or above which `SSFBNMul` dispatches to Karatsuba (same-size, even-length operands only); schoolbook is used below. Must be `>= 4` (a smaller value is a compile-time `#error`: the Karatsuba step-7 add overruns the result for `n < 4`). |
| `SSFBNLimb_t` | Typedef | `uint32_t` — the single-limb integer type. |
| `SSFBNDLimb_t` | Typedef | `uint64_t` — the double-wide type used internally for carry propagation. |
| <a id="ssfbn-t"></a>`SSFBN_t` | Struct | `{ SSFBNLimb_t *limbs; uint16_t len; uint16_t cap; }`. `limbs` points at caller-supplied limb storage in little-endian order (`limbs[0]` is least significant); `len` is the working limb count for the current operation (`1 ≤ len ≤ cap`); `cap` is the size of the storage in limbs. |
| <a id="ssfbnmont-t"></a>`SSFBNMont_t` | Struct | Precomputed Montgomery reduction context for a given modulus: holds the modulus `mod` (an `SSFBN_t`), `rr` (`R² mod m`, an `SSFBN_t`), `mp` (`-m⁻¹ mod 2³²`), and `len`. Treat members as opaque; declare via [`SSFBNMONT_DEFINE`](#ssfbnmont-define) and initialise via [`SSFBNMontInit()`](#montinit). |
| <a id="ssfbn-define"></a>`SSFBN_DEFINE(name, nlimbs)` | Macro | Declare an `SSFBN_t` named `name` backed by a fresh, uninitialized `SSFBNLimb_t[nlimbs]` array (`len` starts at 0). Expands to two declarations (storage + struct), so it must appear in a scope that admits multiple declarations (function body or block — not an initialiser expression). Pick `nlimbs` to fit the widest operand the code path will see (`SSF_EC_MAX_LIMBS` (12) for P-384-capable ECC, `SSF_BN_BITS_TO_LIMBS(256)` (8) for P-256-only, `SSF_BN_MAX_LIMBS` for generic / RSA code). |
| <a id="ssfbnmont-define"></a>`SSFBNMONT_DEFINE(name, nlimbs)` | Macro | Declare an `SSFBNMont_t` named `name` with fresh, uninitialized limb storage for both `mod` and `rr` (each of capacity `nlimbs`). Same scope restrictions as `SSFBN_DEFINE`. |
| <a id="nist-constants"></a>`SSF_BN_NIST_P256`, `SSF_BN_NIST_P384` | `extern const SSFBN_t` | The NIST P-256 and P-384 curve primes (8 / 12 limbs respectively), ready to pass as a modulus to [`SSFBNModMulNIST()`](#modmulnist). Defined when `SSF_BN_CONFIG_MAX_BITS` is at least 512 / 768 — the cap must hold the 2N-limb intermediate product from [`SSFBNMul()`](#ssfbnmul). |
| `SSF_BN_NIST_P256_LIMBS`, `SSF_BN_NIST_P384_LIMBS` | `extern const SSFBNLimb_t[8]` / `[12]` | The limb storage behind those two constants, in flash. [`SSFBNModMulNIST()`](#modmulnist) recognises a modulus whose `limbs` points here without comparing it limb by limb; ssfec's curve parameters point here for that reason. Any other modulus, including a copy of a NIST prime, is still compared in full. Read only. |

<a id="functions"></a>

### Functions

**[Initialization and conversion](#init-conversion)**

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-init) | [`void SSFBNSetZero(a, numLimbs)`](#ssfbnsetzero) | Set `a` to `0` with working limb count `numLimbs` |
| [e.g.](#ex-init) | [`void SSFBNSetUint32(a, val, numLimbs)`](#ssfbnsetuint32) | Set `a` to a small integer value |
| [e.g.](#ex-init) | [`void SSFBNSetOne(a, numLimbs)`](#ssfbnsetone) | Set `a` to `1` (shortcut for `SetUint32(a, 1, …)`) |
| [e.g.](#ex-init) | [`void SSFBNCopy(dst, src)`](#ssfbncopy) | Copy `src` into `dst` (including `len`) |
| [e.g.](#ex-serialization) | [`bool SSFBNFromBytes(a, data, dataLen, numLimbs)`](#serialization) | Import from big-endian byte array |
| [e.g.](#ex-serialization) | [`bool SSFBNToBytes(a, out, outSize)`](#serialization) | Export to big-endian byte array |
| | [`bool SSFBNFromBytesLE(a, data, dataLen, numLimbs)`](#serialization-le) | Import from little-endian byte array |
| | [`bool SSFBNToBytesLE(a, out, outSize)`](#serialization-le) | Export to little-endian byte array |

**[Comparison and predicates](#predicates)**

| | Function | Description |
|---|----------|-------------|
| | [`bool SSFBNIsZero(a)`](#predicates) | Returns `true` iff `a == 0` |
| | [`bool SSFBNIsOne(a)`](#predicates) | Returns `true` iff `a == 1` |
| | [`SSFBNIsEven(a)`](#predicates) | Macro: nonzero iff the low bit of `a` is zero |
| | [`SSFBNIsOdd(a)`](#predicates) | Macro: nonzero iff the low bit of `a` is one |
| | [`int8_t SSFBNCmp(a, b)`](#ssfbncmp) | Constant-time three-way compare |
| | [`int8_t SSFBNCmpUint32(a, val)`](#ssfbncmpuint32) | Three-way compare against a 32-bit scalar |

**[Bit-level operations](#bit-ops)**

| | Function | Description |
|---|----------|-------------|
| | [`uint32_t SSFBNBitLen(a)`](#bitlen) | Position of the most-significant set bit + 1 |
| | [`uint32_t SSFBNTrailingZeros(a)`](#trailingzeros) | Index of the lowest set bit (0-based); `a` must be nonzero |
| | [`SSFBNGetBit(a, pos)`](#getbit) | Macro: value of bit `pos` (0 = LSB); returns 0 past the limb count |
| | [`SSFBNSetBit(a, pos)`](#setbit) | Macro: set bit `pos` to 1 |
| | [`SSFBNClearBit(a, pos)`](#setbit) | Macro: clear bit `pos` to 0 |
| | [`void SSFBNShiftLeft1(a)`](#shift) | In-place left shift by 1 bit |
| | [`void SSFBNShiftRight1(a)`](#shift) | In-place right shift by 1 bit |
| | [`void SSFBNShiftLeft(a, nBits)`](#shift-multi) | In-place left shift by `nBits` |
| | [`void SSFBNShiftRight(a, nBits)`](#shift-multi) | In-place right shift by `nBits` |

**[Unsigned arithmetic](#arith)**

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-arith) | [`SSFBNLimb_t SSFBNAdd(r, a, b)`](#ssfbnadd) | `r = a + b`; returns carry-out |
| [e.g.](#ex-arith) | [`SSFBNLimb_t SSFBNSub(r, a, b)`](#ssfbnsub) | `r = a − b`; returns borrow-out (1 iff `a < b`) |
| | [`SSFBNLimb_t SSFBNAddUint32(r, a, b)`](#ssfbnaddsubuint32) | `r = a + b` for a single 32-bit `b`; returns carry-out |
| | [`SSFBNLimb_t SSFBNSubUint32(r, a, b)`](#ssfbnaddsubuint32) | `r = a − b` for a single 32-bit `b`; returns borrow-out |
| [e.g.](#ex-arith) | [`void SSFBNMul(r, a, b)`](#ssfbnmul) | `r = a × b`; `r->len` set to `a->len + b->len`; `r` must not alias `a` or `b` |
| | [`void SSFBNMulUint32(r, a, b)`](#ssfbnmuluint32) | `r = a × b` for a single 32-bit `b`; `r->len` = `a->len + 1` |
| | [`void SSFBNSquare(r, a)`](#ssfbnsquare) | `r = a²`; `r->len = 2 × a->len`; faster than `SSFBNMul(r, a, a)` |

**[Modular arithmetic](#modarith)**

| | Function | Description |
|---|----------|-------------|
| | [`void SSFBNMod(r, a, m)`](#ssfbnmod) | `r = a mod m`; `a->len` may be up to `2 × m->len` |
| | [`void SSFBNDivMod(q, rem, a, b)`](#ssfbndivmod) | `q = a / b`, `rem = a mod b` via shift-and-subtract long division |
| | [`void SSFBNModAdd(r, a, b, m)`](#modaddsub) | `r = (a + b) mod m`; requires `a, b < m` |
| | [`void SSFBNModSub(r, a, b, m)`](#modaddsub) | `r = (a − b) mod m`; requires `a, b < m` |
| [e.g.](#ex-modmul) | [`void SSFBNModMul(r, a, b, m)`](#ssfbnmodmul) | `r = (a × b) mod m`; general-purpose |
| | [`void SSFBNModMulCT(r, a, b, m)`](#ssfbnmodmulct) | `r = (a × b) mod m`, constant-time; for secret `a` or `b`; requires `a < m` or `b < m` |
| | [`void SSFBNModMulCTOdd(r, a, b, m)`](#ssfbnmodmulct) | The same for odd `m` only (no even-modulus path to link) |
| | [`void SSFBNModSquare(r, a, m)`](#ssfbnmodsquare) | `r = (a²) mod m`; `Square` then `Mod` (variable-time) |
| | [`void SSFBNModMulNIST(r, a, b, m)`](#modmulnist) | `r = (a × b) mod m` using NIST fast reduction for P-256 / P-384 |
| | [`void SSFBNModMulNISTPrime(r, a, b, m)`](#modmulnist) | The same for `m` the P-256 or P-384 prime only (no generic fallback); constant-time |
| | [`bool SSFBNModInv(r, a, m)`](#modinv) | `r = a⁻¹ mod m` via Fermat's little theorem (prime `m`) |
| | [`bool SSFBNModInvSmall(r, a, m)`](#modinvsmall) | `r = a⁻¹ mod m`, safegcd at curve width (odd `m` of at most `SSF_BN_SMALL_MAX_LIMBS` limbs), with an `a · r ≡ 1` check; constant-time |
| | [`void SSFBNModMulSmall(r, a, b, m)`](#modinvsmall) | `r = (a × b) mod m` at curve width (odd `m`, `b < m`); constant-time |
| | [`bool SSFBNModInvExt(r, a, m)`](#modinv) | `r = a⁻¹ mod m` via safegcd (odd `m`, constant-time) or extended Euclid (even `m`, variable-time) |
| | [`bool SSFBNModInvOdd(r, a, m)`](#modinv) | `r = a⁻¹ mod m` via safegcd (odd `m`, `a < m`); constant-time |
| | [`bool SSFBNModInvCT(r, a, m)`](#modinvct) | `r = a⁻¹ mod m` via Bernstein–Yang safegcd (odd `m > 1`, prime or not); constant-time |
| | [`void SSFBNGcd(r, a, b)`](#ssfbngcd) | `r = gcd(a, b)` via binary GCD |

**[Montgomery multiplication](#mont)**

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-mont) | [`void SSFBNMontInit(ctx, m)`](#montinit) | Precompute Montgomery context for odd modulus `m` |
| [e.g.](#ex-mont) | [`void SSFBNMontMul(r, a, b, ctx)`](#montmul) | `r = a × b × R⁻¹ mod m` (operands in Montgomery form) |
| [e.g.](#ex-mont) | [`void SSFBNMontSquare(r, a, ctx)`](#montsquare) | `r = a² × R⁻¹ mod m`; semantically `MontMul(r, a, a, ctx)` |
| [e.g.](#ex-mont) | [`void SSFBNMontConvertIn(aR, a, ctx)`](#montconv) | Convert normal → Montgomery form |
| [e.g.](#ex-mont) | [`void SSFBNMontConvertOut(a, aR, ctx)`](#montconv) | Convert Montgomery → normal form |

**[Modular exponentiation](#modexp)**

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-modexp) | [`void SSFBNModExp(r, a, e, m)`](#modexp) | `r = aᵉ mod m`; constant-time fixed-window (k=4) |
| [e.g.](#ex-modexp) | [`void SSFBNModExpMont(r, a, e, ctx)`](#modexp) | Same, using a precomputed `SSFBNMont_t` |
| | [`void SSFBNModExpHalf(r, a, e, m)`](#modexp) | Same as `SSFBNModExp` for `m` of at most `SSF_BN_HALF_MOD_LIMBS` limbs, on half the stack |
| | [`void SSFBNModExpPub(r, a, e, m)`](#modexppub) | Variable-time `r = aᵉ mod m`; **public exponents only** |
| | [`void SSFBNModExpMontPub(r, a, e, ctx)`](#modexppub) | Variable-time, with precomputed `SSFBNMont_t` |

**[Primality and randomness](#prime-rand)**

| | Function | Description |
|---|----------|-------------|
| | [`uint32_t SSFBNModUint32(a, d)`](#ssfbnmoduint32) | `a mod d` for a 32-bit divisor; trial-division helper |
| | [`void SSFBNRandom(a, numLimbs, prng)`](#ssfbnrandom) | Fill `numLimbs` of `a` with PRNG bytes |
| | [`bool SSFBNRandomBelow(a, bound, prng)`](#ssfbnrandombelow) | Uniform random in `[0, bound)` via rejection sampling |
| | [`bool SSFBNIsProbablePrime(n, rounds, prng)`](#ssfbnisprobableprime) | Miller-Rabin primality test with `rounds` random witnesses |
| | [`bool SSFBNGenPrime(p, bitLen, rounds, prng)`](#ssfbngenprime) | Generate a random `bitLen`-bit prime |
| | [`bool SSFBNGenPrimeHalf(p, bitLen, rounds, prng)`](#ssfbngenprime) | Same, for at most `SSF_BN_HALF_MOD_LIMBS × 32` bits, on about half the stack |

**[Utility](#utility)**

| | Function | Description |
|---|----------|-------------|
| | [`void SSFBNCondSwap(a, b, swap)`](#condswap) | Constant-time swap if `swap != 0` |
| | [`void SSFBNCondCopy(dst, src, sel)`](#condswap) | Constant-time copy if `sel != 0` |
| | [`void SSFBNZeroize(a)`](#ssfbnzeroize) | Compiler-opaque zero of the limb storage and `len` |

<a id="function-reference"></a>

## [↑](#ssfbn--multi-precision-big-number-arithmetic) Function Reference

<a id="init-conversion"></a>

### [↑](#functions) Initialization and Conversion

<a id="ssfbnsetzero"></a>
```c
void SSFBNSetZero(SSFBN_t *a, uint16_t numLimbs);
```
Sets `a` to zero with working limb count `numLimbs`. `numLimbs` must satisfy
`1 ≤ numLimbs ≤ a->cap`.

<a id="ssfbnsetuint32"></a>
```c
void SSFBNSetUint32(SSFBN_t *a, uint32_t val, uint16_t numLimbs);
```
Sets `a` to the small integer `val` (placed in `limbs[0]`; remaining limbs zeroed) with
working limb count `numLimbs`. Useful for loading scalars like `1`, `2`, or a small public
exponent.

<a id="ssfbnsetone"></a>
```c
void SSFBNSetOne(SSFBN_t *a, uint16_t numLimbs);
```
Shortcut for `SSFBNSetUint32(a, 1u, numLimbs)`. Used wherever the multiplicative identity
is needed (e.g., the seed for ModExp's running result before window iteration).

<a id="ssfbncopy"></a>
```c
void SSFBNCopy(SSFBN_t *dst, const SSFBN_t *src);
```
Copies `src` to `dst`. `dst->len` is set to `src->len`. Works for any source length;
`src->len ≤ dst->cap` is required.

<a id="serialization"></a>
```c
bool SSFBNFromBytes(SSFBN_t *a, const uint8_t *data, size_t dataLen, uint16_t numLimbs);
bool SSFBNToBytes(const SSFBN_t *a, uint8_t *out, size_t outSize);
```
Big-endian byte-buffer conversion, matching the wire format of PKCS#1, SEC1, ASN.1 INTEGER,
and X.509 subjects. `SSFBNFromBytes` zero-pads `data` (if shorter than `numLimbs × 4` bytes)
and sets `a->len` to `numLimbs`; returns `false` if `data` cannot fit in `numLimbs`.
`SSFBNToBytes` writes exactly `outSize` bytes, zero-padding the leading positions; returns
`false` if `outSize` is too small to represent the value. When `outSize ≥ a->len × 4` (the
fixed-width export used for keys, shared secrets and signatures) every limb is written with
no scan for the most significant non-zero byte, so the run time does not depend on the
value's leading zeros. Only a buffer narrower than `a`'s limbs triggers the variable-time
significance scan that decides whether the value fits.

<a id="serialization-le"></a>
```c
bool SSFBNFromBytesLE(SSFBN_t *a, const uint8_t *data, size_t dataLen, uint16_t numLimbs);
bool SSFBNToBytesLE(const SSFBN_t *a, uint8_t *out, size_t outSize);
```
Little-endian counterparts of the BE pair. `data[0]` is the lowest byte of `limbs[0]`. Used
by RFC 8032 (Ed25519) and RFC 7748 (X25519) scalar / point encodings, and by any
LE-native algorithm being ported in. Same zero-pad / too-large semantics as the BE
versions, and the same rule: a buffer covering all of `a`'s limbs is written without the
value-dependent scan.

<a id="ex-init"></a>

**Example:**

<!-- doccheck: body -->
```c
/* Working in 256-bit (8-limb) space — enough for ECC-P-256 operations. */
SSFBN_DEFINE(a, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(b, SSF_BN_BITS_TO_LIMBS(256));
const uint16_t nLimbs = SSF_BN_BITS_TO_LIMBS(256);

SSFBNSetZero(&a, nLimbs);            /* a = 0 */
SSFBNSetUint32(&b, 65537u, nLimbs);  /* b = 0x00010001 (RSA "F4" exponent) */

SSFBNCopy(&a, &b);                   /* a = b */
```

<a id="ex-serialization"></a>

**Example:**

<!-- doccheck: body -->
```c
/* Import a 256-bit value from a 32-byte BE array (e.g., an ECC private key
   received over the wire). */
uint8_t  wire[32] = { 0u /* ... big-endian octets ... */ };
SSFBN_DEFINE(x, SSF_BN_BITS_TO_LIMBS(256));
bool     ok = SSFBNFromBytes(&x, wire, sizeof(wire), SSF_BN_BITS_TO_LIMBS(256));
/* ok == true on success; x.len == 8 and x.limbs[] holds the little-endian
   limb representation of the BE wire integer. */

/* Export back out to a fixed-width byte array (for signing, KDF input, etc.) */
uint8_t out[32];
SSFBNToBytes(&x, out, sizeof(out));   /* round-trips exactly for a well-sized buffer */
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

`SSFBNIsZero` / `SSFBNIsOne` are the obvious value checks. Each ORs every limb into one
accumulator with no early exit, so the running time depends only on `a->len`, never on the
limb values. The result is still a single `bool`: branching on it for a secret value reveals
that one bit.

`SSFBNIsEven` and `SSFBNIsOdd` are macros that inspect only the low bit of `limbs[0]`, so
they are constant-time (no per-limb scan) and have no call overhead — important for the hot
paths in binary-GCD and Miller-Rabin. The argument must be a non-NULL pointer to an
`SSFBN_t` with `len ≥ 1`; debug-build assertions in the function form are dropped.

`SSFBNCmp` returns `0` if `a == b`, `-1` if `a < b`, and `+1` if `a > b`. It walks every limb
without early exit and is the correct primitive for comparing secret values (e.g., checking
whether `S < n` in ECDSA verification). Both operands must have the same `len`.

<a id="ssfbncmpuint32"></a>
```c
int8_t SSFBNCmpUint32(const SSFBN_t *a, uint32_t val);
```
Three-way compare against a 32-bit scalar (`0`, `-1`, `+1` semantics). Avoids constructing
a throw-away `SSFBN_t` for small-integer comparisons against `0`, `1`, `2`, `3`, etc. — the
fast paths inside `SSFBNIsProbablePrime` use it before entering Miller-Rabin proper.

---

<a id="bit-ops"></a>

### [↑](#functions) Bit-level Operations

<a id="bitlen"></a>
```c
uint32_t SSFBNBitLen(const SSFBN_t *a);
```
Returns `⌊log₂(a)⌋ + 1` — the position of the most significant set bit plus one, i.e., the
number of bits needed to represent `a`. Returns `0` if `a == 0`. Variable-time — public
input only. Used to size a public exponent before encoding as ASN.1 and to drive the
window count in `SSFBNModExp`.

<a id="trailingzeros"></a>
```c
uint32_t SSFBNTrailingZeros(const SSFBN_t *a);
```
Returns the index of the lowest set bit (0-based). `a` must be nonzero (asserted via
`SSF_REQUIRE`). Used by Miller-Rabin to factor `n − 1 = 2ˢ · d` and by binary-GCD-style
algorithms that strip factors of 2. Variable-time — public input only.

<a id="getbit"></a>
<!-- doccheck: skip the macro from ssfbn.h, shown for reference -->
```c
#define SSFBNGetBit(a, pos)  /* value of bit pos (0 = LSB), 0 if pos beyond the limb count */
```
Macro form to eliminate call overhead in `SSFBNModExp` window-decode loops and in
`ssfec`'s scalar-multiplication ladder. Both `a` and `pos` are evaluated more than once —
callers must avoid side-effecting expressions for either argument.

<a id="setbit"></a>
<!-- doccheck: skip the macros from ssfbn.h, shown for reference -->
```c
#define SSFBNSetBit(a, pos)    /* set bit pos to 1 */
#define SSFBNClearBit(a, pos)  /* set bit pos to 0 */
```
Macro pair; each is wrapped in a `do { … } while (0)` so it can be used as a statement.
`pos` must satisfy `pos < a->len * SSF_BN_LIMB_BITS`. Same multi-evaluation caveat as
`SSFBNGetBit`.

<a id="shift"></a>
```c
void SSFBNShiftLeft1(SSFBN_t *a);
void SSFBNShiftRight1(SSFBN_t *a);
```
In-place 1-bit shifts. `ShiftLeft1` discards the top bit if it overflows the active limb
count; `ShiftRight1` discards the LSB. The module's shift-and-subtract reductions use them;
the safegcd inverse shifts its signed 30-bit working values inside each batch instead.

<a id="shift-multi"></a>
```c
void SSFBNShiftLeft (SSFBN_t *a, uint32_t nBits);
void SSFBNShiftRight(SSFBN_t *a, uint32_t nBits);
```
Multi-bit shifts in place: at most one limb-shift pass plus one bit-shift pass, so total
work is `O(a->len)` regardless of `nBits`. Bits shifted past the active limb count are
discarded. If `nBits ≥ a->len * SSF_BN_LIMB_BITS` the result is zero. Used by Miller-Rabin
to compute `d` from `n − 1` and by general-purpose shift-by-`s` operations.

---

<a id="arith"></a>

### [↑](#functions) Unsigned Arithmetic

Unless otherwise stated, all two-operand functions require `a->len == b->len`; `r->len`
takes the same value.

<a id="ssfbnadd"></a>
```c
SSFBNLimb_t SSFBNAdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
Computes `r = a + b` and returns the final carry-out (`0` or `1`). `r` may alias `a` or `b`.
The carry return is useful when doing multi-precision sums that need to grow by a limb —
e.g., when implementing a higher-level Barrett reduction.

<a id="ssfbnsub"></a>
```c
SSFBNLimb_t SSFBNSub(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
Computes `r = a − b` and returns the final borrow (`0` if `a ≥ b`, `1` if `a < b`). `r` may
alias `a` or `b`. Callers wanting a signed result can inspect the borrow and conditionally
negate.

<a id="ssfbnaddsubuint32"></a>
```c
SSFBNLimb_t SSFBNAddUint32(SSFBN_t *r, const SSFBN_t *a, uint32_t b);
SSFBNLimb_t SSFBNSubUint32(SSFBN_t *r, const SSFBN_t *a, uint32_t b);
```
Add / subtract a single 32-bit value to / from a multi-precision `a`. `r->len` is set to
`a->len`; `r` may alias `a`. Carry / borrow propagates through every limb, so the cost is
`O(a->len)`. Convenient for `n − 1` / `n − 2` / `n − 3` constructions used inside
`SSFBNModInv` (Fermat exponent) and `SSFBNIsProbablePrime` (witness range).

<a id="ssfbnmul"></a>
```c
void SSFBNMul(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
Unsigned multi-precision multiply. `r->len` is set to `a->len + b->len`; that sum must be
`≤ SSF_BN_MAX_LIMBS` and `≤ r->cap`. **`r` must not alias `a` or `b`.** Same-size,
even-length operands at or above `SSF_BN_KARATSUBA_THRESHOLD` (32 limbs) take a one-level
Karatsuba path (~0.75 · n² single-limb multiplies); everything else uses schoolbook (n²).
The schoolbook inner loop deliberately performs no zero-limb skipping, and the Karatsuba
borrow and carry propagation runs a fixed number of iterations, so timing depends only on
`a->len` and `b->len`, not on operand values.

For modular multiplication, prefer [`SSFBNModMul`](#ssfbnmodmul) (no expansion) or
[`SSFBNMontMul`](#montmul) (Montgomery-form inputs).

<a id="ssfbnmuluint32"></a>
```c
void SSFBNMulUint32(SSFBN_t *r, const SSFBN_t *a, uint32_t b);
```
Multiply a multi-precision `a` by a single 32-bit `b`. `r->len` is set to `a->len + 1`
(the product can grow by at most one limb). `r` must not alias `a`.

<a id="ssfbnsquare"></a>
```c
void SSFBNSquare(SSFBN_t *r, const SSFBN_t *a);
```
Computes `r = a²`. Faster than `SSFBNMul(r, a, a)` because the off-diagonal partial products
are computed once and doubled rather than computed twice. `r->len` is set to `2 × a->len`;
that must be `≤ SSF_BN_MAX_LIMBS` and `≤ r->cap`. `r` must not alias `a`. **Constant-time:**
the diagonal terms are added in one fixed pass with a running carry, so the step count does
not depend on the operand.

<a id="ex-arith"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFBN_DEFINE(a, 8);
SSFBN_DEFINE(b, 8);
SSFBN_DEFINE(r, 8);
SSFBN_DEFINE(product, 16);  /* needs 2 × operand width */
const uint16_t nLimbs = 8;  /* 256-bit working width */

SSFBNSetUint32(&a, 100u, nLimbs);
SSFBNSetUint32(&b,  50u, nLimbs);

SSFBNLimb_t carry  = SSFBNAdd(&r, &a, &b);   /* r = 150, carry = 0 */
SSFBNLimb_t borrow = SSFBNSub(&r, &a, &b);   /* r = 50,  borrow = 0 */
                                             /* If b > a, borrow = 1 and r holds
                                                the wrapped two's-complement value. */

SSFBNMul(&product, &a, &b);                  /* product = 5000, product.len = 16 */
```

---

<a id="modarith"></a>

### [↑](#functions) Modular Arithmetic

`ModAdd` / `ModSub` require operands already reduced (`a, b < m`); use
[`SSFBNMod`](#ssfbnmod) first if that is not guaranteed. `ModMul` / `ModSquare` reduce the
unreduced product internally and tolerate any same-length input. The result is always
strictly less than `m`.

<a id="ssfbnmod"></a>
```c
void SSFBNMod(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a mod m`. `a->len` may be as large as `2 × m->len` (supports reducing the output of
`SSFBNMul` / `SSFBNSquare`). `r->len` is set to `m->len`. `r` may alias `a`. The algorithm
depends only on the parity and length of `m`, which are public:

- **Odd `m` of at most [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) limbs** (RSA's `n`,
  `p`, `q`; prime candidates; curve primes and orders): **constant-time** Montgomery reduction.
  `a` is split as `hi × R + lo` with `R = 2^(32 × m->len)`; a context built
  for the call gives `a × R = MontMul(hi × R, R²) + lo × R (mod m)`, and one conversion out
  returns `a mod m`. Every product is exact because each chunk is `< R` and `R² mod m < m`.
  The work depends only on `a->len`, `m->len` and the bit length of `m` (through
  [`SSFBNMontInit`](#montinit)'s step counts), never on the value of `a` or on `m`'s other
  bits; the intermediates and the context are wiped. About 5.6× faster than
  shift-and-subtract at 2048 mod 1024 bits on x86-64 (7.3× on
  32-bit ARM), which also takes RSA's CRT split `cB mod p`, `cB mod q` off a
  secret-dependent branch.
- **Even `m`, or wider `m`**: shift-and-subtract long division, **variable-time** (it
  branches on each step's borrow); do not call on secret `a` or `m` in this case.

<a id="ssfbndivmod"></a>
```c
void SSFBNDivMod(SSFBN_t *q, SSFBN_t *rem, const SSFBN_t *a, const SSFBN_t *b);
```
Full shift-and-subtract long division: `q = a / b`, `rem = a mod b`. Both `q` and `rem`
are sized to `max(a->len, b->len)`. `q` must not alias `a`, `b`, or `rem`; `rem` must not
alias `a`, `b`, or `q`. `b` must be nonzero (asserted). Variable-time — public input only.

<a id="modaddsub"></a>
```c
void SSFBNModAdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModSub(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
`r = (a ± b) mod m`. Both operands must be reduced (`a, b < m`). `r` may alias `a` or `b`.

<a id="ssfbnmodmul"></a>
```c
void SSFBNModMul(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
`r = (a × b) mod m` using `SSFBNMul` (which itself dispatches to Karatsuba when applicable)
followed by `SSFBNMod`. General-purpose; works for any modulus. Inherits `SSFBNMod`'s
timing: constant-time for an odd `m` of at most `SSF_BN_MAX_MOD_LIMBS` limbs, variable-time
otherwise.
For modular multiplications on secret data — and for many multiplications against the same
modulus (the RSA / DH case) — go through the Montgomery path
([`SSFBNMontMul`](#montmul) / [`SSFBNMontSquare`](#montsquare)).

<a id="ssfbnmodmulct"></a>
```c
void SSFBNModMulCT   (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModMulCTOdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
`r = (a × b) mod m`. Same result as [`SSFBNModMul`](#ssfbnmodmul) **provided at least one of
`a` or `b` is `< m`** (enforced by `SSF_REQUIRE`). **Constant-time** — use this when `a` or `b`
are secret (e.g., RSA's blinding and CRT recombination). The algorithm depends only on the
parity of `m`, which is public:

- **Odd `m`**: `MontMul(MontMul(a, b), R²)` through a Montgomery context built for the call,
  exact because `a × b < m × R` when one operand is `< m` (about 7× faster than the even-`m`
  path at 2048 bits). The context reads `m` where it lies and holds only `R²`; that and the
  intermediate are wiped. `r` may be `a`, `b` or `m` itself, but must not otherwise overlap
  `m`'s limbs (a view into the same array), which are read while `r` is written.
- **Even `m`**: schoolbook multiply (already CT) followed by a fixed-iteration
  shift-and-subtract reduction with branchless mask-conditional commits; the iteration count
  and per-iteration work depend only on the limb count of `m`.

`SSFBNModMulCTOdd` is the odd-modulus path alone: the same preconditions plus `m` odd
(`SSF_REQUIRE`). Every in-tree caller uses it (RSA's blinding, CRT recombination and unblinding
over `n` / `p`, and [`SSFBNModInv`](#modinv)'s check), so with `--gc-sections` the
shift-and-subtract path and its 3 KB frame (at the RSA-4096 cap) are linked only for an
application that calls `SSFBNModMulCT`.

<a id="ssfbnmodsquare"></a>
```c
void SSFBNModSquare(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a² mod m` using `SSFBNSquare` followed by `SSFBNMod`. `r` may alias `a`. Inherits
`SSFBNMod`'s timing: constant-time for an odd `m` of at most `SSF_BN_MAX_MOD_LIMBS` limbs,
variable-time otherwise. No in-tree module calls it (Miller-Rabin squares in Montgomery form).

<a id="ex-modmul"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFBN_DEFINE(a, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(b, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(m, SSF_BN_BITS_TO_LIMBS(256));
SSFBN_DEFINE(r, SSF_BN_BITS_TO_LIMBS(256));
const uint16_t nLimbs = SSF_BN_BITS_TO_LIMBS(256);

/* Assume a, b, m already loaded from somewhere, with a < m and b < m. */

SSFBNModMul(&r, &a, &b, &m);  /* r = (a * b) mod m, in r->len = m->len limbs */
```

<a id="modmulnist"></a>
```c
void SSFBNModMulNIST     (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
void SSFBNModMulNISTPrime(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
Specialised modular multiplication for the NIST P-256 and P-384 primes (passed as
[`SSF_BN_NIST_P256`](#nist-constants) or [`SSF_BN_NIST_P384`](#nist-constants)). Uses the
sparse structure of those primes to replace a general Barrett reduction with a short
sequence of adds and subtracts — significantly faster on a microcontroller. Those leave the
value as `r + c × 2^w` with a small signed net carry `c`; since `2^w mod p` is sparse (P-256:
`2^224 − 2^192 − 2^96 + 1`, P-384: `2^128 + 2^96 − 2^32 + 1`), the correction folds `c` back
in with one limb pass, folds the resulting −1/0/+1 carry once more (it cannot carry again),
and finishes with one masked conditional subtraction: three fixed passes rather
than a pass count sized for worst-case carries. The
reduction is **constant-time** in the operand values (choosing the path compares only the
public modulus). Any other modulus falls back to [`SSFBNModMul()`](#ssfbnmodmul), constant-time
for an odd modulus of at most `SSF_BN_MAX_MOD_LIMBS` limbs and variable-time otherwise. The NIST
paths keep their product and reduction scratch at curve width
(24 limbs at most), so their stack does not grow with `SSF_BN_CONFIG_MAX_BITS`; the generic
fallback's does.

`SSFBNModMulNISTPrime` is `SSFBNModMulNIST` without the fallback: the same preconditions, the
same single recognition of the prime, and an `SSF_REQUIRE` that `m` is the P-256 or P-384
prime. ssfec and ssfecdsa call it for every field multiply, so an EC build with
`--gc-sections` does not link `SSFBNModMul` and its Barrett / Montgomery chain (about 1 KB
on Cortex-M4), and a static call graph of the EC operations does not reach that chain. Both entry points tail-call one shared reduction, so neither adds a frame.

<a id="modinv"></a>
```c
bool SSFBNModInv   (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
bool SSFBNModInvExt(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
bool SSFBNModInvOdd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a⁻¹ mod m`. All three return `false` if the inverse does not exist (`gcd(a, m) ≠ 1`).

- [`SSFBNModInv`](#modinv) computes `a^(m-2) mod m` via the constant-time
  [`SSFBNModExp`](#modexp), then verifies the result satisfies `a · r ≡ 1 (mod m)` with the
  constant-time [`SSFBNModMulCTOdd`](#ssfbnmodmulct) (`r < m` meets its precondition) and
  returns `false` if not. **Constant-time on the success path** for prime `m`: neither step
  depends on the value of `a`. An even `m`
  returns `false` immediately (the Montgomery exponentiation needs an odd modulus; `m` is
  treated as public). For odd non-prime `m` (or when `gcd(a, m) ≠ 1`) the verification check
  fails and the function returns `false`, so it is safe to call on any modulus, but it is only
  *useful* (yields a result) when `m` is prime. Use this on secret `a`
  whenever `m` is a curve order, a field prime, or a Diffie-Hellman group order. `m->len`
  must not exceed [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs). Its one working value
  (`m − 2`, then the check product) is held at that width and wiped before it returns from
  either outcome of the check, since `m` can be secret. The frame is 544 B at the
  RSA-4096 cap. No in-tree module calls it (RSA key generation takes `q⁻¹ mod p` with
  [`SSFBNModInvCT`](#modinvct)), so with `--gc-sections` it is linked only when an application
  calls it.
- [`SSFBNModInvExt`](#modinv) works for any coprime `a` and `m`. For odd `m` it is
  [`SSFBNModInvCT`](#modinvct) (constant-time; `a` reduced or not). For even `m` it runs
  extended Euclid, which is **variable-time** — do not use it on secrets with an even
  modulus. No in-tree module calls it (RSA keygen derives `d` without a general inverse), so
  with `--gc-sections` extended Euclid is linked only when an application calls it. Extended
  Euclid holds its values at `m`'s width and only its quotient product at `SSF_BN_MAX_LIMBS`
  (5.2 KB of stack at the RSA-4096 cap).
- [`SSFBNModInvOdd`](#modinv) is [`SSFBNModInvCT`](#modinvct) with the narrower contract it
  has always had: `m` odd and `a < m` (`SSF_REQUIRE`); `a = 0` or a shared factor returns
  `false`. It was the binary extended GCD (variable-time) until R3(c) P4 (2026-11); the
  result is the same and it is now constant-time. No in-tree module calls it.
  `m->len` must not exceed [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) for either function
  (`SSF_REQUIRE`).

<a id="modinvct"></a>
```c
bool SSFBNModInvCT(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
```
`r = a⁻¹ mod m` in constant time for any odd `m > 1`, prime or not (`SSF_REQUIRE`:
`a->len == m->len`, `m->len` at most [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs)). `a`
need not be reduced; it acts as `a mod m`. Returns `false` when `gcd(a, m) ≠ 1`, including
`a ≡ 0`, for `m = 1`, and for an even `m` (treated as public, as in
[`SSFBNModInvSmall`](#modinvsmall); [`SSFBNModInvExt`](#modinv) inverts modulo an even `m`);
`r` is written only on success. `r` may alias `a`. Before writing
`r` it checks `a · r ≡ 1 (mod m)` with the constant-time
[`SSFBNModMulCTOdd`](#ssfbnmodmulct), a fault check, and returns `false` if that fails (about
0.6 M instructions at 2048 bits, ARMv7-A). [`SSFBNModInvOdd`](#modinv) and the odd-`m` path
of [`SSFBNModInvExt`](#modinv) are this function, so they have the check too.

The algorithm is Bernstein and Yang's safegcd ("Fast constant-time gcd computation and
modular inversion", TCHES 2019), with signed 30-bit limbs as described in libsecp256k1's
`doc/safegcd_implementation.md`. Divsteps run in branch-free batches of 30 on the low bits,
and each batch's 2×2 matrix updates the full-width values. The number of divsteps is fixed by
the width of `m`, `⌊(49d + 57) / 17⌋` for `d = 32 · m->len ≥ 46` (741 at 256 bits) and
`⌊(49d + 80) / 17⌋` below (one-limb `m`), which the paper's Theorem 11.2 proves brings `g` to zero whenever `f² + 4g² ≤ 5 · 2^(2d)`: every
odd `m` and every `a` at `m->len` limbs. Run time therefore depends
only on `m->len`: under qemu the executed instruction count is identical for every `a` and
every `m` of a given width. The only difference is the final write of `r`, skipped when the
returned result is `false`.

Cost (ARMv7-A Thumb-2 `-Os` instructions; the old inverses for comparison):

| Width | `SSFBNModInvCT` | Fermat (`SSFBNModInvSmall` before R3(c)) | binary GCD (`SSFBNModInvOdd` before R3(c) P4, variable-time) |
|---|---:|---:|---:|
| 256-bit | 49 K | 702 K | 151 K |
| 384-bit | 85 K | 1,875 K | 298 K |
| 2048-bit | 1.25 M | — | 7.27 M |
| 4096-bit | 4.51 M | — | 28.8 M |

The working arrays (`f`, `g`, `d`, `e` and the modulus, each `⌈(32 · n + 2) / 30⌉` limbs) and
the candidate inverse and check product are sized for `SSF_BN_MAX_MOD_LIMBS`. On Cortex-M4
`-Os` at the RSA-4096 cap the frame is 3.8 KB, and the whole call about 6.1 KB with the check
multiply. `f`, `g`, `d`, `e`, the copy of `m`, the batch matrix, the candidate and the
product are wiped before it returns (`m` may be a secret prime). Requires two's complement
integers, arithmetic right shifts of negative values and modular narrowing to `int32_t`; a
compile-time check rejects other compilers.

<a id="modinvsmall"></a>
```c
bool SSFBNModInvSmall(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *m);
void SSFBNModMulSmall(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m);
```
Curve-width counterparts of [`SSFBNModInvCT`](#modinvct) and [`SSFBNModMulCT`](#ssfbnmodmulct) for
moduli of at most `SSF_BN_SMALL_MAX_LIMBS` limbs (12, a P-384 value, or the whole BN cap in
builds narrower than that). Their working storage is sized by that constant rather than by
`SSF_BN_CONFIG_MAX_BITS`, so in a build that also enables RSA they need a small fraction of the
stack of the full-width routines: on Cortex-M4 `-Os` the `SSFBNModInvSmall` frame is 424 B plus
144 B for the shared safegcd core, against 3.8 KB for `SSFBNModInvCT` at the RSA-4096 cap and
about 12.2 KB under `SSFBNModInv` → `SSFBNModExp` → `SSFBNModExpMont`. ssfec and ssfecdsa use them for every inverse and mod-n
product.

- `SSFBNModInvSmall` runs the constant-time safegcd of [`SSFBNModInvCT`](#modinvct) on
  working arrays sized by `SSF_BN_SMALL_MAX_LIMBS`, so its run time depends only on `m->len`:
  **constant-time** in `a`, for any odd `m`, prime or not. `a` need not be reduced: any `a` at
  `m->len` limbs acts as `a mod m` (SSFECPointToAffine relies on this to refuse `Z = p`). It
  then checks `a · r ≡ 1 (mod m)` with `SSFBNModMulSmall`, a constant-time fault check, and
  returns `false` if that fails. Returns `false` for `a ≡ 0`, an even `m` (treated as public),
  `m = 1` or `gcd(a, m) ≠ 1`; `r` is written only on success. `r` may alias `a`. The working
  arrays, the check product and the candidate inverse are wiped before return. Until R3(c) (2026-11)
  this was a Fermat inverse, which also returned `false` for a composite `m`; safegcd returns
  the inverse whenever it exists. P-256: 49 K instructions against Fermat's 702 K (ARMv7-A,
  see [`SSFBNModInvCT`](#modinvct)).
- `SSFBNModMulSmall` computes `MontMul(MontMul(a, b), R²)`: exact for any `a < R` (that is,
  any `a` at `m->len` limbs, reduced or not) when `b < m`. `m` must be odd (it asserts
  otherwise). **Constant-time.** `r` may alias `a` or `b`. Its intermediate and its Montgomery
  context are wiped.

Both require `a->len` (and `b->len`) to equal `m->len`, and `m->len <= r->cap`.

<a id="ssfbngcd"></a>
```c
void SSFBNGcd(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b);
```
Binary-GCD (Stein's algorithm) producing `r = gcd(a, b)`. Variable-time. `a` and `b` must
have the same `len`; `r` may alias either. The two working copies trade roles by pointer when
they swap, rather than through a third full-width copy. They are not wiped:
in RSA key generation they hold `p − 1` and `q − 1`, which the RSA entry points' stack scrub
covers (see [ssfrsa](ssfrsa.md)).

---

<a id="mont"></a>

### [↑](#functions) Montgomery Multiplication

Montgomery form replaces `a` with `aR mod m` (where `R = 2^(len·32)`), replacing the
expensive mod-`m` reduction after each multiply with a much cheaper mod-`R` reduction. The
setup (`SSFBNMontInit`) amortises over however many multiplies are then done under that
modulus. Best used as the backing path for [modular exponentiation](#modexp); also useful
when a protocol performs many multiplications against a single modulus (e.g., RSA private
operation, DH exponent computation).

<a id="montinit"></a>
```c
void SSFBNMontInit(SSFBNMont_t *ctx, const SSFBN_t *m);
```
Initialise `ctx` for modulus `m`. Precomputes `rr = R² mod m` and `mp = -m⁻¹ mod 2³²`. `m`
must be odd (every cryptographic modulus used with this module is). `ctx->len` and the
embedded `mod`/`rr` lengths are set from `m->len`, which must not exceed
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs). `m` may be `&ctx->mod` itself: a caller
that has already put the modulus in the context's own buffer (as RSA verify does when it
decodes a key) passes it and nothing is copied. `R²` is built from `2^(L-1)`, where `L` is
the bit length of `m` and `w = 32 × len`, in one of two ways.

- **Top bit of the top limb set and `len >= 2`** (every RSA modulus and prime of a supported
  size, and the NIST primes and orders): one modular doubling gives `2^w mod m`. Then `j`
  limb shifts, each `r × 2^32 mod m`, reach `2^(w + 32j) mod m`, and `s` Montgomery squarings
  each double the exponent offset up to `2^(2w)`, with `len = j × 2^s`. `j` starts as the odd
  part of `len` and takes factors of two from `s` while `8j <= len`. A limb shift estimates
  the quotient from the top two limbs of `r` and the top limb of `m` (32 masked
  shift-and-subtract steps, at most 2 too high because `m`'s top bit is set), subtracts
  `q × m` in one pass, and then always makes two masked add-back passes. A 2048-bit modulus
  takes 1 doubling, 16 limb shifts and 2 squarings (3072: 24 shifts; 4096: 32; P-256: 2
  shifts and 2 squarings).
- **Any other modulus:** `w - L + 1 + j` modular doublings reach `2^(w+j) mod m`, with
  `w = j × 2^s`, then `s` squarings. `j` starts as the odd part of `w` and takes factors of two
  from `s` while `2j <= len`.

Which way is taken and every count depend only on `L` and `len`, which are public for RSA
moduli and fixed by the key size for their primes. Every step is constant-time. `m` may carry
leading zero limbs (it then takes the doubling way, with more doublings), and `m == 1` gives
`rr == 0`. `R²` is built in `ctx->rr` itself
(Montgomery squaring reads `mod` and `mp`, never `rr`), so no key-derived copy is left on the
stack and the frame is a few dozen bytes. After copying `m` into `ctx->mod` only that copy is read, so `m` may be
`&ctx->rr` or `&ctx->mod`.

<a id="montmul"></a>
```c
void SSFBNMontMul(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *b, const SSFBNMont_t *ctx);
```
`r = a × b × R⁻¹ mod m`. Both `a` and `b` must already be in Montgomery form; the result is
also in Montgomery form. Constant-time. `r` may alias `a` or `b`. CIOS, with the one-word
shift of each row folded into its reduction pass. Every row, here, in
[`SSFBNMontSquare`](#montsquare) and in the schoolbook multiply under
[`SSFBNMul`](#ssfbnmul), runs one shared multiply-accumulate loop with a 32-bit carry. A
row's odd one, two and four limbs go first (by the low bits of its length), then whole groups
of eight with one loop branch per group; the loop's shape depends only on the length. On ARM
cores with `UMAAL` each limb is that one instruction (see
[`SSF_BN_CONFIG_ASM`](#ssf-bn-config-asm)). On cores with no widening multiply (Cortex-M0 /
M0+ / M23) each limb is four 16 x 16-bit products summed in 32-bit arithmetic, with the
multiplier's halves split once per row, and the groups are four limbs to save code. The `t` scratch, which ends holding the
unreduced result, is zeroized before returning, since during RSA key generation it holds `p − 1` and
`q⁻¹ mod p`.

<a id="montsquare"></a>
```c
void SSFBNMontSquare(SSFBN_t *r, const SSFBN_t *a, const SSFBNMont_t *ctx);
```
Semantically equivalent to `SSFBNMontMul(r, a, a, ctx)`, and the primitive the squaring
sites inside `SSFBNModExpMont` call directly. Implemented as a dedicated square-optimised
routine — a triangular full square (strict upper triangle accumulated once, then doubled
and the `a[i]·a[i]` diagonal added in one pass, shared with [`SSFBNSquare`](#ssfbnsquare))
followed by SOS Montgomery reduction — rather than a plain `MontMul(r, a, a, ctx)`.
**Constant-time.** Neither carry fold uses a value-dependent `while (carry != 0)` loop: the
double-and-add-diagonal pass has one running carry, and each reduction row defers its carry out of `t[i + n]` (owed to
`t[i + n + 1]`) to the next row, which adds it there together with its own carry. Both are
fixed-length and O(n), so the squaring time
depends only on `ctx->len`, never on the operand's limb values. This matches the
constant-time guarantee `SSFBNMontMul` already provides, which is what lets the
`SSFBNModExp` / `SSFBNModExpMont` path stay side-channel-resistant on secret exponents
(RSA private-key CRT exponentiations, the Fermat inverse `SSFBNModInv`). `r` may alias `a`
(`SSFBNMontInit` squares in place). Like `SSFBNMontMul`, it zeroizes its `t` scratch before
returning.

<a id="montconv"></a>
```c
void SSFBNMontConvertIn (SSFBN_t *aR, const SSFBN_t *a,  const SSFBNMont_t *ctx);
void SSFBNMontConvertOut(SSFBN_t *a,  const SSFBN_t *aR, const SSFBNMont_t *ctx);
```
Convert between normal and Montgomery representations. `ConvertIn` computes
`aR = a × R mod m` by multiplying `a` by the precomputed `R²`. `ConvertOut` multiplies by
`1` in Montgomery form to strip the factor, producing `a`.

<a id="ex-mont"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFBNMONT_DEFINE(ctx, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(m,        SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(base,     SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(baseMont, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(accMont,  SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(result,   SSF_BN_MAX_LIMBS);

/* Load modulus and base ... */

SSFBNMontInit(&ctx, &m);                /* Amortised once */

SSFBNMontConvertIn(&baseMont, &base, &ctx);

/* Perform many multiplies cheaply, e.g. squaring-chain. */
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

`r = aᵉ mod m`. `m->len` (or `ctx->len`) must not exceed
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs) (enforced by `SSF_REQUIRE`). Uses a
**constant-time fixed-window** algorithm with window width `k = 4`:

1. Convert `a` into Montgomery form, straight into `table[1]`.
2. Build the rest of the 16-entry table of Montgomery powers — `table[0] = Mont(1)`
   (converted in place), `table[i] = table[i-1] · table[1]` for `i = 2..15`. Besides the
   table, the only working values are the running result and the scan's `picked` entry.
3. For each 4-bit window of `e` from MSB to LSB: square the running result four times,
   decode the window value `w`, fetch `table[w]` by reading every limb of every entry, two
   entries per pass over the limbs, keeping `table[w]`'s through arithmetic masks made once
   per pass (no comparison for the compiler to turn into a branch; the first pass overwrites
   `picked`, the rest OR into it), and multiply. The fetch is a function of its own, not
   inlined: there it has the registers for two table pointers, two masks and the
   destination, which is worth 1.6% of an RSA-4096 sign on a Cortex-M4.
4. Convert out of Montgomery form.

The table-scan address pattern and per-window timing are independent of the secret
exponent value, and the window count is fixed at `max(e->len, ctx->len) · 32 / 4` — which
depends only on public storage lengths. `SSFBNModExp` also builds its context with
[`SSFBNMontInit`](#montinit), whose step counts depend on the bit length of `m`; that is
public for RSA moduli and fixed by the key size for their primes. Cost is ~1.25
multiplications per bit (4 squares
+ 1 multiply per 4-bit window) versus 2 per bit for a bit-by-bit ladder, after
amortising the 14-MontMul precompute. This is the primitive that RSA private operations,
DH key exchange, and `SSFBNModInv` (via Fermat) rely on for side-channel resistance.

- [`SSFBNModExp`](#modexp) allocates an `SSFBNMont_t` on the stack, initialises it, and
  tears it down for each call. Convenient for a single operation.
- [`SSFBNModExpMont`](#modexp) takes a caller-owned `ctx`, skipping the init / teardown.
  Use when multiple exponentiations share a modulus (RSA signing with repeated messages,
  DH key refresh, the Miller-Rabin witness rounds).
- [`SSFBNModExpHalf`](#modexp) is `SSFBNModExp` for a modulus of at most
  [`SSF_BN_HALF_MOD_LIMBS`](#ssf-bn-half-mod-limbs) limbs (`SSF_REQUIRE`), with its table,
  working values and context sized at that width: about half the stack (6.0 KB instead of
  11.6 KB on Cortex-M4 -Os at the RSA-4096 cap, counting the shared core). It runs the same
  algorithm and gives the same result. It keeps its running value in `r` and reads `m` where
  it lies (its context holds only `R²`, which it wipes), so nothing of `m` is copied. RSA's CRT
  private operation uses it for both prime-width exponentiations. The
  exponent may be longer than the modulus (RSA's blinded CRT exponents are two limbs longer).
  `r` may be the same object as `a` (the base is read before the result is written); it must
  not be `e` or `m` (`SSF_REQUIRE`), nor overlap their limbs, which are read while `r` is
  being written.
- All three share one implementation and wipe the table and working values before returning.

`a` should satisfy `a < m`. `e` is processed window-by-window up to the fixed window
count; `e == 0` produces `1 mod m` (so `0` when `m == 1`) because every window is zero and
`table[0] = Mont(1)`.

<a id="modexppub"></a>
```c
void SSFBNModExpPub    (SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m);
void SSFBNModExpMontPub(SSFBN_t *r, const SSFBN_t *a, const SSFBN_t *e, const SSFBNMont_t *ctx);
```
Variable-time `r = aᵉ mod m` via left-to-right binary square-and-multiply; like
`SSFBNModExp`, `e == 0` gives `1 mod m` (`0` when `m == 1`). Every iteration
squares; the multiply step runs only when the current bit of `e` is `1`. The top bit of `e`
is always `1`, so the running value starts at `a` (in Montgomery form) and an `L`-bit
exponent costs `L − 1` squares; the running value is kept in `r` and the one working
residue is modulus-width. `r` may be the same object as `a`; it must not be `e`
(`SSF_REQUIRE`), which is read throughout. For `SSFBNModExpMontPub`, `r` may also be
`&ctx->rr`: `R²` is read before the result is written, the result then replaces it, and the
context must be initialised again before another use. `r` must not be the context's modulus
(`SSF_REQUIRE`).

**`e = 2^k + 1`** (3, 5, 17, 257, 65537: only the top bit and bit 0 set), with `r` apart from
`a` and `a` at the modulus length, takes a shorter route: `a` is multiplied into Montgomery
form in `r`, squared `k` times, and the one multiply the exponent needs is by `a` itself
rather than by its Montgomery form, which leaves the result already converted out. That is
two Montgomery multiplies and `k` squarings, with no conversion out and no working residue
on the stack. Every other case (any other `e`, `r == a`, a shorter `a`) uses the general
method, in a function of its own that holds the working residue.
Typical 2–3×
faster than `SSFBNModExp` for low-Hamming-weight exponents (e.g., RSA's `e = 65537 =
0x10001` has only two set bits out of 17). As with `SSFBNModExp`, `m->len` (or
`ctx->len`) must not exceed [`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs).

**Public-input only.** Timing and memory access pattern depend on the bit pattern of `e`.
Use only when `e` is public — RSA verify, signature verification, public-key operations.
For secret exponents (RSA private key operations, DH with secret scalars), use
`SSFBNModExp` instead.

<a id="ex-modexp"></a>

**Example:**

<!-- doccheck: body -->
```c
/* Single RSA verify-style exponentiation: s = c^e mod n (e = 65537). The exponent is
   public, so the variable-time path is faster. */
SSFBN_DEFINE(c, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(e, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(n, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(s, SSF_BN_MAX_LIMBS);
/* ... load c, e, n from PKCS#1 data ... */
SSFBNModExpPub(&s, &c, &e, &n);

/* Repeated operations against the same modulus (e.g. DH with a secret exponent) — cache
   the context and use the constant-time path. */
SSFBNMONT_DEFINE(ctx, SSF_BN_MAX_LIMBS);
SSFBNMontInit(&ctx, &n);

SSFBN_DEFINE(d,  SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(y1, SSF_BN_MAX_LIMBS);
SSFBN_DEFINE(y2, SSF_BN_MAX_LIMBS);
SSFBNModExpMont(&y1, &c, &d, &ctx);
SSFBNModExpMont(&y2, &c, &d, &ctx);
/* ... etc. No redundant R^2 computation. */
```

---

<a id="prime-rand"></a>

### [↑](#functions) Primality and Randomness

These entry points exist primarily to support [`ssfrsa`](ssfrsa.md) key generation. All
require an [`ssfprng`](ssfprng.md) context and are variable-time.

<a id="ssfbnmoduint32"></a>
```c
uint32_t SSFBNModUint32(const SSFBN_t *a, uint32_t d);
```
Returns `a mod d` for a 32-bit divisor `d`. Implemented as a single MSB-to-LSB pass over
the limbs using 64-bit modular arithmetic. `d` must be nonzero (asserted). On 64-bit hosts
`SSFBNGenPrime` uses it to trial-divide candidates by the 254 odd primes up to 1613 before
the relatively expensive Miller-Rabin test. On 32-bit targets, where a
64-bit remainder is a library routine (`__aeabi_uldivmod` / `__udivmoddi4` on Cortex-M, about
800 B), it uses an internal remainder in two 16-bit steps per limb instead, which needs only
32-bit divides (a hardware `udiv` on Cortex-M3/M4), so keygen builds do not link that routine
(860 B less linked code on Cortex-M4, 552 B on M0+).

<a id="ssfbnrandom"></a>
```c
void SSFBNRandom(SSFBN_t *a, uint16_t numLimbs, SSFPRNGContext_t *prng);
```
Fills the low `numLimbs` of `a` with raw bytes from `prng`, chunked at
`SSF_PRNG_RANDOM_MAX_SIZE`. Sets `a->len = numLimbs`; limbs above `numLimbs` are not
modified. Caller must ensure `numLimbs ≤ a->cap`.

<a id="ssfbnrandombelow"></a>
```c
bool SSFBNRandomBelow(SSFBN_t *a, const SSFBN_t *bound, SSFPRNGContext_t *prng);
```
Draws a uniform random value in `[0, bound)` via rejection sampling: draw `bitLen(bound)`
random bits, accept if `< bound`, otherwise re-draw. `a->len` is set to `bound->len`.
Returns `false` if an internal retry cap (100 attempts) is exceeded — vanishingly unlikely
for any cryptographic bound, where the rejection probability per draw is `≤ 1/2`. `bound`
must be nonzero.

<a id="ssfbnisprobableprime"></a>
```c
bool SSFBNIsProbablePrime(const SSFBN_t *n, uint16_t rounds, SSFPRNGContext_t *prng);
```
Miller-Rabin primality test. Returns `true` if `n` is probably prime after `rounds` random-
witness trials (each round bounds the false-positive probability at ~1/4). Fast paths
return immediately for `n ≤ 1` (false), `n ∈ {2, 3}` (true), and even `n > 3` (false).
Suitable rounds for cryptographic use: `≥ 5`. RSA key generation typically uses 5–40
depending on modulus size. `n` is a Montgomery modulus, so `n->len` must not exceed
[`SSF_BN_MAX_MOD_LIMBS`](#ssf-bn-max-mod-limbs).

Internally writes `n − 1 = 2ˢ · d` (using `SSFBNTrailingZeros` and `SSFBNShiftRight`),
then for each round picks a random witness `a ∈ [2, n − 2]` (via `SSFBNRandom` with
post-mask), computes `x = aᵈ mod n` via `SSFBNModExpMont` (the precomputed Montgomery
context is reused across rounds), and applies the standard Miller-Rabin inner loop, squaring
`x` in Montgomery form with that same context and converting each result out for the
comparisons with `1` and `n − 1` (`SSFBNModSquare` would build a new context per squaring:
about 4× slower when `s` is large, and 484 B more linked keygen code on Cortex-M4). Every
working value derived from `n` (`n − 1`, `d`, the witness, `x`, `n − 3` and the Montgomery
context) is zeroized before the function returns, since `n` is typically a secret RSA prime
candidate.

<a id="ssfbngenprime"></a>
```c
bool SSFBNGenPrime(SSFBN_t *p, uint16_t bitLen, uint16_t rounds, SSFPRNGContext_t *prng);
bool SSFBNGenPrimeHalf(SSFBN_t *p, uint16_t bitLen, uint16_t rounds, SSFPRNGContext_t *prng);
```
Generate a random prime of exactly `bitLen` bits (any `bitLen` in range, not just multiples
of 8). Bits `bitLen − 1` and `bitLen − 2` are forced high and any higher bits cleared (so the
product of two such primes has the full `2 · bitLen` bit length), the low bit is forced to
make the candidate odd, the candidate is trial-divided by the 254 odd primes 3 to 1613 (a
254 B table of one-byte half-gaps between them), and survivors go through
`rounds` Miller-Rabin rounds. Returns `false` if no prime is found within an internal
attempt cap (50000). Each candidate is drawn straight into `p`'s limbs with
[`SSFBNRandom()`](#ssfbnrandom) and shaped there, so no stack copy of a candidate exists
on the failure return `p`
is zeroized. `p` must hold `⌈bitLen / 32⌉` limbs (`SSF_REQUIRE`).

The function owns the Miller-Rabin work storage (four residues, `R²` for the Montgomery
context and the exponentiation's window table and pick; the context's modulus is the candidate
itself, read where it lies in `p`) and hands it to the search, so it is the large frame:
about 11.3 KB at the RSA-4096 cap. `SSFBNGenPrimeHalf` is the same search with that storage
sized for a prime of at most [`SSF_BN_HALF_MOD_LIMBS`](#ssf-bn-half-mod-limbs) limbs, an RSA
prime, in about 5.7 KB; `bitLen` above `SSF_BN_HALF_MOD_LIMBS × 32` is refused
(`SSF_REQUIRE`). From the same generator state the two return the same prime. RSA key
generation uses `SSFBNGenPrimeHalf`.

`bitLen` must be `≥ 16`, `≤ SSF_BN_CONFIG_MAX_BITS / 2` and `≤ SSF_BN_MAX_MOD_LIMBS × 32`
(enforced by `SSF_REQUIRE`; the two upper bounds match unless `SSF_BN_MAX_MOD_LIMBS` is
overridden). Below 16 bits every candidate can fall inside the small-prime table, which trial
division rejects, so the search could never succeed; above the upper bound the candidate is
too wide for the Miller-Rabin Montgomery exponentiation.

---

<a id="utility"></a>

### [↑](#functions) Utility

<a id="condswap"></a>
```c
void SSFBNCondSwap(SSFBN_t *a, SSFBN_t *b, SSFBNLimb_t swap);
void SSFBNCondCopy(SSFBN_t *dst, const SSFBN_t *src, SSFBNLimb_t sel);
```
Constant-time conditional primitives. **Every limb** of both operands is touched regardless
of the control input, so the branch direction does not leak via cache or timing. `swap` and
`sel` are treated as "nonzero → perform the operation"; the mask is built with
[`SSFCryptCTNonZero`](ssfcrypt.md#notes), so no build turns the selection into a branch (checked
compiled, see [Constant time](../../_crypto/README.md#constant-time)). `SSFBNCondCopy` is available for
callers building their own constant-time point / scalar selection logic (ssfec uses it in
point addition); [`SSFBNModExp`](#modexp)'s table select has its own loop. Both operands must have the same `len`.

<a id="ssfbnzeroize"></a>
```c
void SSFBNZeroize(SSFBN_t *a);
```
Zero every limb of the storage that `a->limbs` points at — all `cap` limbs, not just the
active `len` — and clear `a->len` to `0`. Performed via a `volatile`-qualified pointer so
the compiler cannot remove the writes via dead-store elimination. The `limbs` and `cap`
fields are left intact, so the `SSFBN_t` remains a valid descriptor for subsequent
operations. Use before any bignum that held secret material goes out of scope — a
private-key scalar, a DH exponent, an RSA decryption intermediate.
