# ssfec — Elliptic Curve Point Arithmetic

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Point arithmetic on NIST P-256 and P-384 (FIPS 186-5, SP 800-186, SEC 1 v2): the primitives
under [`ssfecdsa`](../../_crypto/ssfecdsa.h). Use it directly only for an EC protocol SSF does
not already cover.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfec.h -->

<a id="dependencies"></a>

## [↑](#ssfec--elliptic-curve-point-arithmetic) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfbn`](ssfbn.md) — big-number arithmetic

<a id="notes"></a>

## [↑](#ssfec--elliptic-curve-point-arithmetic) Notes

- **Validate every untrusted point with [`SSFECPointValidate()`](#ssfecpointvalidate)** to
  stop invalid-curve attacks that leak the private key. [`SSFECPointDecode()`](#serialization)
  already does.
- **Use [`SSFECScalarMul()`](#ssfecscalarmul) (constant time) for secret scalars.**
  [`SSFECScalarMulDual()`](#ssfecscalarmuldual) and
  [`SSFECScalarMulDualBase()`](#ssfecscalarmuldualbase) are variable time; use them only when
  both scalars are public (ECDSA verify).
- Points are Jacobian `(X, Y, Z)`, affine `(X/Z², Y/Z³)`; the identity has `Z = 0`. Convert
  with [`SSFECPointFromAffine()`](#ssfecpointfromaffine) /
  [`SSFECPointToAffine()`](#ssfecpointtoaffine) only at the edges; `ToAffine` costs an
  inversion.
- Only the SEC 1 uncompressed form (`0x04 ‖ X ‖ Y`) is supported.
- `SSF_BN_CONFIG_MAX_BITS` must be at least twice the largest enabled curve (512 for P-256, 768
  for P-384). Its 8192-bit default (for RSA) inflates EC stack; ECC-only builds should set
  512 or 768, which cuts scalar-multiplication stack about tenfold.

<a id="configuration"></a>

## [↑](#ssfec--elliptic-curve-point-arithmetic) Configuration

Options are in [`_opt/ssfec_opt.h`](../../_opt/ssfec_opt.h). At least one curve must be enabled.

| Macro | Default | Description |
|-------|---------|-------------|
| `SSF_EC_CONFIG_ENABLE_P256` | `1` | NIST P-256. Needs `SSF_BN_CONFIG_MAX_BITS ≥ 512`. |
| `SSF_EC_CONFIG_ENABLE_P384` | `1` | NIST P-384. Needs `SSF_BN_CONFIG_MAX_BITS ≥ 768`. |
| `SSF_EC_CONFIG_FIXED_BASE_P256` | `= ENABLE_P256` | P-256 comb table: `k·G` about 3-4x faster for 3.9 KB of rodata (960 B at `SSF_EC_FIXED_BASE_COMB_H` `4`). Must be `0` if the curve is off. |
| `SSF_EC_CONFIG_FIXED_BASE_P384` | `= ENABLE_P384` | Same for P-384: 5.9 KB of rodata (1.4 KB at `4`). |
| `SSF_EC_FIXED_BASE_COMB_H` | `6` | Comb window: `4` least flash, `6` fastest. Applies to both tables. |

<a id="resources"></a>

## [↑](#ssfec--elliptic-curve-point-arithmetic) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.6–17 KB | — | 3.3–6.6 KB | — |

- **Flash:** the fixed-base comb tables (`SSF_EC_CONFIG_FIXED_BASE_P256`, `_P384`, size set by `SSF_EC_FIXED_BASE_COMB_H`) and P-384 (`SSF_EC_CONFIG_ENABLE_P384`) make most of the range: P-256 alone without tables is the low end.
- **Peak Stack:** P-384 roughly doubles the P-256 figure.

<a id="api-summary"></a>

## [↑](#ssfec--elliptic-curve-point-arithmetic) API Summary

<a id="functions"></a>

### Functions

**[Curve parameters](#ssfecgetcurveparams)**

| Function | Description |
|----------|-------------|
| [`const SSFECCurveParams_t *SSFECGetCurveParams(curve)`](#ssfecgetcurveparams) | Curve parameters |

**[Point lifecycle](#point-lifecycle)**

| Function | Description |
|----------|-------------|
| [`void SSFECPointSetIdentity(ptOut, curve)`](#ssfecpointsetidentity) | Set to the identity |
| [`bool SSFECPointIsIdentity(pt)`](#ssfecpointisidentity) | Test for the identity |
| [`void SSFECPointFromAffine(ptOut, x, y, curve)`](#ssfecpointfromaffine) | Affine to Jacobian |
| [`bool SSFECPointToAffine(xOut, yOut, pt, curve)`](#ssfecpointtoaffine) | Jacobian to affine |

**[Point validation](#point-validation)**

| Function | Description |
|----------|-------------|
| [`bool SSFECPointOnCurve(pt, curve)`](#ssfecpointoncurve) | Curve equation only |
| [`bool SSFECPointValidate(pt, curve)`](#ssfecpointvalidate) | Full check for untrusted points |

**[Serialization (SEC 1 uncompressed)](#serialization)**

| Function | Description |
|----------|-------------|
| [`bool SSFECPointEncode(pt, curve, octetsOut, octetsSize, octetsLenOut)`](#serialization) | Write `0x04 ‖ X ‖ Y` |
| [`bool SSFECPointDecode(ptOut, curve, octets, octetsLen)`](#serialization) | Parse and validate `0x04 ‖ X ‖ Y` |

**[Arithmetic](#arithmetic)**

| Function | Description |
|----------|-------------|
| [`void SSFECPointAdd(rOut, p, q, curve)`](#ssfecpointadd) | `rOut = P + Q` |
| [`void SSFECScalarMul(rOut, k, p, curve)`](#ssfecscalarmul) | `rOut = k·P`, constant time |
| [`void SSFECScalarMulDual(rOut, u1, p, u2, q, curve)`](#ssfecscalarmuldual) | `rOut = u₁·P + u₂·Q`, variable time |
| [`void SSFECScalarMulBaseP256(rOut, k)`](#ssfecscalarmulbase) | `rOut = k·G` on P-256, constant time, comb table |
| [`void SSFECScalarMulBaseP384(rOut, k)`](#ssfecscalarmulbase) | `rOut = k·G` on P-384, constant time, comb table |
| [`void SSFECScalarMulDualBase(rOut, u1, u2, q, curve)`](#ssfecscalarmuldualbase) | `rOut = u₁·G + u₂·Q`, variable time, comb table |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssfeccurve-t"></a>`SSFECCurve_t` | Enum | `SSF_EC_CURVE_P256`, `SSF_EC_CURVE_P384`. `MIN` / `MAX` are bounds, not selectors. |
| <a id="ssfecpoint-t"></a>`SSFECPoint_t` | Struct | Jacobian point `{ SSFBN_t x, y, z; }` |
| <a id="ssfeccurveparams-t"></a>`SSFECCurveParams_t` | Struct | `p`, `a`, `b`, generator `(gx, gy)`, order `n`, limb count, coordinate bytes |
| <a id="ssf-ec-max-coord-bytes"></a>`SSF_EC_MAX_COORD_BYTES` | Constant | `48` with P-384 enabled, else `32` |
| <a id="ssf-ec-max-limbs"></a>`SSF_EC_MAX_LIMBS` | Constant | `SSF_EC_MAX_COORD_BYTES / 4` (`8` or `12`); use with [`SSFBN_DEFINE`](ssfbn.md#ssfbn-define) / [`SSFECPOINT_DEFINE`](#ssfecpoint-define) for ECC-only storage |
| <a id="ssf-ec-max-encoded-size"></a>`SSF_EC_MAX_ENCODED_SIZE` | Constant | `1 + 2 × SSF_EC_MAX_COORD_BYTES` (`65` or `97`) |
| <a id="ssfecpoint-define"></a>`SSFECPOINT_DEFINE(name, nlimbs)` | Macro | Declares point `name` with three uninitialized `nlimbs` limb arrays; same scope rules as [`SSFBN_DEFINE`](ssfbn.md#ssfbn-define) |

<a id="function-reference"></a>

## [↑](#ssfec--elliptic-curve-point-arithmetic) Function Reference

<a id="ssfecgetcurveparams"></a>

### [↑](#functions) Curve Parameters

```c
const SSFECCurveParams_t *SSFECGetCurveParams(SSFECCurve_t curve);
```

Read-only parameters, for the generator, the order `n` or the coordinate size. The other
functions take the `curve` enum directly.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** the parameters, or `NULL` if `curve` is not enabled.

---

<a id="point-lifecycle"></a>

### [↑](#functions) Point Lifecycle

In all point functions, every point's limb capacity must be at least the curve's limb count.

<a id="ssfecpointsetidentity"></a>
```c
void SSFECPointSetIdentity(SSFECPoint_t *ptOut, SSFECCurve_t curve);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ptOut` | out | `SSFECPoint_t *` | Set to the identity. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** nothing.

<a id="ssfecpointisidentity"></a>
```c
bool SSFECPointIsIdentity(const SSFECPoint_t *pt);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const SSFECPoint_t *` | Point. Non-`NULL`. |

**Returns:** `true` if `Z == 0`.

<a id="ssfecpointfromaffine"></a>
```c
void SSFECPointFromAffine(SSFECPoint_t *ptOut, const SSFBN_t *x, const SSFBN_t *y,
                          SSFECCurve_t curve);
```

Sets `ptOut = (x, y, 1)`. Does not validate; call [`SSFECPointValidate()`](#ssfecpointvalidate)
on untrusted coordinates.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ptOut` | out | `SSFECPoint_t *` | Point. Non-`NULL`. |
| `x`, `y` | in | `const SSFBN_t *` | Affine coordinates. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** nothing.

<a id="ssfecpointtoaffine"></a>
```c
bool SSFECPointToAffine(SSFBN_t *xOut, SSFBN_t *yOut, const SSFECPoint_t *pt, SSFECCurve_t curve);
```

Computes `(X/Z², Y/Z³)`; the `Z` inverses are zeroized, since `Z` can leak scalar bits.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `xOut`, `yOut` | out | `SSFBN_t *` | Affine coordinates; not written on failure. Non-`NULL`. |
| `pt` | in | `const SSFECPoint_t *` | Point. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** `false` if `pt` is the identity or `Z` is not invertible, else `true`.

---

<a id="point-validation"></a>

### [↑](#functions) Point Validation

<a id="ssfecpointoncurve"></a>
```c
bool SSFECPointOnCurve(const SSFECPoint_t *pt, SSFECCurve_t curve);
```

Checks `y² ≡ x³ + ax + b (mod p)` only; not the coordinate range. For points the code made
itself.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const SSFECPoint_t *` | Point. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** `true` if the equation holds; `false` for the identity or a point off the curve.

<a id="ssfecpointvalidate"></a>
```c
bool SSFECPointValidate(const SSFECPoint_t *pt, SSFECCurve_t curve);
```

Full check for untrusted points: not the identity, `x` and `y` in `[0, p-1]`, on the curve.
The range check is on the affine values after reduction, so it expects reduced coordinates:
Jacobian input with a coordinate at or above `p` (for example `Z = p + 1`) can pass. Points from
[`SSFECPointDecode()`](#serialization) and [`SSFECPointFromAffine()`](#ssfecpointfromaffine)
with `x`, `y` below `p` meet this.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const SSFECPoint_t *` | Point, coordinates below `p`. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** `true` if all three checks pass.

---

<a id="serialization"></a>

### [↑](#functions) Serialization (SEC 1 Uncompressed)

```c
bool SSFECPointEncode(const SSFECPoint_t *pt, SSFECCurve_t curve,
                      uint8_t *octetsOut, size_t octetsSize, size_t *octetsLenOut);
bool SSFECPointDecode(SSFECPoint_t *ptOut,    SSFECCurve_t curve,
                      const uint8_t *octets,  size_t octetsLen);
```

`0x04 ‖ X ‖ Y`, big-endian, `1 + 2 × coordBytes` bytes (65 for P-256, 97 for P-384).
`Decode` also runs [`SSFECPointValidate()`](#ssfecpointvalidate).

**`SSFECPointEncode()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pt` | in | `const SSFECPoint_t *` | Point; not the identity. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |
| `octetsOut` | out | `uint8_t *` | Encoding. Non-`NULL`. |
| `octetsSize` | in | `size_t` | Size of `octetsOut`; [`SSF_EC_MAX_ENCODED_SIZE`](#ssf-ec-max-encoded-size) fits any curve |
| `octetsLenOut` | out | `size_t *` | Bytes written. Non-`NULL`. |

**Returns:** `false` if `octetsOut` is too small or `pt` is the identity, else `true`.

**`SSFECPointDecode()` parameters:**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ptOut` | out | `SSFECPoint_t *` | Point; indeterminate on failure. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |
| `octets` | in | `const uint8_t *` | Encoding. Non-`NULL`. |
| `octetsLen` | in | `size_t` | Encoding length |

**Returns:** `true` if the encoding is well formed and the point valid; `false` otherwise.

**Example:**

<!-- doccheck: body -->
```c
SSFECPOINT_DEFINE(pub, SSF_EC_MAX_LIMBS);
uint8_t  wire[SSF_EC_MAX_ENCODED_SIZE];
size_t   wireLen;

if (!SSFECPointEncode(&pub, SSF_EC_CURVE_P256, wire, sizeof(wire), &wireLen))
{
    /* identity, or wire too small */
}

SSFECPOINT_DEFINE(peerPub, SSF_EC_MAX_LIMBS);
if (!SSFECPointDecode(&peerPub, SSF_EC_CURVE_P256, wire, wireLen))
{
    /* malformed or off-curve: abort the handshake */
}
```

---

<a id="arithmetic"></a>

### [↑](#functions) Arithmetic

<a id="ssfecpointadd"></a>
```c
void SSFECPointAdd(SSFECPoint_t *rOut, const SSFECPoint_t *p, const SSFECPoint_t *q,
                   SSFECCurve_t curve);
```

`rOut = P + Q`, handling `P = Q` and the identity.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFECPoint_t *` | Sum. May alias `p` or `q`. Non-`NULL`. |
| `p`, `q` | in | `const SSFECPoint_t *` | Addends. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS);
SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
SSFECPOINT_DEFINE(r, SSF_EC_MAX_LIMBS);
SSFECPointAdd(&r, &P, &Q, SSF_EC_CURVE_P256);
```

<a id="ssfecscalarmul"></a>
```c
void SSFECScalarMul(SSFECPoint_t *rOut, const SSFBN_t *k, const SSFECPoint_t *p,
                    SSFECCurve_t curve);
```

Constant-time `rOut = k·P` (4-bit fixed window, constant-time table scan); working points are
zeroized.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFECPoint_t *` | Product. Non-`NULL`. |
| `k` | in | `const SSFBN_t *` | Scalar in `[1, n-1]` (not checked); at most the curve's limb count (checked). Non-`NULL`. |
| `p` | in | `const SSFECPoint_t *` | Point. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
/* ECDH: the shared secret is the X coordinate of d * Q_peer */
SSFBN_DEFINE(d_priv, SSF_EC_MAX_LIMBS);
SSFECPOINT_DEFINE(peerPub, SSF_EC_MAX_LIMBS);
SSFECPOINT_DEFINE(shared, SSF_EC_MAX_LIMBS);
SSFECScalarMul(&shared, &d_priv, &peerPub, SSF_EC_CURVE_P256);

SSFBN_DEFINE(sharedX, SSF_EC_MAX_LIMBS);
SSFBN_DEFINE(sharedY, SSF_EC_MAX_LIMBS);
SSFECPointToAffine(&sharedX, &sharedY, &shared, SSF_EC_CURVE_P256);

uint8_t out[32];
SSFBNToBytes(&sharedX, out, sizeof(out));   /* feed to ssfhkdf */

SSFBNZeroize(&sharedX); SSFBNZeroize(&sharedY);
```

<a id="ssfecscalarmuldual"></a>
```c
void SSFECScalarMulDual(SSFECPoint_t *rOut,
                        const SSFBN_t *u1, const SSFECPoint_t *p,
                        const SSFBN_t *u2, const SSFECPoint_t *q,
                        SSFECCurve_t curve);
```

`rOut = u₁·P + u₂·Q` by Shamir's trick. **Variable time:** public scalars only (ECDSA verify);
for secrets use two [`SSFECScalarMul()`](#ssfecscalarmul) calls and an add.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFECPoint_t *` | Result. Non-`NULL`. |
| `u1`, `u2` | in | `const SSFBN_t *` | Public scalars, at most the curve's limb count. Non-`NULL`. |
| `p`, `q` | in | `const SSFECPoint_t *` | Points. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
/* ECDSA verify: R' = u1*G + u2*Q, u1 = e/s mod n, u2 = r/s mod n */
const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
SSFBN_DEFINE(u1, SSF_EC_MAX_LIMBS); SSFBN_DEFINE(u2, SSF_EC_MAX_LIMBS);
SSFECPOINT_DEFINE(Q_signer, SSF_EC_MAX_LIMBS);
SSFECPOINT_DEFINE(G_point, SSF_EC_MAX_LIMBS);
SSFECPOINT_DEFINE(Rprime, SSF_EC_MAX_LIMBS);
SSFECPointFromAffine(&G_point, &c->gx, &c->gy, SSF_EC_CURVE_P256);

SSFECScalarMulDual(&Rprime, &u1, &G_point, &u2, &Q_signer, SSF_EC_CURVE_P256);
```

<a id="ssfecscalarmulbase"></a>
```c
#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
void SSFECScalarMulBaseP256(SSFECPoint_t *rOut, const SSFBN_t *k);
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
void SSFECScalarMulBaseP384(SSFECPoint_t *rOut, const SSFBN_t *k);
#endif
```

Constant-time `rOut = k·G` from the comb table, about 3-4x faster than
[`SSFECScalarMul()`](#ssfecscalarmul). Declared only when the matching
`SSF_EC_CONFIG_FIXED_BASE_*` is `1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFECPoint_t *` | Product. Non-`NULL`. |
| `k` | in | `const SSFBN_t *` | Scalar, `0 ≤ k < n` (checked; `0` gives the identity); at most the curve's limb count (checked). Non-`NULL`. |

**Returns:** nothing.

<a id="ssfecscalarmuldualbase"></a>
```c
#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
void SSFECScalarMulDualBase(SSFECPoint_t *rOut,
                            const SSFBN_t *u1, const SSFBN_t *u2,
                            const SSFECPoint_t *q, SSFECCurve_t curve);
#endif
```

`rOut = u₁·G + u₂·Q`, faster than [`SSFECScalarMulDual()`](#ssfecscalarmuldual). **Variable
time:** public scalars only. Uses the curve's comb table for `u₁·G` if enabled, else
[`SSFECScalarMul()`](#ssfecscalarmul).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rOut` | out | `SSFECPoint_t *` | Result. Non-`NULL`. |
| `u1` | in | `const SSFBN_t *` | Public scalar; `0 ≤ u₁ < n` when the comb table is used. Non-`NULL`. |
| `u2` | in | `const SSFBN_t *` | Public scalar, at most the curve's limb count. Non-`NULL`. |
| `q` | in | `const SSFECPoint_t *` | Point. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve |

**Returns:** nothing.
