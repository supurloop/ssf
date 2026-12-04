# ssfsha3 — SHA-3 and SHAKE

[SSF](../README.md) | [Cryptography](README.md)

The Keccak-f[1600] permutation of FIPS 202, the building block of SHA-3 and SHAKE.

**Status: in development.** This version provides the permutation only. The sponge layer, the
SHA3-224/256/384/512 hashes and the SHAKE128/256 extendable-output functions follow (plan:
`sha3_plan.txt` in the repository root). The API below is stable; later versions add to it.

The module is written from the FIPS 202 text alone; no code from another implementation was used.

<!-- doccheck: include ssfsha3.h -->

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfsha3--sha-3-and-shake) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`ssfcrypt`](ssfcrypt.md) (`SSFCryptSecureZero`)

<a id="notes"></a>

## [↑](#ssfsha3--sha-3-and-shake) Notes

- The state is 25 lanes of 64 bits. Lane (x, y) of FIPS 202 section 3.1 is `state[x + 5 * y]`,
  and bit z of a lane is bit z of the `uint64_t`. When a state is converted to or from bytes,
  each lane is little-endian (FIPS 202 Appendix B.1); the permutation itself touches no bytes,
  so its result is the same on big- and little-endian hosts.
- Each call applies the 24 rounds of Keccak-f[1600] (Keccak-p[1600, 24], FIPS 202 Algorithm 7)
  in place. The run time is fixed: there are no branches or table lookups that depend on the
  state, so the permutation is constant time.
- The round temporaries are wiped with `SSFCryptSecureZero` after every permutation, because a
  state can hold secret material (keys, seeds).
- Constants: the 24 round constants, the 24 rho rotation amounts and the pi lane order are
  stored as tables. The unit test recomputes all three from FIPS 202 Algorithms 2, 3, 5 and 6
  and compares them with the tables.
- DBC exception (timing-critical): `_SSFSHA3Round` and `_SSFSHA3KeccakF1600` run per round or
  per permutation and carry no parameter asserts; their callers validate every argument.
- Validation: the unit test checks the constant tables against the specification, compares every
  round with a bit-level transcription of FIPS 202 section 3.2 on random states, and checks
  published known answers from NIST (FIPS 202 example values: SHA3-256 of the empty message
  after round 0 and after the permutation, and the empty-message SHA3-224/384/512 and SHAKE128/256
  outputs) and from the Keccak team (the all-zero state permuted once and twice).
- Cost, measured on a 32-bit ARM (Thumb-2 under QEMU, gcc `-Os`): about 51,000 instructions per
  permutation; 804 bytes of flash and 152 bytes of stack on Cortex-M4. On a host x86-64 at
  `-O2`, about 0.7 µs per permutation.

<a id="configuration"></a>

## [↑](#ssfsha3--sha-3-and-shake) Configuration

Options are in [`_opt/ssfsha3_opt.h`](../_opt/ssfsha3_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_SHA3_CONFIG_ENABLE` | `1` | `1` builds the module; `0` compiles `ssfsha3.c` to nothing and leaves the functions undeclared. |

<a id="api-summary"></a>

## [↑](#ssfsha3--sha-3-and-shake) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-sha3-state-lanes"></a>`SSF_SHA3_STATE_LANES` | Constant | `25` — lanes in the Keccak state |
| <a id="ssf-sha3-state-byte-size"></a>`SSF_SHA3_STATE_BYTE_SIZE` | Constant | `200` — bytes in the Keccak state |
| `SSF_SHA3_224_BYTE_SIZE` / `_256_` / `_384_` / `_512_` | Constant | `28` / `32` / `48` / `64` — SHA-3 digest sizes in bytes |
| `SSF_SHA3_224_RATE_BYTE_SIZE` / `_256_` / `_384_` / `_512_` | Constant | `144` / `136` / `104` / `72` — SHA-3 rates (block sizes) in bytes |
| `SSF_SHAKE128_RATE_BYTE_SIZE` / `SSF_SHAKE256_RATE_BYTE_SIZE` | Constant | `168` / `136` — SHAKE rates in bytes |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-keccakf1600) | [`void SSFSHA3KeccakF1600(state)`](#ssfsha3keccakf1600) | Applies Keccak-f[1600] to a 25-lane state in place |

<a id="function-reference"></a>

## [↑](#ssfsha3--sha-3-and-shake) Function Reference

<a id="ssfsha3keccakf1600"></a>

### [↑](#functions) [`void SSFSHA3KeccakF1600()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3KeccakF1600(uint64_t state[SSF_SHA3_STATE_LANES]);
```

Applies the Keccak-f[1600] permutation (FIPS 202 section 3.4) to `state` in place. Most callers
want the SHA-3 or SHAKE functions instead; the permutation is public so that other Keccak-based
constructions can be built on it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `state` | in-out | `uint64_t[25]` | The 25 lanes; lane (x, y) at index `x + 5 * y`. Must not be `NULL`. |

**Returns:** Nothing.

<a id="ex-keccakf1600"></a>

**Example:**

<!-- doccheck: body -->
```c
uint64_t state[SSF_SHA3_STATE_LANES];

/* Permute the all-zero state */
memset(state, 0, sizeof(state));
SSFSHA3KeccakF1600(state);
/* state[0] == 0xF1258F7940E1DDE7 (Keccak team intermediate values) */
```
