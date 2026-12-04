# ssfmlkem — ML-KEM key encapsulation

[SSF](../README.md) | [Cryptography](README.md)

ML-KEM (FIPS 203), the module-lattice key-encapsulation mechanism formerly called
CRYSTALS-Kyber, for the parameter sets ML-KEM-512, ML-KEM-768 and ML-KEM-1024.

**Status: in development.** This version contains only the polynomial arithmetic (task T01 of
`mlkem_plan.txt` at the repository root): arithmetic mod q, the NTT and its inverse,
multiplication in the NTT domain, ByteEncode / ByteDecode and Compress / Decompress. It has no
public functions yet; key generation, encapsulation and decapsulation come in later tasks. Until
then the arithmetic is compiled only together with the unit test.

The module is written from the FIPS 203 text alone; no code from another implementation was
used. Other implementations serve only as black-box test oracles, and published test vectors
are one part of the validation, not all of it (see [Test data](#test-data)).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [API Summary](#api-summary)

<a id="dependencies"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`ssfsha3`](ssfsha3.md): required whenever any parameter set is enabled (used from the next
  task on, for the FIPS 203 hash and sampling functions).

<a id="notes"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Notes

- Parameter sets (FIPS 203 section 8), sizes in bytes:

  | Set | Security category | Encapsulation key | Decapsulation key | Ciphertext | Shared secret |
  |-----|-------------------|-------------------|-------------------|------------|---------------|
  | ML-KEM-512 | 1 | 800 | 1632 | 768 | 32 |
  | ML-KEM-768 | 3 | 1184 | 2400 | 1088 | 32 |
  | ML-KEM-1024 | 5 | 1568 | 3168 | 1568 | 32 |

  ML-KEM-768 is the set used by the TLS hybrid group X25519MLKEM768; CNSA 2.0 requires
  ML-KEM-1024.
- Constant time: coefficients are always kept in [0, q), q = 3329, and the arithmetic uses no
  division and no branch that depends on a value. The quotient by q, needed for reduction and
  for Compress (which is applied to secret values), comes from a multiply-and-shift step that
  the unit test checks for every possible input. A C division there would compile to a
  division instruction or library call whose time can depend on the operands, the cause of
  the published "KyberSlash" timing attacks.
- Design by contract: the internal arithmetic functions do not check their arguments (the
  claude.ssf exception for timing-critical internals); the public functions that call them,
  added in later tasks, validate their inputs.
- The arithmetic needs only 32-bit unsigned operations; there is no 64-bit multiply, which
  ARMv6-M would call through a library routine.
- Implementations of ML-KEM are covered by the patent license agreements NIST signed in 2022
  for the standard as published, which is why this module implements FIPS 203 exactly, with
  no pre-standard Kyber variants or parameter changes. This is an engineering note, not legal
  advice. Implementing FIPS 203 does not make a product "FIPS validated"; that needs separate
  CAVP / CMVP certification.

<a id="cost"></a>

### Cost

Measured for the arithmetic of this version, gcc `-Os`:

| | Cortex-M4 (Thumb-2) | Cortex-M0+ (ARMv6-M) |
|---|---|---|
| Flash, `ssfmlkem.c` (includes the 256-byte zeta table and the unit-test entry points) | 1,026 B | 1,076 B |
| Stack, deepest function (NTT or inverse NTT) | 64 B | 64 B |
| Instructions per NTT | 39,731 | 44,211 |
| Instructions per inverse NTT | 48,573 | 58,569 |
| Instructions per multiplication in the NTT domain | 17,493 | 18,517 |

Instructions were counted under qemu-arm, with ARMv7-A Thumb-2 standing in for Cortex-M4 and
the module built for Cortex-M0+ in the same harness. The arithmetic of one ML-KEM-768
encapsulation (3 NTTs, 12 multiplications, 4 inverse NTTs) adds up to about 0.5 M Thumb-2
instructions, against about 2.3 M for the Keccak permutations it also needs with the
compact `ssfsha3`.

<a id="test-data"></a>

### Test data

The unit test checks every operation against its FIPS 203 definition, computed independently in
the test: the zeta table from zeta = 17 and BitRev7, the NTT by direct evaluation, multiplication
against schoolbook multiplication mod X^256 + 1, ByteEncode / ByteDecode against a literal
bit-array transcription of Algorithms 3 to 6, and the reduction, Compress and Decompress for
every possible input.

It also runs every K-PKE arithmetic step on the C2SP CCTV ML-KEM intermediate values (CC0 1.0,
from github.com/C2SP/CCTV, directory `ML-KEM/intermediate`). The three files are kept unmodified
in `unittest/tools/cctv_data/mlkem/intermediate/`. `unittest/tools/gen_cctv_mlkem.py` (Python 3,
standard library only) extracts the fields this version can check into
`unittest/_crypto/cctv_mlkem_intermediate.h`, which is committed, so building needs no Python;
it checks each field's label and length and that every encoded coefficient is below q. To
regenerate the header, run `python3 tools/gen_cctv_mlkem.py` from `unittest/`.

<a id="configuration"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Configuration

Options are in [`_opt/ssfmlkem_opt.h`](../_opt/ssfmlkem_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_MLKEM_CONFIG_ENABLE_512` | `0` | `1` builds ML-KEM-512. |
| `SSF_MLKEM_CONFIG_ENABLE_768` | `1` | `1` builds ML-KEM-768. |
| `SSF_MLKEM_CONFIG_ENABLE_1024` | `1` | `1` builds ML-KEM-1024. |

With all three `0`, `ssfmlkem.c` compiles to nothing. Enabling any set requires
`SSF_SHA3_CONFIG_ENABLE` to be `1`; otherwise the build stops with an `#error`.

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_MLKEM_UNIT_TEST` in [`ssfport.h`](../ssfport.h) enables the unit test. The CCTV
values can be left out by defining the switch below to `0` when compiling `ssfmlkem_ut.c`; the
size is what they add to the test object with the default sets (Cortex-M4, gcc `-Os`).

| Option | Default | Adds | What it runs |
|--------|---------|------|--------------|
| `SSF_MLKEM_UT_CCTV_INTERMEDIATE` | `1` | ~57 KB | C2SP CCTV intermediate values, one set per enabled parameter set |

The spec-derived checks always run.

<a id="api-summary"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) API Summary

### Definitions

| Name | Value | Meaning |
|------|-------|---------|
| `SSF_MLKEM_N` | 256 | Coefficients per polynomial |
| `SSF_MLKEM_Q` | 3329 | The modulus q |
| `SSF_MLKEM_SEED_SIZE` | 64 | Bytes of the decapsulation-key seed d \|\| z |
| `SSF_MLKEM_SHARED_SIZE` | 32 | Bytes of the shared secret K |
| `SSF_MLKEM_<n>_EK_SIZE` | see [Notes](#notes) | Encapsulation-key bytes for ML-KEM-*n* |
| `SSF_MLKEM_<n>_DK_SIZE` | see [Notes](#notes) | Decapsulation-key bytes for ML-KEM-*n* |
| `SSF_MLKEM_<n>_CT_SIZE` | see [Notes](#notes) | Ciphertext bytes for ML-KEM-*n* |

### Functions

None yet.
