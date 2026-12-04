# ssfmlkem — ML-KEM key encapsulation

[SSF](../README.md) | [Cryptography](README.md)

ML-KEM (FIPS 203), the module-lattice key-encapsulation mechanism formerly called
CRYSTALS-Kyber, for the parameter sets ML-KEM-512, ML-KEM-768 and ML-KEM-1024.

**Status: in development.** This version (tasks T01 and T02 of `mlkem_plan.txt` at the
repository root) contains the polynomial arithmetic, the sampling functions, K-PKE and the
FIPS 203 internal functions ML-KEM.KeyGen_internal, Encaps_internal and Decaps_internal
(including implicit rejection). It has no public functions yet: the API with randomness, key
forms and the input checks of FIPS 203 section 7 comes in the next task. Until then the module
is compiled only together with the unit test.

The module is written from the FIPS 203 text alone; no code from another implementation was
used. Other implementations serve only as black-box test oracles, and published test vectors
are one part of the validation, not all of it (see [Test data](#test-data)).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [API Summary](#api-summary)

<a id="dependencies"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`ssfsha3`](ssfsha3.md): required whenever any parameter set is enabled (the FIPS 203 hash
  functions G, H, J, PRF and XOF).
- [`ssfcrypt`](ssfcrypt.md) (`SSFCryptSecureZero`)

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
- Implicit rejection: decapsulation re-encrypts the recovered message and compares the result
  with the received ciphertext piece by piece, ORing the differences together, then picks the
  shared secret or the rejection key J(z || c) with a mask, so neither the comparison nor the
  choice branches on secret data.
- Secret intermediates (FIPS 203 section 3.3): each internal function keeps everything it
  computes in one workspace on its stack, which it zeroes with `SSFCryptSecureZero` before
  returning.
- Stack: the workspace holds k + 2 polynomials (512 bytes each) of the largest enabled
  parameter set, so the stack each operation needs is set by the largest enabled set, not by the
  set in use; see [Cost](#cost).
- Design by contract: the internal functions do not check their arguments (the claude.ssf
  exception for timing-critical internals); the public functions that call them, added in the
  next task, validate their inputs.
- The arithmetic needs only 32-bit unsigned operations; there is no 64-bit multiply, which
  ARMv6-M would call through a library routine.
- Implementations of ML-KEM are covered by the patent license agreements NIST signed in 2022
  for the standard as published, which is why this module implements FIPS 203 exactly, with
  no pre-standard Kyber variants or parameter changes. This is an engineering note, not legal
  advice. Implementing FIPS 203 does not make a product "FIPS validated"; that needs separate
  CAVP / CMVP certification.

<a id="cost"></a>

### Cost

Measured for this version, gcc `-Os`, default sets (768 and 1024):

| | Cortex-M4 (Thumb-2) | Cortex-M0+ (ARMv6-M) |
|---|---|---|
| Flash, `ssfmlkem.c` without the unit-test entry points (plus `ssfsha3`) | 3,171 B | 3,319 B |
| Stack, worst-case static path, any internal function | 4,104 B | 4,096 B |
| Stack with only ML-KEM-768 enabled | 3,592 B | 3,584 B |

Instructions per operation (thousands), with the share spent in the Keccak permutation:

| Set | KeyGen | Encaps | Decaps |
|-----|--------|--------|--------|
| ML-KEM-512, Thumb-2 | 1,821 (Keccak 1,385) | 1,913 (1,333) | 2,132 (1,333) |
| ML-KEM-768, Thumb-2 | 2,907 (Keccak 2,205) | 3,149 (2,257) | 3,444 (2,257) |
| ML-KEM-1024, Thumb-2 | 4,595 (Keccak 3,539) | 4,873 (3,590) | 5,248 (3,590) |
| ML-KEM-512, ARMv6-M | 2,576 | 2,679 | 2,931 |
| ML-KEM-768, ARMv6-M | 4,101 | 4,416 | 4,752 |
| ML-KEM-1024, ARMv6-M | 6,491 | 6,850 | 7,278 |

Instructions were counted under qemu-arm, with ARMv7-A Thumb-2 standing in for Cortex-M4 and
the modules built for Cortex-M0+ in the same harness. About three quarters of the time is the
Keccak permutation of the compact `ssfsha3` (43 to 44 permutations per ML-KEM-768 operation).
The stack figures were confirmed by painting the stack under qemu (4,016 to 4,096 B).

<a id="test-data"></a>

### Test data

The unit test checks every operation against its FIPS 203 definition, computed independently in
the test: the zeta table from zeta = 17 and BitRev7, the NTT by direct evaluation, multiplication
against schoolbook multiplication mod X^256 + 1, ByteEncode / ByteDecode against a literal
bit-array transcription of Algorithms 3 to 6, and the reduction, Compress and Decompress for
every possible input.

SampleNTT and SamplePolyCBD are checked against literal transcriptions of Algorithms 7 and 8,
and the CBD coefficients against the binomial distribution. Round trips on random inputs check
that decapsulation returns the encapsulated secret, and that a ciphertext with any one bit
flipped gives J(z || c) computed independently in the test.

It also runs every K-PKE step on the C2SP CCTV ML-KEM intermediate values (CC0 1.0, from
github.com/C2SP/CCTV, directory `ML-KEM/intermediate`). The three files are kept unmodified in
`unittest/tools/cctv_data/mlkem/intermediate/`. `unittest/tools/gen_cctv_mlkem.py` (Python 3,
standard library only) extracts the fields the test uses into
`unittest/_crypto/cctv_mlkem_intermediate.h`, which is committed, so building needs no Python;
it checks each field's label and length and that every encoded coefficient is below q. To
regenerate the header, run `python3 tools/gen_cctv_mlkem.py` from `unittest/`. These files
follow the FIPS 203 draft's key generation, (rho, sigma) = G(d), without the final standard's
k byte (G(d || k)); the test confirms that and checks everything after rho and sigma, plus
encapsulation and decapsulation, which the draft and the standard share.

Final key generation, encapsulation and decapsulation (including implicit rejection) are checked
against the NIST ACVP vectors (ACVP-Server `gen-val/json-files`, ML-KEM-keyGen-FIPS203 and the
encapsulation and decapsulation groups of ML-KEM-encapDecap-FIPS203). The `internalProjection.json`
files are kept unmodified in `unittest/tools/acvp_data/mlkem/`;
`unittest/tools/gen_acvp_mlkem.py` writes `unittest/_crypto/acvp_mlkem.h` after rechecking every
vector with the `openssl` command-line tool (OpenSSL 3.5 or later). When `SSF_CONFIG_HAVE_OPENSSL`
is `1`, the unit test also compares key generation, encapsulation and decapsulation with
OpenSSL's ML-KEM on 100 random cases per enabled set.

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

`SSF_CONFIG_MLKEM_UNIT_TEST` in [`ssfport.h`](../ssfport.h) enables the unit test. Each vector
source can be left out by defining its switch to `0` when compiling `ssfmlkem_ut.c`; the sizes
are what each adds to the test object with the default sets (Cortex-M4, gcc `-Os`).

| Option | Default | Adds | What it runs |
|--------|---------|------|--------------|
| `SSF_MLKEM_UT_CCTV_INTERMEDIATE` | `1` | ~70 KB | C2SP CCTV intermediate values, one set per enabled parameter set |
| `SSF_MLKEM_UT_ACVP` | `1` | ~367 KB | NIST ACVP keyGen (25), encapsulation (25) and decapsulation (10) vectors per enabled set |

The spec-derived checks, the round trips and the OpenSSL cross-check (when
`SSF_CONFIG_HAVE_OPENSSL` is `1`) always run.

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
| `SSFMLKEMParam_t` | `SSF_MLKEM_PARAM_512`, `_768`, `_1024` | Parameter set selection; only enabled sets may be used |

### Functions

None yet.
