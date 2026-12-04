# ssfmlkem — ML-KEM key encapsulation

[SSF](../README.md) | [Cryptography](README.md)

ML-KEM (FIPS 203), the module-lattice key-encapsulation mechanism formerly called
CRYSTALS-Kyber, for the parameter sets ML-KEM-512, ML-KEM-768 and ML-KEM-1024.

**Status: in development.** This version (tasks T01 to T03 of `mlkem_plan.txt` at the
repository root) is functionally complete: key generation, encapsulation and decapsulation for
the three parameter sets, with the input checks of FIPS 203 section 7, randomness from
`SSFPortGetEntropy`, and decapsulation directly from the 64-byte seed. Full documentation of
the functions follows in the next task (T04); [Functions](#functions) lists them for now.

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
  the published "KyberSlash" timing attacks. Every mask derived from a secret (the
  conditional subtractions and the implicit-rejection select) passes `SSF_CT_VALUE_BARRIER`;
  without it clang turns them into branches on ARMv6-M. A trace check under qemu (gcc and
  clang; Cortex-M0+, M23, M3, M4, M33; `-Os` and `-O2`) confirms that decapsulation,
  decapsulation from the seed, encapsulation and key expansion execute the same instruction
  sequence for inputs that differ only in secret data.
- Implicit rejection: decapsulation re-encrypts the recovered message and compares the result
  with the received ciphertext piece by piece, ORing the differences together, then picks the
  shared secret or the rejection key J(z || c) with a mask, so neither the comparison nor the
  choice branches on secret data.
- Secret intermediates (FIPS 203 section 3.3): each public function keeps everything it
  computes in one workspace on its stack, which it zeroes with `SSFCryptSecureZero` before
  returning. On a `false` return every output is zeroed.
- Key forms: `SSFMLKEMKeyGen` returns the encapsulation key and the 64-byte seed d || z, which
  FIPS 203 section 3.3 allows storing instead of the decapsulation key (with the same
  safeguards). `SSFMLKEMExpandKey` turns the seed into the full decapsulation key;
  `SSFMLKEMDecapsFromSeed` decapsulates from the seed without one, at the cost of about one
  key generation per call.
- Input checks (FIPS 203 section 7) always run and give `false`, never an assertion, because
  the data comes from the peer: `SSFMLKEMEncaps` checks the encapsulation key's length and
  that every coefficient is below q (7.2); `SSFMLKEMDecaps` checks the ciphertext and
  decapsulation-key lengths and the H(ek) stored in the key (7.3). `SSFMLKEMCheckEncapsKey`
  and `SSFMLKEMCheckDecapsKey` run the same checks alone. The key-pair check of section 7.1 is
  not provided.
- Stack: the workspace holds k + 2 polynomials (512 bytes each) of the largest enabled
  parameter set, so the stack each operation needs is set by the largest enabled set, not by the
  set in use. `SSFMLKEMDecapsFromSeed` needs one more polynomial and a second hash context; see
  [Cost](#cost).
- Design by contract: the public functions check their arguments with `SSF_REQUIRE` (NULL
  pointers, an unknown or disabled parameter set, an output buffer too small). The internal
  functions do not (the claude.ssf exception for timing-critical internals).
- The arithmetic needs only 32-bit unsigned operations; there is no 64-bit multiply, which
  ARMv6-M would call through a library routine.
- Implementations of ML-KEM are covered by the patent license agreements NIST signed in 2022
  for the standard as published, which is why this module implements FIPS 203 exactly, with
  no pre-standard Kyber variants or parameter changes. This is an engineering note, not legal
  advice. Implementing FIPS 203 does not make a product "FIPS validated"; that needs separate
  CAVP / CMVP certification.

<a id="cost"></a>

### Cost

Measured for this version, gcc `-Os`, default sets (768 and 1024), unit test off:

| | Cortex-M4 (Thumb-2) | Cortex-M0+ (ARMv6-M) |
|---|---|---|
| Flash, `ssfmlkem.c` (plus `ssfsha3`) | 4,688 B | 4,958 B |
| Stack, `SSFMLKEMKeyGen` / `ExpandKey` / `Encaps` / `Decaps` | 3,992 .. 4,072 B | 4,024 .. 4,104 B |
| Stack, `SSFMLKEMDecapsFromSeed` | 4,816 B | 4,848 B |
| Stack, `SSFMLKEMCheckEncapsKey` / `CheckDecapsKey` | 32 / 488 B | 36 / 520 B |
| Stack with only ML-KEM-768 enabled (the same functions) | 3,480 .. 3,560 / 4,304 B | 3,512 .. 3,592 / 4,336 B |

Instructions per call (thousands):

| Set | KeyGen | ExpandKey | Encaps | Decaps | DecapsFromSeed | CheckEncapsKey | CheckDecapsKey |
|-----|--------|-----------|--------|--------|----------------|----------------|----------------|
| ML-KEM-512, Thumb-2 | 1,499 | 1,820 | 1,941 | 2,495 | 4,702 | 4.1 | 311 |
| ML-KEM-768, Thumb-2 | 2,428 | 2,909 | 3,184 | 3,975 | 7,130 | 6.2 | 465 |
| ML-KEM-1024, Thumb-2 | 3,948 | 4,589 | 4,905 | 5,939 | 10,857 | 8.2 | 620 |
| ML-KEM-512, ARMv6-M | 2,099 | 2,581 | 2,701 | 3,431 | 6,484 | 5.4 | 468 |
| ML-KEM-768, ARMv6-M | 3,386 | 4,108 | 4,443 | 5,493 | 9,805 | 8.1 | 701 |
| ML-KEM-1024, ARMv6-M | 5,535 | 6,496 | 6,880 | 8,257 | 15,028 | 10.8 | 933 |

Instructions were counted under qemu-arm, with ARMv7-A Thumb-2 standing in for Cortex-M4 and
the modules built for Cortex-M0+ in the same harness. About three quarters of the time is the
Keccak permutation of the compact `ssfsha3`. `SSFMLKEMKeyGen` is cheaper than `ExpandKey`
because it produces only the encapsulation key. The H(ek) check makes `SSFMLKEMDecaps` about
15% dearer than the bare decapsulation; the 7.2 check in `SSFMLKEMEncaps` costs about 0.2%.
The stack figures were confirmed by painting the stack under qemu (4,016 to 4,112 B, and
4,860 to 4,868 B for `SSFMLKEMDecapsFromSeed`).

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

The public functions are tested with round trips (key generation, encapsulation, decapsulation
and decapsulation from the seed agree, also on corrupted ciphertexts), a simulated entropy
failure, and sweeps of the section 7 checks: every coefficient position set to q and to 4095,
every value from q to 4095 at the first and last positions, wrong key and ciphertext lengths,
and each byte of the stored H(ek). The checks also use:

- the ACVP key-check groups (encapsulationKeyCheck and decapsulationKeyCheck) and the
  decapsulation groups of ML-KEM-encapDecap-FIPS203-tr1, in seed form (through
  `SSFMLKEMDecapsFromSeed`) and expanded form (through `SSFMLKEMDecaps`), kept unmodified in
  `unittest/tools/acvp_data/mlkem/`. The tr1 expanded keys include cases whose K-PKE part does
  not match ek; the generator rechecks those with OpenSSL's import check turned off
  (`-provparam ml-kem.import_pct_type=none`);
- the Wycheproof (C2SP) `mlkem_<n>_test`, `_encaps_test`, `_keygen_seed_test` and
  `_semi_expanded_decaps_test` files, kept in `unittest/tools/wycheproof_data/`.
  `unittest/tools/gen_wycheproof_mlkem.py` writes
  [`wycheproof_mlkem.h`](../unittest/_crypto/wycheproof_mlkem.h) after rechecking every vector
  with `openssl`; the outputs the test computes (ek, dk, c) are stored as SHA3-256 digests.
  The cases with a seed of the wrong length are left out, because the API takes a 64-byte
  array;
- the CCTV `modulus` (every invalid encapsulation key: each position and each value from q to
  4095, stored as one base key and the changed coefficients), `strcmp` and `unluckysample`
  files, kept in `unittest/tools/cctv_data/mlkem/`, written to
  [`cctv_mlkem.h`](../unittest/_crypto/cctv_mlkem.h) by
  `unittest/tools/gen_cctv_mlkem_vectors.py`. `unluckysample` follows the draft key
  generation, so only its encapsulation and decapsulation are used;
- the CCTV accumulated test: d, z, m and a random ciphertext drawn from SHAKE128, every
  output absorbed into a running SHAKE128, 1,000 cases per set by default and 10,000 with
  `SSF_MLKEM_UT_ACCUMULATED_COUNT`. The hashes CCTV publishes are for the FIPS 203 draft's key
  generation; a build of this module with the draft's G(d) reproduces all three exactly.
  The test uses the final-standard hashes, on which this module and OpenSSL agree.

When `SSF_CONFIG_HAVE_OPENSSL` is `1`, OpenSSL also encapsulates to keys from
`SSFMLKEMKeyGen` and decapsulates ciphertexts from `SSFMLKEMEncaps`, 100 cases per set.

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
| `SSF_MLKEM_UT_ACVP` | `1` | ~943 KB | NIST ACVP vectors per enabled set: keyGen (25), encapsulation (50), decapsulation (37 expanded, 15 seed), key checks (20 + 20) |
| `SSF_MLKEM_UT_WYCHEPROOF` | `1` | ~1.3 MB | Wycheproof decapsulation, encapsulation, key-generation and semi-expanded vectors per enabled set |
| `SSF_MLKEM_UT_CCTV` | `1` | ~30 KB | C2SP CCTV modulus, strcmp and unluckysample vectors |
| `SSF_MLKEM_UT_ACCUMULATED_COUNT` | `1000` | ~1 KB | CCTV accumulated test cases per enabled set: `0`, `1000` or `10000` (about 0.7 s / 7.3 s more on a PC with the default sets) |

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

Full documentation follows in T04.

| Function | Returns `false` when |
|----------|----------------------|
| `bool SSFMLKEMKeyGen(p, ek, ekSize, seed[64])` | entropy fails |
| `void SSFMLKEMExpandKey(p, seed[64], ek, ekSize, dk, dkSize)` | (no return) |
| `bool SSFMLKEMEncaps(p, ek, ekLen, c, cSize, key[32])` | ek fails 7.2, or entropy fails |
| `bool SSFMLKEMDecaps(p, dk, dkLen, c, cLen, key[32])` | dk or c fails 7.3 |
| `bool SSFMLKEMDecapsFromSeed(p, seed[64], c, cLen, key[32])` | c has the wrong length |
| `bool SSFMLKEMCheckEncapsKey(p, ek, ekLen)` | ek fails 7.2 |
| `bool SSFMLKEMCheckDecapsKey(p, dk, dkLen)` | dk fails 7.3 |
