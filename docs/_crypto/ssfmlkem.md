# ssfmlkem — ML-KEM key encapsulation

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

ML-KEM (FIPS 203), the module-lattice key-encapsulation mechanism formerly called
CRYSTALS-Kyber, for the parameter sets ML-KEM-512, ML-KEM-768 and ML-KEM-1024. It establishes a
32-byte shared secret between two parties and is believed to resist attacks by quantum
computers, which break X25519 and ECDH. This module implements FIPS 203 exactly, with the input
checks of its section 7.

A KEM is not a Diffie-Hellman exchange. The receiver generates a key pair and publishes the
encapsulation key `ek`. The sender calls [`SSFMLKEMEncaps()`](#ssfmlkemencaps) with `ek` and
gets the shared secret and a ciphertext in one step; it sends the ciphertext. The receiver
calls [`SSFMLKEMDecaps()`](#ssfmlkemdecaps) (or [`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed))
on the ciphertext and gets the same secret. Only the receiver has a long-term secret. In TLS
the hybrid group X25519MLKEM768 runs an ML-KEM-768 exchange alongside X25519; the
[ssftlsc](../../_net/README.md#ssftlsc-tls-13-client) client offers it (it calls
[`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) for ClientHello1 and
[`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed) for the ServerHello).

The module is written from the FIPS 203 text alone; no code from another implementation was
used. Other implementations serve only as black-box test oracles, and published test vectors
are one part of the validation, not all of it (see [Test data](#test-data)).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<!-- doccheck: include ssfmlkem.h ssfhkdf.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Dependencies

- [`ssfport.h`](../../ssfport.h): also supplies the entropy source used by
  [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) and [`SSFMLKEMEncaps()`](#ssfmlkemencaps)
  (`SSFPortGetEntropy()`; see [Notes](#notes)).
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

  Category 1 is comparable to AES-128, 3 to AES-192, 5 to AES-256. ML-KEM-768 is the usual
  choice and the set used by X25519MLKEM768; CNSA 2.0 requires ML-KEM-1024. Both peers must
  use the same set; nothing in the keys or ciphertext identifies it.
- <a id="key-forms"></a>Key forms. [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) returns the
  encapsulation key and the 64-byte seed d || z, which FIPS 203 section 3.3 allows storing in
  place of the decapsulation key; protect the seed exactly as a decapsulation key. Two ways to
  decapsulate:

  | | Stored secret | `ML-KEM-768` decapsulation (Thumb-2) | Extra stack |
  |---|---|---|---|
  | Seed, [`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed) | 64 B | 5.0 M instructions | about 750 B more than `Decaps` |
  | Expanded key, [`SSFMLKEMExpandKey()`](#ssfmlkemexpandkey) once, then [`SSFMLKEMDecaps()`](#ssfmlkemdecaps) | 1632 / 2400 / 3168 B | 2.8 M instructions | — |

  The seed form suits a device that decapsulates rarely or keeps keys in small secure storage;
  the expanded form a device that decapsulates often and can hold the larger key.
- Randomness (FIPS 203 section 3.3). Key generation and encapsulation need fresh random bytes
  from an approved random bit generator with a security strength of at least 128, 192 or 256
  bits for ML-KEM-512, -768 or -1024. This module takes them from `SSFPortGetEntropy()`
  (`/dev/urandom` on POSIX, `BCryptGenRandom` on Windows); on an embedded target, port it to a
  hardware TRNG or a seeded DRBG that meets that strength. The two functions return `false` if
  it fails. Never use [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) or
  [`SSFMLKEMEncaps()`](#ssfmlkemencaps) on a target without a real entropy source: a repeated
  or predictable value exposes the key or the shared secret.
- Using the shared secret (FIPS 203 section 3.3). The 32-byte secret may be used directly as a
  symmetric key. Further keys must be derived in an approved way (SP 800-108 or SP 800-56C;
  [`ssfhkdf`](ssfhkdf.md) is the SP 800-56C extract-and-expand method). FIPS 203 warns that a
  combination of ML-KEM with another key exchange is not automatically secure against
  chosen-ciphertext attacks (SP 800-227); use a published combiner such as the TLS hybrid
  groups' rather than an ad-hoc one.
- Implicit rejection. A ciphertext that was not produced for the key, including a tampered
  one, does not make decapsulation fail: it returns `true` with a pseudorandom "rejection" key
  that the sender cannot know (FIPS 203 Algorithm 18). The two parties then hold different
  secrets, which the protocol detects when its first authenticated message fails to verify.
  So a `true` return does not mean the ciphertext was genuine. Decapsulation re-encrypts the
  recovered message, compares the result with the received ciphertext piece by piece, ORing
  the differences together, and picks the secret or the rejection key with a mask, so neither
  the comparison nor the choice branches on secret data.
- Input checks (FIPS 203 section 7) always run and give `false`, never an assertion, because
  the data comes from the peer: [`SSFMLKEMEncaps()`](#ssfmlkemencaps) checks the encapsulation
  key's length and that every coefficient is below q (7.2);
  [`SSFMLKEMDecaps()`](#ssfmlkemdecaps) checks the ciphertext and decapsulation-key lengths and
  the H(ek) stored in the key (7.3). [`SSFMLKEMCheckEncapsKey()`](#ssfmlkemcheckencapskey) and
  [`SSFMLKEMCheckDecapsKey()`](#ssfmlkemcheckdecapskey) run the same checks alone. The
  key-pair consistency check of section 7.1 is not provided.
- Outputs on failure. Every function that returns `false` first zeroes all of its outputs
  (the key, the ciphertext, the seed), so a caller that ignores the result never uses stale
  or partial secrets.
- No overlap. No output buffer of any function may overlap any of its inputs or another of
  its outputs, even partly; an overlap is not detected. In particular
  [`SSFMLKEMEncaps()`](#ssfmlkemencaps) must not write `c` over `ek`: it would return `true`
  with a ciphertext computed from a damaged key, which the receiver cannot decapsulate to the
  same secret and which has no security guarantee.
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
  sequence for inputs that differ only in secret data. Only public data steers a branch or a
  loop count: lengths, the encapsulation key (its check and the SampleNTT rejection loop) and
  the H(ek) comparison. All of this assumes that the core's 32 × 32 → 32-bit multiply takes the
  same time for every operand, because every reduction and every Compress multiplies a secret
  value. That holds on the Cortex-M cores above and on common 32- and 64-bit hosts. It does not
  hold on cores whose multiply finishes early for small operands (ARM7TDMI and ARM9 class
  cores, the 68000, some PowerPC cores), where timing can leak secret coefficients.
- Secret intermediates (FIPS 203 section 3.3): each public function keeps everything it
  computes in one workspace on its stack, which it zeroes with `SSFCryptSecureZero` before
  returning.
- Stack: the workspace holds k + 2 polynomials (512 bytes each) of the largest enabled
  parameter set, so the stack each operation needs is set by the largest enabled set, not by the
  set in use; enable only the sets you need. [`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed)
  needs one more polynomial and a second hash context. See [Resources](#resources).
- Reentrant: the module has no static or global state (outside the unit-test build); every
  call is independent and may run concurrently with others.
- Design by contract: the public functions check their arguments with `SSF_REQUIRE` (NULL
  pointers, an unknown or disabled parameter set, an output buffer too small). DBC exception
  (timing-critical, called only with validated arguments): the internal functions carry no
  parameter asserts. They are `_SSFMLKEMSignMask`, `_SSFMLKEMDivQ`, `_SSFMLKEMReduce`,
  `_SSFMLKEMAdd`, `_SSFMLKEMSub`, `_SSFMLKEMMul`, `_SSFMLKEMNTT`, `_SSFMLKEMInvNTT`,
  `_SSFMLKEMBaseCaseMultiplyAcc`, `_SSFMLKEMMultiplyNTTsAcc`, `_SSFMLKEMPolyAdd`,
  `_SSFMLKEMByteEncode`, `_SSFMLKEMByteDecode`, `_SSFMLKEMCompress`, `_SSFMLKEMDecompress`,
  `_SSFMLKEMPolyCompress`, `_SSFMLKEMPolyDecompress`, `_SSFMLKEMSampleNTT`, `_SSFMLKEMSampleCBD`,
  `_SSFMLKEMG`, `_SSFMLKEMH`, `_SSFMLKEMJ`, `_SSFMLKEMEmit`, `_SSFMLKEMKPKEKeyGen`,
  `_SSFMLKEMEncryptY`, `_SSFMLKEMEncryptURowAcc`, `_SSFMLKEMEncryptURowEnd`, `_SSFMLKEMEncryptV`,
  `_SSFMLKEMKPKEEncrypt`, `_SSFMLKEMKPKEDecrypt`, `_SSFMLKEMKeyGenInternal`,
  `_SSFMLKEMEncapsInternal`, `_SSFMLKEMSelectKey`, `_SSFMLKEMDecapsInternal`,
  `_SSFMLKEMDecapsFromSeedInternal`, `_SSFMLKEMEkReduced`, `_SSFMLKEMDkHashOk` and
  `_SSFMLKEMEntropy`.
- The arithmetic needs only 32-bit unsigned operations; there is no 64-bit multiply, which
  ARMv6-M would call through a library routine.
- Patents and certification (an engineering note, not legal advice). NIST signed patent
  license agreements in 2022 that let anyone implement the standardized algorithm royalty
  free: one with the holder of US 9,246,675 and one with the French institutions behind the
  family that includes US 9,094,189 ([NIST PQC License Summary and
  Excerpts](https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/selected-algos-2022/nist-pqc-license-summary-and-excerpts.pdf)).
  Their field of use is the algorithm as NIST standardized it; one license covers other
  standards only "to the extent identical with parameters of the standard prescribed by NIST".
  That is why this module implements FIPS 203 exactly, with no pre-standard Kyber variants or
  parameter changes. The licenses do not cover every patent claim that has been raised, so a
  commercial product should have its own legal review. Implementing FIPS 203 does not make a
  product "FIPS validated"; that needs separate CAVP / CMVP certification.

<a id="cost"></a>

### Cost

Flash and stack are in [Resources](#resources). Speed, in instructions per call (thousands),
each cell with `ssfsha3`'s default compact permutation, then its fast one
(`SSF_SHA3_CONFIG_FAST_PERMUTATION` 1, [ssfsha3 Cost](ssfsha3.md#cost)):

| Set | KeyGen | ExpandKey | Encaps | Decaps | DecapsFromSeed | CheckEncapsKey | CheckDecapsKey |
|-----|--------|-----------|--------|--------|----------------|----------------|----------------|
| ML-KEM-512, Thumb-2 | 1,034 / 689 | 1,222 / 778 | 1,365 / 938 | 1,781 / 1,255 | 3,346 / 2,343 | 4.4 | 175 / 76 |
| ML-KEM-768, Thumb-2 | 1,668 / 1,109 | 1,950 / 1,243 | 2,204 / 1,480 | 2,788 / 1,916 | 5,048 / 3,518 | 6.6 | 261 / 113 |
| ML-KEM-1024, Thumb-2 | 2,671 / 1,733 | 3,046 / 1,911 | 3,342 / 2,191 | 4,097 / 2,748 | 7,557 / 5,139 | 8.7 | 348 / 150 |
| ML-KEM-512, ARMv6-M | 1,443 / 965 | 1,736 / 1,121 | 1,886 / 1,294 | 2,421 / 1,693 | 4,571 / 3,183 | 5.4 | 275 / 138 |
| ML-KEM-768, ARMv6-M | 2,308 / 1,534 | 2,747 / 1,768 | 3,053 / 2,051 | 3,810 / 2,604 | 6,857 / 4,740 | 8.1 | 411 / 206 |
| ML-KEM-1024, ARMv6-M | 3,722 / 2,424 | 4,305 / 2,735 | 4,660 / 3,066 | 5,643 / 3,776 | 10,350 / 7,004 | 10.8 | 547 / 274 |

On x86-64 (gcc `-O2`, time on a desktop CPU), microseconds per call, compact / fast:

| Set | KeyGen | ExpandKey | Encaps | Decaps | DecapsFromSeed | CheckEncapsKey | CheckDecapsKey |
|-----|--------|-----------|--------|--------|----------------|----------------|----------------|
| ML-KEM-512 | 29 / 17 | 32 / 17 | 37 / 21 | 47 / 29 | 88 / 52 | 0.1 | 4.6 / 1.1 |
| ML-KEM-768 | 48 / 29 | 53 / 27 | 59 / 34 | 75 / 44 | 134 / 80 | 0.2 | 6.9 / 1.6 |
| ML-KEM-1024 | 78 / 45 | 83 / 42 | 90 / 50 | 111 / 63 | 203 / 117 | 0.2 | 9.2 / 2.2 |

Instructions were counted under qemu-arm, gcc `-Os`, with the module built for Cortex-M4
(the Thumb-2 rows) and for Cortex-M0+ (the ARMv6-M rows); `tools/sha3-cost/run.sh` reproduces
these tables. Instructions are not cycles, but on
Cortex-M4 most of these take one cycle: a whole ML-KEM-768 exchange (receiver key generation
and decapsulation from the seed, sender encapsulation) is about 8.9 M instructions with the
compact permutation, of the order of 55 ms at 168 MHz, and about 6.1 M (about 37 ms) with the
fast one. The Keccak permutation is a little over half of the time with the compact form and
about a third with the fast one, so the fast form, for about 1 KB more flash in `ssfsha3` and
136 B (Cortex-M4) to 184 B (Cortex-M0+) more stack, takes about a third off every operation;
it is the better choice wherever ML-KEM runs often or the flash is there. On x86-64 the
compact permutation, which is written for 32-bit cores, costs more, and the fast form saves
about 40%. [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) is cheaper than
[`SSFMLKEMExpandKey()`](#ssfmlkemexpandkey) on the ARM cores because it produces only the
encapsulation key; on x86-64 its call for entropy takes that back.
The H(ek) check makes [`SSFMLKEMDecaps()`](#ssfmlkemdecaps) about 10% dearer than the bare
decapsulation with the compact permutation (about 6% with the fast one); the 7.2 check in
[`SSFMLKEMEncaps()`](#ssfmlkemencaps) costs about 0.3%.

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
  [`wycheproof_mlkem.h`](../../unittest/_crypto/wycheproof_mlkem.h) after rechecking every vector
  with `openssl`; the outputs the test computes (ek, dk, c) are stored as SHA3-256 digests.
  The cases with a seed of the wrong length are left out, because the API takes a 64-byte
  array;
- the CCTV `modulus` (every invalid encapsulation key: each position and each value from q to
  4095, stored as one base key and the changed coefficients), `strcmp` and `unluckysample`
  files, kept in `unittest/tools/cctv_data/mlkem/`, written to
  [`cctv_mlkem.h`](../../unittest/_crypto/cctv_mlkem.h) by
  `unittest/tools/gen_cctv_mlkem_vectors.py`. `unluckysample` follows the draft key
  generation, so only its encapsulation and decapsulation are used;
- the CCTV accumulated test: d, z, m and a random ciphertext drawn from SHAKE128, every
  output absorbed into a running SHAKE128, 1,000 cases per set by default and 10,000 with
  `SSF_MLKEM_UT_ACCUMULATED_COUNT`. The hashes CCTV publishes are for the FIPS 203 draft's key
  generation; a build of this module with the draft's G(d) reproduces all three exactly.
  The test uses the final-standard hashes, on which this module and OpenSSL agree.

When `SSF_CONFIG_HAVE_OPENSSL` is `1`, OpenSSL also encapsulates to keys from
`SSFMLKEMKeyGen` and decapsulates ciphertexts from `SSFMLKEMEncaps`, 100 cases per set.

Each generator rechecks its vectors before writing and stops on any disagreement; each
reproduces its committed header byte for byte. To regenerate, run the generator with
`python3` from `unittest/`.

<a id="implementation-notes"></a>

### Implementation notes

For maintainers of `ssfmlkem.c`; callers need none of this.

- Workspace. `_SSFMLKEMWork_t` holds k + 2 polynomials of the largest enabled set, a union of
  one SHAKE128 block (SampleNTT) and the PRF output (192 bytes, eta up to 3), one SHA-3
  context shared by G, H, J, PRF and the XOF (H uses it too, so no second context is stacked
  on the workspace), and the 32- or 64-byte values G, m', H(ek), the rejection key and the
  re-encryption difference. Each public function (and each unit-test seam) owns one
  workspace, passes it to the internal functions, wipes it once and fires the unit test's
  scrub hook once.
- Reduction. `_SSFMLKEMDivQ` returns floor(x / q) for x < 2^24: the estimate
  ((x >> 8) * 40317) >> 19, with 40317 = floor(2^27 / q), is low by 0 or 1, and one
  branch-free correction makes it exact; the unit test checks all 2^24 inputs. Reduce, Mul and
  Compress build on it. Compress_d(x) = floor((2^d x + 1664) / q), since q is odd and x < q,
  so there are no ties. Add, Sub and the 12-bit decode use one conditional subtraction (or
  addition) of q, driven by a sign mask from `_SSFMLKEMSignMask`, which passes
  `SSF_CT_VALUE_BARRIER` so the compiler cannot prove the mask is 0 or all ones and branch on
  it. `_SSFMLKEMSelectKey` also passes -diff through the barrier: otherwise clang rewrites
  (diff | -diff) >> 31 as a compare with zero.
- Zetas. `_SSFMLKEMZeta[i]` is zeta^BitRev7(i) mod q for zeta = 17. Entries 64..127 also give
  the MultiplyNTTs gammas: gamma_2i = zeta[64 + i] and gamma_2i+1 = q - zeta[64 + i], because
  BitRev7(2i) = BitRev6(i), BitRev7(64 + i) = 2 BitRev6(i) + 1, BitRev7(2i + 1) =
  64 + BitRev6(i) and zeta^128 = -1.
- Sampling. SampleNTT reads the SHAKE128 stream one 168-byte block at a time, which yields the
  same bytes as the algorithm's 3-byte reads; its data-dependent number of blocks depends only
  on rho, which is public. A CBD coefficient is the sum of eta PRF bits minus the sum of the
  next eta bits.
- K-PKE.KeyGen keeps s-hat in poly[0..k-1]; poly[k] accumulates one row of t-hat and
  poly[k + 1] holds one A-hat entry, then e[i]. dkPKE is written only when wanted. When a hash
  context `hek` is given, each encoded row and then rho are absorbed into it as they are
  produced, so H(ek) is computed without keeping ek; ek may then be NULL, and each row is
  encoded into poly[k + 1]'s bytes. rho and sigma stay in the G output.
  [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) writes ek only: the seed is the decapsulation key.
- K-PKE.Encrypt is split into steps so decapsulation from the seed can interleave them:
  `_SSFMLKEMEncryptY` (y-hat into poly[0..k-1]), `_SSFMLKEMEncryptURowAcc` (row i of
  A^T o y-hat, left in the NTT domain), `_SSFMLKEMEncryptURowEnd` (InvNTT, e1, Compress, the
  row of c1) and `_SSFMLKEMEncryptV` (v from an accumulator of t-hat o y-hat, e2, mu, c2).
  poly[k] accumulates and poly[k + 1] holds an A^T entry, e1[i], t-hat[i], e2 and mu in turn,
  then the bytes of the encoded row (at most 352 < 512). Each piece of ciphertext is written,
  or, in compare mode (decapsulation), XORed with the received ciphertext and ORed into the
  difference, without branching on the data.
- K-PKE.Decrypt decodes s-hat from dkPKE into poly[0..k-1], or, given NULL, uses the s-hat
  already there; poly[k] accumulates and poly[k + 1] holds u'[i], then v'.
- Decapsulation from the seed (`_SSFMLKEMDecapsFromSeedInternal`) never forms dk. Pass 1
  re-runs K-PKE.KeyGen with H(ek) streamed into a second context, leaving s-hat in
  poly[0..k-1] and keeping (rho, sigma). Pass 2 decrypts and computes G(m' || H(ek)) and
  J(z || c). Pass 3 re-encrypts in compare mode without t-hat, using the identity
  sum_i t-hat[i] o y-hat[i] = sum_l s-hat[l] o acc_l + sum_i e-hat[i] o y-hat[i], where acc_l =
  sum_j A-hat[j, l] o y-hat[j] is row l's u accumulator before InvNTT. The identity is exact in
  T_q (t-hat = A-hat o s-hat + e-hat), and FIPS 203 section 3.3 allows equivalent steps.
  s-hat[l] and e-hat[i] are regenerated from sigma (2k CBD samples and NTTs). Its workspace
  adds the v accumulator, the second context and (rho, sigma) to the common one.
- Early exits are only on public data: the 7.2 modulus check stops at the first coefficient
  of ek at or above q, and the 7.3 hash check compares H(ek) with `memcmp`.

<a id="configuration"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Configuration

Options are in [`_opt/ssfmlkem_opt.h`](../../_opt/ssfmlkem_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_MLKEM_CONFIG_ENABLE_512` | `0` | `1` builds ML-KEM-512. |
| `SSF_MLKEM_CONFIG_ENABLE_768` | `1` | `1` builds ML-KEM-768. |
| `SSF_MLKEM_CONFIG_ENABLE_1024` | `1` | `1` builds ML-KEM-1024. |

With all three `0`, `ssfmlkem.c` compiles to nothing and the functions are not declared.
Enabling any set requires `SSF_SHA3_CONFIG_ENABLE` to be `1`; otherwise the build stops with an
`#error`. Passing a disabled set to any function fails its `SSF_REQUIRE`.

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_MLKEM_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Each vector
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

<a id="resources"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.6–4.7 KB | — | 3.8–5.0 KB | — |

- **Levers:** the three set switches in [Configuration](#configuration), and
  `SSF_SHA3_CONFIG_FAST_PERMUTATION` in ssfsha3 ([Cost](#cost)). Flash hardly changes with the
  sets (4,632 to 4,704 B linked). The largest enabled set fixes the stack: 3.8 KB with only
  ML-KEM-512, 4.3 KB with ML-KEM-768 the largest, 4.8 KB with ML-KEM-1024 enabled; the fast
  permutation adds 136 B to each (5.0 KB at most).
- **Peak Stack** is [`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed); the other
  functions need about 750 B less (`SSFMLKEMDecaps()` 4,088 B with ML-KEM-1024 enabled), and
  the two check functions under 650 B.
- On Cortex-M0+ flash is 4,958 to 5,018 B; the stack is within 16 B of the Cortex-M4 figures
  with the compact permutation and 56 B above them with the fast one. Speed is in
  [Cost](#cost).

<a id="api-summary"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_MLKEM_N` | Constant | `256` — coefficients per polynomial |
| `SSF_MLKEM_Q` | Constant | `3329` — the modulus q |
| <a id="ssf-mlkem-seed-size"></a>`SSF_MLKEM_SEED_SIZE` | Constant | `64` — bytes of the decapsulation-key seed d \|\| z |
| <a id="ssf-mlkem-shared-size"></a>`SSF_MLKEM_SHARED_SIZE` | Constant | `32` — bytes of the shared secret |
| `SSF_MLKEM_512_EK_SIZE` / `_768_` / `_1024_` | Constant | `800` / `1184` / `1568` — encapsulation-key bytes |
| `SSF_MLKEM_512_DK_SIZE` / `_768_` / `_1024_` | Constant | `1632` / `2400` / `3168` — expanded decapsulation-key bytes |
| `SSF_MLKEM_512_CT_SIZE` / `_768_` / `_1024_` | Constant | `768` / `1088` / `1568` — ciphertext bytes |
| <a id="ssfmlkemparam-t"></a>`SSFMLKEMParam_t` | Enum | `SSF_MLKEM_PARAM_512`, `SSF_MLKEM_PARAM_768`, `SSF_MLKEM_PARAM_1024` — the parameter set; only [enabled](#configuration) sets may be used |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-keygen) | [`bool SSFMLKEMKeyGen(p, ek, ekSize, seed[64])`](#ssfmlkemkeygen) | Generates a key pair: the encapsulation key and the 64-byte seed |
| [e.g.](#ex-expandkey) | [`void SSFMLKEMExpandKey(p, seed[64], ek, ekSize, dk, dkSize)`](#ssfmlkemexpandkey) | Expands a seed to the encapsulation key and the expanded decapsulation key |
| [e.g.](#ex-encaps) | [`bool SSFMLKEMEncaps(p, ek, ekLen, c, cSize, key[32])`](#ssfmlkemencaps) | Sender: checks ek, makes a shared secret and its ciphertext |
| [e.g.](#ex-decaps) | [`bool SSFMLKEMDecaps(p, dk, dkLen, c, cLen, key[32])`](#ssfmlkemdecaps) | Receiver: recovers the shared secret with the expanded key |
| [e.g.](#ex-decapsfromseed) | [`bool SSFMLKEMDecapsFromSeed(p, seed[64], c, cLen, key[32])`](#ssfmlkemdecapsfromseed) | Receiver: recovers the shared secret with the seed |
| [e.g.](#ex-checkencapskey) | [`bool SSFMLKEMCheckEncapsKey(p, ek, ekLen)`](#ssfmlkemcheckencapskey) | FIPS 203 7.2 check of an encapsulation key |
| [e.g.](#ex-checkdecapskey) | [`bool SSFMLKEMCheckDecapsKey(p, dk, dkLen)`](#ssfmlkemcheckdecapskey) | FIPS 203 7.3 check of an expanded decapsulation key |

<a id="usage-examples"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Usage Examples

<a id="ex-exchange"></a>

### A complete exchange

Both sides in one place for illustration. The receiver keeps only the 64-byte seed; the
shared secret goes through [`ssfhkdf`](ssfhkdf.md) to make the session keys.

<!-- doccheck: body -->
```c
/* Receiver: make a key pair, keep the seed secret, send ek */
uint8_t seed[SSF_MLKEM_SEED_SIZE];
uint8_t ek[SSF_MLKEM_768_EK_SIZE];

if (!SSFMLKEMKeyGen(SSF_MLKEM_PARAM_768, ek, sizeof(ek), seed)) return; /* No entropy */

/* Sender: encapsulate to the received ek, keep the secret, send c */
uint8_t c[SSF_MLKEM_768_CT_SIZE];
uint8_t senderSecret[SSF_MLKEM_SHARED_SIZE];

if (!SSFMLKEMEncaps(SSF_MLKEM_PARAM_768, ek, sizeof(ek), c, sizeof(c), senderSecret))
{
    return; /* ek is malformed (or no entropy): abort the exchange */
}

/* Receiver: decapsulate the received c with the seed */
uint8_t receiverSecret[SSF_MLKEM_SHARED_SIZE];

if (!SSFMLKEMDecapsFromSeed(SSF_MLKEM_PARAM_768, seed, c, sizeof(c), receiverSecret))
{
    return; /* c has the wrong length */
}
/* receiverSecret equals senderSecret unless c was altered in transit */

/* Either side: derive the session keys and wipe the raw secret */
uint8_t sessionKeys[64];

SSFHKDF(SSF_HMAC_HASH_SHA256, NULL, 0, receiverSecret, sizeof(receiverSecret),
        (const uint8_t *)"example session keys", 20, sessionKeys, sizeof(sessionKeys));
SSFCryptSecureZero(receiverSecret, sizeof(receiverSecret));
SSFCryptSecureZero(senderSecret, sizeof(senderSecret));
```

<a id="ex-expanded"></a>

### Keeping the expanded key

A receiver that decapsulates often expands the seed once and keeps the 2,400-byte key in RAM;
each decapsulation then takes about 45% fewer instructions (see [Key forms](#key-forms)).

<!-- doccheck: body -->
```c
static uint8_t dk[SSF_MLKEM_768_DK_SIZE];   /* Secret: wipe when no longer needed */
uint8_t seed[SSF_MLKEM_SEED_SIZE];
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
uint8_t c[SSF_MLKEM_768_CT_SIZE];
uint8_t senderSecret[SSF_MLKEM_SHARED_SIZE];
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (!SSFMLKEMKeyGen(SSF_MLKEM_PARAM_768, ek, sizeof(ek), seed)) return;

/* At start-up: expand the stored seed once */
SSFMLKEMExpandKey(SSF_MLKEM_PARAM_768, seed, ek, sizeof(ek), dk, sizeof(dk));
SSFCryptSecureZero(seed, sizeof(seed));

/* A peer encapsulates to ek ... */
if (!SSFMLKEMEncaps(SSF_MLKEM_PARAM_768, ek, sizeof(ek), c, sizeof(c), senderSecret)) return;

/* ... and each received c is decapsulated with dk */
if (SSFMLKEMDecaps(SSF_MLKEM_PARAM_768, dk, sizeof(dk), c, sizeof(c), secret))
{
    /* secret equals senderSecret */
}
SSFCryptSecureZero(dk, sizeof(dk));
```

<a id="function-reference"></a>

## [↑](#ssfmlkem--ml-kem-key-encapsulation) Function Reference

In every function `p` must be an [enabled](#configuration) parameter set and every pointer
non-NULL (`SSF_REQUIRE`). Buffers the function writes are given with their `Size` (at least the
set's size; only that many bytes are written). Inputs from the peer are given with their `Len`,
which must equal the set's size exactly, or the function returns `false`.

<a id="ssfmlkemkeygen"></a>

### [↑](#functions) [`bool SSFMLKEMKeyGen()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMKeyGen(SSFMLKEMParam_t p, uint8_t *ek, size_t ekSize,
                    uint8_t seed[SSF_MLKEM_SEED_SIZE]);
```

Generates a new key pair (ML-KEM.KeyGen, FIPS 203 Algorithm 19). Draws the 64-byte seed
d || z from `SSFPortGetEntropy()` and computes the encapsulation key from it. The seed is the
decapsulation key in its compact form ([Key forms](#key-forms)): keep it secret, use it with
[`SSFMLKEMDecapsFromSeed()`](#ssfmlkemdecapsfromseed), or expand it with
[`SSFMLKEMExpandKey()`](#ssfmlkemexpandkey).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set. |
| `ek` | out | `uint8_t *` | Encapsulation key, `SSF_MLKEM_<n>_EK_SIZE` bytes. Public: send it to the peer. |
| `ekSize` | in | `size_t` | Size of `ek`; at least the set's encapsulation-key size. |
| `seed` | out | `uint8_t[64]` | The seed d \|\| z. Secret: protect it as a decapsulation key and wipe it when done. |

**Returns:** `true` on success; `false`, with `ek` and `seed` zeroed, if the entropy source
fails.

<a id="ex-keygen"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
uint8_t seed[SSF_MLKEM_SEED_SIZE];

if (SSFMLKEMKeyGen(SSF_MLKEM_PARAM_768, ek, sizeof(ek), seed))
{
    /* Store seed in secure storage; publish ek */
}
else
{
    /* No entropy: port SSFPortGetEntropy() to a TRNG */
}
```

---

<a id="ssfmlkemexpandkey"></a>

### [↑](#functions) [`void SSFMLKEMExpandKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
void SSFMLKEMExpandKey(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE], uint8_t *ek,
                       size_t ekSize, uint8_t *dk, size_t dkSize);
```

Expands a seed d || z to the encapsulation key and the expanded decapsulation key
(ML-KEM.KeyGen_internal, FIPS 203 Algorithm 16), deterministically: the same seed always gives
the same keys, and `ek` equals the one [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen) returned with it.
`dk` is the FIPS 203 decapsulation key, dkPKE \|\| ek \|\| H(ek) \|\| z, the form other
implementations import and export.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set. |
| `seed` | in | `const uint8_t[64]` | The seed d \|\| z. |
| `ek` | out | `uint8_t *` | Encapsulation key, `SSF_MLKEM_<n>_EK_SIZE` bytes. |
| `ekSize` | in | `size_t` | Size of `ek`; at least the set's encapsulation-key size. |
| `dk` | out | `uint8_t *` | Expanded decapsulation key, `SSF_MLKEM_<n>_DK_SIZE` bytes. Secret. |
| `dkSize` | in | `size_t` | Size of `dk`; at least the set's decapsulation-key size. |

**Returns:** Nothing; it cannot fail.

<a id="ex-expandkey"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t seed[SSF_MLKEM_SEED_SIZE] = { 0 };   /* In practice: the stored seed */
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
uint8_t dk[SSF_MLKEM_768_DK_SIZE];

SSFMLKEMExpandKey(SSF_MLKEM_PARAM_768, seed, ek, sizeof(ek), dk, sizeof(dk));
/* dk is ready for SSFMLKEMDecaps(); wipe it with SSFCryptSecureZero() when done */
SSFCryptSecureZero(dk, sizeof(dk));
```

---

<a id="ssfmlkemencaps"></a>

### [↑](#functions) [`bool SSFMLKEMEncaps()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMEncaps(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen, uint8_t *c, size_t cSize,
                    uint8_t key[SSF_MLKEM_SHARED_SIZE]);
```

The sender's side (ML-KEM.Encaps, FIPS 203 Algorithm 20). Checks the peer's encapsulation key
(FIPS 203 7.2: its length and that every coefficient is below q), draws 32 random bytes from
`SSFPortGetEntropy()`, and writes the shared secret and the ciphertext to send to the owner
of `ek`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set. |
| `ek` | in | `const uint8_t *` | The peer's encapsulation key. |
| `ekLen` | in | `size_t` | Length of `ek`; must equal the set's encapsulation-key size. |
| `c` | out | `uint8_t *` | Ciphertext, `SSF_MLKEM_<n>_CT_SIZE` bytes. Send it to the peer. |
| `cSize` | in | `size_t` | Size of `c`; at least the set's ciphertext size. |
| `key` | out | `uint8_t[32]` | The shared secret. Secret. |

**Returns:** `true` on success; `false`, with `c` and `key` zeroed, if `ek` fails the check or
the entropy source fails.

<a id="ex-encaps"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t peerEk[SSF_MLKEM_1024_EK_SIZE] = { 0 };   /* In practice: received from the peer */
uint8_t c[SSF_MLKEM_1024_CT_SIZE];
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (SSFMLKEMEncaps(SSF_MLKEM_PARAM_1024, peerEk, sizeof(peerEk), c, sizeof(c), secret))
{
    /* Send c; use secret (directly or through ssfhkdf), then wipe it */
    SSFCryptSecureZero(secret, sizeof(secret));
}
else
{
    /* Malformed ek (or no entropy): do not continue the exchange */
}
```

---

<a id="ssfmlkemdecaps"></a>

### [↑](#functions) [`bool SSFMLKEMDecaps()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMDecaps(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen, const uint8_t *c,
                    size_t cLen, uint8_t key[SSF_MLKEM_SHARED_SIZE]);
```

The receiver's side with the expanded decapsulation key (ML-KEM.Decaps, FIPS 203 Algorithm 21).
Checks the lengths of `c` and `dk` and the H(ek) stored in `dk` (FIPS 203 7.3), then recovers
the shared secret. A ciphertext that was not made for this key still returns `true`, with the
implicit-rejection key ([Notes](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set. |
| `dk` | in | `const uint8_t *` | Expanded decapsulation key from [`SSFMLKEMExpandKey()`](#ssfmlkemexpandkey) or another FIPS 203 implementation. |
| `dkLen` | in | `size_t` | Length of `dk`; must equal the set's decapsulation-key size. |
| `c` | in | `const uint8_t *` | The ciphertext received from the sender. |
| `cLen` | in | `size_t` | Length of `c`; must equal the set's ciphertext size. |
| `key` | out | `uint8_t[32]` | The shared secret (or the rejection key). Secret. |

**Returns:** `true` with the shared secret; `false`, with `key` zeroed, if `c` or `dk` fails the
7.3 check.

<a id="ex-decaps"></a>

**Example:** see also [Keeping the expanded key](#ex-expanded).

<!-- doccheck: body -->
```c
static uint8_t dk[SSF_MLKEM_768_DK_SIZE];      /* From SSFMLKEMExpandKey() */
uint8_t c[SSF_MLKEM_768_CT_SIZE] = { 0 };      /* In practice: received from the sender */
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (SSFMLKEMDecaps(SSF_MLKEM_PARAM_768, dk, sizeof(dk), c, sizeof(c), secret))
{
    /* Use secret; the protocol's first authenticated message confirms it matches */
    SSFCryptSecureZero(secret, sizeof(secret));
}
else
{
    /* c or dk malformed (here: dk was never expanded, so its stored H(ek) is wrong) */
}
```

---

<a id="ssfmlkemdecapsfromseed"></a>

### [↑](#functions) [`bool SSFMLKEMDecapsFromSeed()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMDecapsFromSeed(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE],
                            const uint8_t *c, size_t cLen, uint8_t key[SSF_MLKEM_SHARED_SIZE]);
```

The receiver's side with the key as its 64-byte seed. Gives the same result as
[`SSFMLKEMDecaps()`](#ssfmlkemdecaps) with the key [`SSFMLKEMExpandKey()`](#ssfmlkemexpandkey)
would make from the seed, without forming that key: it recomputes what it needs, at the cost of
about one key generation per call and about 750 B more stack
([Key forms](#key-forms)). A key derived from a seed needs no 7.3 key check, so only the
length of `c` is checked.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set. |
| `seed` | in | `const uint8_t[64]` | The seed d \|\| z from [`SSFMLKEMKeyGen()`](#ssfmlkemkeygen). |
| `c` | in | `const uint8_t *` | The ciphertext received from the sender. |
| `cLen` | in | `size_t` | Length of `c`; must equal the set's ciphertext size. |
| `key` | out | `uint8_t[32]` | The shared secret (or the rejection key). Secret. |

**Returns:** `true` with the shared secret; `false`, with `key` zeroed, if `cLen` is wrong.

<a id="ex-decapsfromseed"></a>

**Example:** see also [A complete exchange](#ex-exchange).

<!-- doccheck: body -->
```c
uint8_t seed[SSF_MLKEM_SEED_SIZE] = { 0 };     /* In practice: from secure storage */
uint8_t c[SSF_MLKEM_768_CT_SIZE] = { 0 };      /* In practice: received from the sender */
uint8_t secret[SSF_MLKEM_SHARED_SIZE];

if (SSFMLKEMDecapsFromSeed(SSF_MLKEM_PARAM_768, seed, c, sizeof(c), secret))
{
    /* Use secret, then wipe it */
    SSFCryptSecureZero(secret, sizeof(secret));
}
```

---

<a id="ssfmlkemcheckencapskey"></a>

### [↑](#functions) [`bool SSFMLKEMCheckEncapsKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMCheckEncapsKey(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen);
```

Runs the FIPS 203 7.2 encapsulation-key check alone: `ekLen` is the set's size and every
coefficient is below q. [`SSFMLKEMEncaps()`](#ssfmlkemencaps) runs it on every call; use this
to reject a bad key early, for example when it is received or before it is stored.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set. |
| `ek` | in | `const uint8_t *` | Encapsulation key to check. |
| `ekLen` | in | `size_t` | Length of `ek`. |

**Returns:** `true` if `ek` passes; `false` otherwise.

<a id="ex-checkencapskey"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t rxEk[SSF_MLKEM_768_EK_SIZE] = { 0 };   /* In practice: received from the peer */

if (!SSFMLKEMCheckEncapsKey(SSF_MLKEM_PARAM_768, rxEk, sizeof(rxEk)))
{
    /* Reject the peer's key */
}
```

---

<a id="ssfmlkemcheckdecapskey"></a>

### [↑](#functions) [`bool SSFMLKEMCheckDecapsKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmlkem.h, shown for reference -->
```c
bool SSFMLKEMCheckDecapsKey(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen);
```

Runs the FIPS 203 7.3 decapsulation-key checks alone: `dkLen` is the set's size and the H(ek)
stored in `dk` is correct. [`SSFMLKEMDecaps()`](#ssfmlkemdecaps) runs them on every call; use
this to check a key once when it is imported or loaded from storage. It does not prove that
the key's secret part matches its ek (FIPS 203 7.1, not provided).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLKEMParam_t` | Parameter set. |
| `dk` | in | `const uint8_t *` | Expanded decapsulation key to check. |
| `dkLen` | in | `size_t` | Length of `dk`. |

**Returns:** `true` if `dk` passes; `false` otherwise.

<a id="ex-checkdecapskey"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t seed[SSF_MLKEM_SEED_SIZE] = { 0 };
uint8_t ek[SSF_MLKEM_768_EK_SIZE];
static uint8_t dk[SSF_MLKEM_768_DK_SIZE];

SSFMLKEMExpandKey(SSF_MLKEM_PARAM_768, seed, ek, sizeof(ek), dk, sizeof(dk));
if (SSFMLKEMCheckDecapsKey(SSF_MLKEM_PARAM_768, dk, sizeof(dk)))
{
    /* dk is well formed */
}
SSFCryptSecureZero(dk, sizeof(dk));
```
