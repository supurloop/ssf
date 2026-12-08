# ssfmldsa — ML-DSA digital signatures

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

ML-DSA (FIPS 204), the module-lattice digital signature algorithm formerly called
CRYSTALS-Dilithium, for the parameter sets ML-DSA-44, ML-DSA-65 and ML-DSA-87. It signs and
verifies messages and is believed to resist attacks by quantum computers, which break ECDSA,
Ed25519 and RSA. This module implements FIPS 204 exactly: key generation, signing (hedged and
deterministic) and verification of the pure ML-DSA scheme, with a context string, plus the
"external mu" form in which the message is hashed elsewhere. HashML-DSA (the pre-hash variant,
FIPS 204 section 5.4) is not implemented.

Verification needs the public key, the message and the signature. Signing needs the secret
key, in one of two forms: the 32-byte seed, or the expanded secret key (2.5 to 4.9 KB) made
from it ([Key forms](#key-forms)). A build that only verifies leaves key generation and
signing out ([Configuration](#configuration)).

The module is written from the FIPS 204 text alone; no code from another implementation was
used. Other implementations serve only as black-box test oracles, and published test vectors
are one part of the validation, not all of it (see [Test data](#test-data)).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<!-- doccheck: include ssfmldsa.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Dependencies

- [`ssfport.h`](../../ssfport.h): also supplies the entropy source used by
  [`SSFMLDSAKeyGen()`](#ssfmldsakeygen) and the hedged signing functions
  (`SSFPortGetEntropy()`; see [Notes](#notes)).
- [`ssfsha3`](ssfsha3.md): required whenever any parameter set is enabled (SHAKE128 and
  SHAKE256, the FIPS 204 functions G and H).
- [`ssfcrypt`](ssfcrypt.md) (`SSFCryptSecureZero`, `SSFCryptCTMemEq`)

<a id="notes"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Notes

- Parameter sets (FIPS 204 section 4), sizes in bytes:

  | Set | Security category | Public key | Expanded secret key | Signature | Seed |
  |-----|-------------------|------------|---------------------|-----------|------|
  | ML-DSA-44 | 2 | 1312 | 2560 | 2420 | 32 |
  | ML-DSA-65 | 3 | 1952 | 4032 | 3309 | 32 |
  | ML-DSA-87 | 5 | 2592 | 4896 | 4627 | 32 |

  Category 2 is comparable to SHA-256 collision search, 3 to AES-192, 5 to AES-256. ML-DSA-65
  is the usual choice; CNSA 2.0 requires ML-DSA-87. Signer and verifier must use the same set;
  nothing in a raw key or signature identifies it (a certificate's algorithm identifier does).
- <a id="key-forms"></a>Key forms. [`SSFMLDSAKeyGen()`](#ssfmldsakeygen) returns the public key
  and the 32-byte seed, which FIPS 204 section 3.6.3 allows storing in place of the secret key;
  protect the seed exactly as a secret key. Two ways to sign:

  | | Stored secret | Extra work per signature | Extra stack |
  |---|---------------|--------------------------|-------------|
  | [`SSFMLDSASignFromSeed()`](#ssfmldsasignfromseed) | 32-byte seed | one key expansion (a fifth to a third more) | the expanded key: 2.6 / 4.0 / 4.9 KB |
  | [`SSFMLDSASign()`](#ssfmldsasign) with the key from [`SSFMLDSAExpandKey()`](#ssfmldsaexpandkey) | expanded key in RAM or storage | none | none |

  The expanded secret key is the FIPS 204 `sk` encoding, the form other libraries and PKCS #8
  files call the "expanded" private key. A key that came from outside can be checked with
  [`SSFMLDSACheckSecretKey()`](#ssfmldsachecksecretkey).
- Hedged and deterministic signing (FIPS 204 section 3.4). The functions without
  "Deterministic" in the name are hedged: each signature mixes 32 fresh random bytes with the
  key's own secret, so two signatures of one message differ and a fault or a weak random
  source at signing time is less harmful. They are the default and return `false` if the
  entropy source fails. The `...Deterministic` functions use no entropy and give the same
  signature for the same key and message; FIPS 204 advises against them on platforms where
  side-channel or fault attacks are a concern. Both kinds verify with the same function.
- Context string. Every signature is bound to a context string of 0 to 255 bytes, which the
  verifier must give exactly as the signer did; a protocol uses it to keep its signatures from
  being accepted elsewhere. Most uses (X.509, CMS, TLS) take the empty string: pass `NULL` and
  `0`.
- Signed messages. [`ssfcms`](ssfcms.md) verifies CMS SignedData with ML-DSA signers
  (RFC 9882), detached content streamed included.
- Certificates and key files. [`ssfx509`](../_codec/ssfx509.md) verifies X.509 certificates
  signed with ML-DSA and chains that hold ML-DSA keys (RFC 9881), choosing the parameter set
  from the certificate's algorithm identifier, and decodes an ML-DSA "PUBLIC KEY" file
  (`openssl pkey -pubout`) into a key that
  [`SSFX509VerifySignatureKey()`](../_codec/ssfx509.md#ssfx509verifysignaturekey) checks a raw
  signature with. A certificate carries the raw public key and the raw signature, so an
  ML-DSA-65 certificate is about 5.5 KB. Private key files (RFC 9881 section 6: the seed, the
  expanded key, or both) are decoded by [`ssfpkey`](../_codec/ssfpkey.md); a device that
  made its own key keeps the seed and signs with
  [`SSFMLDSASignFromSeed()`](#ssfmldsasignfromseed).
- TLS. [`ssftlsc`](../../_net/README.md#ssftlsc-tls-13-client) verifies servers that authenticate
  with ML-DSA certificates and signs the client's CertificateVerify with an ML-DSA key
  (draft-ietf-tls-mldsa), with the empty context string.
- Message forms. The message can be given whole ([`SSFMLDSASign()`](#ssfmldsasign),
  [`SSFMLDSAVerify()`](#ssfmldsaverify)), in pieces ([`SSFMLDSASignBegin()`](#ssfmldsasignbegin) /
  [`SSFMLDSAVerifyBegin()`](#ssfmldsaverifybegin), [`SSFMLDSAUpdate()`](#ssfmldsaupdate) and an
  End function), or as the 64-byte message representative mu computed elsewhere
  ([`SSFMLDSASignMu()`](#ssfmldsasignmu), [`SSFMLDSAVerifyMu()`](#ssfmldsaverifymu)). mu =
  SHAKE256(tr || 0 || len(ctx) || ctx || M, 64), where tr = SHAKE256(pk, 64): it depends on the
  public key, so it is computed for one key. [`SSFMLDSAMuEnd()`](#ssfmldsamuend) returns it
  from a begun context. All forms give the same signatures.
- The key at Begin and at End. `SSFMLDSAVerifyBegin()` and `SSFMLDSASignBegin()` hash the
  public key into the message digest, and the End function takes the key again. End refuses
  (returns `false`) if that key's hash is not the one given at Begin, so a message cannot be
  hashed for one key and checked or signed with another. The secret key's own contents are
  read only at End.
- Random numbers: `SSFPortGetEntropy()` must be ported to a cryptographic source. Key
  generation draws 32 bytes and each hedged signature 32 bytes. FIPS 204 section 3.6.1 asks
  for an approved generator of at least 192 bits of strength for ML-DSA-65 and 256 bits for
  ML-DSA-87 for the key seed. The stock POSIX port reads `/dev/urandom`.
- Outputs on failure. Every function that returns `false` first zeroes its outputs (the
  signature, the public key and seed), so a caller that ignores the result never uses a partial
  signature.
- No overlap. No output buffer of any function may overlap any of its inputs or another of
  its outputs, even partly; an overlap is not detected. In particular
  [`SSFMLDSASignMu()`](#ssfmldsasignmu) must not be given `mu` inside `sig`: it would return
  `true` with a signature that does not verify.
- Verification (FIPS 204 Algorithm 8 and section 3.6.2) returns `false` for a public key or
  signature of the wrong length, a signature whose response is out of range or whose hint is
  not in the one encoding the standard allows, a context string over 255 bytes, and a
  signature that does not match. Every failure gives the same result.
- The signing loop. Signing tries candidate signatures until one passes the standard's tests:
  4.25, 5.1 and 3.85 attempts on average for ML-DSA-44, 65 and 87, so its time varies from
  call to call. The module stops after 814 attempts, the limit FIPS 204 Appendix C allows,
  wipes its workspace and returns `false`; the chance of reaching it is below 2^-256, so in
  practice a `false` from a signing function means a bad key or no entropy.
- Constant time: no operation on a secret (the seed, K, s1, s2, t0, the per-signature
  randomness, the mask y, w, or a rejected candidate) divides, indexes a table, or branches on
  its value. Coefficients are reduced with Montgomery multiplication and masks, and the
  rounding functions (Decompose and the functions built on it) use a multiply and shift
  checked for every input by the unit test. The compiled signing and key code was searched
  for conditional branches and divisions on Cortex-M0+, Cortex-M4 and x86-64 (gcc `-Os` and
  `-O2`). What timing does show is inherent in the algorithm: how many attempts a signature
  took and which of the standard's tests rejected each; which bytes of the hash stream the
  secret-vector sampler discarded (the discarded bytes are not used); the positions the
  challenge sampler wrote for each attempt (the challenge depends on the mask and public
  values only); and, for a candidate that passed the tests on z and r0, where its hints were
  stored (they depend on z, the challenge, the public key and t0).
  Verification handles only public data and is not constant time. All of this assumes that
  the core's 32 × 32 → 64-bit multiply takes the same time for every operand, which holds on
  the Cortex-M cores above and on common 32- and 64-bit hosts; it does not hold on cores
  whose multiply finishes early for small operands.
- Intermediate values (FIPS 204 section 3.6.3): every function, verification included, zeroes
  its polynomials, seeds and hash outputs with `SSFCryptSecureZero` before returning, on every
  path; the End functions and [`SSFMLDSADeInit()`](#ssfmldsadeinit) zero the context.
  [`SSFMLDSASignFromSeed()`](#ssfmldsasignfromseed) checks all of its arguments before it
  expands the key.
- Stack: signing keeps k + 2 polynomials (1 KB each) of the largest enabled parameter set, so
  the stack a signature needs is set by the largest enabled set, not by the set in use; enable
  only the sets you need. Verification and key generation need the same stack for every set.
  See [Resources](#resources).
- Reentrant: the module has no static or global state (outside the unit-test build); every
  call is independent and may run concurrently with others. A context belongs to one message.
- Design by contract: the public functions check their arguments with `SSF_REQUIRE` (NULL
  pointers, an unknown or disabled parameter set, an output buffer too small, a context that
  was not begun or was begun for the other role). A context string over 255 bytes is refused,
  as FIPS 204 Algorithms 2 and 3 write it, not a contract violation. DBC exception
  (timing-critical, called only with validated arguments): the internal functions carry no
  parameter asserts.
- The arithmetic uses 32-bit signed coefficients and one 32 × 32 → 64-bit signed multiply per
  modular product; there is no division, and no library routine is called on Cortex-M0+ or
  Cortex-M4. The code assumes two's complement and an arithmetic right shift of negative
  values, and checks both at compile time.
- Standard and certification. The module implements FIPS 204 exactly, with no pre-standard
  Dilithium variants or parameter changes. This document makes no statement about patents; a
  commercial product should have its own legal review. Implementing FIPS 204 does not make a
  product "FIPS validated"; that needs separate CAVP / CMVP certification.

<a id="cost"></a>

### Cost

Flash and stack are in [Resources](#resources). Speed, in millions of instructions per call,
each cell with `ssfsha3`'s default compact permutation, then its fast one
(`SSF_SHA3_CONFIG_FAST_PERMUTATION` 1, [ssfsha3 Cost](ssfsha3.md#cost)):

| Set | KeyGen | Sign, one attempt | Sign, mean | Verify | CheckSecretKey |
|-----|--------|-------------------|------------|--------|----------------|
| ML-DSA-44, Thumb-2 | 4.7 / 2.5 | 5.4 / 3.3 | 22.0 / 12.5 | 4.0 / 2.3 | 3.5 / 2.0 |
| ML-DSA-65, Thumb-2 | 8.6 / 4.7 | 8.5 / 5.0 | 40.0 / 22.2 | 6.9 / 4.1 | 6.3 / 3.6 |
| ML-DSA-87, Thumb-2 | 15.2 / 8.1 | 13.9 / 7.9 | 40.9 / 22.3 | 12.2 / 7.1 | 11.3 / 6.4 |
| ML-DSA-44, ARMv6-M | 9.0 / 6.0 | 11.4 / 8.4 | 43.7 / 30.6 | 8.2 / 6.0 | 7.1 / 5.0 |
| ML-DSA-65, ARMv6-M | 16.3 / 10.9 | 17.5 / 12.7 | 78.2 / 53.6 | 14.3 / 10.4 | 12.9 / 9.1 |
| ML-DSA-87, ARMv6-M | 29.1 / 19.4 | 27.6 / 19.4 | 78.5 / 52.7 | 25.0 / 18.0 | 23.1 / 16.2 |

On x86-64 (gcc `-O2`, time on a desktop CPU), microseconds per call, compact / fast:

| Set | KeyGen | Sign, mean | Verify | CheckSecretKey |
|-----|--------|------------|--------|----------------|
| ML-DSA-44 | 128 / 50 | 584 / 238 | 107 / 49 | 93 / 40 |
| ML-DSA-65 | 250 / 110 | 1,079 / 419 | 188 / 85 | 169 / 73 |
| ML-DSA-87 | 411 / 155 | 1,109 / 416 | 332 / 148 | 305 / 127 |

Instructions were counted under qemu-arm, gcc `-Os`, with the module built for Cortex-M4 (the
Thumb-2 rows) and for Cortex-M0+ (the ARMv6-M rows); `tools/sha3-cost/run.sh arm-mldsa` and
`x86-mldsa` reproduce these tables. Instructions are not cycles, but on Cortex-M4 most of these
take one cycle: an ML-DSA-65 verification is of the order of 40 ms at 168 MHz with the compact
permutation and 25 ms with the fast one, and a signature a quarter of a second and 130 ms on
average. For scale, an ECDSA P-256 verification in [ssfecdsa](ssfecdsa.md) is about 15.6 M
instructions.

"Sign, mean" is the mean over 100 keys, each signing one message. A signature that needs one
attempt costs the "one attempt" column; each rejected attempt before it adds 75% to 95% of
that. The 100 keys took 4.5, 5.2 and 3.1 attempts on average (the ML-DSA-87 sample is on the
low side of its expected 3.85, so its long-run mean is about a fifth above the figure shown)
and at most 21, 23 and 16. About one signature in a hundred takes four times the mean or
more: allow for it in a watchdog or a protocol timeout. [`SSFMLDSASignFromSeed()`](#ssfmldsasignfromseed) adds a
key expansion, about the KeyGen column.

The module keeps its stack small by never storing the matrix A: each entry is regenerated
from the public seed as it is used, and the mask vector is expanded twice per attempt. That
costs speed against an implementation that holds A (16, 30 or 56 KB of RAM for the three
sets). The Keccak permutation is about 70% of a verification with the compact form and half
with the fast one, so the fast form, for about 1 KB more flash in `ssfsha3`, takes 40% off
every operation on Cortex-M4; it is the better choice wherever ML-DSA runs often.

<a id="test-data"></a>

### Test data

The unit test checks every operation against its FIPS 204 definition, computed independently
in the test: the zeta table from zeta = 1753 and BitRev8, the NTT by direct evaluation,
products against schoolbook multiplication mod X^256 + 1, the reductions over their whole
input ranges, and Power2Round, Decompose, HighBits, LowBits, MakeHint and UseHint for every r
in [0, q) and both values of gamma2. The samplers (RejNTTPoly, RejBoundedPoly, ExpandMask,
SampleInBall) and the encodings are checked against literal transcriptions of the standard's
algorithms, including seeds searched for so that a rejected candidate equals q and q - 1, and
hint decoding against every way the encoding can be malformed.

Public vectors, each kept unmodified under `unittest/tools/` and written to a committed header
by a generator (Python 3, standard library, and the `openssl` command-line tool, OpenSSL 3.5
or later), so building needs neither:

- NIST ACVP (ACVP-Server `gen-val/json-files`): ML-DSA-keyGen-FIPS204 (25 per set),
  ML-DSA-sigGen-FIPS204 in its revision that carries the seeds (180 per set) and
  ML-DSA-sigVer-FIPS204 (45 per set), for the three interfaces the module has: message and
  context string, external mu, and the internal interface with the formatted message given
  (through unit-test seams). The pre-hash (HashML-DSA) groups are left out. The files are in
  `unittest/tools/acvp_data/mldsa/`; `unittest/tools/gen_acvp_mldsa.py` writes
  [`acvp_mldsa.h`](../../unittest/_crypto/acvp_mldsa.h).
- Wycheproof (C2SP, `testvectors_v1`): `mldsa_<n>_verify_test`, `_sign_seed_test` and
  `_sign_noseed_test`, in `unittest/tools/wycheproof_data/`;
  `unittest/tools/gen_wycheproof_mldsa.py` writes
  [`wycheproof_mldsa.h`](../../unittest/_crypto/wycheproof_mldsa.h). The sign files include
  signatures chosen to take many attempts and to pass through each rejection of the signing
  loop. The cases with a seed of the wrong length are left out, because the API takes a
  32-byte array. The cases with a context string over 255 bytes check that every entry refuses
  it, and that a mu taken from such a context differs from the mu of the same bytes read as
  an empty context string and a longer message.
- C2SP CCTV (`ML-DSA/accumulated`, the README kept in `unittest/tools/cctv_data/mldsa/`): the
  accumulated test (seeds drawn from SHAKE128; every public key and deterministic signature of
  the empty message absorbed into a running SHAKE128), 100 iterations per set by default and
  10,000 with `SSF_MLDSA_UT_CCTV_ITERATIONS`, and, with `SSF_MLDSA_UT_CCTV_FIELD`, the
  exhaustive field-operation vector over every r in [0, q). All match the published hashes.

To keep the headers small, a key-generation vector is stored as its seed and the SHA-256
hashes of the expected keys, and a signing vector as the seed, the message and the SHA-256 hash
of the expected signature; verification vectors are stored whole. Before writing, each
generator rechecks every vector with `openssl` (the seed gives the file's keys; each signature
verifies or not as the file says) and stops on any disagreement. To regenerate, run the
generator with `python3` from `unittest/`.

When `SSF_CONFIG_HAVE_OPENSSL` is `1` the unit test also compares with OpenSSL's ML-DSA on 100
random cases per enabled set: the keys from a seed are identical, OpenSSL's deterministic
signature is identical to this module's, and each verifies the other's hedged signatures.

The public functions are also tested with: every signing entry against every other (one-shot,
from mu, in pieces with the message cut in different places); hedged signatures differing and
verifying; a simulated entropy failure; the attempt limit, lowered through a unit-test seam;
every refusal of [`SSFMLDSACheckSecretKey()`](#ssfmldsachecksecretkey), including keys whose
only fault is one coefficient out of range; wrong lengths; a key changed between Begin and
End; and counts, by size, of the workspaces wiped on each return path.

<a id="implementation-notes"></a>

### Implementation notes

For maintainers of `ssfmldsa.c`; callers need none of this.

- Arithmetic. A coefficient is an `int32_t`. `_SSFMLDSAMontReduce` is FIPS 204 Algorithm 49
  (a 2^-32 mod q, |result| < 2q for |a| <= 2^31 q); `_SSFMLDSAMontMul` multiplies with
  `SSF_CT_SMUL32`. `_SSFMLDSAReduce32` folds a = hi 2^23 + lo to lo + 8191 hi (2^23 = 2^13 - 1
  mod q), `_SSFMLDSAFreeze` gives the value in [0, q) and `_SSFMLDSACentre` the value in
  (-q/2, q/2]. The zeta table holds zeta^BitRev8(k) 2^32 mod q. The NTT is lazy: inputs below
  q in magnitude give outputs below 9q. The inverse NTT takes inputs below q in magnitude and
  ends with one Montgomery multiply by a constant that also removes the factor 2^-32 a product
  of two transformed polynomials carries.
- Rounding. Decompose avoids division: r1 = ((r >> 10) 2819) >> 19 for gamma2 = (q - 1) / 88
  and ((r >> 9) 16401) >> 24 for (q - 1) / 32, each followed by two mask corrections; the unit
  test checks every r in [0, q).
- The matrix A is never stored. `_SSFMLDSARejNTTMulAcc` samples the entry A[r][s] from
  SHAKE128(rho || s || r) and adds its product with a transformed polynomial to an accumulator
  as the coefficients come, reading the stream 48 bytes at a time.
- Verification (`_SSFMLDSAVerifyInternal`) holds three polynomials: the challenge, an
  accumulator and a work polynomial. For each row it adds A[i][j] o NTT(z[j]) over j, subtracts
  c o NTT(t1[i] 2^13), transforms back, applies the row's hints and absorbs the packed w1 into
  the hash that gives c~'. The hint is checked whole first (`_SSFMLDSAHintCheck`).
- Key generation (`_SSFMLDSAComputeT`) holds two polynomials and makes one row of t = A s1 +
  s2 at a time, sampling s1 again from rho' for each row (or unpacking it from a secret key,
  which is how [`SSFMLDSACheckSecretKey()`](#ssfmldsachecksecretkey) re-derives t). tr = H(pk)
  is absorbed row by row, so the public key need not be kept.
- Signing (`_SSFMLDSASignInternal`) holds k polynomials of w, the challenge and one work
  polynomial. Each attempt makes four passes: A, w by columns (y[j] expanded and transformed
  once, added into every row), then c~ and c; B, z[j] = y[j] + c s1[j] with y[j] expanded
  again, tested and packed into the signature buffer; C, r[i] = w[i] - c s2[i] in place of
  w[i], its low bits tested; D, c t0[i] tested and the hints written. s1, s2 and t0 are
  unpacked from the secret key each time they are used. Each test runs over its whole vector
  before the attempt is rejected, and the hint bytes are written with masks. The signature
  buffer holds parts of the last candidate until the next attempt writes over them, and is
  zeroed unless a signature is returned. The test ||c t0|| < gamma2 cannot fail for ML-DSA-65
  and ML-DSA-87 (tau 2^12 is below gamma2 there); it is kept because the standard has it.
- Functions only signing and key generation use are compiled only with
  `SSF_MLDSA_CONFIG_ENABLE_SIGN` (or for the unit test), so a verify-only build carries none
  of them.
- Early exits are only on public data: lengths, the hint and z checks of a signature, and the
  comparison of c~.

<a id="configuration"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Configuration

Options are in [`_opt/ssfmldsa_opt.h`](../../_opt/ssfmldsa_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_MLDSA_CONFIG_ENABLE_44` | `0` | `1` builds ML-DSA-44. |
| `SSF_MLDSA_CONFIG_ENABLE_65` | `1` | `1` builds ML-DSA-65. |
| `SSF_MLDSA_CONFIG_ENABLE_87` | `1` | `1` builds ML-DSA-87. |
| `SSF_MLDSA_CONFIG_ENABLE_SIGN` | `1` | `1` builds key generation, key expansion, the secret-key check and signing. `0` builds verification only and halves the module's flash. |

With all three sets `0`, `ssfmldsa.c` compiles to nothing and the functions are not declared.
Enabling any set requires `SSF_SHA3_CONFIG_ENABLE` to be `1`; otherwise the build stops with an
`#error`. Passing a disabled set to any function fails its `SSF_REQUIRE`.

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_MLDSA_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Each vector
source can be changed by defining its switch when compiling `ssfmldsa_ut.c`.

| Option | Default | What it runs |
|--------|---------|--------------|
| `SSF_MLDSA_UT_ACVP` | `1` | NIST ACVP vectors per enabled set: keyGen (25), sigGen (180), sigVer (45). |
| `SSF_MLDSA_UT_WYCHEPROOF` | `1` | Wycheproof verify (180 / 210 / 241) and sign (156 / 180 / 162) vectors per enabled set. |
| `SSF_MLDSA_UT_CCTV_ITERATIONS` | `100` | C2SP CCTV accumulated test iterations per enabled set: `100` or `10000` (about 100 times the work). |
| `SSF_MLDSA_UT_CCTV_FIELD` | `0` | `1` adds the C2SP CCTV exhaustive field-operation vector (every r in [0, q)). |

The spec-derived checks, the interface tests and the OpenSSL cross-check (when
`SSF_CONFIG_HAVE_OPENSSL` is `1`) always run. With the defaults the test takes about 5 seconds
on a PC.

<a id="resources"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.8–8.2 KB | — | 4.5–17.0 KB | — |

- **Levers:** `SSF_MLDSA_CONFIG_ENABLE_SIGN` and the three set switches in
  [Configuration](#configuration), and `SSF_SHA3_CONFIG_FAST_PERMUTATION` in ssfsha3
  ([Cost](#cost)). Flash is 3.8 KB verify-only and 8.0 to 8.2 KB with signing; the sets hardly
  change it (about 150 B between one set and all three).
- **Peak Stack**, bytes, by function and by the largest enabled set:

  | Function | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
  |----------|-----------|-----------|-----------|
  | `SSFMLDSAVerify()` | 4,456 | 4,456 | 4,456 |
  | `SSFMLDSAKeyGen()`, `SSFMLDSAExpandKey()` | 3,376 | 3,376 | 3,376 |
  | `SSFMLDSACheckSecretKey()` | 3,320 | 3,320 | 3,320 |
  | `SSFMLDSASign()` | 7,808 | 9,856 | 11,904 |
  | `SSFMLDSASignFromSeed()` | 10,392 | 13,912 | 16,824 |

  The other verify functions need up to 330 B less than `SSFMLDSAVerify()` and the other
  signing functions up to 340 B less than `SSFMLDSASign()`. A verify-only build peaks at
  4.5 KB; a build with signing peaks at the `SSFMLDSASignFromSeed()` figure of its largest
  set if that function is used, otherwise at the `SSFMLDSASign()` figure. The fast permutation
  adds 144 B to each (17.0 KB at most). Figures are measured by filling the stack with a pattern under
  qemu (`tools/sha3-cost/run.sh stack-mldsa`) and agree with the static call-graph figures to
  within 30 B.
- The caller also holds the keys and the signature (sizes under [Notes](#notes)) and, for a
  message given in pieces, an `SSFMLDSAContext_t` (288 B).
- On Cortex-M0+ flash is 4.0 KB verify-only and 8.5 to 8.7 KB with signing; the stack is
  within 32 B of the Cortex-M4 figures with the compact permutation and about 50 B above them
  with the fast one. Speed is in [Cost](#cost).

<a id="api-summary"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_MLDSA_N` | Constant | `256` — coefficients per polynomial |
| `SSF_MLDSA_Q` | Constant | `8380417` — the modulus q |
| <a id="ssf-mldsa-seed-size"></a>`SSF_MLDSA_SEED_SIZE` | Constant | `32` — bytes of the secret-key seed |
| <a id="ssf-mldsa-mu-size"></a>`SSF_MLDSA_MU_SIZE` | Constant | `64` — bytes of the message representative mu |
| `SSF_MLDSA_CTX_MAX_SIZE` | Constant | `255` — longest context string |
| `SSF_MLDSA_44_PK_SIZE` / `_65_` / `_87_` | Constant | `1312` / `1952` / `2592` — public-key bytes |
| `SSF_MLDSA_44_SK_SIZE` / `_65_` / `_87_` | Constant | `2560` / `4032` / `4896` — expanded secret-key bytes |
| `SSF_MLDSA_44_SIG_SIZE` / `_65_` / `_87_` | Constant | `2420` / `3309` / `4627` — signature bytes |
| `SSF_MLDSA_MAX_PK_SIZE` / `_SK_` / `_SIG_` | Constant | The largest of each over the [enabled](#configuration) sets |
| <a id="ssfmldsaparam-t"></a>`SSFMLDSAParam_t` | Enum | `SSF_MLDSA_PARAM_44`, `SSF_MLDSA_PARAM_65`, `SSF_MLDSA_PARAM_87` — the parameter set; only [enabled](#configuration) sets may be used |
| <a id="ssfmldsacontext-t"></a>`SSFMLDSAContext_t` | Struct | State of a message given in pieces; the caller owns the storage and must not read or change its fields |

<a id="functions"></a>

### Functions

Always built:

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-verify) | [`bool SSFMLDSAVerify(p, pk, pkLen, msgOpt, msgLen, ctxOpt, ctxLen, sig, sigLen)`](#ssfmldsaverify) | Verifies a signature over a whole message |
| [e.g.](#ex-verifybegin) | [`void SSFMLDSAVerifyBegin(context, p, pk, pkLen, ctxOpt, ctxLen)`](#ssfmldsaverifybegin) | Starts verifying a message given in pieces |
| [e.g.](#ex-verifybegin) | [`void SSFMLDSAUpdate(context, dataOpt, dataLen)`](#ssfmldsaupdate) | Adds a piece of the message (verifying or signing) |
| [e.g.](#ex-verifybegin) | [`bool SSFMLDSAVerifyEnd(context, pk, pkLen, sig, sigLen)`](#ssfmldsaverifyend) | Ends a verification |
| [e.g.](#ex-muend) | [`void SSFMLDSAMuEnd(context, mu[64])`](#ssfmldsamuend) | Ends a begun context by returning mu |
| [e.g.](#ex-muend) | [`bool SSFMLDSAVerifyMu(p, pk, pkLen, mu[64], sig, sigLen)`](#ssfmldsaverifymu) | Verifies a signature given mu |
| [e.g.](#ex-checkpublickey) | [`bool SSFMLDSACheckPublicKey(p, pk, pkLen)`](#ssfmldsacheckpublickey) | Checks a public key's length for the set |
| [e.g.](#ex-deinit) | [`void SSFMLDSADeInit(context)`](#ssfmldsadeinit) | Abandons a begun context |

With `SSF_MLDSA_CONFIG_ENABLE_SIGN` `1`:

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-keygen) | [`bool SSFMLDSAKeyGen(p, pk, pkSize, seed[32])`](#ssfmldsakeygen) | Generates a key pair: the public key and the 32-byte seed |
| [e.g.](#ex-expandkey) | [`void SSFMLDSAExpandKey(p, seed[32], pkOpt, pkSize, skOpt, skSize)`](#ssfmldsaexpandkey) | Expands a seed to the public key, the expanded secret key, or both |
| [e.g.](#ex-checksecretkey) | [`bool SSFMLDSACheckSecretKey(p, sk, skLen)`](#ssfmldsachecksecretkey) | Checks an expanded secret key for consistency |
| [e.g.](#ex-sign) | [`bool SSFMLDSASign(p, sk, skLen, msgOpt, msgLen, ctxOpt, ctxLen, sig, sigSize)`](#ssfmldsasign) | Signs a whole message, hedged |
| [e.g.](#ex-signdeterministic) | [`bool SSFMLDSASignDeterministic(p, sk, skLen, msgOpt, msgLen, ctxOpt, ctxLen, sig, sigSize)`](#ssfmldsasigndeterministic) | Signs a whole message, deterministic |
| [e.g.](#ex-signfromseed) | [`bool SSFMLDSASignFromSeed(p, seed[32], msgOpt, msgLen, ctxOpt, ctxLen, sig, sigSize)`](#ssfmldsasignfromseed) | Signs a whole message with the seed, hedged |
| [e.g.](#ex-signbegin) | [`void SSFMLDSASignBegin(context, p, sk, skLen, ctxOpt, ctxLen)`](#ssfmldsasignbegin) | Starts signing a message given in pieces |
| [e.g.](#ex-signbegin) | [`bool SSFMLDSASignEnd(context, sk, skLen, sig, sigSize)`](#ssfmldsasignend) | Ends a signature, hedged |
| [e.g.](#ex-signbegin) | [`bool SSFMLDSASignEndDeterministic(context, sk, skLen, sig, sigSize)`](#ssfmldsasignenddeterministic) | Ends a signature, deterministic |
| [e.g.](#ex-signmu) | [`bool SSFMLDSASignMu(p, sk, skLen, mu[64], sig, sigSize)`](#ssfmldsasignmu) | Signs mu, hedged |
| [e.g.](#ex-signmu) | [`bool SSFMLDSASignMuDeterministic(p, sk, skLen, mu[64], sig, sigSize)`](#ssfmldsasignmudeterministic) | Signs mu, deterministic |

<a id="usage-examples"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Usage Examples

<a id="ex-roundtrip"></a>

### Generate a key, sign, verify

Both sides in one place for illustration. The signer keeps only the 32-byte seed.

<!-- doccheck: body -->
```c
static const uint8_t msg[] = "firmware image 4.2.1";
uint8_t seed[SSF_MLDSA_SEED_SIZE];
uint8_t pk[SSF_MLDSA_65_PK_SIZE];
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

/* Signer, once: make a key pair, keep the seed secret, publish pk */
if (!SSFMLDSAKeyGen(SSF_MLDSA_PARAM_65, pk, sizeof(pk), seed)) return; /* No entropy */

/* Signer: sign with the seed and the empty context string */
if (!SSFMLDSASignFromSeed(SSF_MLDSA_PARAM_65, seed, msg, sizeof(msg) - 1u, NULL, 0, sig,
                          sizeof(sig)))
{
    return; /* No entropy */
}

/* Verifier: pk, the message and the signature */
if (SSFMLDSAVerify(SSF_MLDSA_PARAM_65, pk, sizeof(pk), msg, sizeof(msg) - 1u, NULL, 0, sig,
                   sizeof(sig)))
{
    /* The holder of the seed signed exactly this message */
}
SSFCryptSecureZero(seed, sizeof(seed));
```

<a id="ex-expanded"></a>

### Keeping the expanded key

A signer that signs often expands the seed once and keeps the expanded key in RAM; each
signature then skips the key expansion and needs 4 KB less stack (ML-DSA-65).

<!-- doccheck: body -->
```c
static uint8_t sk[SSF_MLDSA_65_SK_SIZE];    /* Secret: wipe when no longer needed */
static const uint8_t ctx[] = "example.com/update/v1";
static const uint8_t msg[] = "release notes";
uint8_t seed[SSF_MLDSA_SEED_SIZE];
uint8_t pk[SSF_MLDSA_65_PK_SIZE];
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

if (!SSFMLDSAKeyGen(SSF_MLDSA_PARAM_65, pk, sizeof(pk), seed)) return;

/* At start-up: expand the stored seed once */
SSFMLDSAExpandKey(SSF_MLDSA_PARAM_65, seed, NULL, 0, sk, sizeof(sk));
SSFCryptSecureZero(seed, sizeof(seed));

/* Each signature, here bound to a context string */
if (SSFMLDSASign(SSF_MLDSA_PARAM_65, sk, sizeof(sk), msg, sizeof(msg) - 1u, ctx,
                 sizeof(ctx) - 1u, sig, sizeof(sig)))
{
    /* The verifier must give the same context string */
    if (SSFMLDSAVerify(SSF_MLDSA_PARAM_65, pk, sizeof(pk), msg, sizeof(msg) - 1u, ctx,
                       sizeof(ctx) - 1u, sig, sizeof(sig)))
    {
        /* Valid */
    }
}
SSFCryptSecureZero(sk, sizeof(sk));
```

<a id="function-reference"></a>

## [↑](#ssfmldsa--ml-dsa-digital-signatures) Function Reference

In every function `p` must be an [enabled](#configuration) parameter set and every pointer
non-NULL (`SSF_REQUIRE`), except the `Opt` pointers, which may be `NULL` when their length is
`0`. Buffers the function writes are given with their `Size` (at least the set's size; only
that many bytes are written). Keys and signatures the function reads are given with their
`Len`, which must equal the set's size exactly, or the function returns `false`. A `ctxLen` over
255 also makes the function return `false` (a signing function with `sig` zeroed); the Begin
functions note it, so that their End returns `false` and a mu from
[`SSFMLDSAMuEnd()`](#ssfmldsamuend) belongs to no key.

<a id="ssfmldsaverify"></a>

### [↑](#functions) [`bool SSFMLDSAVerify()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAVerify(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen, const uint8_t *msgOpt,
                    size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                    size_t sigLen);
```

Verifies a signature over a whole message (ML-DSA.Verify, FIPS 204 Algorithm 3). All inputs
may come from an untrusted source.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `pk` | in | `const uint8_t *` | Public key. |
| `pkLen` | in | `size_t` | Length of `pk`. |
| `msgOpt` | in | `const uint8_t *` | The message; may be `NULL` when `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Length of the message. |
| `ctxOpt` | in | `const uint8_t *` | Context string; may be `NULL` when `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Length of the context string, 0 to 255. |
| `sig` | in | `const uint8_t *` | Signature. |
| `sigLen` | in | `size_t` | Length of `sig`. |

**Returns:** `true` if the signature is valid for this key, message and context string;
`false` otherwise, including a key or signature of the wrong length and a malformed signature.

<a id="ex-verify"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];      /* The signer's public key */
extern const uint8_t sig[SSF_MLDSA_65_SIG_SIZE];    /* Received */
static const uint8_t msg[] = "received message";

if (SSFMLDSAVerify(SSF_MLDSA_PARAM_65, pk, sizeof(pk), msg, sizeof(msg) - 1u, NULL, 0, sig,
                   sizeof(sig)))
{
    /* Accept the message */
}
```

---

<a id="ssfmldsaverifybegin"></a>

### [↑](#functions) [`void SSFMLDSAVerifyBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSAVerifyBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *pk,
                         size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen);
```

Starts verifying a message given in pieces. Follow with any number of
[`SSFMLDSAUpdate()`](#ssfmldsaupdate) calls and then [`SSFMLDSAVerifyEnd()`](#ssfmldsaverifyend),
[`SSFMLDSAMuEnd()`](#ssfmldsamuend) or [`SSFMLDSADeInit()`](#ssfmldsadeinit). The public key is
hashed here, because the message digest depends on it. A key of the wrong length or a context
string over 255 bytes is accepted here and makes `SSFMLDSAVerifyEnd()` return `false`; a mu
taken from such a context with `SSFMLDSAMuEnd()` belongs to no key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFMLDSAContext_t *` | Context to start; any earlier state is overwritten. |
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `pk` | in | `const uint8_t *` | Public key. |
| `pkLen` | in | `size_t` | Length of `pk`. |
| `ctxOpt` | in | `const uint8_t *` | Context string; may be `NULL` when `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Length of the context string, 0 to 255. |

**Returns:** Nothing.

<a id="ex-verifybegin"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
extern const uint8_t sig[SSF_MLDSA_65_SIG_SIZE];
extern size_t ReadNextBlock(uint8_t *buf, size_t size);   /* 0 at the end */
SSFMLDSAContext_t context;
uint8_t block[256];
size_t n;

SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
while ((n = ReadNextBlock(block, sizeof(block))) != 0u)
{
    SSFMLDSAUpdate(&context, block, n);
}
if (SSFMLDSAVerifyEnd(&context, pk, sizeof(pk), sig, sizeof(sig)))
{
    /* The whole stream is authentic */
}
```

---

<a id="ssfmldsaupdate"></a>

### [↑](#functions) [`void SSFMLDSAUpdate()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSAUpdate(SSFMLDSAContext_t *context, const uint8_t *dataOpt, size_t dataLen);
```

Adds the next piece of the message to a context begun with
[`SSFMLDSAVerifyBegin()`](#ssfmldsaverifybegin) or [`SSFMLDSASignBegin()`](#ssfmldsasignbegin).
The pieces may be cut anywhere; the result depends only on their concatenation.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | A begun context. |
| `dataOpt` | in | `const uint8_t *` | The piece; may be `NULL` when `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Length of the piece. |

**Returns:** Nothing.

**Example:** see [`SSFMLDSAVerifyBegin()`](#ex-verifybegin).

---

<a id="ssfmldsaverifyend"></a>

### [↑](#functions) [`bool SSFMLDSAVerifyEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAVerifyEnd(SSFMLDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                       const uint8_t *sig, size_t sigLen);
```

Ends a verification begun with [`SSFMLDSAVerifyBegin()`](#ssfmldsaverifybegin) and zeroes the
context. `pk` must be the key given at Begin.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | A context begun for verifying; zeroed on return. |
| `pk` | in | `const uint8_t *` | The public key given at Begin. |
| `pkLen` | in | `size_t` | Length of `pk`. |
| `sig` | in | `const uint8_t *` | Signature. |
| `sigLen` | in | `size_t` | Length of `sig`. |

**Returns:** `true` if the signature is valid; `false` otherwise, including a key that is not
the one given at Begin.

**Example:** see [`SSFMLDSAVerifyBegin()`](#ex-verifybegin).

---

<a id="ssfmldsamuend"></a>

### [↑](#functions) [`void SSFMLDSAMuEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSAMuEnd(SSFMLDSAContext_t *context, uint8_t mu[SSF_MLDSA_MU_SIZE]);
```

Ends a context begun for verifying or signing by returning the message representative mu, and
zeroes the context. mu can then be given to [`SSFMLDSAVerifyMu()`](#ssfmldsaverifymu) or
[`SSFMLDSASignMu()`](#ssfmldsasignmu), now or by another device that holds the key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | A begun context; zeroed on return. |
| `mu` | out | `uint8_t[64]` | The message representative. |

**Returns:** Nothing.

<a id="ex-muend"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
extern const uint8_t sig[SSF_MLDSA_65_SIG_SIZE];
static const uint8_t msg[] = "message";
SSFMLDSAContext_t context;
uint8_t mu[SSF_MLDSA_MU_SIZE];

/* Hash the message for this key ... */
SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
SSFMLDSAUpdate(&context, msg, sizeof(msg) - 1u);
SSFMLDSAMuEnd(&context, mu);

/* ... and verify from mu alone */
if (SSFMLDSAVerifyMu(SSF_MLDSA_PARAM_65, pk, sizeof(pk), mu, sig, sizeof(sig)))
{
    /* Valid */
}
```

---

<a id="ssfmldsaverifymu"></a>

### [↑](#functions) [`bool SSFMLDSAVerifyMu()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAVerifyMu(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                      const uint8_t mu[SSF_MLDSA_MU_SIZE], const uint8_t *sig, size_t sigLen);
```

Verifies a signature given the message representative mu in place of the message (the
"external mu" option of FIPS 204 Algorithm 7 line 6). mu must have been computed with this
public key ([Notes](#notes)); the function cannot tell if it was not, and then returns `false`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `pk` | in | `const uint8_t *` | Public key. |
| `pkLen` | in | `size_t` | Length of `pk`. |
| `mu` | in | `const uint8_t[64]` | The message representative. |
| `sig` | in | `const uint8_t *` | Signature. |
| `sigLen` | in | `size_t` | Length of `sig`. |

**Returns:** `true` if the signature is valid for this key and mu; `false` otherwise.

**Example:** see [`SSFMLDSAMuEnd()`](#ex-muend).

---

<a id="ssfmldsacheckpublickey"></a>

### [↑](#functions) [`bool SSFMLDSACheckPublicKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSACheckPublicKey(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen);
```

Checks that a public key has the set's length, the only check FIPS 204 defines for a public
key (every byte string of that length decodes to a key). It cannot tell whether the key
belongs to anyone; that is what a certificate is for.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `pk` | in | `const uint8_t *` | Public key. |
| `pkLen` | in | `size_t` | Length of `pk`. |

**Returns:** `true` if `pkLen` is the set's public-key size.

<a id="ex-checkpublickey"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t *receivedKey;
extern size_t receivedKeyLen;

if (!SSFMLDSACheckPublicKey(SSF_MLDSA_PARAM_65, receivedKey, receivedKeyLen))
{
    /* Not an ML-DSA-65 public key */
}
```

---

<a id="ssfmldsadeinit"></a>

### [↑](#functions) [`void SSFMLDSADeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSADeInit(SSFMLDSAContext_t *context);
```

Abandons a begun context without finishing it and zeroes it. Do not call it after an End
function or [`SSFMLDSAMuEnd()`](#ssfmldsamuend): they have already zeroed the context, and a
context that is not begun fails the `SSF_REQUIRE`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | A begun context; zeroed on return. |

**Returns:** Nothing.

<a id="ex-deinit"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
extern bool transferFailed;
SSFMLDSAContext_t context;

SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
if (transferFailed)
{
    SSFMLDSADeInit(&context);   /* The message never completed */
}
```

---

<a id="ssfmldsakeygen"></a>

### [↑](#functions) [`bool SSFMLDSAKeyGen()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSAKeyGen(SSFMLDSAParam_t p, uint8_t *pk, size_t pkSize,
                    uint8_t seed[SSF_MLDSA_SEED_SIZE]);
```

Generates a new key pair (ML-DSA.KeyGen, FIPS 204 Algorithm 1). Draws the 32-byte seed from
`SSFPortGetEntropy()` and computes the public key from it. The seed is the secret key in its
compact form ([Key forms](#key-forms)): keep it secret, sign with
[`SSFMLDSASignFromSeed()`](#ssfmldsasignfromseed), or expand it with
[`SSFMLDSAExpandKey()`](#ssfmldsaexpandkey).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `pk` | out | `uint8_t *` | Public key, `SSF_MLDSA_<n>_PK_SIZE` bytes. |
| `pkSize` | in | `size_t` | Size of `pk`; at least the set's public-key size. |
| `seed` | out | `uint8_t[32]` | The seed. Secret: protect it as a secret key and wipe it when done. |

**Returns:** `true` on success; `false`, with `pk` and `seed` zeroed, if the entropy source
fails.

<a id="ex-keygen"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t pk[SSF_MLDSA_65_PK_SIZE];
uint8_t seed[SSF_MLDSA_SEED_SIZE];

if (SSFMLDSAKeyGen(SSF_MLDSA_PARAM_65, pk, sizeof(pk), seed))
{
    /* Store seed in secure storage; publish pk */
}
else
{
    /* No entropy: port SSFPortGetEntropy() to a TRNG */
}
```

---

<a id="ssfmldsaexpandkey"></a>

### [↑](#functions) [`void SSFMLDSAExpandKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSAExpandKey(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                       uint8_t *pkOpt, size_t pkSize, uint8_t *skOpt, size_t skSize);
```

Expands a seed to its public key, its expanded secret key, or both (ML-DSA.KeyGen_internal,
FIPS 204 Algorithm 6). The same seed always gives the same keys, so this also recovers the
public key of a stored seed and imports a seed generated elsewhere. At least one of `pkOpt`
and `skOpt` must be given.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `seed` | in | `const uint8_t[32]` | The seed. |
| `pkOpt` | out | `uint8_t *` | Public key, or `NULL` to leave it out. |
| `pkSize` | in | `size_t` | Size of `pkOpt`; at least the set's public-key size when `pkOpt` is given. |
| `skOpt` | out | `uint8_t *` | Expanded secret key, or `NULL` to leave it out. Secret. |
| `skSize` | in | `size_t` | Size of `skOpt`; at least the set's secret-key size when `skOpt` is given. |

**Returns:** Nothing.

<a id="ex-expandkey"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t storedSeed[SSF_MLDSA_SEED_SIZE];
uint8_t pk[SSF_MLDSA_87_PK_SIZE];

/* The public key that belongs to a stored seed */
SSFMLDSAExpandKey(SSF_MLDSA_PARAM_87, storedSeed, pk, sizeof(pk), NULL, 0);
```

---

<a id="ssfmldsachecksecretkey"></a>

### [↑](#functions) [`bool SSFMLDSACheckSecretKey()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSACheckSecretKey(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen);
```

Checks an expanded secret key that came from outside (a file, another library): its length,
that every coefficient of s1 and s2 is in range, and that the stored t0 and public-key hash
are the ones its own rho, s1 and s2 give. It costs about as much as a key generation. It
cannot check the key's K field, for which every value is valid, and a key that passes may
still not be the key it is claimed to be. The signing functions make the range check
themselves and refuse a key that fails it; they do not make the consistency check.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `sk` | in | `const uint8_t *` | Expanded secret key. |
| `skLen` | in | `size_t` | Length of `sk`. |

**Returns:** `true` if the key is well formed and consistent; `false` otherwise.

<a id="ex-checksecretkey"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t *importedKey;
extern size_t importedKeyLen;

if (!SSFMLDSACheckSecretKey(SSF_MLDSA_PARAM_65, importedKey, importedKeyLen))
{
    /* Damaged or not an ML-DSA-65 secret key: do not use it */
}
```

---

<a id="ssfmldsasign"></a>

### [↑](#functions) [`bool SSFMLDSASign()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASign(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen, const uint8_t *msgOpt,
                  size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, uint8_t *sig,
                  size_t sigSize);
```

Signs a whole message with an expanded secret key, hedged (ML-DSA.Sign, FIPS 204 Algorithm 2):
32 bytes from `SSFPortGetEntropy()` are mixed into the signature, so signing the same message
again gives a different, equally valid signature.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `sk` | in | `const uint8_t *` | Expanded secret key. |
| `skLen` | in | `size_t` | Length of `sk`. |
| `msgOpt` | in | `const uint8_t *` | The message; may be `NULL` when `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Length of the message. |
| `ctxOpt` | in | `const uint8_t *` | Context string; may be `NULL` when `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Length of the context string, 0 to 255. |
| `sig` | out | `uint8_t *` | Signature, `SSF_MLDSA_<n>_SIG_SIZE` bytes. |
| `sigSize` | in | `size_t` | Size of `sig`; at least the set's signature size. |

**Returns:** `true` on success; `false`, with `sig` zeroed, if `skLen` is wrong, the key's s1
or s2 is out of range, the entropy source fails, or (never in practice) the attempt limit is
reached.

<a id="ex-sign"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];      /* From SSFMLDSAExpandKey() */
static const uint8_t msg[] = "message to sign";
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

if (SSFMLDSASign(SSF_MLDSA_PARAM_65, sk, sizeof(sk), msg, sizeof(msg) - 1u, NULL, 0, sig,
                 sizeof(sig)))
{
    /* Send msg and sig */
}
```

---

<a id="ssfmldsasigndeterministic"></a>

### [↑](#functions) [`bool SSFMLDSASignDeterministic()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                               const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                               size_t ctxLen, uint8_t *sig, size_t sigSize);
```

As [`SSFMLDSASign()`](#ssfmldsasign), without fresh randomness (the deterministic variant of
FIPS 204 Algorithm 2): the same key, message and context string always give the same
signature, and no entropy source is needed. Prefer the hedged function unless the device has
no entropy at signing time or reproducible signatures are required ([Notes](#notes)).

The parameters are those of [`SSFMLDSASign()`](#ssfmldsasign).

**Returns:** `true` on success; `false`, with `sig` zeroed, if `skLen` is wrong, the key's s1
or s2 is out of range, or (never in practice) the attempt limit is reached.

<a id="ex-signdeterministic"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];
static const uint8_t msg[] = "message to sign";
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

if (SSFMLDSASignDeterministic(SSF_MLDSA_PARAM_65, sk, sizeof(sk), msg, sizeof(msg) - 1u, NULL,
                              0, sig, sizeof(sig)))
{
    /* The same sig every time for this key and message */
}
```

---

<a id="ssfmldsasignfromseed"></a>

### [↑](#functions) [`bool SSFMLDSASignFromSeed()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignFromSeed(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                          const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                          size_t ctxLen, uint8_t *sig, size_t sigSize);
```

Signs a whole message with the 32-byte seed, hedged. The expanded key is made on the stack,
used and wiped, so the device stores only the seed; this costs one key expansion per
signature and the expanded key's size in stack ([Key forms](#key-forms),
[Resources](#resources)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `seed` | in | `const uint8_t[32]` | The seed from [`SSFMLDSAKeyGen()`](#ssfmldsakeygen). |
| `msgOpt` | in | `const uint8_t *` | The message; may be `NULL` when `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Length of the message. |
| `ctxOpt` | in | `const uint8_t *` | Context string; may be `NULL` when `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Length of the context string, 0 to 255. |
| `sig` | out | `uint8_t *` | Signature, `SSF_MLDSA_<n>_SIG_SIZE` bytes. |
| `sigSize` | in | `size_t` | Size of `sig`; at least the set's signature size. |

**Returns:** `true` on success; `false`, with `sig` zeroed, if the entropy source fails or
(never in practice) the attempt limit is reached.

<a id="ex-signfromseed"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t seed[SSF_MLDSA_SEED_SIZE];     /* From secure storage */
static const uint8_t msg[] = "message to sign";
uint8_t sig[SSF_MLDSA_87_SIG_SIZE];

if (SSFMLDSASignFromSeed(SSF_MLDSA_PARAM_87, seed, msg, sizeof(msg) - 1u, NULL, 0, sig,
                         sizeof(sig)))
{
    /* Send msg and sig */
}
```

---

<a id="ssfmldsasignbegin"></a>

### [↑](#functions) [`void SSFMLDSASignBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
void SSFMLDSASignBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *sk,
                       size_t skLen, const uint8_t *ctxOpt, size_t ctxLen);
```

Starts signing a message given in pieces. Follow with any number of
[`SSFMLDSAUpdate()`](#ssfmldsaupdate) calls and then [`SSFMLDSASignEnd()`](#ssfmldsasignend),
[`SSFMLDSASignEndDeterministic()`](#ssfmldsasignenddeterministic),
[`SSFMLDSAMuEnd()`](#ssfmldsamuend) or [`SSFMLDSADeInit()`](#ssfmldsadeinit). Only the
public-key hash stored in the secret key is read here. A key of the wrong length or a context
string over 255 bytes is accepted here and makes the End function return `false`; a mu taken
from such a context with `SSFMLDSAMuEnd()` belongs to no key, so check the lengths first when
using that path.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFMLDSAContext_t *` | Context to start; any earlier state is overwritten. |
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `sk` | in | `const uint8_t *` | Expanded secret key. |
| `skLen` | in | `size_t` | Length of `sk`. |
| `ctxOpt` | in | `const uint8_t *` | Context string; may be `NULL` when `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Length of the context string, 0 to 255. |

**Returns:** Nothing.

<a id="ex-signbegin"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];
extern size_t ReadNextBlock(uint8_t *buf, size_t size);   /* 0 at the end */
SSFMLDSAContext_t context;
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];
uint8_t block[256];
size_t n;

SSFMLDSASignBegin(&context, SSF_MLDSA_PARAM_65, sk, sizeof(sk), NULL, 0);
while ((n = ReadNextBlock(block, sizeof(block))) != 0u)
{
    SSFMLDSAUpdate(&context, block, n);
}
if (SSFMLDSASignEnd(&context, sk, sizeof(sk), sig, sizeof(sig)))
{
    /* sig signs the whole stream */
}
```

---

<a id="ssfmldsasignend"></a>

### [↑](#functions) [`bool SSFMLDSASignEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignEnd(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen, uint8_t *sig,
                     size_t sigSize);
```

Ends a signature begun with [`SSFMLDSASignBegin()`](#ssfmldsasignbegin), hedged, and zeroes
the context. `sk` must be the key given at Begin.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFMLDSAContext_t *` | A context begun for signing; zeroed on return. |
| `sk` | in | `const uint8_t *` | The expanded secret key given at Begin. |
| `skLen` | in | `size_t` | Length of `sk`. |
| `sig` | out | `uint8_t *` | Signature, `SSF_MLDSA_<n>_SIG_SIZE` bytes. |
| `sigSize` | in | `size_t` | Size of `sig`; at least the set's signature size. |

**Returns:** `true` on success; `false`, with `sig` zeroed, as
[`SSFMLDSASign()`](#ssfmldsasign) and also if the key is not the one given at Begin.

**Example:** see [`SSFMLDSASignBegin()`](#ex-signbegin).

---

<a id="ssfmldsasignenddeterministic"></a>

### [↑](#functions) [`bool SSFMLDSASignEndDeterministic()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignEndDeterministic(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen,
                                  uint8_t *sig, size_t sigSize);
```

As [`SSFMLDSASignEnd()`](#ssfmldsasignend), deterministic: the signature is the one
[`SSFMLDSASignDeterministic()`](#ssfmldsasigndeterministic) gives for the whole message, and no
entropy is needed. The parameters are those of [`SSFMLDSASignEnd()`](#ssfmldsasignend).

**Returns:** `true` on success; `false`, with `sig` zeroed, as
[`SSFMLDSASignDeterministic()`](#ssfmldsasigndeterministic) and also if the key is not the one
given at Begin.

**Example:** see [`SSFMLDSASignBegin()`](#ex-signbegin), with this function in place of
`SSFMLDSASignEnd()`.

---

<a id="ssfmldsasignmu"></a>

### [↑](#functions) [`bool SSFMLDSASignMu()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignMu(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                    const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sig, size_t sigSize);
```

Signs the message representative mu in place of the message, hedged (the "external mu" option
of FIPS 204 Algorithm 7 line 6). For a signer that holds the key but not the message: the
message is hashed elsewhere, with this key's public key ([Notes](#notes)), and only the 64
bytes of mu are passed in. The function cannot check that mu was computed for this key; a
signature over a mu made for another key verifies under neither.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFMLDSAParam_t` | Parameter set. |
| `sk` | in | `const uint8_t *` | Expanded secret key. |
| `skLen` | in | `size_t` | Length of `sk`. |
| `mu` | in | `const uint8_t[64]` | The message representative. |
| `sig` | out | `uint8_t *` | Signature, `SSF_MLDSA_<n>_SIG_SIZE` bytes. |
| `sigSize` | in | `size_t` | Size of `sig`; at least the set's signature size. |

**Returns:** as [`SSFMLDSASign()`](#ssfmldsasign).

<a id="ex-signmu"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t sk[SSF_MLDSA_65_SK_SIZE];
extern const uint8_t pk[SSF_MLDSA_65_PK_SIZE];
static const uint8_t msg[] = "message";
SSFMLDSAContext_t context;
uint8_t mu[SSF_MLDSA_MU_SIZE];
uint8_t sig[SSF_MLDSA_65_SIG_SIZE];

/* Anyone with the public key can compute mu ... */
SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_65, pk, sizeof(pk), NULL, 0);
SSFMLDSAUpdate(&context, msg, sizeof(msg) - 1u);
SSFMLDSAMuEnd(&context, mu);

/* ... and the holder of the secret key signs it */
if (SSFMLDSASignMu(SSF_MLDSA_PARAM_65, sk, sizeof(sk), mu, sig, sizeof(sig)))
{
    /* sig verifies with SSFMLDSAVerify() over msg */
}
```

---

<a id="ssfmldsasignmudeterministic"></a>

### [↑](#functions) [`bool SSFMLDSASignMuDeterministic()`](#functions)

<!-- doccheck: skip the prototype from ssfmldsa.h, shown for reference -->
```c
bool SSFMLDSASignMuDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                                 const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sig,
                                 size_t sigSize);
```

As [`SSFMLDSASignMu()`](#ssfmldsasignmu), deterministic. The parameters are those of
[`SSFMLDSASignMu()`](#ssfmldsasignmu).

**Returns:** as [`SSFMLDSASignDeterministic()`](#ssfmldsasigndeterministic).

**Example:** see [`SSFMLDSASignMu()`](#ex-signmu), with this function in place of
`SSFMLDSASignMu()`.
