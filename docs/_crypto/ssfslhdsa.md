# ssfslhdsa — SLH-DSA signature verification

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

SLH-DSA (FIPS 205), the stateless hash-based digital signature algorithm derived from
SPHINCS+, for its twelve parameter sets: SLH-DSA-SHA2-128s, -128f, -192s, -192f, -256s, -256f
and the same six with SHAKE. Its security rests only on the hash function, so it is believed to
resist quantum computers, which break ECDSA, Ed25519 and RSA. That conservative basis makes it
a common choice for firmware and update images and for long-lived root keys.

This module implements FIPS 205 verification only: the pure SLH-DSA scheme with a context
string (slh_verify, Algorithm 24). It does not generate keys or sign. Signatures come from a
signer elsewhere (an HSM, a build server, OpenSSL). HashSLH-DSA (the pre-hash variant, section
10.2) and the SP 800-230 "-24" sets are not implemented.

The module is written from the FIPS 205 text alone; no code from another implementation was
used. Other implementations serve only as black-box test oracles, and published test vectors
are one part of the validation, not all of it (see [Test data](#test-data)).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<!-- doccheck: include ssfslhdsa.h -->

<a id="dependencies"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfsha2`](ssfsha2.md): required for the SHA2 sets (SHA-256, and SHA-512 in security
  categories 3 and 5).
- [`ssfsha3`](ssfsha3.md): required for the SHAKE sets (SHAKE256).
- [`ssfcrypt`](ssfcrypt.md) (`SSFCryptSecureZero`)

<a id="notes"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Notes

- Parameter sets (FIPS 205 Table 2), sizes in bytes. The SHA2 and SHAKE set of the same name
  have the same sizes:

  | Set | Category | n | h | d | h' | a | k | Public key | Signature |
  |-----|----------|---|---|---|----|---|---|------------|-----------|
  | 128s | 1 | 16 | 63 | 7 | 9 | 12 | 14 | 32 | 7,856 |
  | 128f | 1 | 16 | 66 | 22 | 3 | 6 | 33 | 32 | 17,088 |
  | 192s | 3 | 24 | 63 | 7 | 9 | 14 | 17 | 48 | 16,224 |
  | 192f | 3 | 24 | 66 | 22 | 3 | 8 | 33 | 48 | 35,664 |
  | 256s | 5 | 32 | 64 | 8 | 8 | 14 | 22 | 64 | 29,792 |
  | 256f | 5 | 32 | 68 | 17 | 4 | 9 | 35 | 64 | 49,856 |

  Category 1 is comparable to AES-128, 3 to AES-192, 5 to AES-256. The set is usually chosen
  by the signer or by a standard that names one; CNSA 2.0 does not list SLH-DSA (for firmware
  it names LMS and XMSS, [ssflms](ssflms.md)). The "s" (small) sets have shorter signatures and
  are faster to verify; the "f" (fast) sets are faster to sign. Signer and verifier must use
  the same set; nothing in a raw key or signature identifies it (a certificate's algorithm
  identifier does).
- The public key is PK.seed || PK.root. Every pair of byte strings of the right length is a
  public key, so [`SSFSLHDSACheckPublicKey()`](#ssfslhdsacheckpublickey) checks only the
  length. A signature is R, then the FORS signature, then the hypertree signature; one of the
  wrong length is rejected before any hashing.
- Context string. FIPS 205 lets the signer bind a context string of 0 to 255 bytes into the
  signature; the verifier must give the same one. Use an empty one unless a protocol defines
  it. A context string over 255 bytes is refused (`false`), as Algorithm 24 writes it.
- Streaming. [`SSFSLHDSAVerifyBegin()`](#ssfslhdsaverifybegin) takes the key and the
  signature, because H_msg starts with R and the key; the message then follows in pieces of
  any size. [`SSFSLHDSAVerifyEnd()`](#ssfslhdsaverifyend) is given the key and signature again
  and returns `false` unless the key and R are the ones Begin saw, so a signature cannot be
  swapped between Begin and End. The rest of the signature is read only at End.
- Wiping. FIPS 205 section 3.1 asks that intermediate values be destroyed after use. On every
  return path this module zeroes its own buffers holding inputs, nodes or digests, its hash
  states and the context (`SSFCryptSecureZero`); the unit test counts the wipes by size on
  each path. Loop indices and the tree and leaf indices are not wiped, and the SHA-2
  compression in [ssfsha2](ssfsha2.md) wipes its message schedule but not its working
  variables, which can stay in its stack frame. Verification
  handles only public data, so it is not written to run in constant time: the result, and the
  time a refusal takes, depend on the signature. The final comparison with PK.root is a plain
  `memcmp`.
- Standard and certification. The module implements FIPS 205 exactly, with none of the
  SPHINCS+ round-3 variants ("robust", the round-3 address and message hashing) and no
  parameter changes. This document makes no statement about patents; a commercial product
  should have its own legal review. Implementing FIPS 205 does not make a product "FIPS
  validated"; that needs separate CAVP / CMVP certification.

<a id="cost"></a>

### Cost

Flash and stack are in [Resources](#resources). Speed of one verification, in millions of
instructions; the SHAKE cells with `ssfsha3`'s default compact permutation, then its fast one
(`SSF_SHA3_CONFIG_FAST_PERMUTATION` 1, [ssfsha3 Cost](ssfsha3.md#cost)):

| Set | SHA2, Thumb-2 | SHAKE, Thumb-2 | SHA2, ARMv6-M | SHAKE, ARMv6-M |
|-----|---------------|----------------|---------------|----------------|
| 128s | 12.7 | 65.4 / 29.8 | 20.1 | 101.7 / 52.6 |
| 128f | 37.7 | 178.1 / 81.2 | 59.6 | 277.1 / 143.1 |
| 192s | 22.6 | 98.8 / 45.2 | 35.2 | 153.8 / 79.6 |
| 192f | 61.0 | 272.9 / 124.8 | 95.5 | 424.8 / 219.8 |
| 256s | 32.5 | 139.8 / 64.1 | 50.5 | 217.7 / 112.9 |
| 256f | 61.2 | 281.0 / 128.7 | 95.4 | 437.4 / 226.8 |

On x86-64 (gcc `-O2`, time on a desktop CPU), microseconds per verification; SHAKE compact /
fast:

| Set | SHA2 | SHAKE |
|-----|------|-------|
| 128s | 353 | 1,771 / 407 |
| 128f | 1,047 | 4,815 / 1,107 |
| 192s | 525 | 2,680 / 620 |
| 192f | 1,521 | 7,368 / 1,705 |
| 256s | 779 | 3,779 / 884 |
| 256f | 1,535 | 7,578 / 1,765 |

Instructions were counted under qemu-arm, gcc `-Os`, with the module built for Cortex-M4 (the
Thumb-2 rows) and for Cortex-M0+ (the ARMv6-M rows), verifying one ACVP sigGen signature of
each set; `tools/sha3-cost/run.sh arm-slhdsa` and `x86-slhdsa` reproduce these tables.
Instructions are not cycles, but on Cortex-M4 most of these take one cycle: an
SLH-DSA-SHA2-128s verification is of the order of 75 ms at 168 MHz, about one ECDSA P-256
verification in [ssfecdsa](ssfecdsa.md) (15.6 M instructions), and SLH-DSA-SHAKE-256f takes
1.7 s with the compact permutation and 0.8 s with the fast one.

A verification is a fixed amount of hashing, about the same for every signature of a set
(the WOTS+ chains run 7.5 steps on average): about 2,100 to 9,300 hash calls. Almost all of the
time is in [ssfsha2](ssfsha2.md) or [ssfsha3](ssfsha3.md). On Cortex-M a SHAKE set costs
four to five times the SHA2 set of the same size with the compact Keccak permutation and about
twice with the fast one; where SHAKE runs often, the fast form (about 1 KB more flash in
ssfsha3) halves its cost. The "s" sets verify two to three times faster than the "f" sets.

<a id="test-data"></a>

### Test data

The unit test checks each part against its FIPS 205 definition, written out again in the test:
the set table against Table 2 and the sizes derived from it; ADRS and every setter, and ADRS^c;
base_2b and the WOTS+ checksum digits; F, H, T_l and H_msg of each family and category
(including the PK.seed block padding, SHA-512 in categories 3 and 5, and MGF1 to m bytes); the
chain function and wots_pkFromSig against a step-by-step transcription.

Public vectors, kept xz-compressed and unmodified under `unittest/tools/acvp_data/slhdsa/`:
NIST ACVP (ACVP-Server `gen-val/json-files`) SLH-DSA-sigVer-FIPS205 and
SLH-DSA-sigGen-FIPS205-tr1. `unittest/tools/gen_acvp_slhdsa.py` (Python 3, standard library,
and the `openssl` command-line tool, OpenSSL 3.5 or later) writes
[`acvp_slhdsa.h`](../../unittest/_crypto/acvp_slhdsa.h) with nine tests per set: from sigVer,
one pure test for each of its seven reasons (a valid signature and six kinds of damage) and the
valid internal test (M' given, through a unit-test seam); from sigGen, one deterministic
signature that must verify. The pre-hash groups and the "-24" sets are left out. Before
writing, every stored test is rechecked with `openssl` and the generator stops on any
disagreement. With `--full` it writes every pure and internal test (56 per set, 672 in all) to
`unittest/build/acvp_slhdsa_full.h`, not committed, which `SSF_SLHDSA_UT_ACVP_FULL` runs.

When `SSF_CONFIG_HAVE_OPENSSL` is `1` and OpenSSL is 3.5 or later, the unit test also verifies
fresh OpenSSL keys and signatures for every enabled set: 3 keys of 2 signatures for each "s"
set and 10 for each "f" set, with context strings of 0, 1 and 255 bytes, messages of 0 to 1,000
bytes and a 1 MB message for one set of each family; each signature is also verified with one
random bit changed, which must fail.

The public functions are also tested with: refusals for a change to R, a FORS secret value and
path node, a WOTS+ chain value and XMSS path node of the first and last layer, every byte of
the public key, the ends of the message and of the context string, every byte of the PK.root
used in the final comparison, and wrong lengths and sets; the stream with six chunkings, and a
key, R or other signature bytes changed between Begin and End; and counts, by size, of the
buffers wiped on each return path. Twenty-two deliberate defects, one per FIPS 205 step that
could be got wrong, are each caught. A libFuzzer harness
([`fuzz_slhdsa`](../../unittest/tools/fuzz/README.md)) compares verification with OpenSSL's on
damaged signatures and keys and fuzzes the stream.

<a id="implementation-notes"></a>

### Implementation notes

- No signature is held whole: each part is read from the caller's buffer once, in order. The
  WOTS+ chain ends and the FORS roots are fed into their T_l hash as they are made, so no
  len x n or k x n buffer exists.
- The SHA2 sets hash PK.seed padded to a full block first in every F, H and T_l call; the
  module does that once per verification and copies the hash state (one SHA-256 state, and one
  SHA-512 state in categories 3 and 5).
- The hash state that H_msg used is free once the message digest is out, so the FORS and
  WOTS+ T_l hashes and the MGF1 calls reuse it; that keeps one hash state off the stack.
- The public functions check the set and every length and pointer. The inner helpers trust
  their callers: the larger ones repeat some pointer checks, the hash-layer helpers check
  nothing.

<a id="configuration"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Configuration

Options are in [`_opt/ssfslhdsa_opt.h`](../../_opt/ssfslhdsa_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_SLHDSA_CONFIG_ENABLE_SHA2` | `1` | `1` builds the six SHA2 sets; needs `ssfsha2`. |
| `SSF_SLHDSA_CONFIG_ENABLE_SHAKE` | `1` | `1` builds the six SHAKE sets; needs `SSF_SHA3_CONFIG_ENABLE` `1`, otherwise the build stops with an `#error`. |

With both `0`, `ssfslhdsa.c` compiles to nothing and the functions are not declared. All
twelve set names are always defined; passing a set of a family that is not built fails its
`SSF_REQUIRE`. The sizes of a set do not change what is built: one family builds all six of
its sets.

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_SLHDSA_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Each
switch can be changed by defining it when compiling `ssfslhdsa_ut.c`.

| Option | Default | What it runs |
|--------|---------|--------------|
| `SSF_SLHDSA_UT_ACVP` | `1` | The stored NIST ACVP tests, 9 per enabled set. |
| `SSF_SLHDSA_UT_ACVP_FULL` | `0` | `1` adds every pure and internal ACVP test from `unittest/build/acvp_slhdsa_full.h` (write it first with `gen_acvp_slhdsa.py --full`). |
| `SSF_SLHDSA_UT_ORACLE` | `1` | The OpenSSL comparison, when `SSF_CONFIG_HAVE_OPENSSL` is `1` and OpenSSL is 3.5 or later. |
| `SSF_SLHDSA_UT_ORACLE_SCALE` | `1` | Multiplies the OpenSSL comparison's key counts. |

The spec-derived checks and the interface tests always run. With the defaults the test takes
about 21 seconds on a PC, 18 of them OpenSSL signing; about 4 seconds without the OpenSSL
comparison.

<a id="resources"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.9–3.0 KB | — | 2.5 KB | — |

- **Levers:** the two family switches in [Configuration](#configuration), and
  `SSF_SHA3_CONFIG_FAST_PERMUTATION` in ssfsha3 for speed ([Cost](#cost)). Flash is 2.9 KB
  with the SHA2 family alone, 2.3 KB with SHAKE alone and 3.0 KB with both.
- **Peak Stack**, bytes, painted under qemu (`tools/sha3-cost/run.sh stack-slhdsa`):

  | Function | SHA2-128s/f | SHA2-192s/f, 256s/f | SHAKE, every set |
  |----------|-------------|---------------------|------------------|
  | `SSFSLHDSAVerify()` | 2,008 | 2,536 | 1,776 |
  | `SSFSLHDSAVerifyEnd()` | 1,608 | 2,136 | 1,376 |
  | `SSFSLHDSAVerifyBegin()`, `SSFSLHDSAVerifyUpdate()` | 496 | 960 | 288 |
  | `SSFSLHDSACheckPublicKey()`, the size functions | under 64 | under 64 | under 64 |

  Begin and Update reach these figures when a hash block is compressed. Most of the peak is
  the hash functions' own frames: one SHA-512 block takes 800 B in ssfsha2, one SHA-256 block
  336 B. A build with both families peaks at the SHA2 figure of the largest set it uses. The
  static call-graph figure of the README row (2,512 B) is within 30 B of the painted one.
- The caller also holds the key and the signature (sizes under [Notes](#notes)) and, for a
  message given in pieces, an `SSFSLHDSAContext_t` (336 B; 328 B with the SHAKE family
  alone).
- On Cortex-M0+ flash is 3.0 KB with the SHA2 family alone, 2.4 KB with SHAKE alone and 3.1
  KB with both; the stack is within 40 B of the Cortex-M4 figures. Speed is in [Cost](#cost).

<a id="api-summary"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_SLHDSA_CTX_MAX_SIZE` | Constant | `255` — longest context string |
| `SSF_SLHDSA_SHA2_128S_PK_SIZE` ... `SSF_SLHDSA_SHAKE_256F_PK_SIZE` | Constant | `32` / `48` / `64` — public-key bytes of each set |
| `SSF_SLHDSA_SHA2_128S_SIG_SIZE` ... `SSF_SLHDSA_SHAKE_256F_SIG_SIZE` | Constant | `7856` ... `49856` — signature bytes of each set ([Notes](#notes)) |
| `SSF_SLHDSA_PK_SIZE_MAX` / `SSF_SLHDSA_SIG_SIZE_MAX` | Constant | `64` / `49856` — the largest of each |
| <a id="ssfslhdsaparam-t"></a>`SSFSLHDSAParam_t` | Enum | `SSF_SLHDSA_PARAM_SHA2_128S`, `_SHA2_128F`, `_SHA2_192S`, `_SHA2_192F`, `_SHA2_256S`, `_SHA2_256F`, `_SHAKE_128S` ... `_SHAKE_256F` — the parameter set; only sets of an [enabled](#configuration) family may be used |
| <a id="ssfslhdsacontext-t"></a>`SSFSLHDSAContext_t` | Struct | State of a message given in pieces; the caller owns the storage, zeroes it before its first Begin, and must not read or change its fields |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-verify) | [`bool SSFSLHDSAVerify(p, pk, pkLen, msgOpt, msgLen, ctxOpt, ctxLen, sig, sigLen)`](#ssfslhdsaverify) | Verifies a signature over a whole message |
| [e.g.](#ex-verifybegin) | [`bool SSFSLHDSAVerifyBegin(context, p, pk, pkLen, ctxOpt, ctxLen, sig, sigLen)`](#ssfslhdsaverifybegin) | Starts verifying a message given in pieces |
| [e.g.](#ex-verifybegin) | [`void SSFSLHDSAVerifyUpdate(context, msgOpt, msgLen)`](#ssfslhdsaverifyupdate) | Adds a piece of the message |
| [e.g.](#ex-verifybegin) | [`bool SSFSLHDSAVerifyEnd(context, pk, pkLen, sig, sigLen)`](#ssfslhdsaverifyend) | Ends a verification |
| [e.g.](#ex-deinit) | [`void SSFSLHDSADeInit(context)`](#ssfslhdsadeinit) | Abandons a begun context |
| [e.g.](#ex-checkpublickey) | [`bool SSFSLHDSACheckPublicKey(p, pk, pkLen)`](#ssfslhdsacheckpublickey) | Checks a public key's length for the set |
| [e.g.](#ex-sizes) | [`size_t SSFSLHDSAGetPKSize(p)`](#ssfslhdsagetpksize) | Public-key bytes of the set |
| [e.g.](#ex-sizes) | [`size_t SSFSLHDSAGetSigSize(p)`](#ssfslhdsagetsigsize) | Signature bytes of the set |

<a id="usage-examples"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Usage Examples

<a id="ex-image"></a>

### Verify a firmware image as it arrives

The image streams in blocks; the signature and the trusted key are at hand before the first
block.

<!-- doccheck: body -->
```c
extern const uint8_t rootPk[SSF_SLHDSA_SHA2_128S_PK_SIZE];    /* Built into the bootloader */
extern const uint8_t imageSig[SSF_SLHDSA_SHA2_128S_SIG_SIZE]; /* From the image header */
extern size_t ReadImageBlock(uint8_t *buf, size_t size);      /* 0 at the end */
static const uint8_t ctx[] = "fw-image";
SSFSLHDSAContext_t context = { 0 };
uint8_t block[512];
size_t n;
bool ok = false;

if (SSFSLHDSAVerifyBegin(&context, SSF_SLHDSA_PARAM_SHA2_128S, rootPk, sizeof(rootPk), ctx,
                         sizeof(ctx) - 1u, imageSig, sizeof(imageSig)))
{
    while ((n = ReadImageBlock(block, sizeof(block))) != 0u)
    {
        SSFSLHDSAVerifyUpdate(&context, block, n);
    }
    ok = SSFSLHDSAVerifyEnd(&context, rootPk, sizeof(rootPk), imageSig, sizeof(imageSig));
}
if (ok)
{
    /* Boot the image */
}
```

<a id="function-reference"></a>

## [↑](#ssfslhdsa--slh-dsa-signature-verification) Function Reference

In every function `p` must be a set of an [enabled](#configuration) family and every pointer
non-NULL (`SSF_REQUIRE`), except the `Opt` pointers, which may be `NULL` when their length is
`0`. Keys and signatures are given with their `Len`, which must equal the set's size exactly,
or the function returns `false`; so does a `ctxLen` over 255. All inputs may come from an
untrusted source.

<a id="ssfslhdsaverify"></a>

### [↑](#functions) [`bool SSFSLHDSAVerify()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSAVerify(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen,
                     const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen,
                     const uint8_t *sig, size_t sigLen);
```

Verifies a signature over a whole message (slh_verify, FIPS 205 Algorithm 24).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Parameter set. |
| `pk` | in | `const uint8_t *` | Public key. |
| `pkLen` | in | `size_t` | Length of `pk`. |
| `msgOpt` | in | `const uint8_t *` | The message; may be `NULL` when `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Length of the message. |
| `ctxOpt` | in | `const uint8_t *` | Context string; may be `NULL` when `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Length of the context string, 0 to 255. |
| `sig` | in | `const uint8_t *` | Signature. |
| `sigLen` | in | `size_t` | Length of `sig`. |

**Returns:** `true` if the signature is valid for this key, message and context string;
`false` otherwise, including a key or signature of the wrong length and a context string over
255 bytes.

<a id="ex-verify"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_SLHDSA_SHAKE_128S_PK_SIZE];     /* The signer's public key */
extern const uint8_t sig[SSF_SLHDSA_SHAKE_128S_SIG_SIZE];   /* Received */
static const uint8_t msg[] = "received message";

if (SSFSLHDSAVerify(SSF_SLHDSA_PARAM_SHAKE_128S, pk, sizeof(pk), msg, sizeof(msg) - 1u, NULL,
                    0, sig, sizeof(sig)))
{
    /* Accept the message */
}
```

---

<a id="ssfslhdsaverifybegin"></a>

### [↑](#functions) [`bool SSFSLHDSAVerifyBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSAVerifyBegin(SSFSLHDSAContext_t *context, SSFSLHDSAParam_t p, const uint8_t *pk,
                          size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen,
                          const uint8_t *sig, size_t sigLen);
```

Starts verifying a message given in pieces. Follow a `true` return with any number of
[`SSFSLHDSAVerifyUpdate()`](#ssfslhdsaverifyupdate) calls and then
[`SSFSLHDSAVerifyEnd()`](#ssfslhdsaverifyend) or [`SSFSLHDSADeInit()`](#ssfslhdsadeinit). The
key and the signature's R are copied into the context, because the message digest starts
with them; the rest of the signature is read at End.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | out | `SSFSLHDSAContext_t *` | Context to start: zeroed, or ended or abandoned since its last Begin. |
| `p` | in | `SSFSLHDSAParam_t` | Parameter set. |
| `pk` | in | `const uint8_t *` | Public key. |
| `pkLen` | in | `size_t` | Length of `pk`. |
| `ctxOpt` | in | `const uint8_t *` | Context string; may be `NULL` when `ctxLen` is `0`. |
| `ctxLen` | in | `size_t` | Length of the context string, 0 to 255. |
| `sig` | in | `const uint8_t *` | Signature. |
| `sigLen` | in | `size_t` | Length of `sig`. |

**Returns:** `true` if the context is started; `false` for a key or signature of the wrong
length or a context string over 255 bytes, which leaves the context zeroed and not started (do
not call Update or End on it).

<a id="ex-verifybegin"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_SLHDSA_SHA2_192S_PK_SIZE];
extern const uint8_t sig[SSF_SLHDSA_SHA2_192S_SIG_SIZE];
extern size_t ReadNextBlock(uint8_t *buf, size_t size);   /* 0 at the end */
SSFSLHDSAContext_t context = { 0 };
uint8_t block[256];
size_t n;

if (SSFSLHDSAVerifyBegin(&context, SSF_SLHDSA_PARAM_SHA2_192S, pk, sizeof(pk), NULL, 0, sig,
                         sizeof(sig)))
{
    while ((n = ReadNextBlock(block, sizeof(block))) != 0u)
    {
        SSFSLHDSAVerifyUpdate(&context, block, n);
    }
    if (SSFSLHDSAVerifyEnd(&context, pk, sizeof(pk), sig, sizeof(sig)))
    {
        /* The whole stream is authentic */
    }
}
```

---

<a id="ssfslhdsaverifyupdate"></a>

### [↑](#functions) [`void SSFSLHDSAVerifyUpdate()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
void SSFSLHDSAVerifyUpdate(SSFSLHDSAContext_t *context, const uint8_t *msgOpt, size_t msgLen);
```

Adds the next piece of the message to a context started by
[`SSFSLHDSAVerifyBegin()`](#ssfslhdsaverifybegin). The pieces may be cut anywhere; the result
depends only on their concatenation.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSLHDSAContext_t *` | A started context. |
| `msgOpt` | in | `const uint8_t *` | The piece; may be `NULL` when `msgLen` is `0`. |
| `msgLen` | in | `size_t` | Length of the piece. |

**Returns:** Nothing.

**Example:** see [`SSFSLHDSAVerifyBegin()`](#ex-verifybegin).

---

<a id="ssfslhdsaverifyend"></a>

### [↑](#functions) [`bool SSFSLHDSAVerifyEnd()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSAVerifyEnd(SSFSLHDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                        const uint8_t *sig, size_t sigLen);
```

Ends a verification started by [`SSFSLHDSAVerifyBegin()`](#ssfslhdsaverifybegin) and zeroes
the context. `pk` and `sig` must be the key and signature given at Begin.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSLHDSAContext_t *` | A started context; zeroed on return. |
| `pk` | in | `const uint8_t *` | The public key given at Begin. |
| `pkLen` | in | `size_t` | Length of `pk`. |
| `sig` | in | `const uint8_t *` | The signature given at Begin. |
| `sigLen` | in | `size_t` | Length of `sig`. |

**Returns:** `true` if the signature is valid; `false` otherwise, including a key or R that is
not the one given at Begin.

**Example:** see [`SSFSLHDSAVerifyBegin()`](#ex-verifybegin).

---

<a id="ssfslhdsadeinit"></a>

### [↑](#functions) [`void SSFSLHDSADeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
void SSFSLHDSADeInit(SSFSLHDSAContext_t *context);
```

Abandons a started context and zeroes it, for example when the message stops arriving.
After a `true` Begin, call exactly one of [`SSFSLHDSAVerifyEnd()`](#ssfslhdsaverifyend) and
`SSFSLHDSADeInit()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFSLHDSAContext_t *` | A started context; zeroed on return. |

**Returns:** Nothing.

<a id="ex-deinit"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t pk[SSF_SLHDSA_SHAKE_256F_PK_SIZE];
extern const uint8_t sig[SSF_SLHDSA_SHAKE_256F_SIG_SIZE];
extern bool TransferFailed(void);
SSFSLHDSAContext_t context = { 0 };

if (SSFSLHDSAVerifyBegin(&context, SSF_SLHDSA_PARAM_SHAKE_256F, pk, sizeof(pk), NULL, 0, sig,
                         sizeof(sig)))
{
    if (TransferFailed())
    {
        SSFSLHDSADeInit(&context);
    }
}
```

---

<a id="ssfslhdsacheckpublickey"></a>

### [↑](#functions) [`bool SSFSLHDSACheckPublicKey()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
bool SSFSLHDSACheckPublicKey(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen);
```

Checks a public key for the set. Every byte string of the right length is a valid SLH-DSA
public key, so only the length is checked.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Parameter set. |
| `pk` | in | `const uint8_t *` | Public key. |
| `pkLen` | in | `size_t` | Length of `pk`. |

**Returns:** `true` if `pkLen` is the set's public-key size; `false` otherwise.

<a id="ex-checkpublickey"></a>

**Example:**

<!-- doccheck: body -->
```c
extern const uint8_t key[];
extern size_t keyLen;

if (!SSFSLHDSACheckPublicKey(SSF_SLHDSA_PARAM_SHA2_256S, key, keyLen))
{
    /* Not an SLH-DSA-SHA2-256s key */
}
```

---

<a id="ssfslhdsagetpksize"></a>

### [↑](#functions) [`size_t SSFSLHDSAGetPKSize()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
size_t SSFSLHDSAGetPKSize(SSFSLHDSAParam_t p);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Parameter set. |

**Returns:** The set's public-key size in bytes: 32, 48 or 64.

<a id="ex-sizes"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFSLHDSAParam_t p = SSF_SLHDSA_PARAM_SHA2_128F;
size_t pkSize = SSFSLHDSAGetPKSize(p);     /* 32 */
size_t sigSize = SSFSLHDSAGetSigSize(p);   /* 17088 */

(void)pkSize;
(void)sigSize;
```

---

<a id="ssfslhdsagetsigsize"></a>

### [↑](#functions) [`size_t SSFSLHDSAGetSigSize()`](#functions)

<!-- doccheck: skip the prototype from ssfslhdsa.h, shown for reference -->
```c
size_t SSFSLHDSAGetSigSize(SSFSLHDSAParam_t p);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `p` | in | `SSFSLHDSAParam_t` | Parameter set. |

**Returns:** The set's signature size in bytes (see [Notes](#notes)).

**Example:** see [`SSFSLHDSAGetPKSize()`](#ex-sizes).
