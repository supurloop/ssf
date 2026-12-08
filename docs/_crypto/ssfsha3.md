# ssfsha3 — SHA-3 and SHAKE

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

SHA3-224, SHA3-256, SHA3-384 and SHA3-512 and the SHAKE128 and SHAKE256 extendable-output
functions (FIPS 202), the sponge construction they are built on, and the Keccak-f[1600]
permutation.

HMAC-SHA3 (and so HKDF-SHA3) is provided by [`ssfhmac`](ssfhmac.md) when its
[`SSF_HMAC_CONFIG_ENABLE_SHA3`](ssfhmac.md#configuration) option is `1` (off by default); it
does not change this API.

The module has these layers, which share one context type, `SSFSHA3Context_t`:

- Hash: [`SSFSHA3()`](#ssfsha3) one-shot, or [`SSFSHA3Begin()`](#ssfsha3begin) /
  [`SSFSHA3Update()`](#ssfsha3update) / [`SSFSHA3End()`](#ssfsha3end), with named macros such as
  `SSFSHA3_256()`.
- SHAKE: [`SSFSHA3Shake()`](#ssfsha3shake) one-shot (`SSFSHAKE128()`, `SSFSHAKE256()`), or the
  incremental macros [`SSFSHAKE128Begin()`](#ssfshake-macros) / `SSFSHAKE256Begin()`,
  `SSFSHAKEAbsorb()`, `SSFSHAKESqueeze()`, `SSFSHAKEDeInit()`, which are the sponge functions
  with the SHAKE rate and domain byte.
- Sponge: [`SSFSHA3SpongeBegin()`](#ssfsha3spongebegin) /
  [`SSFSHA3SpongeAbsorb()`](#ssfsha3spongeabsorb) /
  [`SSFSHA3SpongeSqueeze()`](#ssfsha3spongesqueeze) /
  [`SSFSHA3SpongeDeInit()`](#ssfsha3spongedeinit), for any whole-lane rate and domain byte.
  Other Keccak-based functions are built on it.
- Permutation: [`SSFSHA3KeccakF1600()`](#ssfsha3keccakf1600).

The module is written from the FIPS 202 text alone; no code from another implementation was used.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Usage Examples](#usage-examples) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfsha3--sha-3-and-shake) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfcrypt`](ssfcrypt.md) (`SSFCryptSecureZero`)

<!-- doccheck: include ssfsha3.h -->

<a id="notes"></a>

## [↑](#ssfsha3--sha-3-and-shake) Notes

- Choosing an API:
  - A fixed-size digest: the SHA-3 hash layer, one-shot [`SSFSHA3_256()`](#ssfsha3) etc., or
    Begin / Update / End when the input arrives in pieces.
  - Output of any length, or more output than is known in advance (key or seed expansion,
    rejection sampling): SHAKE, one-shot [`SSFSHAKE128()`](#ssfsha3shake) /
    `SSFSHAKE256()`, or the [incremental macros](#ssfshake-macros).
  - Another Keccak-based function (cSHAKE, KMAC, TurboSHAKE and so on, which this module does
    not provide): the [sponge layer](#ssfsha3spongebegin) with that function's rate, domain
    byte and input encoding; see the [custom sponge example](#ex-custom-sponge).
  - The bare permutation, [`SSFSHA3KeccakF1600()`](#ssfsha3keccakf1600), only for
    constructions the sponge layer cannot express.
- Security strength (FIPS 202 Table 4 and Appendix A.1), in bits:

  | Function | Collision | Preimage | Second preimage |
  |----------|-----------|----------|-----------------|
  | SHA3-224 / 256 / 384 / 512 | 112 / 128 / 192 / 256 | 224 / 256 / 384 / 512 | 224 / 256 / 384 / 512 |
  | SHAKE128, d output bits | min(d/2, 128) | min(d, 128) or more | min(d, 128) |
  | SHAKE256, d output bits | min(d/2, 256) | min(d, 256) or more | min(d, 256) |

- Reentrant: the module has no static or global state; every context is owned by the caller,
  so different contexts may be used from different threads at once. One context must not be
  used from two threads at once.
- Constant time: the permutation has no state-dependent branches or table lookups, and the
  absorb, pad and squeeze code branches only on lengths and positions, which are public. Run
  time depends only on the input and output lengths.
- `SSFSHA3Context_t` is 216 bytes on targets that align `uint64_t` to 8 (64-bit hosts, ARM
  EABI, MIPS, RISC-V), 212 bytes on i386 and 210 bytes on m68k. It is usually on the stack; the one-shots keep one on their
  own frame.
- Use the named macros (`SSFSHA3_256()`, `SSFSHA3_256Begin()`, ...) in preference to passing
  `hashBitSize` directly. Size output buffers with the `SSF_SHA3_*_BYTE_SIZE` constants.
- The one-shots [`SSFSHA3()`](#ssfsha3) and [`SSFSHA3Shake()`](#ssfsha3shake) require a
  non-`NULL` `in` even when `inLen` is `0`, as `ssfsha2` does; `SSFSHA3Shake()` also requires
  `outLen` of at least 1. `SSFSHA3Update()`, `SSFSHA3SpongeAbsorb()` and
  `SSFSHA3SpongeSqueeze()` (so also `SSFSHAKEAbsorb()` and `SSFSHAKESqueeze()`) accept `NULL`
  with a length of `0`.
- The one-shots absorb all of `in` before they write `out`, so `out` may overlap `in` (a
  buffer hashed into itself); [`ssflms`](ssflms.md) relies on this for its hash chains.
- SHAKE output is a stream: any split of the requested length across `SSFSHAKESqueeze()` calls
  gives the same bytes, and a shorter output is a prefix of a longer one from the same input.
  SHAKE128 gives 128-bit and SHAKE256 256-bit security when the output is at least twice that
  many bits long (FIPS 202 Appendix A.2).
- The hash and sponge layers reject each other's contexts: `SSFSHA3Update()` and `SSFSHA3End()`
  require a context begun with `SSFSHA3Begin()`, and `SSFSHA3SpongeAbsorb()` and
  `SSFSHA3SpongeSqueeze()` (so also `SSFSHAKEAbsorb()` and `SSFSHAKESqueeze()`) reject one. The
  incremental SHAKE calls are macros over the sponge functions, so they make no check that a
  sponge context was begun as SHAKE rather than with another rate or domain byte.
  `SSFSHA3SpongeDeInit()` accepts a context of either layer, to wipe one that is abandoned.
- `SSFSHA3Begin()` and `SSFSHA3SpongeBegin()` may be called on any context, including one in use;
  they restart it. Every other call checks that the context was begun and not yet ended.
- `SSFSHA3End()` and `SSFSHA3SpongeDeInit()` zero the whole context with `SSFCryptSecureZero`;
  after that the context is invalid until the next Begin. The one-shot `SSFSHA3()` does the same
  with its stack context.
- A context may be copied by plain assignment (`copy = ctx;`) at any point, for example after
  absorbing a shared prefix. The copy continues independently, and each copy must be ended or
  deinited on its own to be wiped.
- Sponge phase rule: absorbing after the first squeeze is a contract violation (FIPS 202 defines
  no such operation). Squeeze may be called any number of times, with any size including `0`.
- The sponge rate must be a multiple of 8 bytes from 8 to
  [`SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE`](#ssf-sha3-sponge-max-rate-byte-size) (192), which covers
  every rate FIPS 202 and SP 800-185 use. The domain byte holds the domain-separation bits and
  the first padding bit (FIPS 202 Appendix B.2): `0x06` for SHA-3, `0x1F` for SHAKE; it must be
  `0x01` to `0x7F`.
- Messages are whole bytes; bit-length messages are not supported.
- The state is 25 lanes of 64 bits. Lane (x, y) of FIPS 202 section 3.1 is `state[x + 5 * y]`,
  and bit z of a lane is bit z of the `uint64_t`. When a state is converted to or from bytes,
  each lane is little-endian (FIPS 202 Appendix B.1); the permutation itself touches no bytes,
  so its result is the same on big- and little-endian hosts.
- Each call applies the 24 rounds of Keccak-f[1600] (Keccak-p[1600, 24], FIPS 202 Algorithm 7)
  in place. The run time is fixed: there are no branches or table lookups that depend on the
  state, so the permutation is constant time.
- The permutation has two forms, chosen by `SSF_SHA3_CONFIG_FAST_PERMUTATION`
  ([Configuration](#configuration)): a compact form that loops over the lanes (the default), and
  a fast form that writes each round as straight-line code, with theta, rho, pi and chi fused and
  each round reading one 25-lane state and writing another. Both give the same results; the
  speed, flash and stack of each are in [Cost](#cost) and [Resources](#resources).
- The round temporaries are wiped with `SSFCryptSecureZero` after every permutation, because a
  state can hold secret material (keys, seeds). In the compact form these are the column
  parities, two saved lanes of the row being mixed and the lane carried along the pi cycle; in the fast form, the
  second 25-lane state. Best effort only: some values derived from the state or the data are
  local variables that are not wiped, and may stay in registers or on the stack: the compact
  form's theta value and the lane being moved along the pi cycle, the fast form's column
  parities, theta values and row values, and the one-lane local that absorb and squeeze use to
  move 8 input or output bytes. Each is at most 64 bits; wiping them would cost speed on every
  round or lane.
- Constants: the compact form stores the 24 round constants, the 24 rho rotation amounts and
  the pi lane order as tables. The unit test recomputes all three from FIPS 202 Algorithms 2,
  3, 5 and 6 and compares them with the tables. The fast form uses the round-constant table and
  has the rotation amounts and lane order written into its code; the unit test checks every
  round of both forms against a bit-level transcription of FIPS 202.
- DBC exception (timing-critical): `_SSFSHA3Round`, `_SSFSHA3FastRound`,
  `_SSFSHA3KeccakF1600Compact`, `_SSFSHA3KeccakF1600Fast`, `_SSFSHA3AbsorbBytes`,
  `_SSFSHA3SqueezeBytes`, `_SSFSHA3Pad` and `_SSFSHA3Wipe` run per round, permutation or block
  and carry no parameter asserts; their callers validate every argument.
- Validation: the unit test
  - checks the constant tables against the specification and compares every round, in both
    permutation forms, with a bit-level transcription of FIPS 202 section 3.2 on random states,
    and the two forms with each other on 10,000 random states and the all-zero and all-ones
    states (unit-test builds compile both forms, whichever is configured);
  - checks published known answers from NIST (FIPS 202 example values) and the Keccak team;
  - runs every NIST CAVP SHA-3 byte-oriented vector (ShortMsg, LongMsg and the Monte Carlo test
    of SHA3VS 6.2.3) for all four sizes, and every NIST CAVP SHAKE byte-oriented vector
    (ShortMsg, LongMsg, VariableOut and the Monte Carlo test of SHA3VS 6.3.3) for both, from
    headers generated by `unittest/tools/gen_cavs_sha3.py` out of `unittest/tools/cavs_data/sha3/*.rsp`;
  - checks block-boundary input lengths against tables computed with Python hashlib (SHAKE
    outputs there cross two squeeze blocks), every split point of incremental input and of a
    two-call squeeze, three-piece absorb and squeeze splits at six rates from 8 to 192 bytes
    against a byte-at-a-time reference sponge, byte-at-a-time absorb and squeeze, the SHAKE
    prefix property, unaligned buffers, context copies, multi-block squeezing (against NIST's
    512-byte SHAKE128 example), the contracts and the wiping;
  - compares every input length up to three blocks with OpenSSL when `SSF_CONFIG_HAVE_OPENSSL`
    is 1, for SHAKE with several output lengths and with OpenSSL also squeezing in pieces.
- The unit test's size is set by the CAVP vectors it compiles in; see
  [Unit-test options](#unit-test-options) and [Test data](#test-data).
- Speed is in [Cost](#cost); flash and stack in [Resources](#resources).

<a id="cost"></a>

### Cost

Flash and stack are in [Resources](#resources). Speed:

Speed is given as executed instructions, counted under QEMU: Thumb-2 (the module built for
Cortex-M4) and ARMv6-M (the module built for Cortex-M0+), arm-none-eabi-gcc 15.2; x86-64 is
time on a desktop CPU; `tools/sha3-cost/run.sh` reproduces the figures. Instructions are not
cycles, but on Cortex-M4 most of these take one cycle and loads one or two.

Each cell gives the compact form, then the fast form (`SSF_SHA3_CONFIG_FAST_PERMUTATION` 1).

| Per byte (long input or output) | Thumb-2 `-Os` | ARMv6-M `-Os` | x86-64 `-O2` |
|---------------------------------|---------------|---------------|--------------|
| Keccak-f[1600], per permutation | 28,533 / 12,084 | 44,763 / 22,001 | 770 / 157 ns |
| SHA3-224 / SHA3-256 | 201 / 212, 86 / 91 | 316 / 334, 158 / 167 | 5.5 / 5.8, 1.2 / 1.3 ns |
| SHA3-384 / SHA3-512 | 277 / 399, 119 / 170 | 435 / 627, 217 / 311 | 7.6 / 10.9, 1.6 / 2.3 ns |
| SHAKE128 absorb or squeeze | 173 / 75 | 271 / 135 | 4.7 / 1.0 ns |
| SHAKE256 absorb or squeeze | 213 / 92 | 334 / 166 | 5.9 / 1.2 ns |
| For comparison, ssfsha2 SHA-256 / SHA-512 | 63 / 105 | 110 / 166 | 2.1 / 1.4 ns |

A short call costs one permutation plus about 1,550 instructions (Thumb-2) for set-up,
padding, the contract checks and the wipe: with the compact form, `SSFSHA3_256()` of 32 bytes is
30,085 instructions, and `SSFSHAKE256()` of 32 bytes in and 32 out is 30,077.

The fast form takes about 40% of the instructions on Thumb-2 and about half on ARMv6-M, for
about 0.9 KB (Cortex-M4) to 1.2 KB (Cortex-M0+) more flash and 136 to 184 B more stack
([Resources](#resources)). Modules that spend most of their time in the permutation gain most:
ML-KEM-768 key expansion and decapsulation take about 30 to 35% fewer instructions with it.

The compact form is written for 32-bit cores: it rotates each lane as two 32-bit halves, which
they do far faster than a 64-bit rotate by an amount read from a table. On a 64-bit CPU that
costs speed (the x86-64 column), so use the fast form there when speed matters; it is about 5
times faster on x86-64.

<a id="test-data"></a>

### Test data

The NIST CAVP vectors come from the SHA-3 and SHAKE byte-oriented test-vector archives
(`sha-3bytetestvectors.zip` and `shakebytetestvectors.zip`, CAVS 19.0, 2016-01-28) on the NIST
CSRC Cryptographic Algorithm Validation Program pages. The 20 `.rsp` files are kept unmodified
in `unittest/tools/cavs_data/sha3/`.

`unittest/tools/gen_cavs_sha3.py` (Python 3, standard library only) turns them into the
`_crypto/cavs_sha3_*.h` and `_crypto/cavs_shake_*.h` headers, which are committed, so building
needs no Python. To regenerate them, run `python3 unittest/tools/gen_cavs_sha3.py` from the repository
root. Before writing anything the script recomputes every digest and SHAKE output, and both
kinds of Monte Carlo chain, with Python's `hashlib`, and stops on any mismatch, so a parsing
error cannot reach the headers. It also writes two block-boundary tables computed with
`hashlib` (oracle data, not NIST vectors), `cavs_sha3_boundary.h` and `cavs_shake_boundary.h`.

Each message is stored as a list of C string literals of at most 4,000 bytes
(`SSF_CAVS_SHA3_PART_SIZE`), since ISO C only requires compilers to accept literals of 4,095
characters; the unit test joins the parts before hashing.

<a id="configuration"></a>

## [↑](#ssfsha3--sha-3-and-shake) Configuration

Options are in [`_opt/ssfsha3_opt.h`](../../_opt/ssfsha3_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_SHA3_CONFIG_ENABLE` | `1` | `1` builds the module; `0` compiles `ssfsha3.c` to nothing and leaves the functions undeclared. |
| `SSF_SHA3_CONFIG_FAST_PERMUTATION` | `0` | `1` uses the fast (fused-round) Keccak-f[1600]: 2 to 2.4 times faster on 32-bit ARM cores and about 5 times on x86-64, for about 0.9 to 1.2 KB more flash and 136 to 184 B more stack ([Cost](#cost)). `0` uses the compact form. Results are the same either way. Unit-test builds compile both forms. |

<a id="unit-test-options"></a>

### Unit-test options

`SSF_CONFIG_SHA3_UNIT_TEST` in [`ssfport.h`](../../ssfport.h) enables the unit test. Each NIST
CAVP file group can be left out of it by defining its switch to `0` when compiling
`ssfsha3_ut.c`; the sizes are what each one adds to the test object (Cortex-M4, gcc `-Os`).
With every group left out the test object is about 25 KB; with all of them, about 4.5 MB.

| Option | Default | Adds | What it runs |
|--------|---------|------|--------------|
| `SSF_SHA3_UT_CAVS_SHORTMSG` | `1` | ~176 KB | SHA-3 and SHAKE ShortMsg: every input length up to one (SHA-3) or two (SHAKE) blocks |
| `SSF_SHA3_UT_CAVS_LONGMSG` | `1` | ~4 MB | SHA-3 and SHAKE LongMsg: 100 long messages per function |
| `SSF_SHA3_UT_CAVS_MONTE` | `1` | ~43 KB | SHA-3 and SHAKE Monte Carlo tests (100,000 calls per function) |
| `SSF_SHA3_UT_CAVS_VARIABLEOUT` | `1` | ~310 KB | SHAKE VariableOut: output lengths from 2 to 250 bytes |

The boundary tables, the spec-derived checks and the OpenSSL cross-check (when
`SSF_CONFIG_HAVE_OPENSSL` is `1`) always run.

<a id="resources"></a>

## [↑](#ssfsha3--sha-3-and-shake) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.2–3.2 KB | — | 460–590 B | — |

- `SSF_SHA3_CONFIG_FAST_PERMUTATION`: the low ends are the compact form (`0`, the default), the
  high ends the fast form (`1`). On Cortex-M0+ the fast form is about 3.5 KB and 640 B. Speed is in
  [Cost](#cost).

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
| `SSF_SHA3_DOMAIN_SHA3` / `SSF_SHA3_DOMAIN_SHAKE` | Constant | `0x06` / `0x1F` — sponge domain bytes for SHA-3 and SHAKE |
| <a id="ssf-sha3-sponge-max-rate-byte-size"></a>`SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE` | Constant | `192` — largest sponge rate in bytes |
| <a id="ssfsha3context-t"></a>`SSFSHA3Context_t` | Struct | Context for the hash, SHAKE and sponge layers (216 bytes; 212 on i386, 210 on m68k). Treat as opaque; pass by pointer. May be copied by assignment. |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-sha3) | [`void SSFSHA3(in, inLen, out, outSize, hashBitSize)`](#ssfsha3) | One-shot SHA-3; `SSFSHA3_224/256/384/512(in, inLen, out, outSize)` select the size |
| [e.g.](#ex-sha3-inc) | [`void SSFSHA3Begin(context, hashBitSize)`](#ssfsha3begin) | Starts an incremental SHA-3; `SSFSHA3_256Begin(context)` etc. |
| [e.g.](#ex-sha3-inc) | [`void SSFSHA3Update(context, in, inLen)`](#ssfsha3update) | Feeds input; `SSFSHA3_256Update(...)` etc. |
| [e.g.](#ex-sha3-inc) | [`void SSFSHA3End(context, out, outSize)`](#ssfsha3end) | Writes the digest and wipes the context; `SSFSHA3_256End(...)` etc. |
| [e.g.](#ex-shake) | [`void SSFSHA3Shake(in, inLen, out, outLen, securityBits)`](#ssfsha3shake) | One-shot SHAKE; `SSFSHAKE128/256(in, inLen, out, outLen)` select the size |
| [e.g.](#ex-shake-inc) | [`SSFSHAKE128Begin(context)` / `SSFSHAKE256Begin(context)`](#ssfshake-macros) | Macros: start an incremental SHAKE |
| [e.g.](#ex-shake-inc) | [`SSFSHAKEAbsorb(context, in, inLen)`](#ssfshake-macros) | Macro: absorbs input (`SSFSHA3SpongeAbsorb`) |
| [e.g.](#ex-shake-inc) | [`SSFSHAKESqueeze(context, out, outLen)`](#ssfshake-macros) | Macro: squeezes the next `outLen` bytes (`SSFSHA3SpongeSqueeze`) |
| [e.g.](#ex-shake-inc) | [`SSFSHAKEDeInit(context)`](#ssfshake-macros) | Macro: ends and wipes the context (`SSFSHA3SpongeDeInit`) |
| [e.g.](#ex-sponge) | [`void SSFSHA3SpongeBegin(context, rateSize, domain)`](#ssfsha3spongebegin) | Starts a sponge with a rate and domain byte |
| [e.g.](#ex-sponge) | [`void SSFSHA3SpongeAbsorb(context, in, inLen)`](#ssfsha3spongeabsorb) | Absorbs input |
| [e.g.](#ex-sponge) | [`void SSFSHA3SpongeSqueeze(context, out, outSize)`](#ssfsha3spongesqueeze) | Pads on the first call, then squeezes any amount of output |
| [e.g.](#ex-sponge) | [`void SSFSHA3SpongeDeInit(context)`](#ssfsha3spongedeinit) | Ends a sponge and wipes the context |
| [e.g.](#ex-keccakf1600) | [`void SSFSHA3KeccakF1600(state)`](#ssfsha3keccakf1600) | Applies Keccak-f[1600] to a 25-lane state in place |

<a id="usage-examples"></a>

## [↑](#ssfsha3--sha-3-and-shake) Usage Examples

Patterns for modules built on ssfsha3. Each example is compiled by the documentation check.

<a id="ex-prefix-copy"></a>

### Hash a shared prefix once

When many digests share a prefix, absorb the prefix once and copy the context (plain
assignment) for each message. Each copy is finished on its own; the prefix context, which is
never ended, is wiped with `SSFSHA3SpongeDeInit()`, which ends a context of any layer.

<!-- doccheck: body -->
```c
SSFSHA3Context_t prefix;
SSFSHA3Context_t ctx;
uint8_t mdA[SSF_SHA3_256_BYTE_SIZE];
uint8_t mdB[SSF_SHA3_256_BYTE_SIZE];

SSFSHA3_256Begin(&prefix);
SSFSHA3_256Update(&prefix, (const uint8_t *)"header|", 7);

ctx = prefix;
SSFSHA3_256Update(&ctx, (const uint8_t *)"A", 1);
SSFSHA3_256End(&ctx, mdA, sizeof(mdA));
/* mdA == SHA3-256("header|A") */

ctx = prefix;
SSFSHA3_256Update(&ctx, (const uint8_t *)"B", 1);
SSFSHA3_256End(&ctx, mdB, sizeof(mdB));
/* mdB == SHA3-256("header|B") */

SSFSHA3SpongeDeInit(&prefix);
```

<a id="ex-xof-blocks"></a>

### Read a SHAKE128 stream block by block

Rejection sampling, as in ML-KEM's matrix generation (FIPS 203, SampleNTT), reads an unknown
amount of SHAKE128 output. Squeezing one rate-sized block at a time keeps the squeeze on its
whole-lane path and needs only one block of buffer. The seed is absorbed in pieces
(32 bytes, then two index bytes) without being copied into one buffer.

<!-- doccheck: body -->
```c
uint8_t seed[34] = { 0u };   /* 32-byte seed, then two index bytes */
SSFSHA3Context_t xof;
uint8_t block[SSF_SHAKE128_RATE_BYTE_SIZE];
uint16_t coeffs[256];
uint16_t d1;
uint16_t d2;
size_t n = 0;
size_t i;

SSFSHAKE128Begin(&xof);
SSFSHAKEAbsorb(&xof, seed, 32);
SSFSHAKEAbsorb(&xof, &seed[32], 2);
while (n < 256u)
{
    SSFSHAKESqueeze(&xof, block, sizeof(block));
    for (i = 0; ((i + 3u) <= sizeof(block)) && (n < 256u); i += 3u)
    {
        /* Two 12-bit candidates from three bytes; keep those below q = 3329 */
        d1 = (uint16_t)(block[i] | ((block[i + 1u] & 0x0Fu) << 8));
        d2 = (uint16_t)((block[i + 1u] >> 4) | (block[i + 2u] << 4));
        if (d1 < 3329u) coeffs[n++] = d1;
        if ((d2 < 3329u) && (n < 256u)) coeffs[n++] = d2;
    }
}
SSFSHAKEDeInit(&xof);
/* coeffs[] holds 256 values below 3329, as many blocks as it took */
```

<a id="ex-custom-sponge"></a>

### Build another Keccak function on the sponge layer

This module does not provide cSHAKE, KMAC or TurboSHAKE, but each is the sponge with its own
rate, domain byte and input encoding, so a caller can build one on
[`SSFSHA3SpongeBegin()`](#ssfsha3spongebegin). The caller is responsible for that function's
encoding rules. As an illustration, cSHAKE128 (NIST SP 800-185) with an empty function name
and the customization string "Email Signature" uses rate 168 and domain byte `0x04` (the two
zero bits that end cSHAKE's input, then the first padding bit), and absorbs
`bytepad(encode_string(N) || encode_string(S), 168)` before the data.

<!-- doccheck: body -->
```c
/* bytepad header: left_encode(168), encode_string(""), left_encode(15 * 8) for S */
static const uint8_t header[6] = { 0x01u, 0xA8u, 0x01u, 0x00u, 0x01u, 0x78u };
static const uint8_t zeros[SSF_SHAKE128_RATE_BYTE_SIZE] = { 0u };
static const uint8_t data[4] = { 0x00u, 0x01u, 0x02u, 0x03u };
SSFSHA3Context_t ctx;
uint8_t out[32];

SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, 0x04u);
SSFSHA3SpongeAbsorb(&ctx, header, sizeof(header));
SSFSHA3SpongeAbsorb(&ctx, (const uint8_t *)"Email Signature", 15);
SSFSHA3SpongeAbsorb(&ctx, zeros, sizeof(zeros) - (sizeof(header) + 15u));  /* pad to 168 */
SSFSHA3SpongeAbsorb(&ctx, data, sizeof(data));
SSFSHA3SpongeSqueeze(&ctx, out, sizeof(out));
SSFSHA3SpongeDeInit(&ctx);
/* out == c1c36925b6409a04 f1b504fcbca9d82b 4017277cb5ed2b20 65fc1d3814d5aaf5 */
```

<a id="function-reference"></a>

## [↑](#ssfsha3--sha-3-and-shake) Function Reference

<a id="ssfsha3"></a>

### [↑](#functions) [`void SSFSHA3()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3(const uint8_t *in, size_t inLen, uint8_t *out, size_t outSize,
             uint16_t hashBitSize);
#define SSFSHA3_224(in, inLen, out, outSize) /* hashBitSize 224 */
#define SSFSHA3_256(in, inLen, out, outSize) /* hashBitSize 256 */
#define SSFSHA3_384(in, inLen, out, outSize) /* hashBitSize 384 */
#define SSFSHA3_512(in, inLen, out, outSize) /* hashBitSize 512 */
```

Computes SHA3-224, SHA3-256, SHA3-384 or SHA3-512 (FIPS 202 section 6.1) of `inLen` bytes in one
call. Prefer the named macros.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `in` | in | `const uint8_t *` | Message. Must not be `NULL`, even when `inLen` is `0`. |
| `inLen` | in | `size_t` | Message length in bytes. |
| `out` | out | `uint8_t *` | Receives the digest. Must not be `NULL`. |
| `outSize` | in | `size_t` | Size of `out`; at least the digest size (`SSF_SHA3_224_BYTE_SIZE` .. `SSF_SHA3_512_BYTE_SIZE`). |
| `hashBitSize` | in | `uint16_t` | `224`, `256`, `384` or `512`. |

**Returns:** Nothing.

<a id="ex-sha3"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t md[SSF_SHA3_256_BYTE_SIZE];

SSFSHA3_256((const uint8_t *)"abc", 3, md, sizeof(md));
/* md == 3a985da74fe225b2 045c172d6bd390bd 855f086e3e9d525b 46bfe24511431532 */
```

---

<a id="ssfsha3begin"></a>

### [↑](#functions) [`void SSFSHA3Begin()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3Begin(SSFSHA3Context_t *context, uint16_t hashBitSize);
```

Starts an incremental SHA-3 hash of size `hashBitSize` (`224`, `256`, `384` or `512`). Restarts
`context` if it was in use. `SSFSHA3_224Begin(context)` .. `SSFSHA3_512Begin(context)` select the
size.

<a id="ssfsha3update"></a>

### [↑](#functions) [`void SSFSHA3Update()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3Update(SSFSHA3Context_t *context, const uint8_t *in, size_t inLen);
```

Feeds `inLen` bytes into a hash begun with `SSFSHA3Begin()`. Any split of the input gives the
same digest as the one-shot call. `in` may be `NULL` only when `inLen` is `0`.

<a id="ssfsha3end"></a>

### [↑](#functions) [`void SSFSHA3End()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3End(SSFSHA3Context_t *context, uint8_t *out, size_t outSize);
```

Writes the digest to `out` (`outSize` at least the digest size) and wipes `context`. The context
must be begun again before reuse.

<a id="ex-sha3-inc"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFSHA3Context_t ctx;
uint8_t md[SSF_SHA3_512_BYTE_SIZE];

SSFSHA3_512Begin(&ctx);
SSFSHA3_512Update(&ctx, (const uint8_t *)"a", 1);
SSFSHA3_512Update(&ctx, (const uint8_t *)"bc", 2);
SSFSHA3_512End(&ctx, md, sizeof(md));
/* md == SHA3-512("abc"); ctx is now zeroed */
```

---

<a id="ssfsha3shake"></a>

### [↑](#functions) [`void SSFSHA3Shake()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3Shake(const uint8_t *in, size_t inLen, uint8_t *out, size_t outLen,
                  uint16_t securityBits);
#define SSFSHAKE128(in, inLen, out, outLen) /* securityBits 128 */
#define SSFSHAKE256(in, inLen, out, outLen) /* securityBits 256 */
```

Computes `outLen` bytes of SHAKE128 or SHAKE256 (FIPS 202 section 6.2) of `inLen` bytes in one
call. Prefer the named macros.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `in` | in | `const uint8_t *` | Message. Must not be `NULL`, even when `inLen` is `0`. |
| `inLen` | in | `size_t` | Message length in bytes. |
| `out` | out | `uint8_t *` | Receives exactly `outLen` bytes. Must not be `NULL`. |
| `outLen` | in | `size_t` | Output length in bytes, at least 1; any length is allowed. |
| `securityBits` | in | `uint16_t` | `128` (SHAKE128) or `256` (SHAKE256). |

**Returns:** Nothing.

<a id="ex-shake"></a>

**Example:**

<!-- doccheck: body -->
```c
uint8_t out[32];

SSFSHAKE128((const uint8_t *)"abc", 3, out, sizeof(out));
/* out == 5881092dd818bf5c f8a3ddb793fbcba7 4097d5c526a6d35f 97b83351940f2cc8 */
```

<a id="ssfshake-macros"></a>

### [↑](#functions) [Incremental SHAKE macros](#functions)

<!-- doccheck: skip the macros from ssfsha3.h, shown for reference -->
```c
#define SSFSHAKE128Begin(context) \
    SSFSHA3SpongeBegin((context), SSF_SHAKE128_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE)
#define SSFSHAKE256Begin(context) \
    SSFSHA3SpongeBegin((context), SSF_SHAKE256_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE)
#define SSFSHAKEAbsorb(context, in, inLen) SSFSHA3SpongeAbsorb((context), (in), (inLen))
#define SSFSHAKESqueeze(context, out, outLen) SSFSHA3SpongeSqueeze((context), (out), (outLen))
#define SSFSHAKEDeInit(context) SSFSHA3SpongeDeInit(context)
```

An incremental SHAKE is the sponge layer with the SHAKE rate and domain byte, so these macros
have the sponge functions' rules: absorb any number of times, then squeeze any number of times
(absorbing after the first squeeze is a contract violation), then deinit to wipe the context.
Use them when the input arrives in pieces or the amount of output is not known in advance (for
example, rejection sampling).

<a id="ex-shake-inc"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFSHA3Context_t ctx;
uint8_t out[64];

SSFSHAKE256Begin(&ctx);
SSFSHAKEAbsorb(&ctx, (const uint8_t *)"ab", 2);
SSFSHAKEAbsorb(&ctx, (const uint8_t *)"c", 1);
SSFSHAKESqueeze(&ctx, out, 10);
SSFSHAKESqueeze(&ctx, &out[10], 54);
SSFSHAKEDeInit(&ctx);
/* out == the first 64 bytes of SHAKE256("abc"), 483366601360a877 ... */
```

---

<a id="ssfsha3spongebegin"></a>

### [↑](#functions) [`void SSFSHA3SpongeBegin()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeBegin(SSFSHA3Context_t *context, size_t rateSize, uint8_t domain);
```

Starts a Keccak sponge (FIPS 202 section 4) with a rate of `rateSize` bytes (a multiple of 8
from 8 to 192; the capacity is the rest of the 200-byte state) and the domain byte `domain`
(`0x01` to `0x7F`), which is XORed in at the end of the input together with the final `0x80`
padding bit. Restarts `context` if it was in use.

<a id="ssfsha3spongeabsorb"></a>

### [↑](#functions) [`void SSFSHA3SpongeAbsorb()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeAbsorb(SSFSHA3Context_t *context, const uint8_t *in, size_t inLen);
```

Absorbs `inLen` bytes. Must not be called after the first squeeze, or on a context begun with
`SSFSHA3Begin()`. `in` may be `NULL` only when `inLen` is `0`.

<a id="ssfsha3spongesqueeze"></a>

### [↑](#functions) [`void SSFSHA3SpongeSqueeze()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeSqueeze(SSFSHA3Context_t *context, uint8_t *out, size_t outSize);
```

On the first call, pads the input and permutes; then writes the next `outSize` bytes of output.
Successive calls continue the same output stream, so any split of the requested length gives
the same bytes. Must not be called on a context begun with `SSFSHA3Begin()`. `out` may be `NULL`
only when `outSize` is `0`.

<a id="ssfsha3spongedeinit"></a>

### [↑](#functions) [`void SSFSHA3SpongeDeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfsha3.h, shown for reference -->
```c
void SSFSHA3SpongeDeInit(SSFSHA3Context_t *context);
```

Ends the sponge and wipes `context`. Also accepts a context begun with `SSFSHA3Begin()`, to wipe
one that is abandoned before `SSFSHA3End()`.

<a id="ex-sponge"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFSHA3Context_t ctx;
uint8_t out[64];

/* SHAKE128 of "abc" through the sponge layer: rate 168, domain byte 0x1F */
SSFSHA3SpongeBegin(&ctx, SSF_SHAKE128_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE);
SSFSHA3SpongeAbsorb(&ctx, (const uint8_t *)"abc", 3);
SSFSHA3SpongeSqueeze(&ctx, out, 32);
SSFSHA3SpongeSqueeze(&ctx, &out[32], 32);
SSFSHA3SpongeDeInit(&ctx);
/* out == the first 64 bytes of SHAKE128("abc") */
```

---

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
