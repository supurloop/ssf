# ssflms — LMS / HSS signature verification

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

Verification of Leighton-Micali hash-based signatures (LMS) and of their multi-level form, the
Hierarchical Signature System (HSS), as specified in RFC 8554, with the further parameter sets of
RFC 9858 and NIST SP 800-208. These are post-quantum signatures whose security rests only on the
hash function. Their usual embedded use is checking firmware and update images.

It covers all four hash families (SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192), every tree
height (5, 10, 15, 20, 25) and Winternitz width (1, 2, 4, 8), HSS with up to 8 levels, and a
streaming interface for messages that are never held whole.

The module verifies only. It does not generate keys or sign, so it needs no private key or
signing state.

HSS keys and signatures in X.509 certificates (RFC 9802) are verified through
[`ssfx509`](../_codec/ssfx509.md#notes), which calls this module: certificate and chain
verification, and keys read from a "PUBLIC KEY" file with
[`SSFX509DecodePubKeyPEM()`](../_codec/ssfx509.md#ssfx509decodepubkeypem) /
[`SSFX509VerifySignatureKey()`](../_codec/ssfx509.md#ssfx509verifysignaturekey).
CMS `SignedData` with HSS signers (RFC 9708) is verified through
[`ssfcms`](ssfcms.md#notes), including detached firmware images streamed through this module's
streaming verifier when the signer has no signed attributes.

The module is written from the RFC 8554 and RFC 9858 texts alone; no code from another
implementation was used. Other implementations serve only as black-box test oracles, and
published test vectors are one part of the validation, not all of it (see
[Test data](#test-data)).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary)

<a id="dependencies"></a>

## [↑](#ssflms--lms--hss-signature-verification) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfsha2`](ssfsha2.md): SHA-256, needed whenever a SHA-256 family is enabled.
- [`ssfsha3`](ssfsha3.md): SHAKE256, needed whenever a SHAKE family is enabled.

<a id="notes"></a>

## [↑](#ssflms--lms--hss-signature-verification) Notes

- Hash families and typecodes:

  | Family | Hash | n = m | LMS types | LM-OTS types |
  |---|---|---|---|---|
  | SHA-256 M32 | SHA-256 | 32 | 0x05..0x09 | 0x01..0x04 |
  | SHA-256 M24 | SHA-256/192 (leftmost 24 bytes of SHA-256) | 24 | 0x0A..0x0E | 0x05..0x08 |
  | SHAKE M32 | SHAKE256/256 (first 32 bytes of SHAKE256) | 32 | 0x0F..0x13 | 0x09..0x0C |
  | SHAKE M24 | SHAKE256/192 (first 24 bytes of SHAKE256) | 24 | 0x14..0x18 | 0x0D..0x10 |

  Each family's LMS types are heights 5, 10, 15, 20 and 25 in order, its LM-OTS types widths 1,
  2, 4 and 8. SHA-256/192 uses the normal SHA-256 start value; it is not SHA-224.
- Formats (RFC 8554), all integers big-endian:
  - LMS public key: type, LM-OTS type, the 16-byte tree identifier I, the root T[1] (m bytes);
    24 + m bytes.
  - LMS signature: q, the LM-OTS signature (its type, C and p chain values of n bytes), the LMS
    type, then h authentication path nodes of m bytes; 12 + n (p + 1) + m h bytes.
  - HSS public key: the number of levels L (1..8), then the top-level LMS public key.
  - HSS signature: L - 1, then for each lower level the LMS signature and the public key it
    signs, then the bottom level's signature over the message.
- Levels of an HSS key may use different heights and widths, but not different hash functions.
- Rejections: a signature is valid only if
  - every typecode is one of an enabled family;
  - each key's LMS and LM-OTS types use the same hash function;
  - every level uses the top level's hash function (SP 800-208 section 4; RFC 8554 and 9858
    would allow a mix, and this module refuses one, as no conforming signer produces it);
  - each level's signature types match the public key it is checked against;
  - q is a leaf of its tree;
  - L is within 1 .. `SSF_LMS_CONFIG_MAX_LEVELS` and matches the signature's level count;
  - every length is exact; trailing bytes after the last signature are rejected.
- Streaming: `SSFLMSVerifyBegin` checks the key, every type and length and every level but the
  last, so a bad signature fails before any message byte is fed. After a false Begin, Update
  ignores its data and End returns false.
- Buffers while streaming: Begin copies the last level's public key into the context, so `pub`
  is not needed after Begin. The context still points at the last level's signature inside
  `sig`, which End reads: `sig` must stay valid (readable) until `SSFLMSVerifyEnd` or
  `SSFLMSVerifyDeInit`. Keep it unmodified too: if its bytes change after Begin, End returns
  false for a message that was genuine. A change cannot make End accept another message (the
  key End checks against is the copy Begin verified) and cannot make it read outside the
  `sigLen` bytes Begin checked. The usual way to get this wrong is to receive the signature
  into a buffer and then reuse that buffer for the image chunks.
- Signatures are public, so verification does not need to run in constant time.
- Cost grows with the Winternitz width: each chain takes up to 2^w - 1 hash steps, so W8 keys
  give the smallest signatures and the slowest verification. The SHAKE families cost about 13
  times as much as the SHA-256 ones on a 32-bit core. See [Cost](#cost).
- The base patent of the Leighton-Micali scheme (US 5,432,852) has expired. NIST SP 800-208
  restricts signing to hardware modules; this module only verifies. Implementing RFC 8554
  verification does not make a product "FIPS validated"; that needs separate CAVP / CMVP
  certification. This is an engineering note, not legal advice.

<a id="cost"></a>

### Cost

Measured for this version, gcc `-Os`, all four families enabled unless stated:

| | Cortex-M4 (Thumb-2) | Cortex-M0+ (ARMv6-M) |
|---|---|---|
| Flash, `ssflms.c` | 2,433 B | 2,543 B |
| Flash, `ssflms.c`, SHA-256 families only | about 2,240 B | |
| Flash, `ssfsha2.c` / `ssfsha3.c` it uses | 1,330 / 1,708 B | 1,398 / 1,576 B |
| Static RAM, `ssflms.c` | 0 B | 0 B |
| `SSFLMSContext_t` | 288 B (192 B without SHAKE) | |
| Stack, `SSFLMSVerify` or `SSFLMSVerifyTree` (context included) | 1,368 B | 1,352 B |
| Stack, `SSFLMSVerifyBegin` / `Update` / `End` (context not included) | 1,040 / 416 / 968 B | 1,032 / 416 / 984 B |

Instructions per verification (ARMv7-A Thumb-2 under qemu-arm, standing in for Cortex-M4):

| Case | Instructions |
|---|---|
| One H5 W8 level, SHA-256 (RFC 8554 Test Case 1, level 1) | 18.7 M |
| One H5 W8 level, SHA-256/192 (RFC 9858 A.1) | 14.0 M |
| One H5 W8 level, SHAKE256/256 (RFC 9858 A.3) | 237.6 M |
| One H5 W8 level, SHAKE256/192 (RFC 9858 A.2) | 157.8 M |
| RFC 8554 Test Case 2 (HSS, H10/W4 over H5/W8) | 22.5 M |

Flash and stack come from `tools/stack-usage/run.sh`. Instruction counts are not cycles. One
SHA-256 call costs about 4.4 K instructions and one SHAKE256 call (one Keccak permutation) about
55 K; a W8 level makes about 4,340 such calls (n = 32) or 3,300 (n = 24).

<a id="configuration"></a>

## [↑](#ssflms--lms--hss-signature-verification) Configuration

In [`_opt/ssflms_opt.h`](../../_opt/ssflms_opt.h):

| Option | Default | Meaning |
|---|---|---|
| `SSF_LMS_CONFIG_ENABLE_SHA256_M32` | 1 | Accept the SHA-256 types (RFC 8554). |
| `SSF_LMS_CONFIG_ENABLE_SHA256_M24` | 1 | Accept the SHA-256/192 types (RFC 9858). |
| `SSF_LMS_CONFIG_ENABLE_SHAKE_M32` | 1 | Accept the SHAKE256/256 types (RFC 9858); needs `ssfsha3`. |
| `SSF_LMS_CONFIG_ENABLE_SHAKE_M24` | 1 | Accept the SHAKE256/192 types (RFC 9858); needs `ssfsha3`. |
| `SSF_LMS_CONFIG_MAX_LEVELS` | 8 | Most HSS levels accepted, 1..8. A key with more levels is rejected. |

With every family 0 the module compiles to nothing. A SHAKE family with `SSF_SHA3_CONFIG_ENABLE`
0 stops the build with an `#error`. Typecodes of a disabled family are rejected like unknown ones.

<a id="resources"></a>

## [↑](#ssflms--lms--hss-signature-verification) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.7–2.4 KB | — | 1.1–1.4 KB | — |

- **Levers:** the four family switches and `SSF_LMS_CONFIG_MAX_LEVELS` in
  [Configuration](#configuration). The low end is the SHA-256 family alone with one level
  (1,699 B, 1,144 B of stack); the high end all four families and 8 levels (2,433 B,
  1,368 B). The levels limit changes neither: levels are checked one after another.
- **Peak Stack** is `SSFLMSVerify()` or `SSFLMSVerifyTree()`, which hold an
  `SSFLMSContext_t` (288 B with a SHAKE family enabled, 192 B without) in their frame. The
  streaming calls need less, the context being the caller's: Begin 1,040 B, Update 416 B,
  End 968 B (all four families).
- On Cortex-M0+ flash is about 5% larger and the stack within 16 B of these figures; see
  [Cost](#cost), which also gives the instruction counts per family.

<a id="api-summary"></a>

## [↑](#ssflms--lms--hss-signature-verification) API Summary

<!-- doccheck: include ssflms.h string.h -->

```c
bool SSFLMSVerify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                  const uint8_t *msgOpt, size_t msgLen);
```

Returns true if `sig` is a valid HSS signature of `msgOpt[0..msgLen)` under the HSS public key
`pub`. `pub` and `sig` must not be NULL; `msgOpt` may be NULL only when `msgLen` is 0.

```c
bool SSFLMSVerifyTree(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                      const uint8_t *msgOpt, size_t msgLen);
```

The same check for a single LMS tree: `pub` is a bare LMS public key and `sig` a bare LMS
signature, without the HSS level count. This is the form NIST SP 800-208 uses for single trees.

```c
bool SSFLMSVerifyBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                       const uint8_t *sig, size_t sigLen);
bool SSFLMSVerifyTreeBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                           const uint8_t *sig, size_t sigLen);
void SSFLMSVerifyUpdate(SSFLMSContext_t *ctx, const uint8_t *msgOpt, size_t msgLen);
bool SSFLMSVerifyEnd(SSFLMSContext_t *ctx);
void SSFLMSVerifyDeInit(SSFLMSContext_t *ctx);
```

The streaming form, for a message that is never held whole (an image read from flash or received
over the network). Zero the context before its first Begin. Begin returns false for a key or
signature that cannot verify; the message is then not needed, though Update and End may still
be called (End returns false). Update feeds the message in pieces of any size. End returns the
verdict and wipes the context, which may then be begun again; DeInit abandons a stream and wipes
it. Calling Begin on a context in use, or Update, End or DeInit on one not begun, is a
programming error and asserts. `sig` must stay valid and unmodified until End or DeInit (see
"Buffers while streaming" under [Notes](#notes)); `pub` is not used after Begin.

```c
size_t ReadImage(uint8_t *buf, size_t bufSize);  /* The application's reader, 0 at the end */

void Verify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen)
{
    SSFLMSContext_t ctx;
    uint8_t chunk[256];
    size_t len;

    memset(&ctx, 0, sizeof(ctx));
    if (SSFLMSVerifyBegin(&ctx, pub, pubLen, sig, sigLen) == false)
    {
        SSFLMSVerifyDeInit(&ctx);
        return;                                  /* Bad key or signature */
    }
    while ((len = ReadImage(chunk, sizeof(chunk))) > 0u)
    {
        SSFLMSVerifyUpdate(&ctx, chunk, len);
    }
    if (SSFLMSVerifyEnd(&ctx)) { /* Image is authentic */ }
}
```

Size macros, for buffers sized at compile time:

| Macro | Value |
|---|---|
| `SSF_LMS_TREE_SIG_SIZE(n, p, m, h)` | 12 + n (p + 1) + m h, one LMS signature |
| `SSF_LMS_TREE_PUB_SIZE(m)` | 24 + m, one LMS public key |
| `SSF_LMS_TREE_SIG_SIZE_MAX` | Largest LMS signature of the enabled families: 9,324 B (W1, H25, n = 32), 5,436 B with only n = 24 families |
| `SSF_LMS_TREE_PUB_SIZE_MAX` | 56 B, or 48 B with only n = 24 families |
| `SSF_LMS_HSS_PUB_SIZE_MAX` | 4 + `SSF_LMS_TREE_PUB_SIZE_MAX` |
| `SSF_LMS_HSS_SIG_SIZE_MAX` | Largest HSS signature at `SSF_LMS_CONFIG_MAX_LEVELS`: 74,988 B at 8 levels and n = 32 |

<a id="test-data"></a>

## [↑](#ssflms--lms--hss-signature-verification) Test data

- RFC 8554 Appendix F, Test Cases 1 and 2, both two-level SHA-256 HSS signatures, checked whole
  and level by level. `unittest/tools/gen_rfc8554_lms.py` writes
  `unittest/_crypto/ssflms_ut_rfc8554.h` from the RFC text; it checks the text's SHA-256 and every
  structure length.
- RFC 9858 Appendix A, its four test cases (SHA-256/192 H5 W8 and H20 W4, SHAKE256/192 and
  SHAKE256/256 H5 W8), as HSS and as bare trees; `unittest/tools/gen_rfc9858_lms.py` writes
  `unittest/_crypto/ssflms_ut_rfc9858.h` the same way.
- NIST ACVP LMS sigVer vectors (`LMS-sigVer-1.0` and `LMS-sigVer-SP800-208`, kept under
  `unittest/tools/acvp_data/lms/`): 16 SHA-256/192 cases, 4 valid and 12 with a changed
  signature, signature header or message. `unittest/tools/gen_acvp_lms.py` writes
  `unittest/_crypto/ssflms_ut_acvp.h` after rechecking each case with the oracle below.
- Signatures made by pyhsslms, an independent Python implementation used only as a black-box
  oracle (`unittest/tools/gen_lms_oracle.py`, writing `unittest/_crypto/ssflms_ut_oracle.h`): for
  each family every width at H5, an H10 and an H15 tree, and HSS keys of 1, 2, 3 and 8 levels;
  one of them signs a 1 MB message that the test generates and streams. Four further signatures
  that the oracle accepts but this module must refuse check the family rules.
- Every rejection rule, built by editing the vectors, plus bit flips across keys, messages and
  signatures; every case also goes through the streaming calls in uneven pieces.
- One-leaf keys (`unittest/tools/gen_lms_oneleaf.py`, writing
  `unittest/_crypto/ssflms_ut_oneleaf.h`): the key signs at one leaf and takes its authentication
  path at random, the root being computed from it, so a valid signature of any height costs one
  path of hashes. For each family an H5 tree and H25 trees at the first and the last leaf, each
  checked by pyhsslms before it is written. These vectors are compiled into every build: the
  test asserts that each verifies exactly when its family is enabled.
- The same script writes, per family, a two-level HSS signature and the bytes an attacker would
  put over its last level to have a stream accept another message; the test overwrites the
  signature buffer between Begin and End in several ways and checks the rule under
  "Buffers while streaming".
- Keys and signatures cut short are placed at the end of their buffer, so that the
  AddressSanitizer build of the suite reports any read past a truncated input.
