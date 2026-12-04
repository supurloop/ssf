# ssflms — LMS / HSS signature verification

[SSF](../README.md) | [Cryptography](README.md)

Verification of Leighton-Micali hash-based signatures (LMS) and of their multi-level form, the
Hierarchical Signature System (HSS), as specified in RFC 8554. These are post-quantum signatures
whose security rests only on the hash function. Their usual embedded use is checking firmware
and update images.

**Status: in development.** This version is task T01 of `lms_plan.txt` at the repository root.
It verifies LMS and HSS signatures for the SHA-256 parameter sets of RFC 8554: LMS types with
m = 32 and heights 5, 10, 15, 20 and 25, and LM-OTS types with n = 32 and Winternitz widths 1,
2, 4 and 8. The streaming interface, the SHA-256/192 and SHAKE256 parameter sets of NIST
SP 800-208 and the extra vector sources come in task T02.

The module verifies only. It does not generate keys or sign, so it needs no private key or
signing state.

The module is written from the RFC 8554 text alone; no code from another implementation was
used. Other implementations serve only as black-box test oracles, and published test vectors
are one part of the validation, not all of it (see [Test data](#test-data)).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [API Summary](#api-summary)

<a id="dependencies"></a>

## [↑](#ssflms--lms--hss-signature-verification) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`ssfsha2`](ssfsha2.md): SHA-256, needed whenever a SHA-256 family is enabled.

<a id="notes"></a>

## [↑](#ssflms--lms--hss-signature-verification) Notes

- Formats (RFC 8554), all integers big-endian:
  - LMS public key: type, LM-OTS type, the 16-byte tree identifier I, the root T[1] (m bytes);
    56 bytes for m = 32.
  - LMS signature: q, the LM-OTS signature (its type, C and p chain values of n bytes), the LMS
    type, then h authentication path nodes of m bytes; 12 + n (p + 1) + m h bytes.
  - HSS public key: the number of levels L (1..8), then the top-level LMS public key.
  - HSS signature: L - 1, then for each lower level the LMS signature and the public key it
    signs, then the bottom level's signature over the message.
- Each level of an HSS key may use different LMS and LM-OTS types.
- Rejections: a signature is valid only if every typecode is one this build accepts, each
  level's types match the public key they are checked against, q is a leaf of its tree, L is
  within 1 .. `SSF_LMS_CONFIG_MAX_LEVELS` and matches the signature's level count, and every
  length is exact. Trailing bytes after the last signature are rejected.
- Signatures are public, so verification does not need to run in constant time.
- Cost grows with the Winternitz width: each chain takes up to 2^w - 1 hash steps, so W8 keys
  give the smallest signatures and the slowest verification. See [Cost](#cost).
- The base patent of the Leighton-Micali scheme (US 5,432,852) has expired. NIST SP 800-208
  restricts signing to hardware modules; this module only verifies. Implementing RFC 8554
  verification does not make a product "FIPS validated"; that needs separate CAVP / CMVP
  certification. This is an engineering note, not legal advice.

<a id="cost"></a>

### Cost

Measured for this version, gcc `-Os`:

| | Cortex-M4 (Thumb-2) | Cortex-M0+ (ARMv6-M) |
|---|---|---|
| Flash, `ssflms.c` | 1,332 B | 1,396 B |
| Flash, `ssfsha2.c` it uses | 1,330 B | 1,398 B |
| Static RAM, `ssflms.c` | 0 B | 0 B |
| Stack, `SSFLMSVerify`, deepest path including SHA-256 | 1,024 B | 1,040 B |
| Instructions, RFC 8554 Test Case 2 (H10/W4 over H5/W8) | 22.3 M | |
| Instructions, RFC 8554 Test Case 1 (H5/W8 over H5/W8) | 38.2 M | |

Flash and stack come from `tools/stack-usage/run.sh`. Instructions were counted under
qemu-arm, with ARMv7-A Thumb-2 standing in for Cortex-M4; they are not cycles. One SHA-256 call
costs about 4.4 K instructions there, and a W8 level needs about 4,340 of them on average.

<a id="configuration"></a>

## [↑](#ssflms--lms--hss-signature-verification) Configuration

In [`_opt/ssflms_opt.h`](../_opt/ssflms_opt.h):

| Option | Default | Meaning |
|---|---|---|
| `SSF_LMS_CONFIG_ENABLE_SHA256_M32` | 1 | Accept the SHA-256 m = 32 / n = 32 types. With every family 0 the module compiles to nothing. |
| `SSF_LMS_CONFIG_MAX_LEVELS` | 8 | Most HSS levels accepted, 1..8. A key with more levels is rejected. |

<a id="api-summary"></a>

## [↑](#ssflms--lms--hss-signature-verification) API Summary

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

<a id="test-data"></a>

## [↑](#ssflms--lms--hss-signature-verification) Test data

- RFC 8554 Appendix F, Test Cases 1 and 2, both two-level HSS signatures. The unit test checks
  each case whole, and each level on its own through `SSFLMSVerifyTree`.
  `unittest/tools/gen_rfc8554_lms.py` writes `unittest/_crypto/ssflms_ut_rfc8554.h` from the RFC
  text; it checks the text's SHA-256 and every structure length.
- Every rejection rule above, built by editing the Appendix F data, plus bit flips across the
  key, the message and the signature.
- Appendix F covers W4, W8, H5 and H10 only. The other parameter sets get vectors in T02, from
  NIST ACVP and an independent implementation used as a black-box oracle.
