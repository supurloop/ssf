# ssfaessiv — AES-SIV Deterministic Authenticated Encryption

[SSF](../README.md) | [Cryptography](README.md)

AES-SIV per [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297): authenticated encryption that
resists nonce misuse. It is built from [AES-CMAC](ssfaescmac.md) (S2V, which computes the
synthetic IV `V`) and [AES-CTR](ssfaesctr.md). Without a nonce it is deterministic: the same key,
associated data and plaintext always give the same `V` and ciphertext.

**Status:** in development (aessiv_plan.txt AESSIV-T02). The full Notes, Configuration, Resources
and Function Reference come in AESSIV-T03.

[Dependencies](#dependencies) | [Notes](#notes) | [API Summary](#api-summary) | [Example](#example)

<a id="dependencies"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`ssfaescmac`](ssfaescmac.md): S2V
- [`ssfaesctr`](ssfaesctr.md): the CTR keystream
- [`ssfaes`](ssfaes.md), through the two modules above
- [`ssfcrypt`](ssfcrypt.md): constant-time compare and secure zeroing

<a id="notes"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Notes

- Key sizes: `keyLen` is 32, 48 or 64 bytes, for AES-128, AES-192 or AES-256. The key is
  `K1 || K2`: the left half drives S2V and the right half drives CTR.
- `V` (`SSF_AESSIV_V_SIZE`, 16 bytes) is both the IV and the authentication tag. Store or send
  it alongside the ciphertext. The ciphertext is the same length as the plaintext.
- Associated data is an array of `SSFAESSIVAD_t` components (at most `SSF_AESSIV_MAX_AD`, 126),
  and each component is authenticated separately, in order. For nonce-based use, pass the
  nonce as the last component. `ad` may be `NULL` only when `adCount` is 0, and a component's
  `data` may be `NULL` only when its `dataLen` is 0.
- In place: `ct == pt` is allowed for both `SSFAESSIVEncrypt()` and `SSFAESSIVDecrypt()`.
  Buffers that partly overlap are not allowed.
- `SSFAESSIVDecrypt()` compares `V` in constant time. On mismatch it zeroizes
  `pt[0 .. ctLen)` and returns `false`.
- Deterministic use reveals when the same plaintext is encrypted twice under the same
  associated data. That is how SIV is meant to behave; add a nonce component when it matters.
- Streaming: `SSFAESSIVTag()` computes `V` from a plaintext in RAM. Then
  `SSFAESSIVCTRBegin()` / `SSFAESSIVCTRCrypt()` / `SSFAESSIVCTRDeInit()` produce the same
  ciphertext as `SSFAESSIVEncrypt()`, in chunks of any size.
- Secret intermediates are wiped, and the CTR context is zeroized by `SSFAESSIVCTRDeInit()`.
  A CTR context must start out zeroed (for example `= {0}`).
- The module was written only from RFC 5297. No other implementation was ported or adapted;
  OpenSSL and Python `cryptography` serve only as black-box oracles for test vectors.

<a id="api-summary"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) API Summary

| Function | Description |
|----------|-------------|
| `void SSFAESSIVEncrypt(key, keyLen, ad, adCount, pt, ptLen, v, ct, ctSize)` | One-shot encrypt; outputs `V` and the ciphertext |
| `bool SSFAESSIVDecrypt(key, keyLen, ad, adCount, ct, ctLen, v, pt, ptSize)` | One-shot decrypt and verify |
| `void SSFAESSIVTag(key, keyLen, ad, adCount, pt, ptLen, v)` | Compute `V` only |
| `void SSFAESSIVCTRBegin(ctx, key, keyLen, v)` | Start a CTR stream from a known `V` |
| `void SSFAESSIVCTRCrypt(ctx, in, out, len)` | Encrypt the next chunk |
| `void SSFAESSIVCTRDeInit(ctx)` | Zeroize the CTR context |

<a id="example"></a>

## [↑](#ssfaessiv--aes-siv-deterministic-authenticated-encryption) Example

<!-- doccheck: include ssfaessiv.h -->
```c
/* Seal a record under a 64-byte SIV key, binding it to its name; then open it in place. */
bool SealOpen(const uint8_t key[64], const char *name, uint8_t *rec, size_t recLen)
{
    SSFAESSIVAD_t ad[1];
    uint8_t v[SSF_AESSIV_V_SIZE];

    ad[0].data = (const uint8_t *)name;
    ad[0].dataLen = strlen(name);

    SSFAESSIVEncrypt(key, 64u, ad, 1u, rec, recLen, v, rec, recLen);
    /* ... store v and rec, read them back ... */
    return SSFAESSIVDecrypt(key, 64u, ad, 1u, rec, recLen, v, rec, recLen);
}
```
