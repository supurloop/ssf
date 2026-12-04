# ssfaescmac — AES-CMAC Message Authentication

[SSF](../README.md) | [Cryptography](README.md)

AES-CMAC per [RFC 4493](https://www.rfc-editor.org/rfc/rfc4493) and
[NIST SP 800-38B](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf):
a message authentication code built on the AES block cipher, with AES-128, AES-192 or AES-256
keys and a tag of 8 to 16 bytes.

**Status:** in development (aessiv_plan.txt AESSIV-T01). The full Notes, Configuration, Resources
and Function Reference come in AESSIV-T03.

[Dependencies](#dependencies) | [Notes](#notes) | [API Summary](#api-summary) | [Example](#example)

<a id="dependencies"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`ssfaes`](ssfaes.md): the key schedule and single-block AES encryption
- [`ssfcrypt`](ssfcrypt.md): `SSFCryptSecureZero`, used to wipe secrets

<a id="notes"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Notes

- There is no verify function. To check a received tag, compute the expected tag and compare
  the two with `SSFCryptCTMemEq()`, which runs in constant time. Never use `memcmp()` for this.
- `tagSize` sets the tag length, from 8 to 16 bytes, and the output is the leading `tagSize`
  bytes of the full tag (SP 800-38B §6.2). Tags under 16 bytes give weaker protection; see
  SP 800-38B Appendix A before choosing one.
- `SSFAESCMACEnd()` and `SSFAESCMACDeInit()` zeroize the context. A context must start out
  zeroed (for example `= {0}`) before `SSFAESCMACBegin()`.
- The context holds the expanded key schedule and the subkeys, all of them secret.
- The doubling step in subkey generation has no branch that depends on the secret value.
- `_SSFAESCMACDbl()` and `_SSFAESCMACEndRestart()` are internal to `ssfaessiv` (S2V) and are not
  a public API.
- The module was written only from RFC 4493 and SP 800-38B. No other implementation was ported
  or adapted; OpenSSL serves only as a black-box oracle in the unit test.

<a id="api-summary"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) API Summary

| Function | Description |
|----------|-------------|
| `void SSFAESCMAC(key, keyLen, msg, msgLen, tag, tagSize)` | One-shot CMAC |
| `void SSFAESCMACBegin(ctx, key, keyLen)` | Start an incremental CMAC |
| `void SSFAESCMACUpdate(ctx, data, dataLen)` | Absorb more message bytes |
| `void SSFAESCMACEnd(ctx, tag, tagSize)` | Output the tag and zeroize the context |
| `void SSFAESCMACDeInit(ctx)` | Zeroize the context without producing a tag |

<a id="example"></a>

## [↑](#ssfaescmac--aes-cmac-message-authentication) Example

<!-- doccheck: include ssfaescmac.h ssfcrypt.h -->
```c
/* Verify a received 16-byte tag over a message sent in two parts. */
bool CheckTag(const uint8_t key[16], const uint8_t *hdr, size_t hdrLen,
              const uint8_t *body, size_t bodyLen, const uint8_t rxTag[16])
{
    SSFAESCMACContext_t ctx = {0};
    uint8_t tag[SSF_AESCMAC_TAG_MAX_SIZE];
    bool ok;

    SSFAESCMACBegin(&ctx, key, 16u);
    SSFAESCMACUpdate(&ctx, hdr, hdrLen);
    SSFAESCMACUpdate(&ctx, body, bodyLen);
    SSFAESCMACEnd(&ctx, tag, sizeof(tag));

    ok = SSFCryptCTMemEq(tag, rxTag, sizeof(tag));
    SSFCryptSecureZero(tag, sizeof(tag));
    return ok;
}
```
