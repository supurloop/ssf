# ssfbase64url — Base64URL Encoder/Decoder

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

URL-safe Base64 (RFC 4648 §5) without `=` padding, as used by JWS / JWT (RFC 7515). Decoding is
strict.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfbase64url.h -->

<a id="dependencies"></a>

## [↑](#ssfbase64url--base64url-encoderdecoder) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfbase64`](ssfbase64.md) — the standard Base64 codec this module wraps
- [`ssfcrypt`](../_crypto/ssfcrypt.md) — secure zeroing and constant-time compares

<a id="notes"></a>

## [↑](#ssfbase64url--base64url-encoderdecoder) Notes

- **Size the encode buffer for the padded form**, `((binLen + 2) / 3) * 4 + 1` bytes: the
  standard encoding is produced first, then padding is stripped.
- **Decode is strict.** Padding is optional but, if present, must be complete. Returns `false`
  for `+`, `/` or any other non-§5 character, `=` anywhere but the end, partial padding, and
  non-canonical trailing bits (§3.5).
- **Failure leaves nothing behind:** on `false`, the length output is `0` and anything written to
  the output buffer is zeroed.
- Encoding, decoding and the alphabet checks are constant-time per character, and the decoder's
  stack copy is wiped, so the module is safe for JWK keys and secrets.

<a id="configuration"></a>

## [↑](#ssfbase64url--base64url-encoderdecoder) Configuration

Options live in [`_opt/ssfbase64url_opt.h`](../../_opt/ssfbase64url_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="cfg-max-encoded-len"></a>`SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN` | `1024` | Decoder stack buffer size in bytes; the longest decodable input is this minus 5 characters. Must be `>= 8`. Sets the decoder's peak stack. |

The unit-test entry point is gated by `SSF_CONFIG_BASE64URL_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfbase64url--base64url-encoderdecoder) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 500–510 B | — | 400 B–1.1 KB | — |

- **Peak Stack:** [`SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN`](#cfg-max-encoded-len) sizes `SSFBase64URLDecode()`'s scratch buffer, 1 B per byte: 256 gives 400 B, the default 1024 gives 1.1 KB. Encoding stays under 100 B.

<a id="api-summary"></a>

## [↑](#ssfbase64url--base64url-encoderdecoder) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFBase64URLEncode(bin, binLen, b64UrlStrOut, b64UrlStrSize, b64UrlStrLenOut)`](#ssfbase64urlencode) | Encode to unpadded Base64URL |
| [`bool SSFBase64URLDecode(b64UrlStr, b64UrlStrLen, binOut, binSize, binLenOut)`](#ssfbase64urldecode) | Strictly decode Base64URL |

<a id="function-reference"></a>

## [↑](#ssfbase64url--base64url-encoderdecoder) Function Reference

<a id="ssfbase64urlencode"></a>

### [↑](#ssfbase64url--base64url-encoderdecoder) [`bool SSFBase64URLEncode()`](#functions)

```c
bool SSFBase64URLEncode(const uint8_t *bin, size_t binLen,
                        SSFCStrOut_t b64UrlStrOut, size_t b64UrlStrSize, size_t *b64UrlStrLenOut);
```

Encodes `bin` as a null-terminated, unpadded Base64URL string.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bin` | in | `const uint8_t *` | Data. Non-`NULL`. |
| `binLen` | in | `size_t` | Data length |
| `b64UrlStrOut` | out | `SSFCStrOut_t` | Output string. Non-`NULL`. |
| `b64UrlStrSize` | in | `size_t` | Size of `b64UrlStrOut`. `> 0`; needs `((binLen + 2) / 3) * 4 + 1` to succeed. |
| `b64UrlStrLenOut` | out | `size_t *` | Characters written, excluding the terminator. Required (unlike [`SSFBase64Encode()`](ssfbase64.md#ssfbase64encode)). |

**Returns:** `true` on success; `false` if `b64UrlStrSize` is too small, with `b64UrlStrOut` zeroed and
`*b64UrlStrLenOut` `0`.

<!-- doccheck: body -->
```c
uint8_t bin[] = {0xfbu, 0xffu};
char out[5];
size_t outLen;

if (SSFBase64URLEncode(bin, sizeof(bin), out, sizeof(out), &outLen))
{
    /* out == "-_8", outLen == 3  (standard Base64 would be "+/8=") */
}
```

---

<a id="ssfbase64urldecode"></a>

### [↑](#ssfbase64url--base64url-encoderdecoder) [`bool SSFBase64URLDecode()`](#functions)

```c
bool SSFBase64URLDecode(SSFCStrIn_t b64UrlStr, size_t b64UrlStrLen,
                        uint8_t *binOut, size_t binSize, size_t *binLenOut);
```

Decodes a padded or unpadded Base64URL string ([rules](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `b64UrlStr` | in | `SSFCStrIn_t` | Base64URL string. Non-`NULL`; need not be null-terminated. |
| `b64UrlStrLen` | in | `size_t` | Input length. Longer than [`SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN`](#cfg-max-encoded-len)` - 5` returns `false`. |
| `binOut` | out | `uint8_t *` | Decoded data. Non-`NULL`. |
| `binSize` | in | `size_t` | Size of `binOut`; at most `(b64UrlStrLen * 3) / 4` is needed |
| `binLenOut` | out | `size_t *` | Bytes decoded. Non-`NULL`. |

**Returns:** `true` on success; `false` if the input is too long or invalid or `binOut` is too
small, with `*binLenOut` `0` and partial output zeroed.

<!-- doccheck: body -->
```c
uint8_t out[2];
size_t outLen;

if (SSFBase64URLDecode("-_8", 3u, out, sizeof(out), &outLen))
{
    /* outLen == 2, out[0..1] == {0xfb, 0xff} */
}

if (SSFBase64URLDecode("-_8=", 4u, out, sizeof(out), &outLen)) { /* padded: same result */ }

if (!SSFBase64URLDecode("+/8", 3u, out, sizeof(out), &outLen)) { /* standard alphabet: false */ }
```
