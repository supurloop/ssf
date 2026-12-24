# ssfpem — PEM Block Codec

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Decodes and encodes RFC 7468 ("PEM") blocks (`-----BEGIN <label>-----`, Base64,
`-----END <label>-----`) one at a time, in caller buffers.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfpem.h -->

<a id="dependencies"></a>

## [↑](#ssfpem--pem-block-codec) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfbase64`](ssfbase64.md) — Base64
- [`ssfcrypt`](../_crypto/ssfcrypt.md) — secure zeroing

<a id="notes"></a>

## [↑](#ssfpem--pem-block-codec) Notes

- **One block per call:** call [`SSFPEMDecodeNext()`](#ssfpemdecodenext) until it returns
  `SSF_PEM_END` to walk a buffer of several blocks (a CA bundle, an `EC PARAMETERS` block
  before a key).
- **Decoder accepts:** any text before, between and after blocks; LF, CR or CRLF; a
  `-----BEGIN ` only at the start of the input, of a line, or at `*posInOut` (not indented),
  one UTF-8 byte order mark before it being skipped; whitespace (space, HT, LF, VT, FF, CR)
  anywhere in the Base64, and no
  line breaks at all, so a block flattened onto one line (as in an environment variable or JSON
  value) decodes. After the END's dashes: blanks, then a line end, the end of input, or the next
  `-----BEGIN `.
- **Skipped without an error:** a block that is indented or commented out, being text.
- **Decoder refuses (`SSF_PEM_ERR`):** a missing or mismatched END label; non-Base64 text,
  including RFC 1421 headers such as `Proc-Type: 4,ENCRYPTED` (legacy encrypted keys); an
  incomplete group; data after padding; non-canonical padding; an empty or over-long label, or
  one outside RFC 7468 §3 (printable ASCII, each space or `-` alone between two other
  characters); a block cut off by `pemLen`.
- **On decode failure** all `derSize` output bytes are zeroed (a block may hold a private key)
  and `*posInOut` is unchanged.
- **The encoder** writes OpenSSL's layout: BEGIN line, Base64 in 64-character lines, END line,
  each ending in LF, then a NUL. Any label it accepts the decoder accepts, and vice versa.
- **On encode failure** (`pemSize` too small) all `pemSize` bytes are zeroed.
- **Labels are not policed:** the encoder writes any well-formed label. RFC 7468 forbids writing
  some old ones: use `CERTIFICATE`, not `X509 CERTIFICATE` or `X.509 CERTIFICATE` (§5.1), and
  `X509 CRL`, not `CRL` (§6), and `CERTIFICATE REQUEST`, not `NEW CERTIFICATE REQUEST` (§7);
  never write `CERTIFICATE CHAIN` (§8).
- **Measure first:** pass `derOutOpt == NULL` / `pemOutOpt == NULL` to get the length only, or size
  the encode buffer with [`SSF_PEM_ENCODE_SIZE()`](#ssf-pem-encode-size).
- Encoding and Base64 decoding are constant-time in the data; the decoder's timing depends only
  on the text layout and length, so both are safe for private keys.

<a id="configuration"></a>

## [↑](#ssfpem--pem-block-codec) Configuration

No options. The unit test is gated by `SSF_CONFIG_PEM_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfpem--pem-block-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.3 KB | — | 150 B | — |

<a id="api-summary"></a>

## [↑](#ssfpem--pem-block-codec) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`SSFPEMResult_t SSFPEMDecodeNext(pem, pemLen, posInOut, labelOut, labelLenOut, derOutOpt, derSize, derLenOut)`](#ssfpemdecodenext) | Decode the next block |
| [`bool SSFPEMLabelIs(label, labelLen, cmpStr)`](#ssfpemlabelis) | Compare a label with a C string |
| [`bool SSFPEMEncode(labelStr, derOpt, derLen, pemOutOpt, pemSize, pemLenOut)`](#ssfpemencode) | Encode one block |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-pem-max-label-len"></a>`SSF_PEM_MAX_LABEL_LEN` | Constant | `40` — longest label |
| <a id="ssf-pem-encode-size"></a>`SSF_PEM_ENCODE_SIZE(labelLen, derLen)` | Macro | Bytes `SSFPEMEncode()` writes, NUL included; a constant expression, so it can size a static array |
| `SSFPEMResult_t` | Enum | `SSF_PEM_BLOCK` (decoded), `SSF_PEM_END` (no more blocks), `SSF_PEM_ERR` (malformed), `SSF_PEM_ERR_SIZE` (output too small) |

<a id="function-reference"></a>

## [↑](#ssfpem--pem-block-codec) Function Reference

<a id="ssfpemdecodenext"></a>

### [↑](#ssfpem--pem-block-codec) [`SSFPEMResult_t SSFPEMDecodeNext()`](#functions)

```c
SSFPEMResult_t SSFPEMDecodeNext(const char *pem, size_t pemLen, size_t *posInOut,
                                const char **labelOut, size_t *labelLenOut,
                                uint8_t *derOutOpt, size_t derSize, size_t *derLenOut);
```

Finds the next block at or after `*posInOut`, decodes it and advances `*posInOut` past it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pem` | in | `const char *` | Input text; need not be NUL-terminated. Non-`NULL`. |
| `pemLen` | in | `size_t` | Input length |
| `posInOut` | in-out | `size_t *` | Search offset, start at `0`; advanced on `SSF_PEM_BLOCK`. Non-`NULL`, `<= pemLen`. |
| `labelOut` | out | `const char **` | Label, pointing into `pem`, not NUL-terminated; compare with [`SSFPEMLabelIs()`](#ssfpemlabelis). Non-`NULL`. |
| `labelLenOut` | out | `size_t *` | Label length. Non-`NULL`. |
| `derOutOpt` | out | `uint8_t *` | Decoded bytes, or `NULL` to check and measure only. Must not overlap `pem`. |
| `derSize` | in | `size_t` | Size of `derOutOpt` |
| `derLenOut` | out | `size_t *` | Decoded length. Non-`NULL`. |

**Returns:** a [`SSFPEMResult_t`](#definitions); outputs are set only on `SSF_PEM_BLOCK`.

<!-- doccheck: body -->
```c
const char *text = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
size_t textLen = strlen(text);
size_t pos = 0;
const char *label;
size_t labelLen;
uint8_t der[2048];
size_t derLen;
SSFPEMResult_t r;

while ((r = SSFPEMDecodeNext(text, textLen, &pos, &label, &labelLen, der, sizeof(der),
                             &derLen)) == SSF_PEM_BLOCK)
{
    if (SSFPEMLabelIs(label, labelLen, "CERTIFICATE")) { /* der[0..derLen) is one certificate */ }
}
if (r != SSF_PEM_END) { /* malformed block or too large: do not use a partial result */ }
```

---

<a id="ssfpemlabelis"></a>

### [↑](#ssfpem--pem-block-codec) [`bool SSFPEMLabelIs()`](#functions)

```c
bool SSFPEMLabelIs(const char *label, size_t labelLen, const char *cmpStr);
```

Compares a decoded label with a C string.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `label` | in | `const char *` | Label from `SSFPEMDecodeNext()`. Non-`NULL`. |
| `labelLen` | in | `size_t` | Label length |
| `cmpStr` | in | `const char *` | NUL-terminated string. Non-`NULL`. |

**Returns:** `true` if the label equals `cmpStr` exactly (same length, same bytes).

---

<a id="ssfpemencode"></a>

### [↑](#ssfpem--pem-block-codec) [`bool SSFPEMEncode()`](#functions)

```c
bool SSFPEMEncode(const char *labelStr, const uint8_t *derOpt, size_t derLen, char *pemOutOpt,
                  size_t pemSize, size_t *pemLenOut);
```

Encodes `derOpt` as one block.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `labelStr` | in | `const char *` | NUL-terminated label, e.g. `"CERTIFICATE REQUEST"`: 1..`SSF_PEM_MAX_LABEL_LEN` characters 0x20..0x7E, no `-----`, not ending in `-`; otherwise traps. Non-`NULL`. |
| `derOpt` | in | `const uint8_t *` | Data. May be `NULL` if `derLen` is `0`. |
| `derLen` | in | `size_t` | Data length, `<= SIZE_MAX / 2` |
| `pemOutOpt` | out | `char *` | Block and NUL, or `NULL` to measure only. Must not overlap `derOpt` or `labelStr`. |
| `pemSize` | in | `size_t` | Size of `pemOutOpt`; `SSF_PEM_ENCODE_SIZE(strlen(labelStr), derLen)` is enough |
| `pemLenOut` | out | `size_t *` | Block length without the NUL; set even on failure. Non-`NULL`. |

**Returns:** `true` if written or measured; `false` if `pemSize` is too small.

<!-- doccheck: body -->
```c
uint8_t csrDer[256] = { 0 };         /* e.g. a CSR from ssfx509 */
size_t csrDerLen = sizeof(csrDer);
char csrPem[SSF_PEM_ENCODE_SIZE(19u, sizeof(csrDer))];  /* 19 = strlen("CERTIFICATE REQUEST") */
size_t csrPemLen;

if (SSFPEMEncode("CERTIFICATE REQUEST", csrDer, csrDerLen, csrPem, sizeof(csrPem), &csrPemLen))
{
    /* csrPem[0..csrPemLen) is the block; csrPem[csrPemLen] is its NUL */
}
```
