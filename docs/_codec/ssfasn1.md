# ssfasn1 — ASN.1 DER Encoder/Decoder

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

ASN.1 DER (X.690) encoder and decoder, used by [`ssfrsa`](../_crypto/ssfrsa.md),
[`ssfecdsa`](../_crypto/ssfecdsa.md) and X.509 parsing. The decoder is zero-copy; the encoder
measures, then writes.

[Dependencies](#dependencies) | [Limitations](#limitations) | [Tag Representation](#tag-representation) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfasn1.h -->

<a id="dependencies"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfdtime`](../_time/ssfdtime.md) — time and date conversion

<a id="limitations"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) Limitations

- Tag numbers 0–127 only (one- or two-byte tags).
- Definite length only; BER indefinite length is rejected.
- Content length at most `2^32 − 1` bytes.
- No arc-array OID encoder; [`SSFASN1EncOIDRaw()`](#ssfasn1encoidraw) takes the DER body bytes.

<a id="tag-representation"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) Tag Representation

A tag is a `uint16_t`: the low byte is the first DER tag byte (class, constructed bit, number or
`0x1F`); the high byte is the extension byte for numbers 31–127, else `0`. So
`SSF_ASN1_TAG_SEQUENCE` is `0x0030` and `SSF_ASN1_TAG_DATE` (universal 31) is `0x1F1F`.

[Context-tag macros](#context-tags) cover numbers 0–30; build higher numbers by hand
(`(n << 8) | 0x9F` for context-specific constructed).

<a id="notes"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) Notes

- **Keep the DER buffer alive** while you use pointers a decoder returned; they point into it.
- **Walk with cursors:** each decoder reads `*cursor` and, on success, writes the advanced
  cursor to `*next`. On `false` nothing is consumed: `*next` is unchanged and the other outputs
  are undefined.
- **Decoders return `false` on any non-DER input:** wrong tag, truncation, non-minimal length,
  indefinite length, non-minimal INTEGER.
- **Encoders measure, then write:** call with `bufOpt == NULL` to get the size in
  `*bytesWritten`, then again with a buffer at least that big. On `false` (buffer too small,
  value out of range) `*bytesWritten` is `0`.
- **Context tags:** use `SSF_ASN1_CONTEXT_EXPLICIT(n)` for EXPLICIT; use
  `SSF_ASN1_CONTEXT_IMPLICIT(n)` for IMPLICIT, OR-ing in `SSF_ASN1_CONSTRUCTED` when the
  underlying type is constructed.

<a id="configuration"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) Configuration

Options are in [`ssfasn1_opt.h`](../../_opt/ssfasn1_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="cfg-max-oid-arcs"></a>`SSF_ASN1_CONFIG_MAX_OID_ARCS` | `12` | A suggested size for the arc array given to [`SSFASN1DecGetOID()`](#ssfasn1decgetoid). The module does not use it; the limit is the caller's `oidArcsSize`. |

<a id="resources"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.9 KB | — | 200–220 B | — |

- No levers move these figures. The peak is in the time decoders.

<a id="api-summary"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) API Summary

<a id="functions-cursor"></a>

### Decoder — Cursor Operations

| Function | Description |
|----------|-------------|
| [`bool SSFASN1DecGetTLV(cursor, tagOut, valueOut, valueLenOut, next)`](#ssfasn1decgettlv) | Read any TLV |
| [`bool SSFASN1DecOpenConstructed(cursor, expectedTag, inner, next)`](#ssfasn1decopenconstructed) | Enter a SEQUENCE, SET or context-tagged element |
| [`bool SSFASN1DecPeekTag(cursor, tagOut)`](#ssfasn1decpeektag) | Read the next tag without advancing |
| [`bool SSFASN1DecSkip(cursor, next)`](#ssfasn1decskip) | Skip one TLV |
| [`bool SSFASN1DecIsEmpty(cursor)`](#ssfasn1decisempty) | No bytes left? |

<a id="functions-decode-prim"></a>

### Decoder — Primitive Types

| Function | Description |
|----------|-------------|
| [`bool SSFASN1DecGetBool(cursor, valOut, next)`](#ssfasn1decgetbool) | BOOLEAN |
| [`bool SSFASN1DecGetInt(cursor, intBufOut, intLenOut, next)`](#ssfasn1decgetint) | INTEGER, as its DER bytes |
| [`bool SSFASN1DecGetIntU64(cursor, valOut, next)`](#ssfasn1decgetintu64) | Non-negative INTEGER as `uint64_t` |
| [`bool SSFASN1DecGetUInt(cursor, uintBufOut, uintLenOut, next)`](#ssfasn1decgetuint) | Non-negative INTEGER as magnitude bytes |
| [`bool SSFASN1DecGetBitString(cursor, bitsOut, bitsLenOut, unusedBitsOut, next)`](#ssfasn1decgetbitstring) | BIT STRING |
| [`bool SSFASN1DecGetOctetString(cursor, octetsOut, octetsLenOut, next)`](#ssfasn1decgetoctetstring) | OCTET STRING |
| [`bool SSFASN1DecGetNull(cursor, next)`](#ssfasn1decgetnull) | NULL |
| [`bool SSFASN1DecGetOID(cursor, oidArcsOut, oidArcsSize, oidArcsLenOut, next)`](#ssfasn1decgetoid) | OID as arcs |
| [`bool SSFASN1DecGetOIDRaw(cursor, oidRawOut, oidRawLenOut, next)`](#ssfasn1decgetoidraw) | OID as DER body bytes |
| [`bool SSFASN1DecGetString(cursor, strOut, strLenOut, strTagOutOpt, next)`](#ssfasn1decgetstring) | Any of six string types |
| [`bool SSFASN1DecGetTime(cursor, unixSecOut, next)`](#ssfasn1decgettime) | UTCTime or GeneralizedTime → Unix seconds |
| [`bool SSFASN1DecGetDate(cursor, unixSecOut, next)`](#ssfasn1decgetdate) | DATE → Unix seconds |
| [`bool SSFASN1DecGetDateTime(cursor, unixSecOut, next)`](#ssfasn1decgetdatetime) | DATE-TIME → Unix seconds |

<a id="functions-encode"></a>

### Encoder

| Function | Description |
|----------|-------------|
| [`bool SSFASN1EncTagLen(bufOpt, bufOptSize, tag, contentLen, bytesWritten)`](#ssfasn1enctaglen) | Tag and length only |
| [`bool SSFASN1EncBool(bufOpt, bufOptSize, val, bytesWritten)`](#ssfasn1encbool) | BOOLEAN |
| [`bool SSFASN1EncInt(bufOpt, bufOptSize, intBuf, intLen, bytesWritten)`](#ssfasn1encint) | INTEGER from DER bytes |
| [`bool SSFASN1EncUInt(bufOpt, bufOptSize, magBuf, magLen, bytesWritten)`](#ssfasn1encuint) | INTEGER from an unsigned magnitude |
| [`bool SSFASN1EncIntU64(bufOpt, bufOptSize, val, bytesWritten)`](#ssfasn1encintu64) | INTEGER from `uint64_t` |
| [`bool SSFASN1EncBitString(bufOpt, bufOptSize, bits, bitsLen, unusedBits, bytesWritten)`](#ssfasn1encbitstring) | BIT STRING |
| [`bool SSFASN1EncOctetString(bufOpt, bufOptSize, octets, octetsLen, bytesWritten)`](#ssfasn1encoctetstring) | OCTET STRING |
| [`bool SSFASN1EncNull(bufOpt, bufOptSize, bytesWritten)`](#ssfasn1encnull) | NULL |
| [`bool SSFASN1EncOIDRaw(bufOpt, bufOptSize, oidRaw, oidRawLen, bytesWritten)`](#ssfasn1encoidraw) | OID from DER body bytes |
| [`bool SSFASN1EncString(bufOpt, bufOptSize, strTag, str, strLen, bytesWritten)`](#ssfasn1encstring) | Any of six string types |
| [`bool SSFASN1EncUTCTime(bufOpt, bufOptSize, unixSec, bytesWritten)`](#ssfasn1encutctime) | UTCTime |
| [`bool SSFASN1EncGeneralizedTime(bufOpt, bufOptSize, unixSec, bytesWritten)`](#ssfasn1encgeneralizedtime) | GeneralizedTime |
| [`bool SSFASN1EncDate(bufOpt, bufOptSize, unixSec, bytesWritten)`](#ssfasn1encdate) | DATE |
| [`bool SSFASN1EncDateTime(bufOpt, bufOptSize, unixSec, bytesWritten)`](#ssfasn1encdatetime) | DATE-TIME |
| [`bool SSFASN1EncWrap(bufOpt, bufOptSize, tag, content, contentLen, bytesWritten)`](#ssfasn1encwrap) | Wrap encoded content in a tag and length |

### Tag Constants

| Symbol | Value | Tag |
|--------|------:|-----|
| `SSF_ASN1_TAG_BOOLEAN` | `0x0001` | BOOLEAN |
| `SSF_ASN1_TAG_INTEGER` | `0x0002` | INTEGER |
| `SSF_ASN1_TAG_BIT_STRING` | `0x0003` | BIT STRING |
| `SSF_ASN1_TAG_OCTET_STRING` | `0x0004` | OCTET STRING |
| `SSF_ASN1_TAG_NULL` | `0x0005` | NULL |
| `SSF_ASN1_TAG_OID` | `0x0006` | OBJECT IDENTIFIER |
| `SSF_ASN1_TAG_UTF8_STRING` | `0x000C` | UTF8String |
| `SSF_ASN1_TAG_PRINTABLE_STRING` | `0x0013` | PrintableString |
| `SSF_ASN1_TAG_T61_STRING` | `0x0014` | TeletexString (legacy) |
| `SSF_ASN1_TAG_IA5_STRING` | `0x0016` | IA5String |
| `SSF_ASN1_TAG_UTC_TIME` | `0x0017` | UTCTime |
| `SSF_ASN1_TAG_GENERALIZED_TIME` | `0x0018` | GeneralizedTime |
| `SSF_ASN1_TAG_UNIVERSAL_STRING` | `0x001C` | UniversalString |
| `SSF_ASN1_TAG_BMP_STRING` | `0x001E` | BMPString |
| `SSF_ASN1_TAG_SEQUENCE` | `0x0030` | SEQUENCE / SEQUENCE OF |
| `SSF_ASN1_TAG_SET` | `0x0031` | SET / SET OF |
| `SSF_ASN1_TAG_DATE` | `0x1F1F` | DATE (universal 31) |
| `SSF_ASN1_TAG_DATE_TIME` | `0x211F` | DATE-TIME (universal 33) |

Class bits, for the first tag byte:

| Symbol | Value |
|--------|------:|
| `SSF_ASN1_CLASS_UNIVERSAL` | `0x00` |
| `SSF_ASN1_CLASS_APPLICATION` | `0x40` |
| `SSF_ASN1_CLASS_CONTEXT` | `0x80` |
| `SSF_ASN1_CLASS_PRIVATE` | `0xC0` |
| `SSF_ASN1_CONSTRUCTED` | `0x20` |

<a id="context-tags"></a>

Context-tag macros, `n` in `[0, 30]`:

| Macro | Expansion | Use |
|-------|-----------|-----|
| `SSF_ASN1_CONTEXT_EXPLICIT(n)` | `0x80 \| 0x20 \| n` | EXPLICIT: wraps the underlying TLV |
| `SSF_ASN1_CONTEXT_IMPLICIT(n)` | `0x80 \| n` | IMPLICIT: replaces a primitive tag; OR in `SSF_ASN1_CONSTRUCTED` for a constructed type |

### Types

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-cursor"></a>`SSFASN1Cursor_t` | Struct | `{ const uint8_t *buf; uint32_t bufLen; }`: the bytes still to decode |
| `SSF_ASN1_TIME_FAR_FUTURE` | Constant | `7258118400` (2200-01-01T00:00:00Z); see [`SSFASN1DecGetTime()`](#ssfasn1decgettime) |

<a id="function-reference"></a>

## [↑](#ssfasn1--asn1-der-encoderdecoder) Function Reference

<a id="cursor-operations"></a>

### [↑](#functions-cursor) Cursor Operations

<a id="decoder-params"></a>

Decoders read at `cursor` and write `next` only on success ([Notes](#notes)).

<a id="ssfasn1decgettlv"></a>
```c
bool SSFASN1DecGetTLV(const SSFASN1Cursor_t *cursor, uint16_t *tagOut,
                      const uint8_t **valueOut, uint32_t *valueLenOut,
                      SSFASN1Cursor_t *next);
```
Reads the TLV at `cursor`, whatever its tag.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `tagOut` | out | `uint16_t *` | Tag. Non-`NULL`. |
| `valueOut` | out | `const uint8_t **` | Value, pointing into the input. Non-`NULL`. |
| `valueLenOut` | out | `uint32_t *` | Value length. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on an empty cursor or malformed DER, including tag `0x00`.

<a id="ssfasn1decopenconstructed"></a>
```c
bool SSFASN1DecOpenConstructed(const SSFASN1Cursor_t *cursor, uint16_t expectedTag,
                               SSFASN1Cursor_t *inner, SSFASN1Cursor_t *next);
```
Checks the tag and returns a cursor over the element's contents (`inner`) and one past the
whole element (`next`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `expectedTag` | in | `uint16_t` | A constructed tag (`SSF_ASN1_CONSTRUCTED` set), e.g. `SSF_ASN1_TAG_SEQUENCE`; a primitive tag traps |
| `inner` | out | `SSFASN1Cursor_t *` | Cursor over the contents. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a tag mismatch or malformed DER.

<a id="ssfasn1decpeektag"></a>
```c
bool SSFASN1DecPeekTag(const SSFASN1Cursor_t *cursor, uint16_t *tagOut);
```
Reads the next tag without advancing, for OPTIONAL fields. It does not check that the content
fits, so still check the decoder that follows.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `tagOut` | out | `uint16_t *` | Tag. Non-`NULL`. |

**Returns:** `true` on success; `false` if the cursor is empty or the tag and length cannot be read.

**Example (OPTIONAL field):**

<!-- doccheck: body -->
```c
const uint8_t der[] = { 0xA0u, 0x03u, 0x02u, 0x01u, 0x02u };   /* [0] { INTEGER 2 } */
SSFASN1Cursor_t inner = { der, sizeof(der) };
uint16_t tag;
SSFASN1Cursor_t next;

if (SSFASN1DecPeekTag(&inner, &tag) && tag == SSF_ASN1_CONTEXT_EXPLICIT(0))
{
    /* OPTIONAL [0] field present — decode it */
}
else
{
    /* skip; field was omitted */
}
```

<a id="ssfasn1decskip"></a>
```c
bool SSFASN1DecSkip(const SSFASN1Cursor_t *cursor, SSFASN1Cursor_t *next);
```
Skips one TLV; [`SSFASN1DecGetTLV()`](#ssfasn1decgettlv) without the outputs.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on malformed DER.

<a id="ssfasn1decisempty"></a>
```c
bool SSFASN1DecIsEmpty(const SSFASN1Cursor_t *cursor);
```
Ends a loop over a SEQUENCE's children.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |

**Returns:** `true` if `cursor->bufLen` is `0`.

**Example (walk a SEQUENCE):**

<!-- doccheck: skip statements of a bool function that returns false on error; uses its derBuf, derLen -->
```c
SSFASN1Cursor_t doc = { derBuf, derLen };
SSFASN1Cursor_t inner, next;

if (!SSFASN1DecOpenConstructed(&doc, SSF_ASN1_TAG_SEQUENCE, &inner, &next)) return false;

while (!SSFASN1DecIsEmpty(&inner))
{
    uint16_t tag;
    if (!SSFASN1DecPeekTag(&inner, &tag)) return false;

    switch (tag)
    {
        case SSF_ASN1_TAG_INTEGER:
        {
            uint64_t v;
            if (!SSFASN1DecGetIntU64(&inner, &v, &next)) return false;
            inner = next;
            break;
        }
        case SSF_ASN1_TAG_OCTET_STRING:
        {
            const uint8_t *p; uint32_t n;
            if (!SSFASN1DecGetOctetString(&inner, &p, &n, &next)) return false;
            inner = next;
            break;
        }
        default:
            if (!SSFASN1DecSkip(&inner, &next)) return false;
            inner = next;
            break;
    }
}
```

---

<a id="primitive-decoders"></a>

### [↑](#functions-decode-prim) Primitive Decoders

<a id="ssfasn1decgetbool"></a>
```c
bool SSFASN1DecGetBool(const SSFASN1Cursor_t *cursor, bool *valOut, SSFASN1Cursor_t *next);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `valOut` | out | `bool *` | Value. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, or a value other than one
`0x00` or `0xFF` byte.

<a id="ssfasn1decgetint"></a>
```c
bool SSFASN1DecGetInt(const SSFASN1Cursor_t *cursor, const uint8_t **intBufOut,
                      uint32_t *intLenOut, SSFASN1Cursor_t *next);
```
Returns the INTEGER's DER body: two's complement, big-endian. Negative values are accepted; use
[`SSFASN1DecGetUInt()`](#ssfasn1decgetuint) when the field must be non-negative.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `intBufOut` | out | `const uint8_t **` | Body, pointing into the input. Non-`NULL`. |
| `intLenOut` | out | `uint32_t *` | Body length, `≥ 1`. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, or an empty or non-minimal
body.

<a id="ssfasn1decgetuint"></a>
```c
bool SSFASN1DecGetUInt(const SSFASN1Cursor_t *cursor, const uint8_t **uintBufOut,
                       uint32_t *uintLenOut, SSFASN1Cursor_t *next);
```
Returns a non-negative INTEGER's big-endian magnitude, without the `0x00` sign byte (zero is one
`0x00` byte).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `uintBufOut` | out | `const uint8_t **` | Magnitude, pointing into the input. Non-`NULL`. |
| `uintLenOut` | out | `uint32_t *` | Magnitude length, `≥ 1`. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, or an empty, non-minimal or
negative INTEGER.

<a id="ssfasn1decgetintu64"></a>
```c
bool SSFASN1DecGetIntU64(const SSFASN1Cursor_t *cursor, uint64_t *valOut,
                         SSFASN1Cursor_t *next);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `valOut` | out | `uint64_t *` | Value. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, an empty, non-minimal or
negative INTEGER, or one above `UINT64_MAX`.

<a id="ssfasn1decgetbitstring"></a>
```c
bool SSFASN1DecGetBitString(const SSFASN1Cursor_t *cursor, const uint8_t **bitsOut,
                            uint32_t *bitsLenOut, uint8_t *unusedBitsOut,
                            SSFASN1Cursor_t *next);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `bitsOut` | out | `const uint8_t **` | Payload bytes (after the unused-bits byte), pointing into the input. Non-`NULL`. |
| `bitsLenOut` | out | `uint32_t *` | Payload length in bytes. Non-`NULL`. |
| `unusedBitsOut` | out | `uint8_t *` | Unused bits at the end of the last byte, `0`–`7`. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, an empty body, an unused
count above 7, a nonzero count with no payload, or a set unused bit (X.690 §11.2.1).

<a id="ssfasn1decgetoctetstring"></a>
```c
bool SSFASN1DecGetOctetString(const SSFASN1Cursor_t *cursor, const uint8_t **octetsOut,
                              uint32_t *octetsLenOut, SSFASN1Cursor_t *next);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `octetsOut` | out | `const uint8_t **` | Bytes, pointing into the input. Non-`NULL`. |
| `octetsLenOut` | out | `uint32_t *` | Length. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag or malformed DER.

<a id="ssfasn1decgetnull"></a>
```c
bool SSFASN1DecGetNull(const SSFASN1Cursor_t *cursor, SSFASN1Cursor_t *next);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER or non-empty content.

<a id="ssfasn1decgetoid"></a>
```c
bool SSFASN1DecGetOID(const SSFASN1Cursor_t *cursor, uint32_t *oidArcsOut,
                      uint8_t oidArcsSize, uint8_t *oidArcsLenOut, SSFASN1Cursor_t *next);
```
Decodes an OID into arcs, splitting the jointly encoded first two.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `oidArcsOut` | out | `uint32_t *` | Arcs. Non-`NULL`. |
| `oidArcsSize` | in | `uint8_t` | Capacity of `oidArcsOut` in arcs. `≥ 2`. |
| `oidArcsLenOut` | out | `uint8_t *` | Arc count. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, an empty or non-canonical
body, more than `oidArcsSize` arcs, or an arc above `uint32_t` (use
[`SSFASN1DecGetOIDRaw()`](#ssfasn1decgetoidraw) instead).

<a id="ssfasn1decgetoidraw"></a>
```c
bool SSFASN1DecGetOIDRaw(const SSFASN1Cursor_t *cursor, const uint8_t **oidRawOut,
                         uint32_t *oidRawLenOut, SSFASN1Cursor_t *next);
```
Returns the OID's DER body, for comparing with a known OID byte for byte.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `oidRawOut` | out | `const uint8_t **` | Body, pointing into the input. Non-`NULL`. |
| `oidRawLenOut` | out | `uint32_t *` | Body length. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag or malformed DER.

**Example (OID compare):**

<!-- doccheck: body -->
```c
const uint8_t der[] = { 0x06u, 0x09u,   /* OBJECT IDENTIFIER rsaEncryption */
                        0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x01u };
SSFASN1Cursor_t cur = { der, sizeof(der) };
SSFASN1Cursor_t next;

/* DER body of 1.2.840.113549.1.1.1 */
static const uint8_t OID_RSA_ENC[] = {
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01
};

const uint8_t *oid; uint32_t oidLen;
if (SSFASN1DecGetOIDRaw(&cur, &oid, &oidLen, &next) &&
    oidLen == sizeof(OID_RSA_ENC) &&
    memcmp(oid, OID_RSA_ENC, oidLen) == 0)
{
    /* matched */
}
```

<a id="ssfasn1decgetstring"></a>
```c
bool SSFASN1DecGetString(const SSFASN1Cursor_t *cursor, const uint8_t **strOut,
                         uint32_t *strLenOut, uint16_t *strTagOutOpt,
                         SSFASN1Cursor_t *next);
```
Decodes any RFC 5280 DirectoryString type: UTF8, Printable, IA5, BMP, T61 or Universal. The
body is returned in its own encoding; character sets and UTF-8 validity are not checked.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `strOut` | out | `const uint8_t **` | Body, pointing into the input. Non-`NULL`. |
| `strLenOut` | out | `uint32_t *` | Body length in bytes. Non-`NULL`. |
| `strTagOutOpt` | out | `uint16_t *` | Which string tag it was. May be `NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on another tag, malformed DER, an odd-length BMPString, a
UniversalString length not a multiple of 4, or a NUL byte in an 8-bit string type.

**Example:**

<!-- doccheck: body -->
```c
const uint8_t der[] = { 0x0Cu, 0x02u, 'h', 'i' };   /* UTF8String "hi" */
SSFASN1Cursor_t cur = { der, sizeof(der) };
SSFASN1Cursor_t next;
const uint8_t *s; uint32_t n; uint16_t tag;
if (SSFASN1DecGetString(&cur, &s, &n, &tag, &next))
{
    /* s[0..n-1] is the body; tag is SSF_ASN1_TAG_UTF8_STRING */
}
```

<a id="ssfasn1decgettime"></a>
```c
bool SSFASN1DecGetTime(const SSFASN1Cursor_t *cursor, uint64_t *unixSecOut,
                       SSFASN1Cursor_t *next);
```
Decodes the X.509 forms only: UTCTime `YYMMDDHHMMSSZ` (`YY` 00–49 is 20xx, 50–99 is 19xx) or
GeneralizedTime `YYYYMMDDHHMMSSZ`. GeneralizedTime is accepted for years before 2050 too, unlike
RFC 5280 §4.1.2.5; check the tag yourself if you need that rule. A valid GeneralizedTime after
2199-12-31T23:59:59Z (such as `99991231235959Z`, "no expiration") decodes to
`SSF_ASN1_TIME_FAR_FUTURE`, so all such times compare equal; the encoders reject that value.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `unixSecOut` | out | `uint64_t *` | Unix seconds, UTC. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, any other format or a time
before 1970.

**Example:**

<!-- doccheck: body -->
```c
const uint8_t der[] = "\x17\x0D" "250101000000Z";   /* UTCTime 2025-01-01 00:00:00 */
SSFASN1Cursor_t inner = { der, sizeof(der) - 1u };
SSFASN1Cursor_t next;
uint64_t notBefore;
if (SSFASN1DecGetTime(&inner, &notBefore, &next))
{
    /* notBefore is Unix seconds. */
}
```

<a id="ssfasn1decgetdate"></a>
```c
bool SSFASN1DecGetDate(const SSFASN1Cursor_t *cursor, uint64_t *unixSecOut,
                       SSFASN1Cursor_t *next);
```
Decodes DATE (universal 31), `YYYY-MM-DD`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `unixSecOut` | out | `uint64_t *` | Unix seconds at 00:00:00 UTC on that date. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, any other format or a date
outside 1970–2199.

<a id="ssfasn1decgetdatetime"></a>
```c
bool SSFASN1DecGetDateTime(const SSFASN1Cursor_t *cursor, uint64_t *unixSecOut,
                           SSFASN1Cursor_t *next);
```
Decodes DATE-TIME (universal 33), `YYYY-MM-DDTHH:MM:SS` UTC.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cursor` | in | `const SSFASN1Cursor_t *` | Cursor. Non-`NULL`. |
| `unixSecOut` | out | `uint64_t *` | Unix seconds. Non-`NULL`. |
| `next` | out | `SSFASN1Cursor_t *` | Cursor past the element. Non-`NULL`. |

**Returns:** `true` on success; `false` on a wrong tag, malformed DER, any other format or a time
outside 1970–2199.

---

<a id="encoders"></a>

### [↑](#functions-encode) Encoders

<a id="encoder-params"></a>

Encoders measure when `bufOpt` is `NULL`, then write ([Notes](#notes)).

<a id="ssfasn1enctaglen"></a>
```c
bool SSFASN1EncTagLen(uint8_t *bufOpt, uint32_t bufOptSize, uint16_t tag, uint32_t contentLen,
                      uint32_t *bytesWritten);
```
Writes only the tag and length; the caller writes the value after them.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `tag` | in | `uint16_t` | A nonzero one-byte tag, or a `0x1F` two-byte tag numbered 31–127; anything else traps |
| `contentLen` | in | `uint32_t` | Length of the value |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small.

<a id="ssfasn1encbool"></a>
```c
bool SSFASN1EncBool(uint8_t *bufOpt, uint32_t bufOptSize, bool val, uint32_t *bytesWritten);
```
Writes 3 bytes: `01 01 FF` or `01 01 00`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `val` | in | `bool` | Value |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small.

<a id="ssfasn1encint"></a>
```c
bool SSFASN1EncInt(uint8_t *bufOpt, uint32_t bufOptSize, const uint8_t *intBuf,
                   uint32_t intLen, uint32_t *bytesWritten);
```
Writes the INTEGER body as given. For an unsigned value use
[`SSFASN1EncUInt()`](#ssfasn1encuint).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `intBuf` | in | `const uint8_t *` | Minimal two's-complement big-endian body; non-minimal traps. Non-`NULL`. |
| `intLen` | in | `uint32_t` | Body length. `> 0`. |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the length overflows `uint32_t`.

<a id="ssfasn1encuint"></a>
```c
bool SSFASN1EncUInt(uint8_t *bufOpt, uint32_t bufOptSize, const uint8_t *magBuf,
                    uint32_t magLen, uint32_t *bytesWritten);
```
Encodes an unsigned magnitude as a minimal non-negative INTEGER: leading zeros are dropped (zero
becomes `02 01 00`) and a `0x00` sign byte is added when needed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `magBuf` | in | `const uint8_t *` | Big-endian magnitude. Non-`NULL`. |
| `magLen` | in | `uint32_t` | Magnitude length. `> 0`. |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the length overflows `uint32_t`.

<a id="ssfasn1encintu64"></a>
```c
bool SSFASN1EncIntU64(uint8_t *bufOpt, uint32_t bufOptSize, uint64_t val,
                      uint32_t *bytesWritten);
```
Writes 3 to 11 bytes.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `val` | in | `uint64_t` | Value |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small.

<a id="ssfasn1encbitstring"></a>
```c
bool SSFASN1EncBitString(uint8_t *bufOpt, uint32_t bufOptSize, const uint8_t *bits,
                         uint32_t bitsLen, uint8_t unusedBits, uint32_t *bytesWritten);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `bits` | in | `const uint8_t *` | Payload. May be `NULL` if `bitsLen` is `0`. |
| `bitsLen` | in | `uint32_t` | Payload length in bytes |
| `unusedBits` | in | `uint8_t` | Unused bits at the end of the last byte, `0`–`7`; `0` if `bitsLen` is `0`. Those bits must be zero; set ones trap when writing, not when measuring. |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the length overflows `uint32_t`.

<a id="ssfasn1encoctetstring"></a>
```c
bool SSFASN1EncOctetString(uint8_t *bufOpt, uint32_t bufOptSize, const uint8_t *octets,
                           uint32_t octetsLen, uint32_t *bytesWritten);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `octets` | in | `const uint8_t *` | Bytes. May be `NULL` if `octetsLen` is `0`. |
| `octetsLen` | in | `uint32_t` | Length |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the length overflows `uint32_t`.

<a id="ssfasn1encnull"></a>
```c
bool SSFASN1EncNull(uint8_t *bufOpt, uint32_t bufOptSize, uint32_t *bytesWritten);
```
Writes 2 bytes: `05 00`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small.

<a id="ssfasn1encoidraw"></a>
```c
bool SSFASN1EncOIDRaw(uint8_t *bufOpt, uint32_t bufOptSize, const uint8_t *oidRaw,
                      uint32_t oidRawLen, uint32_t *bytesWritten);
```
Wraps an already base-128-encoded OID body in the OID tag and length.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `oidRaw` | in | `const uint8_t *` | OID body. Non-`NULL`. |
| `oidRawLen` | in | `uint32_t` | Body length. `> 0`. |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the length overflows `uint32_t`.

<a id="ssfasn1encstring"></a>
```c
bool SSFASN1EncString(uint8_t *bufOpt, uint32_t bufOptSize, uint16_t strTag, const uint8_t *str,
                      uint32_t strLen, uint32_t *bytesWritten);
```
The body is not checked against the tag's character set.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `strTag` | in | `uint16_t` | `SSF_ASN1_TAG_` `UTF8_STRING`, `PRINTABLE_STRING`, `T61_STRING`, `IA5_STRING`, `UNIVERSAL_STRING` or `BMP_STRING`; others trap |
| `str` | in | `const uint8_t *` | Body. May be `NULL` if `strLen` is `0`. |
| `strLen` | in | `uint32_t` | Body length in bytes |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the length overflows `uint32_t`.

<a id="ssfasn1encutctime"></a>
```c
bool SSFASN1EncUTCTime(uint8_t *bufOpt, uint32_t bufOptSize, uint64_t unixSec,
                       uint32_t *bytesWritten);
```
Writes `YYMMDDHHMMSSZ`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `unixSec` | in | `uint64_t` | Unix seconds, UTC, through 2049 |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the time is after 2049.

<a id="ssfasn1encgeneralizedtime"></a>
```c
bool SSFASN1EncGeneralizedTime(uint8_t *bufOpt, uint32_t bufOptSize, uint64_t unixSec,
                               uint32_t *bytesWritten);
```
Writes `YYYYMMDDHHMMSSZ`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `unixSec` | in | `uint64_t` | Unix seconds, UTC, through 2199-12-31 |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the time is after 2199.

<a id="ssfasn1encdate"></a>
```c
bool SSFASN1EncDate(uint8_t *bufOpt, uint32_t bufOptSize, uint64_t unixSec,
                    uint32_t *bytesWritten);
```
Writes DATE (universal 31) as `YYYY-MM-DD`; the time of day is dropped.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `unixSec` | in | `uint64_t` | Unix seconds, UTC, through 2199-12-31 |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the time is after 2199.

<a id="ssfasn1encdatetime"></a>
```c
bool SSFASN1EncDateTime(uint8_t *bufOpt, uint32_t bufOptSize, uint64_t unixSec,
                        uint32_t *bytesWritten);
```
Writes DATE-TIME (universal 33) as `YYYY-MM-DDTHH:MM:SS`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `unixSec` | in | `uint64_t` | Unix seconds, UTC, through 2199-12-31 |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the time is after 2199.

<a id="ssfasn1encwrap"></a>
```c
bool SSFASN1EncWrap(uint8_t *bufOpt, uint32_t bufOptSize, uint16_t tag, const uint8_t *content,
                    uint32_t contentLen, uint32_t *bytesWritten);
```
Prepends a tag and length to already-encoded content, typically to finish a SEQUENCE.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt`; ignored when measuring |
| `tag` | in | `uint16_t` | As for [`SSFASN1EncTagLen()`](#ssfasn1enctaglen) |
| `content` | in | `const uint8_t *` | Encoded content; may overlap `bufOpt`. May be `NULL` if `contentLen` is `0`. |
| `contentLen` | in | `uint32_t` | Content length |
| `bytesWritten` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `bufOpt` is too small or the length overflows `uint32_t`.

**Example (SEQUENCE { INTEGER, OCTET STRING }):**

<!-- doccheck: body -->
```c
const uint8_t payload[] = { 0x01u, 0x02u, 0x03u };
uint8_t  inner_buf[60];
uint8_t  buf[64];
uint32_t off = 0;
uint32_t n;
uint32_t totalLen;

SSFASN1EncIntU64(inner_buf + off, sizeof(inner_buf) - off, 1234, &n);
off += n;
SSFASN1EncOctetString(inner_buf + off, sizeof(inner_buf) - off, payload, sizeof(payload), &n);
off += n;

if (!SSFASN1EncWrap(buf, sizeof(buf), SSF_ASN1_TAG_SEQUENCE, inner_buf, off, &totalLen))
{
    /* buf too small */
}
/* buf[0..totalLen-1] is the SEQUENCE */
```
