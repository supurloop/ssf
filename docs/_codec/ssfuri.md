# ssfuri — RFC 3986 URI Parser, Resolver and Percent Codec

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Strict RFC 3986 URI parsing, reference resolution and percent coding, plus the split of an
`http(s)` URI into host, port and request target (RFC 9110 4.2). No state, allocation or I/O.

[Dependencies](#dependencies) | [Design](#design) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs) | [Testing](#testing)

<!-- doccheck: include ssfuri.h -->

<a id="dependencies"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_codec/ssfstr.h`](ssfstr.md) — bounded string length, case folding
- [`_codec/ssfhex.h`](ssfhex.md) — hex digits of percent-encoded triplets

<a id="design"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Design

- **Strict grammar, no lenient mode** (RFC 3986 3, Appendix A). Spaces, controls, non-ASCII,
  `"<>\^`{|}` and a bare `%` are rejected anywhere. What parses recomposes (5.3) to the input.
- **Hosts:** IP-literal, then IPv4address, then reg-name; first match wins (3.2.2). So
  `1.2.3.04` and `256.1.1.1` are reg-names. Full IPv6 grammar and IPvFuture; no zone IDs.
- **Zero copy:** [`SSFURIRef_t`](#type-ssfuriref-t) holds offsets and lengths into the input,
  which must stay unchanged while it is used. `has*` flags tell empty from absent (`s:?` vs `s:`).
- **Untrusted input fails, it does not trap:** a missing NUL within the size or more than
  [`SSF_URI_MAX_LEN`](#ssf-uri-max-len) characters returns `false`. Outputs are NUL terminated
  and, on `false`, cleared (`""`, 0, `false`).
- **Contract checks trap** (`SSF_REQUIRE`): `NULL` pointers, output sizes of 0, and outputs
  that overlap an input or each other (`SSFURIPctDecode()` may decode in place).
- **Output buffers hold the path before dot removal:** `SSFURIParseHTTP()` and
  `SSFURIResolve()` remove dot segments in place in their output, so `/a/../../b` needs 10
  characters of room for a 2-character result. The input length (plus the base's, for
  `Resolve`) is always enough.
- **Percent-encoding is kept as written:** no 6.2.2.2 normalization, `%7e` ≠ `%7E`, `%2E` is not
  a dot, and `+` is not a space.

<a id="configuration"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Configuration

None.

<a id="resources"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.7 KB | — | 240 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|---|---|
| [`bool SSFURIParse(uriStr, uriStrSize, isRelativeAllowed, refOut)`](#ssfuriparse) | Parse into components |
| [`bool SSFURIParseHTTP(uriStr, uriStrSize, isTLSOut, hostStrOut, hostStrSize, portOut, targetStrOut, targetStrSize)`](#ssfuriparsehttp) | http(s) URI to TLS flag, host, port, target |
| [`bool SSFURIResolve(baseStr, baseStrSize, refStr, refStrSize, uriStrOut, uriStrSize, uriStrLenOut)`](#ssfuriresolve) | Resolve a reference against a base |
| [`size_t SSFURIRemoveDotSegments(pathStrInOut, pathStrSize)`](#ssfuriremovedotsegments) | Remove `.` and `..` segments in place |
| [`bool SSFURIPctEncode(bin, binLen, pctStrOut, pctStrSize, pctStrLenOut)`](#ssfuripctencode) | Percent-encode |
| [`bool SSFURIPctDecode(pctStr, pctStrLen, binOut, binSize, binLenOut)`](#ssfuripctdecode) | Percent-decode |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-uri-max-len"></a>`SSF_URI_MAX_LEN` | Constant | `65535`, the longest input |
| <a id="type-ssfurihost-t"></a>`SSFURIHost_t` | Enum | Host kind: `SSF_URI_HOST_NONE` (no authority), `_REG_NAME`, `_IPV4`, `_IPV6`, `_IPVFUTURE` |
| <a id="type-ssfuriref-t"></a>`SSFURIRef_t` | Struct | `*Off` / `*Len` for scheme, userinfo, host, port, path, query, fragment (delimiters excluded); `hostType`; `has*` flags for authority, userinfo, port, query, fragment |

<a id="function-reference"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Function Reference

<a id="ssfuriparse"></a>

### [↑](#functions) [`bool SSFURIParse()`](#functions)

```c
bool SSFURIParse(SSFCStrIn_t uriStr, size_t uriStrSize, bool isRelativeAllowed,
                 SSFURIRef_t *refOut);
```

Parses `uriStr` as a URI (RFC 3986 3), or as a URI-reference (4.1) when `isRelativeAllowed`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `uriStr` | in | `const char *` | URI. Non-`NULL`. |
| `uriStrSize` | in | `size_t` | Buffer size; the NUL must be within it |
| `isRelativeAllowed` | in | `bool` | `true` also accepts relative references |
| `refOut` | out | [`SSFURIRef_t *`](#type-ssfuriref-t) | Components. Non-`NULL`. |

**Returns:** `false` if the input is not valid; `*refOut` is then cleared.

<!-- doccheck: body -->
```c
static const char uri[] = "foo://example.com:8042/over/there?name=ferret#nose";
SSFURIRef_t ref;

if (SSFURIParse(uri, sizeof(uri), false, &ref))
{
    /* scheme   uri[0..3)    "foo"           hostType SSF_URI_HOST_REG_NAME */
    /* host     uri[6..17)   "example.com"   port     uri[18..22) "8042"    */
    /* path     uri[22..33)  "/over/there"   query    uri[34..45) "name=ferret" */
    /* fragment uri[46..50)  "nose"                                         */
}
```

---

<a id="ssfuriparsehttp"></a>

### [↑](#functions) [`bool SSFURIParseHTTP()`](#functions)

```c
bool SSFURIParseHTTP(SSFCStrIn_t uriStr, size_t uriStrSize, bool *isTLSOut,
                     SSFCStrOut_t hostStrOut, size_t hostStrSize, uint16_t *portOut,
                     SSFCStrOut_t targetStrOut, size_t targetStrSize);
```

Splits an absolute `http` or `https` URI (scheme in any case) into what an HTTP/1.1 request
needs; the result suits `SSFHTTPHdrReqBegin()` ([`ssfhttphdr`](../_net/ssfhttphdr.md)).

- Host: lower-cased; non-empty; an IPv4address or a DNS-style name (letters, digits, `-._~`).
  IPv6, IPvFuture, percent-encoded names and userinfo are refused.
- Port: 80 or 443 when absent or empty, else 1–65535.
- Target: origin form (RFC 9112 3.2.1): the path with dot segments removed (`/` if empty), then
  `?query` if a query is present. The fragment is dropped.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `uriStr` | in | `const char *` | URI. Non-`NULL`. |
| `uriStrSize` | in | `size_t` | Buffer size |
| `isTLSOut` | out | `bool *` | `true` for `https`. Non-`NULL`. |
| `hostStrOut` | out | `char *` | Host. Non-`NULL`. |
| `hostStrSize` | in | `size_t` | Size of `hostStrOut`. `>= 1`. |
| `portOut` | out | `uint16_t *` | Port. Non-`NULL`. |
| `targetStrOut` | out | `char *` | Target. Non-`NULL`. |
| `targetStrSize` | in | `size_t` | Size of `targetStrOut`. `>= 1`; must also hold the path as written plus a NUL. |

**Returns:** `false` if the URI is not valid or not usable, or an output is too small.

<!-- doccheck: body -->
```c
static const char uri[] = "HTTPS://Api.Example.COM:8443/v1/./items/../users?id=7#top";
char host[64];
char target[64];
uint16_t port;
bool isTLS;

if (SSFURIParseHTTP(uri, sizeof(uri), &isTLS, host, sizeof(host), &port, target,
                    sizeof(target)))
{
    /* isTLS == true, host == "api.example.com", port == 8443, target == "/v1/users?id=7" */
}
```

---

<a id="ssfuriresolve"></a>

### [↑](#functions) [`bool SSFURIResolve()`](#functions)

```c
bool SSFURIResolve(SSFCStrIn_t baseStr, size_t baseStrSize, SSFCStrIn_t refStr, size_t refStrSize,
                   SSFCStrOut_t uriStrOut, size_t uriStrSize, size_t *uriStrLenOut);
```

Resolves `refStr` against `baseStr` (RFC 3986 5.2, strict: a reference's scheme is always kept)
and recomposes the result (5.3), for example to follow a `Location` field. A base fragment is
ignored. A result with no authority and a path starting `//` is refused, since it would re-parse
as an authority.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `baseStr` | in | `const char *` | Absolute URI. Non-`NULL`. |
| `baseStrSize` | in | `size_t` | Buffer size |
| `refStr` | in | `const char *` | URI-reference. Non-`NULL`. |
| `refStrSize` | in | `size_t` | Buffer size |
| `uriStrOut` | out | `char *` | Result. Non-`NULL`. |
| `uriStrSize` | in | `size_t` | Size of `uriStrOut`. `>= 1`; must also hold the merged path before dot removal plus a NUL. |
| `uriStrLenOut` | out | `size_t *` | Result length. Non-`NULL`. |

**Returns:** `false` if an input is not valid, the base is not absolute, the result is refused or
longer than [`SSF_URI_MAX_LEN`](#ssf-uri-max-len), or `uriStrOut` is too small.

<!-- doccheck: body -->
```c
static const char base[] = "http://a/b/c/d;p?q";
char out[64];
size_t outLen;

if (SSFURIResolve(base, sizeof(base), "../g?y#s", sizeof("../g?y#s"), out, sizeof(out),
                  &outLen))
{
    /* out == "http://a/b/g?y#s", outLen == 16 (RFC 3986 5.4.1) */
}
```

---

<a id="ssfuriremovedotsegments"></a>

### [↑](#functions) [`size_t SSFURIRemoveDotSegments()`](#functions)

```c
size_t SSFURIRemoveDotSegments(SSFCStrOut_t pathStrInOut, size_t pathStrSize);
```

Removes `.` and `..` segments in place (RFC 3986 5.2.4). Idempotent.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pathStrInOut` | in-out | `char *` | Path. Non-`NULL`. |
| `pathStrSize` | in | `size_t` | Buffer size; the NUL must be within it, else traps |

**Returns:** the new length.

<!-- doccheck: body -->
```c
char path[] = "/a/b/c/./../../g";
size_t len;

len = SSFURIRemoveDotSegments(path, sizeof(path));
/* path == "/a/g", len == 4 (RFC 3986 5.2.4) */
```

---

<a id="ssfuripctencode"></a>

### [↑](#functions) [`bool SSFURIPctEncode()`](#functions)

```c
bool SSFURIPctEncode(const uint8_t *bin, size_t binLen, SSFCStrOut_t pctStrOut, size_t pctStrSize,
                     size_t *pctStrLenOut);
```

Escapes every byte but the unreserved set (letters, digits, `-._~`) as upper-case `%XX`, so the
output is safe in any component; encode each segment or value separately.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bin` | in | `const uint8_t *` | Bytes to encode. Must not be `NULL`. |
| `binLen` | in | `size_t` | Byte count; may be 0 |
| `pctStrOut` | out | `char *` | Encoding. Non-`NULL`. |
| `pctStrSize` | in | `size_t` | Size of `pctStrOut`. `3 * binLen + 1` always fits. |
| `pctStrLenOut` | out | `size_t *` | Encoding length. Non-`NULL`. |

**Returns:** `false` if the encoding does not fit.

<a id="ssfuripctdecode"></a>

### [↑](#functions) [`bool SSFURIPctDecode()`](#functions)

```c
bool SSFURIPctDecode(SSFCStrIn_t pctStr, size_t pctStrLen, uint8_t *binOut, size_t binSize,
                     size_t *binLenOut);
```

Decodes each `%XX` (either case) and copies other bytes. The output is binary and not NUL
terminated. A failed call leaves `binOut` untouched.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pctStr` | in | `const char *` | Text; need not be NUL terminated. Non-`NULL`. |
| `pctStrLen` | in | `size_t` | Character count |
| `binOut` | out | `uint8_t *` | Bytes. Non-`NULL`. May equal `pctStr`. |
| `binSize` | in | `size_t` | Size of `binOut`; may be 0 |
| `binLenOut` | out | `size_t *` | Byte count. Non-`NULL`. |

**Returns:** `false` on a `%` without two hex digits, or if the bytes do not fit.

<!-- doccheck: body -->
```c
static const uint8_t value[] = "caf\xc3\xa9 & more";
char enc[64];
uint8_t dec[32];
size_t encLen;
size_t decLen;

if (SSFURIPctEncode(value, sizeof(value) - 1u, enc, sizeof(enc), &encLen))
{
    /* enc == "caf%C3%A9%20%26%20more", ready to follow "?q=" */
}
if (SSFURIPctDecode(enc, encLen, dec, sizeof(dec), &decLen))
{
    /* dec[0..decLen) == "caf\xc3\xa9 & more", decLen == 12 */
}
```

<a id="known-trade-offs"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Known Trade-offs

- **No IRIs or IDNA:** percent-encode UTF-8 first; give hosts as `xn--` A-labels.
- **Numeric reg-names are not IPv4:** `1.2.3.04` or `0x7f.1` reaches `SSFURIParseHTTP()` as a
  name to resolve.
- **IPv6 is parsed, not used:** `SSFURIParseHTTP()` refuses it (SSF networking is IPv4 only).
- **Not WHATWG URLs:** browser-style input (spaces, `\`, missing slashes) fails by design.

<a id="testing"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Testing

- RFC 3986 examples (1.1.2, 3, 4.2, Appendix B, 5.2.4, all of 5.4.1 and 5.4.2), RFC 2732 and
  RFC 4291 IPv6 forms, RFC 9110 4.2.3 equivalents, RFC 3986 2.1 / 2.5 percent-encoding.
- Exhaustive checks: every byte at every component position, every path of up to 8 characters
  over `/.a`, and all 65536 two-byte strings through the percent codec.
- Fuzzing: [fuzz README](../../unittest/tools/fuzz/README.md).
