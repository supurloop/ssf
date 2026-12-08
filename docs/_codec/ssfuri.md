# ssfuri — RFC 3986 URI Parser, Resolver and Percent Codec

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Parses URI references strictly by RFC 3986, splits `http` and `https` URIs into what an HTTP
client sends (RFC 9110 4.2), resolves relative references (RFC 3986 5.2), and percent-encodes and
decodes data. Every function is pure: no state, no allocation, no I/O.

[Dependencies](#dependencies) | [Design](#design) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs) | [Testing](#testing)

<!-- doccheck: include ssfuri.h -->

<a id="dependencies"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_codec/ssfstr.h`](ssfstr.md) — bounded string length, case folding
- [`_codec/ssfhex.h`](ssfhex.md) — hex digits of percent-encoded triplets

<a id="design"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Design

- **Strict grammar.** [`SSFURIParse()`](#ssfuriparse) accepts exactly the RFC 3986 grammar
  (section 3 and Appendix A): each component's character set, `%` only as `%` HEXDIG HEXDIG,
  a scheme only when a `:` comes before any of `/?#` and the text before it is a valid scheme,
  and a relative reference whose first path segment holds no `:` (4.2). Spaces, controls,
  non-ASCII bytes, `"<>\^`{|}` and a bare `%` are rejected wherever they appear. There is no
  lenient mode: what the parser accepts recomposes (5.3) to exactly the input.
- **Hosts.** The host is tried as an IP-literal, then an IPv4address, then a reg-name; the
  first match wins (3.2.2). An IPv4address has four dec-octets of 0..255 without leading zeros,
  so `1.2.3.04` and `256.1.1.1` are reg-names, as the RFC says. IPv6 literals follow the full
  3.2.2 grammar (at most one `::`, 8 pieces, an embedded IPv4address only last), and IPvFuture
  (`v` 1*HEXDIG `.` ...) is recognized. An empty reg-name is valid (`file:///etc/hosts`).
- **Zero copy.** [`SSFURIRef_t`](#type-ssfuriref-t) gives each component as an offset and length
  into the parsed string, delimiters excluded, so the string must stay unchanged while the
  record is used. `has*` flags tell an empty component from an absent one (`s:?` has an empty
  query; `s:` has none), which recomposition and resolution need.
- **Strings in, strings out.** String inputs are NUL terminated within their size; a missing
  NUL, or more than [`SSF_URI_MAX_LEN`](#ssf-uri-max-len) (65535) characters, is a `false`
  return, not an assertion, since URIs usually come from outside. Every output string is
  NUL terminated. On `false` every output is cleared: strings to `""`, lengths and flags to 0.
- **HTTP.** [`SSFURIParseHTTP()`](#ssfuriparsehttp) applies RFC 9110 4.2 on top of the parser:
  scheme `http` or `https` (any case), a non-empty host, no userinfo, the default port when the
  port is absent or empty, and an origin-form request target (RFC 9112 3.2.1). Hosts are
  limited to what DNS and the IPv4-only SSF network stack can use; see the function.
- **Dot segments.** [`SSFURIRemoveDotSegments()`](#ssfuriremovedotsegments) is RFC 3986 5.2.4
  done in place: the write position never passes the read position, so no second buffer is
  needed. `SSFURIParseHTTP()` and [`SSFURIResolve()`](#ssfuriresolve) use it in their output
  buffer, which is why that buffer must hold the path as written (or as merged), even when the
  final result is shorter.
- **Resolution.** `SSFURIResolve()` is the strict algorithm of RFC 3986 5.2.2: a reference's
  scheme is always kept, so `http:g` against an `http` base is `http:g`, not `http://a/b/c/g`.
- **Percent codec.** [`SSFURIPctEncode()`](#ssfuripctencode) escapes every byte except the
  unreserved set (2.3), in upper case (2.1), so its output is safe in any component; encode
  each path segment or query value separately and join them with delimiters.
  [`SSFURIPctDecode()`](#ssfuripctdecode) is strict about `%` and copies every other byte as it
  is: `+` is not a space (that is HTML form encoding, not RFC 3986).
- **Contract checks (DBC).** Every function checks its arguments: NULL pointers, output sizes of
  0, and output buffers that overlap an input or each other (`SSFURIPctDecode()` allows the
  output to be exactly its input). One inner helper runs once per byte, accepts every value and
  so carries no checks: `_SSFURICharClass()`.
- **Stack.** No function allocates or recurses; the peak is in `SSFURIResolve()`, which parses
  both inputs and its result. Figures: [Resources](#resources).

<a id="configuration"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.7 KB | — | 240 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-uri-max-len"></a>`SSF_URI_MAX_LEN` | Constant | 65535, the longest reference parsed; offsets fit 16 bits |
| <a id="type-ssfurihost-t"></a>`SSFURIHost_t` | Enum | Host kind: `SSF_URI_HOST_NONE` (no authority), `_REG_NAME`, `_IPV4`, `_IPV6`, `_IPVFUTURE` |
| <a id="type-ssfuriref-t"></a>`SSFURIRef_t` | Struct | Parsed components: `*Off` / `*Len` for scheme, userinfo, host, port, path, query and fragment; `hostType`; `hasAuthority`, `hasUserinfo`, `hasPort`, `hasQuery`, `hasFragment` |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|---|---|
| [e.g.](#ex-parse) | [`bool SSFURIParse(uriStr, uriSize, isRelativeAllowed, refOut)`](#ssfuriparse) | Parse a URI or URI-reference into components |
| [e.g.](#ex-parsehttp) | [`bool SSFURIParseHTTP(uriStr, uriSize, isTLSOut, hostStrOut, hostStrOutSize, portOut, targetStrOut, targetStrOutSize)`](#ssfuriparsehttp) | Split an http(s) URI into TLS flag, host, port and target |
| [e.g.](#ex-resolve) | [`bool SSFURIResolve(baseStr, baseSize, refStr, refSize, outStr, outStrSize, outStrLenOut)`](#ssfuriresolve) | Resolve a reference against a base URI |
| [e.g.](#ex-dots) | [`size_t SSFURIRemoveDotSegments(pathStr, pathStrSize)`](#ssfuriremovedotsegments) | Remove `.` and `..` segments in place |
| [e.g.](#ex-pct) | [`bool SSFURIPctEncode(in, inLen, outStr, outStrSize, outStrLenOut)`](#ssfuripctencode) | Percent-encode bytes |
| [e.g.](#ex-pct) | [`bool SSFURIPctDecode(inStr, inStrLen, out, outSize, outLenOut)`](#ssfuripctdecode) | Percent-decode a string |

<a id="function-reference"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Function Reference

<a id="ssfuriparse"></a>

### [↑](#functions) [`bool SSFURIParse()`](#functions)

```c
bool SSFURIParse(SSFCStrIn_t uriStr, size_t uriSize, bool isRelativeAllowed,
                 SSFURIRef_t *refOut);
```

Parses `uriStr` as a URI (RFC 3986 3), or as a URI-reference (4.1) when `isRelativeAllowed`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `uriStr` | in | `const char *` | NUL-terminated string. Must not be `NULL`. |
| `uriSize` | in | `size_t` | Size of the buffer holding `uriStr`; the NUL must be within it. |
| `isRelativeAllowed` | in | `bool` | `false` requires a scheme; `true` also accepts relative references. |
| `refOut` | out | [`SSFURIRef_t *`](#type-ssfuriref-t) | Receives the components. Must not be `NULL`. |

**Returns:** `true` with `*refOut` filled; `false`, with `*refOut` cleared (`hostType`
`SSF_URI_HOST_NONE`), if the input is not valid, has no NUL within `uriSize`, or is longer than
`SSF_URI_MAX_LEN`.

<a id="ex-parse"></a>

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
bool SSFURIParseHTTP(SSFCStrIn_t uriStr, size_t uriSize, bool *isTLSOut,
                     SSFCStrOut_t hostStrOut, size_t hostStrOutSize, uint16_t *portOut,
                     SSFCStrOut_t targetStrOut, size_t targetStrOutSize);
```

Splits an absolute `http` or `https` URI into the values an HTTP/1.1 request needs:

- `*isTLSOut` is `true` for `https`. The scheme matches in any case.
- `hostStrOut` is the host in lower case (RFC 3986 6.2.2.1). It must be non-empty (RFC 9110
  4.2.1) and either an IPv4address or a name of letters, digits, `-`, `.`, `_` and `~`. A
  reg-name with percent-encoding or sub-delims is valid RFC 3986 but not a DNS name, and IPv6
  and IPvFuture literals are refused (SSF networking is IPv4 only). A URI with userinfo is
  refused (RFC 9110 4.2.4).
- `*portOut` is 80 or 443 when the port is absent or empty (`http://h:/`); otherwise the
  decimal port, leading zeros allowed, 1..65535.
- `targetStrOut` is the origin-form request target (RFC 9112 3.2.1): the path with dot segments
  removed, `/` if that is empty, then `?` and the query when one is present (an empty query is
  kept). The fragment is never sent. Percent-encoding is passed through as written, so
  `%7e` and `%7E` stay distinct and `%2E` is not a dot segment.

The result is accepted by `SSFHTTPHdrReqBegin()` (`_net/ssfhttphdr`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `uriStr` | in | `const char *` | NUL-terminated URI. Must not be `NULL`. |
| `uriSize` | in | `size_t` | Size of the buffer holding `uriStr`. |
| `isTLSOut` | out | `bool *` | `true` for `https`. Must not be `NULL`. |
| `hostStrOut` | out | `char *` | Receives the host. Must not be `NULL` or overlap another buffer. |
| `hostStrOutSize` | in | `size_t` | Size of `hostStrOut`, at least 1; the host and its NUL must fit. |
| `portOut` | out | `uint16_t *` | Receives the port. Must not be `NULL`. |
| `targetStrOut` | out | `char *` | Receives the target. Must not be `NULL` or overlap another buffer. |
| `targetStrOutSize` | in | `size_t` | Size of `targetStrOut`, at least 1. Must hold the path as written plus a NUL, and the final target plus a NUL. |

**Returns:** `true` with every output set; `false`, with `*isTLSOut` false, `*portOut` 0 and
both strings `""`, if the URI is not valid or not usable, or an output is too small.

<a id="ex-parsehttp"></a>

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
bool SSFURIResolve(SSFCStrIn_t baseStr, size_t baseSize, SSFCStrIn_t refStr, size_t refSize,
                   SSFCStrOut_t outStr, size_t outStrSize, size_t *outStrLenOut);
```

Resolves `refStr` against `baseStr` (RFC 3986 5.2, strict) and recomposes the target URI
(5.3), for example to follow a `Location` field. The base must be an absolute URI; a fragment on
it is ignored. The reference may be relative. Authorities are copied as written; paths are
merged (5.2.3) and dot segments removed (5.2.4). A result with no authority whose path would
start with `//` (base `s:/a/b`, reference `..//c`) is refused: the RFC algorithm would produce
`s://c`, which re-parses with `c` as an authority (3.3).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `baseStr` | in | `const char *` | NUL-terminated absolute URI. Must not be `NULL`. |
| `baseSize` | in | `size_t` | Size of the buffer holding `baseStr`. |
| `refStr` | in | `const char *` | NUL-terminated URI-reference. Must not be `NULL`. |
| `refSize` | in | `size_t` | Size of the buffer holding `refStr`. |
| `outStr` | out | `char *` | Receives the result. Must not be `NULL` or overlap an input. |
| `outStrSize` | in | `size_t` | Size of `outStr`, at least 1. Must hold the result with the merged path before dot removal, plus a NUL. |
| `outStrLenOut` | out | `size_t *` | Receives the result's length. Must not be `NULL`. |

**Returns:** `true` with the result in `outStr`; `false`, with `outStr` `""` and
`*outStrLenOut` 0, if either input is not valid, the base is not absolute, the result is the
`//` case above, or `outStr` is too small.

<a id="ex-resolve"></a>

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
size_t SSFURIRemoveDotSegments(SSFCStrOut_t pathStr, size_t pathStrSize);
```

Removes `.` and `..` segments from a path in place (RFC 3986 5.2.4). The result is never longer
than the input, and removing again changes nothing. Only literal dots count: `%2E` is data.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pathStr` | in-out | `char *` | NUL-terminated path, rewritten in place. Must not be `NULL`. |
| `pathStrSize` | in | `size_t` | Size of the buffer; the NUL must be within it (asserted). |

**Returns:** The new length of `pathStr`.

<a id="ex-dots"></a>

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
bool SSFURIPctEncode(const uint8_t *in, size_t inLen, SSFCStrOut_t outStr, size_t outStrSize,
                     size_t *outStrLenOut);
```

Copies unreserved bytes (letters, digits, `-`, `.`, `_`, `~`) and writes every other byte,
NUL and bytes 0x80..0xFF included, as `%` and two upper-case hex digits. The output is at most
`3 * inLen` characters plus a NUL.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `in` | in | `const uint8_t *` | Bytes to encode. Must not be `NULL`. |
| `inLen` | in | `size_t` | Number of bytes; may be 0. |
| `outStr` | out | `char *` | Receives the encoding. Must not be `NULL` or overlap `in`. |
| `outStrSize` | in | `size_t` | Size of `outStr`, at least 1. |
| `outStrLenOut` | out | `size_t *` | Receives the encoding's length. Must not be `NULL`. |

**Returns:** `true` with the encoding in `outStr`; `false`, with `outStr` `""` and
`*outStrLenOut` 0, if it does not fit.

<a id="ssfuripctdecode"></a>

### [↑](#functions) [`bool SSFURIPctDecode()`](#functions)

```c
bool SSFURIPctDecode(SSFCStrIn_t inStr, size_t inStrLen, uint8_t *out, size_t outSize,
                     size_t *outLenOut);
```

Decodes every `%XX` (hex digits of either case) in `inStr[0..inStrLen)` and copies every other
byte as it is. A `%` not followed by two hex digits fails the call. The output is binary (it may
hold 0x00) and is not NUL terminated. The input is checked and measured before anything is
written, so a failed call leaves `out` untouched; `out` may be exactly `inStr` to decode in
place.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `inStr` | in | `const char *` | Text to decode; need not be NUL terminated. Must not be `NULL`. |
| `inStrLen` | in | `size_t` | Number of characters. |
| `out` | out | `uint8_t *` | Receives the bytes. Must not be `NULL`; may equal `inStr`, may not otherwise overlap it. |
| `outSize` | in | `size_t` | Size of `out`; may be 0. |
| `outLenOut` | out | `size_t *` | Receives the number of bytes. Must not be `NULL`. |

**Returns:** `true` with the bytes in `out`; `false`, with `*outLenOut` 0 and `out` unchanged,
on a malformed escape or if the bytes do not fit.

<a id="ex-pct"></a>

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

- **No IRIs, no IDNA.** Input is ASCII (RFC 3986). Non-ASCII text must be percent-encoded as
  UTF-8 first, and an internationalized host must already be in its `xn--` A-label form.
- **Numeric reg-names are not IPv4.** By the first-match rule, `1.2.3.04` or `0x7f.1` is a
  reg-name, and `SSFURIParseHTTP()` returns it as a host name to resolve, not an address.
- **No normalization of percent-encoding.** RFC 3986 6.2.2.2 would upper-case `%7e` and decode
  unreserved characters (`%7E` to `~`). The functions keep what was written, so the server sees
  exactly what the application wrote; compare normalized forms in the application if needed.
- **IPv6 is parsed, not used.** `SSFURIParse()` accepts IPv6 and IPvFuture literals, but
  `SSFURIParseHTTP()` refuses them because SSF networking is IPv4 only. IPv6 zone identifiers
  (RFC 6874, `%25eth0`) are not accepted.
- **Output buffers hold the path before dot removal.** `SSFURIParseHTTP()` and
  `SSFURIResolve()` remove dot segments in their output buffer, so `/a/../../b` needs room for
  its 10 characters even though the result `/b` is 2. Sizing outputs to the input length (plus
  the base's for `SSFURIResolve()`) is always enough.
- **WHATWG URLs are a different language.** Browsers accept and rewrite much that RFC 3986
  rejects (spaces, `\`, missing slashes); such text fails here by design.

<a id="testing"></a>

## [↑](#ssfuri--rfc-3986-uri-parser-resolver-and-percent-codec) Testing

`unittest/_codec/ssfuri_ut.c` uses public vectors where they exist: RFC 3986 1.1.2, 3, 4.2, Appendix B,
5.2.4 and every 5.4.1 / 5.4.2 example; RFC 2732 and RFC 4291 IPv6 forms; RFC 9110 4.2.3
equivalent spellings; RFC 3986 2.1 / 2.5 percent-encoding examples. On top of those it tests
every byte value at every component position against character sets written out independently,
every path of up to 8 characters over `/.a` against a separate two-buffer `remove_dot_segments`,
all 65536 two-byte strings through the percent codec, exact-fit and one-short outputs, and an
`SSF_ASSERT_TEST` per contract check. Line coverage of `ssfuri.c` is 100%; every branch not
taken is a contract-check failure branch. `unittest/tools/fuzz/fuzz_uri.c` checks the same properties on
arbitrary bytes ([fuzz README](../../unittest/tools/fuzz/README.md)).
