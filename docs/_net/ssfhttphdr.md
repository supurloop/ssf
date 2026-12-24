# ssfhttphdr — HTTP/1.1 Message Head Codec

[SSF](../../README.md) | [Network](../../_net/README.md)

HTTP/1.1 (RFC 9112) message head codec: builds and parses request and response heads, formats
HTTP-dates, judges body framing, and decodes and encodes chunked bodies. No I/O, allocation or
state of its own.
Used by [`ssfnetws`](ssfnetws.md) and [`ssfhttpc`](ssfhttpc.md).

[Dependencies](#dependencies) | [Design](#design) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs)

<!-- doccheck: include ssfhttphdr.h -->

<a id="dependencies"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_codec/ssfstr.h`](../../_codec/ssfstr.h), [`ssfdec`](../_codec/ssfdec.md),
  [`ssfhex`](../_codec/ssfhex.md), [`ssfdtime`](../_time/ssfdtime.md)

<a id="design"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Design

- **Building is injection-safe:** every string is checked for its place, so app strings can
  never inject CR, LF or NUL (header injection, request splitting). `Host` is written only by
  `ReqBegin`; `ReqAddField` refuses a field named `Host`.
- **Response heads** are built the same way: [`RespBegin`](#ssfhttphdrrespbegin) writes the
  status line, then `ReqAddField` and `ReqEnd`, which are not request specific, add the fields
  and the empty line. [`Date`](#ssfhttphdrdate) formats the `Date` field's value.
- **Parsing is strict:** a bare CR or LF, obs-fold, whitespace before a colon, a non-token
  name, control characters in a value, or more than `SSF_HTTP_CONFIG_MAX_FIELDS` fields make a
  head `MALFORMED`, since lenient parsing enables request smuggling.
- **Parsing is incremental and stateless:** call again on the same buffer as bytes arrive.
  `INCOMPLETE` means valid so far; if the buffer is already full, treat it as too large. Bytes
  after `headLen` belong to the next layer.
- **Zero-copy fields:** parsed fields are offsets into the caller's buffer, which must not
  change while they are used. Values are trimmed; names compare case-insensitively; duplicates
  are kept in order.
- A head is at most `SSF_HTTP_HDR_MAX_HEAD_SIZE` (65535) bytes.
- **Body framing is the caller's choice** (RFC 9112 6.3: no body for HEAD, 1xx, 204, 304;
  Transfer-Encoding before Content-Length, both together an error; else read to close). This
  module judges each field ([`TransferEncoding`](#ssfhttphdrtransferencoding),
  [`ContentLength`](#ssfhttphdrcontentlength)) and decodes or writes chunked framing.
- **Lists** (RFC 9110 5.6.1) split on commas outside quoted-strings; elements are trimmed.
- **Request heads** ([`ParseRequest`](#ssfhttphdrparserequest)) follow the same field rules.
  Empty lines before the request line are skipped (RFC 9112 2.2). The method is a token and the
  version `HTTP/x.y` with any digits, so the caller answers 505 for a major other than 1. The
  target is any visible ASCII, because browsers leave characters such as `|` and `{` unescaped
  in a query; the caller checks its form and escapes. On `MALFORMED`, `error` gives the reason
  (400 or 431), and `lineLen` tells a request line that never ended (414) from a field section
  that is too large (431). The `Req` field functions answer the same questions as the response
  ones.
- **No DBC in per-byte helpers:** `_SSFHTTPHdrScanField` and `_SSFHTTPHdrScanReqLine` run once
  per head byte for parsers that have already checked their parameters.

<a id="configuration"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Configuration

Options are in [`ssfhttp_opt.h`](../../_opt/ssfhttp_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HTTP_CONFIG_MAX_FIELDS` | `48` | Fields a request or response head may hold, 1..255; more is `MALFORMED`. 8 B each in `SSFHTTPHdrResponse_t` and `SSFHTTPHdrRequest_t`. Real servers send 20-30; browsers 10-20. |
| `SSF_HTTP_CONFIG_MAX_CHUNK_LINE` | `256` | Longest chunk-size line (digits and extensions), 1..65535; longer is `MALFORMED`. |
| `SSF_HTTP_CONFIG_MAX_TRAILER_SIZE` | `1024` | Most trailer bytes, 0..65535 (0 refuses trailers); more is `MALFORMED`. |

<a id="resources"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 7.1 KB | — | 230 B | — |

- `SSF_HTTP_CONFIG_MAX_FIELDS` sizes the caller's `SSFHTTPHdrResponse_t` (8 B per field).

<a id="api-summary"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|---|---|
| [`bool SSFHTTPHdrReqBegin(bufOut, bufSize, lenOut, methodStr, targetStr, hostStr, portOpt)`](#ssfhttphdrreqbegin) | Write the request line and `Host` |
| [`bool SSFHTTPHdrReqAddField(bufOut, bufSize, lenInOut, nameStr, valueStr)`](#ssfhttphdrreqaddfield) | Append one field line |
| [`bool SSFHTTPHdrReqEnd(bufOut, bufSize, lenInOut)`](#ssfhttphdrreqend) | Append the empty line |
| [`bool SSFHTTPHdrRespBegin(bufOut, bufSize, lenOut, status, reasonStrOpt)`](#ssfhttphdrrespbegin) | Write a status line |
| [`SSFCStrIn_t SSFHTTPHdrReasonPhrase(status)`](#ssfhttphdrreasonphrase) | Standard reason phrase of a status |
| [`bool SSFHTTPHdrDate(unixSys, dateStrOut, dateStrSize)`](#ssfhttphdrdate) | Format an HTTP-date |
| [`SSFHTTPHdrParse_t SSFHTTPHdrParseResponse(buf, bufLen, respOut)`](#ssfhttphdrparseresponse) | Parse a response head |
| [`bool SSFHTTPHdrFindField(buf, resp, nameStr, indexInOut, valueOut, valueLenOut)`](#ssfhttphdrfindfield) | Find the next field with a name |
| [`uint16_t SSFHTTPHdrFieldCount(buf, resp, nameStr)`](#ssfhttphdrfieldcount) | Count fields with a name |
| [`bool SSFHTTPHdrFieldIsOnly(buf, resp, nameStr, valueStr, isCaseInsensitive)`](#ssfhttphdrfieldisonly) | Exactly one field, with this value |
| [`bool SSFHTTPHdrFieldHasToken(buf, resp, nameStr, tokenStr)`](#ssfhttphdrfieldhastoken) | A list element equals a token |
| [`SSFHTTPHdrCL_t SSFHTTPHdrContentLength(buf, resp, lenOut)`](#ssfhttphdrcontentlength) | Judge the `Content-Length` fields |
| [`SSFHTTPHdrTE_t SSFHTTPHdrTransferEncoding(buf, resp)`](#ssfhttphdrtransferencoding) | Classify the `Transfer-Encoding` fields |
| [`SSFHTTPHdrParse_t SSFHTTPHdrParseRequest(buf, bufLen, reqOut)`](#ssfhttphdrparserequest) | Parse a request head |
| [`bool SSFHTTPHdrReqFindField(buf, req, nameStr, indexInOut, valueOut, valueLenOut)`](#ssfhttphdrreqfindfield) | `FindField` for a request head |
| [`uint16_t SSFHTTPHdrReqFieldCount(buf, req, nameStr)`](#ssfhttphdrreqfieldcount) | `FieldCount` for a request head |
| [`bool SSFHTTPHdrReqFieldIsOnly(buf, req, nameStr, valueStr, isCaseInsensitive)`](#ssfhttphdrreqfieldisonly) | `FieldIsOnly` for a request head |
| [`bool SSFHTTPHdrReqFieldHasToken(buf, req, nameStr, tokenStr)`](#ssfhttphdrreqfieldhastoken) | `FieldHasToken` for a request head |
| [`SSFHTTPHdrCL_t SSFHTTPHdrReqContentLength(buf, req, lenOut)`](#ssfhttphdrreqcontentlength) | `ContentLength` for a request head |
| [`SSFHTTPHdrTE_t SSFHTTPHdrReqTransferEncoding(buf, req)`](#ssfhttphdrreqtransferencoding) | `TransferEncoding` for a request head |
| [`void SSFHTTPHdrChunkedInit(dec)`](#ssfhttphdrchunkedinit) | Prepare a chunked decoder |
| [`SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode(dec, in, inLen, usedOut, dataOut, dataLenOut)`](#ssfhttphdrchunkeddecode) | Decode chunked framing |
| [`bool SSFHTTPHdrChunkBegin(bufOut, bufSize, lenInOut, chunkLen)`](#ssfhttphdrchunkbegin) | Append a chunk-size line |
| [`bool SSFHTTPHdrChunkEnd(bufOut, bufSize, lenInOut)`](#ssfhttphdrchunkend) | Append the CRLF after chunk data |
| [`bool SSFHTTPHdrChunkLast(bufOut, bufSize, lenInOut)`](#ssfhttphdrchunklast) | Append the last chunk |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_HTTP_HDR_MAX_HEAD_SIZE` | Constant | `65535` — longest head |
| `SSF_HTTP_HDR_DATE_SIZE` | Constant | `30` — an IMF-fixdate and its NUL |
| `SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN` | Constant | `18` — longest chunk-size line written |
| `SSFHTTPHdrResponse_t` | Struct | Parsed head: `headLen`, `status`, `versionMajor`/`Minor`, `reasonOff`/`Len`, `fieldCount`, `fields[]` |
| `SSFHTTPHdrRequest_t` | Struct | Parsed request head: `headLen`, `lineOff`/`Len`, `methodOff`/`Len`, `targetOff`/`Len`, `versionMajor`/`Minor`, `error`, `fieldCount`, `fields[]` |
| `SSFHTTPHdrReqError_t` | Enum | Why [`ParseRequest`](#ssfhttphdrparserequest) returned `MALFORMED` |
| `SSFHTTPHdrParse_t` | Enum | `SSF_HTTP_HDR_MALFORMED`, `_INCOMPLETE`, `_COMPLETE` |
| `SSFHTTPHdrCL_t` | Enum | [`ContentLength`](#ssfhttphdrcontentlength) results |
| `SSFHTTPHdrTE_t` | Enum | [`TransferEncoding`](#ssfhttphdrtransferencoding) results |
| `SSFHTTPHdrChunk_t` | Enum | [`ChunkedDecode`](#ssfhttphdrchunkeddecode) results |
| `SSFHTTPHdrChunked_t` | Struct | Chunked decoder state; caller-owned, opaque |

<a id="function-reference"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Function Reference

<a id="ssfhttphdrreqbegin"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqBegin()`](#functions)

```c
bool SSFHTTPHdrReqBegin(uint8_t *bufOut, size_t bufSize, size_t *lenOut, SSFCStrIn_t methodStr,
                        SSFCStrIn_t targetStr, SSFCStrIn_t hostStr, uint16_t portOpt);
```

Writes `method SP target SP HTTP/1.1 CRLF` and `Host: host[:port] CRLF` at `bufOut[0]`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Output. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `lenOut` | out | `size_t *` | Bytes written; 0 on failure. Non-`NULL`. |
| `methodStr` | in | `SSFCStrIn_t` | A token. Non-`NULL`. |
| `targetStr` | in | `SSFCStrIn_t` | URI characters (no `#`, `[` or `]`) with valid `%XX` escapes; any form, the caller matches it to the method. Non-`NULL`. |
| `hostStr` | in | `SSFCStrIn_t` | DNS name or IPv4 address (no IPv6). Non-`NULL`. |
| `portOpt` | in | `uint16_t` | Port, or 0 to omit |

**Returns:** `true` on success; `false` if a string is invalid or the text does not fit.

<a id="ssfhttphdrreqaddfield"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqAddField()`](#functions)

```c
bool SSFHTTPHdrReqAddField(uint8_t *bufOut, size_t bufSize, size_t *lenInOut, SSFCStrIn_t nameStr,
                           SSFCStrIn_t valueStr);
```

Appends `name: value CRLF` at `bufOut[*lenInOut]`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Head being built. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `lenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`, `<= bufSize`. |
| `nameStr` | in | `SSFCStrIn_t` | A token, not `Host`. Non-`NULL`. |
| `valueStr` | in | `SSFCStrIn_t` | Visible characters, 0x80..0xFF, inner spaces and tabs; may be empty. Non-`NULL`. |

**Returns:** `true` on success; `false`, with nothing changed, if a string is invalid or the
line does not fit.

<a id="ssfhttphdrreqend"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqEnd()`](#functions)

```c
bool SSFHTTPHdrReqEnd(uint8_t *bufOut, size_t bufSize, size_t *lenInOut);
```

Appends the empty line that ends the head.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Head being built. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `lenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`, `<= bufSize`. |

**Returns:** `true` on success; `false`, with nothing changed, if 2 bytes do not fit.

**Example:**

<!-- doccheck: body -->
```c
uint8_t req[256];
size_t len;
bool ok;

ok = SSFHTTPHdrReqBegin(req, sizeof(req), &len, "GET", "/status", "device.example", 8080);
ok = ok && SSFHTTPHdrReqAddField(req, sizeof(req), &len, "Accept", "application/json");
ok = ok && SSFHTTPHdrReqEnd(req, sizeof(req), &len);
/* ok == true; req[0..len) == "GET /status HTTP/1.1\r\nHost: device.example:8080\r\n"
                              "Accept: application/json\r\n\r\n" */
```

---

<a id="ssfhttphdrrespbegin"></a>

### [↑](#functions) [`bool SSFHTTPHdrRespBegin()`](#functions)

```c
bool SSFHTTPHdrRespBegin(uint8_t *bufOut, size_t bufSize, size_t *lenOut, uint16_t status,
                         SSFCStrIn_t reasonStrOpt);
```

Writes the status line `HTTP/1.1 SP status SP reason CRLF` at `bufOut[0]` (RFC 9112 4). The
space after the code is written even when the reason is empty.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Output. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `lenOut` | out | `size_t *` | Bytes written; 0 on failure. Non-`NULL`. |
| `status` | in | `uint16_t` | 100..599 |
| `reasonStrOpt` | in | `SSFCStrIn_t` | Reason phrase: tabs, spaces, visible characters, 0x80..0xFF; may be empty. `NULL` for the [standard phrase](#ssfhttphdrreasonphrase). |

**Returns:** `true` on success; `false` if the reason has another byte (CR, LF, a control) or
the line does not fit.

**Example:**

<!-- doccheck: body -->
```c
uint8_t rsp[128];
size_t len;
char date[SSF_HTTP_HDR_DATE_SIZE];
bool ok;

ok = SSFHTTPHdrRespBegin(rsp, sizeof(rsp), &len, 404, NULL);
ok = ok && SSFHTTPHdrDate(784111777ull * SSF_TICKS_PER_SEC, date, sizeof(date));
ok = ok && SSFHTTPHdrReqAddField(rsp, sizeof(rsp), &len, "Date", date);
ok = ok && SSFHTTPHdrReqAddField(rsp, sizeof(rsp), &len, "Content-Length", "0");
ok = ok && SSFHTTPHdrReqEnd(rsp, sizeof(rsp), &len);
/* rsp[0..len) == "HTTP/1.1 404 Not Found\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                  "Content-Length: 0\r\n\r\n" */
```

<a id="ssfhttphdrreasonphrase"></a>

### [↑](#functions) [`SSFCStrIn_t SSFHTTPHdrReasonPhrase()`](#functions)

```c
SSFCStrIn_t SSFHTTPHdrReasonPhrase(uint16_t status);
```

Returns the reason phrase RFC 9110 15 (and RFC 6585 for 428, 429, 431) gives `status`, e.g.
`"Not Found"` for 404.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `status` | in | `uint16_t` | Any value |

**Returns:** the phrase, a static string; `""` for a status with none.

<a id="ssfhttphdrdate"></a>

### [↑](#functions) [`bool SSFHTTPHdrDate()`](#functions)

```c
bool SSFHTTPHdrDate(SSFPortTick_t unixSys, SSFCStrOut_t dateStrOut, size_t dateStrSize);
```

Formats a time as an IMF-fixdate, e.g. `Sun, 06 Nov 1994 08:49:37 GMT` (RFC 9110 5.6.7), the
form a `Date` field must use. Fractions of a second are dropped.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `unixSys` | in | `SSFPortTick_t` | Time since the Unix epoch in system ticks (`SSF_TICKS_PER_SEC`), as `SSFRTCGetUnixNow()` gives |
| `dateStrOut` | out | `SSFCStrOut_t` | The date, NUL-terminated; `""` on failure. Non-`NULL`. |
| `dateStrSize` | in | `size_t` | Size of `dateStrOut`; at least `SSF_HTTP_HDR_DATE_SIZE` to succeed. `> 0`. |

**Returns:** `true` on success; `false` if `dateStrSize` is too small or the time is past what
[`ssfdtime`](../_time/ssfdtime.md) holds (2199-12-31T23:59:59Z).

---

<a id="ssfhttphdrparseresponse"></a>

### [↑](#functions) [`SSFHTTPHdrParse_t SSFHTTPHdrParseResponse()`](#functions)

```c
SSFHTTPHdrParse_t SSFHTTPHdrParseResponse(const uint8_t *buf, size_t bufLen,
                                          SSFHTTPHdrResponse_t *respOut);
```

Parses the response head at the start of `buf`. The status line is `HTTP/x.y SP 3DIGIT
[SP reason]`, status 100..599.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | Bytes received. May be `NULL` if `bufLen` is `0`. |
| `bufLen` | in | `size_t` | Bytes received; only the first `SSF_HTTP_HDR_MAX_HEAD_SIZE` are examined |
| `respOut` | out | `SSFHTTPHdrResponse_t *` | Parsed head; valid only on `COMPLETE`. Non-`NULL`. |

**Returns:** `SSF_HTTP_HDR_COMPLETE`; `SSF_HTTP_HDR_INCOMPLETE` if more bytes are needed;
`SSF_HTTP_HDR_MALFORMED` if invalid or over a limit (the stream is unusable).

<a id="ssfhttphdrfindfield"></a>

### [↑](#functions) [`bool SSFHTTPHdrFindField()`](#functions)

```c
bool SSFHTTPHdrFindField(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp, SSFCStrIn_t nameStr,
                         uint16_t *indexInOut, const uint8_t **valueOut, size_t *valueLenOut);
```

Finds the next field named `nameStr` (case-insensitively); repeated calls walk duplicates.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `resp` | in | `const SSFHTTPHdrResponse_t *` | `COMPLETE` parse result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |
| `indexInOut` | in-out | `uint16_t *` | Field index to start at (0 first); set past the match. Non-`NULL`. |
| `valueOut` | out | `const uint8_t **` | Value, in `buf`, not NUL-terminated. Non-`NULL`. |
| `valueLenOut` | out | `size_t *` | Value length. Non-`NULL`. |

**Returns:** `true` if found; `false` if there is no further match.

<a id="ssfhttphdrfieldcount"></a>

### [↑](#functions) [`uint16_t SSFHTTPHdrFieldCount()`](#functions)

```c
uint16_t SSFHTTPHdrFieldCount(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                              SSFCStrIn_t nameStr);
```

Counts the fields named `nameStr` (case-insensitively).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `resp` | in | `const SSFHTTPHdrResponse_t *` | `COMPLETE` parse result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |

**Returns:** the count.

<a id="ssfhttphdrfieldisonly"></a>

### [↑](#functions) [`bool SSFHTTPHdrFieldIsOnly()`](#functions)

```c
bool SSFHTTPHdrFieldIsOnly(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                           SSFCStrIn_t nameStr, SSFCStrIn_t valueStr, bool isCaseInsensitive);
```

Checks that exactly one field is named `nameStr` and its whole value equals `valueStr`; a
duplicate field fails, refusing an ambiguous response.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `resp` | in | `const SSFHTTPHdrResponse_t *` | `COMPLETE` parse result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |
| `valueStr` | in | `SSFCStrIn_t` | Expected value. Non-`NULL`. |
| `isCaseInsensitive` | in | `bool` | `true` to compare ASCII case-insensitively |

**Returns:** `true` if the only such field has that value.

<a id="ssfhttphdrfieldhastoken"></a>

### [↑](#functions) [`bool SSFHTTPHdrFieldHasToken()`](#functions)

```c
bool SSFHTTPHdrFieldHasToken(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                             SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr);
```

Searches the comma-separated lists in every field named `nameStr`; empty elements are skipped.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `resp` | in | `const SSFHTTPHdrResponse_t *` | `COMPLETE` parse result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |
| `tokenStr` | in | `SSFCStrIn_t` | Token to find. Non-`NULL`. |

**Returns:** `true` if any element equals `tokenStr` case-insensitively; `false` for an empty
token.

**Example:**

<!-- doccheck: body -->
```c
static const char rx[] = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                         "Connection: keep-alive, Upgrade\r\n\r\n";
SSFHTTPHdrResponse_t resp;
const uint8_t *b = (const uint8_t *)rx;

if ((SSFHTTPHdrParseResponse(b, sizeof(rx) - 1, &resp) == SSF_HTTP_HDR_COMPLETE) &&
    (resp.status == 101) &&
    SSFHTTPHdrFieldIsOnly(b, &resp, "upgrade", "websocket", true) &&
    SSFHTTPHdrFieldHasToken(b, &resp, "connection", "upgrade"))
{
    /* upgraded */
}
```

---

<a id="ssfhttphdrcontentlength"></a>

### [↑](#functions) [`SSFHTTPHdrCL_t SSFHTTPHdrContentLength()`](#functions)

```c
SSFHTTPHdrCL_t SSFHTTPHdrContentLength(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                                       uint64_t *lenOut);
```

Judges every `Content-Length` field, read in order as one comma-separated list. Each element
must be `1*DIGIT` (leading zeros allowed) and at most `UINT64_MAX`, and all must have the same
value (`42, 042` and two fields of `42` are 42). Anything else is invalid: close the connection
and discard the response (RFC 9112 6.3).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `resp` | in | `const SSFHTTPHdrResponse_t *` | `COMPLETE` parse result. Non-`NULL`. |
| `lenOut` | out | `uint64_t *` | Body length if `VALID`, else 0. Non-`NULL`. |

| Result | Meaning |
|--------|---------|
| `SSF_HTTP_HDR_CL_NONE` | No `Content-Length` field |
| `SSF_HTTP_HDR_CL_VALID` | One value, possibly repeated |
| `SSF_HTTP_HDR_CL_INVALID` | Invalid; framing is unrecoverable |

**Returns:** a result above.

**Example:**

<!-- doccheck: body -->
```c
static const char rx[] = "HTTP/1.1 200 OK\r\nContent-Length: 42, 42\r\n\r\n";
SSFHTTPHdrResponse_t resp;
const uint8_t *b = (const uint8_t *)rx;
uint64_t bodyLen;

if (SSFHTTPHdrParseResponse(b, sizeof(rx) - 1, &resp) == SSF_HTTP_HDR_COMPLETE)
{
    switch (SSFHTTPHdrContentLength(b, &resp, &bodyLen))
    {
    case SSF_HTTP_HDR_CL_VALID:
        /* bodyLen == 42: read exactly that many octets after resp.headLen */
        break;
    case SSF_HTTP_HDR_CL_NONE:
        /* Chunked if Transfer-Encoding says so, else the body runs to connection close */
        break;
    default:
        /* Unrecoverable framing: close the connection, discard the response */
        break;
    }
}
```

---

<a id="ssfhttphdrtransferencoding"></a>

### [↑](#functions) [`SSFHTTPHdrTE_t SSFHTTPHdrTransferEncoding()`](#functions)

```c
SSFHTTPHdrTE_t SSFHTTPHdrTransferEncoding(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp);
```

Classifies every `Transfer-Encoding` field, read in order as one list of codings (RFC 9112
6.1). Only the exact token `chunked` (any case) is chunked. Invalid: `chunked` twice, `chunked`
with a parameter, an element that is not a coding, or a field with no coding. Parameters of
other codings are not examined.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `resp` | in | `const SSFHTTPHdrResponse_t *` | `COMPLETE` parse result. Non-`NULL`. |

| Result | Meaning |
|--------|---------|
| `SSF_HTTP_HDR_TE_NONE` | No `Transfer-Encoding` field |
| `SSF_HTTP_HDR_TE_CHUNKED` | `chunked` is the only coding: the body is chunked |
| `SSF_HTTP_HDR_TE_CODED_CHUNKED` | `chunked` is final, after others (`gzip, chunked`): the body is chunked, then in codings the caller must decode |
| `SSF_HTTP_HDR_TE_OTHER` | `chunked` is not final: the body runs to close, in codings the caller must decode |
| `SSF_HTTP_HDR_TE_INVALID` | Invalid; framing is unrecoverable |

**Returns:** a result above.

**Example:**

<!-- doccheck: body -->
```c
static const char rx[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
SSFHTTPHdrResponse_t resp;
const uint8_t *b = (const uint8_t *)rx;
uint64_t bodyLen;

if (SSFHTTPHdrParseResponse(b, sizeof(rx) - 1, &resp) == SSF_HTTP_HDR_COMPLETE)
{
    /* Transfer-Encoding first (RFC 9112 6.3) */
    switch (SSFHTTPHdrTransferEncoding(b, &resp))
    {
    case SSF_HTTP_HDR_TE_CHUNKED:
        /* Decode the chunks; with a Content-Length too, refuse the response */
        break;
    case SSF_HTTP_HDR_TE_CODED_CHUNKED:
        /* Here: decode the chunks, then gzip, or refuse the response */
        break;
    case SSF_HTTP_HDR_TE_NONE:
        (void)SSFHTTPHdrContentLength(b, &resp, &bodyLen);
        break;
    default:
        /* OTHER: close-delimited and undecodable here; INVALID: close the connection */
        break;
    }
}
```

---

<a id="ssfhttphdrparserequest"></a>

### [↑](#functions) [`SSFHTTPHdrParse_t SSFHTTPHdrParseRequest()`](#functions)

```c
SSFHTTPHdrParse_t SSFHTTPHdrParseRequest(const uint8_t *buf, size_t bufLen,
                                         SSFHTTPHdrRequest_t *reqOut);
```

Parses the request head at the start of `buf`, after any empty lines. The request line is
`method SP target SP HTTP/x.y`, with single spaces.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in-untrusted | `const uint8_t *` | Bytes received. May be `NULL` if `bufLen` is `0`. |
| `bufLen` | in | `size_t` | Bytes received; only the first `SSF_HTTP_HDR_MAX_HEAD_SIZE` are examined |
| `reqOut` | out | `SSFHTTPHdrRequest_t *` | Parsed head, valid on `COMPLETE`. `lineLen` is also valid on `INCOMPLETE` and `MALFORMED`, and `error` on `MALFORMED`. Non-`NULL`. |

**Returns:** `SSF_HTTP_HDR_COMPLETE`; `SSF_HTTP_HDR_INCOMPLETE` if more bytes are needed;
`SSF_HTTP_HDR_MALFORMED` if invalid or over a limit, with `reqOut->error` set to:

| `error` | Meaning | Usual status |
|---------|---------|--------------|
| `SSF_HTTP_HDR_REQ_ERR_LINE` | Request line, or an empty line before it, not valid | 400 |
| `SSF_HTTP_HDR_REQ_ERR_FIELD` | A field line or the final empty line not valid | 400 |
| `SSF_HTTP_HDR_REQ_ERR_TOO_MANY_FIELDS` | More than `SSF_HTTP_CONFIG_MAX_FIELDS` fields | 431 |
| `SSF_HTTP_HDR_REQ_ERR_TOO_LARGE` | No end within `SSF_HTTP_HDR_MAX_HEAD_SIZE` bytes | 414 if `lineLen` is 0, else 431 |

**Example:**

<!-- doccheck: body -->
```c
static const char rx[] = "GET /api/led?id=2 HTTP/1.1\r\nHost: device.local\r\n\r\n";
SSFHTTPHdrRequest_t req;
const uint8_t *b = (const uint8_t *)rx;

if ((SSFHTTPHdrParseRequest(b, sizeof(rx) - 1, &req) == SSF_HTTP_HDR_COMPLETE) &&
    (req.versionMajor == 1) && (SSFHTTPHdrReqFieldCount(b, &req, "host") == 1))
{
    /* b[req.targetOff..+req.targetLen) == "/api/led?id=2" */
}
```

<a id="ssfhttphdrreqfindfield"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqFindField()`](#functions)

```c
bool SSFHTTPHdrReqFindField(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                            SSFCStrIn_t nameStr, uint16_t *indexInOut, const uint8_t **valueOut,
                            size_t *valueLenOut);
```

[`SSFHTTPHdrFindField()`](#ssfhttphdrfindfield) for a request head.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `req` | in | `const SSFHTTPHdrRequest_t *` | `COMPLETE` [`ParseRequest`](#ssfhttphdrparserequest) result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |
| `indexInOut` | in-out | `uint16_t *` | Field index to start at (0 first); set past the match. Non-`NULL`. |
| `valueOut` | out | `const uint8_t **` | Value, in `buf`, not NUL-terminated. Non-`NULL`. |
| `valueLenOut` | out | `size_t *` | Value length. Non-`NULL`. |

**Returns:** `true` if found; `false` if there is no further match.

<a id="ssfhttphdrreqfieldcount"></a>

### [↑](#functions) [`uint16_t SSFHTTPHdrReqFieldCount()`](#functions)

```c
uint16_t SSFHTTPHdrReqFieldCount(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                 SSFCStrIn_t nameStr);
```

[`SSFHTTPHdrFieldCount()`](#ssfhttphdrfieldcount) for a request head, e.g. to refuse a request
with no `Host` or more than one (RFC 9112 3.2).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `req` | in | `const SSFHTTPHdrRequest_t *` | `COMPLETE` [`ParseRequest`](#ssfhttphdrparserequest) result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |

**Returns:** the count.

<a id="ssfhttphdrreqfieldisonly"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqFieldIsOnly()`](#functions)

```c
bool SSFHTTPHdrReqFieldIsOnly(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                              SSFCStrIn_t nameStr, SSFCStrIn_t valueStr, bool isCaseInsensitive);
```

[`SSFHTTPHdrFieldIsOnly()`](#ssfhttphdrfieldisonly) for a request head.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `req` | in | `const SSFHTTPHdrRequest_t *` | `COMPLETE` [`ParseRequest`](#ssfhttphdrparserequest) result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |
| `valueStr` | in | `SSFCStrIn_t` | Expected value. Non-`NULL`. |
| `isCaseInsensitive` | in | `bool` | `true` to compare ASCII case-insensitively |

**Returns:** `true` if the only such field has that value.

<a id="ssfhttphdrreqfieldhastoken"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqFieldHasToken()`](#functions)

```c
bool SSFHTTPHdrReqFieldHasToken(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr);
```

[`SSFHTTPHdrFieldHasToken()`](#ssfhttphdrfieldhastoken) for a request head, e.g. `Connection:
close`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `req` | in | `const SSFHTTPHdrRequest_t *` | `COMPLETE` [`ParseRequest`](#ssfhttphdrparserequest) result. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |
| `tokenStr` | in | `SSFCStrIn_t` | Token to find. Non-`NULL`. |

**Returns:** `true` if any element equals `tokenStr` case-insensitively; `false` for an empty token.

<a id="ssfhttphdrreqcontentlength"></a>

### [↑](#functions) [`SSFHTTPHdrCL_t SSFHTTPHdrReqContentLength()`](#functions)

```c
SSFHTTPHdrCL_t SSFHTTPHdrReqContentLength(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                          uint64_t *lenOut);
```

[`SSFHTTPHdrContentLength()`](#ssfhttphdrcontentlength) for a request head. A server answers
`INVALID` with 400 and closes (RFC 9112 6.3).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `req` | in | `const SSFHTTPHdrRequest_t *` | `COMPLETE` [`ParseRequest`](#ssfhttphdrparserequest) result. Non-`NULL`. |
| `lenOut` | out | `uint64_t *` | The length on `VALID`, else 0. Non-`NULL`. |

**Returns:** `SSF_HTTP_HDR_CL_NONE`, `_VALID` or `_INVALID`.

<a id="ssfhttphdrreqtransferencoding"></a>

### [↑](#functions) [`SSFHTTPHdrTE_t SSFHTTPHdrReqTransferEncoding()`](#functions)

```c
SSFHTTPHdrTE_t SSFHTTPHdrReqTransferEncoding(const uint8_t *buf, const SSFHTTPHdrRequest_t *req);
```

[`SSFHTTPHdrTransferEncoding()`](#ssfhttphdrtransferencoding) for a request head. A server
answers `OTHER` and `INVALID` with 400 and closes (RFC 9112 6.3), and `CODED_CHUNKED` with 501
unless it decodes the codings (6.1).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | in | `const uint8_t *` | The parsed buffer. Non-`NULL`. |
| `req` | in | `const SSFHTTPHdrRequest_t *` | `COMPLETE` [`ParseRequest`](#ssfhttphdrparserequest) result. Non-`NULL`. |

**Returns:** `SSF_HTTP_HDR_TE_NONE`, `_CHUNKED`, `_CODED_CHUNKED`, `_OTHER` or `_INVALID`.

---

<a id="ssfhttphdrchunkedinit"></a>

### [↑](#functions) [`void SSFHTTPHdrChunkedInit()`](#functions)

```c
void SSFHTTPHdrChunkedInit(SSFHTTPHdrChunked_t *dec);
```

Prepares `dec` to decode one chunked body; call again for the next. There is no DeInit.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `dec` | out | `SSFHTTPHdrChunked_t *` | Decoder. Non-`NULL`. |

**Returns:** nothing.

<a id="ssfhttphdrchunkeddecode"></a>

### [↑](#functions) [`SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode()`](#functions)

```c
SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode(SSFHTTPHdrChunked_t *dec, const uint8_t *in,
                                         size_t inLen, size_t *usedOut,
                                         const uint8_t **dataOut, size_t *dataLenOut);
```

Consumes chunked framing (RFC 9112 7.1) from `in` and yields chunk data without copying. A call
returns as soon as a data span ends, so the span is always the end of the consumed bytes. The
result is the same however the input is split. Chunk sizes are hex, up to 16 significant
digits; extensions and trailers are checked, then discarded; every line must end in CRLF.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `dec` | in-out | `SSFHTTPHdrChunked_t *` | Decoder after [`ChunkedInit`](#ssfhttphdrchunkedinit). Non-`NULL`. |
| `in` | in | `const uint8_t *` | Body bytes. May be `NULL` if `inLen` is `0`. |
| `inLen` | in | `size_t` | Length of `in` |
| `usedOut` | out | `size_t *` | Bytes of `in` consumed. Non-`NULL`. |
| `dataOut` | out | `const uint8_t **` | Chunk data inside `in`, or `NULL` if none. Non-`NULL`. |
| `dataLenOut` | out | `size_t *` | Chunk data length, may be 0. Non-`NULL`. |

| Result | Meaning |
|--------|---------|
| `SSF_HTTP_HDR_CHUNK_MORE` | Progress made: call again with `in + *usedOut`, or with more input |
| `SSF_HTTP_HDR_CHUNK_DONE` | Body complete; bytes after `*usedOut` are not part of it. Later calls return `DONE`. |
| `SSF_HTTP_HDR_CHUNK_MALFORMED` | Invalid body; the stream is unusable. Later calls return `MALFORMED`. |

**Returns:** a result above.

**Example:**

<!-- doccheck: body -->
```c
static const uint8_t body[] = "4\r\nWiki\r\n7\r\npedia i\r\nB\r\nn \r\nchunks.\r\n0\r\n\r\n";
SSFHTTPHdrChunked_t dec;
SSFHTTPHdrChunk_t r = SSF_HTTP_HDR_CHUNK_MORE;
const uint8_t *in = body;
size_t inLen = sizeof(body) - 1u;
uint8_t content[32];
size_t contentLen = 0;

SSFHTTPHdrChunkedInit(&dec);
while ((r == SSF_HTTP_HDR_CHUNK_MORE) && (inLen > 0u))
{
    const uint8_t *data;
    size_t dataLen;
    size_t used;

    r = SSFHTTPHdrChunkedDecode(&dec, in, inLen, &used, &data, &dataLen);
    if ((dataLen > 0u) && ((contentLen + dataLen) <= sizeof(content)))
    {
        memcpy(&content[contentLen], data, dataLen);
        contentLen += dataLen;
    }
    in += used;
    inLen -= used;
}
/* r == SSF_HTTP_HDR_CHUNK_DONE, contentLen == 22, content == "Wikipedia in \r\nchunks." */
```

---

<a id="ssfhttphdrchunkbegin"></a>

### [↑](#functions) [`bool SSFHTTPHdrChunkBegin()`](#functions)

```c
bool SSFHTTPHdrChunkBegin(uint8_t *bufOut, size_t bufSize, size_t *lenInOut, uint64_t chunkLen);
```

Appends the chunk-size line (upper-case hex in whole bytes, so `07`, `1C`, `0100`, then CRLF).
It is at most `SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN` bytes, which a caller can reserve ahead of data.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Body being built. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `lenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`, `<= bufSize`. |
| `chunkLen` | in | `uint64_t` | Data length, `> 0` (the last chunk is [`ChunkLast`](#ssfhttphdrchunklast)) |

**Returns:** `true` on success; `false`, with nothing changed, if the line does not fit.

<a id="ssfhttphdrchunkend"></a>

### [↑](#functions) [`bool SSFHTTPHdrChunkEnd()`](#functions)

```c
bool SSFHTTPHdrChunkEnd(uint8_t *bufOut, size_t bufSize, size_t *lenInOut);
```

Appends the CRLF that follows a chunk's data.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Body being built. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `lenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`, `<= bufSize`. |

**Returns:** `true` on success; `false`, with nothing changed, if 2 bytes do not fit.

<a id="ssfhttphdrchunklast"></a>

### [↑](#functions) [`bool SSFHTTPHdrChunkLast()`](#functions)

```c
bool SSFHTTPHdrChunkLast(uint8_t *bufOut, size_t bufSize, size_t *lenInOut);
```

Appends `0` CRLF CRLF: the last chunk, no trailers, the final CRLF.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Body being built. Non-`NULL`. |
| `bufSize` | in | `size_t` | Size of `bufOut` |
| `lenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`, `<= bufSize`. |

**Returns:** `true` on success; `false`, with nothing changed, if 5 bytes do not fit.

**Example:**

<!-- doccheck: body -->
```c
static const char *pieces[] = { "Welcome", "to Mozilla Developer Network" };
uint8_t body[96];
size_t bodyLen = 0;
size_t i;
bool ok = true;

for (i = 0; i < 2u; i++)
{
    size_t n = strlen(pieces[i]);

    ok = ok && SSFHTTPHdrChunkBegin(body, sizeof(body), &bodyLen, n) &&
         ((sizeof(body) - bodyLen) >= n);
    if (ok)
    {
        memcpy(&body[bodyLen], pieces[i], n);
        bodyLen += n;
    }
    ok = ok && SSFHTTPHdrChunkEnd(body, sizeof(body), &bodyLen);
}
ok = ok && SSFHTTPHdrChunkLast(body, sizeof(body), &bodyLen);
/* ok == true, bodyLen == 52:
   "07\r\nWelcome\r\n1C\r\nto Mozilla Developer Network\r\n0\r\n\r\n" */
```

<a id="known-trade-offs"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Known Trade-offs

- **obs-fold is rejected**, not unfolded, since unfolding cannot be zero-copy. RFC 9112 5.2 lets a
  server do so but says a client MUST unfold: a response with a folded field fails here.
- **Bare LF is refused** everywhere, heads and chunked bodies (RFC 9112 2.2 allows it), as
  inconsistent line-end handling is a smuggling vector. Likewise whitespace after a chunk-size
  is allowed only before `;`, and extensions must match their grammar.
- **Request targets are only checked for visible ASCII;** the caller checks form and escapes.
- **Re-parsing is quadratic** in the worst case: one byte per segment costs O(n²), about 2 G
  steps for a 64 KB head. Re-parse only when a new line has arrived, as
  [`ssfhttpc`](ssfhttpc.md#design-receiving) does, or keep head buffers small.
- **A status code outside 100..599 is `MALFORMED`**, not taken as a 5xx (RFC 9110 15 says
  SHOULD): such a head is more likely corrupt than an answer.
- **1xx responses come back `COMPLETE`;** the client must skip them (RFC 9110 15.2).
- **The target's form is not matched to the method** (`GET *` builds).
- **Repeated `Content-Length` values collapse; empty elements are refused**, unlike generic
  list parsing, to leave no room for framing disagreement with another parser.
- **Trailers and extensions are not returned**, and are never written.
- **Unknown transfer codings are `OTHER`,** never `INVALID`.
- **The reason phrase is returned raw,** whitespace included; clients should ignore it.
