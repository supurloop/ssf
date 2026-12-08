# ssfhttphdr — HTTP/1.1 Message Head Codec

[SSF](../../README.md) | [Network](../../_net/README.md)

Builds HTTP/1.1 request heads, parses response heads (RFC 9112) and judges their body framing
fields, with no I/O, no allocation and no state of its own (the chunked decoder's state is a
struct the caller owns). It is the head codec shared by SSF's HTTP users: the WebSocket
handshake in [`ssfnetws`](ssfnetws.md) and the HTTP/1.1 client [`ssfhttpc`](ssfhttpc.md).
Message bodies themselves are read and written by the caller; this module tells it how a body
is framed, decodes the chunked transfer coding, and writes the framing of a chunked body.

[Dependencies](#dependencies) | [Design](#design) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs)

<!-- doccheck: include ssfhttphdr.h -->

<a id="dependencies"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_codec/ssfstr.h`](../../_codec/ssfstr.h) — bounded string length checks
- [`_codec/ssfdec.h`](../_codec/ssfdec.md) — decimal value and overflow check of `Content-Length`
- [`_codec/ssfhex.h`](../_codec/ssfhex.md) — hex digits and value of a chunk-size
- [`_opt/ssfhttp_opt.h`](../../_opt/ssfhttp_opt.h) (aggregated through `ssfoptions.h`)

<a id="design"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Design

- **Building.** `SSFHTTPHdrReqBegin()` writes the request line and `Host`,
  `SSFHTTPHdrReqAddField()` appends one field line, and `SSFHTTPHdrReqEnd()` appends the empty
  line. Each returns `false` if the text would not fit or any string is not valid for its place;
  `Begin()` then sets the length to 0, and the others leave it unchanged. App strings therefore
  can never inject a CR, LF or NUL into the head (header injection, request splitting). Strings
  are NUL terminated, and the scan for each NUL stops one byte past the space the string could
  occupy. `Host` is written by `Begin()` only, and `AddField()` refuses any field named `Host`.
- **Contract checks (DBC).** Every function checks its arguments and, for the chunked decoder,
  that its state was set up by `SSFHTTPHdrChunkedInit()`. DBC exception (timing-critical):
  `_SSFHTTPHdrIsTChar()` and `_SSFHTTPHdrIsValueChar()` run once per byte of a head or chunked
  body and carry no asserts (their only argument is a byte, any value of which is valid), nor
  does `_SSFHTTPHdrScanMax()`, whose size argument may be any value.
- **Strict parsing.** `SSFHTTPHdrParseResponse()` rejects a bare CR or LF, obs-fold (a field line
  starting with a space or tab), whitespace between a field name and its colon, a field name that
  is not a token, a control character in a value or reason phrase, a malformed status line and a
  head with more than `SSF_HTTP_CONFIG_MAX_FIELDS` fields. Lenient head parsing is what makes
  request smuggling and response splitting possible, so ssfnetws and ssfhttpc get this behaviour
  by default.
- **Incremental and stateless.** Call the parser again on the same buffer as more bytes arrive.
  It validates every byte it sees, so most malformed input is rejected before the head is
  complete. `INCOMPLETE` means "valid so far, more bytes needed"; a caller whose buffer is already
  full treats that as a head too large. `COMPLETE` gives `headLen`, and the bytes after it belong
  to the next layer (a body, or WebSocket frames) and are not examined.
- **Zero-copy fields.** Each parsed field is an offset and length into the caller's buffer, which
  must stay unchanged while the result is used. Values have surrounding whitespace removed. Names
  compare case-insensitively, and duplicate fields are kept in order, so
  `SSFHTTPHdrFindField()` can walk them and `SSFHTTPHdrFieldHasToken()` can search every
  comma-separated list.
- A head is at most `SSF_HTTP_HDR_MAX_HEAD_SIZE` (65535) bytes, so offsets fit in 16 bits.
- **Body framing.** [`SSFHTTPHdrTransferEncoding()`](#ssfhttphdrtransferencoding) and
  [`SSFHTTPHdrContentLength()`](#ssfhttphdrcontentlength) judge the framing fields of a parsed
  head, each on its own. Choosing which framing applies (RFC 9112 6.3: no body for HEAD, 1xx,
  204 and 304; Transfer-Encoding before Content-Length, both together an error; read to close
  otherwise) and reading the body are the caller's. A chunked body is decoded with
  [`SSFHTTPHdrChunkedDecode()`](#ssfhttphdrchunkeddecode), a streaming decoder that keeps its
  state in a caller-owned `SSFHTTPHdrChunked_t`, copies nothing, and gives the same result
  however the bytes are split between calls. A chunked body is written with
  [`SSFHTTPHdrChunkBegin()`](#ssfhttphdrchunkbegin), the data,
  [`SSFHTTPHdrChunkEnd()`](#ssfhttphdrchunkend) per chunk, then
  [`SSFHTTPHdrChunkLast()`](#ssfhttphdrchunklast).
- **Lists.** Comma-separated values (RFC 9110 5.6.1) are split on commas outside quoted-strings
  (5.6.4); a quoted-pair (`\"`) does not end its string. Each element is trimmed of spaces and
  tabs.

<a id="configuration"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Configuration

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HTTP_CONFIG_MAX_FIELDS` | `48` | Fields a parsed response head may hold, 1..255. A head with more is `MALFORMED`. Each costs 8 bytes in `SSFHTTPHdrResponse_t`. Real servers send many: a Cloudflare response had 26, an api.github.com one 23 to 25. |
| `SSF_HTTP_CONFIG_MAX_CHUNK_LINE` | `256` | Bytes of a chunk-size line before its CRLF (digits, leading zeros included, and extensions), 1..65535. A longer line makes the body `MALFORMED`. Costs no memory. |
| `SSF_HTTP_CONFIG_MAX_TRAILER_SIZE` | `1024` | Bytes of trailer field lines, their CRLFs included, 0..65535; 0 refuses any trailer field. More makes the body `MALFORMED`. Costs no memory. |

Each option is tested at its edges by `unittest/tools/config-matrix/features.sh` (rows `fields1`, `fields24`,
`fields255`, `trailer0`, `chunkline1`, `chunkline64k`); there, cases that need more than the
option allows are skipped and the limit itself is still tested. The unit tests need a 32-bit
`size_t` or wider: `ssfhttphdr_ut.c` holds a buffer larger than 64 KB to test
`SSF_HTTP_HDR_MAX_HEAD_SIZE`. `ssfhttphdr.c` itself builds without warnings with XC16 (16-bit
`size_t`).

<a id="resources"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.5 KB | — | 230 B | — |

- No levers move these figures. `SSF_HTTP_CONFIG_MAX_FIELDS` sizes the caller's `SSFHTTPHdrResponse_t` (8 B per field).

<a id="api-summary"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) API Summary

<a id="functions"></a>

| | Function | Description |
|---|---|---|
| [e.g.](#ex-build) | [`bool SSFHTTPHdrReqBegin(buf, bufSize, lenOut, methodStr, targetStr, hostStr, portOpt)`](#ssfhttphdrreqbegin) | Write the request line and `Host` |
| [e.g.](#ex-build) | [`bool SSFHTTPHdrReqAddField(buf, bufSize, lenInOut, nameStr, valueStr)`](#ssfhttphdrreqaddfield) | Append one field line |
| [e.g.](#ex-build) | [`bool SSFHTTPHdrReqEnd(buf, bufSize, lenInOut)`](#ssfhttphdrreqend) | Append the empty line |
| [e.g.](#ex-parse) | [`SSFHTTPHdrParse_t SSFHTTPHdrParseResponse(buf, bufLen, respOut)`](#ssfhttphdrparseresponse) | Parse a response head |
| [e.g.](#ex-parse) | [`bool SSFHTTPHdrFindField(buf, resp, nameStr, indexInOut, valueOut, valueLenOut)`](#ssfhttphdrfindfield) | Find the next field with a name |
| | [`uint16_t SSFHTTPHdrFieldCount(buf, resp, nameStr)`](#ssfhttphdrfieldcount) | Count fields with a name |
| [e.g.](#ex-parse) | [`bool SSFHTTPHdrFieldIsOnly(buf, resp, nameStr, valueStr, isCaseInsensitive)`](#ssfhttphdrfieldisonly) | Exactly one field, with this value |
| [e.g.](#ex-parse) | [`bool SSFHTTPHdrFieldHasToken(buf, resp, nameStr, tokenStr)`](#ssfhttphdrfieldhastoken) | A list element equals a token |
| [e.g.](#ex-cl) | [`SSFHTTPHdrCL_t SSFHTTPHdrContentLength(buf, resp, lenOut)`](#ssfhttphdrcontentlength) | Judge the `Content-Length` fields |
| [e.g.](#ex-te) | [`SSFHTTPHdrTE_t SSFHTTPHdrTransferEncoding(buf, resp)`](#ssfhttphdrtransferencoding) | Classify the `Transfer-Encoding` fields |
| [e.g.](#ex-chunked) | [`void SSFHTTPHdrChunkedInit(dec)`](#ssfhttphdrchunkedinit) | Prepare a chunked decoder |
| [e.g.](#ex-chunked) | [`SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode(dec, in, inLen, usedOut, dataOut, dataLenOut)`](#ssfhttphdrchunkeddecode) | Decode chunked framing, yielding data spans |
| [e.g.](#ex-chunk-encode) | [`bool SSFHTTPHdrChunkBegin(buf, bufSize, lenInOut, chunkLen)`](#ssfhttphdrchunkbegin) | Append a chunk-size line |
| [e.g.](#ex-chunk-encode) | [`bool SSFHTTPHdrChunkEnd(buf, bufSize, lenInOut)`](#ssfhttphdrchunkend) | Append the CRLF that ends a chunk's data |
| [e.g.](#ex-chunk-encode) | [`bool SSFHTTPHdrChunkLast(buf, bufSize, lenInOut)`](#ssfhttphdrchunklast) | Append the last chunk and the final CRLF |

<a id="function-reference"></a>

## [↑](#ssfhttphdr--http11-message-head-codec) Function Reference

<a id="ssfhttphdrreqbegin"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqBegin()`](#functions)

```c
bool SSFHTTPHdrReqBegin(uint8_t *buf, size_t bufSize, size_t *lenOut, SSFCStrIn_t methodStr,
                        SSFCStrIn_t targetStr, SSFCStrIn_t hostStr, uint16_t portOpt);
```

Writes `method SP target SP HTTP/1.1 CRLF` and `Host: host[:port] CRLF` at `buf[0]`; `portOpt`
0 omits the port.

- `methodStr` is a token (RFC 9110 5.6.2).
- `targetStr` is made of URI characters (RFC 3986 unreserved, gen-delims except `#`, sub-delims),
  with well-formed `%XX` escapes. That covers origin form (`/a?b`), `*`, authority form
  (`host:443`) and absolute form.
- `hostStr` is a DNS name or IPv4 address: letters, digits, `-`, `.`, `_`, `~`. IPv6 is not
  supported (SSF is IPv4 only).

**Returns:** `true` with `*lenOut` set; `false`, with `*lenOut` 0, if any string is invalid or
the text does not fit in `bufSize` bytes. Asserts on a NULL pointer.

<a id="ssfhttphdrreqaddfield"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqAddField()`](#functions)

```c
bool SSFHTTPHdrReqAddField(uint8_t *buf, size_t bufSize, size_t *lenInOut, SSFCStrIn_t nameStr,
                           SSFCStrIn_t valueStr);
```

Appends `name: value CRLF` at `buf[*lenInOut]`. `nameStr` is a token other than `Host`.
`valueStr` is made of visible characters, `obs-text` (0x80..0xFF), spaces and tabs, and may be
empty, but may not start or end with a space or tab.

**Returns:** `true` with `*lenInOut` advanced; `false` with it unchanged. Asserts on a NULL
pointer or `*lenInOut > bufSize`.

<a id="ssfhttphdrreqend"></a>

### [↑](#functions) [`bool SSFHTTPHdrReqEnd()`](#functions)

```c
bool SSFHTTPHdrReqEnd(uint8_t *buf, size_t bufSize, size_t *lenInOut);
```

Appends the empty line that ends the head.

**Returns:** `true` with `*lenInOut` advanced; `false` with it unchanged if 2 bytes do not fit.

<a id="ex-build"></a>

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

<a id="ssfhttphdrparseresponse"></a>

### [↑](#functions) [`SSFHTTPHdrParse_t SSFHTTPHdrParseResponse()`](#functions)

```c
SSFHTTPHdrParse_t SSFHTTPHdrParseResponse(const uint8_t *buf, size_t bufLen,
                                          SSFHTTPHdrResponse_t *respOut);
```

Parses the response head at the start of `buf[0..len)`. The status line must be
`HTTP/x.y SP 3DIGIT`, optionally followed by `SP` and a reason phrase, with a status from 100 to
599. Only the first `SSF_HTTP_HDR_MAX_HEAD_SIZE` bytes are looked at. `buf` may be NULL only when
`bufLen` is 0.

**Returns:** `SSF_HTTP_HDR_COMPLETE` with `*respOut` filled (status, version, reason, fields,
`headLen`); `SSF_HTTP_HDR_INCOMPLETE` if no error so far and more bytes are needed;
`SSF_HTTP_HDR_MALFORMED` if the head is invalid or over a limit, in which case the stream is
unusable. `*respOut` is valid only on `COMPLETE`.

<a id="ssfhttphdrfindfield"></a>

### [↑](#functions) [`bool SSFHTTPHdrFindField()`](#functions)

```c
bool SSFHTTPHdrFindField(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp, SSFCStrIn_t nameStr,
                         uint16_t *indexInOut, const uint8_t **valueOut, size_t *valueLenOut);
```

Finds the first field named `nameStr` (case-insensitively) at or after index `*indexInOut`. `buf`
is the buffer that was parsed.

**Returns:** `true` with the value (not NUL terminated) and `*indexInOut` set to the index after
it, so repeated calls walk duplicates; `false` if there is no further match.

<a id="ssfhttphdrfieldcount"></a>

### [↑](#functions) [`uint16_t SSFHTTPHdrFieldCount()`](#functions)

```c
uint16_t SSFHTTPHdrFieldCount(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                              SSFCStrIn_t nameStr);
```

**Returns:** The number of fields named `nameStr`.

<a id="ssfhttphdrfieldisonly"></a>

### [↑](#functions) [`bool SSFHTTPHdrFieldIsOnly()`](#functions)

```c
bool SSFHTTPHdrFieldIsOnly(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                           SSFCStrIn_t nameStr, SSFCStrIn_t valueStr, bool isCaseInsensitive);
```

**Returns:** `true` if exactly one field is named `nameStr` and its whole value equals `valueStr`,
ASCII case-insensitively when `isCaseInsensitive`, else byte for byte. A duplicate field makes it
`false`, which is how a caller refuses an ambiguous response.

<a id="ssfhttphdrfieldhastoken"></a>

### [↑](#functions) [`bool SSFHTTPHdrFieldHasToken()`](#functions)

```c
bool SSFHTTPHdrFieldHasToken(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                             SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr);
```

Searches the comma-separated lists (RFC 9110 5.6.1) in every field named `nameStr`. Elements are
trimmed of surrounding whitespace, empty elements are skipped, and a comma inside a quoted-string
does not split an element.

**Returns:** `true` if any element equals `tokenStr` case-insensitively; `false` for an empty token.

<a id="ex-parse"></a>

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

Judges every field named `Content-Length` (case-insensitively) in a parsed head, read in order as
one comma-separated list with optional spaces or tabs around each comma.

- Each element must be `1*DIGIT` (RFC 9110 8.6): no sign, no `0x`, no space inside, no fraction,
  not empty. Leading zeros are allowed in any number (`007` is 7).
- The value must be at most `UINT64_MAX`. The decimal value and its overflow check come from
  ssfdec's `SSFDecStrToUInt()`.
- Every element must have the same value. RFC 9110 8.6 lets a recipient either reject a repeated
  value such as `42, 42` or replace it with the single value; this function replaces it, so
  `42, 42`, `42, 042` and two fields of `42` are all 42.
- Anything else makes the framing unrecoverable: RFC 9112 6.3 requires a user agent to close the
  connection and discard the response.

| Result | Meaning |
|--------|---------|
| `SSF_HTTP_HDR_CL_NONE` | No `Content-Length` field. `*lenOut` is 0. |
| `SSF_HTTP_HDR_CL_VALID` | One value, possibly repeated. `*lenOut` is the body length in octets. |
| `SSF_HTTP_HDR_CL_INVALID` | Not a valid `Content-Length`. `*lenOut` is 0. |

**Returns:** The result above. Asserts on a NULL pointer or a `resp->fieldCount` above
`SSF_HTTP_CONFIG_MAX_FIELDS`. `buf` and `resp` are the buffer and result of a `COMPLETE`
[`SSFHTTPHdrParseResponse()`](#ssfhttphdrparseresponse).

<a id="ex-cl"></a>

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

Classifies every field named `Transfer-Encoding` (case-insensitively) in a parsed head, read in
order as one list of transfer codings, in the order they were applied (RFC 9112 6.1).

- Each non-empty element must be a coding: a token, optionally followed by `;` and parameters
  (RFC 9110 10.1.4). Empty elements are skipped.
- Only the exact token `chunked`, in any case (RFC 9112 7), is chunked: `xchunked` and `chunk`
  are other codings.
- `chunked` applied more than once is an error (RFC 9112 6.1), and so is `chunked` with a
  parameter (RFC 9112 7.1: chunked defines none, and their presence ought to be an error).
- `chunked` before another coding (`chunked, gzip`) is legal in a response: the body is then
  delimited by the server closing the connection (RFC 9112 6.1, 6.3).
- A `Transfer-Encoding` field that names no coding at all is an error.

| Result | Meaning |
|--------|---------|
| `SSF_HTTP_HDR_TE_NONE` | No `Transfer-Encoding` field. |
| `SSF_HTTP_HDR_TE_CHUNKED` | `chunked` is the final coding, applied once: the body is chunked. |
| `SSF_HTTP_HDR_TE_OTHER` | Codings are present and `chunked` is not final: the body runs until the server closes, encoded with codings the caller must be able to decode. |
| `SSF_HTTP_HDR_TE_INVALID` | Not a valid `Transfer-Encoding`; the framing is unrecoverable. |

**Returns:** The result above. Asserts on a NULL pointer or a `resp->fieldCount` above
`SSF_HTTP_CONFIG_MAX_FIELDS`. Parameters of codings other than `chunked` are not examined.

<a id="ex-te"></a>

**Example:**

<!-- doccheck: body -->
```c
static const char rx[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
SSFHTTPHdrResponse_t resp;
const uint8_t *b = (const uint8_t *)rx;
uint64_t bodyLen;

if (SSFHTTPHdrParseResponse(b, sizeof(rx) - 1, &resp) == SSF_HTTP_HDR_COMPLETE)
{
    /* Transfer-Encoding first, as RFC 9112 6.3 orders the rules */
    switch (SSFHTTPHdrTransferEncoding(b, &resp))
    {
    case SSF_HTTP_HDR_TE_CHUNKED:
        /* Here: decode chunks, then gzip; with a Content-Length too, refuse the response */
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

<a id="ssfhttphdrchunkedinit"></a>

### [↑](#functions) [`void SSFHTTPHdrChunkedInit()`](#functions)

```c
void SSFHTTPHdrChunkedInit(SSFHTTPHdrChunked_t *dec);
```

Prepares `dec` to decode one chunked body. Call it again to decode another. The decoder holds no
resources, so there is no DeInit. Its fields are public only so it can live on the stack or in a
struct; they are private to the module.

**Returns:** Nothing. Asserts on a NULL `dec`.

<a id="ssfhttphdrchunkeddecode"></a>

### [↑](#functions) [`SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode()`](#functions)

```c
SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode(SSFHTTPHdrChunked_t *dec, const uint8_t *in,
                                         size_t inLen, size_t *usedOut,
                                         const uint8_t **dataOut, size_t *dataLenOut);
```

Consumes the chunked transfer coding (RFC 9112 7.1) from `in[0..inLen)` and yields the chunk data.

- `*usedOut` bytes of `in` were consumed. When `*dataLenOut` is not 0, `*dataOut` points to chunk
  data inside `in`, and it is always the end of the consumed bytes: a call returns as soon as a
  data span ends, so the span can be handed on before the next call. `*dataOut` is NULL when
  `*dataLenOut` is 0. Nothing is copied.
- Partial tokens are kept in `dec`, so the caller never keeps input between calls, and the result
  is the same however the body is split.
- chunk-size is hex of either case with any leading zeros and at most 16 significant digits (a
  `uint64_t`). Extensions (RFC 9112 7.1.1) are checked against their grammar, then ignored.
  Trailer fields (7.1.2) are checked like head fields, then discarded. Every line ends with CRLF:
  a bare LF or bare CR is an error, and whitespace after the chunk-size is allowed only before
  `;`.

| Result | Meaning |
|--------|---------|
| `SSF_HTTP_HDR_CHUNK_MORE` | Progress made. With `*usedOut < inLen`, call again with `in + *usedOut`; with `*usedOut == inLen`, supply more input. |
| `SSF_HTTP_HDR_CHUNK_DONE` | The last chunk, the trailers and the final CRLF are consumed. Bytes after `*usedOut` are not part of the body. Later calls return `DONE` and consume nothing. |
| `SSF_HTTP_HDR_CHUNK_MALFORMED` | Not a valid chunked body: the stream is unusable. `*usedOut` and `*dataLenOut` are 0, and later calls return `MALFORMED`. |

**Returns:** The result above. Asserts on a NULL or uninitialized `dec`, a NULL `in` with
`inLen` above 0, or a NULL output pointer. `inLen` 0 is allowed and consumes nothing.

<a id="ex-chunked"></a>

**Example:**

<!-- doccheck: body -->
```c
/* The body of a response whose head said "Transfer-Encoding: chunked" */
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
bool SSFHTTPHdrChunkBegin(uint8_t *buf, size_t bufSize, size_t *lenInOut, uint64_t chunkLen);
```

Appends the chunk-size line for `chunkLen` data octets at `buf[*lenInOut]`: hex digits and CRLF
(RFC 9112 7.1). The digits are the big-endian bytes of `chunkLen` without leading zero bytes, in
upper case, so a leading zero digit may remain (`chunkLen` 7 is `07`, 0x1C is `1C`, 0x100 is
`0100`); `1*HEXDIG` allows it. No chunk extension is written. The line is at most
`SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN` (18) bytes, which a caller can reserve ahead of data it fills
in place.

**Returns:** `true` with `*lenInOut` advanced; `false`, with `*lenInOut` and `buf` unchanged, if
the line does not fit. Asserts on a NULL pointer, `*lenInOut > bufSize`, or `chunkLen` 0 (a
chunk of size 0 is the last chunk, written by `SSFHTTPHdrChunkLast()` only).

<a id="ssfhttphdrchunkend"></a>

### [↑](#functions) [`bool SSFHTTPHdrChunkEnd()`](#functions)

```c
bool SSFHTTPHdrChunkEnd(uint8_t *buf, size_t bufSize, size_t *lenInOut);
```

Appends the CRLF that follows a chunk's data.

**Returns:** `true` with `*lenInOut` advanced; `false`, with `*lenInOut` and `buf` unchanged, if
2 bytes do not fit. Asserts on a NULL pointer or `*lenInOut > bufSize`.

<a id="ssfhttphdrchunklast"></a>

### [↑](#functions) [`bool SSFHTTPHdrChunkLast()`](#functions)

```c
bool SSFHTTPHdrChunkLast(uint8_t *buf, size_t bufSize, size_t *lenInOut);
```

Appends `0` CRLF CRLF: the last chunk, an empty trailer section and the final CRLF. No trailer
field is written.

**Returns:** `true` with `*lenInOut` advanced; `false`, with `*lenInOut` and `buf` unchanged, if
5 bytes do not fit. Asserts on a NULL pointer or `*lenInOut > bufSize`.

<a id="ex-chunk-encode"></a>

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

- **obs-fold is rejected, not unfolded.** RFC 9112 5.2 asks a user agent to replace an obs-fold
  in a response with spaces. Unfolding cannot be zero-copy, and servers have not sent folded
  lines in practice for years, so a folded response is `MALFORMED`.
- **No bare-LF tolerance.** RFC 9112 2.2 allows a recipient to accept a bare LF as a line end.
  This parser does not, because inconsistent line-end handling between parties is a smuggling
  vector.
- **Responses only.** There is no request parser and no request-line builder for a server.
- **Re-parsing is quadratic in the worst case.** The parser is stateless, so a caller re-parses
  the whole buffer each time bytes arrive. A server that sends one byte per segment costs
  O(n²) byte steps: about 0.5 M for ssfnetws' 1 KB handshake buffer, but about 2 G for a 64 KB
  head on a slow CPU. A caller with large head buffers should re-parse only when it has a new
  complete line, or cap the head size well below the maximum.
  [`ssfhttpc`](ssfhttpc.md#design-receiving) re-parses only when the new bytes contain a line
  feed, so at most `SSF_HTTP_CONFIG_MAX_FIELDS` + 2 times per head.
- **1xx responses come back `COMPLETE`.** A client must skip interim responses (RFC 9110 15.2)
  and parse the next head. ssfnetws needs exactly a 101, so this does not affect it; ssfhttpc
  drops interim heads (up to `SSF_HTTPC_CONFIG_MAX_INTERIM`) and parses the next.
- **The target's form is not matched to the method.** `GET *` or `GET host:443` builds; the
  caller picks the form. ssfhttpc sends only origin-form targets (starting with `/`).
- **Repeated Content-Length values are collapsed, empty ones refused.** Identical repeats are
  accepted and compared by value (`42, 042` is 42), the "replace" choice RFC 9110 8.6 allows. An
  empty element (`42, ,42`, a trailing comma, an empty field) makes the field invalid, although
  generic list parsing (RFC 9110 5.6.1, and `SSFHTTPHdrFieldHasToken()`) skips empty elements:
  `Content-Length` is `1*DIGIT`, not a list, and refusing odd forms leaves no room for a framing
  disagreement with another parser. Values above `UINT64_MAX` are invalid.
- **Strict chunked framing.** RFC 9112 2.2 lets a recipient accept a bare LF; the decoder does
  not, anywhere, as the head parser does not. Whitespace after a chunk-size is accepted only
  before an extension's `;`, and an extension must match its grammar even though it is then
  ignored: lenient handling of these is what published chunked smuggling relies on.
- **Chunk sizes keep a leading zero digit.** The encoder writes whole bytes of hex (`07`,
  `0A`); RFC 9112 allows leading zeros, and the decoder (like every conforming recipient)
  accepts them. It never writes extensions or trailer fields.
- **Trailers and extensions are not returned.** Trailer fields are validated and discarded, as
  RFC 9112 7.1.2 allows; extensions are validated and ignored (7.1.1).
- **Strict Transfer-Encoding.** `chunked` with any parameter and a `Transfer-Encoding` field
  naming no coding are INVALID; codings the module does not know are OTHER, never INVALID.
- **The reason phrase is returned raw,** including a leading tab or trailing whitespace.
  Clients should ignore it anyway (RFC 9112 4).
