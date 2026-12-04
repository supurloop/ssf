# HTTP client interop set

Regression tests for the HTTP/1.1 client (`_net/ssfhttpc`) over real loopback sockets
(ssfnetsock), plaintext, TLS 1.3 and mutual TLS. Most rows run against a Python server scripted
per row, which can send any bytes, delay or drip them, close with or without close_notify,
require a client certificate, and check what the client sent. Others run against servers we did
not write: Python `http.server`, OpenSSL `s_server -WWW` and GnuTLS `gnutls-serv --http`. Each
row states its expected outcome and is checked automatically. With `--public`, more rows run
against public services on the internet.

These are not part of the unit tests (`unittest/ssf`): they need real servers. The deterministic tests
of every phase, failure and timeout are in `unittest/_net/ssfhttpc_ut.c`, and the fuzz target is
`unittest/tools/fuzz/fuzz_httpc.c`.

## Requirements

Linux, `gcc`, `ninja`, `python3`, `openssl` (1.1.1 or later) and `gnutls-serv` (`gnutls-utils`);
for `--public`, `curl`, the internet and a system CA bundle.

## Running

```
unittest/tools/httpc-interop/run.sh               # every local row (56), about 25 s
unittest/tools/httpc-interop/run.sh --public      # also the public rows (18), about 25 s more
unittest/tools/httpc-interop/run.sh --self-test   # a client refusing chunked trailers must fail exactly the trailer rows
unittest/tools/httpc-interop/run.sh --asan        # drivers built against the ASan / UBSan objects
unittest/tools/httpc-interop/run.sh --only TEXT   # rows whose name contains TEXT
unittest/tools/httpc-interop/run.sh --verbose     # also show what every passing row saw
```

`run.sh` builds the unit-test objects (`ninja`) and compiles `httpc_interop.c` against them. It
generates fresh certificates with `unittest/tools/tlsc-interop/gen-certs.sh` (valid 30 days, in a temporary
directory; the server leaves are issued for `localhost`, so the TLS rows check the host name).
It extracts the TLS examples of `_net/ssfhttpc.md` with `docex.py` and builds them, then runs
`interop.py`.

`httpc_interop` opens one or more connections and makes requests on each one. It prints one line
per connection event, one line per finished request (result, status, body length, and the body's
SHA-256), and a summary line. Its options are listed at the top of `httpc_interop.c`. With
`--gap-ms` it waits between requests without pumping, so the client misses a server's close until
it sends on that connection again, as in RFC 9112 9.3.1.

A row fails if the driver crashes, exits non-zero or reports an error, if a server script raises
an exception, or if any expected field differs.

## Rows

| Set | Rows | What |
|-----|------|------|
| plain | 22 | Body framing: Content-Length, chunked (with extensions and trailers), close-delimited, HEAD, 204 and 304 on a kept connection.<br>48 response fields (the `SSF_HTTP_CONFIG_MAX_FIELDS` default) accepted, 49 refused (MALFORMED).<br>Interim 100 and 103 before 200.<br>POST from memory; PUT streamed with Content-Length and chunked (the server checks the body's hash).<br>An early 413 during a 50 MB upload: the client stops sending.<br>A 1-byte drip (Content-Length, and chunked with a trailer); a head larger than `rxBufSize`.<br>Bad framing: TE with CL, two CLs, gzip, an invalid chunk size.<br>`maxBodyLen`; back-pressure at 7 bytes per `bodyInFn` call over 64 KB. |
| keep | 6 | Three requests over one connection.<br>The server's `Connection: close`, and an HTTP/1.0 response: neither connection is kept.<br>The server closes an idle connection, with and without `isRetryAllowed`.<br>`keepAliveIdle` closes the connection first. |
| tls | 13 | GET, and chunked with a trailer.<br>A close-delimited body with close_notify (OK) and without it (TRUNCATED).<br>Reuse over one handshake; server keys P-384, Ed25519, RSA-2048 and RSA-4096.<br>A wrong host name, and an untrusted CA (TLS_FAILED).<br>close_notify sent on `Close()` and on a `keepAliveIdle` close. |
| mtls | 7 | Client certificates P-256, P-384, Ed25519 and RSA-2048, and a chain with an intermediate.<br>Refused: no certificate, or one from another CA. TLS 1.3 finishes the client's side of the handshake first, so the server's alert ends the request (TRANSPORT_ERROR). |
| indep | 4 | Python `http.server`: GET with keep-alive, and a 404.<br>`s_server -WWW` over TLS: HTTP/1.0, the body delimited by close_notify.<br>`gnutls-serv --http` over TLS. |
| multi | 2 | Four connections at once: 2 http (IPv4 literal) and 2 https, 64 KB each.<br>Four by name with `SSF_NETSOCK_CONFIG_MAX_LOOKUPS` 2: two are refused with CONNECT_FAILED, as `ssfhttpc.md` documents. |
| docs | 2 | The ex-open https part and ex-mtls from `ssfhttpc.md`, run as written except for host, port, trust and an added GET (`docex.py` lists each change and fails if an example no longer matches). |

## Public services (`--public`)

These rows talk to the services below over the internet, trusting the system CA bundle. Each
was checked by hand with `openssl s_client -tls1_3` and `curl` on 2026-12-02. Requests carry
only the User-Agent `ssf-httpc-interop` and test values.

Before each row, `interop.py` opens a TCP connection to the service. If that fails, the row is
SKIPPED with the reason and the run exits 2, so network trouble is never counted as a pass or
mistaken for a client bug. Services change, so a failing public row is first checked by hand
with `curl`.

Every row checks the result and status. Framing is checked exactly where the service defines it;
a page may come with Content-Length or chunked, never close-delimited. Content is checked as
follows:

- **Static pages:** hashed against `curl`'s fetch of the same URL in the same run.
- **httpbingo's seeded bytes:** against a recorded hash; they are identical on every fetch.
- **Echo and JSON services:** by their parsed fields.

| Service | Rows |
|---------|------|
| example.com | GET over http (port 80) and https; the body matches curl's |
| www.rfc-editor.org | RFC 9112 as text, about 110 KB; matches curl's |
| httpbingo.org | 100 KB of seeded bytes, and again at 7 bytes per `bodyInFn` call.<br>A chunked stream of 20 JSON lines; 204; a 302 the client leaves to the app (D08).<br>Basic auth made with `SSFHTTPCBasicAuth()`: 200, and 401 with a wrong password. |
| postman-echo.com | GET with a query, and a JSON POST, each echoed back and checked |
| jsonplaceholder.typicode.com | JSON from Cloudflare, about 26 response fields (more than the old default of 24) |
| speed.cloudflare.com | A 1 MB download |
| api.github.com | Three requests on one kept connection |
| www.google.com | A large chunked page with many fields |
| github.com | A 301 over http, left to the app |
| badssl.com | TLS 1.2 only: refused with TLS_FAILED (ssftlsc is TLS 1.3 only) |

No public server with TLS 1.3 and client certificates was found, so mutual TLS is covered by the
local rows only. badssl.com offers no TLS 1.3, so its tests of expired certificates and wrong
host names would fail for the wrong reason; those cases are local rows here and in
`unittest/tools/tlsc-interop`.
