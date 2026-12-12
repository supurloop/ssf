# HTTP server interop set

Regression tests for the HTTP/1.1 server (`_net/ssfhttpd`) with real clients over loopback
sockets (ssfnetsock): curl, Python `http.client`, the SSF HTTP client (`ssfhttpc`), raw sockets
sending request-smuggling probes and slow clients, and headless Firefox running a test page.
Each row states its expected outcome and is checked automatically.

These are not part of the unit tests (`unittest/ssf`): they need real clients. The deterministic
tests of every rule, failure and timeout are in `unittest/_net/ssfhttpd_ut.c`, and the fuzz
target is `unittest/tools/fuzz/fuzz_httpd.c`.

## Requirements

Linux, `gcc`, `ninja`, `python3` and `curl`; `firefox` for the browser row, which is SKIPPED
(exit status 2) without it.

## Running

```
unittest/tools/httpd-interop/run.sh               # every row (49), about 45 s
unittest/tools/httpd-interop/run.sh --asan        # drivers built against the ASan / UBSan objects
unittest/tools/httpd-interop/run.sh --only TEXT   # rows whose name contains TEXT
unittest/tools/httpd-interop/run.sh --verbose     # also show what every passing row saw
```

`run.sh` builds the unit-test objects (`ninja`), turns `www/` into a static table with
[`tools/statictable`](../../../tools/statictable/statictable.py) (`--both`), and compiles
`httpd_interop.c` against them. It also builds the client set's `httpc_interop` for the
ssfhttpc rows, then runs `interop.py`.

`httpd_interop` serves fixed routes and the `www/` files on two listeners, the second a
different origin for CORS. It runs until SIGTERM. It prints one line per request a handler got
(with the client's port, so rows can count connections), one per finished request (its
`SSFHTTPDDone_t`), the browser's report, and a summary with the peak number of connections.
Its routes and options are listed at the top of `httpd_interop.c`.

Each row starts its own server. A row fails if:

- a check fails;
- the server exits non-zero or prints a sanitizer report or an assertion;
- a handled request ends other than SENT or CLIENT_CLOSED, unless the row expects it.

## Rows

| Set | Rows | What |
|-----|------|------|
| curl | 16 | **Connections:** keep-alive (two requests, one connection), and `maxRequestsPerConn` 2.<br>**Bodies:** HEAD; 10 MB with Content-Length and chunked; HTTP/1.0 (close-delimited, then closed; with `Connection: keep-alive`, a known length is kept).<br>**Uploads:** 1 MB chunked, and 1 MB with Content-Length at 100 bytes per `bodyInFn` call.<br>**Expect:** `100-continue` followed by the body; refused with 413 before any body byte.<br>**Static files:** gzip with `Vary`; gzip when there is no `Accept-Encoding`, plain for `identity`; ETag and 304.<br>**Checks:** Basic auth (401 with challenge, then 200); CORS preflight for an allowed origin and another one; allowed Host 200, other 421. |
| python | 1 | `http.client` on one connection: GET, POST, a chunked PUT from a generator, HEAD, GET. |
| ssfhttpc | 5 | Three GETs on one kept connection; chunked GET; streamed PUT, chunked and Content-Length (the server hashes the body); HEAD; four connections at once. |
| raw | 22 | Three pipelined requests, answered in order.<br>Smuggling probes, each followed by a GET for `/smuggled` that must never run (RFC 9112 6.1, 6.3, 11.2): CL.TE and TE.CL (400, then close); a final coding other than chunked (400); chunked twice (400); an unknown coding before chunked, in one field or two (501); space before the colon; obs-fold; TE in HTTP/1.0; two different Content-Lengths; Content-Length `+1`, `0x1` and 2^64; a chunk size overflow; a bare-LF chunk line; a chunk without its CRLF; NUL and bare CR in a value; two Host fields; no Host. All are 400 unless noted, and each ends with a close.<br>A `Content-Length: 0` GET followed by another request: both answered. |
| slow | 4 | **Slowloris:** 8 clients drip a head with `headTimeout` 1.5 s. The first six get 408 at 1.5 s. The two waiting in the backlog are cut by 5.5 s, because a cut connection lingers 2 s (`SSF_HTTPD_CONFIG_LINGER_TICKS`) while its client keeps sending. A real client is served meanwhile.<br>**Slow body:** a byte every 0.5 s within `bodyIdleTimeout` 1 s is taken; a 1.5 s gap gets 408.<br>**Slow reader:** a client that stops reading a 10 MB body is closed after `sendIdleTimeout` (TIMEOUT). |
| browser | 1 | Headless Firefox loads `www/` (`index.html`, `style.css` applied, `app.js` sent gzip). It makes 12 fetches of a 400 ms route at once: 6 connections (the peak is checked), done in under 2 s. It revalidates with `If-None-Match`. It makes a cross-origin PUT with a preflight (allowed), one with a field the server does not allow (blocked by the browser), and a simple cross-origin GET. An `EventSource` gets three events; the server ends the stream; the browser reconnects with `Last-Event-ID` and gets the next three. The page POSTs its results to `/result`. |

## Results

2026-12-12, Fedora, curl 8.21, Python 3, Firefox (headless): 49 of 49 pass, also with `--asan`.

The first run found a bug in `ssfnetsock`: its TCP `shutdown()` returned SUCCESS without ending
the sending side. A client got the server's FIN only when the connection closed after lingering,
2 s later. That held back every close-delimited (HTTP/1.0) body and every response that ends
with `Connection: close`. `shutdown()` now calls the socket `shutdown()` for the write side, and
the netsock unit tests check that the peer reads end of stream while data still flows the other
way.
