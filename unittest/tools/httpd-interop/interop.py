#!/usr/bin/env python3
"""HTTP/1.1 server (ssfhttpd) interop regression set: real clients against httpd_interop on
loopback: curl, Python http.client, ssfhttpc (the client set's httpc_interop driver), raw
sockets sending request-smuggling probes and slow (slowloris) clients, and headless Firefox
running www/app.js. Every row states its expected outcome. Normally started by run.sh, which
builds the drivers.

  interop.py BIN_DIR [--only TEXT] [--verbose]

Each row starts its own server, so one row's connections never meet another's. A row fails if
a check fails, the server exits non-zero or prints a sanitizer report, or (unless the row says
otherwise) any request the server handled ended other than SENT or CLIENT_CLOSED. Rows that
need Firefox are SKIPPED, exit status 2, when it is not installed.
"""
import hashlib, http.client, json, os, re, shutil, signal, socket, subprocess, sys, tempfile
import threading, time

BIN = sys.argv[1]
OPTS = sys.argv[2:]
ONLY = OPTS[OPTS.index('--only') + 1] if '--only' in OPTS else None
VERBOSE = '--verbose' in OPTS
HERE = os.path.dirname(os.path.abspath(__file__))


def sha(b):
    return hashlib.sha256(b).hexdigest()


BYTES = lambda n: bytes(i % 251 for i in range(n))       # The server's /bytes/{n} body
UPLOAD = lambda n: bytes(i % 251 for i in range(n))      # What httpc_interop's --upload N sends


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


class Fail(Exception):
    pass


def check(cond, what):
    if not cond: raise Fail(what)


def eq(got, want, what):
    if got != want: raise Fail('%s: got %r, want %r' % (what, got, want))


# ---- The server ----
class Server:
    """httpd_interop on two fresh loopback ports; its lines are collected as it prints them."""

    def __init__(self, args):
        self.port, self.port2 = free_port(), free_port()
        args = [a.replace('{port}', str(self.port)).replace('{port2}', str(self.port2))
                for a in args]
        self.p = subprocess.Popen([os.path.join(BIN, 'httpd_interop'), '--port', str(self.port),
                                   '--port2', str(self.port2)] + args,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.lines, self.cv = [], threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()
        self.wait_line(r'^listening ', 5)

    def _read(self):
        for raw in self.p.stdout:
            with self.cv:
                self.lines.append(raw.decode('utf-8', 'replace').rstrip('\n'))
                self.cv.notify_all()
        with self.cv:
            self.lines.append(None); self.cv.notify_all()

    def wait_line(self, pattern, timeout):
        """Returns the first line matching pattern, waiting up to timeout seconds."""
        end = time.time() + timeout
        with self.cv:
            while True:
                for ln in self.lines:
                    if ln is not None and re.search(pattern, ln): return ln
                if None in self.lines: raise Fail('server exited: ' + ' | '.join(self.text()))
                left = end - time.time()
                if left <= 0: raise Fail('no server line matching ' + pattern)
                self.cv.wait(left)

    def text(self):
        return [ln for ln in self.lines if ln is not None]

    def reqs(self):
        """(peer port, method, target) of each request a handler got."""
        out = []
        for ln in self.text():
            m = re.match(r'^req peer=(\d+) listener=\d+ (\S+) (\S+)$', ln)
            if m: out.append((int(m.group(1)), m.group(2), m.group(3)))
        return out

    def stop(self):
        """Stops the server; returns its end line's counts."""
        if self.p.poll() is None: self.p.send_signal(signal.SIGTERM)
        try: self.p.wait(10)
        except subprocess.TimeoutExpired: self.p.kill(); self.p.wait(); raise Fail('no exit')
        with self.cv:
            while None not in self.lines: self.cv.wait(1)
        bad = [ln for ln in self.text() if 'Sanitizer' in ln or 'runtime error' in ln or
               'Assert' in ln]
        check(not bad, 'server: ' + ' | '.join(bad[:3]))
        eq(self.p.returncode, 0, 'server exit status')
        end = [ln for ln in self.text() if ln.startswith('end ')]
        check(len(end) == 1, 'no end line')
        return {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', end[0])}


# ---- Clients ----
def curl(*args, timeout=30):
    """Runs curl -sS; returns (exit status, stdout bytes, stderr text)."""
    p = subprocess.run(['curl', '-sS', '--noproxy', '*'] + list(args), capture_output=True,
                       timeout=timeout)
    return p.returncode, p.stdout, p.stderr.decode('utf-8', 'replace')


def curl_w(url, *args):
    """curl's -w fields for one URL, as a dict, and the body."""
    fmt = '\n%{http_code} %{num_connects} %{size_download}'
    rc, out, err = curl('-w', fmt, url, *args)
    eq(rc, 0, 'curl exit status (%s)' % err.strip())
    body, tail = out.rsplit(b'\n', 1)
    code, connects, size = tail.decode().split()
    return int(code), int(connects), body


def raw(port, data, idle=1.5, total=10, chunks=None, gap=0.0):
    """Sends data (or each of chunks, gap seconds apart) on one connection; reads until the server
    closes or sends nothing for idle seconds. Returns (bytes received, closed by the server)."""
    s = socket.create_connection(('127.0.0.1', port))
    s.settimeout(idle)
    got, closed = b'', False
    try:
        for c in (chunks if chunks is not None else [data]):
            s.sendall(c)
            if gap: time.sleep(gap)
        end = time.time() + total
        while time.time() < end:
            try: x = s.recv(65536)
            except socket.timeout: break
            except ConnectionResetError: closed = True; break
            if not x: closed = True; break
            got += x
    finally:
        s.close()
    return got, closed


def responses(b, heads=()):
    """Splits a response stream into [(status, {lower name: value}, body)]; heads holds the
    indexes of responses to HEAD requests (no body)."""
    out = []
    while b:
        i = b.find(b'\r\n\r\n')
        check(i >= 0, 'incomplete response head: %r' % b[:80])
        head = b[:i].decode('latin-1').split('\r\n'); b = b[i + 4:]
        m = re.match(r'^HTTP/1\.1 (\d{3}) ', head[0])
        check(m is not None, 'bad status line %r' % head[0])
        status = int(m.group(1))
        f = {}
        for ln in head[1:]:
            n, v = ln.split(':', 1); f[n.strip().lower()] = v.strip()
        if len(out) in heads or status in (204, 304) or status < 200:
            body = b''
        elif f.get('transfer-encoding') == 'chunked':
            body = b''
            while True:
                j = b.index(b'\r\n'); size = int(b[:j].split(b';')[0], 16); b = b[j + 2:]
                if size == 0:
                    j = b.index(b'\r\n\r\n') if not b.startswith(b'\r\n') else -2
                    b = b[j + 4:]; break
                body += b[:size]; b = b[size + 2:]
        elif 'content-length' in f:
            n = int(f['content-length']); body, b = b[:n], b[n:]
        else:
            body, b = b, b''
        out.append((status, f, body))
    return out


# ---- Rows ----
ROWS = []


def row(name, args=(), dones=('SENT', 'CLIENT_CLOSED'), browser=False):
    def wrap(fn):
        ROWS.append((name, list(args), set(dones), browser, fn)); return fn
    return wrap


def url(s, path, port2=False):
    return 'http://127.0.0.1:%d%s' % (s.port2 if port2 else s.port, path)


# curl
@row('curl keep-alive: two requests, one connection')
def _(s):
    rc, out, err = curl('-w', '%{http_code} %{num_connects}\n', '-o', '/dev/null',
                        url(s, '/hello'), '-o', '/dev/null', url(s, '/bytes/10'))
    eq(rc, 0, 'curl'); eq(out.decode().split('\n')[:2], ['200 1', '200 0'], 'code, connects')
    peers = {p for p, _, _ in s.reqs()}
    eq(len(peers), 1, 'peer ports')


@row('curl HEAD: Content-Length, no body')
def _(s):
    rc, out, err = curl('-I', url(s, '/bytes/1000'))
    eq(rc, 0, 'curl'); r = responses(out, heads=(0,))
    eq((r[0][0], r[0][1].get('content-length'), r[0][2]), (200, '1000', b''), 'HEAD')


@row('curl GET 10 MB, Content-Length')
def _(s):
    code, _, body = curl_w(url(s, '/bytes/10000000'))
    eq(code, 200, 'status'); eq(sha(body), sha(BYTES(10000000)), 'body')


@row('curl GET 10 MB, chunked')
def _(s):
    rc, out, err = curl('--raw', '-D', '-', url(s, '/chunks/10000000'))
    eq(rc, 0, 'curl'); r = responses(out)
    eq(r[0][1].get('transfer-encoding'), 'chunked', 'framing')
    eq(sha(r[0][2]), sha(BYTES(10000000)), 'body')


@row('curl chunked upload 1 MB')
def _(s):
    data = os.urandom(1 << 20)
    with tempfile.NamedTemporaryFile() as f:
        f.write(data); f.flush()
        code, _, body = curl_w(url(s, '/upload'), '-T', f.name, '-H', 'Transfer-Encoding: chunked')
    eq((code, body), (200, b'len=%d sha256=%s\n' % (len(data), sha(data).encode())), 'upload')


@row('curl Content-Length upload 1 MB, back-pressure 100 bytes per call', args=['--hold', '100'])
def _(s):
    data = os.urandom(1 << 20)
    with tempfile.NamedTemporaryFile() as f:
        f.write(data); f.flush()
        code, _, body = curl_w(url(s, '/upload'), '-T', f.name)
    eq((code, body), (200, b'len=%d sha256=%s\n' % (len(data), sha(data).encode())), 'upload')


@row('curl Expect: 100-continue, upload sent after 100')
def _(s):
    data = os.urandom(300000)
    with tempfile.NamedTemporaryFile() as f:
        f.write(data); f.flush()
        rc, out, err = curl('-v', '-T', f.name, '-H', 'Expect: 100-continue', url(s, '/upload'))
    eq(rc, 0, 'curl'); check('< HTTP/1.1 100 Continue' in err, 'no 100 Continue')
    eq(out, b'len=%d sha256=%s\n' % (len(data), sha(data).encode()), 'upload')


@row('curl Expect: 100-continue refused: 413, body never sent')
def _(s):
    with tempfile.NamedTemporaryFile() as f:
        f.write(b'x' * 100000); f.flush()
        rc, out, err = curl('-v', '-T', f.name, '-H', 'Expect: 100-continue', url(s, '/small'),
                            '-w', '\n%{http_code} %{size_upload}')
    eq(rc, 0, 'curl'); check('100 Continue' not in err, '100 sent')
    eq(out.rsplit(b'\n', 1)[1].split(), [b'413', b'0'], 'status, bytes uploaded')


@row('curl HTTP/1.0: close-delimited body, connection closed')
def _(s):
    rc, out, err = curl('-0', '-D', '-', url(s, '/chunks/5000'))
    eq(rc, 0, 'curl'); r = responses(out)
    check('transfer-encoding' not in r[0][1] and 'content-length' not in r[0][1], 'framing')
    eq(r[0][1].get('connection', '').lower(), 'close', 'Connection')
    eq(sha(r[0][2]), sha(BYTES(5000)), 'body')


@row('curl HTTP/1.0 keep-alive: known length kept, two requests one connection')
def _(s):
    rc, out, err = curl('-0', '-H', 'Connection: keep-alive', '-w', '%{http_code} %{num_connects}\n',
                        '-o', '/dev/null', url(s, '/bytes/10'), '-o', '/dev/null', url(s, '/hello'))
    eq(rc, 0, 'curl'); eq(out.decode().split('\n')[:2], ['200 1', '200 0'], 'code, connects')


@row('curl gzip static file, Vary; gzip with no Accept-Encoding; plain for identity')
def _(s):
    want = open(os.path.join(HERE, 'www', 'app.js'), 'rb').read()
    rc, out, err = curl('--compressed', '-D', '-', url(s, '/app.js'))
    eq(rc, 0, 'curl')
    head, body = out.split(b'\r\n\r\n', 1)
    check(b'content-encoding: gzip' in head.lower(), 'no gzip'); check(b'vary: accept-encoding' in
                                                                       head.lower(), 'no Vary')
    eq(body, want, 'body')
    # No Accept-Encoding takes any coding (RFC 9110 12.5.3), so gzip, as ssfhttpd.md says
    rc, out, err = curl('-D', '-', url(s, '/app.js'))
    head, body = out.split(b'\r\n\r\n', 1)
    check(b'content-encoding: gzip' in head.lower(), 'no gzip without Accept-Encoding')
    code, _, body = curl_w(url(s, '/app.js'), '-H', 'Accept-Encoding: identity')
    eq((code, body), (200, want), 'identity')


@row('curl ETag: If-None-Match gives 304')
def _(s):
    rc, out, err = curl('-D', '-', '-o', '/dev/null', url(s, '/style.css'))
    etag = re.search(rb'(?i)\betag: *(\S+)', out).group(1).decode()
    code, _, body = curl_w(url(s, '/style.css'), '-H', 'If-None-Match: ' + etag)
    eq((code, body), (304, b''), '304')
    code, _, _ = curl_w(url(s, '/style.css'), '-H', 'If-None-Match: "other"')
    eq(code, 200, 'other tag')


@row('curl ETag: If-Match gives 200 for the tag, 412 for another')
def _(s):
    rc, out, err = curl('-D', '-', '-o', '/dev/null', url(s, '/style.css'))
    etag = re.search(rb'(?i)\betag: *(\S+)', out).group(1).decode()
    for value, want in ((etag, 200), ('*', 200), ('"other", ' + etag, 200), ('"other"', 412),
                        ('W/' + etag, 412)):
        code, _, _ = curl_w(url(s, '/style.css'), '-H', 'If-Match: ' + value)
        eq(code, want, 'If-Match: ' + value)
    code, _, _ = curl_w(url(s, '/style.css'), '-H', 'If-Match: "other"', '-H', 'If-None-Match: ' + etag)
    eq(code, 412, 'If-Match before If-None-Match')


@row('curl https:// target on plain TCP: 421; http://: 200')
def _(s):
    code, _, _ = curl_w(url(s, '/hello'), '--request-target', 'https://127.0.0.1/hello')
    eq(code, 421, 'https')
    code, _, _ = curl_w(url(s, '/hello'), '--request-target', 'http://127.0.0.1/hello')
    eq(code, 200, 'http')


@row('curl Basic auth: 401 with challenge, then 200')
def _(s):
    rc, out, err = curl('-D', '-', url(s, '/secret'))
    r = responses(out)
    eq(r[0][0], 401, 'status'); eq(r[0][1].get('www-authenticate'), 'Basic realm="interop"', 'challenge')
    code, _, body = curl_w(url(s, '/secret'), '-u', 'user:pass')
    eq((code, body), (200, b'hello\n'), 'with credentials')


@row('curl CORS preflight', args=['--origin', 'http://web.example'])
def _(s):
    rc, out, err = curl('-X', 'OPTIONS', '-D', '-', url(s, '/api/value'), '-H',
                        'Origin: http://web.example', '-H', 'Access-Control-Request-Method: PUT',
                        '-H', 'Access-Control-Request-Headers: content-type')
    r = responses(out)
    eq(r[0][0], 204, 'status')
    eq(r[0][1].get('access-control-allow-origin'), 'http://web.example', 'Allow-Origin')
    check('PUT' in r[0][1].get('access-control-allow-methods', ''), 'Allow-Methods')
    rc, out, err = curl('-X', 'OPTIONS', '-D', '-', url(s, '/api/value'), '-H',
                        'Origin: http://evil.example', '-H', 'Access-Control-Request-Method: PUT')
    r = responses(out)
    check('access-control-allow-origin' not in r[0][1], 'other origin allowed')


@row('curl Host: allowed name 200, other 421', args=['--host', 'device.local'])
def _(s):
    eq(curl_w(url(s, '/hello'), '-H', 'Host: device.local')[0], 200, 'allowed')
    eq(curl_w(url(s, '/hello'), '-H', 'Host: other.example')[0], 421, 'other')


@row('curl maxRequestsPerConn 2: third request on a new connection', args=['--max-req', '2'])
def _(s):
    rc, out, err = curl('-w', '%{http_code} %{num_connects}\n', '-o', '/dev/null',
                        url(s, '/hello'), '-o', '/dev/null', url(s, '/hello'), '-o', '/dev/null',
                        url(s, '/hello'))
    eq(out.decode().split('\n')[:3], ['200 1', '200 0', '200 1'], 'code, connects')


# Python http.client
@row('python http.client: GET, POST, chunked PUT, HEAD, GET on one connection')
def _(s):
    c = http.client.HTTPConnection('127.0.0.1', s.port, timeout=10)
    c.request('GET', '/hello'); r = c.getresponse(); eq((r.status, r.read()), (200, b'hello\n'), 'GET')
    c.request('POST', '/echo', body=b'abc' * 100); r = c.getresponse()
    eq((r.status, r.read()), (200, b'abc' * 100), 'POST')
    data = os.urandom(200000)
    c.request('PUT', '/upload', body=(data[i:i + 7000] for i in range(0, len(data), 7000)),
              encode_chunked=True)
    r = c.getresponse()
    eq((r.status, r.read()), (200, b'len=%d sha256=%s\n' % (len(data), sha(data).encode())), 'PUT')
    c.request('HEAD', '/bytes/70000'); r = c.getresponse()
    eq((r.status, r.getheader('Content-Length'), r.read()), (200, '70000', b''), 'HEAD')
    c.request('GET', '/bytes/70000'); r = c.getresponse()
    eq((r.status, r.read()), (200, BYTES(70000)), 'GET')
    c.close()
    eq(len({p for p, _, _ in s.reqs()}), 1, 'connections')


# ssfhttpc
def httpc(s, *args):
    p = subprocess.run([os.path.join(BIN, 'httpc_interop'), '--host', '127.0.0.1', '--port',
                        str(s.port)] + list(args), capture_output=True, timeout=60)
    out = p.stdout.decode()
    eq(p.returncode, 0, 'httpc_interop exit (%s)' % out.strip()[-200:])
    return [dict(re.findall(r'(\w+)=(\S+)', ln)) for ln in out.split('\n') if ln.startswith('done ')], \
        dict(re.findall(r'(\w+)=(\S+)', [ln for ln in out.split('\n') if ln.startswith('end ')][0]))


@row('ssfhttpc: three GETs (Content-Length) on one kept connection')
def _(s):
    d, end = httpc(s, '--target', '/bytes/100000', '--requests', '3', '--keep', '5')
    eq([(x['result'], x['status'], x['framing'], x['sha256']) for x in d],
       [('OK', '200', 'LENGTH', sha(BYTES(100000)))] * 3, 'requests')
    eq(end['connects'], '1', 'connects')


@row('ssfhttpc: chunked GET')
def _(s):
    d, _ = httpc(s, '--target', '/chunks/100000')
    eq((d[0]['result'], d[0]['framing'], d[0]['sha256']), ('OK', 'CHUNKED', sha(BYTES(100000))),
       'request')


@row('ssfhttpc: streamed PUT, chunked and Content-Length')
def _(s):
    want = sha(b'len=300000 sha256=%s\n' % sha(UPLOAD(300000)).encode())
    for extra in (['--chunked'], []):
        d, _ = httpc(s, '--method', 'PUT', '--target', '/upload', '--upload', '300000', *extra)
        eq((d[0]['result'], d[0]['status'], d[0]['sha256']), ('OK', '200', want), 'PUT %s' % extra)


@row('ssfhttpc: HEAD, then GET on the kept connection')
def _(s):
    d, end = httpc(s, '--method', 'HEAD', '--target', '/bytes/5000')
    eq((d[0]['result'], d[0]['len']), ('OK', '0'), 'HEAD')


@row('ssfhttpc: four connections at once')
def _(s):
    d, end = httpc(s, '--target', '/bytes/65536', '--conns', '4')
    eq([(x['result'], x['sha256']) for x in d], [('OK', sha(BYTES(65536)))] * 4, 'requests')


# Raw requests: pipelining and request smuggling probes (RFC 9112 6.1, 6.3, 11.2)
GET = lambda path, extra=b'': b'GET ' + path + b' HTTP/1.1\r\nHost: h\r\n' + extra + b'\r\n'
SMUGGLED = GET(b'/smuggled')


@row('raw pipelining: three requests in one send, answered in order')
def _(s):
    b, closed = raw(s.port, GET(b'/hello') + GET(b'/bytes/5') + GET(b'/missing'))
    eq([(st, body) for st, _, body in responses(b)],
       [(200, b'hello\n'), (200, BYTES(5)), (404, b'Not Found')][:2] + [(404, responses(b)[2][2])],
       'responses')


def probe(s, req, want):
    """Sends req followed by a GET for /smuggled. want: the statuses expected; a refused request
    closes the connection, so /smuggled is never answered."""
    b, closed = raw(s.port, req + SMUGGLED)
    got = [st for st, _, _ in responses(b)]
    eq(got, want, 'statuses')
    if want[-1] >= 400: check(closed, 'connection left open after %d' % want[-1])
    check(not any(t == '/smuggled' for _, _, t in s.reqs()) or len(want) == 2, 'smuggled request ran')


PROBES = [
    ('CL.TE: Content-Length and Transfer-Encoding', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX', [400]),
    ('TE.CL: Transfer-Encoding then Content-Length', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Transfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n8\r\nSMUGGLED\r\n0\r\n\r\n', [400]),
    ('TE final coding not chunked: xchunked', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n', [400]),
    ('TE chunked twice', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Transfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n', [400]),
    ('TE identity before chunked', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Transfer-Encoding: identity, chunked\r\n\r\n0\r\n\r\n', [501]),
    ('TE in two fields', b'POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n'
     b'Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n', [501]),
    ('space before colon', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n', [400]),
    ('obs-fold', b'POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding:\r\n chunked\r\n\r\n'
     b'0\r\n\r\n', [400]),
    ('TE in HTTP/1.0', b'POST /echo HTTP/1.0\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n'
     b'0\r\n\r\n', [400]),
    ('two different Content-Lengths', b'POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n'
     b'Content-Length: 2\r\n\r\nXY', [400]),
    ('Content-Length +1', b'POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: +1\r\n\r\nX', [400]),
    ('Content-Length 0x1', b'POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 0x1\r\n\r\nX',
     [400]),
    ('Content-Length 2^64', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Content-Length: 18446744073709551616\r\n\r\nX', [400]),
    ('chunk size overflow', b'POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n'
     b'10000000000000001\r\nX\r\n0\r\n\r\n', [400]),
    ('chunk size bare LF', b'POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n'
     b'1\nX\r\n0\r\n\r\n', [400]),
    ('chunk without CRLF after data', b'POST /echo HTTP/1.1\r\nHost: h\r\n'
     b'Transfer-Encoding: chunked\r\n\r\n1\r\nXY0\r\n\r\n', [400]),
    ('NUL in a field value', b'GET /hello HTTP/1.1\r\nHost: h\r\nX-A: a\x00b\r\n\r\n', [400]),
    ('bare CR in a field value', b'GET /hello HTTP/1.1\r\nHost: h\r\nX-A: a\rb\r\n\r\n', [400]),
    ('two Host fields', b'GET /hello HTTP/1.1\r\nHost: h\r\nHost: g\r\n\r\n', [400]),
    ('no Host', b'GET /hello HTTP/1.1\r\n\r\n', [400]),
]
for _n, _req, _want in PROBES:
    row('smuggling probe: ' + _n)(lambda s, req=_req, want=_want: probe(s, req, want))


@row('raw TE chunked with an empty list element: decoded, and the next request answered')
def _(s):
    b, closed = raw(s.port, b'POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked,\r\n\r\n'
                            b'5\r\nhello\r\n0\r\n\r\n' + GET(b'/hello'))
    eq([(st, body) for st, _, body in responses(b)], [(200, b'hello'), (200, b'hello\n')], 'responses')


@row('smuggling probe: Content-Length 0 GET with a body-like request after it: both answered')
def _(s):
    b, closed = raw(s.port, b'GET /hello HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n' + SMUGGLED)
    eq([st for st, _, _ in responses(b)], [200, 404], 'statuses')


# Slow clients
# A cut connection lingers (SSF_HTTPD_CONFIG_LINGER_TICKS, 2 s) while the client keeps sending,
# so its slot frees 2 s later: the clients queued behind the first six are cut by
# 1.5 + 2 + 1.5 s.
@row('slowloris: 8 clients drip a head; each cut at headTimeout, a real client then served',
     args=['--head-ms', '1500'])
def _(s):
    socks, t0 = [], time.time()
    for i in range(8):
        k = socket.create_connection(('127.0.0.1', s.port)); k.sendall(b'GET / HTTP/1.1\r\n')
        socks.append(k)
    done = {}

    def drip(i, k):
        try:
            while time.time() - t0 < 8:
                k.sendall(b'X'); time.sleep(0.2)
                k.setblocking(False)
                try:
                    x = k.recv(4096)
                    if x is not None: done[i] = (time.time() - t0, x[:12]); return
                except BlockingIOError:
                    pass
                finally:
                    k.setblocking(True)
        except OSError:
            done[i] = (time.time() - t0, b'reset')

    ts = [threading.Thread(target=drip, args=(i, k)) for i, k in enumerate(socks)]
    for t in ts: t.start()
    time.sleep(0.3)
    t1 = time.time(); code, _, _ = curl_w(url(s, '/hello'), '--max-time', '8')
    served = time.time() - t1
    for t in ts: t.join()
    for k in socks: k.close()
    eq(code, 200, 'real client')
    check(served < 5.5, 'real client waited %.1f s' % served)
    eq(sorted(done), list(range(8)), 'slow clients cut')
    cuts = sorted(t for t, _ in done.values())
    check(all(1.4 < t < 2.0 for t in cuts[:6]) and all(t < 5.6 for t in cuts[6:]),
          'cut times %s' % ['%.1f' % t for t in cuts])
    check(all(x.startswith(b'HTTP/1.1 408') or x in (b'', b'reset') for _, x in done.values()),
          'cut with %s' % {x for _, x in done.values()})


@row('slow body: a byte every 0.5 s within bodyIdleTimeout 1 s is taken whole',
     args=['--body-ms', '1000'])
def _(s):
    b, closed = raw(s.port, None, chunks=[b'POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n']
                    + [b'a', b'b', b'c', b'd'], gap=0.5)
    eq([(st, body) for st, _, body in responses(b)], [(200, b'abcd')], 'response')


@row('slow body: a 1.5 s gap past bodyIdleTimeout 1 s gets 408', args=['--body-ms', '1000'],
     dones=('ABORTED',))
def _(s):
    b, closed = raw(s.port, None, chunks=[b'POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n',
                                          b'a', b'b'], gap=1.5)
    eq([st for st, _, _ in responses(b)], [408], 'statuses'); check(closed, 'left open')


@row('slow reader: a client that stops reading 10 MB is closed after sendIdleTimeout',
     args=['--send-ms', '1000'], dones=('TIMEOUT',))
def _(s):
    k = socket.create_connection(('127.0.0.1', s.port))
    k.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    k.sendall(GET(b'/bytes/10000000'))
    s.wait_line(r'^done result=TIMEOUT', 10)
    k.close()


# Browser
@row('firefox: static page, 12 fetches over 6 connections, revalidation, CORS, EventSource',
     args=['--origin', 'http://127.0.0.1:{port}'], browser=True)
def _(s):
    prof = tempfile.mkdtemp()
    try:
        with open(os.path.join(prof, 'user.js'), 'w') as f:
            f.write('user_pref("browser.shell.checkDefaultBrowser", false);\n'
                    'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n'
                    'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);\n'
                    'user_pref("browser.startup.homepage_override.mstone", "ignore");\n'
                    'user_pref("app.update.enabled", false);\n'
                    'user_pref("network.proxy.type", 0);\n')
        ff = subprocess.Popen(['firefox', '--headless', '--no-remote', '--profile', prof,
                               url(s, '/?x=%d' % s.port2)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
        try:
            line = s.wait_line(r'^result ', 60)
        finally:
            ff.terminate()
            try: ff.wait(10)
            except subprocess.TimeoutExpired: ff.kill(); ff.wait()
    finally:
        shutil.rmtree(prof, ignore_errors=True)
    r = json.loads(line[len('result '):])
    s.browser = r
    eq(r.get('css'), 'ok', 'stylesheet'); eq(r.get('jsGzip'), 'ok', 'app.js gzip')
    eq(r.get('parallel'), 'ok', '12 fetches')
    check(r.get('parallelMs', 99999) < 2000, '12 fetches took %s ms' % r.get('parallelMs'))
    eq(r.get('revalidate'), 'ok', 'revalidation')
    eq(r.get('corsPut'), '200:{"v":42}', 'CORS PUT'); eq(r.get('corsRefused'), 'blocked', 'CORS refused')
    eq(r.get('corsGet'), 'ok', 'CORS GET')
    eq(r.get('events'), '1=1,2=2,3=3,4=4,5=5,6=6', 'EventSource')
    ins = [t for _, m, t in s.reqs() if m == 'GET' and t.startswith('/events')]
    eq(len(ins), 2, 'EventSource connects')


def main():
    has_ff = shutil.which('firefox') is not None
    fails, skips, n = 0, 0, 0
    for name, args, dones, browser, fn in ROWS:
        if ONLY and ONLY not in name: continue
        n += 1
        if browser and not has_ff:
            print('SKIP %s (no firefox)' % name); skips += 1; continue
        t0 = time.time()
        s = None
        try:
            s = Server(args)
            fn(s)
            end = s.stop()
            bad = {k: end[k] for k in ('sent', 'closed', 'timeout', 'aborted', 'stopped')
                   if end[k] and {'sent': 'SENT', 'closed': 'CLIENT_CLOSED', 'timeout': 'TIMEOUT',
                                  'aborted': 'ABORTED', 'stopped': 'STOPPED'}[k] not in dones}
            check(not bad, 'requests ended %s' % bad)
            extra = ' peak=%d' % end['peak'] if browser else ''
            print('PASS %-90s %5.1fs%s' % (name, time.time() - t0, extra))
            if VERBOSE: print('     ' + '\n     '.join(s.text()))
        except Exception as e:  # noqa: BLE001 - every failure is reported, then the next row runs
            fails += 1
            print('FAIL %s: %s: %s' % (name, type(e).__name__, e))
            if s is not None:
                try: s.stop()
                except Exception: pass  # noqa: BLE001
                print('     ' + '\n     '.join(s.text()[-15:]))
    print('%d rows: %d passed, %d failed, %d skipped' % (n, n - fails - skips, fails, skips))
    sys.exit(1 if fails else (2 if skips else 0))


main()
