#!/usr/bin/env python3
"""HTTP/1.1 client (ssfhttpc) interop regression set: runs httpc_interop (and the ssfhttpc.md
examples built by run.sh) against servers on loopback: a Python server scripted per row (exact
bytes, delays, closes with or without close_notify, mutual TLS, and checks of what the client
sent), Python http.server, OpenSSL s_server -WWW and gnutls-serv --http. Every row states its
expected outcome. Normally started by run.sh, which builds the drivers and the certificates.

  interop.py BIN_DIR CERT_DIR [--public] [--only TEXT] [--verbose] [--expect-fail TEXT]

--public adds the rows against public services (HTTPC-V02): they need the internet, trust the
system CA bundle, and are skipped (SKIP, exit status 2) when a TCP connection to the service
cannot be made first, so network trouble is never mistaken for a pass or for a client bug.

--verbose shows what every row saw, not only the failing ones.

--expect-fail is the self-test: rows whose name contains TEXT must fail and all others pass.
"""
import hashlib, json, os, re, shutil, socket, ssl, subprocess, sys, tempfile, threading, time

BIN, CERTS = sys.argv[1], sys.argv[2]
OPTS = sys.argv[3:]
ONLY = OPTS[OPTS.index('--only') + 1] if '--only' in OPTS else None
VERBOSE = '--verbose' in OPTS
PUBLIC = '--public' in OPTS
EXPECT_FAIL = OPTS[OPTS.index('--expect-fail') + 1] if '--expect-fail' in OPTS else None
C = lambda n: os.path.join(CERTS, n)


def body(n, seed=0):
    """The deterministic test body of n bytes."""
    return bytes(((i * 31 + 7 + seed) & 0xff) for i in range(n))


def sha(b):
    return hashlib.sha256(b).hexdigest()


UPLOAD = lambda n: bytes(i % 251 for i in range(n))     # What the driver's --upload N sends
EMPTY = sha(b'')


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def listening(port):
    """True if something listens on 127.0.0.1:port (from /proc/net/tcp, without connecting)."""
    try:
        with open('/proc/net/tcp') as f:
            for line in f.readlines()[1:]:
                x = line.split()
                if x[3] == '0A' and int(x[1].split(':')[1], 16) == port: return True
    except OSError:
        pass
    return False


# ---- The scripted server ----
class Closed(Exception):
    pass


class Conn:
    """One accepted connection, plaintext or TLS, as a row's script sees it."""

    def __init__(self, sock, raw):
        self.s, self.raw, self.buf = sock, raw, b''
        self.tls = raw is not sock

    def _fill(self):
        x = self.s.recv(65536)
        if not x: raise Closed()
        self.buf += x

    def recv_until(self, mark):
        while mark not in self.buf: self._fill()
        i = self.buf.index(mark) + len(mark)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out

    def recv_n(self, n):
        while len(self.buf) < n: self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def request(self):
        """Reads one request; returns (request line, {lower name: [values]}, body) or None at EOF."""
        try: head = self.recv_until(b'\r\n\r\n').decode('latin-1')
        except Closed: return None
        lines = head.split('\r\n')
        fields = {}
        for ln in lines[1:]:
            if ln:
                n, v = ln.split(':', 1); fields.setdefault(n.strip().lower(), []).append(v.strip())
        data = b''
        if 'transfer-encoding' in fields:
            while True:
                size = int(self.recv_until(b'\r\n').split(b';')[0], 16)
                if size == 0:
                    while self.recv_until(b'\r\n') != b'\r\n': pass
                    break
                data += self.recv_n(size); self.recv_n(2)
        elif 'content-length' in fields:
            data = self.recv_n(int(fields['content-length'][0]))
        return lines[0], fields, data

    def send(self, b):
        self.s.sendall(b)

    def drip(self, b, delay=0.002):
        for i in range(len(b)):
            self.s.sendall(b[i:i + 1]); time.sleep(delay)

    def close(self, notify=True):
        """Ends the connection: TLS with close_notify, or (notify=False) a bare TCP close."""
        try:
            if self.tls and notify: self.s.unwrap()
        except (OSError, ssl.SSLError):
            pass
        try: self.raw.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        self.raw.close()

    def wait_end(self, timeout=5.0):
        """How the client ended the connection: notify (TLS close_notify), eof (TCP FIN), data
        (more bytes came), or timeout."""
        self.s.settimeout(timeout)
        try:
            x = self.s.recv(1)
            if x: return 'data'
            return 'notify' if self.tls else 'eof'
        except ssl.SSLEOFError:
            return 'eof'
        except (socket.timeout, TimeoutError):
            return 'timeout'
        except (OSError, ssl.SSLError):
            return 'error'


class Server:
    """Accepts connections on a free port and runs script(conn, index, obs) on each in a thread.
    tls: the leaf's name (leaf -> leaf.pem / leaf.key); client_ca: require a client certificate
    from that CA. obs collects what the scripts saw: conns, handshakes, hs_error, and their own."""

    def __init__(self, script, tls=None, client_ca=None):
        self.port, self.script, self.obs = free_port(), script, {'conns': 0, 'handshakes': 0}
        self.ctx = None
        if tls:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            self.ctx.load_cert_chain(C(tls + '.pem'), C(tls + '.key'))
            if client_ca:
                self.ctx.verify_mode = ssl.CERT_REQUIRED
                self.ctx.load_verify_locations(C(client_ca + '.pem'))
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(('127.0.0.1', self.port)); self.ls.listen(8)
        self.threads = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try: raw, _ = self.ls.accept()
            except OSError: return
            idx = self.obs['conns']; self.obs['conns'] += 1
            t = threading.Thread(target=self._serve, args=(raw, idx), daemon=True)
            self.threads.append(t); t.start()

    def _serve(self, raw, idx):
        raw.settimeout(20)
        s = raw
        try:
            if self.ctx:
                try:
                    s = self.ctx.wrap_socket(raw, server_side=True, suppress_ragged_eofs=False)
                    self.obs['handshakes'] += 1
                except (OSError, ssl.SSLError) as e:
                    self.obs['hs_error'] = type(e).__name__; raw.close(); return
            self.script(Conn(s, raw), idx, self.obs)
        except Closed:
            self.obs.setdefault('closed_early', idx)
        except Exception as e:
            self.obs['script_error'] = '%s:%s' % (type(e).__name__, e)
        finally:
            try: raw.close()
            except OSError: pass

    def stop(self):
        try: self.ls.close()
        except OSError: pass
        for t in self.threads: t.join(3)


def driver(args, binary='httpc_interop', timeout=150, env=None):
    """Runs a driver; returns its lines summarized as fields: result, status, len, sha256 (the last
    request), results / statuses (all, comma separated), events (EVENT:REASON, comma separated),
    connects, closes, ok."""
    try:
        p = subprocess.run([os.path.join(BIN, binary)] + args, capture_output=True, text=True, timeout=timeout,
                           env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0', **(env or {})))
    except subprocess.TimeoutExpired:
        return {'error': 'timeout'}
    got, results, statuses, events = {}, [], [], []
    for ln in p.stdout.splitlines():
        w = ln.split()
        if not w: continue
        kv = dict(x.split('=', 1) for x in w[1:] if '=' in x)
        if w[0] == 'done':
            got.update(result=kv['result'], status=kv['status'], len=kv['len'], sha256=kv['sha256'])
            if 'framing' in kv: got['framing'] = kv['framing']
            results.append(kv['result']); statuses.append(kv['status'])
        elif w[0] == 'event':
            events.append('%s:%s' % (w[1], kv['reason']))
        elif w[0] == 'end':
            got.update(kv)
        elif w[0] in ('error', 'refused'):
            got['error'] = ln
    got.update(results=','.join(results), statuses=','.join(statuses), events=','.join(events))
    if p.returncode != 0: got['exit'] = str(p.returncode)
    if p.returncode < 0 or 'ERROR: AddressSanitizer' in p.stderr or 'runtime error' in p.stderr:
        got['crash'] = p.stderr.strip()[-300:]
    return got


def check(got, want):
    """want: {field: value, compiled regex, or callable}; a crash, an exit status, a driver error or
    an exception in a server script always fails."""
    if any(k in got for k in ('crash', 'exit', 'error', 'srv_script_error')): return False
    for k, v in want.items():
        g = got.get(k)
        if isinstance(v, re.Pattern):
            if g is None or not v.fullmatch(str(g)): return False
        elif callable(v):
            if g is None or not v(g): return False
        elif str(g) != str(v):
            return False
    return True


ROWS = []   # (name, function returning the observed fields, expected fields)


def row(name, script, args, want, tls=None, client_ca=None, srv_want=None, binary='httpc_interop'):
    """A row against the scripted server: the server's observations come back as srv_<name>."""
    def run():
        s = Server(script, tls=tls, client_ca=client_ca)
        try:
            a = ['--port', str(s.port)] + (['--tls', '--ca', C(CA_OF.get(tls, 'ca') + '.pem')] if tls else []) + args
            got = driver(a, binary=binary)
        finally:
            s.stop()
        got.update(('srv_' + k, str(v)) for k, v in s.obs.items())
        return got
    w = dict(want); w.update(('srv_' + k, v) for k, v in (srv_want or {}).items())
    ROWS.append((name, run, w))


CA_OF = {'leaf': 'ca', 'p384leaf': 'ca', 'edleaf': 'ca', 'rsaleaf': 'rsaca', 'rsa4kleaf': 'rsaca'}


def response(status=200, reason='OK', fields=(), data=b'', length=True, version='HTTP/1.1'):
    h = '%s %d %s\r\n' % (version, status, reason)
    if length: h += 'Content-Length: %d\r\n' % len(data)
    for f in fields: h += f + '\r\n'
    return (h + '\r\n').encode() + data


def chunked(data, sizes=(1000,), ext='', trailers=()):
    """data in chunks cycling through sizes, each size line with ext, then the trailers."""
    out, i, k = b'', 0, 0
    while i < len(data):
        n = min(sizes[k % len(sizes)], len(data) - i); k += 1
        out += ('%x%s\r\n' % (n, ext)).encode() + data[i:i + n] + b'\r\n'; i += n
    out += b'0' + ext.encode() + b'\r\n'
    for t in trailers: out += t.encode() + b'\r\n'
    return out + b'\r\n'


def serve(make, keep=True, notify=True, after=None):
    """A script answering each request on a connection with make(request, index, obs) (bytes, or
    (bytes, close_now)); it records the request lines and fields, and how the client ended.
    after(conn, obs) runs after each response; True ends the script (it closed the connection)."""
    def script(c, idx, obs):
        n = 0
        while True:
            r = c.request()
            if r is None:
                obs.setdefault('end', 'eof'); return
            line, fields, data = r
            obs.setdefault('lines', []).append(line)
            obs['host'] = ','.join(fields.get('host', []))
            obs['ua'] = ','.join(fields.get('user-agent', []))
            obs['te'] = ','.join(fields.get('transfer-encoding', []))
            obs['cl'] = ','.join(fields.get('content-length', []))
            obs['ae'] = ','.join(fields.get('accept-encoding', []))
            obs['fields'] = fields
            obs['body_len'] = len(data); obs['body_sha'] = sha(data)
            obs['body'] = data[:64].decode('latin-1') if data[:64].isascii() and data[:64].decode().isprintable() \
                else '<binary>'
            out = make(r, n, obs); n += 1
            close_now = False
            if isinstance(out, tuple): out, close_now = out
            c.send(out)
            if after and after(c, obs): return
            if close_now or not keep:
                c.close(notify); return
            if obs.get('wait_end'):
                obs['end'] = c.wait_end(); return
    return script


OK_FIELDS = dict(result='OK', status=200)
B5K = body(5000)

# ---- plain: framing, interim responses, uploads, errors ----
row('plain GET Content-Length', serve(lambda r, n, o: response(data=B5K), keep=False),
    ['--target', '/a?b=c'], dict(OK_FIELDS, framing='LENGTH', len=5000, sha256=sha(B5K), connects=1),
    srv_want=dict(lines=lambda v: v == "['GET /a?b=c HTTP/1.1']", ua='ssf-httpc-interop',
                  host=re.compile(r'localhost:\d+'), ae='identity'))
row('plain GET chunked with extensions and trailers', serve(lambda r, n, o: response(
        fields=['Transfer-Encoding: chunked'], data=chunked(B5K, (1, 700, 4096, 3), ';ext="v";x',
        ('X-Trailer: 1', 'Y: two')), length=False), keep=False),
    [], dict(OK_FIELDS, framing='CHUNKED', len=5000, sha256=sha(B5K)))
row('plain GET close-delimited', serve(lambda r, n, o: (response(data=B5K, length=False), True)),
    ['--keep', '5'], dict(OK_FIELDS, framing='CLOSE', len=5000, sha256=sha(B5K),
                          events='CONNECTED:NONE,CLOSED:NOT_PERSISTENT'))
row('plain HEAD, Content-Length and no body, kept', serve(lambda r, n, o: response(fields=['Content-Length: 5000'],
        length=False)), ['--method', 'HEAD', '--requests', '2', '--keep', '5'],
    dict(results='OK,OK', statuses='200,200', framing='NONE', len=0, connects=1), srv_want=dict(conns=1))
row('plain 204, kept', serve(lambda r, n, o: response(204, 'No Content', length=False)),
    ['--requests', '2', '--keep', '5'], dict(results='OK,OK', statuses='204,204', framing='NONE', len=0, connects=1))
row('plain 304 with Content-Length, kept', serve(lambda r, n, o: response(304, 'Not Modified',
        fields=['Content-Length: 5000', 'ETag: "x"'], length=False)),
    ['--requests', '2', '--keep', '5', '--field', 'If-None-Match: "x"'],
    dict(results='OK,OK', statuses='304,304', len=0, connects=1),
    srv_want=dict(fields=lambda v: "'if-none-match': ['\"x\"']" in v))
row('plain 100 and 103 before 200', serve(lambda r, n, o: b'HTTP/1.1 100 Continue\r\n\r\n'
        b'HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n' + response(data=B5K), keep=False),
    [], dict(OK_FIELDS, len=5000, sha256=sha(B5K)))
row('plain POST in memory', serve(lambda r, n, o: response(201, 'Created', data=b'made'), keep=False),
    ['--method', 'POST', '--target', '/items', '--body', 'name=ssf&x=1', '--field',
     'Content-Type: application/x-www-form-urlencoded'],
    dict(result='OK', status=201, len=4), srv_want=dict(body='name=ssf&x=1', cl='12', te=''))
row('plain PUT streamed, Content-Length', serve(lambda r, n, o: response(data=b'ok'), keep=False),
    ['--method', 'PUT', '--upload', '300000'], dict(OK_FIELDS, len=2, events='CONNECTED:NONE,CLOSED:NOT_PERSISTENT'),
    srv_want=dict(cl='300000', te='', body_len=300000, body_sha=sha(UPLOAD(300000))))
row('plain PUT streamed, chunked', serve(lambda r, n, o: response(data=b'ok'), keep=False),
    ['--method', 'PUT', '--upload', '300000', '--chunked'], dict(OK_FIELDS, len=2),
    srv_want=dict(cl='', te='chunked', body_len=300000, body_sha=sha(UPLOAD(300000))))


def early_413(c, idx, obs):
    """Answers 413 after the head, then reads (and drops) what the client still sends until it
    stops, as a server with a lingering close does, so the 413 is not lost to a reset."""
    obs['line'] = c.recv_until(b'\r\n\r\n').split(b'\r\n')[0].decode()
    c.send(response(413, 'Content Too Large', fields=['Connection: close'], data=b'too big'))
    c.raw.shutdown(socket.SHUT_WR)
    c.s.settimeout(2)
    n = 0
    try:
        while True:
            x = c.s.recv(65536)
            if not x: break
            n += len(x)
    except OSError:
        pass
    obs['drained'] = n


row('plain early 413 during a large upload', early_413, ['--method', 'PUT', '--upload', '50000000'],
    dict(result='EARLY', status=413, len=7, events=re.compile('CONNECTED:NONE,CLOSED:NOT_PERSISTENT.*')),
    srv_want=dict(drained=lambda v: int(v) < 50000000))
row('plain slow drip, Content-Length', serve(lambda r, n, o: b'', after=lambda c, o: c.drip(response(
        fields=['Server: drip'], data=body(200)))), [], dict(OK_FIELDS, len=200, sha256=sha(body(200))))
row('plain slow drip, chunked with a trailer', serve(lambda r, n, o: b'', after=lambda c, o: c.drip(response(
        fields=['Transfer-Encoding: chunked'], data=chunked(body(150), (7, 64)), length=False)
        [:-2] + b'X-Sum: 9\r\n\r\n')), [], dict(OK_FIELDS, len=150, sha256=sha(body(150))))
FIELDS = lambda k: ['cf-f%d: %d' % (i, i) for i in range(k - 1)]     # With Content-Length: k fields
row('plain 48 response fields (Cloudflare sends 26)', serve(lambda r, n, o: response(fields=FIELDS(48), data=B5K)),
    ['--rx', '4096'], dict(OK_FIELDS, len=5000, sha256=sha(B5K)))
row('plain 49 response fields', serve(lambda r, n, o: response(fields=FIELDS(49), data=B5K)), ['--rx', '4096'],
    dict(result='MALFORMED', len=0, events='CONNECTED:NONE,CLOSED:PROTOCOL'))
row('plain oversized head', serve(lambda r, n, o: response(fields=['X-Big: ' + 'a' * 3000], data=b'x')),
    ['--rx', '1024'], dict(result='HEAD_TOO_LARGE', events='CONNECTED:NONE,CLOSED:PROTOCOL'))
for name, resp, res in (
        ('Transfer-Encoding with Content-Length', response(fields=['Transfer-Encoding: chunked'],
         data=chunked(b'abc')), 'BAD_FRAMING'),
        ('two different Content-Lengths', response(fields=['Content-Length: 4'], data=b'abc'), 'BAD_FRAMING'),
        ('Transfer-Encoding gzip', response(fields=['Transfer-Encoding: gzip'], data=b'abc', length=False),
         'UNSUPPORTED_CODING'),
        ('Transfer-Encoding gzip, chunked', response(fields=['Transfer-Encoding: gzip, chunked'],
         data=chunked(b'abc'), length=False), 'UNSUPPORTED_CODING'),
        ('invalid chunk size', response(fields=['Transfer-Encoding: chunked'], data=b'zz\r\nabc\r\n0\r\n\r\n',
         length=False), 'MALFORMED')):
    row('plain bad framing: ' + name, serve(lambda r, n, o, resp=resp: resp),
        ['--keep', '5'], dict(result=res, len=0, events='CONNECTED:NONE,CLOSED:PROTOCOL'))
row('plain maxBodyLen', serve(lambda r, n, o: response(data=B5K)), ['--max-body', '1000', '--keep', '5'],
    dict(result='BODY_TOO_LARGE', status=200, len=0, events='CONNECTED:NONE,CLOSED:CANCELLED'))
B64K = body(65536, 5)
row('plain back-pressure, 7 bytes per bodyInFn call', serve(lambda r, n, o: response(data=B64K), keep=False),
    ['--hold', '7'], dict(OK_FIELDS, len=65536, sha256=sha(B64K)))

# ---- keep: persistence and retry ----
row('keep reuse, 3 requests', serve(lambda r, n, o: response(data=body(1000, n))), ['--requests', '3', '--keep', '5'],
    dict(results='OK,OK,OK', connects=1, sha256=sha(body(1000, 2))), srv_want=dict(conns=1))
row('keep Connection: close from the server',
    serve(lambda r, n, o: (response(fields=['Connection: close'], data=b'bye'), True)),
    ['--requests', '2', '--keep', '5'], dict(results='OK,OK', connects=2,
    events='CONNECTED:NONE,CLOSED:NOT_PERSISTENT,CONNECTED:NONE,CLOSED:NOT_PERSISTENT'), srv_want=dict(conns=2))
row('keep HTTP/1.0 response not kept', serve(lambda r, n, o: response(version='HTTP/1.0', data=b'old')),
    ['--requests', '2', '--keep', '5'], dict(results='OK,OK', connects=2), srv_want=dict(conns=2))


def idle_close(c, obs):
    time.sleep(0.1); c.close(notify=False)       # The server's own idle timeout
    return True


row('keep server idle close, then a retry', serve(lambda r, n, o: response(data=b'one'), after=idle_close),
    ['--requests', '2', '--keep', '30', '--gap-ms', '600', '--retry'],
    dict(results='OK,OK', connects=2), srv_want=dict(conns=2))
row('keep server idle close, no retry', serve(lambda r, n, o: response(data=b'one'), after=idle_close),
    ['--requests', '2', '--keep', '30', '--gap-ms', '600'],
    dict(results='OK,PEER_CLOSED', connects=1), srv_want=dict(conns=1))


def set_wait(r, n, o):
    o['wait_end'] = True; return response(data=b'idle')


row('keep keepAliveIdle closes first', serve(set_wait), ['--keep', '1', '--linger-ms', '1800'],
    dict(result='OK', events='CONNECTED:NONE,CLOSED:KEEPALIVE_IDLE'), srv_want=dict(end='eof'))

# ---- tls ----
row('tls GET', serve(lambda r, n, o: response(data=B64K), keep=False), [],
    dict(OK_FIELDS, len=65536, sha256=sha(B64K)), tls='leaf', srv_want=dict(handshakes=1))
row('tls GET chunked with a trailer', serve(lambda r, n, o: response(fields=['Transfer-Encoding: chunked'],
        data=chunked(B64K, (3000, 17)), length=False)[:-2] + b'X-T: 1\r\n\r\n', keep=False), [],
    dict(OK_FIELDS, len=65536, sha256=sha(B64K)), tls='leaf')
row('tls close-delimited with close_notify', serve(lambda r, n, o: (response(data=B5K, length=False), True)), [],
    dict(OK_FIELDS, len=5000, sha256=sha(B5K)), tls='leaf')
row('tls close-delimited without close_notify', serve(lambda r, n, o: (response(data=B5K, length=False), True),
    notify=False), [], dict(result='TRUNCATED', len=5000), tls='leaf')
row('tls keep-alive reuse, one handshake', serve(lambda r, n, o: response(data=body(3000, n))),
    ['--requests', '3', '--keep', '5'], dict(results='OK,OK,OK', connects=1, sha256=sha(body(3000, 2))),
    tls='leaf', srv_want=dict(conns=1, handshakes=1))
for k in ('p384leaf', 'edleaf', 'rsaleaf', 'rsa4kleaf'):
    row('tls server key ' + k, serve(lambda r, n, o: response(data=B5K), keep=False), [],
        dict(OK_FIELDS, sha256=sha(B5K)), tls=k)


def tls_fail_row(name, args):
    def run():
        s = Server(serve(lambda r, n, o: response()), tls='leaf')
        try: got = driver(['--port', str(s.port), '--tls'] + args)
        finally: s.stop()
        return got
    ROWS.append(('tls ' + name, run, dict(result='TLS_FAILED', events='CONNECT_FAILED:TLS_FAILED', connects=0)))


tls_fail_row('wrong host name', ['--host', '127.0.0.1', '--ca', C('ca.pem')])
tls_fail_row('untrusted CA', ['--ca', C('rsaca.pem')])
row('tls graceful close sends close_notify', serve(lambda r, n, o: set_wait(r, n, o)), ['--keep', '5'],
    dict(result='OK', events='CONNECTED:NONE,CLOSED:APP_CLOSE'), tls='leaf', srv_want=dict(end='notify'))
row('tls keepAliveIdle close sends close_notify', serve(set_wait), ['--keep', '1', '--linger-ms', '1800'],
    dict(result='OK', events='CONNECTED:NONE,CLOSED:KEEPALIVE_IDLE'), tls='leaf', srv_want=dict(end='notify'))

# ---- mtls ----
for c in ('p256', 'p384', 'ed', 'rsa2k', 'p256chain'):
    row('mtls client ' + c, serve(lambda r, n, o: response(data=B5K), keep=False),
        ['--cert', C(c + '.pem'), '--key', C(c + '.key')], dict(OK_FIELDS, sha256=sha(B5K)),
        tls='leaf', client_ca='cca', srv_want=dict(handshakes=1))
# TLS 1.3: the client's handshake is done before the server checks its certificate, so the
# server's alert ends the request (CONNECTED, then TRANSPORT_ERROR), not the handshake
MTLS_REFUSED = dict(result='TRANSPORT_ERROR', ok=0, events='CONNECTED:NONE,CLOSED:TRANSPORT_ERROR')
row('mtls no client certificate when one is required', serve(lambda r, n, o: response()), [],
    MTLS_REFUSED, tls='leaf', client_ca='cca', srv_want=dict(handshakes=0, hs_error='SSLError'))
row('mtls client certificate from another CA', serve(lambda r, n, o: response()),
    ['--cert', C('leaf.pem'), '--key', C('leaf.key')], MTLS_REFUSED, tls='leaf', client_ca='cca',
    srv_want=dict(handshakes=0, hs_error='SSLCertVerificationError'))


# ---- indep: servers we did not write ----
def proc_row(name, cmd_of, args_of, want, cwd=None):
    def run():
        p = free_port()
        s = subprocess.Popen(cmd_of(p), cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if listening(p): break
                time.sleep(0.05)
            return driver(args_of(p))
        finally:
            s.kill(); s.wait()
    ROWS.append(('indep ' + name, run, want))


WWW = tempfile.mkdtemp(prefix='httpc-interop-www-')
F = body(100000, 9)
with open(os.path.join(WWW, 'f.bin'), 'wb') as f: f.write(F)
HTTP_SERVER = ('import http.server, sys\n'
               'class H(http.server.SimpleHTTPRequestHandler):\n'
               '    protocol_version = "HTTP/1.1"\n'
               'http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()\n')
proc_row('Python http.server GET, keep-alive', lambda p: [sys.executable, '-c', HTTP_SERVER, str(p)],
         lambda p: ['--port', str(p), '--target', '/f.bin', '--requests', '3', '--keep', '5'],
         dict(results='OK,OK,OK', connects=1, len=100000, sha256=sha(F)), cwd=WWW)
proc_row('Python http.server 404', lambda p: [sys.executable, '-c', HTTP_SERVER, str(p)],
         lambda p: ['--port', str(p), '--target', '/none'], dict(result='OK', status=404), cwd=WWW)
proc_row('openssl s_server -WWW over TLS',
         lambda p: ['openssl', 's_server', '-accept', '127.0.0.1:%d' % p, '-cert', C('leaf.pem'), '-key', C('leaf.key'),
                    '-tls1_3', '-WWW', '-quiet'],
         lambda p: ['--port', str(p), '--tls', '--ca', C('ca.pem'), '--target', '/f.bin'],
         dict(OK_FIELDS, len=100000, sha256=sha(F)), cwd=WWW)
proc_row('gnutls-serv --http over TLS',
         lambda p: ['gnutls-serv', '--http', '-p', str(p), '--x509certfile', C('leaf.pem'), '--x509keyfile',
                    C('leaf.key'), '--priority', 'NORMAL:-VERS-ALL:+VERS-TLS1.3'],
         lambda p: ['--port', str(p), '--tls', '--ca', C('ca.pem'), '--requests', '2', '--keep', '5'],
         dict(results='OK,OK', statuses='200,200', len=lambda v: int(v) > 0))


# ---- multi: 2 http and 2 https connections at once ----
def multi():
    a = Server(serve(lambda r, n, o: response(data=B64K), keep=False))
    b = Server(serve(lambda r, n, o: response(data=B64K), keep=False), tls='leaf')
    # http by IPv4 literal, https by name: two lookups, SSF_NETSOCK_CONFIG_MAX_LOOKUPS
    try: got = driver(['--host', '127.0.0.1', '--port', str(a.port), '--host2', 'localhost', '--port2', str(b.port),
                       '--ca', C('ca.pem'), '--conns', '4'])
    finally: a.stop(); b.stop()
    got.update(srv_http=str(a.obs['conns']), srv_https=str(b.obs['handshakes']))
    return got


ROWS.append(('multi 4 connections, 2 http and 2 https, 64 KB each', multi,
             dict(results='OK,OK,OK,OK', ok=4, connects=4, sha256=sha(B64K), srv_http=2, srv_https=2)))


def lookups():
    a = Server(serve(lambda r, n, o: response(data=b'x'), keep=False))
    try: got = driver(['--port', str(a.port), '--conns', '4'])
    finally: a.stop()
    got['sorted'] = ','.join(sorted(got['results'].split(',')))
    return got


# ssfhttpc.md (Buffers and Memory, Name lookups): with every lookup in use open() refuses
ROWS.append(('multi 4 connections by name, 2 lookups at most: 2 refused', lookups,
             dict(sorted='CONNECT_FAILED,CONNECT_FAILED,OK,OK', ok=2,
                  events=lambda v: v.count('CONNECT_FAILED:CONNECT_FAILED') == 2)))


# ---- docs: the TLS examples of ssfhttpc.md, built by run.sh ----
def doc_row(name, binary, tls, client_ca=None):
    def run():
        s = Server(serve(lambda r, n, o: response(data=B5K)), tls=tls, client_ca=client_ca)
        try:
            got = driver([], binary=binary, env=dict(DOC_PORT=str(s.port), DOC_CA=C('ca.pem')))
        finally:
            s.stop()
        got.update(('srv_' + k, str(v)) for k, v in s.obs.items())
        return got
    ROWS.append(('docs ' + name, run, dict(OK_FIELDS, len=5000, sha256=sha(B5K), srv_handshakes=1)))


if os.path.exists(os.path.join(BIN, 'doc_open')):
    doc_row('ex-open https part (opened, then a GET added before its Close)', 'doc_open', 'leaf')
    doc_row('ex-mtls (P-256 device certificate)', 'doc_mtls', 'leaf', client_ca='cca')


# ---- public: services on the internet (--public; HTTPC-V02) ----
SYSTEM = next((b for b in ('/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem', '/etc/ssl/certs/ca-certificates.crt',
                           '/etc/ssl/cert.pem') if os.path.exists(b)), None)
SAVE = os.path.join(BIN, 'body.out')
PAGE = re.compile('LENGTH|CHUNKED')                     # A CDN may use either; never close-delimited
# httpbingo's /bytes/102400?seed=7: the same bytes on every fetch (recorded 2026-12-02, curl agreed)
SEEDED = 'da501515963223929c97f7fc7156b0ac52a88d5341cf3b307cf58926a6bf8dbb'


def reachable(host, port):
    try:
        socket.create_connection((host, port), timeout=10).close(); return None
    except OSError as e:
        return '%s:%d unreachable (%s)' % (host, port, type(e).__name__)


def curl(url):
    """The body curl gets for url now (HTTP/1.1, identity), as a hash; None if curl failed."""
    p = subprocess.run(['curl', '-s', '-f', '--http1.1', '-H', 'Accept-Encoding: identity', '-A', 'ssf-httpc-interop',
                        url], capture_output=True, timeout=120)
    return sha(p.stdout) if p.returncode == 0 else None


def saved_json(got):
    try:
        with open(SAVE, 'rb') as f: return json.loads(f.read())
    except (OSError, ValueError):
        return None


def pub(name, host, target, args, want, port=443, extra=None):
    """A public row: preflight, the driver (https unless port 80), then extra(got) adds fields
    computed from the saved body or a fresh curl fetch."""
    def run():
        why = reachable(host, port)
        if why: return {'skip': why}
        a = ['--host', host, '--port', str(port), '--target', target, '--save', SAVE] + args
        if port != 80: a += ['--tls', '--ca', SYSTEM]
        got = driver(a)
        if extra: got.update(extra(got))
        return got
    ROWS.append(('public ' + name, run, want))


if PUBLIC and SYSTEM:
    def same_as_curl(url):
        return lambda got: {'curl': 'same' if curl(url) == got.get('sha256') else 'differs'}
    pub('example.com http GET', 'example.com', '/', [], dict(OK_FIELDS, framing=PAGE, curl='same'), port=80,
        extra=same_as_curl('http://example.com/'))
    pub('example.com https GET', 'example.com', '/', [], dict(OK_FIELDS, framing=PAGE, curl='same'),
        extra=same_as_curl('https://example.com/'))
    pub('www.rfc-editor.org RFC 9112 text (about 110 KB)', 'www.rfc-editor.org', '/rfc/rfc9112.txt', [],
        dict(OK_FIELDS, framing=PAGE, len=lambda v: int(v) > 100000, curl='same'),
        extra=same_as_curl('https://www.rfc-editor.org/rfc/rfc9112.txt'))
    pub('httpbingo.org 100 KB of seeded bytes', 'httpbingo.org', '/bytes/102400?seed=7', [],
        dict(OK_FIELDS, framing='LENGTH', len=102400, sha256=SEEDED))
    pub('httpbingo.org seeded bytes, 7 bytes per bodyInFn call', 'httpbingo.org', '/bytes/102400?seed=7',
        ['--hold', '7'], dict(OK_FIELDS, framing='LENGTH', len=102400, sha256=SEEDED))
    pub('httpbingo.org chunked stream of 20 JSON lines', 'httpbingo.org', '/stream/20', [],
        dict(OK_FIELDS, framing='CHUNKED', lines=20),
        extra=lambda got: {'lines': str(sum(1 for ln in open(SAVE, 'rb').read().splitlines() if json.loads(ln)))})
    pub('httpbingo.org 204', 'httpbingo.org', '/status/204', [], dict(result='OK', status=204, framing='NONE', len=0))
    pub('httpbingo.org 302 left to the app (D08)', 'httpbingo.org', '/redirect-to?url=/get&status_code=302', [],
        dict(result='OK', status=302, connects=1))
    pub('httpbingo.org Basic auth (SSFHTTPCBasicAuth)', 'httpbingo.org', '/basic-auth/ssf/test-pass',
        ['--basic', 'ssf:test-pass'], dict(OK_FIELDS, authorized='True', user='ssf'),
        extra=lambda got: {k: str((saved_json(got) or {}).get(k)) for k in ('authorized', 'user')})
    pub('httpbingo.org Basic auth, wrong password', 'httpbingo.org', '/basic-auth/ssf/test-pass',
        ['--basic', 'ssf:wrong'], dict(result='OK', status=401))
    pub('postman-echo.com GET with a query', 'postman-echo.com', '/get?ssf=1', [], dict(OK_FIELDS, arg='1', ua='ssf-httpc-interop'),
        extra=lambda got: {'arg': str(((saved_json(got) or {}).get('args') or {}).get('ssf')),
                           'ua': str(((saved_json(got) or {}).get('headers') or {}).get('user-agent'))})
    pub('postman-echo.com POST JSON', 'postman-echo.com', '/post',
        ['--method', 'POST', '--body', '{"ssf":1}', '--field', 'Content-Type: application/json'],
        dict(OK_FIELDS, echoed='1'), extra=lambda got: {'echoed': str(((saved_json(got) or {}).get('json') or {}).get('ssf'))})
    pub('jsonplaceholder.typicode.com JSON (Cloudflare: about 26 fields)', 'jsonplaceholder.typicode.com', '/todos/1', [],
        dict(OK_FIELDS, id='1'), extra=lambda got: {'id': str((saved_json(got) or {}).get('id'))})
    pub('speed.cloudflare.com 1 MB download', 'speed.cloudflare.com', '/__down?bytes=1000000', [],
        dict(OK_FIELDS, len=1000000))
    pub('api.github.com keep-alive, 3 requests on one connection', 'api.github.com', '/zen', ['--requests', '3',
        '--keep', '30'], dict(results='OK,OK,OK', statuses='200,200,200', connects=1))
    pub('www.google.com GET (a large page, many fields)', 'www.google.com', '/', [],
        dict(OK_FIELDS, framing=PAGE, len=lambda v: int(v) > 10000))
    pub('github.com http 301 left to the app (D08)', 'github.com', '/', [], dict(result='OK', status=301), port=80)
    pub('badssl.com TLS 1.2 only: refused', 'badssl.com', '/', [],
        dict(result='TLS_FAILED', events='CONNECT_FAILED:TLS_FAILED'))


def main():
    passed = failed = skipped = 0
    unexpected = []
    if PUBLIC and not SYSTEM: print('public: no system CA bundle found; public rows not run'); skipped += 1
    try:
        for name, run, want in ROWS:
            if ONLY and ONLY not in name: continue
            try: got = run()
            except Exception as e: got = {'error': '%s: %s' % (type(e).__name__, e)}
            if 'skip' in got:
                skipped += 1; print('SKIP %s: %s' % (name, got['skip'])); continue
            ok = check(got, want)
            if EXPECT_FAIL:
                should = EXPECT_FAIL not in name
                if ok != should: unexpected.append(name); print('UNEXPECTED %s: %s' % ('pass' if ok else 'failure', name))
                passed += ok; failed += not ok
                continue
            if ok:
                passed += 1; print('PASS', name)
                if VERBOSE: print('     got  ' + ' '.join('%s=%s' % (k, got[k]) for k in sorted(got) if k != 'srv_fields'))
            else:
                failed += 1
                show = lambda v: getattr(v, 'pattern', getattr(v, '__name__', v))
                print('FAIL %s\n     got  %s\n     want %s' % (name, ' '.join('%s=%s' % (k, got[k]) for k in sorted(got)
                      if k not in ('srv_fields',)), ' '.join('%s=%s' % (k, show(v)) for k, v in want.items())))
            sys.stdout.flush()
    finally:
        shutil.rmtree(WWW, ignore_errors=True)
    if EXPECT_FAIL:
        print('self-test: %d rows failed, %d passed; %s' % (failed, passed, 'OK' if not unexpected else 'NOT OK'))
        return 0 if (not unexpected and failed > 0) else 1
    print('interop: %d passed, %d failed of %d%s' % (passed, failed, passed + failed,
          ', %d skipped' % skipped if skipped else ''))
    return 1 if failed else (2 if skipped else 0)


if __name__ == '__main__':
    sys.exit(main())
