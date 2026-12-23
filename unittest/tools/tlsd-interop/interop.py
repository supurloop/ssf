#!/usr/bin/env python3
"""TLS 1.3 server (ssftlsd) interop regression set: real clients against tlsd_interop (ssfhttpd
over ssftlsd) on loopback: openssl s_client, curl and Python's ssl module. Every row states its
expected outcome, checked on both sides: what the client reports and the server's own trace
(suite, group, scheme, HelloRetryRequest, KeyUpdate, alerts). Normally started by run.sh, which
builds the driver and the certificates.

  interop.py BIN_DIR CERT_DIR [--only TEXT] [--verbose] [--broken-server]

--broken-server (run.sh --self-test): the driver's server signs with the wrong CertificateVerify
context, so every row that completes a handshake must fail and only the refusal rows (no
signature made) pass; the run passes if that is what happens.

Each row starts its own server. A row fails if a check fails, the server exits non-zero or prints
a sanitizer report or an assertion, or a handled request ended other than SENT or CLIENT_CLOSED.
"""
import hashlib, http.client, os, re, signal, socket, ssl, subprocess, sys, threading, time

BIN, CERTS = sys.argv[1], sys.argv[2]
OPTS = sys.argv[3:]
ONLY = OPTS[OPTS.index('--only') + 1] if '--only' in OPTS else None
VERBOSE = '--verbose' in OPTS
BROKEN = '--broken-server' in OPTS
PASSED_BROKEN = 'passed against the broken server'

BYTES = lambda n: bytes(i % 251 for i in range(n))       # The server's /bytes/{n} body
GET_HELLO = b'GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
GET_WHO = b'GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
GET_ALPN = b'GET /alpn HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'

# IANA code points the server traces
SUITES = {'TLS_AES_128_GCM_SHA256': 0x1301, 'TLS_AES_256_GCM_SHA384': 0x1302,
          'TLS_CHACHA20_POLY1305_SHA256': 0x1303, 'TLS_AES_128_CCM_SHA256': 0x1304}
GROUPS = {'x25519': 0x001d, 'P-256': 0x0017, 'P-384': 0x0018, 'X25519MLKEM768': 0x11ec,
          'SecP256r1MLKEM768': 0x11eb, 'SecP384r1MLKEM1024': 0x11ed}
# How s_client reports each group
GROUP_SEEN = {'x25519': 'Peer Temp Key: X25519,', 'P-256': 'Peer Temp Key: ECDH, prime256v1,',
              'P-384': 'Peer Temp Key: ECDH, secp384r1,'}
ALERT = {'protocol_version': 70, 'certificate_required': 116, 'unknown_ca': 48,
         'no_application_protocol': 120, 'handshake_failure': 40}


def c(name):
    return os.path.join(CERTS, name)


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def der_sha256(pem_path):
    """SHA-256 of the first certificate in pem_path, as hex."""
    text = open(pem_path).read()
    end = '-----END CERTIFICATE-----'
    der = ssl.PEM_cert_to_DER_cert(text[:text.index(end) + len(end)] + '\n')
    return hashlib.sha256(der).hexdigest()


class Fail(Exception):
    pass


def check(cond, what):
    if not cond: raise Fail(what)


def eq(got, want, what):
    if got != want: raise Fail('%s: got %r, want %r' % (what, got, want))


# ---- The server ----
class Server:
    """tlsd_interop on a fresh loopback port; its lines are collected as it prints them."""

    def __init__(self, cert, key, args=()):
        self.port = free_port()
        self.p = subprocess.Popen([os.path.join(BIN, 'tlsd_interop'), '--port', str(self.port),
                                   '--cert', c(cert), '--key', c(key)] + list(args),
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

    def wait_line(self, pattern, timeout=10):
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

    def has(self, pattern):
        return any(re.search(pattern, ln) for ln in self.text())

    def alert(self, desc):
        """Waits for the server to send fatal alert desc."""
        self.wait_line(r'^trace Sending alert level=2 desc=%d$' % desc)

    def stop(self):
        if self.p.poll() is None: self.p.send_signal(signal.SIGTERM)
        try: self.p.wait(10)
        except subprocess.TimeoutExpired: self.p.kill(); self.p.wait(); raise Fail('no exit')
        with self.cv:
            while None not in self.lines: self.cv.wait(1)
        bad = [ln for ln in self.text() if 'Sanitizer' in ln or 'runtime error' in ln or
               'Assert' in ln]
        check(not bad, 'server: ' + ' | '.join(bad[:3]))
        eq(self.p.returncode, 0, 'server exit status')
        check('end' in self.text(), 'no end line')
        dones = [ln for ln in self.text() if ln.startswith('done ')]
        odd = [d for d in dones if d not in ('done result=SENT', 'done result=CLIENT_CLOSED')]
        check(not odd, 'requests ended ' + ', '.join(odd))


# ---- Clients ----
def s_client(srv, args, script=(GET_HELLO,), ca='ca.pem', timeout=20, tls13=True):
    """Runs openssl s_client against srv. script is what goes to its stdin: bytes are sent, a
    number waits that many seconds. stdin stays open until the server closes, so its KeyUpdate
    commands ('K' / 'k' lines) work. Returns (exit status, output text)."""
    cmd = ['openssl', 's_client', '-connect', '127.0.0.1:%d' % srv.port, '-servername',
           'localhost', '-verify_return_error', '-CAfile', c(ca)] + (['-tls1_3'] if tls13 else []) + \
        list(args)
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    out = []
    t = threading.Thread(target=lambda: out.append(p.stdout.read()), daemon=True)
    t.start()
    time.sleep(0.3)
    try:
        for step in script:
            if isinstance(step, (int, float)): time.sleep(step)
            else: p.stdin.write(step); p.stdin.flush()
    except BrokenPipeError:
        pass
    try: p.wait(timeout)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
    try: p.stdin.close()
    except BrokenPipeError: pass
    t.join(5)
    return p.returncode, (out[0] if out else b'').decode('utf-8', 'replace')


def s_ok(srv, args, suite=None, group=None, sig=None, body='hello', **kw):
    """s_client that must complete, verify the server, get body and report suite/group/sig."""
    rc, out = s_client(srv, args, **kw)
    check('Verify return code: 0 (ok)' in out, 'not verified:\n' + out[-1500:])
    check('Protocol: TLSv1.3' in out, 'not TLS 1.3')
    if body is not None: check(re.search(r'(?m)^%s$' % re.escape(body), out), 'no body ' + body)
    if suite: check('Cipher is %s' % suite in out, 'suite not ' + suite)
    if group: check(GROUP_SEEN.get(group, 'Negotiated TLS1.3 group: %s' % group) in out,
                    'group not ' + group)
    if sig: check('Peer signature type: %s' % sig in out, 'signature not ' + sig)
    return out


def curl(*args, timeout=60):
    """curl -sS; returns (exit status, stdout bytes, stderr text)."""
    p = subprocess.run(['curl', '-sS', '--noproxy', '*'] + list(args), capture_output=True,
                       timeout=timeout)
    return p.returncode, p.stdout, p.stderr.decode('utf-8', 'replace')


def curl_ok(srv, path, *args):
    rc, out, err = curl('--cacert', c('ca.pem'), 'https://localhost:%d%s' % (srv.port, path),
                        *args)
    eq(rc, 0, 'curl exit status (%s)' % err.strip())
    return out


# ---- Rows ----
ROWS = []


def row(name, cert='leaf.pem', key='leaf.key', args=(), refusal=False):
    """refusal: the server refuses before signing (passes against --broken-server too)."""
    def deco(fn):
        ROWS.append((name, cert, key, list(args), refusal, fn)); return fn
    return deco


def _suite_row(name):
    @row('openssl suite %s' % name)
    def _(s):
        s_ok(s, ['-ciphersuites', name], suite=name)
        s.wait_line(r'^trace Handshake complete, connected \(suite 0x%04x\)$' % SUITES[name])


for _n in SUITES: _suite_row(_n)


@row('openssl TLS_AES_128_CCM_8_SHA256 only: handshake_failure (not accepted, as ssftlsc)', refusal=True)
def _(s):
    rc, out = s_client(s, ['-ciphersuites', 'TLS_AES_128_CCM_8_SHA256', '-cipher',
                           'DEFAULT@SECLEVEL=0'])
    check(rc != 0, 'connected')
    s.alert(ALERT['handshake_failure'])


def _group_row(name):
    @row('openssl group %s' % name)
    def _(s):
        s_ok(s, ['-groups', name], group=name)
        s.wait_line(r'^trace Key exchange done \(group 0x%04x\)$' % GROUPS[name])
        check(not s.has('HelloRetryRequest'), 'unexpected HelloRetryRequest')


for _n in GROUPS: _group_row(_n)


@row('openssl HelloRetryRequest: a share for ffdhe2048 only, P-384 also listed')
def _(s):
    s_ok(s, ['-groups', 'ffdhe2048:P-384'], group='P-384')
    s.wait_line(r'^trace HelloRetryRequest for group 0x0018$')


@row('openssl HelloRetryRequest upgrade: an X25519 share, X25519MLKEM768 listed (D05a)')
def _(s):
    s_ok(s, ['-groups', 'x25519:X25519MLKEM768'], group='X25519MLKEM768')
    s.wait_line(r'^trace HelloRetryRequest for group 0x11ec$')


@row('openssl no common group: handshake_failure', refusal=True)
def _(s):
    rc, out = s_client(s, ['-groups', 'ffdhe2048:secp521r1'])
    check(rc != 0, 'connected')
    s.alert(ALERT['handshake_failure'])


SERVER_KEYS = [('P-256', 'leaf', 'ca.pem', 'ecdsa_secp256r1_sha256'),
               ('P-384', 'p384leaf', 'ca.pem', 'ecdsa_secp384r1_sha384'),
               ('Ed25519', 'edleaf', 'ca.pem', 'ed25519'),
               ('RSA-2048', 'rsaleaf', 'rsaca.pem', 'rsa_pss_rsae_sha256'),
               ('RSA-4096', 'rsa4kleaf', 'rsaca.pem', 'rsa_pss_rsae_sha256'),
               ('ML-DSA-65', 'ml65leaf', 'mlca65.pem', 'mldsa65'),
               ('ML-DSA-87', 'ml87leaf', 'mlca87.pem', 'mldsa87'),
               ('ML-DSA-65 with its intermediate', 'ml65chain', 'mlca65.pem', 'mldsa65')]


def _key_row(label, base, ca, sig):
    @row('openssl server key %s' % label, cert=base + '.pem', key=base + '.key')
    def _(s):
        s_ok(s, [], sig=sig, ca=ca)


for _k in SERVER_KEYS: _key_row(*_k)


@row('openssl ALPN: h2,http/1.1 offered, http/1.1 chosen', args=['--alpn', 'http/1.1'])
def _(s):
    out = s_ok(s, ['-alpn', 'h2,http/1.1'], script=(GET_ALPN,), body='http/1.1')
    check('ALPN protocol: http/1.1' in out, 'ALPN not http/1.1')


@row('openssl no ALPN offered: none chosen', args=['--alpn', 'http/1.1'])
def _(s):
    s_ok(s, [], script=(GET_ALPN,), body='none')


@row('openssl ALPN: only h2 offered: no_application_protocol', args=['--alpn', 'http/1.1'],
     refusal=True)
def _(s):
    rc, out = s_client(s, ['-alpn', 'h2'])
    check(rc != 0, 'connected')
    s.alert(ALERT['no_application_protocol'])


@row('openssl TLS 1.2 only: protocol_version', refusal=True)
def _(s):
    rc, out = s_client(s, ['-tls1_2'], tls13=False)
    check(rc != 0, 'connected')
    s.alert(ALERT['protocol_version'])


@row('openssl KeyUpdate from the client, requested and not (K, k)')
def _(s):
    s_ok(s, [], script=(b'K\n', 0.5, b'k\n', 0.5, GET_HELLO))
    s.wait_line(r'^trace KeyUpdate received \(update requested\)')
    s.wait_line(r'^trace KeyUpdate sent \(requested by the client\)')
    s.wait_line(r'^trace KeyUpdate received \(update not requested\)')


CLIENT_KEYS = [('P-256', 'p256', 'cca.pem'), ('P-384', 'p384', 'cca.pem'),
               ('Ed25519', 'ed', 'cca.pem'), ('RSA-2048', 'rsa2k', 'cca.pem'),
               ('ML-DSA-65', 'ml65', 'mlcca65.pem'),
               ('P-256 with its intermediate', 'p256chain', 'cca.pem')]


def _client_row(label, base, ca):
    @row('openssl client certificate %s, required' % label,
         args=['--client-auth', 'require', '--ca', c(ca)])
    def _(s):
        # -cert sends only the file's first certificate; -cert_chain adds the rest
        s_ok(s, ['-cert', c(base + '.pem'), '-key', c(base + '.key'), '-cert_chain',
                 c(base + '.pem')], script=(GET_WHO,), body=der_sha256(c(base + '.pem')))
        s.wait_line(r'^trace Client CertificateVerify verified$')


for _k in CLIENT_KEYS: _client_row(*_k)


@row('openssl no client certificate, required: certificate_required',
     args=['--client-auth', 'require', '--ca', c('cca.pem')])
def _(s):
    s_client(s, [], script=(GET_WHO,))
    s.alert(ALERT['certificate_required'])
    check(not s.has(r'^req '), 'a request was served')


@row('openssl no client certificate, requested: served, no peer',
     args=['--client-auth', 'request', '--ca', c('cca.pem')])
def _(s):
    s_ok(s, [], script=(GET_WHO,), body='none')


@row('openssl client certificate from another CA: unknown_ca',
     args=['--client-auth', 'require', '--ca', c('cca.pem')])
def _(s):
    s_client(s, ['-cert', c('ml65.pem'), '-key', c('ml65.key')], script=(GET_WHO,))
    s.alert(ALERT['unknown_ca'])


@row('curl GET /hello')
def _(s):
    eq(curl_ok(s, '/hello'), b'hello\n', 'body')


@row('curl GET 10 MB')
def _(s):
    eq(hashlib.sha256(curl_ok(s, '/bytes/10000000')).hexdigest(),
       hashlib.sha256(BYTES(10000000)).hexdigest(), 'body')


@row('curl https:// and http:// request targets')
def _(s):
    for scheme in ('https', 'HTTPS', 'http'):
        eq(curl_ok(s, '/hello', '--request-target', scheme + '://localhost/hello'), b'hello\n',
           scheme + ' target')


@row('curl POST /echo 1500 bytes')
def _(s):
    body = bytes(range(256)) * 5 + bytes(220)
    p = subprocess.run(['curl', '-sS', '--noproxy', '*', '--cacert', c('ca.pem'),
                        '--data-binary', '@-', 'https://localhost:%d/echo' % s.port],
                       input=body, capture_output=True, timeout=30)
    eq(p.returncode, 0, 'curl exit status')
    eq(p.stdout, body, 'echo')


@row('curl ALPN: h2 and http/1.1 offered, http/1.1 used', args=['--alpn', 'http/1.1'])
def _(s):
    rc, out, err = curl('--cacert', c('ca.pem'), '-w', '%{http_version}',
                        'https://localhost:%d/alpn' % s.port)
    eq(rc, 0, 'curl exit status (%s)' % err.strip())
    eq(out, b'http/1.1\n1.1', 'body (the server\'s ALPN choice) and HTTP version')


@row('curl client certificate (P-256), required',
     args=['--client-auth', 'require', '--ca', c('cca.pem')])
def _(s):
    eq(curl_ok(s, '/who', '--cert', c('p256.pem'), '--key', c('p256.key')).decode().strip(),
       der_sha256(c('p256.pem')), 'certificate hash')


@row('curl 8 clients at once (handshake permits queue the rest)')
def _(s):
    ps = [subprocess.Popen(['curl', '-sS', '--noproxy', '*', '--cacert', c('ca.pem'),
                            'https://localhost:%d/bytes/100000' % s.port],
                           stdout=subprocess.PIPE) for _ in range(8)]
    want = hashlib.sha256(BYTES(100000)).hexdigest()
    for p in ps:
        out, _err = p.communicate(timeout=60)
        eq(p.returncode, 0, 'curl exit status')
        eq(hashlib.sha256(out).hexdigest(), want, 'body')


@row('python ssl: http.client, two requests on one connection')
def _(s):
    ctx = ssl.create_default_context(cafile=c('ca.pem'))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    h = http.client.HTTPSConnection('localhost', s.port, context=ctx, timeout=10)
    h.request('GET', '/hello')
    r = h.getresponse(); eq((r.status, r.read()), (200, b'hello\n'), 'first')
    h.request('POST', '/echo', body=b'x' * 1000)
    r = h.getresponse(); eq((r.status, r.read()), (200, b'x' * 1000), 'second')
    eq(h.sock.version(), 'TLSv1.3', 'version')
    h.close()


def main():
    fails, n = 0, 0
    for name, cert, key, args, refusal, fn in ROWS:
        if ONLY and ONLY not in name: continue
        n += 1
        t0 = time.time()
        s = None
        try:
            s = Server(cert, key, args)
            fn(s)
            s.stop()
            if BROKEN and not refusal: raise Fail(PASSED_BROKEN)
            print('PASS %-90s %5.1fs' % (name, time.time() - t0))
            if VERBOSE: print('     ' + '\n     '.join(s.text()))
        except Exception as e:  # noqa: BLE001 - every failure is reported, then the next row runs
            # Against the broken server a handshake row must fail, for any reason but passing
            if BROKEN and not refusal and str(e) != PASSED_BROKEN:
                print('PASS %-90s (failed, as it must: %s)' % (name, str(e)[:60]))
                if s is not None:
                    try: s.stop()
                    except Exception: pass  # noqa: BLE001
                continue
            fails += 1
            print('FAIL %s: %s: %s' % (name, type(e).__name__, e))
            if s is not None:
                try: s.stop()
                except Exception: pass  # noqa: BLE001
                print('     ' + '\n     '.join(s.text()[-15:]))
    print('%d rows: %d passed, %d failed' % (n, n - fails, fails))
    sys.exit(1 if fails else 0)


main()
