#!/usr/bin/env python3
"""TLS client (ssftlsc) interop regression set: runs tlsc_interop against openssl s_server and
gnutls-serv over loopback (and public servers with --public) and checks every row against its
expected outcome. Normally started by run.sh, which builds the driver and the certificates.

  interop.py BIN_DIR CERT_DIR [--public] [--aws] [--only NAME] [--expect-fail SUBSTR]
             [--expect-fail-group GROUP] [--expect-fail-scheme mldsa]

BIN_DIR holds tlsc_interop (policy 1, the default: the X25519MLKEM768 share, SecP256r1MLKEM768 and
SecP384r1MLKEM1024 listed), tlsc_interop_ku3 (the client rekeying every 3 records), tlsc_interop_pq0
(policy 0: no hybrid) and tlsc_interop_pq2 (policy 2: the X25519MLKEM768 share only),
tlsc_interop_h256 and tlsc_interop_h384 (the SecP256r1MLKEM768 or SecP384r1MLKEM1024 share,
X25519MLKEM768 listed), tlsc_interop_ml0
and _ml1 (SSF_TLSC_CONFIG_MLDSA 0 and 1), tlsc_interop_ml (all three ML-DSA sets) and
tlsc_interop_mlbig (those with SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG 24000); CERT_DIR the
output of gen-certs.sh. --expect-fail is the self-test: rows whose name contains SUBSTR must fail
and all others pass. --expect-fail-group is the same with the rows whose client reports GROUP
(e.g. 0x11ec; a comma-separated list for several) as the ones that must fail, and --expect-fail-scheme mldsa with the rows where the
client reports an ML-DSA scheme for either CertificateVerify. --aws adds the AWS IoT Core rows (AWSPROV-V01), using what
aws-setup.sh left in .cache/aws/ (or $SSF_AWS_DIR); rows whose expected result is None only record
what AWS did.
"""
import os, random, re, socket, ssl, subprocess, sys, threading, time

BIN, CERTS = sys.argv[1], sys.argv[2]
OPTS = sys.argv[3:]
PUBLIC = '--public' in OPTS
AWS = '--aws' in OPTS
ONLY = OPTS[OPTS.index('--only') + 1] if '--only' in OPTS else None
EXPECT_FAIL = OPTS[OPTS.index('--expect-fail') + 1] if '--expect-fail' in OPTS else None
EXPECT_FAIL_GROUP = OPTS[OPTS.index('--expect-fail-group') + 1] if '--expect-fail-group' in OPTS else None
EXPECT_FAIL_SCHEME = '--expect-fail-scheme' in OPTS    # Rows signed with ML-DSA (0x0904 .. 0x0906) must fail
SELF_TEST = bool(EXPECT_FAIL or EXPECT_FAIL_GROUP or EXPECT_FAIL_SCHEME)
HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, '.cache')
SYSTEM_BUNDLES = ['/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem', '/etc/ssl/certs/ca-certificates.crt',
                  '/etc/ssl/cert.pem']
SYSTEM = next((b for b in SYSTEM_BUNDLES if os.path.exists(b)), None)
C = lambda n: os.path.join(CERTS, n)


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def listening(port):
    """True if something listens on 127.0.0.1:port (from /proc/net/tcp; no connection made, since
    a connection would use up s_server's single accept)."""
    try:
        with open('/proc/net/tcp') as f:
            for line in f.readlines()[1:]:
                x = line.split()
                if x[3] == '0A' and int(x[1].split(':')[1], 16) == port: return True
    except OSError:
        pass
    return False


def server(kind, port, cert, key, extra=(), stdin=False):
    if kind == 'stateless':                             # extra: groups, suites, cookie length
        cmd = [os.path.join(BIN, 'stateless_server'), str(port), cert, key] + list(extra)
    elif kind == 'openssl':
        cmd = ['openssl', 's_server', '-accept', '127.0.0.1:%d' % port, '-cert', cert, '-key', key, '-tls1_3',
               '-naccept', '1'] + list(extra)
        if not stdin: cmd.append('-rev')
    else:
        cmd = ['gnutls-serv', '-p', str(port), '--echo', '--x509certfile', cert, '--x509keyfile', key] + list(extra)
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                         stdout=subprocess.PIPE if stdin else subprocess.DEVNULL, stderr=subprocess.STDOUT, text=True)
    for _ in range(100):
        if listening(port): return p
        time.sleep(0.05)
    p.kill(); raise RuntimeError('server did not start: ' + ' '.join(cmd))


def driver(args, binary='tlsc_interop', timeout=60):
    try:
        out = subprocess.run([os.path.join(BIN, binary)] + args, capture_output=True, text=True, timeout=timeout,
                             env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0')).stdout
    except subprocess.TimeoutExpired:
        return {'error': 'timeout'}                     # Not str(e): it holds the argv (host names)
    m = re.search(r'^result (.*)$', out, re.M)
    return dict(kv.split('=', 1) for kv in m.group(1).split()) if m else {'error': out.strip()[-200:]}


def check(got, want):
    """want: {field: value or compiled regex or callable}."""
    for k, v in want.items():
        g = got.get(k)
        if callable(v) and not isinstance(v, re.Pattern):
            if g is None or not v(g): return False
        elif isinstance(v, re.Pattern):
            if g is None or not v.fullmatch(g): return False
        elif g != str(v):
            return False
    return True


ROWS = []   # (name, function returning the driver's result, expected fields)
LOCAL = ['--host', 'localhost', '--echo']
OK = {'tls': 1}

# ---- Matrix: {s_server, gnutls-serv} x 4 suites x 4 groups x 5 server keys ----
SUITES = [('0x1301', 'TLS_AES_128_GCM_SHA256', 'AES-128-GCM'), ('0x1302', 'TLS_AES_256_GCM_SHA384', 'AES-256-GCM'),
          ('0x1303', 'TLS_CHACHA20_POLY1305_SHA256', 'CHACHA20-POLY1305'), ('0x1304', 'TLS_AES_128_CCM_SHA256', 'AES-128-CCM')]
GROUPS = [('0x001d', 'X25519', 'X25519', 0), ('0x0018', 'P-384', 'SECP384R1', 0), ('0x0017', 'P-256', 'SECP256R1', 1),
          ('0x11ec', 'X25519MLKEM768', 'X25519-MLKEM768', 0)]
KEYS = [('leaf', 'ca'), ('p384leaf', 'ca'), ('rsaleaf', 'rsaca'), ('rsa4kleaf', 'rsaca'), ('edleaf', 'ca')]
for kind in ('openssl', 'gnutls'):
    for sid, so, sg in SUITES:
        for gid, go, gg, hrr in GROUPS:
            for k, ca in KEYS:
                if kind == 'openssl':
                    extra = ['-ciphersuites', so, '-groups', go]
                else:
                    extra = ['--priority', 'NORMAL:-VERS-ALL:+VERS-TLS1.3:-CIPHER-ALL:+%s:-GROUP-ALL:+GROUP-%s' % (sg, gg)]
                def run(kind=kind, k=k, ca=ca, extra=extra):
                    p = free_port(); s = server(kind, p, C(k + '.pem'), C(k + '.key'), extra)
                    try: return driver(LOCAL + ['--port', str(p), '--ca', C(ca + '.pem')])
                    finally: s.kill()
                ROWS.append(('matrix %s %s %s %s' % (kind, sid, go, k), run,
                             dict(tls=1, suite=sid, group=gid, hrr=hrr, echo=23)))

# ---- Cookies: a server that keeps no state sends a HelloRetryRequest with a cookie, and a group
# only if ClientHello1 had no share for it ----
def cookie_row(name, group, suite, gid, binary='tlsc_interop', cookie=32):
    def run():
        p = free_port(); s = server('stateless', p, C('leaf.pem'), C('leaf.key'), [group, suite[1], str(cookie)])
        try: return driver(LOCAL + ['--port', str(p), '--ca', C('ca.pem')], binary)
        finally: s.kill()
    ROWS.append(('cookie ' + name, run, dict(tls=1, suite=suite[0], group=gid, hrr=1, echo=23)))
cookie_row('only, X25519', 'X25519', SUITES[0], '0x001d')
cookie_row('only, P-384 and SHA-384', 'P-384', SUITES[1], '0x0018')
cookie_row('only, X25519MLKEM768', 'X25519MLKEM768', SUITES[0], '0x11ec')
cookie_row('only, no hybrid, X25519', 'X25519', SUITES[2], '0x001d', 'tlsc_interop_pq0')
cookie_row('only, no hybrid, P-384', 'P-384', SUITES[1], '0x0018', 'tlsc_interop_pq0')
cookie_row('only, X25519MLKEM768 share alone', 'X25519MLKEM768', SUITES[1], '0x11ec', 'tlsc_interop_pq2')
cookie_row('only, SecP256r1MLKEM768', 'SecP256r1MLKEM768', SUITES[0], '0x11eb', 'tlsc_interop_h256')
cookie_row('only, SecP384r1MLKEM1024', 'SecP384r1MLKEM1024', SUITES[1], '0x11ed', 'tlsc_interop_h384')
cookie_row('only, 250 bytes and OpenSSL\'s', 'X25519', SUITES[0], '0x001d', cookie=250)
cookie_row('and group, P-256', 'P-256', SUITES[0], '0x0017')

# ---- ALPN ----
def alpn_row(name, kind, sextra, protos, want):
    def run():
        p = free_port(); s = server(kind, p, C('leaf.pem'), C('leaf.key'), sextra)
        try: return driver(LOCAL + ['--port', str(p), '--ca', C('ca.pem')] + (['--alpn', protos] if protos else []))
        finally: s.kill()
    ROWS.append(('alpn ' + name, run, want))
GN = ['--priority', 'NORMAL:-VERS-ALL:+VERS-TLS1.3']
alpn_row('s_server picks mqtt', 'openssl', ['-alpn', 'mqtt'], 'x-amzn-mqtt-ca,mqtt', dict(tls=1, alpn='mqtt', echo=23))
alpn_row('s_server picks x-amzn-mqtt-ca', 'openssl', ['-alpn', 'x-amzn-mqtt-ca'], 'x-amzn-mqtt-ca,mqtt', dict(tls=1, alpn='x-amzn-mqtt-ca'))
alpn_row('s_server no overlap', 'openssl', ['-alpn', 'h2'], 'mqtt', dict(tls=0, rcvd=120))
alpn_row('s_server no ALPN', 'openssl', [], 'mqtt', dict(tls=1, alpn='-'))
alpn_row('client offers none', 'openssl', ['-alpn', 'mqtt'], None, dict(tls=1, alpn='-'))
alpn_row('s_server HRR then mqtt', 'openssl', ['-alpn', 'mqtt', '-groups', 'P-256'], 'mqtt', dict(tls=1, alpn='mqtt', hrr=1))
alpn_row('gnutls picks mqtt', 'gnutls', GN + ['--alpn=mqtt'], 'x-amzn-mqtt-ca,mqtt', dict(tls=1, alpn='mqtt', echo=23))
alpn_row('gnutls fatal no overlap', 'gnutls', GN + ['--alpn=h2', '--alpn-fatal'], 'mqtt', dict(tls=0, rcvd=120))
alpn_row('gnutls non-fatal no overlap', 'gnutls', GN + ['--alpn=h2'], 'mqtt', dict(tls=1, alpn='-'))
alpn_row('gnutls no ALPN', 'gnutls', GN, 'mqtt', dict(tls=1, alpn='-'))

# ---- Mutual TLS ----
def mtls_row(name, kind, sextra, client, want, scas='cca'):
    def run():
        p = free_port()
        if kind == 'openssl': extra = ['-Verify', '2', '-verify_return_error', '-CAfile', C(scas + '.pem')] + sextra
        else: extra = ['--x509cafile', C(scas + '.pem'), '--require-client-cert', '--verify-client-cert'] + GN + sextra
        s = server(kind, p, C('leaf.pem'), C('leaf.key'), extra)
        try:
            args = LOCAL + ['--port', str(p), '--ca', C('ca.pem')]
            if client: args += ['--cert', C(client + '.pem'), '--key', C(client + '.key')]
            return driver(args)
        finally: s.kill()
    ROWS.append(('mtls ' + name, run, want))
for c, sch in (('p256', '0x0403'), ('p384', '0x0503'), ('ed', '0x0807'), ('rsa2k', '0x0804'), ('rsa4k', '0x0804')):
    mtls_row('s_server %s client' % c, 'openssl', [], c, dict(tls=1, scheme=sch, echo=23))
mtls_row('s_server leaf + intermediate', 'openssl', [], 'p256chain', dict(tls=1, scheme='0x0403', chain=2, echo=23))
for c, sch in (('p256', '0x0403'), ('rsa2k', '0x0804'), ('ed', '0x0807')):
    mtls_row('gnutls %s client' % c, 'gnutls', [], c, dict(tls=1, scheme=sch, echo=23))
mtls_row('server accepts only ECDSA+SHA384, P-256 client', 'openssl', ['-client_sigalgs', 'ECDSA+SHA384'], 'p256',
         dict(tls=1, scheme='0x0000', echo=0, rcvd=116))
mtls_row('server trusts another CA', 'openssl', [], 'p256', dict(tls=1, echo=0, rcvd=48), scas='ca')
mtls_row('server lists only ed25519, ECDSA-signed Ed25519 leaf', 'openssl', ['-client_sigalgs', 'ed25519'], 'ed',
         dict(tls=1, scheme='0x0000', emptycert=1, echo=0, rcvd=116))
mtls_row('server lists ed25519:ECDSA+SHA256', 'openssl', ['-client_sigalgs', 'ed25519:ECDSA+SHA256'], 'ed',
         dict(tls=1, scheme='0x0807', echo=23))
mtls_row('no client certificate, s_server requires one', 'openssl', [], None, dict(tls=1, emptycert=1, echo=0, rcvd=116))

# ---- Trust store loaded from PEM bundles ----
if SYSTEM:
    def trust_row(name, leaf, cas, want):
        def run():
            p = free_port(); s = server('openssl', p, C(leaf + '.pem'), C(leaf + '.key'))
            try: return driver(LOCAL + ['--port', str(p)] + sum((['--ca', x] for x in cas), []))
            finally: s.kill()
        ROWS.append(('trust ' + name, run, want))
    trust_row('system roots + test CAs, EC leaf', 'leaf', [SYSTEM, C('ca.pem'), C('rsaca.pem')],
              dict(tls=1, trust=lambda v: int(v) > 2, echo=23))
    trust_row('test CA first, then system roots', 'leaf', [C('ca.pem'), SYSTEM], dict(tls=1, echo=23))
    trust_row('system roots only, EC leaf', 'leaf', [SYSTEM], dict(tls=0, verify=8, sent=48))
    trust_row('system roots + test CAs, RSA leaf', 'rsaleaf', [SYSTEM, C('ca.pem'), C('rsaca.pem')], dict(tls=1, echo=23))
    trust_row('system roots only, RSA leaf', 'rsaleaf', [SYSTEM], dict(tls=0, verify=8, sent=48))

# ---- Server certificates refused by policy, with the trace saying why ----
def cert_row(name, leaf, want):
    def run():
        p = free_port(); s = server('openssl', p, C(leaf + '.pem'), C(leaf + '.key'))
        try: return driver(LOCAL + ['--port', str(p), '--ca', C('ca.pem')])
        finally: s.kill()
    ROWS.append(('cert ' + name, run, want))
cert_row('X.509 v1 server certificate', 'v1leaf', dict(tls=0, verify=2, sent=43, hint='v1'))
cert_row('v3 without subjectAltName', 'nosanleaf', dict(tls=0, verify=16, sent=42, hint='san'))

# ---- KeyUpdate ----
def ku_server_row(name, script, want):
    """s_server sends lines and k / K commands typed on its stdin; the client acks each line."""
    def run():
        p = free_port(); s = server('openssl', p, C('leaf.pem'), C('leaf.key'), ['-ign_eof', '-msg'], stdin=True)
        d = subprocess.Popen([os.path.join(BIN, 'tlsc_interop')] + LOCAL[:2] + ['--port', str(p), '--ca', C('ca.pem'),
                             '--serve-lines'], stdout=subprocess.PIPE, text=True,
                             env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0'))
        try:
            time.sleep(1.0)
            try:
                for x in script:
                    s.stdin.write(x + '\n'); s.stdin.flush(); time.sleep(0.4)
            except OSError:
                pass                                    # The server has gone: the driver's result says why
            out, _ = d.communicate(timeout=30)
        finally:
            s.kill(); d.kill()
        m = re.search(r'^result (.*)$', out, re.M)
        return dict(kv.split('=', 1) for kv in m.group(1).split()) if m else {'error': out[-200:]}
    ROWS.append(('keyupdate ' + name, run, want))
ku_server_row('server KeyUpdate, not requested', ['hello-a', 'k', 'hello-b', 'END'], dict(lines=3, kurcvd=1, kusent=0))
ku_server_row('server KeyUpdate requested, twice', ['hello-a', 'K', 'hello-b', 'hello-c', 'K', 'hello-d', 'END'],
              dict(lines=5, kurcvd=2, kusent=2))
ku_server_row('three server KeyUpdates in a row', ['hello-a', 'k', 'k', 'k', 'hello-b', 'END'], dict(lines=3, kurcvd=3))
def ku_client_row(name, kind):
    def run():
        p = free_port(); s = server(kind, p, C('leaf.pem'), C('leaf.key'), GN if kind == 'gnutls' else [])
        try: return driver(LOCAL[:2] + ['--port', str(p), '--ca', C('ca.pem'), '--lines', '20'], binary='tlsc_interop_ku3')
        finally: s.kill()
    ROWS.append(('keyupdate ' + name, run, dict(replies=20, kusent=lambda v: int(v) >= 6)))
ku_client_row('client rekeys every 3 records, s_server', 'openssl')
ku_client_row('client rekeys every 3 records, gnutls', 'gnutls')

# ---- Record sizes ----
def rs_server_frag():
    p = free_port(); s = server('openssl', p, C('rsa4kleaf.pem'), C('rsa4kleaf.key'), ['-max_send_frag', '512'])
    try: return driver(LOCAL + ['--port', str(p), '--ca', C('rsaca.pem')])
    finally: s.kill()
ROWS.append(('record size: server records of at most 512 bytes', rs_server_frag, dict(tls=1, echo=23)))
mtls_row('gnutls record_size_limit 512, RSA-4096 client flight split', 'gnutls', ['--recordsize=512'], 'rsa4k',
         dict(tls=1, scheme='0x0804', echo=23))

# ---- Hybrid groups (RFC 10024) per client policy, through a byte-counting relay ----
class Relay:
    """Forwards one connection from a local port to 127.0.0.1:target and records each TLS record
    as (direction 'c' or 's', content type, bytes with header), in the order the relay saw them."""
    def __init__(self, target):
        self.target, self.recs, self.lock, self.clientDone = target, [], threading.Lock(), threading.Event()
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(('127.0.0.1', 0)); self.ls.listen(1); self.ls.settimeout(60)
        self.port = self.ls.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        try:
            c, _ = self.ls.accept()
            u = socket.create_connection(('127.0.0.1', self.target))
            threading.Thread(target=self.pump, args=(u, c, 's'), daemon=True).start()
            self.pump(c, u, 'c')
        except OSError:
            pass
        finally:
            self.clientDone.set(); self.ls.close()

    def pump(self, src, dst, d):
        buf = b''
        try:
            while True:
                x = src.recv(65536)
                if not x: break
                buf += x
                while len(buf) >= 5 and len(buf) >= 5 + int.from_bytes(buf[3:5], 'big'):
                    n = 5 + int.from_bytes(buf[3:5], 'big')
                    with self.lock: self.recs.append((d, buf[0], n))
                    buf = buf[n:]
                dst.sendall(x)                          # Recorded first: the peer's answer comes after it
        except OSError:
            pass
        finally:
            try: dst.shutdown(socket.SHUT_WR)
            except OSError: pass

    def flights(self):
        """For a driver that only connects and closes: the bytes each way of the whole handshake,
        record headers included (s2c: the server's records before the client's first encrypted
        one; c2s: every client record but its closing alert, 24 bytes), and how many records
        the client's encrypted flight took."""
        self.clientDone.wait(10)
        with self.lock: recs = list(self.recs)
        cl = [(t, n) for d, t, n in recs if d == 'c']
        if not any(t == 23 for t, n in cl): return None
        if cl[-1] == (23, 24): cl = cl[:-1]
        s2c = 0
        for d, t, n in recs:
            if d == 'c' and t == 23: break
            if d == 's': s2c += n
        return dict(c2s=sum(n for t, n in cl), s2c=s2c, crecs=sum(1 for t, n in cl if t == 23))

    def wire(self):
        """The handshake up to the client's first encrypted record (its Finished): round trips
        (client plaintext handshake flights), each ClientHello, the server's plaintext handshake
        bytes (HelloRetryRequest, ServerHello), and the totals each way."""
        rtt, ch, shs, c2s, s2c, last = 0, [], 0, 0, 0, None
        self.clientDone.wait(10)                        # The driver has exited: its records are all in
        with self.lock: recs = list(self.recs)
        for d, t, n in recs:
            if d == 'c':
                c2s += n
                if t == 23: break
                if t == 22:
                    if last != 'c': rtt += 1; ch.append(0)
                    ch[-1] += n
            else:
                s2c += n
                if t == 22: shs += n
            last = d
        else:
            return None                                 # No client Finished seen
        return dict(rtt=rtt, ch1=ch[0] if ch else 0, ch2=ch[1] if len(ch) > 1 else 0, shs=shs, c2s=c2s, s2c=s2c)


PQBIN = {0: 'tlsc_interop_pq0', 1: 'tlsc_interop', 2: 'tlsc_interop_pq2', 'h256': 'tlsc_interop_h256',
         'h384': 'tlsc_interop_h384'}
WIRE = []   # (row name, wire figures)


def pq_row(name, kind, sextra, policy, want, client=None, args=(), measure=True):
    def run():
        p = free_port()
        if client: sextra2 = (['-Verify', '2', '-verify_return_error', '-CAfile', C('cca.pem')] if kind == 'openssl'
                              else ['--x509cafile', C('cca.pem'), '--require-client-cert', '--verify-client-cert'])
        else: sextra2 = []
        s = server(kind, p, C('leaf.pem'), C('leaf.key'), list(sextra) + sextra2)
        r = Relay(p)
        try:
            a = ['--host', 'localhost', '--port', str(r.port), '--ca', C('ca.pem')] + list(args)
            if client: a += ['--cert', C(client + '.pem'), '--key', C(client + '.key')]
            got = driver(a, binary=PQBIN[policy])
        finally: s.kill()
        w = r.wire()
        if measure and w is not None and got.get('tls') == '1': WIRE.append(('policy %s %s' % (policy, name), w))
        return got
    ROWS.append(('pq policy %s %s' % (policy, name), run, want))
HYB, X25519, P256, P384 = '0x11ec', '0x001d', '0x0017', '0x0018'
H256, H384 = '0x11eb', '0x11ed'
GN13 = 'NORMAL:-VERS-ALL:+VERS-TLS1.3'
PQ_SERVERS = [   # name, kind, server options, (group, hrr) at policy 0, 1, 2 (None: no common group)
    ('s_server default groups', 'openssl', [], ((X25519, 0), (HYB, 0), (HYB, 0))),
    ('s_server X25519MLKEM768 only', 'openssl', ['-groups', 'X25519MLKEM768'], (None, (HYB, 0), (HYB, 0))),
    ('s_server X25519 then X25519MLKEM768', 'openssl', ['-groups', 'X25519:X25519MLKEM768'],
     ((X25519, 0), (HYB, 0), (HYB, 0))),
    ('s_server X25519 and P-256, no PQ', 'openssl', ['-groups', 'X25519:P-256'],
     ((X25519, 0), (X25519, 0), (X25519, 1))),
    ('s_server P-384 only', 'openssl', ['-groups', 'P-384'], ((P384, 0), (P384, 0), (P384, 1))),
    ('s_server P-256 only', 'openssl', ['-groups', 'P-256'], ((P256, 1), (P256, 1), (P256, 1))),
    ('gnutls default groups, no PQ', 'gnutls', ['--priority', GN13], ((X25519, 0), (X25519, 0), (X25519, 1))),
    ('gnutls X25519MLKEM768 only', 'gnutls', ['--priority', GN13 + ':-GROUP-ALL:+GROUP-X25519-MLKEM768'],
     (None, (HYB, 0), (HYB, 0))),
    # GnuTLS 3.8.14 takes the client's first group of the two, whatever their order in the priority
    # string (openssl s_client gets its first too); 3.8.13 always took X25519
    ('gnutls X25519MLKEM768 then X25519', 'gnutls',
     ['--priority', GN13 + ':-GROUP-ALL:+GROUP-X25519-MLKEM768:+GROUP-X25519'], ((X25519, 0), (HYB, 0), (HYB, 0))),
    ('gnutls X25519 then X25519MLKEM768', 'gnutls',
     ['--priority', GN13 + ':-GROUP-ALL:+GROUP-X25519:+GROUP-X25519-MLKEM768'], ((X25519, 0), (HYB, 0), (HYB, 0))),
]
for name, kind, sextra, outcomes in PQ_SERVERS:
    for policy in (0, 1, 2):
        o = outcomes[policy]
        if o is None: want = dict(tls=0, group='0x0000', rcvd=40)       # handshake_failure (RFC 8446 4.1.1)
        else: want = dict(tls=1, group=o[0], hrr=o[1])
        pq_row(name, kind, sextra, policy, want)
for policy in (1, 2):
    pq_row('s_server X25519MLKEM768 only, Ed25519 client certificate', 'openssl', ['-groups', 'X25519MLKEM768'], policy,
           dict(tls=1, group=HYB, hrr=0, scheme='0x0807', echo=23), client='ed', args=['--echo'], measure=False)
# The NIST-curve hybrids (wip/mlkem_plan.txt 19): ECDHE first in shares and secret. Seen with
# OpenSSL 4.0.3: a group the client sent a share for is taken at once, its default groups
# included; with no share among its groups it asks, by HelloRetryRequest, for the first in the
# client's supported_groups order, not its own
NIST_SERVERS = [   # name, kind, server options, (group, hrr) for policy 1, h256 and h384 clients
    ('s_server SecP256r1MLKEM768 only', 'openssl', ['-groups', 'SecP256r1MLKEM768'],
     ((H256, 1), (H256, 0), (H256, 1))),
    ('s_server SecP384r1MLKEM1024 only', 'openssl', ['-groups', 'SecP384r1MLKEM1024'],
     ((H384, 1), (H384, 1), (H384, 0))),
    ('s_server SecP384r1MLKEM1024 then SecP256r1MLKEM768', 'openssl',
     ['-groups', 'SecP384r1MLKEM1024:SecP256r1MLKEM768'], ((H256, 1), (H256, 0), (H384, 0))),
    ('s_server default groups', 'openssl', [], ((HYB, 0), (H256, 0), (H384, 0))),
    ('gnutls SecP256r1MLKEM768 only', 'gnutls', ['--priority', GN13 + ':-GROUP-ALL:+GROUP-SECP256R1-MLKEM768'],
     ((H256, 1), (H256, 0), (H256, 1))),
    ('gnutls SecP384r1MLKEM1024 only', 'gnutls', ['--priority', GN13 + ':-GROUP-ALL:+GROUP-SECP384R1-MLKEM1024'],
     ((H384, 1), (H384, 1), (H384, 0))),
]
for name, kind, sextra, outcomes in NIST_SERVERS:
    for policy, o in zip((1, 'h256', 'h384'), outcomes):
        if policy == 1 and name == 's_server default groups': continue   # A PQ_SERVERS row already
        pq_row(name, kind, sextra, policy, dict(tls=1, group=o[0], hrr=o[1]))
pq_row('s_server X25519 only, ALPN mqtt after the HelloRetryRequest', 'openssl', ['-groups', 'X25519', '-alpn', 'mqtt'], 2,
       dict(tls=1, group=X25519, hrr=1, alpn='mqtt', echo=23), args=['--alpn', 'mqtt', '--echo'], measure=False)

# ---- ML-DSA authentication (draft-ietf-tls-mldsa; wip/mldsa_plan.txt 16) ----
ML = {44: '0x0904', 65: '0x0905', 87: '0x0906'}
MLWIRE = []   # (row name, flight figures)
def ml_row(name, kind, leaf, cas, want, sextra=(), client=None, scas=None, binary='tlsc_interop_ml', args=(),
           measure=False, ints=None, prio=''):
    """A server with certificate leaf (and key leaf.key) followed by the intermediates of file
    ints; the client trusts cas and may hold the certificate client under the server's client
    CA scas. prio is added to the gnutls priority string. A measured row only connects and
    closes, through the recording relay."""
    def run():
        p = free_port(); extra = list(sextra); cert = C(leaf + '.pem')
        if kind == 'gnutls': extra = ['--priority', GN13 + prio] + extra
        if ints and kind == 'openssl': extra += ['-cert_chain', C(ints + '.pem')]
        elif ints:                                      # gnutls-serv takes the chain in one file
            cert = C(leaf + '.served.pem')
            with open(cert, 'w') as f: f.write(open(C(leaf + '.pem')).read() + open(C(ints + '.pem')).read())
        if scas:
            extra += (['-Verify', '2', '-verify_return_error', '-CAfile', C(scas + '.pem')] if kind == 'openssl'
                      else ['--x509cafile', C(scas + '.pem'), '--require-client-cert', '--verify-client-cert'])
        elif kind == 'gnutls': extra += ['-a']          # No CertificateRequest
        s = server(kind, p, cert, C(leaf + '.key'), extra)
        r = Relay(p) if measure else None
        try:
            a = ['--host', 'localhost', '--port', str(r.port if measure else p)]
            a += sum((['--ca', C(x + '.pem')] for x in cas), [])
            a += list(args) if measure else ['--echo'] + list(args)
            if client: a += ['--cert', C(client + '.pem'), '--key', C(client + '.key')]
            got = driver(a, binary=binary)
        finally: s.kill()
        if measure:
            w = r.flights()
            if w is not None and got.get('tls') == '1': MLWIRE.append((name, w))
        return got
    ROWS.append(('mldsa ' + name, run, want))
# M1: server authentication for each set, each server
for kind, kn in (('openssl', 's_server'), ('gnutls', 'gnutls')):
    for n in (44, 65, 87):
        ml_row('%s ML-DSA-%d server' % (kn, n), kind, 'ml%dleaf' % n, ['mlca%d' % n],
               dict(tls=1, sscheme=ML[n], echo=23))
        ml_row('%s ML-DSA-%d server, leaf + intermediate' % (kn, n), kind, 'ml%dint' % n, ['mlca%d' % n],
               dict(tls=1, sscheme=ML[n], echo=23), ints='mlint%d' % n)
        ml_row('%s ML-DSA-%d server, sizes' % (kn, n), kind, 'ml%dleaf' % n, ['mlca%d' % n],
               dict(tls=1, sscheme=ML[n]), measure=True)
    ml_row('%s P-256 server, sizes' % kn, kind, 'leaf', ['ca'], dict(tls=1, sscheme='0x0403'), measure=True)
for n in (65, 87):   # The default client build (ML-DSA-65 and -87)
    ml_row('s_server ML-DSA-%d server, default client' % n, 'openssl', 'ml%dleaf' % n, ['mlca%d' % n],
           dict(tls=1, sscheme=ML[n], echo=23), binary='tlsc_interop')
ml_row('s_server ML-DSA-44 server, default client (set not built)', 'openssl', 'ml44leaf', ['mlca44'],
       dict(tls=0, rcvd=40), binary='tlsc_interop')
ml_row('s_server ML-DSA-65 server over X25519MLKEM768', 'openssl', 'ml65leaf', ['mlca65'],
       dict(tls=1, sscheme=ML[65], group=HYB, echo=23), sextra=['-groups', 'X25519MLKEM768'])
ml_row('gnutls ML-DSA-65 server over X25519MLKEM768', 'gnutls', 'ml65leaf', ['mlca65'],
       dict(tls=1, sscheme=ML[65], group=HYB, echo=23), prio=':-GROUP-ALL:+GROUP-X25519-MLKEM768')
# M2: a server holding a P-256 and an ML-DSA-65 certificate
TWO = ['-dcert', C('ml65leaf.pem'), '-dkey', C('ml65leaf.key')]
ml_row('s_server P-256 and ML-DSA-65 certificates', 'openssl', 'leaf', ['ca', 'mlca65'],
       dict(tls=1, sscheme=ML[65], echo=23), sextra=TWO)
ml_row('s_server P-256 and ML-DSA-65 certificates, client without ML-DSA', 'openssl', 'leaf', ['ca', 'mlca65'],
       dict(tls=1, sscheme='0x0403', echo=23), sextra=TWO, binary='tlsc_interop_ml0')
# M3: mixed chains; the scheme follows the leaf's key
ml_row('ML-DSA-65 leaf under a P-256 CA', 'openssl', 'ml65p256', ['ca'], dict(tls=1, sscheme=ML[65], echo=23))
ml_row('P-256 leaf under an ML-DSA-65 CA', 'openssl', 'p256ml65', ['mlca65'], dict(tls=1, sscheme='0x0403', echo=23))
ml_row('ML-DSA-65 leaf under an RSA CA', 'openssl', 'ml65rsa', ['rsaca'], dict(tls=1, sscheme=ML[65], echo=23))
# SSF_TLSC_CONFIG_MLDSA 0 takes the ML-DSA schemes out of the handshake; ssfx509 still verifies a
# certificate an ML-DSA CA signed, and s_server sends it though the client did not list the scheme
ml_row('P-256 leaf under an ML-DSA-65 CA, client without ML-DSA', 'openssl', 'p256ml65', ['mlca65'],
       dict(tls=1, sscheme='0x0403', echo=23), binary='tlsc_interop_ml0')
# M4: mutual TLS with ML-DSA client keys
for kind, kn in (('openssl', 's_server'), ('gnutls', 'gnutls')):
    for n in (44, 65, 87):
        ml_row('%s ML-DSA-%d client key (seed)' % (kn, n), kind, 'ml%dleaf' % n, ['mlca%d' % n],
               dict(tls=1, sscheme=ML[n], scheme=ML[n], echo=23), client='ml%d' % n, scas='mlcca%d' % n)
        ml_row('%s ML-DSA-%d client key, sizes' % (kn, n), kind, 'ml%dleaf' % n, ['mlca%d' % n],
               dict(tls=1, sscheme=ML[n], scheme=ML[n]), client='ml%d' % n, scas='mlcca%d' % n, measure=True)
    ml_row('%s P-256 client key, sizes' % kn, kind, 'leaf', ['ca'], dict(tls=1, scheme='0x0403'), client='p256',
           scas='cca', measure=True)
    ml_row('%s ML-DSA-65 client key (expanded key)' % kn, kind, 'leaf', ['ca'],
           dict(tls=1, scheme=ML[65], echo=23), client='ml65exp', scas='mlcca65')
    ml_row('%s ML-DSA-65 client key (both forms)' % kn, kind, 'leaf', ['ca'],
           dict(tls=1, scheme=ML[65], echo=23), client='ml65both', scas='mlcca65')
    ml_row('%s ML-DSA-65 client leaf + intermediate' % kn, kind, 'leaf', ['ca'],
           dict(tls=1, scheme=ML[65], chain=2, echo=23), client='ml65cchain', scas='mlcca65')
ml_row('s_server ML-DSA-87 client key, default client', 'openssl', 'leaf', ['ca'],
       dict(tls=1, scheme=ML[87], echo=23), client='ml87', scas='mlcca87', binary='tlsc_interop')
ml_row('s_server lists no ML-DSA scheme, ML-DSA-65 client key', 'openssl', 'leaf', ['ca'],
       dict(tls=1, scheme='0x0000', emptycert=1, echo=0, rcvd=116), sextra=['-client_sigalgs', 'ECDSA+SHA256'],
       client='ml65', scas='mlcca65')
ml_row('ML-DSA-65 client key, client verifying only (refused when set)', 'openssl', 'leaf', ['ca'],
       dict(error='setclientcert'), client='ml65', scas='mlcca65', binary='tlsc_interop_ml1')
ml_row('gnutls record_size_limit 512, ML-DSA-87 client flight split', 'gnutls', 'leaf', ['ca'],
       dict(tls=1, scheme=ML[87], echo=23), sextra=['--recordsize=512'], client='ml87', scas='mlcca87')
# M5: the options
ml_row('s_server ML-DSA-65 only, client without ML-DSA', 'openssl', 'ml65leaf', ['mlca65'], dict(tls=0, rcvd=40),
       binary='tlsc_interop_ml0')
ml_row('s_server ML-DSA-65 server, client verifying only', 'openssl', 'ml65leaf', ['mlca65'],
       dict(tls=1, sscheme=ML[65], echo=23), binary='tlsc_interop_ml1')
for kind, kn in (('openssl', 's_server'), ('gnutls', 'gnutls')):
    ml_row('%s ML-DSA-87 leaf + 2 intermediates, one-record buffer' % kn, kind, 'ml87long', ['mlca87'],
           dict(tls=0, sent=80, hint='msgsize'), ints='ml87longints')
    ml_row('%s ML-DSA-87 leaf + 2 intermediates, 24000-byte message limit' % kn, kind, 'ml87long', ['mlca87'],
           dict(tls=1, sscheme=ML[87], echo=23), ints='ml87longints', binary='tlsc_interop_mlbig')

# ---- MQTT CONNECT built by the driver, checked by a strict local stand-in ----
class Closed(Exception):
    pass


def mqtt_server(port, want_id=None, want_ka=None, max_id=65535, ack=b'\x20\x02\x00'):
    """Serves one TLS 1.3 connection on 127.0.0.1:port. Parses the CONNECT strictly (MQTT 3.1.1,
    3.1: clean session, no will, user name or password; the remaining length minimally encoded)
    and closes without CONNACK on any error or
    on a client id / keepAlive other than want_id / want_ka; answers CONNACK 2 for a client id
    longer than max_id bytes, else CONNACK 0; ack is the CONNACK's first three bytes."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(C('leaf.pem'), C('leaf.key'))
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('127.0.0.1', port)); ls.listen(1); ls.settimeout(30)

    def serve():
        try:
            c, _ = ls.accept()
            with ctx.wrap_socket(c, server_side=True) as t:
                t.settimeout(10)

                def rd(n):
                    b = b''
                    while len(b) < n:
                        x = t.recv(n - len(b))
                        if not x: raise Closed()
                        b += x
                    return b
                if rd(1) != b'\x10': return
                rl = 0
                for i in range(4):
                    d = rd(1)[0]; rl += (d & 0x7f) << (7 * i)
                    if not d & 0x80: break
                else:
                    return
                if i > 0 and d == 0: return                    # Not the minimal encoding
                body = rd(rl)
                if body[:7] != b'\x00\x04MQTT\x04' or body[7] != 0x02: return
                ka = int.from_bytes(body[8:10], 'big'); idl = int.from_bytes(body[10:12], 'big')
                cid = body[12:12 + idl]
                if len(cid) != idl or 12 + idl != rl: return
                if want_id is not None and cid != want_id.encode(): return
                if want_ka is not None and ka != want_ka: return
                t.sendall(ack + bytes([0x02 if idl > max_id else 0x00]))
                try: rd(1)
                except Exception: pass
        except Exception:
            pass
        finally:
            ls.close()
    threading.Thread(target=serve, daemon=True).start()


def mqtt_row(name, args, want, **server):
    def run():
        p = free_port(); mqtt_server(p, **server)
        return driver(['--host', 'localhost', '--port', str(p), '--ca', C('ca.pem'), '--mqtt'] + args)
    ROWS.append(('mqtt ' + name, run, want))
ID128 = 'ssf-v01-' + 'x' * 120
mqtt_row('default CONNECT', [], dict(tls=1, mqtt=1, connack=0), want_id='ssf-tlsc-interop', want_ka=60)
mqtt_row('128-byte client id, keepAlive 120', ['--client-id', ID128, '--keepalive', '120'],
         dict(tls=1, mqtt=1, connack=0), want_id=ID128, want_ka=120, max_id=128)
mqtt_row('129-byte client id refused', ['--client-id', ID128 + 'y'], dict(tls=1, mqtt=0, connack=2),
         want_id=ID128 + 'y', max_id=128)
mqtt_row('keepAlive 1300', ['--keepalive', '1300'], dict(tls=1, mqtt=1, connack=0), want_ka=1300)
mqtt_row('1-byte client id, keepAlive 0', ['--client-id', 'a', '--keepalive', '0'], dict(tls=1, connack=0),
         want_id='a', want_ka=0)
mqtt_row('closed without CONNACK', [], dict(tls=1, mqtt=0, connack=-1), want_ka=61)
mqtt_row('20000-byte client id (3-byte remaining length)', ['--client-id', 'z' * 20000], dict(tls=1, mqtt=1, connack=0),
         want_id='z' * 20000)
mqtt_row('CONNACK with session present refused', [], dict(tls=1, mqtt=0, connack=0, ackflags=1), ack=b'\x20\x02\x01')
mqtt_row('keepAlive not a number', ['--keepalive', '12x'], dict(error='mqtt-args'))

# ---- Public: test.mosquitto.org ----
if PUBLIC:
    MCA = os.path.join(CACHE, 'mosquitto.org.crt')
    def pub(port, args):
        return lambda: driver(['--host', 'test.mosquitto.org', '--port', str(port), '--mqtt'] + args, timeout=90)
    if SYSTEM:
        ROWS.append(('public 8886 Let\'s Encrypt, system roots, MQTT', pub(8886, ['--ca', SYSTEM]), dict(tls=1, mqtt=1)))
    ROWS.append(('public 8883 X.509 v1 server certificate refused (punch list)', pub(8883, ['--ca', MCA]),
                 dict(tls=0, verify=2, sent=43, hint='v1')))
    for k, sch in (('p256', '0x0403'), ('rsa2k', '0x0804')):
        ROWS.append(('public 8884 mutual TLS, %s client (server unauthenticated: v1 certificate)' % k,
                     pub(8884, ['--unauth', '--cert', os.path.join(CACHE, k + '.crt'), '--key', os.path.join(CACHE, k + '.key')]),
                     dict(tls=1, scheme=sch, mqtt=1)))
    ROWS.append(('public 8884 no client certificate', pub(8884, ['--unauth']), dict(tls=1, mqtt=0, rcvd=116)))
    ROWS.append(('public 8884 client certificate from another CA',
                 pub(8884, ['--unauth', '--cert', C('p256.pem'), '--key', C('p256.key')]), dict(tls=1, mqtt=0, rcvd=48)))
    # Public X25519MLKEM768 deployments (U32): a verified bare handshake; the group is recorded, not
    # asserted, since a public server may change it
    if SYSTEM:
        for h in ('pq.cloudflareresearch.com', 'www.google.com'):
            ROWS.append(('public %s 443 handshake, group recorded' % h,
                         (lambda h=h: driver(['--host', h, '--port', '443', '--ca', SYSTEM], timeout=90)), dict(tls=1)))

# ---- AWS IoT Core (AWSPROV-V01): needs aws-setup.sh first; nothing here is committed ----
if AWS:
    AD = os.environ.get('SSF_AWS_DIR', os.path.join(CACHE, 'aws'))
    with open(os.path.join(AD, 'endpoint.txt')) as f: EP = f.read().strip()
    A = lambda n: os.path.join(AD, n)
    RID = 'ssf-v01-%08x' % random.getrandbits(32)          # The policy allows ssf-v01-* only

    def aws(port, args, cas=('AmazonRootCA1.pem', 'AmazonRootCA3.pem'), cert=True):
        a = ['--host', EP, '--port', str(port), '--mqtt'] + sum((['--ca', A(c)] for c in cas), [])
        if cert: a += ['--cert', A('device.pem'), '--key', A('device.key')]
        return lambda: driver(a + args, timeout=90)
    def roots():
        one = aws(8883, ['--client-id', RID + '-r1'], cas=('AmazonRootCA1.pem',))()
        three = aws(8883, ['--client-id', RID + '-r3'], cas=('AmazonRootCA3.pem',))()
        return dict(roots='%s%s' % (one.get('tls', '0'), three.get('tls', '0')), ca1=one.get('tls'),
                    ca3=three.get('tls'), suite=one.get('suite'), verify1=one.get('verify'),
                    verify3=three.get('verify'))
    KA = ['--keepalive', '120']
    ROWS.append(('aws 8883 TLS 1.3, MQTT CONNACK', aws(8883, ['--client-id', RID + '-a'] + KA),
                 dict(tls=1, connack=0)))
    ROWS.append(('aws 443 ALPN x-amzn-mqtt-ca, MQTT CONNACK',
                 aws(443, ['--alpn', 'x-amzn-mqtt-ca', '--client-id', RID + '-b'] + KA),
                 dict(tls=1, alpn='x-amzn-mqtt-ca', connack=0)))
    ROWS.append(('aws 443 without ALPN', aws(443, ['--client-id', RID + '-c'] + KA), None))
    ROWS.append(('aws 8883 128-byte client id', aws(8883, ['--client-id', (RID + '-').ljust(128, 'x')] + KA),
                 dict(tls=1, connack=0)))
    ROWS.append(('aws 8883 129-byte client id', aws(8883, ['--client-id', (RID + '-').ljust(129, 'x')] + KA), None))
    ROWS.append(('aws 8883 keepAlive 10', aws(8883, ['--client-id', RID + '-k10', '--keepalive', '10']), None))
    ROWS.append(('aws 8883 keepAlive 1300', aws(8883, ['--client-id', RID + '-k1300', '--keepalive', '1300']), None))
    ROWS.append(('aws 8883 no client certificate', aws(8883, ['--client-id', RID + '-n'] + KA, cert=False), None))
    ROWS.append(('aws 8883 exactly one Amazon root verifies the chain', roots,
                 dict(roots=re.compile('10|01'))))


def main():
    passed = failed = seen = 0
    unexpected = []
    for name, run, want in ROWS:
        if ONLY and ONLY not in name: continue
        try: got = run()
        except Exception as e: got = {'error': str(e)}
        if name.startswith('aws ') or name.startswith('public '):
            print('%s %s: %s' % ('SEEN' if want is None else name.split()[0].upper().ljust(4), name, ' '.join(
                '%s=%s' % (k, got[k]) for k in ('tls', 'suite', 'group', 'hrr', 'alpn', 'mqtt', 'connack', 'sent',
                                                'rcvd', 'verify', 'roots', 'ca1', 'ca3', 'verify1', 'verify3', 'error')
                if k in got)))
        if want is None:                    # Recorded only: passes unless the row itself broke
            ok = 'error' not in got; seen += ok
        else:
            ok = check(got, want)
        if EXPECT_FAIL_SCHEME:               # Must fail exactly when either side signed with ML-DSA
            should = not ({got.get('scheme'), got.get('sscheme')} & set(ML.values()))
            if ok != should: unexpected.append(name); print('UNEXPECTED %s: %s' % ('pass' if ok else 'failure', name))
            passed += ok; failed += not ok
            continue
        if EXPECT_FAIL_GROUP:                # Must fail exactly when the client reports the group
            should = got.get('group') not in EXPECT_FAIL_GROUP.split(',')
            if ok != should: unexpected.append(name); print('UNEXPECTED %s: %s' % ('pass' if ok else 'failure', name))
            passed += ok; failed += not ok
            continue
        if EXPECT_FAIL:
            should = EXPECT_FAIL not in name
            if ok != should: unexpected.append(name); print('UNEXPECTED %s: %s' % ('pass' if ok else 'failure', name))
            passed += ok; failed += not ok
            continue
        if ok: passed += 1
        else:
            failed += 1
            print('FAIL %s\n     got  %s\n     want %s' % (name, ' '.join('%s=%s' % x for x in sorted(got.items())),
                                                         ' '.join('%s=%s' % (k, getattr(v, 'pattern', v)) for k, v in want.items())))
    if WIRE and not SELF_TEST:
        print('handshake bytes to the client Finished (rtt: ClientHello flights; ch1/ch2: ClientHellos; shs: HRR + '
              'ServerHello; c2s/s2c: totals each way, record headers included)')
        for n, w in WIRE:
            print('  %-70s rtt=%d ch1=%d ch2=%d shs=%d c2s=%d s2c=%d' % (n, w['rtt'], w['ch1'], w['ch2'], w['shs'],
                                                                     w['c2s'], w['s2c']))
    if MLWIRE and not SELF_TEST:
        print('handshake bytes, ML-DSA rows (s2c: the server flight; c2s: the ClientHello and the client flight; '
              'crecs: records of the client flight; record headers included)')
        for n, w in MLWIRE:
            print('  %-50s s2c=%d c2s=%d crecs=%d' % (n, w['s2c'], w['c2s'], w['crecs']))
    if SELF_TEST:
        print('self-test: %d rows failed, %d passed; %s' % (failed, passed, 'OK' if not unexpected else 'NOT OK'))
        return 0 if (not unexpected and failed > 0) else 1
    print('interop: %d passed, %d failed of %d%s%s' % (passed, failed, passed + failed,
          ' (%d of the passes only recorded what the server did)' % seen if seen else '',
          '' if SYSTEM else ' (no system CA bundle: trust rows skipped)'))
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
