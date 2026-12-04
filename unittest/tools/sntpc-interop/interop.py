#!/usr/bin/env python3
"""SNTP client (ssfsntpc) interop regression set: runs sntpc_interop (and the ssfsntpc.md Example
built by run.sh) against servers on 127.0.0.1: a private chronyd (unprivileged, never touching
the clock, serving the host clock as stratum 8), a second one rate-limited to send Kiss-o'-Death
RATE, and a Python NTP responder scripted per row (any reply bytes, several datagrams, replies
from another port, silence, and checks of every request the client sent). Every row states its
expected outcome. Normally started by run.sh, which builds the driver.

  interop.py BIN_DIR [--public] [--only TEXT] [--verbose] [--expect-fail TEXT]

--public adds the rows against public NTP services (SNTPC-V02): one query to each of
pool.ntp.org, time.cloudflare.com, time.nist.gov and time.google.com, and a failover row (a
second Cloudflare query at least 4 s after the first). A row whose name does not resolve is
skipped; a row that fails is checked with one plain SNTP query from Python to the same name,
and skipped (SKIP, exit status 2) if that gets no answer either, so network trouble (UDP 123
blocked) is never mistaken for a pass or for a client bug. Not to be run in a loop.

--verbose shows what every row saw, not only the failing ones.

--expect-fail is the self-test: rows whose name contains TEXT must fail and all others pass.
"""
import os, re, socket, struct, subprocess, sys, tempfile, threading, time

BIN = sys.argv[1]
OPTS = sys.argv[2:]
ONLY = OPTS[OPTS.index('--only') + 1] if '--only' in OPTS else None
VERBOSE = '--verbose' in OPTS
EXPECT_FAIL = OPTS[OPTS.index('--expect-fail') + 1] if '--expect-fail' in OPTS else None
PUBLIC = '--public' in OPTS

NTP_UNIX = 2208988800


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]; s.close(); return p


def udp_bound(port):
    """True if a UDP socket is bound to 127.0.0.1:port (from /proc/net/udp)."""
    with open('/proc/net/udp') as f:
        for line in f.readlines()[1:]:
            local = line.split()[1]
            if local == '0100007F:%04X' % port: return True
    return False


def ntp(unix):
    """Unix seconds (float) as a 64-bit NTP timestamp (era 0 value: seconds modulo 2^32)."""
    sec = int(unix); frac = int((unix - sec) * (1 << 32))
    return (((sec + NTP_UNIX) & 0xffffffff) << 32) | frac


# ---- chronyd ----
class Chrony:
    """A private chronyd on 127.0.0.1: -U (no root), -x (never sets the clock), local stratum 8."""

    def __init__(self, extra=''):
        self.dir = tempfile.mkdtemp(prefix='sntpc-chrony-')
        self.port = free_udp_port()
        conf = os.path.join(self.dir, 'chrony.conf')
        with open(conf, 'w') as f:
            f.write('port %d\nbindaddress 127.0.0.1\ncmdport 0\nlocal stratum 8\nallow 127.0.0.1\n'
                    'pidfile %s/chronyd.pid\n%s\n' % (self.port, self.dir, extra))
        self.proc = subprocess.Popen(['chronyd', '-d', '-U', '-x', '-f', conf],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.time() + 5
        while not udp_bound(self.port):
            if time.time() > end or self.proc.poll() is not None:
                raise RuntimeError('chronyd did not start')
            time.sleep(0.05)

    def stop(self):
        self.proc.terminate()
        try: self.proc.wait(5)
        except subprocess.TimeoutExpired: self.proc.kill()


# ---- The scripted responder ----
def packet(req, li=0, vn=4, mode=4, stratum=2, poll=0, prec=-20, rdelay=0x100, rdisp=0x100,
           refid=b'GPS\0', origin=None, t2=None, t3=None, ahead=0.0, extra=b''):
    """A reply to the request req; T2 and T3 the responder's clock (+ ahead s) unless given."""
    now = time.time() + ahead
    t2 = ntp(now) if t2 is None else t2
    t3 = ntp(time.time() + ahead) if t3 is None else t3
    origin = struct.unpack('>Q', req[40:48])[0] if origin is None else origin
    return (bytes([(li << 6) | (vn << 3) | mode, stratum, poll, prec & 0xff]) +
            struct.pack('>II', rdelay, rdisp) + refid + struct.pack('>QQQQ', 0, origin, t2, t3) + extra)


class Responder:
    """An NTP server on 127.0.0.1 answering each request with script(req, idx): a list of
    datagrams (bytes, or ('other', bytes) to send from another socket). It checks every request
    (48 bytes, LI 0, VN 4, mode 3, zero but for a nonzero transmit timestamp) and records the
    nonces and source ports."""

    def __init__(self, script):
        self.script = script
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0)); self.sock.settimeout(0.05)
        self.other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.other.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.obs = {'requests': 0, 'bad_requests': 0}
        self.nonces, self.ports = [], []
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True); self.thread.start()

    def _serve(self):
        while self.running:
            try: req, addr = self.sock.recvfrom(2048)
            except socket.timeout: continue
            idx = self.obs['requests']; self.obs['requests'] += 1
            ok = (len(req) == 48 and req[0] == 0x23 and req[1:40] == bytes(39) and req[40:48] != bytes(8))
            if not ok: self.obs['bad_requests'] += 1
            self.nonces.append(req[40:48]); self.ports.append(addr[1])
            try:
                for d in self.script(req, idx):
                    if isinstance(d, tuple): self.other.sendto(d[1], addr)
                    else: self.sock.sendto(d, addr)
            except Exception as e:
                self.obs['script_error'] = repr(e)

    def stop(self):
        self.running = False; self.thread.join()
        self.sock.close(); self.other.close()
        self.obs['distinct_nonces'] = len(set(self.nonces)) == len(self.nonces)
        self.obs['distinct_ports'] = len(set(self.ports)) == len(self.ports)
        return self.obs


# ---- The driver ----
def driver(args, binary='sntpc_interop', timeout=60, env=None):
    """Runs a driver; returns: times (count), events (NAME:server, in order, without STOPPED),
    stopped, states (each run's state before Stop), the first time's fields (server, stratum, leap,
    refid, delay_ms, unc_ms, offset_ms, year, ms), ev_ms (ms of the first event), example lines."""
    try:
        p = subprocess.run([os.path.join(BIN, binary)] + args, capture_output=True, text=True,
                           timeout=timeout, env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0', **(env or {})))
    except subprocess.TimeoutExpired:
        return {'error': 'timeout'}
    got, events, states, times = {}, [], [], []
    stopped = 0
    for ln in p.stdout.splitlines():
        w = ln.split()
        if not w: continue
        kv = dict(x.split('=', 1) for x in w[1:] if '=' in x)
        if w[0] == 'time':
            times.append(kv)
        elif w[0] == 'event':
            name = w[2]
            if name == 'STOPPED': stopped += 1; continue
            events.append('%s:%s' % (name, kv['server']))
            got.setdefault('ev_ms', int(kv['ms']))
        elif w[0] == 'end':
            states.append(kv['state'])
        elif w[0] == 'example':
            got.update(kv)
        elif w[0] == 'error':
            got['error'] = ln
    if times:
        got.update((k, times[0][k]) for k in ('server', 'stratum', 'leap', 'refid', 'year'))
        got.update((k, float(times[0][k])) for k in ('delay_ms', 'unc_ms', 'offset_ms'))
        got['time_ms'] = int(times[0]['ms'])
    got.update(times=len(times), events=','.join(events), stopped=stopped, states=','.join(states))
    if p.returncode != 0: got['exit'] = str(p.returncode)
    if p.returncode < 0 or 'ERROR: AddressSanitizer' in p.stderr or 'runtime error' in p.stderr \
            or 'SSF Assertion' in p.stdout + p.stderr:
        got['crash'] = (p.stdout + p.stderr).strip()[-300:]
    return got


def check(got, want):
    """want: {field: value, compiled regex, or callable}; a crash, an exit status, a driver error or
    an exception in a responder script always fails."""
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
CHRONY = {}  # 'plain' / 'rate': the running instances


def row(name, scripts, args, want, srv_want=None):
    """A row against scripted responders (None: a closed port, 'chrony' / 'rate': chronyd), in
    server order; the first responder's observations come back as srv_<name>."""
    def run():
        resp, servers = [], []
        try:
            for s in scripts:
                if s is None: servers.append('127.0.0.1:%d' % free_udp_port())
                elif s in CHRONY: servers.append('127.0.0.1:%d' % CHRONY[s].port)
                else:
                    r = Responder(s); resp.append(r); servers.append('127.0.0.1:%d' % r.port)
            a = sum((['--server', x] for x in servers), []) + args
            got = driver(a)
        finally:
            obs = [r.stop() for r in resp]
        if obs: got.update(('srv_' + k, v) for k, v in obs[0].items())
        return got
    w = dict(want); w.update(('srv_' + k, v) for k, v in (srv_want or {}).items())
    ROWS.append((name, run, w))


def reply(**kw):
    return lambda req, idx: [packet(req, **kw)]


SILENT = lambda req, idx: []
near = lambda lim: (lambda v: abs(float(v)) < lim)
OK_TIME = dict(times=1, events='', states='WAIT_POLL', stopped=1)
FAILED = lambda ev: dict(times=0, events=ev + ':0,ALL_SERVERS_FAILED:0', states='WAIT_RETRY')

# ---- chrony: a real NTP server ----
row('chrony_ip', ['chrony'], [], dict(OK_TIME, stratum=8, leap=0, refid='7f7f0101', year=re.compile(r'20\d\d'),
    offset_ms=near(50), delay_ms=near(50), unc_ms=near(50)))
row('chrony_runs', ['chrony'], ['--runs', '3'], dict(times=3, events='', states='WAIT_POLL,WAIT_POLL,WAIT_POLL', stopped=3))
row('chrony_failover', [SILENT, 'chrony'], ['--reply-ms', '300'],
    dict(times=1, events='SERVER_NO_REPLY:0', server=1, stratum=8, offset_ms=near(50),
         time_ms=lambda v: 300 <= int(v) < 1000))
ROWS.append(('chrony_localhost', lambda: driver(['--server', 'localhost:%d' % CHRONY['chrony'].port]),
             dict(OK_TIME, stratum=8, offset_ms=near(50))))
# Rate-limited chronyd (one response per 8 s, burst 1): runs back to back exceed the limit; an
# over-limit request gets RATE with probability 1/2, a time with 1/16, else nothing (NO_REPLY);
# 23 over-limit runs all miss RATE with probability 2^-23
ROWS.append(('chrony_kod_rate', lambda: driver(['--server', '127.0.0.1:%d' % CHRONY['rate'].port,
                                                '--runs', '24', '--reply-ms', '100', '--until', 'none',
                                                '--total-ms', '150']),
             dict(events=lambda e: 'SERVER_KOD_RATE:0' in e and set(e.split(',')) <= {
                 'SERVER_KOD_RATE:0', 'SERVER_NO_REPLY:0', 'ALL_SERVERS_FAILED:0'},
                  times=lambda t: int(t) >= 1, stopped=24)))

# ---- reply: good replies from the responder ----
row('reply_good', [reply(stratum=2, refid=b'GPS\0')], [], dict(OK_TIME, server=0, stratum=2, leap=0,
    refid='47505300', offset_ms=near(50)), srv_want=dict(requests=1, bad_requests=0))
row('reply_ntpv3', [reply(vn=3)], [], dict(OK_TIME, offset_ms=near(50)))
row('reply_extension', [reply(extra=bytes(20))], [], dict(OK_TIME, offset_ms=near(50)))
row('reply_era1', [reply(t2=ntp(2208988800 + 5), t3=ntp(2208988800 + 5))], [], dict(OK_TIME, year=2040))
row('reply_leap1', [reply(li=1)], [], dict(OK_TIME, leap=1))
row('reply_leap2', [reply(li=2)], [], dict(OK_TIME, leap=2))
row('reply_ahead', [reply(ahead=3600.0)], [], dict(OK_TIME, offset_ms=lambda v: abs(float(v) - 3600000) < 50))
row('reply_duplicate', [lambda req, idx: [packet(req), packet(req)]], ['--until', 'none', '--total-ms', '300'],
    dict(OK_TIME))

# ---- refuse: replies the client must refuse ----
row('refuse_kod_deny', [reply(stratum=0, li=3, refid=b'DENY')], ['--until', 'disabled'],
    dict(times=0, events='SERVER_KOD_DENY:0,ALL_SERVERS_DISABLED:0', states='DISABLED'))
row('refuse_kod_rstr', [reply(stratum=0, li=3, refid=b'RSTR')], ['--until', 'disabled'],
    dict(times=0, events='SERVER_KOD_RSTR:0,ALL_SERVERS_DISABLED:0', states='DISABLED'))
row('refuse_kod_rate', [reply(stratum=0, li=3, refid=b'RATE')], ['--until', 'none', '--total-ms', '300'],
    dict(times=0, events='SERVER_KOD_RATE:0', states='WAIT_POLL'), srv_want=dict(requests=1))
row('refuse_kod_other', [reply(stratum=0, li=3, refid=b'INIT')], ['--until', 'failed'], FAILED('SERVER_BAD_REPLY'))
row('refuse_li3', [reply(li=3)], ['--until', 'failed'], FAILED('SERVER_BAD_REPLY'))
row('refuse_stratum16', [reply(stratum=16)], ['--until', 'failed'], FAILED('SERVER_BAD_REPLY'))
row('refuse_t2_zero', [reply(t2=0)], ['--until', 'failed'], FAILED('SERVER_BAD_REPLY'))
row('refuse_t3_before_t2', [lambda req, idx: [packet(req, t2=ntp(time.time()), t3=ntp(time.time() - 1))]],
    ['--until', 'failed'], FAILED('SERVER_BAD_REPLY'))
row('refuse_dispersion', [reply(rdisp=2 << 16)], ['--until', 'failed'], FAILED('SERVER_BAD_REPLY'))
row('refuse_server_interval', [lambda req, idx: [packet(req, t2=ntp(time.time() - 2), t3=ntp(time.time()))]],
    ['--until', 'failed'], FAILED('SERVER_BAD_REPLY'))

# ---- discard: datagrams that must not fail the query (the real reply follows) ----
row('discard_short', [lambda req, idx: [packet(req)[:20], packet(req)]], [], dict(OK_TIME))
row('discard_client_mode', [lambda req, idx: [packet(req, mode=3, stratum=3), packet(req)]], [],
    dict(OK_TIME, stratum=2))
row('discard_origin_wrong', [lambda req, idx: [packet(req, origin=0x1234, stratum=3), packet(req)]], [],
    dict(OK_TIME, stratum=2))
row('discard_other_port', [lambda req, idx: [('other', packet(req, stratum=3)), packet(req)]], [],
    dict(OK_TIME, stratum=2))
row('discard_origin_only', [lambda req, idx: [packet(req, origin=0x1234)]], ['--reply-ms', '400', '--until', 'failed'],
    dict(FAILED('SERVER_NO_REPLY'), ev_ms=lambda v: 400 <= int(v) < 900))
row('discard_other_port_only', [lambda req, idx: [('other', packet(req))]], ['--reply-ms', '400', '--until', 'failed'],
    dict(FAILED('SERVER_NO_REPLY'), ev_ms=lambda v: 400 <= int(v) < 900))

# ---- network: real socket behavior and failover ----
row('network_icmp_unreachable', [None], ['--reply-ms', '2000', '--until', 'failed'],
    dict(FAILED('SERVER_NO_REPLY'), ev_ms=lambda v: int(v) < 200))
row('network_silent', [SILENT], ['--reply-ms', '400', '--until', 'failed'],
    dict(FAILED('SERVER_NO_REPLY'), ev_ms=lambda v: 400 <= int(v) < 900), srv_want=dict(requests=1))
row('network_failover_three', [None, SILENT, reply(stratum=0, li=3, refid=b'INIT')],
    ['--reply-ms', '300', '--until', 'failed'],
    dict(times=0, events='SERVER_NO_REPLY:0,SERVER_NO_REPLY:1,SERVER_BAD_REPLY:2,ALL_SERVERS_FAILED:2',
         states='WAIT_RETRY'))
row('network_failover_to_good', [None, reply(stratum=0, li=3, refid=b'DENY'), reply(stratum=5)], [],
    dict(times=1, events='SERVER_NO_REPLY:0,SERVER_KOD_DENY:1', server=2, stratum=5))
row('network_deny_all', [reply(stratum=0, li=3, refid=b'DENY')] * 3, ['--until', 'disabled'],
    dict(times=0, events='SERVER_KOD_DENY:0,SERVER_KOD_DENY:1,SERVER_KOD_DENY:2,ALL_SERVERS_DISABLED:2',
         states='DISABLED'))


def localhost_row():
    r = Responder(reply(stratum=4))
    try: got = driver(['--server', 'localhost:%d' % r.port])
    finally: r.stop()
    return got


ROWS.append(('network_localhost', localhost_row, dict(OK_TIME, stratum=4)))

# ---- request: what the client sends ----
row('request_format', [reply()], ['--runs', '4'], dict(times=4, stopped=4),
    srv_want=dict(requests=4, bad_requests=0, distinct_nonces=True, distinct_ports=True))

# ---- docs: the ssfsntpc.md Example against chronyd (ssfrtc set to the nearest second) ----
ROWS.append(('docs_example', lambda: driver([], binary='doc_example', env={'DOC_PORT': str(CHRONY['chrony'].port)}),
             dict(rtc_offset_ms=near(560), times=0)))


# ---- public: real NTP services over the internet (--public; U34..U36) ----
def host_synced():
    """True if the host clock is NTP-synchronized (timedatectl), so offsets can be judged."""
    try:
        out = subprocess.run(['timedatectl', 'show', '-p', 'NTPSynchronized'], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.strip() == 'NTPSynchronized=yes'


def sntp_answers(host):
    """One plain SNTP query from Python (not the client): True if a mode-4 reply with our origin
    comes back within 2 s."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        nonce = os.urandom(8)
        s.sendto(bytes([0x23]) + bytes(39) + nonce, (host, 123))
        while True:
            r, _ = s.recvfrom(1024)
            if len(r) >= 48 and (r[0] & 7) == 4 and r[24:32] == nonce: return True
    except OSError:
        return False
    finally:
        s.close()


LAST_QUERY = {}     # name: time.monotonic() of the last query a row sent it
SYNCED = []         # [host_synced()], once per run


def public_row(name, hosts, want):
    """A row against public servers (hosts: names or addresses, in server order); the offset is
    judged only when the host clock is synchronized (U35)."""
    def run():
        for h in hosts:
            try: socket.getaddrinfo(h, 123, socket.AF_INET, socket.SOCK_DGRAM)
            except OSError as e: return {'skip': '%s does not resolve (%s)' % (h, e)}
        for h in hosts:     # NIST and the Pool: at least 4 s between queries to one name
            wait = LAST_QUERY.get(h, -1e9) + 4.5 - time.monotonic()
            if wait > 0: time.sleep(wait)
        got = driver(sum((['--server', '%s:123' % h] for h in hosts), []) +
                     ['--reply-ms', '2000', '--resolve-ms', '3000', '--total-ms', '10000'])
        for h in hosts: LAST_QUERY[h] = time.monotonic()
        if not SYNCED: SYNCED.append(host_synced())
        if 'offset_ms' in got:
            if SYNCED[0]: got['offset_ok'] = abs(got['offset_ms']) <= 50 + got['unc_ms']
            else: got['offset_ok'] = 'unjudged'; got['note'] = 'host clock not synchronized'
        if not check(got, want):
            named = [h for h in hosts if not re.fullmatch(r'[\d.]+', h)]
            if not any(sntp_answers(h) for h in named):
                return {'skip': 'no SNTP answer to Python either from %s: the network' % ','.join(named)}
        return got
    w = dict(want, offset_ok=lambda v: v is True or v == 'unjudged', stratum=lambda v: 1 <= int(v) <= 15,
             leap=lambda v: int(v) <= 2, year=lambda v: int(v) >= 2026, delay_ms=lambda v: 0 <= v < 1000,
             unc_ms=lambda v: 0 <= v < 1000)
    ROWS.append((name, run, w))


PUBLIC_OK = dict(times=1, events='', states='WAIT_POLL', stopped=1, server=0)
public_row('public_pool', ['pool.ntp.org'], PUBLIC_OK)
public_row('public_cloudflare', ['time.cloudflare.com'], PUBLIC_OK)
public_row('public_nist', ['time.nist.gov'], PUBLIC_OK)
public_row('public_google', ['time.google.com'], PUBLIC_OK)
# 192.0.2.1 is TEST-NET-1 (never answers): NO_REPLY at the 2 s reply timeout, then Cloudflare
public_row('public_failover', ['192.0.2.1', 'time.cloudflare.com'],
           dict(PUBLIC_OK, events='SERVER_NO_REPLY:0', server=1, time_ms=lambda v: 2000 <= int(v) < 5000))


def main():
    passed = failed = skipped = 0
    unexpected = []
    CHRONY['chrony'] = Chrony()
    CHRONY['rate'] = Chrony('ratelimit interval 3 burst 1 leak 4 kod 1')
    try:
        for name, run, want in ROWS:
            if ONLY and ONLY not in name: continue
            if name.startswith('public_') and not PUBLIC: continue
            if name == 'docs_example' and not os.path.exists(os.path.join(BIN, 'doc_example')): continue
            try: got = run()
            except Exception as e: got = {'error': '%s: %s' % (type(e).__name__, e)}
            if 'skip' in got:
                skipped += 1; print('SKIP %s: %s' % (name, got['skip'])); sys.stdout.flush(); continue
            ok = check(got, want)
            if EXPECT_FAIL:
                should = EXPECT_FAIL not in name
                if ok != should: unexpected.append(name); print('UNEXPECTED %s: %s' % ('pass' if ok else 'failure', name))
                passed += ok; failed += not ok
                continue
            if ok:
                passed += 1; print('PASS', name)
                if VERBOSE: print('     got  ' + ' '.join('%s=%s' % (k, got[k]) for k in sorted(got)))
            else:
                failed += 1
                show = lambda v: getattr(v, 'pattern', getattr(v, '__name__', v))
                print('FAIL %s\n     got  %s\n     want %s' % (name, ' '.join('%s=%s' % (k, got[k]) for k in sorted(got)),
                      ' '.join('%s=%s' % (k, show(v)) for k, v in want.items())))
            sys.stdout.flush()
    finally:
        for c in CHRONY.values(): c.stop()
    if EXPECT_FAIL:
        print('self-test: %d rows failed, %d passed; %s' % (failed, passed, 'OK' if not unexpected else 'NOT OK'))
        return 0 if (not unexpected and failed > 0) else 1
    print('interop: %d passed, %d failed of %d%s' % (passed, failed, passed + failed,
          ', %d skipped' % skipped if skipped else ''))
    return 1 if failed else (2 if skipped else 0)


if __name__ == '__main__':
    sys.exit(main())
