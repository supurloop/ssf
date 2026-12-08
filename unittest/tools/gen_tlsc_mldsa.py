#!/usr/bin/env python3
"""Writes unittest/_net/ssftlsc_ut_mldsa.h: TLS 1.3 handshake traces with ML-DSA certificates.

    python3 -I unittest/tools/gen_tlsc_mldsa.py

For each ML-DSA parameter set, under its switch (wip/mldsa_plan.txt 15.4): a self-signed root (the
trust anchor), an intermediate, a server leaf (subjectAltName "server") and a client leaf, all
of the set; a ServerHello selecting X25519 and the protected server flight EncryptedExtensions,
CertificateRequest (signature_algorithms: the three ML-DSA schemes, then ecdsa_secp256r1_sha256),
Certificate (leaf, intermediate), CertificateVerify (the set's scheme, draft-ietf-tls-mldsa-06)
and Finished, cut into records of 2^14 bytes as a server does; the four traffic secrets; the
client leaf and its key seed. One ClientHello (X25519 share, the ML-DSA schemes first) serves
every trace. ML-DSA-44 and ML-DSA-87 run TLS_AES_128_GCM_SHA256, ML-DSA-65
TLS_AES_256_GCM_SHA384. For ML-DSA-87 there is also a long trace whose Certificate carries the
leaf and two intermediates, for a build whose SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG holds it.

The unit test injects the ClientHello and X25519 key, replays the records, checks the secrets,
and checks the client's own flight (its ML-DSA signature is hedged) by verifying it.

Oracles (black boxes, wip/mldsa_plan.txt P01): the openssl command line tool (3.5 or later) makes
the keys from fixed seeds, the certificates and the CertificateVerify signature (all signed
deterministically, so a rerun writes the same header), verifies the chains and the signature,
and computes the X25519 secret; pyca/cryptography supplies AES-GCM for the records. The key
schedule and record protection are those of gen_tlsc_x25519mlkem768.py, loaded by file path
with gen_x509_mldsa.py because -I leaves the script directory off sys.path.
"""
import hashlib
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


X = load('gen_x509_mldsa')
T = load('gen_tlsc_x25519mlkem768')

OUT = os.path.join(HERE, '..', '_net', 'ssftlsc_ut_mldsa.h')
SCHEME = {44: 0x0904, 65: 0x0905, 87: 0x0906}
SUITE = {44: 0x1301, 65: 0x1302, 87: 0x1301}
HASHES = {0x1301: (hashlib.sha256, 16), 0x1302: (hashlib.sha384, 32)}
RECORD = 16384
CLIENT_RANDOM = bytes((0x30 + i) & 0xFF for i in range(32))
SESSION_ID = bytes((0xD0 + i) & 0xFF for i in range(32))
CLIENT_X25519 = bytes((0x41 + i) & 0xFF for i in range(32))
SERVER_RANDOM = bytes((0xA1 + i) & 0xFF for i in range(32))
SERVER_X25519 = bytes((0xC1 + i) & 0xFF for i in range(32))
DET = ('-sigopt', 'deterministic:1')


def die(msg): sys.exit('gen_tlsc_mldsa: ' + msg)


def seed(n, who):
    """The fixed 32-byte key seed of a certificate's key."""
    return hashlib.sha256(b'SSF ssftlsc ML-DSA-%d %s' % (n, who.encode())).digest()


def make_key(d, n, who):
    key = os.path.join(d, '%s%d.key' % (who, n))
    X.openssl('genpkey', '-algorithm', 'ML-DSA-%d' % n, '-pkeyopt',
              'hexseed:' + seed(n, who).hex(), '-out', key)
    return key


def make_cert(d, n, who, cn, exts, ca=None, serial=1):
    """(key file, certificate file) of who, self-signed or issued by ca = (key, certificate)."""
    key = make_key(d, n, who)
    crt, cnf = os.path.join(d, '%s%d.pem' % (who, n)), os.path.join(d, '%s%d.cnf' % (who, n))
    open(cnf, 'w').write(exts)
    subj = '/O=SSF Test/CN=' + cn
    dates = ('-not_before', X.NOT_BEFORE, '-not_after', X.NOT_AFTER)
    if ca is None:
        X.openssl('req', '-x509', '-new', '-key', key, '-subj', subj, '-set_serial',
                  str(serial), '-out', crt, *dates, *DET, '-addext', exts.split('\n')[0],
                  '-addext', exts.split('\n')[1])
    else:
        csr = os.path.join(d, '%s%d.csr' % (who, n))
        X.openssl('req', '-new', '-key', key, '-subj', subj, '-out', csr, *DET)
        X.openssl('x509', '-req', '-in', csr, '-CA', ca[1], '-CAkey', ca[0], '-set_serial',
                  str(serial), '-out', crt, '-extfile', cnf, *dates, *DET)
    return key, crt


CA_EXT = 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
SRV_EXT = ('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
           'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:server\n')
CLI_EXT = ('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
           'extendedKeyUsage=clientAuth\n')


def client_hello(x_pub):
    groups = T.u16(0x001D)
    sigs = b''.join(T.u16(s) for s in (0x0904, 0x0905, 0x0906, 0x0403, 0x0503, 0x0804, 0x0805,
                                       0x0401, 0x0501, 0x0807))
    shares = T.u16(0x001D) + T.u16(32) + x_pub
    host = b'server'
    exts = (T.ext(43, T.u8(2) + T.u16(0x0304)) +
            T.ext(10, T.u16(len(groups)) + groups) +
            T.ext(13, T.u16(len(sigs)) + sigs) +
            T.ext(51, T.u16(len(shares)) + shares) +
            T.ext(45, T.u8(1) + T.u8(1)) +
            T.ext(28, T.u16(16385)) +
            T.ext(0, T.u16(len(host) + 3) + T.u8(0) + T.u16(len(host)) + host))
    suites = T.u16(0x1303) + T.u16(0x1301) + T.u16(0x1302) + T.u16(0x1304)
    body = (T.u16(0x0303) + CLIENT_RANDOM + T.u8(len(SESSION_ID)) + SESSION_ID +
            T.u16(len(suites)) + suites + T.u8(1) + T.u8(0) + T.u16(len(exts)) + exts)
    return T.hs(1, body)


def server_hello(suite, x_pub):
    exts = T.ext(43, T.u16(0x0304)) + T.ext(51, T.u16(0x001D) + T.u16(32) + x_pub)
    body = (T.u16(0x0303) + SERVER_RANDOM + T.u8(len(SESSION_ID)) + SESSION_ID + T.u16(suite) +
            T.u8(0) + T.u16(len(exts)) + exts)
    return T.hs(2, body)


def trace(d, n, name, ch, sx, secret, leaf_key, chain):
    """The arrays of one trace: chain is the DER certificates of the Certificate message."""
    suite = SUITE[n]
    h, key_len = HASHES[suite]
    ks = T.KeySchedule(h)
    sh = server_hello(suite, sx)
    early = ks.extract(bytes(ks.n), bytes(ks.n))
    hs_secret = ks.extract(ks.derive(early, b'derived', b''), secret)
    c_hs = ks.derive(hs_secret, b'c hs traffic', ch + sh)
    s_hs = ks.derive(hs_secret, b's hs traffic', ch + sh)

    ee = T.hs(8, T.u16(0))
    algs = b''.join(T.u16(s) for s in (0x0904, 0x0905, 0x0906, 0x0403))
    cr = T.hs(13, T.u8(0) + T.u16(len(algs) + 6) + T.ext(13, T.u16(len(algs)) + algs))
    entries = b''.join(T.u24(len(c)) + c + T.u16(0) for c in chain)
    cert_msg = T.hs(11, T.u8(0) + T.u24(len(entries)) + entries)
    content = (b' ' * 64 + b'TLS 1.3, server CertificateVerify' + b'\x00' +
               h(ch + sh + ee + cr + cert_msg).digest())
    m, s = os.path.join(d, 'm.bin'), os.path.join(d, 's.bin')
    open(m, 'wb').write(content)
    X.openssl('pkeyutl', '-sign', '-rawin', '-inkey', leaf_key, '-in', m, '-out', s,
              '-pkeyopt', 'deterministic:1')
    X.openssl('pkeyutl', '-verify', '-rawin', '-inkey', leaf_key, '-in', m, '-sigfile', s)
    sig = open(s, 'rb').read()
    if len(sig) != X.SIZES[n][1]: die('signature size')
    cv = T.hs(15, T.u16(SCHEME[n]) + T.u16(len(sig)) + sig)
    s_fin = T.hs(20, ks.finished(s_hs, ch + sh + ee + cr + cert_msg + cv))
    flight = ee + cr + cert_msg + cv + s_fin

    s_key = ks.expand_label(s_hs, b'key', b'', key_len)
    s_iv = ks.expand_label(s_hs, b'iv', b'', 12)
    recs = b''.join(T.protect(s_key, s_iv, i, 22, flight[at:at + RECORD])
                    for i, at in enumerate(range(0, len(flight), RECORD)))
    master = ks.extract(ks.derive(hs_secret, b'derived', b''), bytes(ks.n))
    c_ap = ks.derive(master, b'c ap traffic', ch + sh + flight)
    s_ap = ks.derive(master, b's ap traffic', ch + sh + flight)
    sh_rec = T.u8(22) + T.u16(0x0303) + T.u16(len(sh)) + sh
    print('  %-12s Certificate %5d, flight %5d bytes in %d record(s)' %
          (name, len(cert_msg), len(flight), (len(flight) + RECORD - 1) // RECORD))
    p = '_utMldsa' + name
    return len(cert_msg), ''.join(
        X.comment(what) + X.carray(p + tag, data) for tag, data, what in (
            ('ShRecord', sh_rec, 'ServerHello record selecting X25519, suite 0x%04x' % suite),
            ('FlightRecords', recs, 'Protected server flight: EE, CertificateRequest, '
                                    'Certificate, CV, Finished'),
            ('CHs', c_hs, 'client_handshake_traffic_secret'),
            ('SHs', s_hs, 'server_handshake_traffic_secret'),
            ('CAp', c_ap, 'client_application_traffic_secret_0'),
            ('SAp', s_ap, 'server_application_traffic_secret_0')))


def main():
    if len(sys.argv) != 1: sys.exit(__doc__)
    T.self_test()
    parts = ['/* Generated by unittest/tools/gen_tlsc_mldsa.py; do not edit (wip/mldsa_plan.txt '
             '15.4). */\n#ifndef SSFTLSC_UT_MLDSA_H_INCLUDE\n'
             '#define SSFTLSC_UT_MLDSA_H_INCLUDE\n\n']
    with tempfile.TemporaryDirectory() as d:
        o = T.OpenSSL(d)
        cx, sx = o.x25519_pub(CLIENT_X25519), o.x25519_pub(SERVER_X25519)
        secret = o.x25519(CLIENT_X25519, sx)
        if len(secret) != 32 or secret != o.x25519(SERVER_X25519, cx): die('X25519 recheck')
        ch = client_hello(cx)
        parts.append(X.comment('ClientHello of every trace (host "server") and its X25519 key') +
                     X.carray('_utMldsaClientHello', ch) +
                     X.carray('_utMldsaClientX25519', CLIENT_X25519) + '\n')
        for n in X.SETS:
            root = make_cert(d, n, 'root', 'SSF TLS ML-DSA-%d Root' % n, CA_EXT)
            ica = make_cert(d, n, 'ica', 'SSF TLS ML-DSA-%d CA' % n, CA_EXT, root, 2)
            leaf = make_cert(d, n, 'server', 'server', SRV_EXT, ica, 3)
            cli = make_cert(d, n, 'client', 'SSF TLS ML-DSA-%d Client' % n, CLI_EXT, ica, 4)
            pem = os.path.join(d, 'chain.pem')
            X.openssl('verify', '-CAfile', root[1], '-untrusted', ica[1], '-purpose',
                      'sslserver', '-verify_hostname', 'server', leaf[1])
            X.openssl('verify', '-CAfile', root[1], '-untrusted', ica[1], '-purpose',
                      'sslclient', cli[1])
            ders = {k: X.der_of(v[1]) for k, v in (('root', root), ('ica', ica),
                                                   ('leaf', leaf), ('cli', cli))}
            parts.append('#if SSF_MLDSA_CONFIG_ENABLE_%d == 1\n' % n + X.comment(
                'ML-DSA-%d: the root (trust anchor), the client leaf (issued by the' % n,
                'intermediate the server sends) and the seed of its key'))
            parts.append(X.carray('_utMldsa%dRoot' % n, ders['root']))
            parts.append(X.carray('_utMldsa%dClientCert' % n, ders['cli']))
            parts.append(X.carray('_utMldsa%dClientSeed' % n, seed(n, 'client')))
            _, text = trace(d, n, '%d' % n, ch, sx, secret, leaf[0], [ders['leaf'],
                                                                       ders['ica']])
            parts.append(text)
            if n == 87:
                # The long chain: leaf2 under ica2 under ica under root
                ica2 = make_cert(d, n, 'icb', 'SSF TLS ML-DSA-%d CA 2' % n, CA_EXT, ica, 5)
                leaf2 = make_cert(d, n, 'serverb', 'server', SRV_EXT, ica2, 6)
                open(pem, 'w').write(open(ica[1]).read() + open(ica2[1]).read())
                X.openssl('verify', '-CAfile', root[1], '-untrusted', pem, '-purpose',
                          'sslserver', '-verify_hostname', 'server', leaf2[1])
                size, text = trace(d, n, '87Long', ch, sx, secret, leaf2[0],
                                   [X.der_of(leaf2[1]), X.der_of(ica2[1]), ders['ica']])
                parts.append('/* The same with a Certificate message of %d bytes: the leaf and '
                             'two intermediates */\n'
                             '#define SSF_TLSC_UT_MLDSA87_LONG_MSG (%du)\n'
                             '#if SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG >= %du\n' %
                             (size, size, size) + text +
                             '#endif /* SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG */\n')
            parts.append('#endif /* SSF_MLDSA_CONFIG_ENABLE_%d */\n\n' % n)
    parts.append('#endif /* SSFTLSC_UT_MLDSA_H_INCLUDE */\n')
    with open(OUT, 'w') as fo: fo.write(''.join(parts))
    print('wrote %s' % os.path.normpath(OUT))


if __name__ == '__main__':
    main()
