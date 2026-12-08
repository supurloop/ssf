#!/usr/bin/env python3
"""Writes unittest/_codec/ssfx509_ut_mldsa.h: ML-DSA certificates and public key files.

    python3 -I unittest/tools/gen_x509_mldsa.py RFC9881_TXT

RFC9881_TXT is the plain-text RFC from https://www.rfc-editor.org/rfc/rfc9881.txt; its sha256
must match RFC_SHA256 below. Download it into a scratch directory; it is not committed. The
openssl command line tool (3.5 or later, for ML-DSA) must be on PATH; it is used as a black-box
oracle only (wip/mldsa_plan.txt P01).

Writes (wip/mldsa_plan.txt 13.4):
  - The three RFC 9881 Appendix C.3 certificates (self-signed, one per parameter set), each
    checked with openssl; not under a switch.
  - Per parameter set, under its switch, made with openssl: a root CA certificate
    (self-signed), a server certificate signed by it, the same server certificate with NULL
    signature algorithm parameters (signed again, so only the parameters are wrong), the
    server key as a "PUBLIC KEY" PEM file and that key's signature over MSG.
  - A mixed chain: a server certificate with an ML-DSA-65 key signed by the ML-DSA-87 root.

The keys are made fresh on each run and openssl signs hedged, so a rerun writes different,
equally valid certificates.
"""
import base64
import hashlib
import os
import subprocess
import sys
import tempfile

RFC_SHA256 = '20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2'
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '_codec',
                   'ssfx509_ut_mldsa.h')
MSG = b'SSF public key file test message'       # _utX509KeyMsg of ssfx509_ut_hss.h
SETS = (44, 65, 87)
OID = {n: bytes.fromhex('6086480165030403') + bytes([0x11 + i]) for i, n in enumerate(SETS)}
SIZES = {44: (1312, 2420), 65: (1952, 3309), 87: (2592, 4627)}
NOT_BEFORE, NOT_AFTER = '20260101000000Z', '20460101000000Z'


def die(msg): sys.exit('gen_x509_mldsa: ' + msg)


# ---- DER ----------------------------------------------------------------------------------
def tlv(tag, content):
    n = len(content)
    if n < 0x80: ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def read_tlv(b, at):
    """(tag, content start, content end) of the TLV at b[at]."""
    tag, ln = b[at], b[at + 1]
    at += 2
    if ln & 0x80:
        k = ln & 0x7f
        ln = int.from_bytes(b[at:at + k], 'big')
        at += k
    return tag, at, at + ln


def children(b, start, end):
    """The (start, end) of each TLV in b[start:end]."""
    out = []
    while start < end:
        _, _, e = read_tlv(b, start)
        out.append((start, e))
        start = e
    if start != end: die('DER length')
    return out


def cert_parts(der):
    """(tbs TLV, signature algorithm TLV, signature bytes) of a certificate."""
    _, c0, c1 = read_tlv(der, 0)
    if c1 != len(der): die('certificate length')
    (t0, t1), (a0, a1), (s0, s1) = children(der, c0, c1)
    _, b0, b1 = read_tlv(der, s0)
    if der[b0] != 0: die('signature unused bits')
    return der[t0:t1], der[a0:a1], der[b0 + 1:b1]


def tbs_fields(tbs):
    _, c0, c1 = read_tlv(tbs, 0)
    return [tbs[a:b] for a, b in children(tbs, c0, c1)]


def spki_of(der):
    """The SubjectPublicKeyInfo TLV of a v3 certificate (field 7 of its TBS)."""
    return tbs_fields(cert_parts(der)[0])[6]


def spki_key(spki):
    """(algorithm OID content, raw key) of a SubjectPublicKeyInfo."""
    _, c0, c1 = read_tlv(spki, 0)
    (a0, a1), (k0, k1) = children(spki, c0, c1)
    _, i0, i1 = read_tlv(spki, a0)
    (o0, o1), = children(spki, i0, i1)
    _, x0, x1 = read_tlv(spki, o0)
    _, b0, b1 = read_tlv(spki, k0)
    return spki[x0:x1], spki[b0 + 1:b1]


def pem(label, der):
    b = base64.b64encode(der).decode()
    return ('-----BEGIN %s-----\n' % label +
            ''.join(b[i:i + 64] + '\n' for i in range(0, len(b), 64)) +
            '-----END %s-----\n' % label)


def unpem(text):
    body = text[text.index('-----BEGIN'):]
    lines = [ln.strip() for ln in body.split('\n')[1:]]
    return base64.b64decode(''.join(lines[:lines.index(next(x for x in lines
                                                            if x.startswith('-----END')))]),
                            validate=True)


# ---- openssl ------------------------------------------------------------------------------
def openssl(*args, ok=True):
    r = subprocess.run(('openssl',) + args, capture_output=True)
    if ok and r.returncode != 0: die('openssl %s: %s' % (args[0], r.stderr.decode()))
    return r.returncode == 0


def check_cert(der, n):
    """The certificate's key and signature are of set n (sizes and OIDs)."""
    tbs, alg, sig = cert_parts(der)
    if alg != tlv(0x30, tlv(0x06, OID[n])): die('signature algorithm of ML-DSA-%d' % n)
    if len(sig) != SIZES[n][1]: die('signature size of ML-DSA-%d' % n)


def rfc_certs(path, d):
    raw = open(path, 'rb').read()
    if hashlib.sha256(raw).hexdigest() != RFC_SHA256:
        die('%s is not the expected RFC 9881 text' % path)
    text = raw.decode('utf-8-sig')
    a = text[text.rindex('\nC.3.  Example Certificates'):]
    a = a[:a.index('\nC.4.  ')]
    out = {}
    for blk in a.split('-----BEGIN CERTIFICATE-----')[1:]:
        blk = blk[:blk.index('-----END CERTIFICATE-----')]
        b64 = ''.join(ln.strip() for ln in blk.split('\n'))
        der = base64.b64decode(b64, validate=True)
        oid, key = spki_key(spki_of(der))
        n = next((s for s in SETS if OID[s] == oid), None)
        if n is None or n in out or len(key) != SIZES[n][0]: die('RFC certificate key')
        check_cert(der, n)
        f = os.path.join(d, 'rfc%d.pem' % n)
        open(f, 'w').write(pem('CERTIFICATE', der))
        openssl('verify', '-check_ss_sig', '-CAfile', f, f)
        out[n] = der
    if sorted(out) != list(SETS): die('RFC certificates found: %s' % sorted(out))
    return out


def make_root(d, n):
    key, crt = os.path.join(d, 'root%d.key' % n), os.path.join(d, 'root%d.pem' % n)
    openssl('req', '-x509', '-newkey', 'ml-dsa-%d' % n, '-nodes', '-keyout', key, '-out', crt,
            '-subj', '/O=SSF Test/CN=SSF ML-DSA-%d Root' % n, '-not_before', NOT_BEFORE,
            '-not_after', NOT_AFTER, '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    return key, crt


def make_leaf(d, tag, n, host, ca_key, ca_crt, serial):
    key, csr = os.path.join(d, tag + '.key'), os.path.join(d, tag + '.csr')
    crt, ext = os.path.join(d, tag + '.pem'), os.path.join(d, tag + '.cnf')
    open(ext, 'w').write('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                         'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' % host)
    openssl('req', '-new', '-newkey', 'ml-dsa-%d' % n, '-nodes', '-keyout', key, '-out', csr,
            '-subj', '/O=SSF Test/CN=%s' % host)
    openssl('x509', '-req', '-in', csr, '-CA', ca_crt, '-CAkey', ca_key, '-set_serial',
            str(serial), '-out', crt, '-not_before', NOT_BEFORE, '-not_after', NOT_AFTER,
            '-extfile', ext)
    openssl('verify', '-CAfile', ca_crt, crt)
    return key, crt


def sign(d, key, data):
    m, s = os.path.join(d, 'm.bin'), os.path.join(d, 's.bin')
    open(m, 'wb').write(data)
    openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', m, '-out', s)
    openssl('pkeyutl', '-verify', '-rawin', '-inkey', key, '-in', m, '-sigfile', s)
    return open(s, 'rb').read()


def null_params(d, der, n, ca_key):
    """der with NULL signature algorithm parameters in both places, signed again."""
    tbs, _, _ = cert_parts(der)
    f = tbs_fields(tbs)
    alg = tlv(0x30, tlv(0x06, OID[n]) + b'\x05\x00')
    if f[2] != tlv(0x30, tlv(0x06, OID[n])): die('TBS signature algorithm')
    f[2] = alg
    tbs = tlv(0x30, b''.join(f))
    sig = sign(d, ca_key, tbs)
    if len(sig) != SIZES[n][1]: die('signature size')
    return tlv(0x30, tbs + alg + tlv(0x03, b'\x00' + sig))


def der_of(crt): return unpem(open(crt).read())


# ---- C output -----------------------------------------------------------------------------
def carray(cname, data):
    rows = [', '.join('0x%02x' % x for x in data[i:i + 12]) for i in range(0, len(data), 12)]
    return 'static const uint8_t %s[%d] = {\n    %s\n};\n' % (cname, len(data),
                                                            ',\n    '.join(rows))


def comment(*lines):
    return ''.join('/* %-78s */\n' % ln for ln in lines)


def cstring(cname, text):
    lines = ''.join('    "%s\\n"\n' % ln for ln in text.rstrip('\n').split('\n'))
    return 'static const char %s[] =\n%s    ;\n' % (cname, lines.rstrip('\n'))


def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    parts = ['/* Generated by unittest/tools/gen_x509_mldsa.py; do not edit (wip/mldsa_plan.txt '
             '13.4). */\n#ifndef SSFX509_UT_MLDSA_H_INCLUDE\n'
             '#define SSFX509_UT_MLDSA_H_INCLUDE\n\n']
    with tempfile.TemporaryDirectory() as d:
        rfc = rfc_certs(sys.argv[1], d)
        parts.append(comment('The RFC 9881 Appendix C.3 certificates (self-signed), one per '
                             'parameter set;',
                             'always present, so a disabled set can be shown to be refused'))
        for n in SETS: parts.append(carray('_utX509Rfc9881Cert%d' % n, rfc[n]))
        parts.append('\n')
        roots = {}
        for n in SETS:
            host = 'mldsa%d.example' % n
            rk, rc = make_root(d, n)
            roots[n] = (rk, rc)
            lk, lc = make_leaf(d, 'leaf%d' % n, n, host, rk, rc, 2)
            root, leaf = der_of(rc), der_of(lc)
            check_cert(root, n)
            check_cert(leaf, n)
            nul = null_params(d, leaf, n, rk)
            pub = os.path.join(d, 'leaf%d.pub' % n)
            openssl('pkey', '-in', lk, '-pubout', '-out', pub)
            pubtext = open(pub).read()
            if unpem(pubtext) != spki_of(leaf): die('public key file of ML-DSA-%d' % n)
            sig = sign(d, lk, MSG)
            parts.append('#if SSF_MLDSA_CONFIG_ENABLE_%d == 1\n' % n + comment(
                'ML-DSA-%d: a root CA (self-signed) and a server certificate for' % n,
                '%s signed by it; that certificate with NULL sigAlg parameters;' % host,
                'the server key file and its signature over _utX509KeyMsg'))
            parts.append(carray('_utX509Mldsa%dRoot' % n, root) +
                         carray('_utX509Mldsa%dLeaf' % n, leaf) +
                         carray('_utX509Mldsa%dLeafNull' % n, nul) +
                         cstring('_utX509Mldsa%dLeafKeyPem' % n, pubtext) +
                         carray('_utX509Mldsa%dKeySig' % n, sig))
            parts.append('#endif /* SSF_MLDSA_CONFIG_ENABLE_%d */\n\n' % n)
            print('  ML-DSA-%d  RFC %d B, root %d B, leaf %d B' % (n, len(rfc[n]), len(root),
                                                                  len(leaf)))
        _, mc = make_leaf(d, 'mixed', 65, 'mldsa-mixed.example', roots[87][0], roots[87][1], 3)
        mixed = der_of(mc)
        check_cert(mixed, 87)
        if spki_key(spki_of(mixed))[0] != OID[65]: die('mixed leaf key')
        parts.append('#if (SSF_MLDSA_CONFIG_ENABLE_65 == 1) && '
                     '(SSF_MLDSA_CONFIG_ENABLE_87 == 1)\n' +
                     comment('A server certificate for mldsa-mixed.example with an ML-DSA-65 key,',
                             'signed by the ML-DSA-87 root'))
        parts.append(carray('_utX509MldsaMixedLeaf', mixed))
        parts.append('#endif\n\n')
        print('  mixed      leaf %d B' % len(mixed))
    parts.append('#endif /* SSFX509_UT_MLDSA_H_INCLUDE */\n')
    with open(OUT, 'w') as fo: fo.write(''.join(parts))
    print('wrote %s' % os.path.normpath(OUT))


if __name__ == '__main__':
    main()
