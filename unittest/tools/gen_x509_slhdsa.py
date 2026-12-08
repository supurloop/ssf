#!/usr/bin/env python3
"""Writes unittest/_codec/ssfx509_ut_slhdsa.h: SLH-DSA certificates and public key files.

    python3 -I unittest/tools/gen_x509_slhdsa.py RFC9909_TXT

RFC9909_TXT is the plain-text RFC from https://www.rfc-editor.org/rfc/rfc9909.txt; its sha256
must match RFC_SHA256 below. Download it into a scratch directory; it is not committed. The
openssl command line tool (3.5 or later, for SLH-DSA) must be on PATH; it is used as a
black-box oracle only (wip/slhdsa_plan.txt P01).

Writes (wip/slhdsa_plan.txt 12.4, W04 (b)):
  - The RFC 9909 Appendix C.1 public key file and C.3 certificate (self-signed,
    SLH-DSA-SHA2-128s), checked with openssl; not under a switch.
  - Per parameter set, under its family's switch, made with openssl: a root CA certificate
    (self-signed), a server certificate signed by it, the server key as a "PUBLIC KEY" PEM file
    and that key's signature over MSG.
  - A mixed chain: a server certificate with a P-256 key signed by the SLH-DSA-SHA2-128s root.

The keys are made fresh on each run and openssl signs randomized, so a rerun writes different,
equally valid certificates.
"""
import base64
import hashlib
import os
import subprocess
import sys
import tempfile

RFC_SHA256 = '2c77519a6eeff691a2931a86643b0c9346ce7018303316d864cad1e585a5a50b'
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '_codec',
                   'ssfx509_ut_slhdsa.h')
MSG = b'SSF public key file test message'       # _utX509KeyMsg of ssfx509_ut_hss.h
# (C name part, openssl name, family switch, n, signature size), in SSFSLHDSAParam_t order
SETS = (('Sha2128s', 'SLH-DSA-SHA2-128s', 'SHA2', 16, 7856),
        ('Sha2128f', 'SLH-DSA-SHA2-128f', 'SHA2', 16, 17088),
        ('Sha2192s', 'SLH-DSA-SHA2-192s', 'SHA2', 24, 16224),
        ('Sha2192f', 'SLH-DSA-SHA2-192f', 'SHA2', 24, 35664),
        ('Sha2256s', 'SLH-DSA-SHA2-256s', 'SHA2', 32, 29792),
        ('Sha2256f', 'SLH-DSA-SHA2-256f', 'SHA2', 32, 49856),
        ('Shake128s', 'SLH-DSA-SHAKE-128s', 'SHAKE', 16, 7856),
        ('Shake128f', 'SLH-DSA-SHAKE-128f', 'SHAKE', 16, 17088),
        ('Shake192s', 'SLH-DSA-SHAKE-192s', 'SHAKE', 24, 16224),
        ('Shake192f', 'SLH-DSA-SHAKE-192f', 'SHAKE', 24, 35664),
        ('Shake256s', 'SLH-DSA-SHAKE-256s', 'SHAKE', 32, 29792),
        ('Shake256f', 'SLH-DSA-SHAKE-256f', 'SHAKE', 32, 49856))
OID = [bytes.fromhex('6086480165030403') + bytes([0x14 + i]) for i in range(len(SETS))]
NOT_BEFORE, NOT_AFTER = '20260101000000Z', '20460101000000Z'


def die(msg): sys.exit('gen_x509_slhdsa: ' + msg)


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
    o0, _ = children(spki, i0, i1)[0]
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


def check_cert(der, i, key_i):
    """The certificate's signature is of set i and its key of set key_i (None: not SLH-DSA)."""
    _, alg, sig = cert_parts(der)
    if alg != tlv(0x30, tlv(0x06, OID[i])): die('signature algorithm of %s' % SETS[i][1])
    if len(sig) != SETS[i][4]: die('signature size of %s' % SETS[i][1])
    if key_i is not None:
        oid, key = spki_key(spki_of(der))
        if oid != OID[key_i] or len(key) != 2 * SETS[key_i][3]: die('key of %s' % SETS[i][1])


def rfc_items(path, d):
    """(C.1 public key PEM text, C.3 certificate DER)."""
    raw = open(path, 'rb').read()
    if hashlib.sha256(raw).hexdigest() != RFC_SHA256:
        die('%s is not the expected RFC 9909 text' % path)
    text = raw.decode('utf-8-sig')
    a = text[text.rindex('\nC.1.  Example Public Key'):]
    k = a[a.index('-----BEGIN PUBLIC KEY-----'):]
    k = k[:k.index('-----END PUBLIC KEY-----') + len('-----END PUBLIC KEY-----')]
    keypem = '\n'.join(ln.strip() for ln in k.split('\n')) + '\n'
    c = a[a.index('\nC.3.  Example Certificate'):]
    c = c[c.index('-----BEGIN CERTIFICATE-----'):]
    c = c[:c.index('-----END CERTIFICATE-----') + len('-----END CERTIFICATE-----')]
    der = unpem('\n'.join(ln.strip() for ln in c.split('\n')))
    check_cert(der, 0, 0)
    f = os.path.join(d, 'rfc.pem')
    open(f, 'w').write(pem('CERTIFICATE', der))
    openssl('verify', '-check_ss_sig', '-CAfile', f, f)
    kf = os.path.join(d, 'rfckey.pem')
    open(kf, 'w').write(keypem)
    openssl('pkey', '-pubin', '-in', kf, '-noout')
    if spki_key(unpem(keypem)) != spki_key(spki_of(der)): die('RFC C.1 key is not C.3\'s')
    return keypem, der


def make_root(d, i):
    name = SETS[i][1]
    key, crt = os.path.join(d, 'root%d.key' % i), os.path.join(d, 'root%d.pem' % i)
    openssl('req', '-x509', '-newkey', name, '-nodes', '-keyout', key, '-out', crt,
            '-subj', '/O=SSF Test/CN=SSF %s Root' % name, '-not_before', NOT_BEFORE,
            '-not_after', NOT_AFTER, '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    return key, crt


def make_leaf(d, tag, newkey, host, ca_key, ca_crt, serial):
    key, csr = os.path.join(d, tag + '.key'), os.path.join(d, tag + '.csr')
    crt, ext = os.path.join(d, tag + '.pem'), os.path.join(d, tag + '.cnf')
    open(ext, 'w').write('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                         'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' % host)
    openssl('req', '-new', *newkey, '-nodes', '-keyout', key, '-out', csr,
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
    parts = ['/* Generated by unittest/tools/gen_x509_slhdsa.py; do not edit (wip/slhdsa_plan.txt '
             '12.4). */\n#ifndef SSFX509_UT_SLHDSA_H_INCLUDE\n'
             '#define SSFX509_UT_SLHDSA_H_INCLUDE\n\n']
    with tempfile.TemporaryDirectory() as d:
        keypem, rfc = rfc_items(sys.argv[1], d)
        parts.append(comment('The RFC 9909 Appendix C.3 certificate (self-signed, '
                             'SLH-DSA-SHA2-128s) and the',
                             'C.1 public key file (its key); always present, so a disabled '
                             'family can be',
                             'shown to be refused'))
        parts.append(carray('_utX509Rfc9909Cert', rfc) + cstring('_utX509Rfc9909KeyPem', keypem))
        parts.append('\n')
        roots = {}
        for i, (cn, name, fam, n, sigsize) in enumerate(SETS):
            host = 'slhdsa-%s.example' % cn.lower()
            rk, rc = make_root(d, i)
            roots[i] = (rk, rc)
            lk, lc = make_leaf(d, 'leaf%d' % i, ('-newkey', name), host, rk, rc, 2)
            root, leaf = der_of(rc), der_of(lc)
            check_cert(root, i, i)
            check_cert(leaf, i, i)
            pub = os.path.join(d, 'leaf%d.pub' % i)
            openssl('pkey', '-in', lk, '-pubout', '-out', pub)
            pubtext = open(pub).read()
            if unpem(pubtext) != spki_of(leaf): die('public key file of %s' % name)
            sig = sign(d, lk, MSG)
            if len(sig) != sigsize: die('key file signature size of %s' % name)
            parts.append('#if SSF_SLHDSA_CONFIG_ENABLE_%s == 1\n' % fam + comment(
                '%s: a root CA (self-signed) and a server certificate for' % name,
                '%s signed by it; the server key file and its signature' % host,
                'over _utX509KeyMsg'))
            parts.append(carray('_utX509Slhdsa%sRoot' % cn, root) +
                         carray('_utX509Slhdsa%sLeaf' % cn, leaf) +
                         cstring('_utX509Slhdsa%sLeafKeyPem' % cn, pubtext) +
                         carray('_utX509Slhdsa%sKeySig' % cn, sig))
            parts.append('#endif /* SSF_SLHDSA_CONFIG_ENABLE_%s */\n\n' % fam)
            print('  %-19s root %6d B, leaf %6d B' % (name, len(root), len(leaf)))
        _, mc = make_leaf(d, 'mixed', ('-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'),
                          'slhdsa-mixed.example', roots[0][0], roots[0][1], 3)
        mixed = der_of(mc)
        check_cert(mixed, 0, None)
        if spki_key(spki_of(mixed))[0] != bytes.fromhex('2a8648ce3d0201'): die('mixed leaf key')
        parts.append('#if (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1) && '
                     '(SSF_EC_CONFIG_ENABLE_P256 == 1)\n' +
                     comment('A server certificate for slhdsa-mixed.example with a P-256 key,',
                             'signed by the SLH-DSA-SHA2-128s root'))
        parts.append(carray('_utX509SlhdsaMixedLeaf', mixed))
        parts.append('#endif\n\n')
        print('  mixed               leaf %6d B' % len(mixed))
    parts.append('#endif /* SSFX509_UT_SLHDSA_H_INCLUDE */\n')
    with open(OUT, 'w') as fo: fo.write(''.join(parts))
    print('wrote %s' % os.path.normpath(OUT))


if __name__ == '__main__':
    main()
