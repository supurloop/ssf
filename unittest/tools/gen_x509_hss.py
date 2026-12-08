#!/usr/bin/env python3
"""Writes unittest/_codec/ssfx509_ut_hss.h: HSS / LMS certificates and public key files.

    VENV/bin/python -I unittest/tools/gen_x509_hss.py RFC9802_TXT

RFC9802_TXT is the plain-text RFC from https://www.rfc-editor.org/rfc/rfc9802.txt; its sha256
must match RFC_SHA256 below. Download it into a scratch directory; it is not committed. VENV
has pyhsslms (PyPI, used as a black-box oracle only, wip/lms_plan.txt D05); the openssl command
line tool must be on PATH.

Writes (wip/lms_plan.txt 12.4):
  - The RFC 9802 Appendix A certificate (self-signed, HSS L = 1, LMS_SHA256_M32_H5 /
    LMOTS_SHA256_N32_W8), and its SubjectPublicKeyInfo as a "PUBLIC KEY" PEM file.
  - Per LMS family: a root CA certificate with an HSS key of two levels (self-signed), a
    code-signing leaf certificate with a one-level HSS key signed by the root, the same leaf
    with NULL signature algorithm parameters (signed, so only the parameters are wrong), and
    the leaf's public key as a PEM file. Built here as DER (RFC 5280, RFC 9802 4.1, 5.1, 7)
    and signed with pyhsslms; every signature is rechecked with pyhsslms.
  - Public key files that openssl writes (openssl pkey -pubout) for P-256, P-384, Ed25519 and
    RSA-2048, each with a signature over MSG (ECDSA with SHA-256 / SHA-384 as DER, Ed25519,
    RSA PKCS#1 v1.5 with SHA-256), each checked with openssl before it is written. The keys
    are made fresh on each run.

Keys of the HSS certificates come from fixed SEED and I values; pyhsslms chooses each
signature's randomizer C itself, so a rerun writes different, equally valid signatures.
"""
import base64
import hashlib
import os
import subprocess
import sys
import tempfile

import pyhsslms as P

RFC_SHA256 = '6c38403a3c6c14149a9f44c979320d7d26451e13148c5d760e604d002ba23d2a'
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '_codec', 'ssfx509_ut_hss.h')
FAMILIES = ('SHA256_M32', 'SHA256_M24', 'SHAKE_M32', 'SHAKE_M24')
N = {'SHA256_M32': 32, 'SHA256_M24': 24, 'SHAKE_M32': 32, 'SHAKE_M24': 24}
PY = {'SHA256_M32': ('sha256_m32', 'sha256_n32'), 'SHA256_M24': ('sha256_m24', 'sha256_n24'),
      'SHAKE_M32': ('shake_m32', 'shake_n32'), 'SHAKE_M24': ('shake_m24', 'shake_n24')}
MSG = b'SSF public key file test message'

# OIDs as DER content bytes
OID_HSS = bytes.fromhex('2a864886f70d0109100311')        # 1.2.840.113549.1.9.16.3.17
OID_CN, OID_O = bytes.fromhex('550403'), bytes.fromhex('55040a')
OID_BC, OID_KU, OID_EKU = bytes.fromhex('551d13'), bytes.fromhex('551d0f'), bytes.fromhex('551d25')
OID_CODESIGN = bytes.fromhex('2b06010505070303')          # id-kp-codeSigning


# ---- DER ----------------------------------------------------------------------------------
def tlv(tag, content):
    n = len(content)
    if n < 0x80: ln = bytes([n])
    elif n < 0x100: ln = bytes([0x81, n])
    else: ln = bytes([0x82, n >> 8, n & 0xff])
    return bytes([tag]) + ln + content


def seq(*items): return tlv(0x30, b''.join(items))
def oid(c): return tlv(0x06, c)
def bits(c): return tlv(0x03, b'\x00' + c)
def octets(c): return tlv(0x04, c)


def integer(v):
    b = v.to_bytes((v.bit_length() + 8) // 8, 'big')
    return tlv(0x02, b)


def name(cn):
    return seq(tlv(0x31, seq(oid(OID_O), tlv(0x0c, b'SSF Test'))),
               tlv(0x31, seq(oid(OID_CN), tlv(0x0c, cn.encode()))))


def read_tlv(b, at):
    """(tag, content start, content end) of the TLV at b[at]."""
    tag, ln = b[at], b[at + 1]
    at += 2
    if ln & 0x80:
        k = ln & 0x7f
        ln = int.from_bytes(b[at:at + k], 'big')
        at += k
    return tag, at, at + ln


def spki_of(cert):
    """The SubjectPublicKeyInfo TLV of a certificate (field 7 of TBS with a version)."""
    _, c0, _ = read_tlv(cert, 0)
    _, t0, t1 = read_tlv(cert, c0)
    at = t0
    for _ in range(6):                    # version, serial, sigAlg, issuer, validity, subject
        _, _, end = read_tlv(cert, at)
        at = end
    _, _, end = read_tlv(cert, at)
    return cert[at:end]


def pem(label, der):
    b = base64.b64encode(der).decode()
    return ('-----BEGIN %s-----\n' % label + ''.join(b[i:i + 64] + '\n' for i in range(0, len(b), 64))
            + '-----END %s-----\n' % label)


# ---- HSS keys ------------------------------------------------------------------------------
def tree(fam, h, w, q, tag):
    lms, ots = PY[fam]
    d = hashlib.sha256(('ssfx509 hss %s' % tag).encode()).digest()
    seed = hashlib.sha256(d + b'seed').digest()[:N[fam]]
    return P.LmsPrivateKey(getattr(P, 'lms_%s_h%d' % (lms, h)), getattr(P, 'lmots_%s_w%d' % (ots, w)),
                           SEED=seed, I=d[:16], q=q)


class Hss:
    """An HSS key built from per-level trees (RFC 8554 6.1); every sign() uses fresh leaves."""

    def __init__(self, fam, shape, tag):
        self.fam, self.shape, self.tag, self.used = fam, shape, tag, 0
        self.pubs = [tree(fam, h, w, 0, '%s L%d' % (tag, i)).publicKey().serialize()
                     for i, (h, w) in enumerate(shape)]
        self.pub = len(shape).to_bytes(4, 'big') + self.pubs[0]

    def sign(self, msg):
        q = self.used
        self.used += 1
        sig = (len(self.shape) - 1).to_bytes(4, 'big')
        for i in range(len(self.shape) - 1):
            h, w = self.shape[i]
            sig += tree(self.fam, h, w, q, '%s L%d' % (self.tag, i)).sign(self.pubs[i + 1])
            sig += self.pubs[i + 1]
        h, w = self.shape[-1]
        sig += tree(self.fam, h, w, q, '%s L%d' % (self.tag, len(self.shape) - 1)).sign(msg)
        if not P.HssPublicKey.deserialize(self.pub).verify(msg, sig):
            sys.exit('gen_x509_hss: oracle rejects a signature of %s' % self.tag)
        return sig


def cert(serial, issuer, subject, key_pub, signer, ca, null_params=False):
    alg = seq(oid(OID_HSS), b'\x05\x00') if null_params else seq(oid(OID_HSS))
    if ca:
        exts = [seq(oid(OID_BC), b'\x01\x01\xff', octets(seq(b'\x01\x01\xff'))),
                seq(oid(OID_KU), b'\x01\x01\xff', octets(tlv(0x03, b'\x01\x06')))]
    else:
        exts = [seq(oid(OID_KU), b'\x01\x01\xff', octets(tlv(0x03, b'\x07\x80'))),
                seq(oid(OID_EKU), octets(seq(oid(OID_CODESIGN))))]
    tbs = seq(tlv(0xa0, integer(2)), integer(serial), alg, name(issuer),
              seq(tlv(0x17, b'260101000000Z'), tlv(0x17, b'460101000000Z')), name(subject),
              seq(seq(oid(OID_HSS)), bits(key_pub)), tlv(0xa3, seq(*exts)))
    return seq(tbs, alg, bits(signer.sign(tbs)))


# ---- C output ------------------------------------------------------------------------------
def carray(cname, data):
    rows = [', '.join('0x%02x' % x for x in data[i:i + 12]) for i in range(0, len(data), 12)]
    return 'static const uint8_t %s[%d] = {\n    %s\n};\n' % (cname, len(data), ',\n    '.join(rows))


def cstring(cname, text):
    lines = ''.join('    "%s\\n"\n' % ln for ln in text.rstrip('\n').split('\n'))
    return 'static const char %s[] =\n%s    ;\n' % (cname, lines.rstrip('\n'))


def rfc_cert(path):
    raw = open(path, 'rb').read()
    if hashlib.sha256(raw).hexdigest() != RFC_SHA256:
        sys.exit('gen_x509_hss: %s is not the expected RFC 9802 text' % path)
    text = raw.decode('utf-8-sig')
    a = text[text.index('\nAppendix A.  HSS X.509 v3 Certificate Example'):
             text.index('\nAppendix B.  XMSS X.509 v3 Certificate Example')]
    body = a[a.index('-----BEGIN CERTIFICATE-----'):a.index('-----END CERTIFICATE-----')]
    b64 = ''.join(ln.strip() for ln in body.split('\n')[1:]
                  if ln.strip() and not ln.startswith('Van Geest') and not ln.startswith('RFC 9802'))
    der = base64.b64decode(b64, validate=True)
    _, _, end = read_tlv(der, 0)
    if end != len(der): sys.exit('gen_x509_hss: RFC certificate length')
    # Its signature must verify over its TBS with its own key (self-signed)
    _, c0, _ = read_tlv(der, 0)
    _, _, t1 = read_tlv(der, c0)
    tbs = der[c0:t1]
    spki = spki_of(der)
    _, s0, _ = read_tlv(spki, 0)
    _, _, a1 = read_tlv(spki, s0)
    _, k0, k1 = read_tlv(spki, a1)
    key = spki[k0 + 1:k1]
    _, _, g1 = read_tlv(der, t1)
    _, b0, b1 = read_tlv(der, g1)
    if not P.HssPublicKey.deserialize(key).verify(tbs, der[b0 + 1:b1]):
        sys.exit('gen_x509_hss: oracle rejects the RFC 9802 certificate')
    return der, spki


def openssl(*args, data=None):
    r = subprocess.run(('openssl',) + args, input=data, capture_output=True)
    if r.returncode != 0: sys.exit('gen_x509_hss: openssl %s: %s' % (args[0], r.stderr.decode()))
    return r.stdout


def other_keys():
    """[(name, switch, PEM text, signature)] from openssl."""
    out = []
    with tempfile.TemporaryDirectory() as d:
        m = os.path.join(d, 'msg')
        open(m, 'wb').write(MSG)
        for nm, sw, gen, sign in (
                ('P256', 'SSF_EC_CONFIG_ENABLE_P256 == 1',
                 ('-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256'), ('-sha256',)),
                ('P384', 'SSF_EC_CONFIG_ENABLE_P384 == 1',
                 ('-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384'), ('-sha384',)),
                ('Ed25519', '1', ('-algorithm', 'ED25519'), None),
                ('RSA', '_UT_RSA_PKCS1_VERIFY == 1',
                 ('-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048'), ('-sha256',))):
            k, pub, s = os.path.join(d, nm + '.key'), os.path.join(d, nm + '.pub'), os.path.join(d, nm + '.sig')
            openssl('genpkey', *gen, '-out', k)
            openssl('pkey', '-in', k, '-pubout', '-out', pub)
            if sign is None:
                openssl('pkeyutl', '-sign', '-rawin', '-inkey', k, '-in', m, '-out', s)
                openssl('pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', pub, '-in', m, '-sigfile', s)
            else:
                openssl('dgst', *sign, '-sign', k, '-out', s, m)
                openssl('dgst', *sign, '-verify', pub, '-signature', s, m)
            out.append((nm, sw, open(pub).read(), open(s, 'rb').read()))
    return out


def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    rder, rspki = rfc_cert(sys.argv[1])
    parts = ['/* Generated by unittest/tools/gen_x509_hss.py; do not edit '
             '(wip/lms_plan.txt 12.4). */\n'
             '#ifndef SSFX509_UT_HSS_H_INCLUDE\n#define SSFX509_UT_HSS_H_INCLUDE\n\n'
             '/* Message the openssl key files below signed */\n'
             'static const uint8_t _utX509KeyMsg[] = "%s";\n\n' % MSG.decode()]
    parts.append('#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1\n'
                 '/* RFC 9802 Appendix A: self-signed, HSS L = 1, LMS_SHA256_M32_H5 / W8 */\n')
    parts.append(carray('_utX509Rfc9802Cert', rder))
    parts.append(cstring('_utX509Rfc9802KeyPem', pem('PUBLIC KEY', rspki)))
    parts.append('#endif /* SSF_LMS_CONFIG_ENABLE_SHA256_M32 */\n\n')
    total = len(rder)
    for f, fam in enumerate(FAMILIES):
        root = Hss(fam, ((5, 8), (5, 8)), '%s root' % fam)
        leaf = Hss(fam, ((5, 4),), '%s leaf' % fam)
        rc = cert(1, 'SSF HSS Root %d' % f, 'SSF HSS Root %d' % f, root.pub, root, True)
        lc = cert(2, 'SSF HSS Root %d' % f, 'SSF HSS Leaf %d' % f, leaf.pub, root, False)
        nc = cert(3, 'SSF HSS Root %d' % f, 'SSF HSS Leaf %d' % f, leaf.pub, root, False, True)
        parts.append('#if SSF_LMS_CONFIG_ENABLE_%s == 1\n'
                     '/* %s: root CA (HSS L = 2, H5 W8 / H5 W8, self-signed), code-signing leaf */\n'
                     '/* (HSS L = 1, H5 W4) signed by it, the leaf with NULL sigAlg parameters  */\n'
                     % (fam, fam))
        parts.append(carray('_utX509Hss%dRoot' % f, rc) + carray('_utX509Hss%dLeaf' % f, lc) +
                     carray('_utX509Hss%dLeafNull' % f, nc))
        parts.append(cstring('_utX509Hss%dLeafKeyPem' % f, pem('PUBLIC KEY', spki_of(lc))))
        parts.append('#endif /* SSF_LMS_CONFIG_ENABLE_%s */\n\n' % fam)
        total += len(rc) + len(lc) + len(nc)
        print('  %-11s root %d B, leaf %d B' % (fam, len(rc), len(lc)))
    for nm, sw, text, sig in other_keys():
        parts.append('#if %s\n/* openssl %s public key file and its signature over _utX509KeyMsg */\n'
                     % (sw, nm))
        parts.append(cstring('_utX509KeyPem%s' % nm, text) + carray('_utX509KeySig%s' % nm, sig))
        parts.append('#endif\n\n')
    parts.append('#endif /* SSFX509_UT_HSS_H_INCLUDE */\n')
    with open(OUT, 'w') as fo: fo.write(''.join(parts))
    print('wrote %s (%d B of certificates)' % (os.path.relpath(OUT), total))


if __name__ == '__main__':
    main()
