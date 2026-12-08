#!/usr/bin/env python3
"""Writes unittest/_crypto/ssfcms_ut_hss.h: CMS SignedData with HSS / LMS signers (RFC 9708).

    VENV/bin/python -I unittest/tools/gen_cms_hss.py

VENV has pyhsslms (PyPI, used as a black-box oracle only, wip/lms_plan.txt D05); the openssl command
line tool must be on PATH (it parses every message; it cannot verify HSS). The DER and
certificate helpers come from gen_x509_hss.py in this directory, loaded by file path because -I
leaves the script directory off sys.path.

Writes (wip/lms_plan.txt 13.4), per LMS family: a self-signed HSS root CA (L = 1, H5 W8), a
code-signing HSS leaf (L = 1, H5 W8) signed by it, and four SignedData messages signed by the
leaf over CONTENT, each embedding the leaf certificate:
  M1 signed attributes, detached;      M2 signed attributes, attached;
  M3 no signed attributes, detached;   M4 no signed attributes, attached.
digestAlgorithm is the tree's hash (RFC 9708 5): id-sha256 for the SHA-256 families, id-shake256
(64-byte output, RFC 8702) for the SHAKE families. Negative messages, each signed so that only
the named field is wrong (SHA256_M32 or SHAKE_M32 keys):
  ShakeNull    SHAKE, signed attributes, id-shake256 with NULL parameters (RFC 8702: absent)
  DigSha256    SHAKE tree, signed attributes, digestAlgorithm id-sha256 (message-digest SHA-256)
  DigSha256NA  SHAKE tree, no signed attributes, digestAlgorithm id-sha256
  DigShakeNA   SHA-256 tree, no signed attributes, digestAlgorithm id-shake256
  SigNull      no signed attributes, signatureAlgorithm with NULL parameters
  NotData      no signed attributes, eContentType id-ct-TSTInfo (SignedData version 3)
  ApMismatch   signed attributes with a CMSAlgorithmProtection naming ecdsa-with-SHA256
  EcLeaf       no signed attributes, signer certificate with a P-256 key (signed by the root)
  ShortKey     no signed attributes, signer certificate whose HSS key is 4 bytes (L only)
Every signature is rechecked with pyhsslms and every message parsed by openssl cms. Keys come
from fixed SEED and I values; pyhsslms chooses each randomizer C, so a rerun writes different,
equally valid signatures.
"""
import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('gen_x509_hss', os.path.join(HERE, 'gen_x509_hss.py'))
X = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(X)
tlv, seq, oid, octets, integer, name, bits = X.tlv, X.seq, X.oid, X.octets, X.integer, X.name, X.bits

OUT = os.path.join(HERE, '..', '_crypto', 'ssfcms_ut_hss.h')
CONTENT = bytes((i * 37 + 11) & 0xff for i in range(1000))

OID_SIGNED_DATA = bytes.fromhex('2a864886f70d010702')
OID_DATA = bytes.fromhex('2a864886f70d010701')
OID_TSTINFO = bytes.fromhex('2a864886f70d0109100104')     # id-ct-TSTInfo
OID_CT, OID_MD = bytes.fromhex('2a864886f70d010903'), bytes.fromhex('2a864886f70d010904')
OID_ST, OID_AP = bytes.fromhex('2a864886f70d010905'), bytes.fromhex('2a864886f70d010934')
OID_SHA256 = bytes.fromhex('608648016503040201')
OID_SHAKE256 = bytes.fromhex('60864801650304020c')
OID_ECDSA_SHA256 = bytes.fromhex('2a8648ce3d040302')
NULL = b'\x05\x00'


def is_shake(fam): return fam.startswith('SHAKE')
def tree_oid(fam): return OID_SHAKE256 if is_shake(fam) else OID_SHA256


def digest(d_oid, data):
    return hashlib.shake_256(data).digest(64) if d_oid == OID_SHAKE256 else hashlib.sha256(data).digest()


def cert(serial, issuer, subject, spki, signer, ca):
    """As gen_x509_hss.cert, with the SubjectPublicKeyInfo given whole."""
    alg = seq(oid(X.OID_HSS))
    if ca:
        exts = [seq(oid(X.OID_BC), b'\x01\x01\xff', octets(seq(b'\x01\x01\xff'))),
                seq(oid(X.OID_KU), b'\x01\x01\xff', octets(tlv(0x03, b'\x01\x06')))]
    else:
        exts = [seq(oid(X.OID_KU), b'\x01\x01\xff', octets(tlv(0x03, b'\x07\x80'))),
                seq(oid(X.OID_EKU), octets(seq(oid(X.OID_CODESIGN))))]
    tbs = seq(tlv(0xa0, integer(2)), integer(serial), alg, name(issuer),
              seq(tlv(0x17, b'260101000000Z'), tlv(0x17, b'460101000000Z')), name(subject),
              spki, tlv(0xa3, seq(*exts)))
    return seq(tbs, alg, bits(signer.sign(tbs)))


def hss_spki(pub): return seq(seq(oid(X.OID_HSS)), bits(pub))


def ec_spki():
    with tempfile.TemporaryDirectory() as d:
        k = os.path.join(d, 'k')
        X.openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', k)
        return X.openssl('pkey', '-in', k, '-pubout', '-outform', 'DER')


def signed_data(issuer, serial, leaf_cert, key, attrs, attached, d_oid, d_null=False,
                sig_null=False, ctype=OID_DATA, ap=None):
    dalg = seq(oid(d_oid), NULL) if d_null else seq(oid(d_oid))
    salg = seq(oid(X.OID_HSS), NULL) if sig_null else seq(oid(X.OID_HSS))
    si = [integer(1), seq(name(issuer), integer(serial)), dalg]
    if attrs:
        items = [seq(oid(OID_CT), tlv(0x31, oid(ctype))),
                 seq(oid(OID_ST), tlv(0x31, tlv(0x17, b'261204120000Z'))),
                 seq(oid(OID_MD), tlv(0x31, octets(digest(d_oid, CONTENT))))]
        if ap is not None:
            items.append(seq(oid(OID_AP), tlv(0x31, seq(seq(oid(d_oid)), tlv(0xa1, oid(ap))))))
        body = b''.join(sorted(items))                       # DER SET OF: sorted encodings
        si.append(tlv(0xa0, body))
        sig = key.sign(tlv(0x31, body))
    else:
        sig = key.sign(CONTENT)
    si += [salg, octets(sig)]
    eci = seq(oid(ctype), tlv(0xa0, octets(CONTENT))) if attached else seq(oid(ctype))
    sd = seq(integer(1 if ctype == OID_DATA else 3), tlv(0x31, dalg), eci, tlv(0xa0, leaf_cert),
             tlv(0x31, seq(*si)))
    der = seq(oid(OID_SIGNED_DATA), tlv(0xa0, sd))
    X.openssl('cms', '-cmsout', '-print', '-inform', 'DER', data=der)   # structure only
    return der


def main():
    if len(sys.argv) != 1: sys.exit(__doc__)
    parts = ['/* Generated by unittest/tools/gen_cms_hss.py; do not edit '
             '(wip/lms_plan.txt 13.4). */\n'
             '#ifndef SSFCMS_UT_HSS_H_INCLUDE\n#define SSFCMS_UT_HSS_H_INCLUDE\n\n'
             '/* Content every message below signs */\n']
    parts.append(X.carray('_utCmsHssContent', CONTENT) + '\n')
    total = 0
    for f, fam in enumerate(X.FAMILIES):
        root = X.Hss(fam, ((5, 8),), 'cms %s root' % fam)
        leaf = X.Hss(fam, ((5, 8),), 'cms %s leaf' % fam)
        rn, ln = 'SSF CMS HSS Root %d' % f, 'SSF CMS HSS Leaf %d' % f
        rc = cert(1, rn, rn, hss_spki(root.pub), root, True)
        lc = cert(2, rn, ln, hss_spki(leaf.pub), root, False)
        t = tree_oid(fam)
        msgs = [('Root', rc), ('Leaf', lc),
                ('M1', signed_data(rn, 2, lc, leaf, True, False, t)),
                ('M2', signed_data(rn, 2, lc, leaf, True, True, t)),
                ('M3', signed_data(rn, 2, lc, leaf, False, False, t)),
                ('M4', signed_data(rn, 2, lc, leaf, False, True, t))]
        if fam == 'SHAKE_M32':
            msgs += [('ShakeNull', signed_data(rn, 2, lc, leaf, True, False, t, d_null=True)),
                     ('DigSha256', signed_data(rn, 2, lc, leaf, True, False, OID_SHA256)),
                     ('DigSha256NA', signed_data(rn, 2, lc, leaf, False, False, OID_SHA256))]
        if fam == 'SHA256_M32':
            ec = cert(3, rn, ln, ec_spki(), root, False)
            sk = cert(4, rn, ln, hss_spki(leaf.pub[:4]), root, False)
            msgs += [('DigShakeNA', signed_data(rn, 2, lc, leaf, False, False, OID_SHAKE256)),
                     ('SigNull', signed_data(rn, 2, lc, leaf, False, False, t, sig_null=True)),
                     ('NotData', signed_data(rn, 2, lc, leaf, False, False, t, ctype=OID_TSTINFO)),
                     ('ApMismatch', signed_data(rn, 2, lc, leaf, True, False, t,
                                                ap=OID_ECDSA_SHA256)),
                     ('EcLeaf', signed_data(rn, 3, ec, leaf, False, False, t)),
                     ('ShortKey', signed_data(rn, 4, sk, leaf, False, False, t))]
        parts.append('#if SSF_LMS_CONFIG_ENABLE_%s == 1\n'
                     '/* %s: root CA and code-signing leaf (HSS L = 1, H5 W8), messages by the leaf */\n'
                     % (fam, fam))
        for nm, der in msgs:
            parts.append(X.carray('_utCmsHss%d%s' % (f, nm), der))
            total += len(der)
        parts.append('#endif /* SSF_LMS_CONFIG_ENABLE_%s */\n\n' % fam)
        print('  %-11s %s' % (fam, ', '.join('%s %d' % (nm, len(der)) for nm, der in msgs)))
    parts.append('#endif /* SSFCMS_UT_HSS_H_INCLUDE */\n')
    with open(OUT, 'w') as fo: fo.write(''.join(parts))
    print('wrote %s (%d B of DER)' % (os.path.relpath(OUT), total))


if __name__ == '__main__':
    main()
