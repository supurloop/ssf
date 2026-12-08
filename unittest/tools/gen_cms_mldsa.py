#!/usr/bin/env python3
"""Writes unittest/_crypto/ssfcms_ut_mldsa.h: CMS SignedData with ML-DSA signers (RFC 9882).

    python3 -I unittest/tools/gen_cms_mldsa.py RFC9881_TXT RFC9882_TXT

The two arguments are the plain-text RFCs from https://www.rfc-editor.org/rfc/rfc9881.txt and
rfc9882.txt; their sha256 must match (RFC_SHA256 of gen_x509_mldsa.py, RFC9882_SHA256 below).
Download them into a scratch directory; they are not committed. The openssl command line tool
(3.5 or later, for ML-DSA) must be on PATH; it is used as a black-box oracle only
(wip/mldsa_plan.txt P01). The DER helpers come from gen_x509_mldsa.py in this directory, loaded by
file path because -I leaves the script directory off sys.path.

Writes (wip/mldsa_plan.txt 14.4):
  - Not under a switch: the three RFC 9882 Appendix B messages (signed attributes, SHA-512,
    attached, no certificate) and the RFC 9881 Appendix C.3 certificates that signed them,
    each message checked with openssl cms -verify.
  - Per parameter set, under its switch, signed with openssl cms -sign by a code-signing leaf
    under a self-signed root, over CONTENT:
      AC    signed attributes, SHA-512, attached, the leaf and the root embedded
      K     signed attributes, SHAKE256, detached, no certificate
      S256  signed attributes, SHA-256, detached, no certificate
      S384  signed attributes, SHA-384, detached, no certificate
      N     no signed attributes, attached, no certificate
      ND    no signed attributes, detached, no certificate
    each checked with openssl cms -verify. The test takes the leaf and root from AC.

The keys are made fresh on each run and openssl signs hedged, so a rerun writes different,
equally valid messages.
"""
import base64
import hashlib
import importlib.util
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('gen_x509_mldsa',
                                               os.path.join(HERE, 'gen_x509_mldsa.py'))
X = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(X)

RFC9882_SHA256 = '0f37a65c11978081e6b648e8e13e6b95b8d1d6f45cdcdf3623312d65628c4ea3'
OUT = os.path.join(HERE, '..', '_crypto', 'ssfcms_ut_mldsa.h')
CONTENT = b'SSF ML-DSA CMS test content'
SHAPES = (('AC', ('-md', 'sha512', '-nodetach'), True, True),
          ('K', ('-md', 'shake256', '-nocerts'), True, False),
          ('S256', ('-md', 'sha256', '-nocerts'), True, False),
          ('S384', ('-md', 'sha384', '-nocerts'), True, False),
          ('N', ('-noattr', '-nodetach', '-nocerts'), False, False),
          ('ND', ('-noattr', '-nocerts'), False, False))


def die(msg): sys.exit('gen_cms_mldsa: ' + msg)


def rfc_messages(path, d, certs):
    """{set: message DER} of RFC 9882 Appendix B, each verified with its RFC 9881 certificate."""
    raw = open(path, 'rb').read()
    if hashlib.sha256(raw).hexdigest() != RFC9882_SHA256:
        die('%s is not the expected RFC 9882 text' % path)
    text = raw.decode('utf-8-sig')
    text = text[text.rindex('\nAppendix B.  Examples'):]
    out = {}
    for blk in text.split('-----BEGIN CMS-----')[1:]:
        lines = [ln.strip() for ln in blk[:blk.index('-----END CMS-----')].split('\n')]
        der = base64.b64decode(''.join(ln for ln in lines
                                       if re.fullmatch(r'[A-Za-z0-9+/=]+', ln)), validate=True)
        n = next((s for s in X.SETS if der.count(X.tlv(0x06, X.OID[s])) >= 1), None)
        if n is None or n in out: die('RFC message set')
        f, c = os.path.join(d, 'rfc%d.cms' % n), os.path.join(d, 'rfc%d.pem' % n)
        open(f, 'wb').write(der)
        open(c, 'w').write(X.pem('CERTIFICATE', certs[n]))
        X.openssl('cms', '-verify', '-binary', '-inform', 'DER', '-in', f, '-certfile', c,
                  '-CAfile', c, '-purpose', 'any', '-out', os.devnull)
        out[n] = der
    if sorted(out) != list(X.SETS): die('RFC messages found: %s' % sorted(out))
    return out


def make_leaf(d, n, ca_key, ca_crt):
    """A code-signing leaf of set n under the root; (key file, certificate file)."""
    key, csr = os.path.join(d, 'leaf%d.key' % n), os.path.join(d, 'leaf%d.csr' % n)
    crt, ext = os.path.join(d, 'leaf%d.pem' % n), os.path.join(d, 'leaf%d.cnf' % n)
    open(ext, 'w').write('basicConstraints=critical,CA:FALSE\n'
                         'keyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n')
    X.openssl('req', '-new', '-newkey', 'ml-dsa-%d' % n, '-nodes', '-keyout', key, '-out', csr,
              '-subj', '/O=SSF Test/CN=SSF ML-DSA-%d Signer' % n)
    X.openssl('x509', '-req', '-in', csr, '-CA', ca_crt, '-CAkey', ca_key, '-set_serial', '2',
              '-out', crt, '-not_before', X.NOT_BEFORE, '-not_after', X.NOT_AFTER, '-extfile',
              ext)
    X.openssl('verify', '-purpose', 'codesign', '-CAfile', ca_crt, crt)
    return key, crt


def sign(d, n, tag, opts, attrs, embed, key, crt, ca_crt, content):
    out = os.path.join(d, '%s%d.cms' % (tag, n))
    args = ['cms', '-sign', '-binary', '-in', content, '-signer', crt, '-inkey', key,
            '-outform', 'DER', '-out', out] + list(opts)
    if embed: args += ['-certfile', ca_crt]
    X.openssl(*args)
    X.openssl('cms', '-verify', '-binary', '-inform', 'DER', '-in', out, '-content', content,
              '-certfile', crt, '-CAfile', ca_crt, '-purpose', 'any', '-out', os.devnull)
    der = open(out, 'rb').read()
    # The shape asked for: an ML-DSA signature of the set (its OID is repeated in a
    # CMSAlgorithmProtection attribute), three more per embedded certificate, the attributes
    k = der.count(X.tlv(0x06, X.OID[n]))
    if (k < 7 or k > 8) if embed else (k < 1 or k > 2): die('%s OIDs: %d' % (tag, k))
    if (der.count(bytes.fromhex('06092a864886f70d010904')) == 1) != attrs: die('%s attrs' % tag)
    return der


def main():
    if len(sys.argv) != 3: sys.exit(__doc__)
    parts = ['/* Generated by unittest/tools/gen_cms_mldsa.py; do not edit (wip/mldsa_plan.txt '
             '14.4). */\n#ifndef SSFCMS_UT_MLDSA_H_INCLUDE\n'
             '#define SSFCMS_UT_MLDSA_H_INCLUDE\n\n'
             '/* Content of every generated message below */\n'
             'static const uint8_t _utCmsMldsaContent[] = "%s";\n\n' % CONTENT.decode()]
    with tempfile.TemporaryDirectory() as d:
        certs = X.rfc_certs(sys.argv[1], d)
        rfc = rfc_messages(sys.argv[2], d, certs)
        parts.append(X.comment(
            'RFC 9882 Appendix B messages (signed attributes, SHA-512, attached, no',
            'certificate) and the RFC 9881 Appendix C.3 certificates that signed them;',
            'always present, so a disabled set can be shown to be refused'))
        for n in X.SETS:
            parts.append(X.carray('_utCmsRfc9882Msg%d' % n, rfc[n]) +
                         X.carray('_utCmsRfc9881Cert%d' % n, certs[n]))
        parts.append('\n')
        content = os.path.join(d, 'content')
        open(content, 'wb').write(CONTENT)
        for n in X.SETS:
            rk, rc = X.make_root(d, n)
            lk, lc = make_leaf(d, n, rk, rc)
            parts.append('#if SSF_MLDSA_CONFIG_ENABLE_%d == 1\n' % n + X.comment(
                'ML-DSA-%d code-signing leaf under a self-signed root, over _utCmsMldsaContent:'
                % n,
                'AC signed attributes, SHA-512, attached, leaf and root embedded; K, S256, S384',
                'signed attributes under SHAKE256, SHA-256, SHA-384, detached; N no signed',
                'attributes, attached; ND no signed attributes, detached'))
            sizes = []
            for tag, opts, attrs, embed in SHAPES:
                der = sign(d, n, tag, opts, attrs, embed, lk, lc, rc, content)
                parts.append(X.carray('_utCmsMldsa%d%s' % (n, tag), der))
                sizes.append('%s %d' % (tag, len(der)))
            parts.append('#endif /* SSF_MLDSA_CONFIG_ENABLE_%d */\n\n' % n)
            print('  ML-DSA-%d  RFC %d B; %s' % (n, len(rfc[n]), ', '.join(sizes)))
    parts.append('#endif /* SSFCMS_UT_MLDSA_H_INCLUDE */\n')
    with open(OUT, 'w') as fo: fo.write(''.join(parts))
    print('wrote %s' % os.path.normpath(OUT))


if __name__ == '__main__':
    main()
