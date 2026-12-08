#!/usr/bin/env python3
"""Writes unittest/_crypto/ssflms_ut_oracle.h: LMS and HSS signatures made by pyhsslms.

pyhsslms (PyPI, pure Python, third party) is used as a black-box oracle only (wip/lms_plan.txt D05,
U07): its public classes sign, nothing of its code is copied. Install it into a scratch venv and
run this script with that venv's python -I from the repository root:

    VENV/bin/python -I unittest/tools/gen_lms_oracle.py

Cases, for each of the four hash families (wip/lms_plan.txt 10.5):
  bare LMS trees   H5 with W1, W2, W4, W8; one H10 (W8, W4, W2, W1 by family) and one H15
                   (W4 or W2);
                   leaf indices spread from 0 to 2^h - 1; messages of 0, 1, 55 and 64 bytes.
  HSS              L = 1, 2, 3 and 8, H and W varying per level within the family (W8 at
                   most levels of L = 8, which keeps the data size down); the L = 2
                   case signs a generated message of GEN_LEN bytes (byte i = (i * 167 +
                   (i >> 9) + 7) mod 256), which the unit test recreates instead of storing.
  family rules     signatures pyhsslms accepts (valid by RFC 8554 alone) that SSF must reject
                   (wip/lms_plan.txt 10.4, U06): a SHA-256 M32 tree with SHA-256/192 N24 LM-OTS
                   keys, and three HSS keys whose two levels use different hash functions.
HSS signatures are assembled from per-tree signatures (each level signs the next level's LMS
public key, RFC 8554 6.1). Every case is checked before it is written: pyhsslms must verify it
(HssPublicKey or LmsPublicKey) and must reject it with one signature byte changed.

Keys come from fixed SEED and I values, so they are the same on every run; pyhsslms chooses
each signature's randomizer C itself, so a rerun writes different (equally valid) signatures.
"""
import hashlib
import os
import sys

import pyhsslms as P

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '_crypto', 'ssflms_ut_oracle.h')
GEN_LEN = 1048579
FAMILIES = ('SHA256_M32', 'SHA256_M24', 'SHAKE_M32', 'SHAKE_M24')
N = {'SHA256_M32': 32, 'SHA256_M24': 24, 'SHAKE_M32': 32, 'SHAKE_M24': 24}
PY = {'SHA256_M32': ('sha256_m32', 'sha256_n32'), 'SHA256_M24': ('sha256_m24', 'sha256_n24'),
      'SHAKE_M32': ('shake_m32', 'shake_n32'), 'SHAKE_M24': ('shake_m24', 'shake_n24')}
MSGS = (b'', b'\xa5', bytes((i * 7 + 1) & 0xff for i in range(55)),
        bytes((i * 13 + 5) & 0xff for i in range(64)))


def types(fam, h, w):
    lms, ots = PY[fam]
    return getattr(P, 'lms_%s_h%d' % (lms, h)), getattr(P, 'lmots_%s_w%d' % (ots, w))


def gen_msg():
    return bytes(((i * 167) + (i >> 9) + 7) & 0xff for i in range(GEN_LEN))


def tree_key(fam, h, w, q, tag, ot_fam=None):
    lt, ot = types(fam, h, w)
    if ot_fam is not None: ot = types(ot_fam, h, w)[1]
    d = hashlib.sha256(('ssflms oracle %s' % tag).encode()).digest()
    seed = hashlib.sha256(d + b'seed').digest()[:N[ot_fam or fam]]
    return P.LmsPrivateKey(lt, ot, SEED=seed, I=d[:16], q=q)


def flipped(b):
    at = len(b) // 2
    return b[:at] + bytes([b[at] ^ 0x04]) + b[at + 1:]


def tree_case(fam, h, w, q, msg, tag):
    k = tree_key(fam, h, w, q, tag)
    pub = k.publicKey().serialize()
    sig = k.sign(msg)
    key = P.LmsPublicKey.deserialize(pub)
    if not key.verify(msg, sig) or key.verify(msg, flipped(sig)):
        sys.exit('gen_lms_oracle: oracle check failed for %s' % tag)
    return pub, sig


def hss_case(fam, levels, msg, tag, fams=None):
    keys = [tree_key((fams or [fam] * len(levels))[i], h, w, q, '%s L%d' % (tag, i))
            for i, (h, w, q) in enumerate(levels)]
    pubs = [k.publicKey().serialize() for k in keys]
    sig = (len(levels) - 1).to_bytes(4, 'big')
    for i in range(len(levels) - 1):
        sig += keys[i].sign(pubs[i + 1]) + pubs[i + 1]
    sig += keys[-1].sign(msg)
    pub = len(levels).to_bytes(4, 'big') + pubs[0]
    key = P.HssPublicKey.deserialize(pub)
    if not key.verify(msg, sig) or key.verify(msg, flipped(sig)):
        sys.exit('gen_lms_oracle: oracle check failed for %s' % tag)
    return pub, sig


def carray(name, data):
    rows = [', '.join('0x%02x' % x for x in data[i:i + 12]) for i in range(0, len(data), 12)]
    return 'static const uint8_t %s[%d] = {\n    %s\n};\n' % (name, max(len(data), 1),
                                                           ',\n    '.join(rows) or '0x00')


def main():
    big = gen_msg()
    arrays, rows, total = [], [], 0
    for msg_i, m in enumerate(MSGS):
        arrays.append(carray('_utOracleMsg%d' % msg_i, m))
    for f, fam in enumerate(FAMILIES):
        arrays.append('#if SSF_LMS_CONFIG_ENABLE_%s == 1\n' % fam)
        rows.append('#if SSF_LMS_CONFIG_ENABLE_%s == 1\n' % fam)
        trees = [(5, 1, 0), (5, 2, 31), (5, 4, 7), (5, 8, 18),
                 (10, (8, 4, 2, 1)[f], 1023), (15, (4, 2, 4, 2)[f], 20000)]
        hss = [((5, 4, 3),), ((10, 8, 517), (5, 2, 30)), ((5, 2, 0), (5, 8, 31), (10, 4, 600)),
               tuple((5, (8, 8, 4, 8, 8, 8, 8, 8)[i], (i * 5) % 32) for i in range(8))]
        cases = [('T%d' % i, h, w, q, i % len(MSGS)) for i, (h, w, q) in enumerate(trees)]
        cases += [('L%d' % len(lv), lv, None, None, (2, 'gen', 3, 1)[i]) for i, lv in enumerate(hss)]
        for name, a, b, c, mi in cases:
            tag = '%s %s' % (fam, name)
            msg = big if mi == 'gen' else MSGS[mi]
            if name[0] == 'T':
                pub, sig = tree_case(fam, a, b, c, msg, tag)
                desc = 'bare LMS h = %d, w = %d, q = %d' % (a, b, c)
            else:
                pub, sig = hss_case(fam, a, msg, tag)
                desc = 'HSS L = %d: %s' % (len(a), ' / '.join('h%d w%d' % (h, w) for h, w, _ in a))
            base = '_utOr%d%s' % (f, name)
            arrays.append('/* %s, %s */\n' % (fam, desc))
            arrays.append(carray(base + 'Pub', pub) + carray(base + 'Sig', sig))
            total += len(pub) + len(sig)
            mref = ('NULL, _UT_ORACLE_GEN_LEN' if mi == 'gen' else
                    '_utOracleMsg%d, %du' % (mi, len(MSGS[mi])))
            rows.append('    { %sPub, sizeof(%sPub), %sSig, sizeof(%sSig),\n      %s, %s, true },\n'
                        % (base, base, base, base, mref, 'true' if name[0] == 'L' else 'false'))
            print('  %-11s %-5s %-44s sig %6d B' % (fam, name, desc[:44], len(sig)))
        arrays.append('#endif /* SSF_LMS_CONFIG_ENABLE_%s */\n\n' % fam)
        rows.append('#endif /* SSF_LMS_CONFIG_ENABLE_%s */\n' % fam)
    # Family-rule cases: accepted by the oracle, rejected by SSF in every configuration
    arrays.append('/* Family rules: valid by RFC 8554 alone, rejected by SSF (wip/lms_plan.txt 10.4) */\n')
    rows.append('    /* Family rules: expected false */\n')
    k = tree_key('SHA256_M32', 5, 8, 9, 'rule tree', ot_fam='SHA256_M24')
    rpub, rsig = k.publicKey().serialize(), k.sign(MSGS[1])
    if not P.LmsPublicKey.deserialize(rpub).verify(MSGS[1], rsig):
        sys.exit('gen_lms_oracle: oracle rejects the mixed tree')
    rules = [('R0', rpub, rsig, False, 'SHA-256 M32 tree with SHA-256/192 N24 LM-OTS')]
    for i, fams in enumerate((('SHA256_M32', 'SHAKE_M32'), ('SHA256_M32', 'SHA256_M24'),
                              ('SHAKE_M24', 'SHAKE_M32'))):
        rpub, rsig = hss_case(None, ((5, 8, 4), (5, 4, 11)), MSGS[1], 'rule %d' % i, fams)
        rules.append(('R%d' % (i + 1), rpub, rsig, True, 'HSS L = 2, %s over %s' % fams))
    for name, rpub, rsig, hss, desc in rules:
        base = '_utOr%s' % name
        arrays.append('/* %s */\n' % desc + carray(base + 'Pub', rpub) + carray(base + 'Sig', rsig))
        rows.append('    { %sPub, sizeof(%sPub), %sSig, sizeof(%sSig),\n      _utOracleMsg1, 1u, %s, '
                    'false },\n' % (base, base, base, base, 'true' if hss else 'false'))
        total += len(rpub) + len(rsig)
        print('  rule %s: %s' % (name, desc))
    out = ['/* Generated by unittest/tools/gen_lms_oracle.py with the pyhsslms oracle; do not edit. */\n'
           '/* msg NULL: the generated message, byte i = (i * 167 + (i >> 9) + 7) mod 256.        */\n'
           '#ifndef SSFLMS_UT_ORACLE_H_INCLUDE\n#define SSFLMS_UT_ORACLE_H_INCLUDE\n\n'
           '#define _UT_ORACLE_GEN_LEN (%uul)\n\n' % GEN_LEN,
           'typedef struct\n{\n    const uint8_t *pub;\n    size_t pubLen;\n    const uint8_t *sig;\n'
           '    size_t sigLen;\n    const uint8_t *msg;\n    size_t msgLen;\n'
           '    bool hss;                             /* HSS key and signature, else bare LMS */\n'
           '    bool pass;                            /* Expected result */\n'
           '} SSFLMSUTOracle_t;\n\n']
    out += arrays
    out.append('static const SSFLMSUTOracle_t _utOracle[] = {\n')
    out += rows
    out.append('    { NULL, 0, NULL, 0, NULL, 0, false, false } /* End marker */\n};\n\n')
    out.append('#endif /* SSFLMS_UT_ORACLE_H_INCLUDE */\n')
    with open(OUT, 'w') as f: f.write(''.join(out))
    print('wrote %s (%d B of keys and signatures)' % (os.path.relpath(OUT), total))


if __name__ == '__main__':
    main()
