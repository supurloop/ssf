#!/usr/bin/env python3
"""Self-test helper for run.sh: copies ssftlsc.c with the X25519MLKEM768 shared secret built as
X25519 secret || K instead of K || X25519 secret (RFC 10024 4.3). Every handshake that negotiates
the hybrid must then fail against a real server.

  break_order.py SSFTLSC_C OUT_C
"""
import sys

SWAPS = [
    ('serverPubKey, serverPubKeyLen - 32u, sharedSecret))',
     'serverPubKey, serverPubKeyLen - 32u, &sharedSecret[32]))'),
    ('&sharedSecret[SSF_MLKEM_SHARED_SIZE]))',
     'sharedSecret))'),
]

src, out = sys.argv[1], sys.argv[2]
with open(src) as f: text = f.read()
for old, new in SWAPS:
    if text.count(old) != 1:
        sys.exit('break_order: expected one "%s" in %s, found %d' % (old, src, text.count(old)))
    text = text.replace(old, new)
with open(out, 'w') as f: f.write(text)
