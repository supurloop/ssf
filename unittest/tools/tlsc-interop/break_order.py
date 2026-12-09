#!/usr/bin/env python3
"""Self-test helper for run.sh: copies ssftlsc.c with each hybrid's shared secret in the wrong
order (RFC 10024 4.3): X25519 secret || K for X25519MLKEM768, K || ECDHE secret for
SecP256r1MLKEM768 and SecP384r1MLKEM1024. Every handshake that negotiates a hybrid must then fail
against a real server.

  break_order.py SSFTLSC_C OUT_C
"""
import sys

SWAPS = [
    # K: after the X25519 secret, or before the ECDHE secret
    ('&sharedSecret[mlkemFirst ? 0u : hy.ecSize]))',
     '&sharedSecret[mlkemFirst ? 32u : 0u]))'),
    # The X25519 secret first
    ('&sharedSecret[SSF_MLKEM_SHARED_SIZE]))',
     'sharedSecret))'),
    # The ECDHE secret after K
    ('            memcpy(sharedSecret, ecdhSecret, secretLen);\n        }\n'
     '        sharedLen = secretLen + SSF_MLKEM_SHARED_SIZE;',
     '            memcpy(&sharedSecret[SSF_MLKEM_SHARED_SIZE], ecdhSecret, secretLen);\n        }\n'
     '        sharedLen = secretLen + SSF_MLKEM_SHARED_SIZE;'),
]

src, out = sys.argv[1], sys.argv[2]
with open(src) as f: text = f.read()
for old, new in SWAPS:
    if text.count(old) != 1:
        sys.exit('break_order: expected one "%s" in %s, found %d' % (old, src, text.count(old)))
    text = text.replace(old, new)
with open(out, 'w') as f: f.write(text)
