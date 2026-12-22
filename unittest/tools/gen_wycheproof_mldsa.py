#!/usr/bin/env python3
"""Generate a C header from the C2SP Wycheproof ML-DSA test vectors.

Reads tools/wycheproof_data/mldsa_<n>_verify_test.json, mldsa_<n>_sign_seed_test.json and
mldsa_<n>_sign_noseed_test.json (n = 44, 65, 87) and writes _crypto/wycheproof_mldsa.h with,
per parameter set:
  verify  every test: public key (as given, including the deliberately wrong lengths),
          message, context string, signature -> valid or invalid.
  sign    the tests of both sign files: the key (the 32-byte seed, or the expanded secret key
          as given, including wrong lengths and out-of-range contents), the message and
          context string or mu alone, rnd where the test has one -> SHA-256 of the signature,
          or invalid. The tests with a seed of the wrong length are left out: SSF's interface
          takes a seed of fixed size.
Each set's tables are compiled only when its SSF_MLDSA_CONFIG_ENABLE_<n> switch is 1.

Before writing, every vector is rechecked with the openssl command-line tool (OpenSSL 3.5 or
later), used as a black-box oracle: pkeyutl -verify must accept exactly the tests Wycheproof
marks valid (a key openssl cannot load, or a context string over 255 bytes, counts as
rejected); for the sign tests genpkey from the seed must give the group's public key and
pkeyutl -verify must accept the signature, and mu is recomputed from the public key, context
string and message. Any mismatch stops the script.

Source: https://github.com/C2SP/wycheproof (testvectors_v1/)

Usage (from unittest/):
    python3 tools/gen_wycheproof_mldsa.py
"""
import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mldsa_vec import (SETS, SIZES, RULE, IFACE_PURE, IFACE_MU, comment, Data,  # noqa: E402
                       openssl_keys, openssl_verify)

UT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = UT_DIR / "tools" / "wycheproof_data"
OUT_PATH = UT_DIR / "_crypto" / "wycheproof_mldsa.h"


def verify_tests(tmp, n):
    """Returns ([pk per group], [test]) for set n."""
    with open(DATA_DIR / ("mldsa_%d_verify_test.json" % n)) as f:
        d = json.load(f)
    if d["algorithm"] != "ML-DSA-%d" % n:
        sys.exit("verify %d: unexpected algorithm" % n)
    pks = []
    tests = []
    for gi, g in enumerate(d["testGroups"]):
        pk = bytes.fromhex(g["publicKey"])
        pks.append(pk)
        for t in g["tests"]:
            if t["result"] not in ("valid", "invalid"):
                sys.exit("verify %d tcId %d: result %s" % (n, t["tcId"], t["result"]))
            valid = t["result"] == "valid"
            msg = bytes.fromhex(t["msg"])
            ctx = bytes.fromhex(t.get("ctx", ""))
            sig = bytes.fromhex(t["sig"])
            if openssl_verify(tmp, n, pk, IFACE_PURE, msg, ctx, sig) != valid:
                sys.exit("verify %d tcId %d: OpenSSL disagrees" % (n, t["tcId"]))
            tests.append((t["tcId"], valid, gi, msg, ctx, sig))
    if len(tests) != d["numberOfTests"]:
        sys.exit("verify %d: test count" % n)
    return pks, tests


def sign_tests(tmp, n, kind):
    """Returns ([(tcId, valid, seeded, key, msg, ctx, mu, rnd, SHA-256(sig))], skipped) for
    one sign file of set n; msg, mu, rnd and the hash are None where the test has none."""
    with open(DATA_DIR / ("mldsa_%d_sign_%s_test.json" % (n, kind))) as f:
        d = json.load(f)
    if d["algorithm"] != "ML-DSA-%d" % n:
        sys.exit("sign %d: unexpected algorithm" % n)
    seeded = kind == "seed"
    tests = []
    skipped = 0
    count = 0
    for g in d["testGroups"]:
        key = bytes.fromhex(g["privateSeed" if seeded else "privateKey"])
        pk = bytes.fromhex(g["publicKey"]) if g.get("publicKey") else None
        for t in g["tests"]:
            what = "sign %s %d tcId %d" % (kind, n, t["tcId"])
            count += 1
            if t["result"] not in ("valid", "invalid"):
                sys.exit(what + ": result " + t["result"])
            valid = t["result"] == "valid"
            msg = bytes.fromhex(t["msg"]) if "msg" in t else None
            ctx = bytes.fromhex(t.get("ctx", ""))
            mu = bytes.fromhex(t["mu"]) if "mu" in t else None
            rnd = bytes.fromhex(t["rnd"]) if "rnd" in t else None
            if seeded and len(key) != 32:
                if valid:
                    sys.exit(what + ": valid with a seed of the wrong length")
                skipped += 1
                continue
            if not valid:
                if t["sig"] != "" or msg is None:
                    sys.exit(what + ": unexpected invalid test")
                tests.append((t["tcId"], False, seeded, key, msg, ctx, None, None, None))
                continue
            sig = bytes.fromhex(t["sig"])
            if (pk is None or len(sig) != SIZES[n][2] or len(ctx) > 255 or
                    (msg is None and mu is None) or (mu is not None and len(mu) != 64) or
                    (rnd is not None and len(rnd) != 32) or
                    (not seeded and len(key) != SIZES[n][1])):
                sys.exit(what + ": unexpected form")
            if seeded and openssl_keys(tmp, n, key)[0] != pk:
                sys.exit(what + ": OpenSSL public key differs")
            if msg is not None:
                tr = hashlib.shake_256(pk).digest(64)
                want = hashlib.shake_256(tr + bytes([0, len(ctx)]) + ctx + msg).digest(64)
                if mu is not None and mu != want:
                    sys.exit(what + ": mu differs")
                ok = openssl_verify(tmp, n, pk, IFACE_PURE, msg, ctx, sig)
            else:
                ok = openssl_verify(tmp, n, pk, IFACE_MU, mu, b"", sig)
            if not ok:
                sys.exit(what + ": OpenSSL refuses the signature")
            tests.append((t["tcId"], True, seeded, key, msg, ctx, mu, rnd,
                          hashlib.sha256(sig).digest()))
    if count != d["numberOfTests"]:
        sys.exit("sign %s %d: test count" % (kind, n))
    return tests, skipped


def main():
    data = {}
    sign = {}
    skipped = 0
    with tempfile.TemporaryDirectory() as tmp:
        for n in SETS:
            data[n] = verify_tests(tmp, n)
            sign[n] = []
            for kind in ("seed", "noseed"):
                tests, skip = sign_tests(tmp, n, kind)
                sign[n] += tests
                skipped += skip

    L = [RULE, comment("Small System Framework"), comment(""), comment("wycheproof_mldsa.h"),
         comment("C2SP Wycheproof ML-DSA (FIPS 204) vectors: verify, every test of each file;"),
         comment("sign (seed and expanded-key files), the expected signatures as SHA-256"),
         comment("hashes, without the %d tests whose seed has the wrong length." % skipped),
         comment("Tests per set (verify, of which valid / sign, of which valid):")]
    for n in SETS:
        L.append(comment("  ML-DSA-%d: %d, %d / %d, %d"
                         % (n, len(data[n][1]), sum(1 for t in data[n][1] if t[1]),
                            len(sign[n]), sum(1 for t in sign[n] if t[1]))))
    L += [comment("Every vector was rechecked with OpenSSL before writing."), comment(""),
          comment("Generated by tools/gen_wycheproof_mldsa.py from tools/wycheproof_data/."),
          comment("Do not edit; re-run the generator."),
          comment("Source: https://github.com/C2SP/wycheproof (testvectors_v1/)"),
          comment(""), comment("BSD-3-Clause License"),
          comment("Copyright 2026 Supurloop Software LLC"), RULE,
          "#ifndef SSF_WYCHEPROOF_MLDSA_H_INCLUDE", "#define SSF_WYCHEPROOF_MLDSA_H_INCLUDE", "",
          "#include <stdint.h>", "#include <stddef.h>", "#include <stdbool.h>", "",
          "typedef struct", "{", "    uint32_t tcId;", "    bool valid;",
          "    const uint8_t *pk;", "    size_t pkLen;", "    const uint8_t *msg;",
          "    size_t msgLen;", "    const uint8_t *ctx;", "    size_t ctxLen;",
          "    const uint8_t *sig;", "    size_t sigLen;", "} SSFMLDSAWycheproofVerify_t;", "",
          "typedef struct", "{", "    uint32_t tcId;", "    bool valid;",
          "    bool seeded;            /* key is the 32-byte seed, else the secret key */",
          "    const uint8_t *key;", "    size_t keyLen;",
          "    const uint8_t *msg;     /* NULL: mu alone is given */", "    size_t msgLen;",
          "    const uint8_t *ctx;", "    size_t ctxLen;",
          "    const uint8_t *mu;      /* NULL: not given */",
          "    const uint8_t *rnd;     /* NULL: deterministic */",
          "    const uint8_t *sigHash; /* SHA-256 of the signature; NULL: no signature */",
          "} SSFMLDSAWycheproofSign_t;", ""]
    for n in SETS:
        pks, tests = data[n]
        store = Data("_wycheproofMLDSA%dData" % n)
        T = []
        for gi, pk in enumerate(pks):
            T += ["static const uint8_t _wycheproofMLDSA%dPk%d[%du] =" % (n, gi, len(pk)), "{"]
            T += ["    " + " ".join("0x%02xu," % b for b in pk[i:i + 13])
                  for i in range(0, len(pk), 13)]
            T += ["};"]
        T += ["static const SSFMLDSAWycheproofVerify_t _wycheproofMLDSA%dVerify[] =" % n, "{"]
        for tc, valid, gi, msg, ctx, sig in tests:
            T += ["    {", "        %du, %s, _wycheproofMLDSA%dPk%d, %du,"
                  % (tc, "true" if valid else "false", n, gi, len(pks[gi]))]
            T += store.ref(msg, 8)
            T[-1] += ","
            T += ["        %du," % len(msg)]
            T += store.ref(ctx, 8)
            T[-1] += ","
            T += ["        %du," % len(ctx)]
            T += store.ref(sig, 8)
            T[-1] += ","
            T += ["        %du" % len(sig)]
            T += ["    },"]
        T += ["};", "#define SSF_WYCHEPROOF_MLDSA_%d_VERIFY_COUNT (%du)" % (n, len(tests)), "",
              "#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1",
              "static const SSFMLDSAWycheproofSign_t _wycheproofMLDSA%dSign[] =" % n, "{"]
        for tc, valid, seeded, key, msg, ctx, mu, rnd, sigh in sign[n]:
            T += ["    {", "        %du, %s, %s," % (tc, "true" if valid else "false",
                                                    "true" if seeded else "false")]
            T += store.ref(key, 8) if seeded else ["        " + store.named(key)]
            T[-1] += ","
            T += ["        %du," % len(key)]
            for i, item in enumerate((msg, ctx, mu, rnd, sigh)):
                T += store.ref(item, 8) if item is not None else ["        NULL"]
                T[-1] += ","
                if i < 2:
                    T += ["        %du," % (len(item) if item is not None else 0)]
            T += ["    },"]
        L += ["#if SSF_MLDSA_CONFIG_ENABLE_%d == 1" % n] + store.take() + T
        L += ["};", "#define SSF_WYCHEPROOF_MLDSA_%d_SIGN_COUNT (%du)" % (n, len(sign[n])),
              "#endif /* SSF_MLDSA_CONFIG_ENABLE_SIGN */",
              "#endif /* SSF_MLDSA_CONFIG_ENABLE_%d */" % n, ""]
    L += ["#endif /* SSF_WYCHEPROOF_MLDSA_H_INCLUDE */", ""]
    OUT_PATH.write_text("\n".join(L))
    print("wrote %s: verify %s tests, sign %s tests (%d with a seed of the wrong length "
          "skipped)" % (OUT_PATH.name, " / ".join(str(len(data[n][1])) for n in SETS),
                        " / ".join(str(len(sign[n])) for n in SETS), skipped))


if __name__ == "__main__":
    main()
