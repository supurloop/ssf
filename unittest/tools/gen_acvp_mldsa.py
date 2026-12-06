#!/usr/bin/env python3
"""Generate a C header from the NIST ACVP ML-DSA test vectors.

Reads internalProjection.json of ML-DSA-keyGen-FIPS204 and ML-DSA-sigVer-FIPS204 under
tools/acvp_data/mldsa/ (ACVP-Server gen-val/json-files) and writes _crypto/acvp_mldsa.h with,
per parameter set:
  keyGen  seed -> SHA-256 of pk and SHA-256 of sk. The keys are not stored: the test hashes
          the keys it generates (the whole keys would add 0.4 MB of data).
  sigVer  pk, message form, signature -> pass / fail, for the three interfaces SSF has:
          external pure (message and context string), external mu (mu given), and internal
          (the formatted message M' given). The pre-hash (HashML-DSA) groups are skipped:
          SSF does not implement HashML-DSA.
Each set's tables are compiled only when its SSF_MLDSA_CONFIG_ENABLE_<n> switch is 1.

Before writing, every vector is rechecked with the openssl command-line tool (OpenSSL 3.5 or
later), used as a black-box oracle: genpkey from the seed must give the file's pk and sk, and
pkeyutl -verify must accept exactly the signatures ACVP marks as passing. Any mismatch, or a
failing openssl call, stops the script.

Source: https://github.com/usnistgov/ACVP-Server (gen-val/json-files/)

Usage (from unittest/):
    python3 tools/gen_acvp_mldsa.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mldsa_vec import (SETS, SIZES, RULE, IFACE_PURE, IFACE_MU, IFACE_INTERNAL,  # noqa: E402
                       comment, Data, openssl_verify)

UT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = UT_DIR / "tools" / "acvp_data" / "mldsa"
OUT_PATH = UT_DIR / "_crypto" / "acvp_mldsa.h"


def load(name):
    with open(DATA_DIR / name / "internalProjection.json") as f:
        return json.load(f)


def openssl(*args):
    """Runs openssl; stops the script on failure."""
    r = subprocess.run(("openssl",) + args, capture_output=True)
    if r.returncode != 0:
        sys.exit("openssl %s failed: %s" % (" ".join(args[:2]), r.stderr.decode()[:300]))
    return r.stdout


def keygen_tests(tmp):
    """Returns {set: [(tcId, seed, SHA-256(pk), SHA-256(sk))]}."""
    out = {n: [] for n in SETS}
    key = os.path.join(tmp, "k.pem")
    for g in load("ML-DSA-keyGen-FIPS204")["testGroups"]:
        n = int(g["parameterSet"].split("-")[-1])
        for t in g["tests"]:
            seed = bytes.fromhex(t["seed"])
            pk = bytes.fromhex(t["pk"])
            sk = bytes.fromhex(t["sk"])
            if len(seed) != 32 or len(pk) != SIZES[n][0] or len(sk) != SIZES[n][1]:
                sys.exit("keyGen %d tcId %d: unexpected length" % (n, t["tcId"]))
            openssl("genpkey", "-algorithm", "ML-DSA-%d" % n, "-pkeyopt",
                    "hexseed:" + seed.hex(), "-out", key)
            pub = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
            priv = openssl("pkey", "-in", key, "-outform", "DER")
            if pub[-len(pk):] != pk or priv[-len(sk):] != sk:
                sys.exit("keyGen %d tcId %d: OpenSSL keys differ" % (n, t["tcId"]))
            out[n].append((t["tcId"], seed, hashlib.sha256(pk).digest(),
                           hashlib.sha256(sk).digest()))
    return out


def sigver_tests(tmp):
    """Returns {set: [test]} and the number of pre-hash tests skipped."""
    out = {n: [] for n in SETS}
    skipped = 0
    for g in load("ML-DSA-sigVer-FIPS204")["testGroups"]:
        n = int(g["parameterSet"].split("-")[-1])
        if g["preHash"] == "preHash":
            skipped += len(g["tests"])
            continue
        if g["signatureInterface"] == "external":
            if g["preHash"] != "pure" or g["externalMu"]:
                sys.exit("sigVer: unexpected external group")
            iface = IFACE_PURE
        else:
            iface = IFACE_MU if g["externalMu"] else IFACE_INTERNAL
        for t in g["tests"]:
            pk = bytes.fromhex(t["pk"])
            sig = bytes.fromhex(t["signature"])
            msg = bytes.fromhex(t["mu"] if iface == IFACE_MU else t["message"])
            ctx = bytes.fromhex(t.get("context", "")) if iface == IFACE_PURE else b""
            if len(pk) != SIZES[n][0] or len(sig) != SIZES[n][2] or len(ctx) > 255:
                sys.exit("sigVer %d tcId %d: unexpected length" % (n, t["tcId"]))
            if iface == IFACE_MU and len(msg) != 64:
                sys.exit("sigVer %d tcId %d: mu is not 64 bytes" % (n, t["tcId"]))
            if openssl_verify(tmp, n, pk, iface, msg, ctx, sig) != t["testPassed"]:
                sys.exit("sigVer %d tcId %d: OpenSSL disagrees" % (n, t["tcId"]))
            out[n].append((t["tcId"], iface, t["testPassed"], pk, msg, ctx, sig))
    return out, skipped


def main():
    with tempfile.TemporaryDirectory() as tmp:
        keygen = keygen_tests(tmp)
        sigver, skipped = sigver_tests(tmp)

    L = [RULE, comment("Small System Framework"), comment(""), comment("acvp_mldsa.h"),
         comment("NIST ACVP ML-DSA (FIPS 204) vectors: keyGen (the expected keys as SHA-256"),
         comment("hashes), and sigVer for the external pure, external mu and internal"),
         comment("interfaces. The %d pre-hash (HashML-DSA) sigVer tests are not included."
                 % skipped),
         comment("Tests per set (keyGen / sigVer):")]
    for n in SETS:
        L.append(comment("  ML-DSA-%d: %d / %d" % (n, len(keygen[n]), len(sigver[n]))))
    L += [comment("Every vector was rechecked with OpenSSL before writing."), comment(""),
          comment("Generated by tools/gen_acvp_mldsa.py from tools/acvp_data/mldsa/."),
          comment("Do not edit; re-run the generator."),
          comment("Source: https://github.com/usnistgov/ACVP-Server (gen-val/json-files/)"),
          comment(""), comment("BSD-3-Clause License"),
          comment("Copyright 2026 Supurloop Software LLC"), RULE,
          "#ifndef SSF_ACVP_MLDSA_H_INCLUDE", "#define SSF_ACVP_MLDSA_H_INCLUDE", "",
          "#include <stdint.h>", "#include <stddef.h>", "#include <stdbool.h>", "",
          "/* Message forms: msg is the message (with ctx), mu, or the formatted message M' */",
          "#define SSF_ACVP_MLDSA_IFACE_PURE (%du)" % IFACE_PURE,
          "#define SSF_ACVP_MLDSA_IFACE_MU (%du)" % IFACE_MU,
          "#define SSF_ACVP_MLDSA_IFACE_INTERNAL (%du)" % IFACE_INTERNAL, "",
          "typedef struct", "{", "    uint32_t tcId;", "    uint8_t iface;", "    bool pass;",
          "    const uint8_t *pk;", "    const uint8_t *msg;", "    size_t msgLen;",
          "    const uint8_t *ctx;", "    size_t ctxLen;", "    const uint8_t *sig;",
          "} SSFMLDSAACVPSigVer_t;", "",
          "typedef struct", "{", "    uint32_t tcId;", "    const uint8_t *seed;",
          "    const uint8_t *pkHash; /* SHA-256 of the public key */",
          "    const uint8_t *skHash; /* SHA-256 of the expanded secret key */",
          "} SSFMLDSAACVPKeyGen_t;", ""]
    for n in SETS:
        data = Data("_acvpMLDSA%dData" % n)
        T = ["static const SSFMLDSAACVPSigVer_t _acvpMLDSA%dSigVer[] =" % n, "{"]
        for tc, iface, ok, pk, msg, ctx, sig in sigver[n]:
            T += ["    {", "        %du, %du, %s," % (tc, iface, "true" if ok else "false")]
            T += data.ref(pk, 8)
            T[-1] += ","
            T += data.ref(msg, 8)
            T[-1] += ","
            T += ["        %du," % len(msg)]
            T += data.ref(ctx, 8)
            T[-1] += ","
            T += ["        %du," % len(ctx)]
            T += data.ref(sig, 8)
            T += ["    },"]
        T += ["};", "#define SSF_ACVP_MLDSA_%d_SIGVER_COUNT (%du)" % (n, len(sigver[n])),
              "", "static const SSFMLDSAACVPKeyGen_t _acvpMLDSA%dKeyGen[] =" % n, "{"]
        for tc, seed, pkh, skh in keygen[n]:
            T += ["    {", "        %du," % tc]
            for item in (seed, pkh, skh):
                T += data.ref(item, 8)
                T[-1] += ","
            T += ["    },"]
        L += ["#if SSF_MLDSA_CONFIG_ENABLE_%d == 1" % n] + data.take() + T
        L += ["};", "#define SSF_ACVP_MLDSA_%d_KEYGEN_COUNT (%du)" % (n, len(keygen[n])),
              "#endif /* SSF_MLDSA_CONFIG_ENABLE_%d */" % n, ""]
    L += ["#endif /* SSF_ACVP_MLDSA_H_INCLUDE */", ""]
    OUT_PATH.write_text("\n".join(L))
    print("wrote %s: keyGen %s tests, sigVer %s tests, %d pre-hash tests skipped"
          % (OUT_PATH.name, " / ".join(str(len(keygen[n])) for n in SETS),
             " / ".join(str(len(sigver[n])) for n in SETS), skipped))


if __name__ == "__main__":
    main()
