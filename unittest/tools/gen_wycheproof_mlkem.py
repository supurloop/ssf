#!/usr/bin/env python3
"""Generate a C header from the C2SP Wycheproof ML-KEM test vectors.

Reads tools/wycheproof_data/mlkem_<n>_{test,encaps_test,keygen_seed_test,
semi_expanded_decaps_test}.json for n = 512, 768, 1024 and writes _crypto/wycheproof_mlkem.h.
Inputs are stored in full; outputs the unit test computes itself (ek, dk, c) are stored as
SHA3-256 digests, and the shared secret K in full:
  test                  seed, c (any length) -> SHA3-256(ek), K; invalid: c length wrong
                        (the cases with a seed of the wrong length are left out: the API takes
                        a 64-byte array; OpenSSL is checked to refuse each)
  encaps_test           ek (any length), m -> SHA3-256(c), K; invalid: ek fails FIPS 203 7.2
  keygen_seed_test      seed -> SHA3-256(ek), SHA3-256(dk)
  semi_expanded_decaps  dk, c (any lengths) -> K; invalid: lengths or the 7.3 hash check
Each set's tables are compiled only when its SSF_MLKEM_CONFIG_ENABLE_<n> switch is 1.

Before writing, every vector is rechecked with the openssl command-line tool (OpenSSL 3.5 or
later), used as a black-box oracle: valid keys and results must be reproduced, and every
invalid ek, dk or c must be refused (on key import or by pkeyutl). The script also runs the
FIPS 203 7.2 / 7.3 checks itself and they must agree. Any mismatch stops the script.

Source: https://github.com/C2SP/wycheproof (testvectors_v1/)

Usage (from unittest/):
    python3 tools/gen_wycheproof_mlkem.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

UT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = UT_DIR / "tools" / "wycheproof_data"
OUT_PATH = UT_DIR / "_crypto" / "wycheproof_mlkem.h"

SETS = {512: 2, 768: 3, 1024: 4}  # parameter set -> k
SIZES = {512: (800, 1632, 768), 768: (1184, 2400, 1088), 1024: (1568, 3168, 1568)}
OIDS = {512: "0609608648016503040401", 768: "0609608648016503040402",
        1024: "0609608648016503040403"}
BYTES_PER_LINE = 22
RULE = "/* " + "-" * 93 + " */"


def comment(text):
    """One banner comment line padded to the SSF width."""
    return ("/* " + text).ljust(96) + " */"


def c_bytes(data, indent):
    """Returns the lines of a C string literal holding data, cast to const uint8_t *."""
    pad = " " * indent
    if not data:
        return [pad + '(const uint8_t *)""']
    return [pad + "(const uint8_t *)"] + [
        pad + '"' + "".join("\\x%02x" % b for b in data[i:i + BYTES_PER_LINE]) + '"'
        for i in range(0, len(data), BYTES_PER_LINE)]


def sha3(data):
    """SHA3-256 digest."""
    return hashlib.sha3_256(data).digest()


def der_len(n):
    """DER length octets."""
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82]) + n.to_bytes(2, "big")


def tlv(tag, body):
    """One DER TLV."""
    return bytes([tag]) + der_len(len(body)) + body


def run(*args):
    """Runs openssl; returns (ok, stdout)."""
    r = subprocess.run(("openssl",) + args, capture_output=True)
    return r.returncode == 0, r.stdout


def must(*args):
    """Runs openssl; stops the script on failure."""
    ok, out = run(*args)
    if not ok:
        sys.exit("openssl %s failed" % " ".join(args[:2]))
    return out


def ek_ok(n, ek):
    """FIPS 203 7.2: length and every 12-bit coefficient below q."""
    k = SETS[n]
    if len(ek) != SIZES[n][0]:
        return False
    for i in range(0, 384 * k, 3):
        a = ek[i] | ((ek[i + 1] & 15) << 8)
        b = (ek[i + 1] >> 4) | (ek[i + 2] << 4)
        if a >= 3329 or b >= 3329:
            return False
    return True


def dk_ok(n, dk):
    """FIPS 203 7.3 key part: length and H(ek part) equals the stored hash."""
    k = SETS[n]
    if len(dk) != SIZES[n][1]:
        return False
    return sha3(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]


class Oracle:
    """The openssl CLI as a black box, with its files in one temporary directory."""

    def __init__(self, tmp):
        self.tmp = tmp

    def path(self, name):
        return os.path.join(self.tmp, name)

    def keygen(self, n, seed):
        """Returns (ek, dk) that OpenSSL makes from the 64-byte seed; leaves s.pem."""
        must("genpkey", "-algorithm", "ML-KEM-%d" % n, "-pkeyopt", "hexseed:" + seed.hex(),
             "-out", self.path("s.pem"))
        ekLen, dkLen, _ = SIZES[n]
        pub = must("pkey", "-in", self.path("s.pem"), "-pubout", "-outform", "DER")
        priv = must("pkey", "-in", self.path("s.pem"), "-outform", "DER")
        return pub[-ekLen:], priv[-dkLen:]

    def ek_file(self, n, ek):
        """Writes ek as SubjectPublicKeyInfo; returns (imported, PEM path)."""
        Path(self.path("ek.der")).write_bytes(
            tlv(0x30, tlv(0x30, bytes.fromhex(OIDS[n])) + tlv(0x03, b"\x00" + ek)))
        ok, _ = run("pkey", "-pubin", "-inform", "DER", "-in", self.path("ek.der"),
                    "-out", self.path("ek.pem"))
        return ok, self.path("ek.pem")

    def dk_file(self, n, dk):
        """Writes dk (expanded) as PKCS #8 DER; returns (imported, path)."""
        Path(self.path("dk.der")).write_bytes(
            tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, bytes.fromhex(OIDS[n])) +
                tlv(0x04, tlv(0x04, dk))))
        ok, _ = run("pkey", "-inform", "DER", "-in", self.path("dk.der"), "-noout")
        return ok, self.path("dk.der")

    def encap(self, pem, m):
        """Returns (c, K) of OpenSSL's encapsulation with the chosen m."""
        must("pkeyutl", "-encap", "-pubin", "-inkey", pem, "-pkeyopt", "hexikme:" + m.hex(),
             "-out", self.path("c.bin"), "-secret", self.path("k.bin"))
        return Path(self.path("c.bin")).read_bytes(), Path(self.path("k.bin")).read_bytes()

    def decap(self, key, c, der):
        """Returns K, or None if OpenSSL refuses."""
        Path(self.path("c.bin")).write_bytes(c)
        args = ("pkeyutl", "-decap", "-inkey", key) + (("-keyform", "DER") if der else ()) + (
            "-in", self.path("c.bin"), "-secret", self.path("k.bin"))
        ok, _ = run(*args)
        return Path(self.path("k.bin")).read_bytes() if ok else None


def load(n, kind):
    """Returns the tests of one file with each group's parameter set checked."""
    d = json.loads((DATA_DIR / ("mlkem_%d_%s.json" % (n, kind))).read_text())
    out = []
    for g in d["testGroups"]:
        if g["parameterSet"] != "ML-KEM-%d" % n:
            sys.exit("mlkem_%d_%s: group parameter set %s" % (n, kind, g["parameterSet"]))
        out += g["tests"]
    return out


def fail(n, kind, t, why):
    """Stops the script."""
    sys.exit("mlkem_%d_%s tcId %d: %s" % (n, kind, t["tcId"], why))


def collect(o, n):
    """Returns the checked vectors of one parameter set."""
    h = bytes.fromhex
    ekLen, dkLen, cLen = SIZES[n]
    data = {"test": [], "encaps": [], "keygen": [], "semi": [], "skipped": 0}

    for t in load(n, "test"):
        seed, c, valid = h(t["seed"]), h(t["c"]), t["result"] == "valid"
        if len(seed) != 64:
            # The API takes the seed as a 64-byte array, so a seed of another length cannot
            # be passed; these are left out after OpenSSL is seen to refuse them
            ok, _ = run("genpkey", "-algorithm", "ML-KEM-%d" % n, "-pkeyopt",
                        "hexseed:" + seed.hex(), "-out", o.path("x.pem"))
            if valid or ok:
                fail(n, "test", t, "seed of %d bytes not refused" % len(seed))
            data["skipped"] += 1
            continue
        if t["result"] not in ("valid", "invalid") or valid != (len(c) == cLen):
            fail(n, "test", t, "result does not follow the c length")
        ek, _ = o.keygen(n, seed)
        if ek != h(t["ek"]):
            fail(n, "test", t, "OpenSSL ek differs")
        k = o.decap(o.path("s.pem"), c, False)
        if (valid and k != h(t["K"])) or (not valid and k is not None):
            fail(n, "test", t, "OpenSSL decapsulation disagrees")
        data["test"].append((t["tcId"], seed, sha3(ek), c, h(t["K"]) if valid else b"", valid))

    for t in load(n, "encaps_test"):
        ek, m, valid = h(t["ek"]), h(t["m"]), t["result"] == "valid"
        imported, pem = o.ek_file(n, ek)
        if ek_ok(n, ek) != valid or imported != valid:
            fail(n, "encaps_test", t, "7.2 verdicts disagree")
        c, k = b"", b""
        if valid:
            c, k = o.encap(pem, m)
            if c != h(t["c"]) or k != h(t["K"]):
                fail(n, "encaps_test", t, "OpenSSL encapsulation differs")
        data["encaps"].append((t["tcId"], ek, m, sha3(c) if valid else b"", k, valid))

    for t in load(n, "keygen_seed_test"):
        seed = h(t["seed"])
        ek, dk = o.keygen(n, seed)
        if t["result"] != "valid" or ek != h(t["ek"]) or dk != h(t["dk"]):
            fail(n, "keygen_seed_test", t, "OpenSSL keys differ")
        data["keygen"].append((t["tcId"], seed, sha3(ek), sha3(dk)))

    for t in load(n, "semi_expanded_decaps_test"):
        dk, c, valid = h(t["dk"]), h(t["c"]), t["result"] == "valid"
        mine = dk_ok(n, dk) and len(c) == cLen
        imported, key = o.dk_file(n, dk)
        k = o.decap(key, c, True) if imported else None
        if mine != valid or (k is not None) != valid or (valid and k != h(t["K"])):
            fail(n, "semi_expanded_decaps_test", t, "verdicts disagree")
        data["semi"].append((t["tcId"], dk, c, h(t["K"]) if valid else b"", valid))
    return data


def main():
    """Rechecks the vectors and writes the header."""
    with tempfile.TemporaryDirectory() as tmp:
        o = Oracle(tmp)
        data = {n: collect(o, n) for n in SETS}
    kinds = ("test", "encaps", "keygen", "semi")
    counts = ["ML-KEM-%d: %s" % (n, " / ".join(str(len(data[n][x])) for x in kinds))
              for n in SETS]
    out = [RULE,
           comment("Small System Framework"),
           comment(""),
           comment("wycheproof_mlkem.h"),
           comment("C2SP Wycheproof ML-KEM vectors. Outputs the test computes (ek, dk, c) are"),
           comment("stored as SHA3-256 digests; inputs and K in full."),
           comment("Tests per set (test / encaps / keygen_seed / semi_expanded_decaps):")] + [
           comment("  " + c) for c in counts] + [
           comment("Left out (seed not 64 bytes; the API takes a 64-byte array): %s." %
                   ", ".join("%d" % data[n]["skipped"] for n in SETS)),
           comment("Every vector was rechecked with OpenSSL before writing."),
           comment(""),
           comment("Generated by tools/gen_wycheproof_mlkem.py from tools/wycheproof_data/."),
           comment("Do not edit; re-run the generator."),
           comment("Source: https://github.com/C2SP/wycheproof (testvectors_v1/), Apache 2.0"),
           comment(""),
           comment("BSD-3-Clause License"),
           comment("Copyright 2026 Supurloop Software LLC"),
           RULE,
           "#ifndef SSF_WYCHEPROOF_MLKEM_H_INCLUDE",
           "#define SSF_WYCHEPROOF_MLKEM_H_INCLUDE",
           "",
           "#include <stdint.h>",
           "#include <stddef.h>",
           "",
           "typedef struct",
           "{",
           "    uint16_t tcId;",
           "    const uint8_t *seed; /* d || z */",
           "    const uint8_t *ekHash; /* SHA3-256(ek) */",
           "    const uint8_t *c;",
           "    size_t cLen;",
           "    const uint8_t *k; /* Empty when invalid */",
           "    uint8_t valid;",
           "} SSFMLKEMWPDecaps_t;",
           "",
           "typedef struct",
           "{",
           "    uint16_t tcId;",
           "    const uint8_t *ek;",
           "    size_t ekLen;",
           "    const uint8_t *m;",
           "    const uint8_t *cHash; /* SHA3-256(c); empty when invalid */",
           "    const uint8_t *k; /* Empty when invalid */",
           "    uint8_t valid;",
           "} SSFMLKEMWPEncaps_t;",
           "",
           "typedef struct",
           "{",
           "    uint16_t tcId;",
           "    const uint8_t *seed; /* d || z */",
           "    const uint8_t *ekHash; /* SHA3-256(ek) */",
           "    const uint8_t *dkHash; /* SHA3-256(dk) */",
           "} SSFMLKEMWPKeyGen_t;",
           "",
           "typedef struct",
           "{",
           "    uint16_t tcId;",
           "    const uint8_t *dk;",
           "    size_t dkLen;",
           "    const uint8_t *c;",
           "    size_t cLen;",
           "    const uint8_t *k; /* Empty when invalid */",
           "    uint8_t valid;",
           "} SSFMLKEMWPSemi_t;",
           "",
           "typedef struct",
           "{",
           "    uint16_t paramSet; /* 512, 768 or 1024 */",
           "    const SSFMLKEMWPDecaps_t *decaps;",
           "    uint16_t decapsCount;",
           "    const SSFMLKEMWPEncaps_t *encaps;",
           "    uint16_t encapsCount;",
           "    const SSFMLKEMWPKeyGen_t *keyGen;",
           "    uint16_t keyGenCount;",
           "    const SSFMLKEMWPSemi_t *semi;",
           "    uint16_t semiCount;",
           "} SSFMLKEMWPSet_t;",
           ""]

    def entry(tc, fields):
        """One initializer: bytes fields as literals, ints as they are."""
        out.append("    { %du," % tc)
        for f in fields:
            if isinstance(f, (bytes, bytearray)):
                out.extend(c_bytes(f, 6))
                out[-1] += ","
            else:
                out.append("      %du," % f)
        out[-1] = out[-1][:-1] + " },"

    for n in SETS:
        p = "_wpMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("static const SSFMLKEMWPDecaps_t %sDecaps[] = {" % p)
        for tc, seed, ekh, c, k, valid in data[n]["test"]:
            entry(tc, (seed, ekh, c, len(c), k, int(valid)))
        out.append("};")
        out.append("static const SSFMLKEMWPEncaps_t %sEncaps[] = {" % p)
        for tc, ek, m, ch, k, valid in data[n]["encaps"]:
            entry(tc, (ek, len(ek), m, ch, k, int(valid)))
        out.append("};")
        out.append("static const SSFMLKEMWPKeyGen_t %sKeyGen[] = {" % p)
        for tc, seed, ekh, dkh in data[n]["keygen"]:
            entry(tc, (seed, ekh, dkh))
        out.append("};")
        out.append("static const SSFMLKEMWPSemi_t %sSemi[] = {" % p)
        for tc, dk, c, k, valid in data[n]["semi"]:
            entry(tc, (dk, len(dk), c, len(c), k, int(valid)))
        out.append("};")
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
        out.append("")
    out.append("static const SSFMLKEMWPSet_t _wpMLKEMSets[] = {")
    for n in SETS:
        p = "_wpMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("    { %du, %sDecaps, %du, %sEncaps, %du," %
                   (n, p, len(data[n]["test"]), p, len(data[n]["encaps"])))
        out.append("      %sKeyGen, %du, %sSemi, %du }," %
                   (p, len(data[n]["keygen"]), p, len(data[n]["semi"])))
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
    out += ["};", "",
            "#define SSF_WP_MLKEM_SET_COUNT (sizeof(_wpMLKEMSets) / sizeof(_wpMLKEMSets[0]))",
            "", "#endif /* SSF_WYCHEPROOF_MLKEM_H_INCLUDE */", ""]
    for i, line in enumerate(out):
        if len(line) > 99:
            sys.exit("line %d too long: %d" % (i + 1, len(line)))
    OUT_PATH.write_text("\n".join(out))
    print("wrote %s (%s)" % (OUT_PATH, "; ".join(counts)))


if __name__ == "__main__":
    main()
