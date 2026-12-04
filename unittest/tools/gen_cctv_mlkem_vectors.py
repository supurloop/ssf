#!/usr/bin/env python3
"""Generate a C header from the C2SP CCTV ML-KEM modulus, strcmp and unluckysample vectors.

Reads, for n = 512, 768, 1024:
  tools/cctv_data/mlkem/modulus/ML-KEM-<n>.txt.gz       invalid encapsulation keys, one per
                                                        line (hex), as published (gzip)
  tools/cctv_data/mlkem/strcmp/ML-KEM-<n>.txt           dk, c, K
  tools/cctv_data/mlkem/unluckysample/ML-KEM-<n>.txt    d, z, ek, dk, m, K, c
and writes _crypto/cctv_mlkem.h.

modulus: every key differs from one base key in exactly one 12-bit coefficient, which is q or
more; the keys cover every position and every value q..4095. The header holds the base key
(each coefficient taken from a line that does not alter it) and one (position, value) pair per
line; the script checks that each line is exactly the base with its pair applied, that the
base itself passes the FIPS 203 7.2 check, and that OpenSSL refuses every line on import.

unluckysample: the files follow the FIPS 203 draft's key generation, so d and z are not
written; ek, m -> c, K (encapsulation, which forces long SampleNTT rejection runs) and
dk, c -> K are, each rechecked with OpenSSL. strcmp: dk, c -> K, rechecked with OpenSSL.
Each set's tables are compiled only when its SSF_MLKEM_CONFIG_ENABLE_<n> switch is 1.

Source: https://github.com/C2SP/CCTV (ML-KEM/), CC0 1.0.

Usage (from unittest/):
    python3 tools/gen_cctv_mlkem_vectors.py
"""
import gzip
import os
import subprocess
import sys
import tempfile
from pathlib import Path

UT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = UT_DIR / "tools" / "cctv_data" / "mlkem"
OUT_PATH = UT_DIR / "_crypto" / "cctv_mlkem.h"

Q = 3329
SETS = {512: 2, 768: 3, 1024: 4}  # parameter set -> k
SIZES = {512: (800, 1632, 768), 768: (1184, 2400, 1088), 1024: (1568, 3168, 1568)}
OIDS = {512: "0609608648016503040401", 768: "0609608648016503040402",
        1024: "0609608648016503040403"}
BYTES_PER_LINE = 22
WORDS_PER_LINE = 10
RULE = "/* " + "-" * 93 + " */"


def comment(text):
    """One banner comment line padded to the SSF width."""
    return ("/* " + text).ljust(96) + " */"


def c_bytes(data, indent):
    """Returns the lines of a C string literal holding data, cast to const uint8_t *."""
    pad = " " * indent
    return [pad + "(const uint8_t *)"] + [
        pad + '"' + "".join("\\x%02x" % b for b in data[i:i + BYTES_PER_LINE]) + '"'
        for i in range(0, len(data), BYTES_PER_LINE)]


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
    """Runs openssl; returns True if it succeeded."""
    return subprocess.run(("openssl",) + args, capture_output=True).returncode == 0


def must(*args):
    """Runs openssl; stops the script on failure."""
    if not run(*args):
        sys.exit("openssl %s failed" % " ".join(args[:2]))


def decode12(data):
    """The 12-bit values of a ByteEncode_12 string, without reduction."""
    out = []
    for i in range(0, len(data), 3):
        out.append(data[i] | ((data[i + 1] & 0x0F) << 8))
        out.append((data[i + 1] >> 4) | (data[i + 2] << 4))
    return out


def encode12(vals):
    """ByteEncode_12 of 12-bit values."""
    out = bytearray()
    for i in range(0, len(vals), 2):
        a, b = vals[i], vals[i + 1]
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out)


class Oracle:
    """The openssl CLI as a black box, with its files in one temporary directory."""

    def __init__(self, tmp):
        self.tmp = tmp

    def path(self, name):
        return os.path.join(self.tmp, name)

    def ek_pem(self, n, ek):
        """Imports ek; returns its PEM path, or None if OpenSSL refuses it."""
        Path(self.path("ek.der")).write_bytes(
            tlv(0x30, tlv(0x30, bytes.fromhex(OIDS[n])) + tlv(0x03, b"\x00" + ek)))
        ok = run("pkey", "-pubin", "-inform", "DER", "-in", self.path("ek.der"),
                 "-out", self.path("ek.pem"))
        return self.path("ek.pem") if ok else None

    def encap(self, n, ek, m):
        """Returns (c, K) of OpenSSL's encapsulation with the chosen m."""
        pem = self.ek_pem(n, ek)
        if pem is None:
            sys.exit("ML-KEM-%d: OpenSSL refuses a valid ek" % n)
        must("pkeyutl", "-encap", "-pubin", "-inkey", pem, "-pkeyopt", "hexikme:" + m.hex(),
             "-out", self.path("c.bin"), "-secret", self.path("k.bin"))
        return Path(self.path("c.bin")).read_bytes(), Path(self.path("k.bin")).read_bytes()

    def decap(self, n, dk, c):
        """Returns OpenSSL's K for the expanded dk and c."""
        Path(self.path("dk.der")).write_bytes(
            tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, bytes.fromhex(OIDS[n])) +
                tlv(0x04, tlv(0x04, dk))))
        Path(self.path("c.bin")).write_bytes(c)
        must("pkeyutl", "-decap", "-inkey", self.path("dk.der"), "-keyform", "DER",
             "-in", self.path("c.bin"), "-secret", self.path("k.bin"))
        return Path(self.path("k.bin")).read_bytes()


def fields(path, names):
    """Returns {name: bytes} from 'name = hex' lines, checking the names and their order."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if [ln.split(" = ")[0] for ln in lines] != list(names):
        sys.exit("%s: unexpected fields" % path)
    return {ln.split(" = ")[0]: bytes.fromhex(ln.split(" = ")[1]) for ln in lines}


def modulus(o, n):
    """Returns (base ek, [(position, value)]) for one set, checked as described above."""
    k = SETS[n]
    ekLen = SIZES[n][0]
    path = DATA_DIR / "modulus" / ("ML-KEM-%d.txt.gz" % n)
    keys = [bytes.fromhex(ln) for ln in gzip.open(path, "rt").read().split()]
    coeffs = [decode12(x[:384 * k]) for x in keys]
    pairs = []
    for x, c in zip(keys, coeffs):
        bad = [(i, v) for i, v in enumerate(c) if v >= Q]
        if len(x) != ekLen or len(bad) != 1 or x[384 * k:] != keys[0][384 * k:]:
            sys.exit("%s: a key is not one bad coefficient on the common base" % path)
        pairs.append(bad[0])
    base = [None] * (256 * k)
    for c, (pos, _) in zip(coeffs, pairs):
        for i, v in enumerate(c):
            if i != pos:
                if base[i] is not None and base[i] != v:
                    sys.exit("%s: the keys do not share one base" % path)
                base[i] = v
    if None in base or any(v >= Q for v in base):
        sys.exit("%s: base key incomplete or not reduced" % path)
    baseEk = encode12(base) + keys[0][384 * k:]
    if o.ek_pem(n, baseEk) is None:
        sys.exit("%s: OpenSSL refuses the base key" % path)
    for x, (pos, val) in zip(keys, pairs):
        c = list(base)
        c[pos] = val
        if encode12(c) + keys[0][384 * k:] != x:
            sys.exit("%s: a key is not its base with one coefficient changed" % path)
        if o.ek_pem(n, x) is not None:
            sys.exit("%s: OpenSSL accepts an invalid key" % path)
    if len({p for p, _ in pairs}) != 256 * k or len({v for _, v in pairs}) != 4096 - Q:
        sys.exit("%s: positions or values not all covered" % path)
    return baseEk, pairs


def main():
    """Rechecks the vectors and writes the header."""
    data = {}
    with tempfile.TemporaryDirectory() as tmp:
        o = Oracle(tmp)
        for n in SETS:
            ekLen, dkLen, cLen = SIZES[n]
            sc = fields(DATA_DIR / "strcmp" / ("ML-KEM-%d.txt" % n), ("dk", "c", "K"))
            un = fields(DATA_DIR / "unluckysample" / ("ML-KEM-%d.txt" % n),
                        ("d", "z", "ek", "dk", "m", "K", "c"))
            if (len(sc["dk"]), len(sc["c"]), len(un["ek"]), len(un["dk"]), len(un["c"])) != (
                    dkLen, cLen, ekLen, dkLen, cLen):
                sys.exit("ML-KEM-%d: bad lengths" % n)
            if o.decap(n, sc["dk"], sc["c"]) != sc["K"]:
                sys.exit("strcmp ML-KEM-%d: OpenSSL result differs" % n)
            if o.encap(n, un["ek"], un["m"]) != (un["c"], un["K"]):
                sys.exit("unluckysample ML-KEM-%d: OpenSSL encapsulation differs" % n)
            if o.decap(n, un["dk"], un["c"]) != un["K"]:
                sys.exit("unluckysample ML-KEM-%d: OpenSSL decapsulation differs" % n)
            data[n] = (sc, un, modulus(o, n))
    out = [RULE,
           comment("Small System Framework"),
           comment(""),
           comment("cctv_mlkem.h"),
           comment("C2SP CCTV ML-KEM vectors: strcmp (dk, c, K), unluckysample (ek, dk, m, c, K;"),
           comment("its d, z follow the FIPS 203 draft key generation and are left out) and"),
           comment("modulus (a base ek plus one (position, value >= q) pair per invalid key)."),
           comment("Invalid keys per set: %s." % ", ".join(
               "%d" % len(data[n][2][1]) for n in SETS)),
           comment("Every vector was rechecked with OpenSSL before writing."),
           comment(""),
           comment("Generated by tools/gen_cctv_mlkem_vectors.py from tools/cctv_data/mlkem/."),
           comment("Do not edit; re-run the generator."),
           comment("Source: https://github.com/C2SP/CCTV (ML-KEM/), CC0 1.0."),
           comment(""),
           comment("BSD-3-Clause License"),
           comment("Copyright 2026 Supurloop Software LLC"),
           RULE,
           "#ifndef SSF_CCTV_MLKEM_H_INCLUDE",
           "#define SSF_CCTV_MLKEM_H_INCLUDE",
           "",
           "#include <stdint.h>",
           "",
           "typedef struct",
           "{",
           "    uint16_t paramSet; /* 512, 768 or 1024 */",
           "    const uint8_t *strcmpDk;",
           "    const uint8_t *strcmpC;",
           "    const uint8_t *strcmpK;",
           "    const uint8_t *unluckyEk;",
           "    const uint8_t *unluckyDk;",
           "    const uint8_t *unluckyM;",
           "    const uint8_t *unluckyC;",
           "    const uint8_t *unluckyK;",
           "    const uint8_t *modBaseEk;",
           "    const uint16_t *modPairs; /* position, value; modCount pairs */",
           "    uint16_t modCount;",
           "} SSFMLKEMCCTV_t;",
           ""]
    for n in SETS:
        sc, un, (baseEk, pairs) = data[n]
        p = "_cctvMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        for name, val in (("StrcmpDk", sc["dk"]), ("StrcmpC", sc["c"]), ("StrcmpK", sc["K"]),
                          ("UnluckyEk", un["ek"]), ("UnluckyDk", un["dk"]),
                          ("UnluckyM", un["m"]), ("UnluckyC", un["c"]), ("UnluckyK", un["K"]),
                          ("ModBaseEk", baseEk)):
            out.append("#define %s%s \\" % (p, name))
            out += [ln + " \\" for ln in c_bytes(val, 4)]
            out[-1] = out[-1][:-2]
        out.append("static const uint16_t %sModPairs[] = {" % p)
        flat = [x for pr in pairs for x in pr]
        for i in range(0, len(flat), WORDS_PER_LINE):
            out.append("    " + ", ".join("%du" % v for v in flat[i:i + WORDS_PER_LINE]) + ",")
        out.append("};")
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
        out.append("")
    out.append("static const SSFMLKEMCCTV_t _cctvMLKEMSets[] = {")
    for n in SETS:
        p = "_cctvMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("    { %du, %sStrcmpDk, %sStrcmpC, %sStrcmpK," % (n, p, p, p))
        out.append("      %sUnluckyEk, %sUnluckyDk, %sUnluckyM," % (p, p, p))
        out.append("      %sUnluckyC, %sUnluckyK, %sModBaseEk," % (p, p, p))
        out.append("      %sModPairs, %du }," % (p, len(data[n][2][1])))
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
    out += ["};", "",
            "#define SSF_CCTV_MLKEM_SET_COUNT \\",
            "    (sizeof(_cctvMLKEMSets) / sizeof(_cctvMLKEMSets[0]))",
            "", "#endif /* SSF_CCTV_MLKEM_H_INCLUDE */", ""]
    for i, line in enumerate(out):
        if len(line) > 99:
            sys.exit("line %d too long: %d" % (i + 1, len(line)))
    OUT_PATH.write_text("\n".join(out))
    print("wrote %s" % OUT_PATH)


if __name__ == "__main__":
    main()
