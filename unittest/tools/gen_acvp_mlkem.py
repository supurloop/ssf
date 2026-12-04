#!/usr/bin/env python3
"""Generate a C header from the NIST ACVP ML-KEM test vectors.

Reads tools/acvp_data/mlkem/ML-KEM-keyGen-FIPS203/internalProjection.json and
tools/acvp_data/mlkem/ML-KEM-encapDecap-FIPS203/internalProjection.json (ACVP-Server
gen-val/json-files) and writes _crypto/acvp_mlkem.h with, per parameter set:
  keyGen         AFT: d, z -> dk (ek is the part of dk after dkPKE)
  encapsulation  AFT: ek, m -> c, k
  decapsulation  VAL: dk, c -> k (valid ciphertexts, and modified ones whose k is the
                 implicit-rejection key)
The encapsulationKeyCheck / decapsulationKeyCheck groups are not written (they test the
public key checks, added in a later task). Each set's tables are compiled only when its
SSF_MLKEM_CONFIG_ENABLE_<n> switch is 1.

Before writing, every vector is rechecked with the openssl command-line tool (OpenSSL 3.5 or
later), used as a black-box oracle:
  keyGen         genpkey -pkeyopt hexseed:<d || z>; its public key must end with ek and its
                 private key (seed and expanded key) must end with dk; dk must also equal
                 dkPKE || ek || SHA3-256(ek) || z (Python hashlib).
  encapsulation  pkeyutl -encap -pkeyopt hexikme:<m> on the ek must give c and k.
  decapsulation  pkeyutl -decap with the expanded dk must give k.
Any mismatch, or a failing openssl call, stops the script.

Source: https://github.com/usnistgov/ACVP-Server (gen-val/json-files/)

Usage (from unittest/):
    python3 tools/gen_acvp_mlkem.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

UT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = UT_DIR / "tools" / "acvp_data" / "mlkem"
OUT_PATH = UT_DIR / "_crypto" / "acvp_mlkem.h"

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


def openssl(*args):
    """Runs openssl; stops the script on failure."""
    r = subprocess.run(("openssl",) + args, capture_output=True)
    if r.returncode != 0:
        sys.exit("openssl %s failed: %s" % (" ".join(args[:2]), r.stderr.decode()[:300]))
    return r.stdout


def check_keygen(tmp, n, d, z, ek, dk):
    """Rechecks one keyGen vector."""
    k = SETS[n]
    ekLen, dkLen, _ = SIZES[n]
    if dk != dk[:384 * k] + ek + hashlib.sha3_256(ek).digest() + z or len(dk) != dkLen:
        sys.exit("keyGen %d: dk layout does not match ek, H(ek), z" % n)
    key = os.path.join(tmp, "k.pem")
    openssl("genpkey", "-algorithm", "ML-KEM-%d" % n, "-pkeyopt", "hexseed:" + (d + z).hex(),
            "-out", key)
    pub = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
    priv = openssl("pkey", "-in", key, "-outform", "DER")
    if pub[-ekLen:] != ek or priv[-dkLen:] != dk:
        sys.exit("keyGen %d: OpenSSL keys differ" % n)


def write_ek(tmp, n, ek):
    """Writes ek as a SubjectPublicKeyInfo PEM file; returns its path."""
    spki = tlv(0x30, tlv(0x30, bytes.fromhex(OIDS[n])) + tlv(0x03, b"\x00" + ek))
    der = os.path.join(tmp, "ek.der")
    pem = os.path.join(tmp, "ek.pem")
    Path(der).write_bytes(spki)
    openssl("pkey", "-pubin", "-inform", "DER", "-in", der, "-out", pem)
    return pem


def check_encaps(tmp, n, ek, m, c, k):
    """Rechecks one encapsulation vector."""
    pem = write_ek(tmp, n, ek)
    cf = os.path.join(tmp, "c.bin")
    kf = os.path.join(tmp, "k.bin")
    openssl("pkeyutl", "-encap", "-pubin", "-inkey", pem, "-pkeyopt", "hexikme:" + m.hex(),
            "-out", cf, "-secret", kf)
    if Path(cf).read_bytes() != c or Path(kf).read_bytes() != k:
        sys.exit("encapsulation %d: OpenSSL result differs" % n)


def check_decaps(tmp, n, dk, c, k):
    """Rechecks one decapsulation vector."""
    p8 = tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, bytes.fromhex(OIDS[n])) +
             tlv(0x04, tlv(0x04, dk)))
    key = os.path.join(tmp, "dk.der")
    cf = os.path.join(tmp, "c.bin")
    kf = os.path.join(tmp, "k.bin")
    Path(key).write_bytes(p8)
    Path(cf).write_bytes(c)
    openssl("pkeyutl", "-decap", "-inkey", key, "-keyform", "DER", "-in", cf, "-secret", kf)
    if Path(kf).read_bytes() != k:
        sys.exit("decapsulation %d: OpenSSL result differs" % n)


def load(name):
    """Returns the parsed internalProjection.json of one ACVP vector set."""
    d = json.loads((DATA_DIR / name / "internalProjection.json").read_text())
    if d.get("algorithm") != "ML-KEM" or d.get("revision") != "FIPS203":
        sys.exit("%s: unexpected algorithm or revision" % name)
    return d


def main():
    """Rechecks the vectors and writes the header."""
    h = lambda s: bytes.fromhex(s)
    kg = load("ML-KEM-keyGen-FIPS203")
    ed = load("ML-KEM-encapDecap-FIPS203")
    data = {n: {"keyGen": [], "encap": [], "decap": []} for n in SETS}
    with tempfile.TemporaryDirectory() as tmp:
        for g in kg["testGroups"]:
            n = int(g["parameterSet"].split("-")[2])
            for t in g["tests"]:
                v = (t["tcId"], h(t["d"]), h(t["z"]), h(t["ek"]), h(t["dk"]))
                check_keygen(tmp, n, *v[1:])
                data[n]["keyGen"].append(v)
        for g in ed["testGroups"]:
            n = int(g["parameterSet"].split("-")[2])
            ekLen, dkLen, cLen = SIZES[n]
            for t in g["tests"]:
                if g["function"] == "encapsulation":
                    v = (t["tcId"], h(t["ek"]), h(t["m"]), h(t["c"]), h(t["k"]))
                    if (len(v[1]), len(v[2]), len(v[3]), len(v[4])) != (ekLen, 32, cLen, 32):
                        sys.exit("encapsulation tcId %d: bad lengths" % t["tcId"])
                    check_encaps(tmp, n, *v[1:])
                    data[n]["encap"].append(v)
                elif g["function"] == "decapsulation":
                    v = (t["tcId"], h(t["dk"]), h(t["c"]), h(t["k"]), t["reason"])
                    if (len(v[1]), len(v[2]), len(v[3])) != (dkLen, cLen, 32):
                        sys.exit("decapsulation tcId %d: bad lengths" % t["tcId"])
                    check_decaps(tmp, n, *v[1:4])
                    data[n]["decap"].append(v)
    counts = ", ".join("%d: %d / %d / %d" % (n, len(data[n]["keyGen"]), len(data[n]["encap"]),
                                             len(data[n]["decap"])) for n in SETS)
    out = [RULE,
           comment("Small System Framework"),
           comment(""),
           comment("acvp_mlkem.h"),
           comment("NIST ACVP ML-KEM (FIPS 203) vectors: keyGen, encapsulation, decapsulation."),
           comment("Tests per set (keyGen / encapsulation / decapsulation):"),
           comment(counts + "."),
           comment("Every vector was rechecked with OpenSSL before writing."),
           comment(""),
           comment("Generated by tools/gen_acvp_mlkem.py from tools/acvp_data/mlkem/."),
           comment("Do not edit; re-run the generator."),
           comment("Source: https://github.com/usnistgov/ACVP-Server (gen-val/json-files/)"),
           comment(""),
           comment("BSD-3-Clause License"),
           comment("Copyright 2026 Supurloop Software LLC"),
           RULE,
           "#ifndef SSF_ACVP_MLKEM_H_INCLUDE",
           "#define SSF_ACVP_MLKEM_H_INCLUDE",
           "",
           "#include <stdint.h>",
           "",
           "typedef struct",
           "{",
           "    uint16_t tcId;",
           "    const uint8_t *d;",
           "    const uint8_t *z;",
           "    const uint8_t *dk; /* ek is dk[384 k ..] */",
           "} SSFMLKEMACVPKeyGen_t;",
           "",
           "typedef struct",
           "{",
           "    uint16_t tcId;",
           "    const uint8_t *ek;",
           "    const uint8_t *m;",
           "    const uint8_t *c;",
           "    const uint8_t *k;",
           "} SSFMLKEMACVPEncap_t;",
           "",
           "typedef struct",
           "{",
           "    uint16_t tcId;",
           "    const uint8_t *dk;",
           "    const uint8_t *c;",
           "    const uint8_t *k;",
           "    uint8_t modified; /* 1: modified ciphertext, k is the implicit-rejection key */",
           "} SSFMLKEMACVPDecap_t;",
           "",
           "typedef struct",
           "{",
           "    uint16_t paramSet; /* 512, 768 or 1024 */",
           "    const SSFMLKEMACVPKeyGen_t *keyGen;",
           "    uint16_t keyGenCount;",
           "    const SSFMLKEMACVPEncap_t *encap;",
           "    uint16_t encapCount;",
           "    const SSFMLKEMACVPDecap_t *decap;",
           "    uint16_t decapCount;",
           "} SSFMLKEMACVPSet_t;",
           ""]
    for n in SETS:
        p = "_acvpMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("static const SSFMLKEMACVPKeyGen_t %sKeyGen[] = {" % p)
        for tc, d, z, _, dk in data[n]["keyGen"]:
            out.append("    { %du," % tc)
            out += c_bytes(d, 6)
            out[-1] += ","
            out += c_bytes(z, 6)
            out[-1] += ","
            out += c_bytes(dk, 6)
            out[-1] += " },"
        out.append("};")
        out.append("static const SSFMLKEMACVPEncap_t %sEncap[] = {" % p)
        for tc, ek, m, c, k in data[n]["encap"]:
            out.append("    { %du," % tc)
            for f in (ek, m, c):
                out += c_bytes(f, 6)
                out[-1] += ","
            out += c_bytes(k, 6)
            out[-1] += " },"
        out.append("};")
        out.append("static const SSFMLKEMACVPDecap_t %sDecap[] = {" % p)
        for tc, dk, c, k, reason in data[n]["decap"]:
            if reason not in ("valid decapsulation", "modified ciphertext"):
                sys.exit("decapsulation tcId %d: unknown reason %r" % (tc, reason))
            out.append("    { %du," % tc)
            for f in (dk, c, k):
                out += c_bytes(f, 6)
                out[-1] += ","
            out.append("      %du }," % (1 if reason == "modified ciphertext" else 0))
        out.append("};")
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
        out.append("")
    out.append("static const SSFMLKEMACVPSet_t _acvpMLKEMSets[] = {")
    for n in SETS:
        p = "_acvpMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("    { %du, %sKeyGen, %du, %sEncap, %du, %sDecap, %du }," %
                   (n, p, len(data[n]["keyGen"]), p, len(data[n]["encap"]), p,
                    len(data[n]["decap"])))
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
    out += ["};", "",
            "#define SSF_ACVP_MLKEM_SET_COUNT \\",
            "    (sizeof(_acvpMLKEMSets) / sizeof(_acvpMLKEMSets[0]))",
            "", "#endif /* SSF_ACVP_MLKEM_H_INCLUDE */", ""]
    for i, l in enumerate(out):
        if len(l) > 99:
            sys.exit("line %d too long: %d" % (i + 1, len(l)))
    OUT_PATH.write_text("\n".join(out))
    print("wrote %s (%s)" % (OUT_PATH, counts))


if __name__ == "__main__":
    main()
