#!/usr/bin/env python3
"""Generate a C header from the NIST ACVP ML-KEM test vectors.

Reads internalProjection.json of ML-KEM-keyGen-FIPS203, ML-KEM-encapDecap-FIPS203 and
ML-KEM-encapDecap-FIPS203-tr1 under tools/acvp_data/mlkem/ (ACVP-Server gen-val/json-files)
and writes _crypto/acvp_mlkem.h with, per parameter set:
  keyGen         AFT: d, z -> dk (ek is the part of dk after dkPKE)
  encapsulation  AFT: ek, m -> c, k (both encapDecap files)
  decapsulation  VAL: dk, c -> k (both files; valid ciphertexts, and rejected ones whose k
                 is the implicit-rejection key)
  decapsulation, keyFormat seed (tr1): d || z, c -> k
  encapsulationKeyCheck / decapsulationKeyCheck VAL (both files): ek or dk -> pass / fail
Each set's tables are compiled only when its SSF_MLKEM_CONFIG_ENABLE_<n> switch is 1.

Before writing, every vector is rechecked with the openssl command-line tool (OpenSSL 3.5 or
later), used as a black-box oracle:
  keyGen         genpkey -pkeyopt hexseed:<d || z>; its public key must end with ek and its
                 private key (seed and expanded key) must end with dk; dk must also equal
                 dkPKE || ek || SHA3-256(ek) || z (Python hashlib).
  encapsulation  pkeyutl -encap -pkeyopt hexikme:<m> on the ek must give c and k.
  decapsulation  pkeyutl -decap with the expanded dk (import pair-wise test off: tr1 has
                 deliberately mismatched keys), or the key genpkey makes from the seed,
                 must give k.
  key checks     openssl pkey must accept exactly the keys ACVP marks as passing (OpenSSL runs
                 the FIPS 203 7.2 / 7.3 checks on import); the script also runs them itself.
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
    key = write_dk(tmp, n, dk)
    cf = os.path.join(tmp, "c.bin")
    kf = os.path.join(tmp, "k.bin")
    Path(cf).write_bytes(c)
    # tr1 has keys whose dkPKE does not match their ek (with a correct H(ek)); they pass the
    # FIPS 203 7.3 check, but OpenSSL's import pair-wise test refuses them, so it is off here
    openssl("pkeyutl", "-decap", "-provparam", "ml-kem.import_pct_type=none", "-inkey", key,
            "-keyform", "DER", "-in", cf, "-secret", kf)
    if Path(kf).read_bytes() != k:
        sys.exit("decapsulation %d: OpenSSL result differs" % n)


def write_dk(tmp, n, dk):
    """Writes dk (expanded) as a PKCS #8 DER file; returns its path."""
    p8 = tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, bytes.fromhex(OIDS[n])) +
             tlv(0x04, tlv(0x04, dk)))
    key = os.path.join(tmp, "dk.der")
    Path(key).write_bytes(p8)
    return key


def check_decaps_seed(tmp, n, seed, dk, c, k):
    """Rechecks one seed-format decapsulation vector: the seed expands to dk, and OpenSSL's
    key made from the seed decapsulates c to k."""
    key = os.path.join(tmp, "s.pem")
    cf = os.path.join(tmp, "c.bin")
    kf = os.path.join(tmp, "k.bin")
    openssl("genpkey", "-algorithm", "ML-KEM-%d" % n, "-pkeyopt", "hexseed:" + seed.hex(),
            "-out", key)
    if openssl("pkey", "-in", key, "-outform", "DER")[-len(dk):] != dk:
        sys.exit("decapsulation seed %d: seed does not expand to dk" % n)
    Path(cf).write_bytes(c)
    openssl("pkeyutl", "-decap", "-inkey", key, "-in", cf, "-secret", kf)
    if Path(kf).read_bytes() != k:
        sys.exit("decapsulation seed %d: OpenSSL result differs" % n)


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
    return hashlib.sha3_256(dk[384 * k:768 * k + 32]).digest() == dk[768 * k + 32:768 * k + 64]


def check_keycheck(tmp, n, ek_check, key, passed):
    """Rechecks one key-check vector with this script's checks and with OpenSSL's import."""
    mine = ek_ok(n, key) if ek_check else dk_ok(n, key)
    if ek_check:
        spki = tlv(0x30, tlv(0x30, bytes.fromhex(OIDS[n])) + tlv(0x03, b"\x00" + key))
        der = os.path.join(tmp, "ek.der")
        Path(der).write_bytes(spki)
        args = ("pkey", "-pubin", "-inform", "DER", "-in", der, "-noout")
    else:
        args = ("pkey", "-inform", "DER", "-in", write_dk(tmp, n, key), "-noout")
    theirs = subprocess.run(("openssl",) + args, capture_output=True).returncode == 0
    if mine != passed or theirs != passed:
        sys.exit("key check %d: expected %s, script %s, OpenSSL %s" % (n, passed, mine, theirs))


def load(name, revision):
    """Returns the parsed internalProjection.json of one ACVP vector set."""
    d = json.loads((DATA_DIR / name / "internalProjection.json").read_text())
    if d.get("algorithm") != "ML-KEM" or d.get("revision") != revision:
        sys.exit("%s: unexpected algorithm or revision" % name)
    return d


def main():
    """Rechecks the vectors and writes the header."""
    h = lambda s: bytes.fromhex(s)
    kg = load("ML-KEM-keyGen-FIPS203", "FIPS203")
    eds = [load("ML-KEM-encapDecap-FIPS203", "FIPS203"),
           load("ML-KEM-encapDecap-FIPS203-tr1", "FIPS203-tr1")]
    kinds = ("keyGen", "encap", "decap", "decapSeed", "ekCheck", "dkCheck")
    data = {n: {x: [] for x in kinds} for n in SETS}
    with tempfile.TemporaryDirectory() as tmp:
        for g in kg["testGroups"]:
            n = int(g["parameterSet"].split("-")[2])
            for t in g["tests"]:
                v = (t["tcId"], h(t["d"]), h(t["z"]), h(t["ek"]), h(t["dk"]))
                check_keygen(tmp, n, *v[1:])
                data[n]["keyGen"].append(v)
        for ed in eds:
            for g in ed["testGroups"]:
                n = int(g["parameterSet"].split("-")[2])
                ekLen, dkLen, cLen = SIZES[n]
                fn, fmt = g["function"], g.get("keyFormat", "expanded")
                for t in g["tests"]:
                    if fn == "encapsulation":
                        v = (t["tcId"], h(t["ek"]), h(t["m"]), h(t["c"]), h(t["k"]))
                        if tuple(len(x) for x in v[1:]) != (ekLen, 32, cLen, 32):
                            sys.exit("encapsulation tcId %d: bad lengths" % t["tcId"])
                        check_encaps(tmp, n, *v[1:])
                        data[n]["encap"].append(v)
                    elif fn == "decapsulation" and fmt == "seed":
                        v = (t["tcId"], h(t["d"]) + h(t["z"]), h(t["c"]), h(t["k"]),
                             t["reason"])
                        if (len(v[1]), len(v[2]), len(v[3])) != (64, cLen, 32):
                            sys.exit("decapsulation tcId %d: bad lengths" % t["tcId"])
                        check_decaps_seed(tmp, n, v[1], h(t["dk"]), v[2], v[3])
                        data[n]["decapSeed"].append(v)
                    elif fn == "decapsulation":
                        v = (t["tcId"], h(t["dk"]), h(t["c"]), h(t["k"]), t["reason"])
                        if (len(v[1]), len(v[2]), len(v[3])) != (dkLen, cLen, 32):
                            sys.exit("decapsulation tcId %d: bad lengths" % t["tcId"])
                        check_decaps(tmp, n, *v[1:4])
                        data[n]["decap"].append(v)
                    elif fn in ("encapsulationKeyCheck", "decapsulationKeyCheck"):
                        ekc = fn == "encapsulationKeyCheck"
                        v = (t["tcId"], h(t["ek"] if ekc else t["dk"]), bool(t["testPassed"]))
                        check_keycheck(tmp, n, ekc, *v[1:])
                        data[n]["ekCheck" if ekc else "dkCheck"].append(v)
                    else:
                        sys.exit("unknown function %r" % fn)
    counts = "; ".join("%d: %s" % (n, " / ".join(str(len(data[n][x])) for x in kinds))
                       for n in SETS)
    out = [RULE,
           comment("Small System Framework"),
           comment(""),
           comment("acvp_mlkem.h"),
           comment("NIST ACVP ML-KEM (FIPS 203) vectors: keyGen, encapsulation, decapsulation"),
           comment("(expanded and seed keys), encapsulation- and decapsulation-key checks."),
           comment("Tests per set (keyGen / encap / decap / decap seed / ek check / dk check):"),
           ] + [comment("  ML-KEM-" + c) for c in counts.split("; ")] + [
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
           "    uint32_t tcId;",
           "    const uint8_t *d;",
           "    const uint8_t *z;",
           "    const uint8_t *dk; /* ek is dk[384 k ..] */",
           "} SSFMLKEMACVPKeyGen_t;",
           "",
           "typedef struct",
           "{",
           "    uint32_t tcId;",
           "    const uint8_t *ek;",
           "    const uint8_t *m;",
           "    const uint8_t *c;",
           "    const uint8_t *k;",
           "} SSFMLKEMACVPEncap_t;",
           "",
           "typedef struct",
           "{",
           "    uint32_t tcId;",
           "    const uint8_t *key; /* Expanded dk, or the 64-byte seed d || z */",
           "    const uint8_t *c;",
           "    const uint8_t *k;",
           "    uint8_t rejected; /* 1: c is rejected, k is the implicit-rejection key */",
           "} SSFMLKEMACVPDecap_t;",
           "",
           "typedef struct",
           "{",
           "    uint32_t tcId;",
           "    const uint8_t *key; /* ek or dk */",
           "    uint8_t pass;",
           "} SSFMLKEMACVPKeyCheck_t;",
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
           "    const SSFMLKEMACVPDecap_t *decapSeed;",
           "    uint16_t decapSeedCount;",
           "    const SSFMLKEMACVPKeyCheck_t *ekCheck;",
           "    uint16_t ekCheckCount;",
           "    const SSFMLKEMACVPKeyCheck_t *dkCheck;",
           "    uint16_t dkCheckCount;",
           "} SSFMLKEMACVPSet_t;",
           ""]

    def entry(tc, fields, tail):
        out.append("    { %du," % tc)
        for f in fields:
            out.extend(c_bytes(f, 6))
            out[-1] += ","
        out[-1] = out[-1][:-1] + (" }," if tail is None else ",")
        if tail is not None:
            out.append("      %du }," % tail)

    for n in SETS:
        p = "_acvpMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("static const SSFMLKEMACVPKeyGen_t %sKeyGen[] = {" % p)
        for tc, d, z, _, dk in data[n]["keyGen"]:
            entry(tc, (d, z, dk), None)
        out.append("};")
        out.append("static const SSFMLKEMACVPEncap_t %sEncap[] = {" % p)
        for tc, ek, m, c, k in data[n]["encap"]:
            entry(tc, (ek, m, c, k), None)
        out.append("};")
        for kind in ("decap", "decapSeed"):
            out.append("static const SSFMLKEMACVPDecap_t %s%s[] = {" % (p, kind[0].upper() +
                                                                       kind[1:]))
            for tc, key, c, k, reason in data[n][kind]:
                entry(tc, (key, c, k), 0 if reason == "valid decapsulation" else 1)
            out.append("};")
        for kind in ("ekCheck", "dkCheck"):
            out.append("static const SSFMLKEMACVPKeyCheck_t %s%s[] = {" % (p, kind[0].upper() +
                                                                          kind[1:]))
            for tc, key, passed in data[n][kind]:
                entry(tc, (key,), 1 if passed else 0)
            out.append("};")
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
        out.append("")
    out.append("static const SSFMLKEMACVPSet_t _acvpMLKEMSets[] = {")
    for n in SETS:
        p = "_acvpMLKEM%d" % n
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("    { %du, %sKeyGen, %du, %sEncap, %du, %sDecap, %du," %
                   (n, p, len(data[n]["keyGen"]), p, len(data[n]["encap"]), p,
                    len(data[n]["decap"])))
        out.append("      %sDecapSeed, %du, %sEkCheck, %du, %sDkCheck, %du }," %
                   (p, len(data[n]["decapSeed"]), p, len(data[n]["ekCheck"]), p,
                    len(data[n]["dkCheck"])))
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
