#!/usr/bin/env python3
"""Generate one C header from Wycheproof RSA signature-verify JSON test vector files.

Reads Wycheproof testvectors_v1 RSASSA-PKCS1-v1_5 and RSASSA-PSS verify files and emits
`_crypto/wycheproof_rsa.h` holding only the vectors ssfrsa can run:
  - 2048, 3072 and 4096-bit keys
  - SHA-256, SHA-384 and SHA-512
  - PSS: MGF1 over the message hash, salt no longer than the hash

Everything else is left out and counted in the header comment. Byte strings are emitted as hex
text, which the unit test decodes, to keep the header small.

Expected results:
  - "valid"      -> verify succeeds. That includes the keys with a public exponent below 65537:
                    the verify entry points take them and SSFRSAPubKeyIsValid() applies the
                    exponent policy, so those keys are marked for the test to check it refuses them
  - "invalid"    -> verify fails
  - "acceptable" -> verify fails. The only such vectors are legacy encodings (DigestInfo without
                    the NULL parameter) that ssfrsa's exact encoding compare rejects; the generator
                    stops if an "acceptable" vector carries any other flag.

Usage (from unittest/):
    python3 tools/gen_wycheproof_rsa.py <out.h> <input.json>...

Example:
    python3 tools/gen_wycheproof_rsa.py _crypto/wycheproof_rsa.h \\
        tools/wycheproof_data/rsa_signature_*_test.json tools/wycheproof_data/rsa_pss_*_test.json
"""
import json
import os
import sys

HASHES = {"SHA-256": (0, 32), "SHA-384": (1, 48), "SHA-512": (2, 64)}
KEY_BITS = (2048, 3072, 4096)
ACCEPTABLE_FLAGS = {"MissingNull"}
RULE = "/* " + ("-" * 93) + " */"


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() // 8) + 1, "big")
    return b"\x02" + der_len(len(b)) + b


def rsa_public_key_der(n: int, e: int) -> bytes:
    body = der_int(n) + der_int(e)
    return b"\x30" + der_len(len(body)) + body


def line(text: str) -> str:
    return "/* " + text.ljust(93) + " */"


def emit(out_path: str, in_paths: list) -> None:
    keys = []
    key_index = {}
    files = []
    tests = []
    skipped = {}

    def skip(reason: str, count: int) -> None:
        skipped[reason] = skipped.get(reason, 0) + count

    for path in sorted(in_paths, key=os.path.basename):
        with open(path) as f:
            d = json.load(f)
        kept_here = 0
        fi = len(files)
        for g in d["testGroups"]:
            n_tests = len(g["tests"])
            pss = g["type"] == "RsassaPssVerify"
            if (not pss) and (g["type"] != "RsassaPkcs1Verify"):
                sys.exit(f"{path}: unexpected group type {g['type']}")
            if g["keySize"] not in KEY_BITS:
                skip("key size not 2048 / 3072 / 4096", n_tests)
                continue
            if g["sha"] not in HASHES:
                skip("hash not SHA-256 / SHA-384 / SHA-512", n_tests)
                continue
            hash_id, hash_len = HASHES[g["sha"]]
            salt_len = 0
            if pss:
                if (g["mgf"] != "MGF1") or (g["mgfSha"] != g["sha"]):
                    skip("PSS mask hash differs from the message hash", n_tests)
                    continue
                salt_len = g["sLen"]
                if salt_len > hash_len:
                    skip("PSS salt longer than the hash", n_tests)
                    continue
            n = int(g["publicKey"]["modulus"], 16)
            e = int(g["publicKey"]["publicExponent"], 16)
            if n.bit_length() != g["keySize"]:
                sys.exit(f"{path}: modulus is {n.bit_length()} bits, group says {g['keySize']}")
            if e.bit_length() > 256:
                skip("public exponent of 2^256 or more", n_tests)
                continue
            refused = e < 65537
            der = rsa_public_key_der(n, e)
            if der not in key_index:
                key_index[der] = len(keys)
                keys.append((der, g["keySize"], refused))
            ki = key_index[der]
            for t in g["tests"]:
                result = t["result"]
                if result == "acceptable":
                    extra = set(t.get("flags", [])) - ACCEPTABLE_FLAGS
                    if extra:
                        sys.exit(f"{path} tcId {t['tcId']}: acceptable with flags {extra}")
                elif result not in ("valid", "invalid"):
                    sys.exit(f"{path} tcId {t['tcId']}: unexpected result {result}")
                expected = result == "valid"
                tests.append((fi, t["tcId"], ki, hash_id, 1 if pss else 0, salt_len, expected,
                              t["msg"].lower(), t["sig"].lower()))
                kept_here += 1
        if kept_here:
            files.append(os.path.basename(path))
        elif fi != len(files):
            sys.exit("internal: file index out of step")

    n_valid = sum(1 for t in tests if t[6])
    out = []
    out.append(RULE)
    out.append(line("Small System Framework"))
    out.append(line(""))
    out.append(line("wycheproof_rsa.h"))
    out.append(line("Wycheproof RSASSA-PKCS1-v1_5 and RSASSA-PSS verify test vectors that "
                    "ssfrsa can run."))
    out.append(line(""))
    out.append(line("Auto-generated by tools/gen_wycheproof_rsa.py from upstream Wycheproof "
                    "testvectors_v1."))
    out.append(line("Do not edit by hand. Re-run the generator when Wycheproof updates."))
    out.append(line(""))
    out.append(line("Source: https://github.com/C2SP/wycheproof (testvectors_v1/)"))
    out.append(line(""))
    out.append(line(f"Test cases: {len(tests)} ({n_valid} expected to verify), {len(keys)} keys, "
                    f"{len(files)} files"))
    out.append(line("Left out:"))
    for reason in sorted(skipped):
        out.append(line(f"  {skipped[reason]:5d}  {reason}"))
    out.append(line(""))
    out.append(line("BSD-3-Clause License"))
    out.append(line("Copyright 2026 Supurloop Software LLC"))
    out.append(RULE)
    out.append("#ifndef SSF_WYCHEPROOF_RSA_H_INCLUDE")
    out.append("#define SSF_WYCHEPROOF_RSA_H_INCLUDE")
    out.append("")
    out.append("#include <stdint.h>")
    out.append("#include <stdbool.h>")
    out.append("")
    out.append("/* Byte strings are lowercase hex text */")
    out.append("typedef struct")
    out.append("{")
    out.append("    const char *pubKeyDerHex; /* PKCS#1 RSAPublicKey */")
    out.append("    uint16_t    keyBits;")
    out.append("    bool        refused;      /* e < 65537: SSFRSAPubKeyIsValid() refuses it */")
    out.append("} _SSFWycheproofRsaKey_t;")
    out.append("")
    out.append("typedef struct")
    out.append("{")
    out.append("    const char *msgHex;")
    out.append("    const char *sigHex;")
    out.append("    uint16_t    tcId;")
    out.append("    uint8_t     file;         /* Index into _wp_rsa_files */")
    out.append("    uint8_t     key;          /* Index into _wp_rsa_keys */")
    out.append("    uint8_t     hash;         /* 0 SHA-256, 1 SHA-384, 2 SHA-512 */")
    out.append("    uint8_t     pss;          /* 0 PKCS#1 v1.5, 1 PSS */")
    out.append("    uint8_t     saltLen;      /* PSS only */")
    out.append("    bool        expectedValid;")
    out.append("} _SSFWycheproofRsaTest_t;")
    out.append("")
    out.append("static const char * const _wp_rsa_files[] = {")
    for name in files:
        out.append(f'    "{name}",')
    out.append("};")
    out.append("")
    out.append("static const _SSFWycheproofRsaKey_t _wp_rsa_keys[] = {")
    for der, bits, refused in keys:
        out.append(f'    {{ "{der.hex()}",')
        out.append(f"      {bits}u, {'true' if refused else 'false'} }},")
    out.append("};")
    out.append("")
    out.append("static const _SSFWycheproofRsaTest_t _wp_rsa_tests[] = {")
    for fi, tcid, ki, hash_id, pss, salt_len, expected, msg, sig in tests:
        out.append(f'    {{ "{msg}",')
        out.append(f'      "{sig}",')
        out.append(f"      {tcid}u, {fi}u, {ki}u, {hash_id}u, {pss}u, {salt_len}u, "
                   f"{'true' if expected else 'false'} }},")
    out.append("};")
    out.append("")
    out.append("#define SSF_WYCHEPROOF_RSA_NTESTS "
               "((sizeof(_wp_rsa_tests)) / (sizeof(_wp_rsa_tests[0])))")
    out.append("#define SSF_WYCHEPROOF_RSA_NKEYS "
               "((sizeof(_wp_rsa_keys)) / (sizeof(_wp_rsa_keys[0])))")
    out.append("")
    out.append("#endif /* SSF_WYCHEPROOF_RSA_H_INCLUDE */")
    out.append("")

    if (len(files) > 255) or (len(keys) > 255):
        sys.exit("too many files or keys for the uint8_t indexes")
    with open(out_path, "w") as f:
        f.write("\n".join(out))

    print(f"wrote {out_path}: {len(tests)} test cases ({n_valid} valid), {len(keys)} keys, "
          f"{len(files)} files")
    for reason in sorted(skipped):
        print(f"  left out {skipped[reason]:5d}: {reason}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    emit(sys.argv[1], sys.argv[2:])
