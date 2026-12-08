#!/usr/bin/env python3
"""Generate a C header from the NIST ACVP SLH-DSA test vectors.

Reads internalProjection.json of SLH-DSA-sigVer-FIPS205 and SLH-DSA-sigGen-FIPS205-tr1 (ACVP-Server
gen-val/json-files), stored xz-compressed as internalProjection.json.xz under
tools/acvp_data/slhdsa/, and writes _crypto/acvp_slhdsa.h with,
per parameter set of FIPS 205 Table 2 (wip/slhdsa_plan.txt 11.8, U01 (a)):
  sigVer  from the external pure group, the first test of each of its seven reasons (valid,
          modified message, R, SIG_FORS or SIG_HT, signature one byte short or long); from
          the internal group, the first valid test (M' given directly).
  sigGen  the first deterministic external pure signature, as a must-accept case.
That is 9 tests per set. With --full the script writes build/acvp_slhdsa_full.h instead (every
pure and internal test of both files), used when SSF_SLHDSA_UT_ACVP_FULL is 1; it is not
committed. Each family's tables are compiled only when its SSF_SLHDSA_CONFIG_ENABLE_ switch is 1.

Skipped and counted: the pre-hash (HashSLH-DSA) groups, which SSF does not implement, and the
"-24" sets of SP 800-230 (still a draft) that the tr1 revision of sigGen carries.

Before writing, every stored test is rechecked with the openssl command-line tool (OpenSSL 3.5
or later), used as a black-box oracle: pkeyutl -verify must accept exactly the tests ACVP
marks as passing (every sigGen signature passes). Any mismatch, or a failing openssl call,
stops the script.

Source: https://github.com/usnistgov/ACVP-Server (gen-val/json-files/), fetched 2026-12-08;
SHA-256 of the uncompressed files:
  SLH-DSA-sigVer-FIPS205      fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0
  SLH-DSA-sigGen-FIPS205-tr1  bb677c87bd41b20fb1ce429585dc83eddecf9676ada59a54ae2d56bc8094607f

Usage (from unittest/):
    python3 tools/gen_acvp_slhdsa.py [--full]
"""
import json
import lzma
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mldsa_vec import RULE, comment, Data  # noqa: E402

UT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = UT_DIR / "tools" / "acvp_data" / "slhdsa"
OUT_PATH = UT_DIR / "_crypto" / "acvp_slhdsa.h"
FULL_PATH = UT_DIR / "build" / "acvp_slhdsa_full.h"

# FIPS 205 Table 2 order; the enum SSFSLHDSAParam_t and the OIDs 2.16.840.1.101.3.4.3.20..31
SETS = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
        "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]
# (n, signature bytes) per set
SIZES = {"128s": (16, 7856), "128f": (16, 17088), "192s": (24, 16224),
         "192f": (24, 35664), "256s": (32, 29792), "256f": (32, 49856)}
IFACE_PURE = 0
IFACE_INTERNAL = 1
VALID = "valid signature and message - signature should verify successfully"


class CompactData(Data):
    """Data, with the long arrays written as plain decimal bytes (about 3.6 characters a byte
    instead of 7), keeping the header near the size U01 was decided on."""

    def named(self, data):
        if data in self.names:
            return self.names[data]
        name = "%s%d" % (self.prefix, self.count)
        self.count += 1
        self.names[data] = name
        self.decls += ["static const uint8_t %s[%du] =" % (name, len(data)), "{"]
        line = "   "
        for b in data:
            item = " %d," % b if line == "   " else "%d," % b
            if len(line) + len(item) > 99:
                self.decls.append(line)
                line = "   "
                item = " %d," % b
            line += item
        self.decls += [line, "};"]
        return name


def load(name):
    with lzma.open(DATA_DIR / name / "internalProjection.json.xz", "rt") as f:
        return json.load(f)


def set_name(g):
    """Returns the set name without the SLH-DSA- prefix, or None for a "-24" set."""
    name = g["parameterSet"][len("SLH-DSA-"):]
    return name if name in SETS else None


def iface(g):
    """Returns the message form of a group, or None for a pre-hash group."""
    if g["preHash"] == "preHash":
        return None
    if g["signatureInterface"] == "external":
        if g["preHash"] != "pure":
            sys.exit("unexpected external group %d" % g["tgId"])
        return IFACE_PURE
    return IFACE_INTERNAL


def der_len(n):
    return bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8,
                                                                                n & 0xFF])


def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def openssl_verify(tmp, name, pk, form, msg, ctx, sig):
    """Returns True if the openssl tool verifies sig over msg (with ctx for the pure form, or as
    M' for the internal form). A key of the wrong length fails."""
    oid = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
                 0x14 + SETS.index(name)])
    key = os.path.join(tmp, "pk.der")
    with open(key, "wb") as f:
        f.write(tlv(0x30, tlv(0x30, oid) + tlv(0x03, b"\x00" + pk)))
    for fn, data in (("msg", msg), ("sig", sig)):
        with open(os.path.join(tmp, fn), "wb") as f:
            f.write(data)
    cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", key,
           "-sigfile", os.path.join(tmp, "sig"), "-in", os.path.join(tmp, "msg"), "-rawin"]
    if form == IFACE_PURE:
        if ctx:
            cmd += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    else:
        cmd += ["-pkeyopt", "message-encoding:0"]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode == 0 and b"Verified Successfully" in r.stdout:
        return True
    if b"Verification Failure" in r.stdout:
        return False
    sys.exit("openssl pkeyutl -verify failed unexpectedly: %s" % (r.stdout + r.stderr)[:300])


def collect(full):
    """Returns {set: [(tcId, form, pass, pk, msg, ctx, sig, origin)]} and the skip counts."""
    out = {s: [] for s in SETS}
    skipped = {"pre-hash": 0, "-24 sets": 0, "not selected": 0}
    for fname, origin in (("SLH-DSA-sigVer-FIPS205", "sigVer"),
                          ("SLH-DSA-sigGen-FIPS205-tr1", "sigGen")):
        for g in load(fname)["testGroups"]:
            name = set_name(g)
            form = iface(g)
            if name is None:
                skipped["-24 sets"] += len(g["tests"])
                continue
            if form is None:
                skipped["pre-hash"] += len(g["tests"])
                continue
            seen = set()
            for t in g["tests"]:
                ok = t.get("testPassed", True)
                if origin == "sigVer":
                    reason = t["reason"]
                    keep = (reason not in seen) and ((form == IFACE_PURE) or (reason == VALID))
                else:
                    reason = "sigGen"
                    keep = (form == IFACE_PURE) and g["deterministic"] and not seen
                if not (full or keep):
                    skipped["not selected"] += 1
                    continue
                seen.add(reason)
                pk = bytes.fromhex(t["pk"])
                sig = bytes.fromhex(t["signature"])
                msg = bytes.fromhex(t["message"])
                ctx = bytes.fromhex(t.get("context", "")) if form == IFACE_PURE else b""
                n, sl = SIZES[name.split("-")[1]]
                if len(pk) != 2 * n or abs(len(sig) - sl) > 1 or len(ctx) > 255:
                    sys.exit("%s %s tcId %d: unexpected length" % (origin, name, t["tcId"]))
                out[name].append((t["tcId"], form, ok, pk, msg, ctx, sig, origin))
    return out, skipped


def check(tests):
    with tempfile.TemporaryDirectory() as tmp:
        for name in SETS:
            for tc, form, ok, pk, msg, ctx, sig, origin in tests[name]:
                if openssl_verify(tmp, name, pk, form, msg, ctx, sig) != ok:
                    sys.exit("%s %s tcId %d: OpenSSL disagrees" % (origin, name, tc))


def main():
    full = (sys.argv[1:] == ["--full"])
    if sys.argv[1:] not in ([], ["--full"]):
        sys.exit("usage: gen_acvp_slhdsa.py [--full]")
    tests, skipped = collect(full)
    check(tests)
    path = FULL_PATH if full else OUT_PATH
    guard = "SSF_ACVP_SLHDSA_FULL_H_INCLUDE" if full else "SSF_ACVP_SLHDSA_H_INCLUDE"

    L = [RULE, comment("Small System Framework"), comment(""), comment(path.name),
         comment("NIST ACVP SLH-DSA (FIPS 205) vectors: sigVer and sigGen signatures, for the"),
         comment("external pure (message and context string) and internal (M' given) forms."),
         comment("Every pure and internal test." if full else
                 "Per set: sigVer pure, one test of each reason; internal, one valid;"),
         comment("" if full else "sigGen, one deterministic pure signature (must accept)."),
         comment("Not included: %d pre-hash tests, %d tests of the SP 800-230 -24 sets%s."
                 % (skipped["pre-hash"], skipped["-24 sets"],
                    "" if full else (", %d not selected" % skipped["not selected"]))),
         comment("Tests per set:")]
    for name in SETS:
        L.append(comment("  SLH-DSA-%s: %d" % (name, len(tests[name]))))
    L += [comment("Every test was rechecked with OpenSSL before writing."), comment(""),
          comment("Generated by tools/gen_acvp_slhdsa.py%s from tools/acvp_data/slhdsa/."
                  % (" --full" if full else "")),
          comment("Do not edit; re-run the generator."),
          comment("Source: https://github.com/usnistgov/ACVP-Server (gen-val/json-files/)"),
          comment(""), comment("BSD-3-Clause License"),
          comment("Copyright 2026 Supurloop Software LLC"), RULE,
          "#ifndef %s" % guard, "#define %s" % guard, "",
          "#include <stdint.h>", "#include <stddef.h>", "#include <stdbool.h>", "",
          "#ifndef SSF_ACVP_SLHDSA_TYPES", "#define SSF_ACVP_SLHDSA_TYPES",
          "/* Message forms: msg is the message (with ctx), or the formatted message M' */",
          "#define SSF_ACVP_SLHDSA_IFACE_PURE (%du)" % IFACE_PURE,
          "#define SSF_ACVP_SLHDSA_IFACE_INTERNAL (%du)" % IFACE_INTERNAL, "",
          "typedef struct", "{", "    uint32_t tcId;", "    uint8_t iface;", "    bool pass;",
          "    bool sigGen;            /* From sigGen (a must-accept signature) */",
          "    const uint8_t *pk;", "    const uint8_t *msg;", "    size_t msgLen;",
          "    const uint8_t *ctx;", "    size_t ctxLen;", "    const uint8_t *sig;",
          "    size_t sigLen;", "} SSFSLHDSAACVPTest_t;", "#endif /* SSF_ACVP_SLHDSA_TYPES */",
          ""]
    for family, sets in (("SHA2", SETS[:6]), ("SHAKE", SETS[6:])):
        L.append("#if SSF_SLHDSA_CONFIG_ENABLE_%s == 1" % family)
        for name in sets:
            cname = name.replace("-", "_").upper()
            data = CompactData("_acvpSLHDSA%sData" % cname.replace("_", ""))
            T = ["static const SSFSLHDSAACVPTest_t _acvpSLHDSA%s[] =" % cname.replace("_", ""),
                 "{"]
            for tc, form, ok, pk, msg, ctx, sig, origin in tests[name]:
                T += ["    {", "        %du, %du, %s, %s," % (tc, form, "true" if ok else "false",
                                                           "true" if origin == "sigGen"
                                                           else "false")]
                for item in (pk, msg):
                    T += data.ref(item, 8)
                    T[-1] += ","
                    if item is msg:
                        T += ["        %du," % len(msg)]
                T += data.ref(ctx, 8)
                T[-1] += ","
                T += ["        %du," % len(ctx)]
                T += data.ref(sig, 8)
                T[-1] += ","
                T += ["        %du" % len(sig), "    },"]
            L += data.take() + T + ["};", "#define SSF_ACVP_SLHDSA_%s_COUNT (%du)"
                                    % (cname, len(tests[name])), ""]
        L += ["#endif /* SSF_SLHDSA_CONFIG_ENABLE_%s */" % family, ""]
    L += ["#endif /* %s */" % guard, ""]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(L))
    print("wrote %s: %s tests per set; skipped %s"
          % (path, " / ".join(str(len(tests[n])) for n in SETS),
             ", ".join("%s %d" % kv for kv in skipped.items())))


if __name__ == "__main__":
    main()
