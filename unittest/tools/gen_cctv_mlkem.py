#!/usr/bin/env python3
"""Generate a C header from the C2SP CCTV ML-KEM intermediate-value files.

Reads tools/cctv_data/mlkem/intermediate/ML-KEM-{512,768,1024}.txt and writes
_crypto/cctv_mlkem_intermediate.h with one entry per parameter set. An entry holds the values
that the ML-KEM arithmetic (NTT, MultiplyNTTs, ByteEncode / ByteDecode, Compress /
Decompress) can be checked against without any sampling, and the seeds and results of the
sampling, K-PKE and ML-KEM internal functions: d, rho, sigma, the K-PKE vectors as
ByteEncode_12 strings, ek, z, H(ek), dk, m, K, the seed r, the ciphertext and its parts, K-bar,
and v as coefficients. Each set's entry is
compiled only when its SSF_MLKEM_CONFIG_ENABLE_<n> switch is 1.

The files repeat some labels (two "dkPKE", two "r"), so fields are taken by line position,
and each position's label is checked. Some lines give a value twice ("v = {...} = <hex>",
"dkPKE = NTT(s) = <hex>"): the coefficient list is taken for v, the last part otherwise.
Every length is checked against the parameter set, and every ByteEncode_12 string is checked
to decode to coefficients below q. Any other result stops the script.

Source: https://github.com/C2SP/CCTV (ML-KEM/intermediate/), CC0 1.0.

Usage (from unittest/):
    python3 tools/gen_cctv_mlkem.py
"""
import sys
from pathlib import Path

UT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = UT_DIR / "tools" / "cctv_data" / "mlkem" / "intermediate"
OUT_PATH = UT_DIR / "_crypto" / "cctv_mlkem_intermediate.h"

Q = 3329
SETS = {512: (2, 10, 4), 768: (3, 10, 4), 1024: (4, 11, 5)}  # k, du, dv
BYTES_PER_LINE = 15
WORDS_PER_LINE = 14
RULE = "/* " + "-" * 93 + " */"

# (line index, label in the file, C field name, length in bytes as a function of k, du, dv)
# A field length of None marks the coefficient list v.
FIELDS = [
    (0, "d", "d", lambda k, du, dv: 32),
    (1, "\u03c1", "rho", lambda k, du, dv: 32),
    (2, "\u03c3", "sigma", lambda k, du, dv: 32),
    (4, "A", "A", lambda k, du, dv: 384 * k * k),
    (6, "s", "s", lambda k, du, dv: 384 * k),
    (8, "dkPKE", "NTTs", lambda k, du, dv: 384 * k),
    (9, "e", "e", lambda k, du, dv: 384 * k),
    (10, "NTT(e)", "NTTe", lambda k, du, dv: 384 * k),
    (11, "t", "t", lambda k, du, dv: 384 * k),
    (12, "ek", "ek", lambda k, du, dv: 384 * k + 32),
    (14, "z", "z", lambda k, du, dv: 32),
    (15, "H(ek)", "Hek", lambda k, du, dv: 32),
    (16, "dk", "dk", lambda k, du, dv: 768 * k + 96),
    (17, "m", "m", lambda k, du, dv: 32),
    (18, "K", "K", lambda k, du, dv: 32),
    (19, "r", "rSeed", lambda k, du, dv: 32),
    (20, "μ", "mu", lambda k, du, dv: 384),
    (21, "A^T", "AT", lambda k, du, dv: 384 * k * k),
    (22, "r", "r", lambda k, du, dv: 384 * k),
    (23, "NTT(r)", "NTTr", lambda k, du, dv: 384 * k),
    (24, "e1", "e1", lambda k, du, dv: 384 * k),
    (25, "e2", "e2", lambda k, du, dv: 384),
    (26, "u", "u", lambda k, du, dv: 384 * k),
    (29, "c1", "c1", lambda k, du, dv: 32 * du * k),
    (30, "v", "v", None),
    (32, "c2", "c2", lambda k, du, dv: 32 * dv),
    (33, "c", "c", lambda k, du, dv: 32 * (du * k + dv)),
    (34, "uᵈ", "ud", lambda k, du, dv: 384 * k),
    (35, "NTT(uᵈ)", "NTTud", lambda k, du, dv: 384 * k),
    (36, "vᵈ", "vd", lambda k, du, dv: 384),
    (37, "w", "w", lambda k, du, dv: 384),
    (38, "KBar", "KBar", lambda k, du, dv: 32),
]
# Fields holding ByteEncode_12 strings (coefficients must decode below q)
ENC12 = {"A", "s", "NTTs", "e", "NTTe", "t", "mu", "AT", "r", "NTTr", "e1", "e2", "u", "ud",
         "NTTud", "vd", "w"}


def comment(text):
    """One banner comment line padded to the SSF width."""
    return ("/* " + text).ljust(96) + " */"


def c_bytes(data, indent):
    """Returns the lines of a C initializer list holding data. (Not a string literal: the
    ML-KEM-1024 matrix is 6144 bytes, beyond the 4095 characters C99 compilers must accept.)"""
    pad = " " * indent
    return [pad + ", ".join("0x%02x" % b for b in data[i:i + BYTES_PER_LINE]) + ","
            for i in range(0, len(data), BYTES_PER_LINE)]


def c_words(vals, indent):
    """Returns the lines of a C initializer list of 16-bit values."""
    pad = " " * indent
    return [pad + ", ".join("%d" % v for v in vals[i:i + WORDS_PER_LINE]) + ","
            for i in range(0, len(vals), WORDS_PER_LINE)]


def decode12(data):
    """Returns the 12-bit values of a ByteEncode_12 string, without reduction."""
    out = []
    for i in range(0, len(data), 3):
        out.append(data[i] | ((data[i + 1] & 0x0F) << 8))
        out.append((data[i + 1] >> 4) | (data[i + 2] << 4))
    return out


def load(n):
    """Returns {field: bytes or [int]} for parameter set n, checked as described above."""
    k, du, dv = SETS[n]
    path = DATA_DIR / ("ML-KEM-%d.txt" % n)
    lines = path.read_text(encoding="utf-8").splitlines()
    if len(lines) != 39:
        sys.exit("%s: %d lines, expected 39" % (path, len(lines)))
    out = {}
    for idx, label, name, size in FIELDS:
        parts = lines[idx].split(" = ")
        if parts[0] != label:
            sys.exit("%s line %d: label %r, expected %r" % (path, idx + 1, parts[0], label))
        val = parts[-1]
        if size is None:
            vals = [int(x) for x in parts[1].strip("{}").split(",")]
            if len(vals) != 256 or any(x < 0 or x >= Q for x in vals):
                sys.exit("%s line %d: bad coefficient list" % (path, idx + 1))
            out[name] = vals
            continue
        data = bytes.fromhex(val)
        if len(data) != size(k, du, dv):
            sys.exit("%s line %d: %d bytes, expected %d" % (path, idx + 1, len(data),
                                                          size(k, du, dv)))
        if name in ENC12 and any(x >= Q for x in decode12(data)):
            sys.exit("%s line %d: coefficient not below q" % (path, idx + 1))
        out[name] = data
    return out


def main():
    """Writes the header."""
    data = {n: load(n) for n in SETS}
    out = [RULE,
           comment("Small System Framework"),
           comment(""),
           comment("cctv_mlkem_intermediate.h"),
           comment("C2SP CCTV ML-KEM intermediate values for ML-KEM-512/768/1024, the fields"),
           comment("used by the unit test: seeds, K-PKE vectors (ByteEncode_12 strings), keys,"),
           comment("ciphertext parts, m, K and K-bar as in the files, and v as coefficients."),
           comment(""),
           comment("Generated by tools/gen_cctv_mlkem.py from"),
           comment("tools/cctv_data/mlkem/intermediate/. Do not edit; re-run the generator."),
           comment("Source: https://github.com/C2SP/CCTV (ML-KEM/intermediate/), CC0 1.0."),
           comment(""),
           comment("BSD-3-Clause License"),
           comment("Copyright 2026 Supurloop Software LLC"),
           RULE,
           "#ifndef SSF_CCTV_MLKEM_INTERMEDIATE_H_INCLUDE",
           "#define SSF_CCTV_MLKEM_INTERMEDIATE_H_INCLUDE",
           "",
           "#include <stdint.h>",
           "",
           "typedef struct",
           "{",
           "    uint16_t paramSet; /* 512, 768 or 1024 */",
           "    uint8_t k;",
           "    uint8_t du;",
           "    uint8_t dv;"]
    for _, _, name, size in FIELDS:
        if size is None:
            out.append("    const uint16_t *%s;" % name)
        else:
            out.append("    const uint8_t *%s;" % name)
    out += ["} SSFMLKEMCCTVInt_t;", ""]
    for n in SETS:
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        for _, _, name, size in FIELDS:
            if size is None:
                out.append("static const uint16_t _cctvMLKEM%d_%s[] = {" % (n, name))
                out += c_words(data[n][name], 4)
                out.append("};")
            else:
                out.append("static const uint8_t _cctvMLKEM%d_%s[] = {" % (n, name))
                out += c_bytes(data[n][name], 4)
                out.append("};")
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
        out.append("")
    out.append("static const SSFMLKEMCCTVInt_t _cctvMLKEMInt[] = {")
    for n in SETS:
        k, du, dv = SETS[n]
        out.append("#if SSF_MLKEM_CONFIG_ENABLE_%d == 1" % n)
        out.append("    { %du, %du, %du, %du," % (n, k, du, dv))
        names = ["_cctvMLKEM%d_%s" % (n, f[2]) for f in FIELDS]
        line = "     "
        for i, nm in enumerate(names):
            item = " " + nm + ("," if i < len(names) - 1 else " },")
            if len(line) + len(item) > 99:
                out.append(line)
                line = "     "
            line += item
        out.append(line)
        out.append("#endif /* SSF_MLKEM_CONFIG_ENABLE_%d */" % n)
    out += ["};", "",
            "#define SSF_CCTV_MLKEM_INT_COUNT (sizeof(_cctvMLKEMInt) / sizeof(_cctvMLKEMInt[0]))",
            "", "#endif /* SSF_CCTV_MLKEM_INTERMEDIATE_H_INCLUDE */", ""]
    for i, l in enumerate(out):
        if len(l) > 99:
            sys.exit("line %d too long: %d" % (i + 1, len(l)))
    OUT_PATH.write_text("\n".join(out))
    print("wrote %s" % OUT_PATH)


if __name__ == "__main__":
    main()
