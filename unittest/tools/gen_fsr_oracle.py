#!/usr/bin/env python3
"""Generate a C header of ssffsr encryption vectors from an independent implementation.

Spec LS10: ssffsr's flash bytes can be produced and checked by an independent implementation of
the documented construction. This script is that implementation, for the derived keys and for
encrypted records; ssffsr_ut.c checks ssffsr against it (LS02, LS07, LS10, AS05).

The construction (docs/_storage/ssffsr.md, Encryption; wip/stream_plan.txt 19.2):
  - Keys: HKDF-SHA256 of the 32-byte key with the volume's 16-byte salt; info "ssffsr v1 enc"
    (AES-256-CTR key), "ssffsr v1 mac" (record CMAC key), "ssffsr v1 hdr" (header CMAC key), 32
    bytes each, and "ssffsr v1 kcv" (8-byte key check value). ssffs, under the same key and salt,
    uses "ssffs v1 siv" (64 bytes), "ssffs v1 rec" (32) and "ssffs v1 kcv" (8): every derived key
    and check value of the two modules differs, checked here.
  - Record header (8 bytes): length (LE16), type, consumer, CRC-32 of those 4 bytes (LE32).
  - Counter block: sequence (BE32) || position in sector (BE32) || record nonce (BE64).
  - Tag: AES-CMAC under the record key of sequence (LE32) || logical offset (LE64) || sector nonce
    (LE64) || record nonce (LE64) || record header || ciphertext.
  - Record on flash: header || ciphertext || tag || record nonce (LE64), then zero padding to the
    program unit (the padding is not in the vectors).

Expected bytes come from Python cryptography (HKDF, AES-CTR, CMAC), used only as a black-box
oracle, and zlib's CRC-32. Inputs are fixed, so re-running the script writes the same header.
Key and salt are those of ssffsr_ut.c (_ssfFSRUTKey, _ssfFSRUTSalt).

Writes _storage/fsr_oracle.h.
Checked with Python cryptography 50.0.0.

Usage (from unittest/):
    python3 tools/gen_fsr_oracle.py
"""
import struct
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

UT_DIR = Path(__file__).resolve().parent.parent
OUT_PATH = UT_DIR / "_storage" / "fsr_oracle.h"
BYTES_PER_LINE = 12
RULE = "/* " + "-" * 93 + " */"

KEY = bytes([0x01]) + bytes(31)
SALT = bytes([0x5A, 0x17]) + bytes(14)
TYPE_DATA = 0xA5
TYPE_SERVICE = 0x5C

# (sequence, position in sector, logical offset, sector nonce, record nonce, type, consumer, len)
# Position and offset need not agree: the vectors check the construction, not a volume's layout.
RECORDS = [
    (1, 160, 0, 0, 0x0123456789ABCDEF, TYPE_DATA, 0, 1),
    (2, 288, 65536, 0x8877665544332211, 0x0000000000000001, TYPE_DATA, 0, 15),
    (7, 4000, 0x1_0000_0FA0, 0xF0E1D2C3B4A59687, 0xFFFFFFFFFFFFFFFF, TYPE_DATA, 0, 16),
    (0xFFFFFFFE, 65000, 0xFFFF_FFFF_0000_1234, 0x0102030405060708, 0x1112131415161718, TYPE_DATA,
     0, 17),
    (300, 1024, 0x12345678, 0xA5A5A5A55A5A5A5A, 0x7766554433221100, TYPE_DATA, 0, 300),
    (300, 1360, 0x123457A8, 0xA5A5A5A55A5A5A5A, 0x0F1E2D3C4B5A6978, TYPE_SERVICE, 3, 8),
]


def kdf(info, n):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=SALT, info=info).derive(KEY)


def cmac(key, msg):
    c = CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def payload(i, n):
    return bytes(((j * 29) + (i * 53) + (j >> 7) + 1) & 0xFF for j in range(n))


def record(enc, mac, seq, pos, offset, sec_nonce, rec_nonce, rtype, consumer, n, pt):
    hdr = struct.pack("<HBB", n, rtype, consumer)
    hdr += struct.pack("<I", zlib.crc32(hdr))
    block = struct.pack(">IIQ", seq, pos, rec_nonce)
    e = Cipher(algorithms.AES(enc), modes.CTR(block)).encryptor()
    ct = e.update(pt) + e.finalize()
    stored_nonce = struct.pack("<Q", rec_nonce)
    tag = cmac(mac, struct.pack("<IQQ", seq, offset, sec_nonce) + stored_nonce + hdr + ct)
    # Self-check: the record decrypts back
    d = Cipher(algorithms.AES(enc), modes.CTR(block)).decryptor()
    assert d.update(ct) + d.finalize() == pt
    return hdr + ct + tag + stored_nonce


def box(text):
    assert len(text) <= 93
    return "/* " + text.ljust(93) + " */"


def c_bytes(name, data, indent="    "):
    lines = []
    for k in range(0, len(data), BYTES_PER_LINE):
        lines.append(indent + " ".join("0x%02xu," % b for b in data[k:k + BYTES_PER_LINE]))
    lines[-1] = lines[-1].rstrip(",")
    return "static const uint8_t %s[%d] =\n{\n%s\n};\n" % (name, len(data), "\n".join(lines))


def main():
    fsr = {"enc": kdf(b"ssffsr v1 enc", 32), "mac": kdf(b"ssffsr v1 mac", 32),
           "hdr": kdf(b"ssffsr v1 hdr", 32), "kcv": kdf(b"ssffsr v1 kcv", 8)}
    fs = {"siv": kdf(b"ssffs v1 siv", 64), "rec": kdf(b"ssffs v1 rec", 32),
          "kcv": kdf(b"ssffs v1 kcv", 8)}
    # LS07, AS05: no two purposes or modules share a key (compared on the shorter length)
    allk = list(fsr.values()) + list(fs.values())
    for a in range(len(allk)):
        for b in range(a + 1, len(allk)):
            n = min(len(allk[a]), len(allk[b]))
            assert allk[a][:n] != allk[b][:n]

    out = []
    out.append(RULE)
    out.append(box("fsr_oracle.h: written by unittest/tools/gen_fsr_oracle.py; do not edit."))
    out.append(box("ssffsr keys and encrypted records from an independent implementation (Python"))
    out.append(box("cryptography), under _ssfFSRUTKey and _ssfFSRUTSalt (spec LS02, LS07, LS10, "
                   "AS05)."))
    out.append(RULE)
    out.append("#ifndef FSR_ORACLE_H_INCLUDE")
    out.append("#define FSR_ORACLE_H_INCLUDE")
    out.append("")
    out.append("/* ssffsr's derived keys and check value */")
    out.append(c_bytes("_fsrOracleEncKey", fsr["enc"]))
    out.append(c_bytes("_fsrOracleMacKey", fsr["mac"]))
    out.append(c_bytes("_fsrOracleHdrKey", fsr["hdr"]))
    out.append(c_bytes("_fsrOracleKCV", fsr["kcv"]))
    out.append("/* ssffs's, under the same key and salt: none equals an ssffsr key */")
    out.append(c_bytes("_fsrOracleFSSivKey", fs["siv"]))
    out.append(c_bytes("_fsrOracleFSRecKey", fs["rec"]))
    out.append(c_bytes("_fsrOracleFSKCV", fs["kcv"]))

    out.append("/* Records: payload byte j of record i is ((j * 29) + (i * 53) + (j >> 7) + 1) & "
               "0xff;")
    out.append("   bytes is header || ciphertext || tag || record nonce, without padding */")
    for i, (seq, pos, offset, sn, rn, rtype, consumer, n) in enumerate(RECORDS):
        rec = record(fsr["enc"], fsr["mac"], seq, pos, offset, sn, rn, rtype, consumer, n,
                     payload(i, n))
        out.append(c_bytes("_fsrOracleRec%d" % i, rec))
    out.append("typedef struct")
    out.append("{")
    out.append("    uint32_t seq;")
    out.append("    uint32_t pos;")
    out.append("    uint64_t offset;")
    out.append("    uint64_t sectorNonce;")
    out.append("    uint64_t recNonce;")
    out.append("    uint8_t type;")
    out.append("    uint8_t consumer;")
    out.append("    uint16_t len;")
    out.append("    const uint8_t *bytes;")
    out.append("} FSROracleRec_t;")
    out.append("")
    out.append("static const FSROracleRec_t _fsrOracleRecs[%d] =" % len(RECORDS))
    out.append("{")
    rows = []
    for i, (seq, pos, offset, sn, rn, rtype, consumer, n) in enumerate(RECORDS):
        rows.append("    { 0x%08xul, %du, 0x%016xull,\n      0x%016xull, 0x%016xull, 0x%02xu, %du, "
                    "%du, _fsrOracleRec%d }" % (seq, pos, offset, sn, rn, rtype, consumer, n, i))
    out.append(",\n".join(rows))
    out.append("};")
    out.append("")
    out.append("#endif /* FSR_ORACLE_H_INCLUDE */")
    OUT_PATH.write_text("\n".join(out) + "\n")
    print("wrote %s: %d records" % (OUT_PATH, len(RECORDS)))


if __name__ == "__main__":
    main()
