"""Helpers shared by the ML-DSA vector generators (gen_acvp_mldsa.py, gen_wycheproof_mldsa.py):
C output in the SSF style, and the openssl command-line tool (OpenSSL 3.5 or later) used as a
black-box oracle for ML-DSA verification."""
import os
import subprocess
import sys

SETS = (44, 65, 87)
SIZES = {44: (1312, 2560, 2420), 65: (1952, 4032, 3309), 87: (2592, 4896, 4627)}  # pk, sk, sig
OIDS = {44: "0609608648016503040311", 65: "0609608648016503040312",
        87: "0609608648016503040313"}
BYTES_PER_LINE = 22
RULE = "/* " + "-" * 93 + " */"
IFACE_PURE, IFACE_MU, IFACE_INTERNAL = 0, 1, 2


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


class Data:
    """Collects byte strings for a header. A short one is written in place as a string
    literal; one longer than C99's guaranteed string length (4095) becomes a named array,
    declared before the table that points to it."""
    LIMIT = 4000

    def __init__(self, prefix):
        self.prefix = prefix
        self.decls = []
        self.count = 0
        self.names = {}

    def ref(self, data, indent):
        """Returns the lines of an expression for data."""
        if len(data) <= self.LIMIT:
            return c_bytes(data, indent)
        return [" " * indent + self.named(data)]

    def named(self, data):
        """Returns the name of an array holding data, declared once however often it is used."""
        if data in self.names:
            return self.names[data]
        name = "%s%d" % (self.prefix, self.count)
        self.count += 1
        self.names[data] = name
        self.decls += ["static const uint8_t %s[%du] =" % (name, len(data)), "{"]
        self.decls += ["    " + " ".join("0x%02xu," % b for b in data[i:i + 13])
                       for i in range(0, len(data), 13)]
        self.decls += ["};"]
        return name

    def take(self):
        """Returns and clears the declarations collected so far."""
        d, self.decls = self.decls, []
        return d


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


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


_keys = {}


def openssl_keys(tmp, n, seed):
    """Returns (pk, sk) that the openssl tool derives from the 32-byte seed."""
    if (n, seed) not in _keys:
        key = os.path.join(tmp, "k.pem")
        out = []
        for args in (("genpkey", "-algorithm", "ML-DSA-%d" % n, "-pkeyopt",
                      "hexseed:" + seed.hex(), "-out", key),
                     ("pkey", "-in", key, "-pubout", "-outform", "DER"),
                     ("pkey", "-in", key, "-outform", "DER")):
            r = subprocess.run(("openssl",) + args, capture_output=True)
            if r.returncode != 0:
                sys.exit("openssl %s failed: %s" % (args[0], r.stderr.decode()[:300]))
            out.append(r.stdout)
        _keys[(n, seed)] = (out[1][-SIZES[n][0]:], out[2][-SIZES[n][1]:])
    return _keys[(n, seed)]


def openssl_verify(tmp, n, pk, iface, msg, ctx, sig):
    """Returns True if the openssl tool verifies sig. iface selects the message form: the pure
    external interface (msg and context string), external mu (msg is mu), or the internal
    interface (msg is the formatted message M'). A key that openssl refuses to load fails."""
    spki = tlv(0x30, tlv(0x30, bytes.fromhex(OIDS[n])) + tlv(0x03, b"\x00" + pk))
    key = os.path.join(tmp, "pk.der")
    write(key, spki)
    write(os.path.join(tmp, "msg"), msg)
    write(os.path.join(tmp, "sig"), sig)
    cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", key,
           "-sigfile", os.path.join(tmp, "sig"), "-in", os.path.join(tmp, "msg"), "-rawin"]
    if iface == IFACE_PURE:
        if ctx:
            cmd += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    elif iface == IFACE_MU:
        cmd += ["-pkeyopt", "mu:1"]
    else:
        cmd += ["-pkeyopt", "message-encoding:0"]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode == 0 and b"Verified Successfully" in r.stdout:
        return True
    if b"Verification Failure" in r.stdout or len(pk) != SIZES[n][0] or len(ctx) > 255:
        return False
    sys.exit("openssl pkeyutl -verify failed unexpectedly: %s" % (r.stdout + r.stderr)[:300])
