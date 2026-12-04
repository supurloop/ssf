#!/usr/bin/env python3
"""Generate a TLS 1.3 X25519MLKEM768 handshake trace for the ssftlsc unit test.

Writes _net/ssftlsc_ut_x25519mlkem768.h: one ClientHello1 offering X25519MLKEM768 (RFC 10024)
and X25519 with one X25519 key (RFC 9954 3.2), the client's X25519 key and 64-byte ML-KEM seed,
and for each of TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384 a ServerHello that selects
X25519MLKEM768, the server's protected flight (EncryptedExtensions, Certificate,
CertificateVerify, Finished), the client Finished record the client must send, and the
handshake and application traffic secrets. The unit test injects the ClientHello and keys,
replays the server records and checks the client's secrets and Finished record.

The server key is Ed25519 with a self-signed certificate made here (CN and subjectAltName
"server"), so the trace needs no RSA. Every input is fixed, so a rerun writes the same header.

Oracles (black boxes): the openssl command-line tool (OpenSSL 3.5 or later) derives the
ML-KEM-768 key from the seed, encapsulates with a fixed m, decapsulates, computes both X25519
secrets, makes the certificate and signs and verifies CertificateVerify; pyca/cryptography
supplies AES-GCM for the records. The TLS 1.3 key schedule (RFC 8446 7.1) is written here and
checked against RFC 8448 3's early and derived secrets. Before writing, the script checks that
OpenSSL decapsulates to the encapsulated secret, that both sides' X25519 secrets agree, that the
signature verifies, and that every record decrypts back to its plaintext. Any mismatch stops it.

Usage (from unittest/):
    python3 tools/gen_tlsc_x25519mlkem768.py
"""
import hashlib
import hmac
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

UT_DIR = Path(__file__).resolve().parent.parent
OUT_PATH = UT_DIR / "_net" / "ssftlsc_ut_x25519mlkem768.h"

GROUP = 0x11EC                                   # X25519MLKEM768 (RFC 10024 7.1)
EK_SIZE, C_SIZE = 1184, 1088
SUITES = {0x1301: ("Aes128", hashlib.sha256, 16), 0x1302: ("Aes256", hashlib.sha384, 32)}
BYTES_PER_LINE = 16
RULE = "/* " + "-" * 93 + " */"

# Fixed inputs: patterns that are easy to spot in a dump
CLIENT_RANDOM = bytes(range(0x00, 0x20))
SESSION_ID = bytes(range(0xE0, 0x100))
CLIENT_X25519 = bytes((0x40 + i) & 0xFF for i in range(32))
MLKEM_SEED = bytes((0x80 + i) & 0xFF for i in range(64))  # d || z
SERVER_RANDOM = bytes((0xA0 + i) & 0xFF for i in range(32))
SERVER_X25519 = bytes((0xC0 + i) & 0xFF for i in range(32))
ENCAP_M = bytes((0x10 + 3 * i) & 0xFF for i in range(32))
SERVER_ED25519 = bytes((0x60 + 5 * i) & 0xFF for i in range(32))

PKCS8_X25519 = bytes.fromhex("302e020100300506032b656e04220420")
SPKI_X25519 = bytes.fromhex("302a300506032b656e032100")
PKCS8_ED25519 = bytes.fromhex("302e020100300506032b657004220420")
CERT_CONFIG = """[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = server
[ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectAltName = DNS:server
"""


def comment(text):
    """One banner comment line padded to the SSF width."""
    return ("/* " + text).ljust(96) + " */"


def u8(v):
    return bytes([v])


def u16(v):
    return v.to_bytes(2, "big")


def u24(v):
    return v.to_bytes(3, "big")


def ext(etype, data):
    return u16(etype) + u16(len(data)) + data


def hs(mtype, body):
    """A handshake message: type, uint24 length, body."""
    return u8(mtype) + u24(len(body)) + body


class OpenSSL:
    """The openssl CLI as a black box, with its files in one temporary directory."""

    def __init__(self, tmp):
        self.tmp = Path(tmp)

    def path(self, name):
        return str(self.tmp / name)

    def put(self, name, data):
        (self.tmp / name).write_bytes(data)
        return self.path(name)

    def get(self, name):
        return (self.tmp / name).read_bytes()

    def must(self, *args, stdin=None):
        r = subprocess.run(("openssl",) + args, capture_output=True, input=stdin)
        if r.returncode != 0:
            sys.exit("openssl %s failed: %s" % (" ".join(args[:2]), r.stderr.decode()[-300:]))
        return r.stdout

    def mlkem_from_seed(self, seed):
        """Returns (key file, ek) for the ML-KEM-768 key with this d || z seed."""
        key = self.path("mlkem.pem")
        self.must("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + seed.hex(),
                  "-out", key)
        spki = self.must("pkey", "-in", key, "-pubout", "-outform", "DER")
        if len(spki) != (22 + EK_SIZE):
            sys.exit("unexpected ML-KEM-768 SubjectPublicKeyInfo size %d" % len(spki))
        return key, spki[22:]

    def encap(self, key, m):
        """Returns (c, K) for the key's ek with the fixed randomness m."""
        self.must("pkeyutl", "-encap", "-inkey", key, "-out", self.path("c.bin"),
                  "-secret", self.path("k.bin"), "-pkeyopt", "hexikme:" + m.hex())
        return self.get("c.bin"), self.get("k.bin")

    def decap(self, key, c):
        self.must("pkeyutl", "-decap", "-inkey", key, "-in", self.put("c2.bin", c),
                  "-secret", self.path("k2.bin"))
        return self.get("k2.bin")

    def x25519_pub(self, priv):
        der = self.put("x.der", PKCS8_X25519 + priv)
        spki = self.must("pkey", "-inform", "DER", "-in", der, "-pubout", "-outform", "DER")
        return spki[len(SPKI_X25519):]

    def x25519(self, priv, peer_pub):
        key = self.put("xk.der", PKCS8_X25519 + priv)
        peer = self.put("xp.der", SPKI_X25519 + peer_pub)
        return self.must("pkeyutl", "-derive", "-keyform", "DER", "-inkey", key,
                         "-peerform", "DER", "-peerkey", peer)

    def server_cert(self):
        """Returns (key file, certificate DER) for the fixed Ed25519 server key."""
        key = self.put("ed.der", PKCS8_ED25519 + SERVER_ED25519)
        cfg = self.put("cert.cnf", CERT_CONFIG.encode())
        cert = self.must("req", "-x509", "-new", "-config", cfg, "-keyform", "DER", "-key", key,
                         "-set_serial", "1", "-not_before", "20260101000000Z",
                         "-not_after", "20460101000000Z", "-outform", "DER")
        return key, cert

    def ed25519_sign(self, key, msg):
        return self.must("pkeyutl", "-sign", "-keyform", "DER", "-inkey", key, "-rawin",
                         "-in", self.put("m.bin", msg))

    def ed25519_verify(self, key, msg, sig):
        r = subprocess.run(("openssl", "pkeyutl", "-verify", "-keyform", "DER", "-inkey", key,
                            "-rawin", "-in", self.put("m.bin", msg),
                            "-sigfile", self.put("s.bin", sig)), capture_output=True)
        return r.returncode == 0


class KeySchedule:
    """TLS 1.3 key schedule (RFC 8446 7.1) for one hash."""

    def __init__(self, h):
        self.h = h
        self.n = h().digest_size

    def extract(self, salt, ikm):
        return hmac.new(salt, ikm, self.h).digest()

    def expand(self, prk, info, length):
        out = b""
        t = b""
        i = 1
        while len(out) < length:
            t = hmac.new(prk, t + info + u8(i), self.h).digest()
            out += t
            i += 1
        return out[:length]

    def expand_label(self, secret, label, context, length):
        full = b"tls13 " + label
        info = u16(length) + u8(len(full)) + full + u8(len(context)) + context
        return self.expand(secret, info, length)

    def derive(self, secret, label, transcript):
        return self.expand_label(secret, label, self.h(transcript).digest(), self.n)

    def finished(self, base, transcript):
        key = self.expand_label(base, b"finished", b"", self.n)
        return hmac.new(key, self.h(transcript).digest(), self.h).digest()


def self_test():
    """Checks the key schedule against RFC 8448 3 (early secret and its "derived" secret)."""
    ks = KeySchedule(hashlib.sha256)
    early = ks.extract(bytes(32), bytes(32))
    want_early = "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
    want_derived = "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
    if (early.hex() != want_early) or (ks.derive(early, b"derived", b"").hex() != want_derived):
        sys.exit("key schedule self-test against RFC 8448 3 failed")


def protect(key, iv, seq, inner_type, plaintext):
    """A TLSCiphertext record (RFC 8446 5.2) holding plaintext of inner_type."""
    inner = plaintext + u8(inner_type)
    hdr = u8(23) + u16(0x0303) + u16(len(inner) + 16)
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
    rec = hdr + AESGCM(key).encrypt(nonce, inner, hdr)
    # Recheck: the record decrypts back to what was protected
    if AESGCM(key).decrypt(nonce, rec[5:], hdr) != inner:
        sys.exit("record recheck failed")
    return rec


def client_hello(ek, x_pub):
    """ClientHello1 with the hybrid share then an X25519 share sharing one X25519 key."""
    groups = u16(GROUP) + u16(0x001D) + u16(0x0017) + u16(0x0018)
    sigs = b"".join(u16(s) for s in (0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0807))
    shares = (u16(GROUP) + u16(EK_SIZE + 32) + ek + x_pub + u16(0x001D) + u16(32) + x_pub)
    host = b"server"
    exts = (ext(43, u8(2) + u16(0x0304)) +
            ext(10, u16(len(groups)) + groups) +
            ext(13, u16(len(sigs)) + sigs) +
            ext(51, u16(len(shares)) + shares) +
            ext(45, u8(1) + u8(1)) +
            ext(28, u16(16385)) +
            ext(0, u16(len(host) + 3) + u8(0) + u16(len(host)) + host))
    suites = u16(0x1303) + u16(0x1301) + u16(0x1302) + u16(0x1304)
    body = (u16(0x0303) + CLIENT_RANDOM + u8(len(SESSION_ID)) + SESSION_ID + u16(len(suites)) +
            suites + u8(1) + u8(0) + u16(len(exts)) + exts)
    return hs(1, body)


def server_hello(suite, share):
    exts = ext(43, u16(0x0304)) + ext(51, u16(GROUP) + u16(len(share)) + share)
    body = (u16(0x0303) + SERVER_RANDOM + u8(len(SESSION_ID)) + SESSION_ID + u16(suite) + u8(0) +
            u16(len(exts)) + exts)
    return hs(2, body)


def trace(o, suite, ch, share, secret, ed_key, cert):
    """Returns the arrays of one cipher suite's trace."""
    name, h, key_len = SUITES[suite]
    ks = KeySchedule(h)
    sh = server_hello(suite, share)

    early = ks.extract(bytes(ks.n), bytes(ks.n))
    hs_secret = ks.extract(ks.derive(early, b"derived", b""), secret)
    c_hs = ks.derive(hs_secret, b"c hs traffic", ch + sh)
    s_hs = ks.derive(hs_secret, b"s hs traffic", ch + sh)

    ee = hs(8, u16(0))
    cert_msg = hs(11, u8(0) + u24(len(cert) + 5) + u24(len(cert)) + cert + u16(0))
    content = (b" " * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00" +
               h(ch + sh + ee + cert_msg).digest())
    sig = o.ed25519_sign(ed_key, content)
    if (len(sig) != 64) or (not o.ed25519_verify(ed_key, content, sig)):
        sys.exit("CertificateVerify signature recheck failed")
    cv = hs(15, u16(0x0807) + u16(len(sig)) + sig)
    s_fin = hs(20, ks.finished(s_hs, ch + sh + ee + cert_msg + cv))
    flight = ee + cert_msg + cv + s_fin

    s_key = ks.expand_label(s_hs, b"key", b"", key_len)
    s_iv = ks.expand_label(s_hs, b"iv", b"", 12)
    flight_rec = protect(s_key, s_iv, 0, 22, flight)

    c_fin = hs(20, ks.finished(c_hs, ch + sh + flight))
    c_key = ks.expand_label(c_hs, b"key", b"", key_len)
    c_iv = ks.expand_label(c_hs, b"iv", b"", 12)
    c_fin_rec = protect(c_key, c_iv, 0, 22, c_fin)

    master = ks.extract(ks.derive(hs_secret, b"derived", b""), bytes(ks.n))
    c_ap = ks.derive(master, b"c ap traffic", ch + sh + flight)
    s_ap = ks.derive(master, b"s ap traffic", ch + sh + flight)

    sh_rec = u8(22) + u16(0x0303) + u16(len(sh)) + sh
    p = "_utPq" + name
    return [(p + "ShRecord", sh_rec, "ServerHello record selecting X25519MLKEM768"),
            (p + "FlightRecord", flight_rec, "protected server flight: EE, Certificate, CV, "
                                             "Finished"),
            (p + "ClientFinRecord", c_fin_rec, "the client Finished record it must send"),
            (p + "CHsTraffic", c_hs, "client_handshake_traffic_secret"),
            (p + "SHsTraffic", s_hs, "server_handshake_traffic_secret"),
            (p + "CApTraffic", c_ap, "client_application_traffic_secret_0"),
            (p + "SApTraffic", s_ap, "server_application_traffic_secret_0")]


def c_array(name, data, what):
    lines = ["/* %s */" % what, "static const uint8_t %s[%d] = {" % (name, len(data))]
    for i in range(0, len(data), BYTES_PER_LINE):
        lines.append("    " + ", ".join("0x%02x" % b for b in data[i:i + BYTES_PER_LINE]) +
                     ("," if (i + BYTES_PER_LINE) < len(data) else ""))
    lines.append("};")
    return lines


def main():
    self_test()
    with tempfile.TemporaryDirectory() as tmp:
        o = OpenSSL(tmp)
        mk, ek = o.mlkem_from_seed(MLKEM_SEED)
        c, k = o.encap(mk, ENCAP_M)
        if (len(c) != C_SIZE) or (len(k) != 32) or (o.decap(mk, c) != k):
            sys.exit("ML-KEM-768 encapsulation recheck failed")
        cx = o.x25519_pub(CLIENT_X25519)
        sx = o.x25519_pub(SERVER_X25519)
        xs = o.x25519(CLIENT_X25519, sx)
        if (len(xs) != 32) or (xs != o.x25519(SERVER_X25519, cx)):
            sys.exit("X25519 recheck failed")
        ed_key, cert = o.server_cert()

        ch = client_hello(ek, cx)
        share = c + sx                       # Ciphertext, then X25519 (RFC 10024 4.2)
        secret = k + xs                      # ML-KEM secret, then X25519 (RFC 10024 4.3)
        arrays = [("_utPqClientX25519", CLIENT_X25519, "client X25519 private key (both shares)"),
                  ("_utPqMlkemSeed", MLKEM_SEED, "client ML-KEM-768 seed d || z"),
                  ("_utPqClientHello", ch, "ClientHello1 handshake message")]
        for suite in sorted(SUITES):
            arrays += trace(o, suite, ch, share, secret, ed_key, cert)

    out = [RULE,
           comment("Small System Framework"),
           comment(""),
           comment("ssftlsc_ut_x25519mlkem768.h"),
           comment("TLS 1.3 X25519MLKEM768 (RFC 10024) handshake traces for ssftlsc_ut.c,"),
           comment("one per cipher suite (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384),"),
           comment("Ed25519 server. Generated by unittest/tools/gen_tlsc_x25519mlkem768.py;"),
           comment("do not edit. ML-KEM, X25519 and Ed25519 from the openssl CLI, records with"),
           comment("pyca/cryptography AES-GCM, all rechecked before writing."),
           RULE,
           "#ifndef SSF_TLSC_UT_X25519MLKEM768_H_INCLUDE",
           "#define SSF_TLSC_UT_X25519MLKEM768_H_INCLUDE",
           ""]
    for name, data, what in arrays:
        out += c_array(name, data, what) + [""]
    out.append("#endif /* SSF_TLSC_UT_X25519MLKEM768_H_INCLUDE */")
    OUT_PATH.write_text("\n".join(out) + "\n")
    print("wrote %s (%d arrays)" % (OUT_PATH.relative_to(UT_DIR), len(arrays)))


if __name__ == "__main__":
    main()
