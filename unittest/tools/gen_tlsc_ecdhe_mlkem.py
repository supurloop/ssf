#!/usr/bin/env python3
"""Generate TLS 1.3 SecP256r1MLKEM768 and SecP384r1MLKEM1024 handshake traces for ssftlsc.

Writes _net/ssftlsc_ut_ecdhemlkem.h. For each of the two NIST-curve hybrids of RFC 10024
(SecP256r1MLKEM768 with TLS_AES_128_GCM_SHA256, SecP384r1MLKEM1024 with TLS_AES_256_GCM_SHA384)
it writes two handshakes:
  - direct: ClientHello1 carries the hybrid share (point || ek), X25519 and secp384r1 shares;
    the ServerHello selects the hybrid (a build with the group at 2);
  - HRR: ClientHello1 carries X25519MLKEM768, X25519 and secp384r1 shares; a
    HelloRetryRequest selects the hybrid and ClientHello2 carries its share (a build with
    the group at 1).
Each has the client's keys (X25519, the hybrid's ECDH key, the 64-byte ML-KEM seed), the
server's ServerHello and protected flight (EncryptedExtensions, Certificate,
CertificateVerify, Finished, Ed25519 server key), the client Finished record and the traffic
secrets. The ECDHE part comes first in both the shares and the shared secret (RFC 10024
4.1-4.3), the reverse of X25519MLKEM768. Every input is fixed, so a rerun writes the same
header.

Oracles (black boxes): the openssl command-line tool (OpenSSL 3.5 or later) derives the
ML-KEM keys from the seed, encapsulates with a fixed m, decapsulates, derives the EC public
keys from fixed private keys and computes both sides' ECDH secrets (the x-coordinate), makes
the certificate and signs CertificateVerify; pyca/cryptography supplies AES-GCM for the
records. The key schedule and records come from gen_tlsc_x25519mlkem768.py (checked there
against RFC 8448 3). Before writing, the script checks that OpenSSL decapsulates to the
encapsulated secret, that both sides' ECDH secrets agree, and that every record decrypts.

Usage (from unittest/):
    python3 tools/gen_tlsc_ecdhe_mlkem.py
"""
import hashlib
import importlib.util
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("gen_x", HERE / "gen_tlsc_x25519mlkem768.py")
gx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gx)

UT_DIR = HERE.parent
OUT_PATH = UT_DIR / "_net" / "ssftlsc_ut_ecdhemlkem.h"

X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024 = 0x11EC, 0x11EB, 0x11ED
X25519, SECP256R1, SECP384R1 = 0x001D, 0x0017, 0x0018
# group: (name, curve OID DER body, private key size, point size, ML-KEM set, ek, c, suite)
GROUPS = {
    SECP256R1MLKEM768: ("Hy256", "2a8648ce3d030107", 32, 65, "ML-KEM-768", 1184, 1088, 0x1301),
    SECP384R1MLKEM1024: ("Hy384", "2b81040022", 48, 97, "ML-KEM-1024", 1568, 1568, 0x1302),
}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

CLIENT_RANDOM = bytes(range(0x00, 0x20))
SESSION_ID = bytes(range(0xE0, 0x100))
CLIENT_X25519 = bytes((0x40 + i) & 0xFF for i in range(32))
CLIENT_P384 = bytes((0x30 + 7 * i) & 0xFF for i in range(48))      # secp384r1 share's key
CLIENT_X_SEED = bytes((0x90 + i) & 0xFF for i in range(64))         # HRR ClientHello1's hybrid
SERVER_RANDOM = bytes((0xA0 + i) & 0xFF for i in range(32))
ENCAP_M = bytes((0x10 + 3 * i) & 0xFF for i in range(32))


def client_ec(size):
    return bytes((0x21 + 3 * i) & 0xFF for i in range(size))      # The hybrid's own ECDH key


def server_ec(size):
    return bytes((0x51 + 5 * i) & 0xFF for i in range(size))


def client_seed(group):
    return bytes((0x80 + i + (group & 0x0F)) & 0xFF for i in range(64))  # d || z


def sec1(priv, oid_hex):
    """An ECPrivateKey (SEC 1) with the private key and curve only; OpenSSL derives the point."""
    oid = bytes.fromhex(oid_hex)
    body = (b"\x02\x01\x01" + b"\x04" + bytes([len(priv)]) + priv +
            b"\xa0" + bytes([len(oid) + 2]) + b"\x06" + bytes([len(oid)]) + oid)
    return b"\x30" + bytes([len(body)]) + body


class OpenSSL(gx.OpenSSL):
    """The openssl CLI as a black box: EC and any ML-KEM set added to the X25519 helpers."""

    def ec_pub(self, priv, oid_hex, point_size):
        """Returns (key file, uncompressed point) for the fixed private key."""
        key = self.put("ec-%s.der" % priv.hex()[:16], sec1(priv, oid_hex))   # One file per key
        spki = self.must("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER")
        point = spki[-point_size:]
        if point[0] != 0x04:
            sys.exit("unexpected EC SubjectPublicKeyInfo")
        return key, point

    def ecdh(self, key, spki):
        peer = self.put("ecp.der", spki)
        return self.must("pkeyutl", "-derive", "-keyform", "DER", "-inkey", key,
                         "-peerform", "DER", "-peerkey", peer)

    def ec_spki(self, key):
        return self.must("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER")

    def mlkem(self, alg, seed, ek_size):
        """Returns (key file, ek) for the ML-KEM key of this set with this d || z seed."""
        key = self.path("mlkem.pem")
        self.must("genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed.hex(), "-out", key)
        spki = self.must("pkey", "-in", key, "-pubout", "-outform", "DER")
        if len(spki) != (22 + ek_size):
            sys.exit("unexpected %s SubjectPublicKeyInfo size %d" % (alg, len(spki)))
        return key, spki[22:]


def client_hello(groups, shares):
    """A ClientHello as ssftlsc builds it: groups, then (group, key_exchange) shares."""
    u16, u8, ext = gx.u16, gx.u8, gx.ext
    glist = b"".join(u16(g) for g in groups)
    sigs = b"".join(u16(s) for s in (0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0807))
    ks = b"".join(u16(g) + u16(len(kx)) + kx for g, kx in shares)
    host = b"server"
    exts = (ext(43, u8(2) + u16(0x0304)) +
            ext(10, u16(len(glist)) + glist) +
            ext(13, u16(len(sigs)) + sigs) +
            ext(51, u16(len(ks)) + ks) +
            ext(45, u8(1) + u8(1)) +
            ext(28, u16(16385)) +
            ext(0, u16(len(host) + 3) + u8(0) + u16(len(host)) + host))
    suites = u16(0x1303) + u16(0x1301) + u16(0x1302) + u16(0x1304)
    body = (u16(0x0303) + CLIENT_RANDOM + u8(len(SESSION_ID)) + SESSION_ID + u16(len(suites)) +
            suites + u8(1) + u8(0) + u16(len(exts)) + exts)
    return gx.hs(1, body)


def server_hello(random, suite, ks_data):
    u16, u8, ext = gx.u16, gx.u8, gx.ext
    exts = ext(43, u16(0x0304)) + ext(51, ks_data)
    body = (u16(0x0303) + random + u8(len(SESSION_ID)) + SESSION_ID + u16(suite) + u8(0) +
            u16(len(exts)) + exts)
    return gx.hs(2, body)


def handshake(o, prefix, h, key_len, prior, sh, secret, ed_key, cert, label):
    """Arrays for a handshake whose transcript is prior + sh, then the server flight."""
    ks = gx.KeySchedule(h)
    early = ks.extract(bytes(ks.n), bytes(ks.n))
    hs_secret = ks.extract(ks.derive(early, b"derived", b""), secret)
    c_hs = ks.derive(hs_secret, b"c hs traffic", prior + sh)
    s_hs = ks.derive(hs_secret, b"s hs traffic", prior + sh)

    ee = gx.hs(8, gx.u16(0))
    cert_msg = gx.hs(11, gx.u8(0) + gx.u24(len(cert) + 5) + gx.u24(len(cert)) + cert +
                     gx.u16(0))
    content = (b" " * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00" +
               h(prior + sh + ee + cert_msg).digest())
    sig = o.ed25519_sign(ed_key, content)
    if (len(sig) != 64) or (not o.ed25519_verify(ed_key, content, sig)):
        sys.exit("CertificateVerify signature recheck failed")
    cv = gx.hs(15, gx.u16(0x0807) + gx.u16(len(sig)) + sig)
    s_fin = gx.hs(20, ks.finished(s_hs, prior + sh + ee + cert_msg + cv))
    flight = ee + cert_msg + cv + s_fin
    flight_rec = gx.protect(ks.expand_label(s_hs, b"key", b"", key_len),
                            ks.expand_label(s_hs, b"iv", b"", 12), 0, 22, flight)
    c_fin = gx.hs(20, ks.finished(c_hs, prior + sh + flight))
    c_fin_rec = gx.protect(ks.expand_label(c_hs, b"key", b"", key_len),
                           ks.expand_label(c_hs, b"iv", b"", 12), 0, 22, c_fin)
    master = ks.extract(ks.derive(hs_secret, b"derived", b""), bytes(ks.n))
    c_ap = ks.derive(master, b"c ap traffic", prior + sh + flight)
    s_ap = ks.derive(master, b"s ap traffic", prior + sh + flight)
    sh_rec = gx.u8(22) + gx.u16(0x0303) + gx.u16(len(sh)) + sh
    return [(prefix + "ShRecord", sh_rec, "ServerHello record selecting " + label),
            (prefix + "FlightRecord", flight_rec, "protected server flight: EE, Certificate, "
                                                  "CV, Finished"),
            (prefix + "ClientFinRecord", c_fin_rec, "the client Finished record it must send"),
            (prefix + "CHsTraffic", c_hs, "client_handshake_traffic_secret"),
            (prefix + "SHsTraffic", s_hs, "server_handshake_traffic_secret"),
            (prefix + "CApTraffic", c_ap, "client_application_traffic_secret_0"),
            (prefix + "SApTraffic", s_ap, "server_application_traffic_secret_0")]


def group_traces(o, group, ed_key, cert, x_pub, p384_pub, xm_ek):
    name, oid, priv_size, point_size, alg, ek_size, c_size, suite = GROUPS[group]
    label = {SECP256R1MLKEM768: "SecP256r1MLKEM768",
             SECP384R1MLKEM1024: "SecP384r1MLKEM1024"}[group]
    _, h, key_len = gx.SUITES[suite]
    p = "_ut" + name

    ec_priv = client_ec(priv_size)
    ec_key, ec_point = o.ec_pub(ec_priv, oid, point_size)
    seed = client_seed(group)
    mk, ek = o.mlkem(alg, seed, ek_size)
    c, k = o.encap(mk, ENCAP_M)
    if (len(c) != c_size) or (len(k) != 32) or (o.decap(mk, c) != k):
        sys.exit(alg + " encapsulation recheck failed")
    s_key, s_point = o.ec_pub(server_ec(priv_size), oid, point_size)
    z = o.ecdh(ec_key, o.ec_spki(s_key))
    if ((len(z) != priv_size) or (z != o.ecdh(s_key, o.ec_spki(ec_key))) or
            (o.ec_spki(ec_key)[-point_size:] != ec_point) or
            (o.ec_spki(s_key)[-point_size:] != s_point) or (ec_point == s_point)):
        sys.exit("ECDH recheck failed")
    client_share = ec_point + ek              # ECDHE share, then ek (RFC 10024 4.1)
    server_share = s_point + c                # ECDHE share, then the ciphertext (4.2)
    secret = z + k                            # ECDHE secret, then the ML-KEM secret (4.3)
    if (len(client_share), len(server_share)) != (point_size + ek_size, point_size + c_size):
        sys.exit("share size check failed")

    common = [(p + "EcPriv", ec_priv, label + " client ECDH private key"),
              (p + "Seed", seed, label + " client ML-KEM seed d || z")]

    # ---- Direct: the hybrid's share in ClientHello1 ----
    others = [g for g in (X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024) if g != group]
    ch1 = client_hello([group] + others + [X25519, SECP256R1, SECP384R1],
                       [(group, client_share), (X25519, x_pub), (SECP384R1, p384_pub)])
    sh = server_hello(SERVER_RANDOM, suite, gx.u16(group) + gx.u16(len(server_share)) +
                      server_share)
    direct = [(p + "ClientHello", ch1, "ClientHello1 with the " + label + " share")]
    direct += handshake(o, p, h, key_len, ch1, sh, secret, ed_key, cert, label)

    # ---- HRR: X25519MLKEM768 in ClientHello1, the hybrid in ClientHello2 ----
    listed = [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519, SECP256R1,
              SECP384R1]
    hch1 = client_hello(listed, [(X25519MLKEM768, xm_ek + x_pub), (X25519, x_pub),
                                 (SECP384R1, p384_pub)])
    hrr = server_hello(HRR_RANDOM, suite, gx.u16(group))
    hch2 = client_hello(listed, [(group, client_share)])
    message_hash = gx.u8(254) + gx.u24(h().digest_size) + h(hch1).digest()
    sh2 = server_hello(SERVER_RANDOM, suite, gx.u16(group) + gx.u16(len(server_share)) +
                       server_share)
    retry = [(p + "HrrClientHello", hch1, "ClientHello1 for the HRR handshake"),
             (p + "HrrRecord", gx.u8(22) + gx.u16(0x0303) + gx.u16(len(hrr)) + hrr,
              "HelloRetryRequest record selecting " + label),
             (p + "HrrClientHello2", hch2, "ClientHello2 with the " + label + " share")]
    retry += handshake(o, p + "Hrr", h, key_len, message_hash + hrr + hch2, sh2, secret,
                       ed_key, cert, label)
    return common, direct, retry


def main():
    gx.self_test()
    with tempfile.TemporaryDirectory() as tmp:
        o = OpenSSL(tmp)
        x_pub = o.x25519_pub(CLIENT_X25519)
        _, p384_pub = o.ec_pub(CLIENT_P384, GROUPS[SECP384R1MLKEM1024][1], 97)
        _, xm_ek = o.mlkem("ML-KEM-768", CLIENT_X_SEED, 1184)
        ed_key, cert = o.server_cert()
        # Each part only where the build uses it: the direct trace at option 2, HRR at 1
        opt = {SECP256R1MLKEM768: "SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768",
               SECP384R1MLKEM1024: "SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024"}
        sections = [("(%s != 0u) || \\\n    (%s != 0u)" % (opt[SECP256R1MLKEM768],
                                                    opt[SECP384R1MLKEM1024]),
                     [("_utHyClientX25519", CLIENT_X25519, "client X25519 private key")])]
        for group in (SECP256R1MLKEM768, SECP384R1MLKEM1024):
            common, direct, retry = group_traces(o, group, ed_key, cert, x_pub, p384_pub, xm_ek)
            sections += [(opt[group] + " != 0u", common), (opt[group] + " == 2u", direct),
                         (opt[group] + " == 1u", retry)]

    c = gx.comment
    out = [gx.RULE,
           c("Small System Framework"),
           c(""),
           c("ssftlsc_ut_ecdhemlkem.h"),
           c("TLS 1.3 SecP256r1MLKEM768 and SecP384r1MLKEM1024 (RFC 10024) handshake traces"),
           c("for ssftlsc_ut.c, each with the hybrid share in ClientHello1 and after an HRR."),
           c("Generated by unittest/tools/gen_tlsc_ecdhe_mlkem.py; do not edit. ML-KEM, ECDH"),
           c("and Ed25519 from the openssl CLI, records with pyca/cryptography AES-GCM, all"),
           c("rechecked before writing."),
           gx.RULE,
           "#ifndef SSF_TLSC_UT_ECDHEMLKEM_H_INCLUDE",
           "#define SSF_TLSC_UT_ECDHEMLKEM_H_INCLUDE",
           ""]
    count = 0
    for cond, arrays in sections:
        out += ["#if " + cond, ""]
        for name, data, what in arrays:
            out += gx.c_array(name, data, what) + [""]
            count += 1
        out += ["#endif", ""]
    out.append("#endif /* SSF_TLSC_UT_ECDHEMLKEM_H_INCLUDE */")
    OUT_PATH.write_text("\n".join(out) + "\n")
    print("wrote %s (%d arrays)" % (OUT_PATH.relative_to(UT_DIR), count))


if __name__ == "__main__":
    main()
