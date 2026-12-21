# Cryptography

[SSF](../README.md)

Cryptographic interfaces.

| Module | Description | Source Files | Documentation |
|--------|-------------|--------------|---------------|
| ssfsha1 | SHA-1 hash (RFC 3174; legacy protocol use only) | ssfsha1.c, ssfsha1.h | [ssfsha1.md](../docs/_crypto/ssfsha1.md) |
| ssfsha2 | SHA-2 hash (SHA-224/256/384/512 family) | ssfsha2.c, ssfsha2.h | [ssfsha2.md](../docs/_crypto/ssfsha2.md) |
| ssfsha3 | SHA-3 / SHAKE (FIPS 202): SHA3-224/256/384/512, SHAKE128/256, sponge, Keccak-f[1600] | ssfsha3.c, ssfsha3.h | [ssfsha3.md](../docs/_crypto/ssfsha3.md) |
| ssfmlkem | ML-KEM (FIPS 203) post-quantum key encapsulation, ML-KEM-512/768/1024, with the FIPS 203 input checks; keys as a 64-byte seed or expanded | ssfmlkem.c, ssfmlkem.h | [ssfmlkem.md](../docs/_crypto/ssfmlkem.md) |
| ssfmldsa | ML-DSA (FIPS 204) post-quantum digital signatures, ML-DSA-44/65/87: key generation, hedged and deterministic signing, verification; one-shot, streaming and external mu; keys as a 32-byte seed or expanded; verify-only build option | ssfmldsa.c, ssfmldsa.h | [ssfmldsa.md](../docs/_crypto/ssfmldsa.md) |
| ssflms | LMS / HSS hash-based signature verification (RFC 8554, RFC 9858, NIST SP 800-208), SHA-256 and SHAKE256 families, one-shot and streaming | ssflms.c, ssflms.h | [ssflms.md](../docs/_crypto/ssflms.md) |
| ssfslhdsa | SLH-DSA (FIPS 205) post-quantum hash-based signature verification, the twelve SHA2 and SHAKE parameter sets, one-shot and streaming; verification only | ssfslhdsa.c, ssfslhdsa.h | [ssfslhdsa.md](../docs/_crypto/ssfslhdsa.md) |
| ssfhmac | HMAC (RFC 2104) over SHA-1 / SHA-256 / SHA-384 / SHA-512, optionally SHA3-224..512 | ssfhmac.c, ssfhmac.h | [ssfhmac.md](../docs/_crypto/ssfhmac.md) |
| ssfhkdf | HKDF (RFC 5869) HMAC-based extract-and-expand key derivation | ssfhkdf.c, ssfhkdf.h | [ssfhkdf.md](../docs/_crypto/ssfhkdf.md) |
| ssfpoly1305 | Poly1305 one-time MAC (RFC 7539/8439) | ssfpoly1305.c, ssfpoly1305.h | [ssfpoly1305.md](../docs/_crypto/ssfpoly1305.md) |
| ssfchacha20 | ChaCha20 stream cipher (RFC 7539/8439) | ssfchacha20.c, ssfchacha20.h | [ssfchacha20.md](../docs/_crypto/ssfchacha20.md) |
| ssfchacha20poly1305 | ChaCha20-Poly1305 AEAD (RFC 7539/8439) | ssfchacha20poly1305.c, ssfchacha20poly1305.h | [ssfchacha20poly1305.md](../docs/_crypto/ssfchacha20poly1305.md) |
| ssfaes | AES block cipher (128/192/256-bit) | ssfaes.c, ssfaes.h | [ssfaes.md](../docs/_crypto/ssfaes.md) |
| ssfaesgcm | AES-GCM authenticated encryption | ssfaesgcm.c, ssfaesgcm.h | [ssfaesgcm.md](../docs/_crypto/ssfaesgcm.md) |
| ssfaesccm | AES-CCM AEAD (RFC 3610, NIST SP 800-38C) | ssfaesccm.c, ssfaesccm.h | [ssfaesccm.md](../docs/_crypto/ssfaesccm.md) |
| ssfaesctr | AES-CTR confidentiality-only stream cipher (NIST SP 800-38A §6.5) | ssfaesctr.c, ssfaesctr.h | [ssfaesctr.md](../docs/_crypto/ssfaesctr.md) |
| ssfaescmac | AES-CMAC message authentication (RFC 4493, NIST SP 800-38B) | ssfaescmac.c, ssfaescmac.h | [ssfaescmac.md](../docs/_crypto/ssfaescmac.md) |
| ssfaessiv | AES-SIV deterministic, nonce-misuse-resistant AEAD (RFC 5297) | ssfaessiv.c, ssfaessiv.h | [ssfaessiv.md](../docs/_crypto/ssfaessiv.md) |
| ssfcrypt | High-level cryptographic helpers (constant-time compare, secure zeroize) | ssfcrypt.c, ssfcrypt.h | [ssfcrypt.md](../docs/_crypto/ssfcrypt.md) |
| ssfprng | Cryptographically secure capable PRNG | ssfprng.c, ssfprng.h | [ssfprng.md](../docs/_crypto/ssfprng.md) |
| ssfbn | Multi-precision big-number arithmetic (foundation for RSA, ECC, DH) | ssfbn.c, ssfbn.h | [ssfbn.md](../docs/_crypto/ssfbn.md) |
| ssfec | Elliptic curve point arithmetic (NIST P-256 / P-384) | ssfec.c, ssfec.h | [ssfec.md](../docs/_crypto/ssfec.md) |
| ssfecdsa | ECDSA signatures (RFC 6979 deterministic) + ECDH key agreement over NIST P-256 / P-384 | ssfecdsa.c, ssfecdsa.h | [ssfecdsa.md](../docs/_crypto/ssfecdsa.md) |
| ssfx25519 | X25519 key agreement (RFC 7748) — constant-time, no ssfbn dependency | ssfx25519.c, ssfx25519.h | [ssfx25519.md](../docs/_crypto/ssfx25519.md) |
| ssfed25519 | Ed25519 signatures (RFC 8032 pure mode) — deterministic, no ssfbn dependency | ssfed25519.c, ssfed25519.h | [ssfed25519.md](../docs/_crypto/ssfed25519.md) |
| ssffe25519 | GF(2²⁵⁵ − 19) field arithmetic shared by ssfx25519 and ssfed25519 (internal) | ssffe25519.c, ssffe25519.h | [ssffe25519.md](../docs/_crypto/ssffe25519.md) |
| ssfrsa | RSA signatures (PKCS#1 v1.5 and PSS) + key generation over 2048/3072/4096-bit keys | ssfrsa.c, ssfrsa.h | [ssfrsa.md](../docs/_crypto/ssfrsa.md) |
| ssftls | TLS 1.3 core building blocks: key schedule, transcript hash, record layer (no handshake state machine) | ssftls.c, ssftls.h | [ssftls.md](../docs/_crypto/ssftls.md) |
| ssfcms | RFC 5652 CMS SignedData verifier (zero-copy parse, detached file signatures by digest or streamed, ECDSA / RSA / Ed25519 / HSS-LMS (RFC 9708) / ML-DSA (RFC 9882), SHAKE256 digests, RFC 6211 algorithm protection) | ssfcms.c, ssfcms.h | [ssfcms.md](../docs/_crypto/ssfcms.md) |

<a id="constant-time"></a>

## Constant time

Code that handles secrets (private keys, nonces, scalars, MAC keys, shared secrets) runs the
same instruction sequence whatever the secret is: no branch and no memory index depends on
it. Masked selects build their masks through [`SSF_CT_VALUE_BARRIER`](../docs/ssfport.md#notes)
and the [`SSFCryptCT*`](../docs/_crypto/ssfcrypt.md#notes) predicates. Without them, GCC and clang turn masks
into branches on cores with no conditional move.

This is checked as compiled, not just as written. Each constant-time function runs under
qemu with different secrets and must give an identical instruction trace. That covers ssfbn
(conditional copy, swap and compare, modular and Montgomery arithmetic, ModExp, the safegcd
inverse), ssffe25519, Poly1305, AES-GCM, `SSFCryptCTMemEq`, X25519, Ed25519, P-256 ECDH /
ECDSA and RSA key generation's 65537^-1 mod lambda. It was run with GCC 15.2 and clang 23 at
`-Os` and `-O2`, for Cortex-M0+, M23, M3, M4 and M33 (2026-11). Results:

- **Cortex-M3 / M4 / M33:** every case passes.
- **Cortex-M0 / M0+ / M23 (ARMv6-M, ARMv8-M Baseline):** every case passes except RSA key
  generation's trial division (below). These cores have no 32 x 32 -> 64 multiply, and
  libgcc's `__aeabi_lmul` / `__muldi3`, which a 64-bit product would otherwise call, branches
  on its operands. So every product in the constant-time code goes through
  [`SSF_CT_MUL32` / `SSF_CT_SMUL32`](../docs/_crypto/ssfcrypt.md#notes), which use a branch-free multiply
  there. It is also faster than the libgcc call: RSA-2048 sign 19-27% fewer instructions on
  Cortex-M0+.
- **Open, every core:** RSA key generation's trial division of the secret prime candidates
  by small primes uses a divide whose time depends on the operands (libgcc on M0 / M0+;
  the `UDIV` instruction's early termination on M3 / M4 / M23 / M33). Fix planned.

[`tools/ctcheck/ctcheck.py`](../tools/ctcheck/ctcheck.py) reruns the check on the public
functions: P-256 and P-384 ECDH, key derivation and ECDSA signing, X25519, Ed25519 key
derivation and signing, Poly1305, AES-GCM and `SSFCryptCTMemEq`, and on the encrypted ssffs and
ssffsr calls (Mount, WriteFile, ReadFile, Append, ReadRecord, and the compares of forged
stored data). Its default is GCC `-Os` on
Cortex-M4 and M0+; `--cc`, `--cpu` and `--opt` widen it. Every case passed with GCC and clang,
`-Os` and `-O2`, on M0+, M3, M4 and M33 (2026-12).

What the check does not cover: memory access patterns as seen by a cache (table lookups
indexed by secrets, such as the AES S-box); operand-dependent instruction timing (for
example the Cortex-M3's early-terminating `UMULL`); compilers and options not listed; and
inputs it did not try.

## See Also

- [Codecs](../_codec/README.md) — Encoding interfaces used alongside cryptographic primitives
- [Error Detection Codes](../_edc/README.md) — Integrity verification after decryption
- [Error Correction Codes](../_ecc/README.md) — Forward error correction
