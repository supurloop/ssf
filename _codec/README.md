# Codecs

[SSF](../README.md)

Encoding and decoding interfaces.

| Module | Description | Source Files | Documentation |
|--------|-------------|--------------|---------------|
| ssfasn1 | ASN.1 DER encoder/decoder (zero-copy decode + measure-then-write encode; X.509 / PKCS#1 / SEC 1) | ssfasn1.c, ssfasn1.h | [ssfasn1.md](../docs/_codec/ssfasn1.md) |
| ssfbase64 | Base64 encoder/decoder | ssfbase64.c, ssfbase64.h | [ssfbase64.md](../docs/_codec/ssfbase64.md) |
| ssfbase64url | Base64URL (RFC 4648 §5) encoder/decoder, unpadded output, strict decode | ssfbase64url.c, ssfbase64url.h | [ssfbase64url.md](../docs/_codec/ssfbase64url.md) |
| ssfdec | Integer to decimal string | ssfdec.c, ssfdec.h | [ssfdec.md](../docs/_codec/ssfdec.md) |
| ssfgobj | Generic object parser/generator (BETA) | ssfgobj.c, ssfgobj.h | [ssfgobj.md](../docs/_codec/ssfgobj.md) |
| ssfgpath | Typed lookup path shared by ssfjson, ssfubjson and ssfgobj | ssfgpath.h | [ssfgpath.md](../docs/_codec/ssfgpath.md) |
| ssfhex | Binary to hex ASCII encoder/decoder | ssfhex.c, ssfhex.h | [ssfhex.md](../docs/_codec/ssfhex.md) |
| ssfini | INI file parser/generator | ssfini.c, ssfini.h | [ssfini.md](../docs/_codec/ssfini.md) |
| ssfjson | JSON parser/generator | ssfjson.c, ssfjson.h | [ssfjson.md](../docs/_codec/ssfjson.md) |
| ssfmatch | Pattern matching: case-insensitive compare, glob, URI path templates | ssfmatch.c, ssfmatch.h | [ssfmatch.md](../docs/_codec/ssfmatch.md) |
| ssfpem | PEM (RFC 7468) block encoder and decoder | ssfpem.c, ssfpem.h | [ssfpem.md](../docs/_codec/ssfpem.md) |
| ssfpkey | Private key codec: PKCS#8, SEC 1, PKCS#1 in PEM or DER, decode and encode; P-256 / P-384 key from a raw scalar; ML-DSA keys (decode only) | ssfpkey.c, ssfpkey.h | [ssfpkey.md](../docs/_codec/ssfpkey.md) |
| ssfstr | Safe C string interface | ssfstr.c, ssfstr.h | [ssfstr.md](../docs/_codec/ssfstr.md) |
| ssftlv | TLV encoder/decoder | ssftlv.c, ssftlv.h | [ssftlv.md](../docs/_codec/ssftlv.md) |
| ssfubjson | UBJSON (Universal Binary JSON) parser/generator | ssfubjson.c, ssfubjson.h | [ssfubjson.md](../docs/_codec/ssfubjson.md) |
| ssfutf8 | Strict UTF-8 (RFC 3629) validator, decoder and encoder | ssfutf8.c, ssfutf8.h | [ssfutf8.md](../docs/_codec/ssfutf8.md) |
| ssfuri | Strict RFC 3986 URI parser, http(s) splitter, reference resolver and percent codec | ssfuri.c, ssfuri.h | [ssfuri.md](../docs/_codec/ssfuri.md) |
| ssfx509 | X.509 v3 certificate parser (zero-copy), generator, PKCS#10 CSR generator, and RFC 5280 chain verifier | ssfx509.c, ssfx509sig.c, ssfx509path.c, ssfx509enc.c, ssfx509.h, ssfx509_int.h | [ssfx509.md](../docs/_codec/ssfx509.md) |

## See Also

- [Data Structures](../_struct/README.md) — Efficient data structure primitives
- [Cryptography](../_crypto/README.md) — Cryptographic primitives useful with encoded data
