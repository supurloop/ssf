# ssfx509 — X.509 Certificate Parser, Generator, and Chain Verifier

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

X.509 v3 certificates (RFC 5280) on [`ssfasn1`](ssfasn1.md): a zero-copy DER parser, a certificate
and PKCS#10 CSR (RFC 2986) generator, a chain verifier with hostname matching, and a public key
file decoder. Signatures: ECDSA P-256 / P-384, RSA PKCS#1 v1.5 and RSA-PSS, Ed25519, HSS / LMS
(RFC 9802), ML-DSA (RFC 9881) and SLH-DSA (RFC 9909).

Sources: `ssfx509.c` (parsing), `ssfx509sig.c` (signature verification and public key files),
`ssfx509path.c` (chain verification and hostname matching) and `ssfx509enc.c` (generation). Link
each file whose functions are called, with the files those functions need: signature
verification needs `ssfx509.c`, chain verification needs `ssfx509.c` and `ssfx509sig.c`, and
generation needs `ssfx509.c`. `ssfx509_int.h` is private to them.

[Dependencies](#dependencies) | [Limitations](#limitations) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfasn1`](ssfasn1.md) — DER decoding and encoding
- [`ssfstr`](ssfstr.md) — bounded string lengths
- [`ssfutf8`](ssfutf8.md) — UTF-8 check of generated Name values
- [`ssfsha2`](../_crypto/ssfsha2.md) — TBS digests
- [`ssfecdsa`](../_crypto/ssfecdsa.md), [`ssfrsa`](../_crypto/ssfrsa.md),
  [`ssfed25519`](../_crypto/ssfed25519.md) — signature verification; an ECC-only build may disable
  every RSA key size
- [`ssflms`](../_crypto/ssflms.md), [`ssfmldsa`](../_crypto/ssfmldsa.md),
  [`ssfslhdsa`](../_crypto/ssfslhdsa.md) — HSS / LMS, ML-DSA and SLH-DSA verification, each linked
  only when one of its sets is enabled; `ssfx509.h` includes `ssfslhdsa.h` for
  `SSFSLHDSAParam_t`
- [`ssfpem`](ssfpem.md) — PEM for [public key files](#ssfx509decodepubkeypem)
- [`ssftls`](../_crypto/ssftls.md) — trace callback type and `SSF_TLS_TRACE_CERT_*` macros

<a id="limitations"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Limitations

- **Generation is bounded.** The encoders return `false` from both passes for output over
  [`SSF_X509_CONFIG_MAX_CERT_SIZE`](#cfg-max-cert-size); a Name attribute over its RFC 5280
  Appendix A bound, counted in bytes (CN, O, OU 64; ST, L 128; C exactly 2); a `dNSName` over 253
  octets or with a character that is not printable ASCII, a space included; a key identifier over
  64 octets; a serial number over 20 octets, counting the zero octet DER adds when the top bit is
  set (clear that bit in a random 20-byte serial); a time after 2199, but
  `SSF_ASN1_TIME_FAR_FUTURE`, which is written as `99991231235959Z` (no expiration); an
  `issuerRaw` that is not exactly one `SEQUENCE`; or a Name value that is not well-formed UTF-8
  ([`SSFUTF8IsValid()`](ssfutf8.md#ssfutf8isvalid)). Device data such as a serial number is
  therefore a data error to report, not a value to pass through. Values are `UTF8String`, except
  `countryName` (`PrintableString`). The parser has no size limit.
- **Distinguished Names.** Every attribute value must be a `UTF8String` (well-formed UTF-8),
  `PrintableString` or `IA5String` (within its X.680 §41.4 repertoire), `BMPString` (even
  length), `UniversalString` (length a multiple of 4) or `T61String` (contents not checked); the
  8-bit types may not hold a NUL. Anything else fails the parse, including the `*` or `&` some
  old CAs put in a `PrintableString`. Only CN, O, OU, C, ST and L are extracted; a repeated
  attribute keeps the last. The string type is not kept: a
  `BMPString` (UTF-16) or `UniversalString` (UTF-32) value comes back as its raw bytes, which a
  caller cannot tell from UTF-8. `raw` / `rawLen` keep the whole Name, and the verifier compares
  names byte for byte on it, not by RFC 5280 §7.1's rules (case, spaces and string type
  ignored): a CA must repeat its subject exactly as the issuer, as §4.1.2.4 already asks.
- **Subject Alternative Names.** Their number is not limited. They are read from the DER with
  [`SSFX509SANNext()`](#ssfx509sannext), which returns any type with its tag in `type`. Only
  `dNSName` and IPv4 `iPAddress` are used for hostname matching and Name Constraints.
- **Extensions.** Up to [`SSF_X509_CONFIG_MAX_EXTENSIONS`](#cfg-max-extensions) raw extensions
  are kept; more fails the parse. AKID is read only in its `keyIdentifier [0]` form. Extended Key
  Usage is reduced to `serverAuth`, `clientAuth`, `codeSigning`, `emailProtection` and
  `anyExtendedKeyUsage` (which satisfies any purpose, RFC 5280 §4.2.1.12).
- **The extension limit suits device PKI.** Certificates for large public sites can carry up to
  20 extensions, and one above the limit fails to parse. Raise it for such servers: each extension
  costs 32 bytes of every parsed certificate (64-bit host; 20 on 32-bit), and chain verification
  holds two certificates on the stack at once.
- **Name Constraints** are enforced only from intermediates and the trust anchor, only for
  `dNSName` and IPv4 `iPAddress` (8-byte address and mask), up to
  [`SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS`](#cfg-max-name-constraints) permitted and as many
  excluded. A constraint on any other form is recorded, and a subordinate carrying that form
  is rejected (RFC 5280 §4.2.1.10): a non-empty subject DN is a `directoryName`, so a CA with a
  `directoryName` constraint cannot issue certificates that have a subject; an `rfc822Name` SAN
  or `emailAddress` attribute is an `rfc822Name`. A leading-dot `dNSName` (`.example.com`)
  matches proper subdomains only. A SAN's one trailing dot is ignored here. An excluded subtree
  also rejects a wildcard SAN any of whose one-label expansions it covers (excluded
  `internal.example.com` rejects `*.example.com`). A 16-byte (IPv6) permitted subtree never
  matches an IPv4 SAN; an excluded `iPAddress` subtree that cannot be evaluated rejects every
  `iPAddress` SAN it could cover.
- **A `dNSName` constraint is not checked for being a DNS name.** One that is not, such as
  `example.com.`, `*.example.com` or `http://example.com`, matches no SAN: as an excluded subtree
  it excludes nothing, and as a permitted one it rejects every `dNSName` SAN. OpenSSL does the
  same. Issue CAs with the plain form, `example.com`.
- **Not implemented:** revocation (CRL / OCSP), certificate policies and policy mappings,
  inhibit-anyPolicy, `noRevAvail` (RFC 9608; kept as an unknown extension, its place in a
  certificate not checked), unique IDs (skipped), `otherName` / `rfc822Name` / URI and IPv6
  SANs, IPv6 Name Constraints, and Public Suffix List checks on wildcards.
- **Server authentication by default.** [`SSFX509VerifyChain()`](#ssfx509verifychain) needs a
  hostname and, if the leaf has EKU, `serverAuth`; use
  [`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose) for other purposes,
  including client certificates (`SSF_X509_PURPOSE_CLIENT_AUTH`).
- **Time.** `UTCTime` and `GeneralizedTime` decode to Unix seconds. A time before 1970 becomes
  `0`. Any time after 2199, including `99991231235959Z`, is `SSF_ASN1_TIME_FAR_FUTURE`
  ([`ssfasn1`](ssfasn1.md#ssfasn1decgettime)), stored as `2200-01-01`: in practice such a
  `notAfter` never expires and such a `notBefore` is never valid.

<a id="notes"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Notes

- **Zero-copy parse:** the DER buffer must outlive the [`SSFX509Cert_t`](#type-cert) and stay
  unmodified. The struct is several hundred bytes, growing with the extension and Name
  Constraints limits; place it statically or on a stack sized for it.
- **The parser is strict about DER.** Any structural error fails, including: a version above v3,
  extensions in v1 / v2, an explicit v1 version, trailing data anywhere (after the certificate,
  so `derLen` must be exact, and inside every closed structure), a serial number not 1–20
  non-negative bytes (zero is allowed), a nonzero unused-bit count in a key or signature, a
  malformed `critical`, `cA`, `pathLenConstraint`, AKID `keyIdentifier` or curve OID, a SAN that
  is not a GeneralName `[0]`..`[8]`, an empty issuer, a CA with an empty subject, and Name
  Constraints that are not well-formed (no fail-closed default exists for them).
- **It is lenient about content.** Unknown extensions and SAN types are kept uninterpreted and
  left to the verifier. A recognized extension (Basic Constraints, Key Usage, Extended Key Usage,
  SAN, SKID, AKID) whose body has the wrong structure fails the parse if it is critical, since
  RFC 5280 §4.2 requires a critical extension to be processed. A non-critical one only sets its
  `has*` flag and keeps fail-closed defaults: not a CA, no key usage or key purposes, no SANs, no
  key identifier. A non-critical Key Usage with padding bits set carries no bits. An empty or
  NUL-containing `dNSName` is skipped, and `pathLenConstraint` above 127 is clamped to 127.
- **Also accepted, though not DER or RFC 5280:** unique identifiers in a v1 certificate, repeated
  or in either order; an explicit `BOOLEAN FALSE` for `critical` or `cA`; an empty Extensions,
  SAN or RDN `SET`; an RDN `SET` out of DER order; an empty Name value; an empty subject without a
  critical SAN; a Key Usage with no bits or with trailing zero bits;
  `pathLenConstraint` without `cA`; `UTCTime` or `GeneralizedTime` for any year;
  `notBefore` after `notAfter` (no time is then valid, so verification fails). All of it is inside
  the signed TBS, so only the issuer can produce it.
- **Signature algorithms must agree.** The verifier rejects a certificate whose TBS and outer
  AlgorithmIdentifiers (OID or parameters) differ, and a signature whose algorithm does not fit
  the key: ECDSA needs `id-ecPublicKey`, RSA PKCS#1 v1.5 `rsaEncryption`, RSA-PSS `rsaEncryption`
  or `id-RSASSA-PSS`, Ed25519 `id-Ed25519`, and HSS / ML-DSA / SLH-DSA the same OID as the
  signature. ECDSA, Ed25519, HSS, ML-DSA and SLH-DSA parameters must be absent (NULL fails); RSA
  PKCS#1 v1.5 parameters must be NULL or absent.
- **Algorithm parameters are strict DER.** The parser refuses signature or key
  AlgorithmIdentifier parameters that are not exactly one well-formed element: every constructed
  element is a `SEQUENCE`, a `SET` or of a non-universal class, holds whole elements and nests at
  most 8 deep; every `BOOLEAN`, `INTEGER`, `BIT STRING`, `NULL` and `OBJECT IDENTIFIER` in them
  is valid DER. Whether they fit the algorithm is checked later, as above.
- **Supported signatures.** The hash comes from the signature OID and the key type and curve
  from the issuer's key:
  - `ecdsa-with-SHA256` / `-SHA384` with P-256 or P-384 keys, in any pairing (a longer hash is
    truncated, RFC 5758 §3.2); a curve disabled in `ssfec` is unsupported.
  - `sha256` / `sha384` / `sha512WithRSAEncryption`; `rsaEncryption` with a separate digest
    algorithm (CMS, RFC 3370); `id-RSASSA-PSS` with SHA-256, SHA-384 or SHA-512. Only with the
    key size and scheme enabled in [`ssfrsa`](../_crypto/ssfrsa.md).
  - `id-Ed25519`; a digest algorithm given with it must be SHA-512 (RFC 8419).
  - `id-alg-hss-lms-hashsig` (RFC 9802): raw HSS key and signature over the whole TBS (no
    pre-hash). A digest algorithm must be the tree's hash (`id-sha256` or `id-shake256`). Families
    and levels follow [`ssflms`](../_crypto/ssflms.md#configuration). XMSS is not supported.
  - `id-ml-dsa-44` / `-65` / `-87` (RFC 9881): pure ML-DSA, empty context, over the whole TBS;
    the key's OID must be the same set. A digest algorithm must be at least as strong
    (`id-sha512` or `id-shake256` for any set, `id-sha384` for 44 and 65, `id-sha256` for 44;
    RFC 9882). Sets follow [`ssfmldsa`](../_crypto/ssfmldsa.md#configuration). Certificates are
    4 to 7.5 KB; size buffers for them.
  - `id-slh-dsa-sha2-128s` .. `id-slh-dsa-shake-256f` (RFC 9909, the twelve pure sets): pure
    SLH-DSA, empty context, over the whole TBS; the key's OID must be the same set. A digest
    algorithm must give at least 2n bytes, twice the set's hash (RFC 9814): `id-sha512` or
    `id-shake256` for any set, `id-sha384` for the 128 and 192 sets, `id-sha256` and
    `id-shake128` for the 128 sets. Families follow
    [`ssfslhdsa`](../_crypto/ssfslhdsa.md#configuration). HashSLH-DSA (`id-hash-slh-dsa-*`) is
    not supported. Certificates are 8 to 50 KB; size buffers for them.

  Any other algorithm fails. A digest algorithm given with an algorithm that implies its hash
  must agree with it. Not checked, as they bind the CA: the key usage bits
  RFC 9802 / 9881 / 9909 allow for HSS, ML-DSA and SLH-DSA keys, and RFC 9295 / 8813 for Ed25519
  and EC keys (no `keyEncipherment`).
- **Key parameters.** A SubjectPublicKeyInfo is refused when its AlgorithmIdentifier parameters
  do not fit the algorithm: `rsaEncryption` takes `NULL` or none (RFC 3279 2.3.1); Ed25519, HSS,
  ML-DSA and SLH-DSA take none, not even `NULL`. An `id-RSASSA-PSS` key may carry
  parameters, which limit every signature made with it, in chains and CMS too (RFC 4055 3.3): the
  hash and MGF must be the same and the salt at least as long. Parameters that SSF does not
  support, or that are malformed, refuse every signature; a key without any has no limits.
- **TLS chains.** [`ssftlsc`](../../_net/ssftlsc.h) verifies a server chain through this module,
  so a certificate in it signed with HSS or SLH-DSA verifies though the client does not offer
  those schemes in `signature_algorithms_cert` (RFC 9846 4.5.1.2 allows this), if the chain
  fits the client's handshake buffer.
- **RSA-PSS parameters** must be one SEQUENCE: `hashAlgorithm` SHA-256/384/512 (NULL or absent
  parameters), MGF1 over the same hash, optional `saltLength` (default 20; at most the hash
  length), optional `trailerField` 1, nothing else. Absent parameters, or a missing hash or
  MGF field (which default to SHA-1), fail.
- **RSA keys** must have a modulus of at least [`SSF_X509_CONFIG_RSA_MIN_BITS`](#cfg-rsa-min-bits)
  and an odd exponent of at least 3 and at most
  [`SSF_X509_CONFIG_RSA_MAX_EXP_BITS`](#cfg-rsa-max-exp-bits) bits, for every certificate, chain
  and CMS verification, the chain's leaf key included (`ERR_LEAF_KEY`).
- **Trust anchors.** A v3 anchor that issues another certificate must have Basic Constraints
  `cA = TRUE` (absent counts as not a CA) and, if Key Usage is present, `keyCertSign`
  (`ERR_NOT_CA` / `ERR_CA_KEY_USAGE` with `certIdx` = `chainLen` when no other issuer is found).
  v1 and v2 anchors cannot state either and are taken as CAs. A copy of an anchor sent in the
  chain is never on the path.
- **Path building.** `chainDer[0]` is the leaf; the rest are candidate issuers in any order, and
  extras are allowed (RFC 8446 §4.4.2). From the leaf, each step ends at a trust anchor that
  issued the current certificate, or else takes the first unused certificate whose subject is
  the issuer name, whose SKID agrees with the AKID, that passes its own checks, and whose key
  verifies the signature. Each certificate is used once. There is no backtracking: a chain that
  only another choice could complete fails. The search also ends at the eighth failed
  signature check in a chain, against a candidate or a trust anchor whose key does not verify,
  which bounds the time a peer can cost (`SSF_X509_VERIFY_ERR_SIGNATURE`).
  Certificates off the path are not checked. A self-signed leaf goes in as a one-element chain
  **and** as a trust anchor (pinning): an anchor with the same bytes as the certificate it
  anchors needs no CA fields.
- **Verification order** (stops at the first failure):
  1. The leaf parses, is v3, its signature AlgorithmIdentifiers agree, and it is valid at
     `nowUnixSec`.
  2. The path is built as above; each issuer passes the same checks. An anchor completes it when
     its subject matches, it is valid, its SKID agrees, its key verifies the signature, and it
     is pinned, v1/v2, or a CA allowed to sign certificates.
  3. Every intermediate has `cA = TRUE`, `keyCertSign` if Key Usage is present, and its path
     length; the path is within the anchor's path length. A self-issued CA (issuer equal to
     subject, as in a key rollover) is not counted (RFC 5280 §4.2.1.9).
  4. The anchor's Name Constraints hold for every path certificate but a self-issued CA
     (RFC 5280 §4.2.1.10).
  5. The leaf's EKU, if present, includes the purpose or `anyExtendedKeyUsage`; a leaf Key Usage,
     if present, includes `digitalSignature` (server and client authentication) or
     `digitalSignature` or `nonRepudiation` (code signing and e-mail); the leaf's RSA key meets
     the key policy.
  6. Each intermediate's Name Constraints hold for its subordinates, with the same exception.
  7. No path certificate has an unrecognized critical extension (recognized: Basic Constraints,
     Key Usage, SAN, SKID, AKID, EKU, Name Constraints).
  8. For server authentication, the hostname matches a leaf SAN.
- **Hostname matching** (RFC 9525 §6.3) is case-insensitive and exact against each `dNSName`.
  A leading `*.` wildcard matches one non-empty label, and only when the rest has an interior dot
  (`*.example.com` matches `www.example.com`; `*.com` matches nothing). A hostname with a `*` or a
  byte of 0x80 or more matches nothing: give an internationalized name as A-labels
  (`xn--...`, RFC 9525 §6.3). A dotted-decimal IPv4
  hostname matches only 4-byte `iPAddress` SANs (RFC 9525 §6.3). A leading-zero octet, any other
  all-digits-and-dots string, a `:`, or a trailing dot matches nothing; nor does a `dNSName`
  with a trailing dot, nor a hostname with one (write it without). A hostname over 253
  characters never matches. The Common Name is never used.
- **Public key files.** [`SSFX509DecodePubKeyDER()`](#ssfx509decodepubkeyder) /
  [`PEM()`](#ssfx509decodepubkeypem) read a SubjectPublicKeyInfo (`openssl pkey -pubout`) for
  [`SSFX509VerifySignatureKey()`](#ssfx509verifysignaturekey); any supported key type works.
  Private keys are [`ssfpkey`](ssfpkey.md)'s.
- **Generation is measure-then-write.** Call an encoder with `derOutOpt == NULL` for the size, then
  with a buffer. Encode the TBS (or CSRInfo), sign exactly those bytes, then encode the
  Certificate (or CSR) with the same `params` and the signature. A `true` return is always the
  complete encoding of `*derLenOut` bytes.
- **Generation parameters.** `NULL` name fields are omitted. `sanDNSNames`, `sanIPAddrs` and the
  `nc*` arrays are `NULL`-terminated and may be `NULL`; `sanIPAddrs` entries are 4 bytes,
  `ncPermittedIPs` / `ncExcludedIPs` 8 (address, mask). Name Constraints are always critical;
  SAN is critical when the subject is empty (RFC 5280 4.2.1.6). `pathLenConstraint = -1` omits
  it. Every Key Usage bit, `decipherOnly` included, round-trips. An `rsaEncryption` key gets the
  `NULL` parameter (RFC 3279 2.3.1). Validity is `UTCTime` through 2049 and `GeneralizedTime`
  from 2050 (RFC 5280 4.1.2.5).
- **Issuer name.** The verifier compares names byte for byte, so a certificate issued under an
  existing CA should set `issuerRaw` / `issuerRawLen` to the CA certificate's parsed
  `subject.raw` / `subject.rawLen`; those bytes are copied verbatim and `issuer` is ignored.
  The string form `issuer` re-encodes as `UTF8String` (`countryName` `PrintableString`) in fixed
  order, which matches only a CA whose name was made the same way.
- **CSRs** match `openssl req -new` layout (subject in C, ST, L, O, OU, CN order, empty
  attributes); with RFC 6979 signing a CSR is byte-identical to
  `openssl req -new -sigopt nonce-type:1`. EC keys only. An empty subject is allowed. A Common
  Name is at most 64 characters, so a 128-byte AWS IoT thing name must not go in `cn`. A failed
  buffer is not zeroed.
- **Tracing.** Failures and signature decisions go to a module-wide callback set with
  [`SSFX509SetTraceCtx()`](#ssfx509settracectx), compiled in only when
  [`SSF_TLS_CONFIG_ENABLE_TRACE`](../_crypto/ssftls.md#configuration) is `1`. It is the module's
  only static state: set it before concurrent use.
- **Stack:** [`SSFX509VerifyChain()`](#ssfx509verifychain) holds two parsed certificates at any
  depth. To fit smaller stacks, lower the extension and Name Constraints limits in
  [`ssfx509_opt.h`](../../_opt/ssfx509_opt.h).

<a id="configuration"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Configuration

Options are in [`ssfx509_opt.h`](../../_opt/ssfx509_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="cfg-max-cert-size"></a>`SSF_X509_CONFIG_MAX_CERT_SIZE` | `4096` | Largest TBS, certificate, CSRInfo or CSR the encoders produce; no buffer is sized from it |
| <a id="cfg-max-chain-depth"></a>`SSF_X509_CONFIG_MAX_CHAIN_DEPTH` | `6` | Largest `chainLen`, `1`–`255` (default: leaf, two intermediates, a cross-signed root, the root). Also the [`ssftlsc`](../../_net/ssftlsc.h) limit: extra server certificates are dropped and a resulting failure is traced as a truncation. With [`ssfcms`](../_crypto/ssfcms.md), at least `SSF_CMS_CONFIG_MAX_CERTS + 1`. May be set with `-D`; every file must see the same value. 2 B of stack per certificate. |
| <a id="cfg-max-extensions"></a>`SSF_X509_CONFIG_MAX_EXTENSIONS` | `16` | Extensions kept per certificate; more fails the parse |
| <a id="cfg-max-name-constraints"></a>`SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS` | `8` | Permitted, and separately excluded, `dNSName` / `iPAddress` subtrees kept per CA; more fails the parse |
| <a id="cfg-rsa-min-bits"></a>`SSF_X509_CONFIG_RSA_MIN_BITS` | `2048` | Smallest RSA modulus accepted for verification, `≥ 1024` and `≥ SSF_RSA_CONFIG_VERIFY_MIN_BITS`; lower to `1024` (both) only for trusted legacy certificates |
| <a id="cfg-rsa-max-exp-bits"></a>`SSF_X509_CONFIG_RSA_MAX_EXP_BITS` | `32` | Widest RSA public exponent accepted for verification, `17`–`256`. Verify time grows with it and the peer chooses it; raise only for a PKI with wider exponents than 65537 |

<a id="resources"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 18.1–19.1 KB | — | 5.8–10.0 KB | — |

- **Peak Stack:** two parsed certificates (sized by the extension and Name Constraints
  limits) plus the signature check, which follows the largest RSA size and P-384. Min: P-256,
  RSA-2048, ML-DSA-44, 8 extensions, 1 name constraint (3.7 KB with ML-DSA off). Max:
  every RSA size, P-384, default limits.
- **Flash:** RSA-3072/4096, P-384, every ML-DSA set and larger limits give the maximum. ML-DSA
  support is 0.5 KB of it, plus [`ssfmldsa`](../_crypto/ssfmldsa.md#resources). HSS / LMS and the
  public key file decoder add about 0.7 KB, plus [`ssflms`](../_crypto/ssflms.md#resources); the
  HSS check does not raise the peak stack. SLH-DSA support is 0.3 KB, plus
  [`ssfslhdsa`](../_crypto/ssfslhdsa.md#resources); its check does not raise the peak stack
  either.
- **Debug:** `SSF_TLS_CONFIG_ENABLE_TRACE` `1` adds three pointers of static RAM; it is off in every measured configuration.

<a id="api-summary"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) API Summary

<!-- doccheck: include ssfx509.h ssfsha2.h ssfecdsa.h ssfpem.h ssfpkey.h ssftls.h string.h stdio.h -->

<a id="functions-parse"></a>

### Parsing and Inspection

| Function | Description |
|----------|-------------|
| [`bool SSFX509Parse(der, derLen, certOut)`](#ssfx509parse) | Zero-copy parse of a DER certificate |
| [`bool SSFX509IsValid(cert, nowUnixSec)`](#ssfx509isvalid) | `notBefore <= now <= notAfter` |
| [`bool SSFX509SANNext(cert, offsetInOut, sanOut)`](#ssfx509sannext) | Next Subject Alternative Name |
| [`SSFX509KeyAlg_t SSFX509KeyAlg(cert, slhdsaOutOpt)`](#ssfx509keyalg) | Subject key algorithm (and curve); SLH-DSA set |
| [`SSFX509SigAlg_t SSFX509SigAlg(cert, slhdsaOutOpt)`](#ssfx509sigalg) | Issuer's signature algorithm (and RSA-PSS hash); SLH-DSA set |
| [`bool SSFX509DecodePubKeyDER(der, derLen, keyOut)`](#ssfx509decodepubkeyder) | Decode a DER public key file |
| [`bool SSFX509DecodePubKeyPEM(pem, pemLen, derBuf, derBufSize, keyOut)`](#ssfx509decodepubkeypem) | Decode a PEM "PUBLIC KEY" file |

<a id="functions-gen"></a>

### Certificate Generation

| Function | Description |
|----------|-------------|
| [`bool SSFX509EncodeTBS(derOutOpt, derSize, params, derLenOut)`](#ssfx509encodetbs) | Encode a TBSCertificate |
| [`bool SSFX509EncodeCert(derOutOpt, derSize, params, signature, signatureLen, derLenOut)`](#ssfx509encodecert) | Encode a Certificate around its signature |
| [`bool SSFX509EncodeCSRInfo(derOutOpt, derSize, params, derLenOut)`](#ssfx509encodecsrinfo) | Encode a CertificationRequestInfo |
| [`bool SSFX509EncodeCSR(derOutOpt, derSize, params, signature, signatureLen, derLenOut)`](#ssfx509encodecsr) | Encode a CertificationRequest around its signature |

<a id="functions-verify"></a>

### Verification

| Function | Description |
|----------|-------------|
| [`bool SSFX509VerifySignature(keyCert, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt, sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, data, dataLen, sig, sigLen)`](#ssfx509verifysignature) | Verify a signature over bytes with a certificate's key |
| [`bool SSFX509VerifySignatureKey(key, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt, sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, data, dataLen, sig, sigLen)`](#ssfx509verifysignaturekey) | The same with a bare public key |
| [`bool SSFX509CheckSignature(keyCert, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt, sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, sigLen)`](#ssfx509checksignature) | Every check of a signature but the math, before the data |
| [`bool SSFX509VerifyCertSignature(cert, issuer)`](#ssfx509verifycertsignature) | Verify `cert`'s signature with `issuer`'s key |
| [`bool SSFX509VerifyChain(chainDer, chainDerLen, chainLen, trustDer, trustDerLen, trustCount, hostnameStr, nowUnixSec, errOut)`](#ssfx509verifychain) | Path validation plus hostname match |
| [`bool SSFX509VerifyChainPurpose(chainDer, chainDerLen, chainLen, trustDer, trustDerLen, trustCount, purpose, hostnameStrOpt, nowUnixSec, errOut)`](#ssfx509verifychainpurpose) | Path validation for a purpose |
| [`bool SSFX509VerifyChainEx(chainDer, chainDerLen, chainLen, trustDer, trustDerLen, trustCount, purpose, hostnameStrOpt, nowUnixSecOpt, errOut)`](#ssfx509verifychainex) | The same, with date checks optional |
| [`bool SSFX509VerifyChainLimit(chainDer, chainDerLen, chainLen, trustDer, trustDerLen, trustCount, purpose, hostnameStrOpt, nowUnixSecOpt, failedInOut, errOut)`](#ssfx509verifychainlimit) | The same, failed checks counted over several calls |
| [`void SSFX509SetTraceCtx(fnOpt, userCtxOpt)`](#ssfx509settracectx) | Install the trace callback |
| [`bool SSFX509MatchIPAddress(hostnameStr, sanIP, sanIPLen)`](#ssfx509matchipaddress) | Match an IPv4 string against an `iPAddress` SAN |
| [`bool SSFX509CheckSKIDAKID(cert, issuer)`](#ssfx509checkskidakid) | AKID / SKID consistency |

### Constants

**SAN entry types** (GeneralName tags, in `SSFX509SAN_t.type` and `SSFX509NameConstraint_t.type`):

| Symbol | Value | GeneralName |
|--------|------:|-------------|
| `SSF_X509_SAN_DNS` | `2` | `dNSName` |
| `SSF_X509_SAN_IP` | `7` | `iPAddress` |

**Key Usage bits** (RFC 5280 §4.2.1.3; BIT STRING bit 0 is the MSB of `keyUsageBits`):

| Symbol | Value | Key usage |
|--------|------:|-----------|
| `SSF_X509_KU_DIGITAL_SIGNATURE` | `0x8000` | digitalSignature |
| `SSF_X509_KU_NON_REPUDIATION` | `0x4000` | nonRepudiation / contentCommitment |
| `SSF_X509_KU_KEY_ENCIPHERMENT` | `0x2000` | keyEncipherment |
| `SSF_X509_KU_DATA_ENCIPHERMENT` | `0x1000` | dataEncipherment |
| `SSF_X509_KU_KEY_AGREEMENT` | `0x0800` | keyAgreement |
| `SSF_X509_KU_KEY_CERT_SIGN` | `0x0400` | keyCertSign |
| `SSF_X509_KU_CRL_SIGN` | `0x0200` | cRLSign |

### Types

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-name"></a>`SSFX509Name_t` | Struct | Parsed Name: pointer / length for `cn`, `o`, `ou`, `c`, `st`, `l` (`NULL` / `0` if absent) and `raw` / `rawLen`, the whole Name DER |
| <a id="type-ext"></a>`SSFX509Ext_t` | Struct | Raw extension: `oidRaw` / `oidRawLen`, `critical`, `value` / `valueLen` (OCTET STRING contents) |
| <a id="type-san"></a>`SSFX509SAN_t` | Struct | SAN: `type` (GeneralName tag), `val` / `valLen` (not NUL-terminated) |
| <a id="type-nc"></a>`SSFX509NameConstraint_t` | Struct | Name Constraints subtree: `type` `SSF_X509_SAN_DNS` (`val` a DNS suffix) or `SSF_X509_SAN_IP` (`val` IPv4 address then mask; 16 / 32-byte values as in [Limitations](#limitations)) |
| <a id="type-cert"></a>`SSFX509Cert_t` | Struct | Parsed certificate, all pointers into the DER: `version` (`0` v1, `2` v3); `serial`; TBS and outer signature OIDs and parameters (`sigAlgParams`, `outerSigAlgParams`); `issuer` / `subject`; `notBefore` / `notAfter` (Unix s); `pubKeyAlgOidRaw`, `pubKeyAlgParams` / `pubKeyAlgParamsLen` (DER, `NULL` / `0` if absent), `pubKey` / `pubKeyLen` / `pubKeyUnusedBits`, `ecCurveOidRaw`; `exts[]` / `extsLen`; `hasBasicConstraints`, `isCA`, `pathLenConstraint` (`-1` absent), `hasKeyUsage`, `keyUsageBits`, `hasExtKeyUsage`, `ekuServerAuth`, `ekuClientAuth`, `ekuCodeSigning`, `ekuEmailProtection`, `ekuAnyPurpose`; `sanRaw` / `sanRawLen` / `sanLen` (the SANs and their count, read with [`SSFX509SANNext()`](#ssfx509sannext)); `skid`, `akid`; `hasNameConstraints`, `permittedSubtrees[]`, `excludedSubtrees[]`; `tbsRaw` / `tbsRawLen` (the signed bytes); `signature` / `signatureLen` / `signatureUnusedBits` |
| <a id="type-pubkey"></a>`SSFX509PubKey_t` | Struct | Bare public key, pointers into the DER: `algOidRaw` / `algOidRawLen`, `algParams` / `algParamsLen` (the algorithm's parameters, `NULL` / `0` if absent), `ecCurveOidRaw` / `ecCurveOidRawLen` (`NULL` / `0` if not EC), `pubKey` / `pubKeyLen` |
| <a id="type-genname"></a>`SSFX509GenName_t` | Struct | Name for generation: NUL-terminated `cn`, `o`, `ou`, `c`, `st`, `l`; `NULL` omits |
| <a id="type-csrparams"></a>`SSFX509CSRParams_t` | Struct | CSR input, all required: `subject`, `sigAlgOidRaw` / `Len`, `pubKeyAlgOidRaw` / `Len`, `ecCurveOidRaw` / `Len`, uncompressed point `pubKey` / `pubKeyLen` |
| <a id="type-genparams"></a>`SSFX509GenParams_t` | Struct | Certificate input: `version` (`0` or `2`), `serial` / `serialLen` (unsigned big-endian), signature OID and optional parameters, `issuer` (or `issuerRaw` / `issuerRawLen`, Name DER used verbatim) / `subject`, `notBefore` / `notAfter`, key OID, optional curve OID, `pubKey` / `pubKeyLen`; `addBasicConstraints` / `isCA` / `pathLenConstraint`, `addKeyUsage` / `keyUsageBits`, `addExtKeyUsage` / `ekuServerAuth` / `ekuClientAuth` / `ekuCodeSigning`, `sanDNSNames` / `sanIPAddrs`, `skid` / `skidLen`, `akid` / `akidLen`, one raw extension (`addRawExt`, `rawExtOid*`, `rawExtValue*`, `rawExtCritical`), Name Constraints (`addNameConstraints`, `ncPermittedDNS`, `ncPermittedIPs`, `ncExcludedDNS`, `ncExcludedIPs`) |
| `SSFX509KeyAlg_t` | Enum | Subject key algorithm; values in [`SSFX509KeyAlg()`](#ssfx509keyalg) |
| `SSFX509SigAlg_t` | Enum | Signature algorithm; values in [`SSFX509SigAlg()`](#ssfx509sigalg) |
| `SSFX509Purpose_t` | Enum | Chain purpose; values in [`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose) |
| `SSFX509VerifyErr_t` | Struct | Chain failure: `code` and `certIdx` ([errors](#verify-errors)) |

<a id="function-reference"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Function Reference

<a id="ssfx509parse"></a>

### [↑](#functions-parse) [`bool SSFX509Parse()`](#functions-parse)

```c
bool SSFX509Parse(const uint8_t *der, uint32_t derLen, SSFX509Cert_t *certOut);
```

Parses `der` into `*certOut` (zeroed first, `pathLenConstraint` `-1`) with pointers into `der`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in | `const uint8_t *` | DER certificate; keep it valid and unmodified while `*certOut` is used. Non-`NULL`. |
| `derLen` | in | `uint32_t` | Exact certificate length |
| `certOut` | out | `SSFX509Cert_t *` | Parsed certificate. Non-`NULL`. |

**Returns:** `true` on success; `false` on any [parse error](#notes), with `*certOut` undefined.

```c
void ShowCert(const uint8_t *der, uint32_t derLen, uint64_t nowUnixSec)
{
    SSFX509Cert_t cert;
    SSFX509SAN_t san;
    uint32_t offset = 0;

    if (SSFX509Parse(der, derLen, &cert) && SSFX509IsValid(&cert, nowUnixSec))
    {
        /* cert.subject.cn / cert.subject.cnLen point into der[] */
        if (cert.hasBasicConstraints && cert.isCA) { /* CA certificate */ }
        while (SSFX509SANNext(&cert, &offset, &san))
        {
            if (san.type == SSF_X509_SAN_DNS) { /* san.val, san.valLen */ }
        }
    }
}
```

---

<a id="ssfx509isvalid"></a>

### [↑](#functions-parse) [`bool SSFX509IsValid()`](#functions-parse)

```c
bool SSFX509IsValid(const SSFX509Cert_t *cert, uint64_t nowUnixSec);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed certificate. Non-`NULL`. |
| `nowUnixSec` | in | `uint64_t` | Current time, Unix seconds |

**Returns:** `true` if `notBefore <= nowUnixSec <= notAfter` (both inclusive, RFC 5280 §4.1.2.5).

---

<a id="ssfx509sannext"></a>

### [↑](#functions-parse) [`bool SSFX509SANNext()`](#functions-parse)

```c
bool SSFX509SANNext(const SSFX509Cert_t *cert, uint32_t *offsetInOut, SSFX509SAN_t *sanOut);
```

Returns the Subject Alternative Names in certificate order, one per call, `cert->sanLen` in all. An
empty or NUL-containing `dNSName` is skipped. The example is under
[`SSFX509Parse()`](#ssfx509parse).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Certificate [`SSFX509Parse()`](#ssfx509parse) accepted, its DER still valid and unmodified. Non-`NULL`. |
| `offsetInOut` | in-out | `uint32_t *` | `0` for the first SAN, then as the last call left it. Non-`NULL`. |
| `sanOut` | out | `SSFX509SAN_t *` | The SAN, `val` pointing into the DER; unchanged on `false`. Non-`NULL`. |

**Returns:** `true` with the next SAN in `*sanOut`; `false` when there are no more.

---

<a id="ssfx509keyalg"></a>

### [↑](#functions-parse) [`SSFX509KeyAlg_t SSFX509KeyAlg()`](#functions-parse)

```c
SSFX509KeyAlg_t SSFX509KeyAlg(const SSFX509Cert_t *cert, SSFSLHDSAParam_t *slhdsaOutOpt);
```

Names the subject public key's algorithm, what the certificate certifies. For `id-ecPublicKey`
the curve decides between P-256 and P-384; any other curve is `UNKNOWN`.

| Value | Key |
|-------|-----|
| `SSF_X509_KEY_ALG_UNKNOWN` | Any algorithm not below |
| `SSF_X509_KEY_ALG_RSA` | rsaEncryption |
| `SSF_X509_KEY_ALG_P256` | id-ecPublicKey on secp256r1 |
| `SSF_X509_KEY_ALG_P384` | id-ecPublicKey on secp384r1 |
| `SSF_X509_KEY_ALG_ED25519` | id-Ed25519 (RFC 8410) |
| `SSF_X509_KEY_ALG_HSSLMS` | id-alg-hss-lms-hashsig (RFC 9802) |
| `SSF_X509_KEY_ALG_MLDSA44` / `65` / `87` | id-ml-dsa-44 / 65 / 87 (RFC 9881) |
| `SSF_X509_KEY_ALG_SLHDSA` | Any of the twelve pure id-slh-dsa-* sets (RFC 9909) |

SLH-DSA matches the same whichever [`ssfslhdsa`](../_crypto/ssfslhdsa.md#configuration)
families are enabled; HashSLH-DSA OIDs are `UNKNOWN`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed certificate. Non-`NULL`. |
| `slhdsaOutOpt` | out | `SSFSLHDSAParam_t *` | Receives the set when `SSF_X509_KEY_ALG_SLHDSA` is returned; untouched otherwise. May be `NULL`. |

**Returns:** the key algorithm.

---

<a id="ssfx509sigalg"></a>

### [↑](#functions-parse) [`SSFX509SigAlg_t SSFX509SigAlg()`](#functions-parse)

```c
SSFX509SigAlg_t SSFX509SigAlg(const SSFX509Cert_t *cert, SSFSLHDSAParam_t *slhdsaOutOpt);
```

Names the TBS signature algorithm, the issuer's. It differs from the key algorithm when a CA of
one key type certifies another (an Ed25519 key under an ECDSA CA: `SSF_X509_KEY_ALG_ED25519`,
`SSF_X509_SIG_ALG_ECDSA_SHA256`).

| Value | Signature |
|-------|-----------|
| `SSF_X509_SIG_ALG_UNKNOWN` | Any algorithm not below |
| `SSF_X509_SIG_ALG_ECDSA_SHA256` / `SHA384` | ecdsa-with-SHA256 / SHA384 |
| `SSF_X509_SIG_ALG_RSA_PSS_SHA256` / `SHA384` | id-RSASSA-PSS, parameters naming SHA-256 / SHA-384 |
| `SSF_X509_SIG_ALG_RSA_PKCS1_SHA256` / `SHA384` / `SHA512` | sha256 / 384 / 512WithRSAEncryption |
| `SSF_X509_SIG_ALG_ED25519` | id-Ed25519 |
| `SSF_X509_SIG_ALG_HSSLMS` | id-alg-hss-lms-hashsig |
| `SSF_X509_SIG_ALG_MLDSA44` / `65` / `87` | id-ml-dsa-44 / 65 / 87 |
| `SSF_X509_SIG_ALG_SLHDSA` | Any of the twelve pure id-slh-dsa-* sets |

RSA-PSS needs its parameters to parse as
[`SSFX509VerifyCertSignature()`](#ssfx509verifycertsignature) parses them; other hashes and,
with `SSF_RSA_CONFIG_ENABLE_PSS` `0`, every RSA-PSS signature are `UNKNOWN`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed certificate. Non-`NULL`. |
| `slhdsaOutOpt` | out | `SSFSLHDSAParam_t *` | Receives the set when `SSF_X509_SIG_ALG_SLHDSA` is returned; untouched otherwise. May be `NULL`. |

**Returns:** the signature algorithm.

---

<a id="ssfx509encodetbs"></a>

### [↑](#functions-gen) [`bool SSFX509EncodeTBS()`](#functions-gen)

```c
bool SSFX509EncodeTBS(uint8_t *derOutOpt, uint32_t derSize, const SSFX509GenParams_t *params,
                      uint32_t *derLenOut);
```

Encodes the TBSCertificate: version (omitted for v1), serial, signature algorithm, issuer,
validity, subject, key, and for v3 the extensions `params` enables.

`SSF_REQUIRE` traps unless `params` meets these rules; sanitize external values first.
`version` is `0` or `2`, and `0` asks for no extension; `issuerRaw` /
`issuerRawLen`, `skid` / `skidLen` and `akid` / `akidLen` are each both set
or both absent; `addKeyUsage` needs at least one of the nine RFC 5280 bits and no other;
`addExtKeyUsage` needs a purpose; `rawExtOid` is not that of another extension asked for;
non-`NULL` SAN arrays hold at least one entry
between them and no empty `dNSName`; `addNameConstraints` needs a non-empty subtree list; a
`pathLenConstraint` `≥ 0` needs `addBasicConstraints` and `isCA`.

**Not checked:** the encoder does not make sure the result is a certificate RFC 5280 allows. These
are encoded as asked, so the caller must avoid them:

- a serial number of 0
- an empty issuer; an empty subject on a CA, or on any certificate without a SAN; an empty Name
  value, such as `cn` set to `""`
- a `dNSName` of printable characters that is not a valid host name, such as `a..b`
- `notBefore` after `notAfter`
- Key Usage `keyCertSign` without `isCA`; a `pathLenConstraint` with a Key Usage that lacks
  `keyCertSign`; Name Constraints on a certificate that is not a CA
- `isCA` without `addBasicConstraints`, which has no effect
- an EC key without `ecCurveOidRaw`, or a `pubKey` of the wrong size for its algorithm
- `ecCurveOidRaw` with a key that is not EC; `sigAlgParams` that is not one DER element; a
  malformed `rawExtValue`

[`SSFX509Parse()`](#ssfx509parse) on the result refuses only the last item, and a malformed
`rawExtValue` only if its extension is critical.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `derOutOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `derSize` | in | `uint32_t` | Size of `derOutOpt`; `0` if `NULL` |
| `params` | in | `const SSFX509GenParams_t *` | Certificate input. Non-`NULL`. |
| `derLenOut` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `derSize` is too small or a
[generation bound](#limitations) is exceeded. Nothing is written past `derSize`.

---

<a id="ssfx509encodecert"></a>

### [↑](#functions-gen) [`bool SSFX509EncodeCert()`](#functions-gen)

```c
bool SSFX509EncodeCert(uint8_t *derOutOpt, uint32_t derSize, const SSFX509GenParams_t *params,
                       const uint8_t *signature, uint32_t signatureLen, uint32_t *derLenOut);
```

Encodes `SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`, re-encoding the TBS
from `params`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `derOutOpt` | out | `uint8_t *` | Output, or `NULL` to measure |
| `derSize` | in | `uint32_t` | Size of `derOutOpt`; `0` if `NULL` |
| `params` | in | `const SSFX509GenParams_t *` | The parameters of the signed TBS. Non-`NULL`. |
| `signature` | in | `const uint8_t *` | Signature over the TBS in wire form (DER `ECDSA-Sig-Value`, raw RSA or Ed25519 octets). Non-`NULL`. |
| `signatureLen` | in | `uint32_t` | Signature length |
| `derLenOut` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `derSize` is too small or a
[generation bound](#limitations) is exceeded.

```c
void MakeSelfSignedCert(const uint8_t *pub, size_t pubLen, const uint8_t *priv, size_t privLen)
{
    static const uint8_t oidEcdsaSHA256[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
    static const uint8_t oidEcPublicKey[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    static const uint8_t oidP256[]        = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    static const uint8_t serial[]         = { 0x01 };
    static const char *sans[]             = { "device.local", NULL };
    SSFX509GenParams_t p;
    uint8_t tbs[SSF_X509_CONFIG_MAX_CERT_SIZE];
    uint8_t cert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    uint32_t tbsLen;
    uint32_t certLen;

    memset(&p, 0, sizeof(p));
    p.version = 2;                                 /* v3 */
    p.serial = serial;              p.serialLen = sizeof(serial);
    p.sigAlgOidRaw = oidEcdsaSHA256; p.sigAlgOidRawLen = sizeof(oidEcdsaSHA256);
    p.issuer.cn = "device.local";   p.subject.cn = "device.local";
    p.notBefore = 1700000000ull;    p.notAfter = 2000000000ull;
    p.pubKeyAlgOidRaw = oidEcPublicKey; p.pubKeyAlgOidRawLen = sizeof(oidEcPublicKey);
    p.ecCurveOidRaw = oidP256;      p.ecCurveOidRawLen = sizeof(oidP256);
    p.pubKey = pub;                 p.pubKeyLen = (uint32_t)pubLen;   /* SEC 1 uncompressed point */
    p.addBasicConstraints = true;   p.isCA = false; p.pathLenConstraint = -1;
    p.addKeyUsage = true;           p.keyUsageBits = SSF_X509_KU_DIGITAL_SIGNATURE;
    p.addExtKeyUsage = true;        p.ekuServerAuth = true;
    p.sanDNSNames = sans;

    if (!SSFX509EncodeTBS(tbs, sizeof(tbs), &p, &tbsLen))
    { /* over a generation bound */ }

    /* Sign the exact TBS bytes; ssfecdsa writes the DER ECDSA-Sig-Value */
    SSFSHA256(tbs, tbsLen, hash, sizeof(hash));
    if (!SSFECDSASign(SSF_EC_CURVE_P256, priv, privLen, hash, sizeof(hash), sig, sizeof(sig), &sigLen))
    { /* signing failed */ }

    if (SSFX509EncodeCert(cert, sizeof(cert), &p, sig, (uint32_t)sigLen, &certLen))
    {
        /* cert[0..certLen) is a self-signed DER certificate */
    }
}
```

---

<a id="ssfx509encodecsrinfo"></a>

### [↑](#functions-gen) [`bool SSFX509EncodeCSRInfo()`](#functions-gen)

```c
bool SSFX509EncodeCSRInfo(uint8_t *derOutOpt, uint32_t derSize, const SSFX509CSRParams_t *params,
                          uint32_t *derLenOut);
```

Encodes the CertificationRequestInfo, the signed part of a CSR:
`SEQUENCE { version 0, subject, subjectPKInfo, attributes [0] }`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `derOutOpt` | out | `uint8_t *` | Output, or `NULL` to measure. Must not overlap `params->pubKey`. |
| `derSize` | in | `uint32_t` | Size of `derOutOpt`; `0` if `NULL` |
| `params` | in | `const SSFX509CSRParams_t *` | Subject and EC key; every OID and `pubKey` non-`NULL` with non-zero length. Non-`NULL`. |
| `derLenOut` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `derSize` is too small or a
[generation bound](#limitations) is exceeded.

---

<a id="ssfx509encodecsr"></a>

### [↑](#functions-gen) [`bool SSFX509EncodeCSR()`](#functions-gen)

```c
bool SSFX509EncodeCSR(uint8_t *derOutOpt, uint32_t derSize, const SSFX509CSRParams_t *params,
                      const uint8_t *signature, uint32_t signatureLen, uint32_t *derLenOut);
```

Encodes `SEQUENCE { certificationRequestInfo, signatureAlgorithm, signature }`, re-encoding the
CSRInfo from `params`; the AlgorithmIdentifier has no parameters.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `derOutOpt` | out | `uint8_t *` | Output, or `NULL` to measure. Must not overlap `signature` or `params->pubKey`. |
| `derSize` | in | `uint32_t` | Size of `derOutOpt`; `0` if `NULL` |
| `params` | in | `const SSFX509CSRParams_t *` | The parameters of the signed CSRInfo. Non-`NULL`. |
| `signature` | in | `const uint8_t *` | DER `ECDSA-Sig-Value` over the CSRInfo, as `SSFECDSASign()` writes it. Non-`NULL`. |
| `signatureLen` | in | `uint32_t` | Signature length, `> 0` |
| `derLenOut` | out | `uint32_t *` | Bytes written or needed; `0` on `false`. Non-`NULL`. |

**Returns:** `true` on success; `false` if `derSize` is too small or a
[generation bound](#limitations) is exceeded.

```c
void MakeCSR(const SSFPKey_t *key)
{
    static const uint8_t oidEcdsaSHA256[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
    static const uint8_t oidEcPublicKey[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    static const uint8_t oidP256[]        = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    SSFX509CSRParams_t p;
    uint8_t cri[512];
    uint8_t csr[512];
    char pem[800];
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    size_t pemLen;
    uint32_t criLen;
    uint32_t csrLen;

    memset(&p, 0, sizeof(p));
    p.subject.cn = "device-0001";
    p.sigAlgOidRaw = oidEcdsaSHA256;     p.sigAlgOidRawLen = sizeof(oidEcdsaSHA256);
    p.pubKeyAlgOidRaw = oidEcPublicKey;  p.pubKeyAlgOidRawLen = sizeof(oidEcPublicKey);
    p.ecCurveOidRaw = oidP256;           p.ecCurveOidRawLen = sizeof(oidP256);
    p.pubKey = key->pub;                  p.pubKeyLen = (uint32_t)key->pubLen;  /* from ssfpkey */

    if (SSFX509EncodeCSRInfo(cri, sizeof(cri), &p, &criLen))
    {
        SSFSHA256(cri, criLen, hash, sizeof(hash));
        if (SSFECDSASign(SSF_EC_CURVE_P256, key->priv, key->privLen, hash, sizeof(hash), sig,
                         sizeof(sig), &sigLen) &&
            SSFX509EncodeCSR(csr, sizeof(csr), &p, sig, (uint32_t)sigLen, &csrLen) &&
            SSFPEMEncode("CERTIFICATE REQUEST", csr, csrLen, pem, sizeof(pem), &pemLen))
        {
            /* pem[0..pemLen) is the CSR as PEM, NUL-terminated */
        }
    }
}
```

---

<a id="ssfx509verifysignature"></a>

### [↑](#functions-verify) [`bool SSFX509VerifySignature()`](#functions-verify)

```c
bool SSFX509VerifySignature(const SSFX509Cert_t *keyCert, const uint8_t *sigAlgOidRaw,
                            uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                            uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                            uint32_t digestAlgOidRawLen, const uint8_t *data, uint32_t dataLen,
                            const uint8_t *sig, uint32_t sigLen);
```

Verifies `sig` over `data` with `keyCert`'s key, for CMS and other detached signatures. The
signature OID picks the scheme and usually the hash; the digest OID gives the hash for
`rsaEncryption` and must agree elsewhere ([supported signatures](#notes)). RSA keys must meet the
[RSA key policy](#cfg-rsa-min-bits) even when the signature is valid.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `keyCert` | in | `const SSFX509Cert_t *` | Certificate with the key. Non-`NULL`. |
| `sigAlgOidRaw` | in | `const uint8_t *` | Signature algorithm OID body. Non-`NULL`. |
| `sigAlgOidRawLen` | in | `uint32_t` | OID length |
| `sigAlgParamsOpt` | in | `const uint8_t *` | DER algorithm parameters (RSA-PSS). May be `NULL` with length `0`. |
| `sigAlgParamsLen` | in | `uint32_t` | Parameters length |
| `digestAlgOidRawOpt` | in | `const uint8_t *` | Digest algorithm OID body. May be `NULL` with length `0`. |
| `digestAlgOidRawLen` | in | `uint32_t` | Digest OID length |
| `data` | in | `const uint8_t *` | Signed bytes. May be `NULL` if `dataLen` is `0`. |
| `dataLen` | in | `uint32_t` | Data length |
| `sig` | in | `const uint8_t *` | Signature in wire form: DER `ECDSA-Sig-Value`, raw RSA, 64-byte Ed25519, raw HSS, ML-DSA or SLH-DSA. Non-`NULL`. |
| `sigLen` | in | `uint32_t` | Signature length |

**Returns:** `true` if the signature verifies; `false` if not, or the algorithm, pairing, curve or
key is unsupported or refused.

---

<a id="ssfx509verifysignaturekey"></a>

### [↑](#functions-verify) [`bool SSFX509VerifySignatureKey()`](#functions-verify)

```c
bool SSFX509VerifySignatureKey(const SSFX509PubKey_t *key, const uint8_t *sigAlgOidRaw,
                               uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                               uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                               uint32_t digestAlgOidRawLen, const uint8_t *data,
                               uint32_t dataLen, const uint8_t *sig, uint32_t sigLen);
```

[`SSFX509VerifySignature()`](#ssfx509verifysignature) with a bare key, such as one from
[`SSFX509DecodePubKeyPEM()`](#ssfx509decodepubkeypem); same rules.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `key` | in | [`const SSFX509PubKey_t *`](#type-pubkey) | Public key. Non-`NULL`. |
| others | in | | As [`SSFX509VerifySignature()`](#ssfx509verifysignature) |

**Returns:** as [`SSFX509VerifySignature()`](#ssfx509verifysignature).

```c
void VerifyImage(const char *pemStr, const uint8_t *image, uint32_t imageLen,
                 const uint8_t *sig, uint32_t sigLen)
{
    /* HSS signature over a firmware image, key from a PEM file */
    static const uint8_t oidHss[] = { 0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u,
                                      0x10u, 0x03u, 0x11u };
    static uint8_t keyDer[256];
    SSFX509PubKey_t key;

    if (SSFX509DecodePubKeyPEM(pemStr, strlen(pemStr), keyDer, sizeof(keyDer), &key) &&
        SSFX509VerifySignatureKey(&key, oidHss, sizeof(oidHss), NULL, 0, NULL, 0,
                                  image, imageLen, sig, sigLen))
    {
        /* image is signed by the key in the file */
    }
}
```

---

<a id="ssfx509checksignature"></a>

### [↑](#functions-verify) [`bool SSFX509CheckSignature()`](#functions-verify)

```c
bool SSFX509CheckSignature(const SSFX509Cert_t *keyCert, const uint8_t *sigAlgOidRaw,
                           uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                           uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                           uint32_t digestAlgOidRawLen, uint32_t sigLen);
```

Runs every check [`SSFX509VerifySignature()`](#ssfx509verifysignature) makes with the same
arguments except the signature math: the algorithm is supported and matches the key's type, set
and curve, the parameters and digest algorithm are allowed, the RSA key meets the
[policy](#cfg-rsa-min-bits), and the key and signature have the sizes Ed25519, ML-DSA or
SLH-DSA fix. ECDSA, RSA and HSS / LMS signature lengths are checked only when verifying. Use it
to refuse a signature before reading a long input; [`ssfcms`](../_crypto/ssfcms.md#streaming)
stream Begin does.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `keyCert` | in | `const SSFX509Cert_t *` | Certificate with the key. Non-`NULL`. |
| `sigAlgOidRaw` | in | `const uint8_t *` | Signature algorithm OID body. Non-`NULL`. |
| `sigAlgOidRawLen` | in | `uint32_t` | OID length |
| `sigAlgParamsOpt` | in | `const uint8_t *` | DER algorithm parameters (RSA-PSS). May be `NULL` with length `0`. |
| `sigAlgParamsLen` | in | `uint32_t` | Parameters length |
| `digestAlgOidRawOpt` | in | `const uint8_t *` | Digest algorithm OID body. May be `NULL` with length `0`. |
| `digestAlgOidRawLen` | in | `uint32_t` | Digest OID length |
| `sigLen` | in | `uint32_t` | Length of the signature to come |

**Returns:** `true` if only the signature math can still refuse it; `false` if
`SSFX509VerifySignature()` would refuse it whatever the data and signature bytes.

---

<a id="ssfx509decodepubkeyder"></a>

### [↑](#functions-parse) [`bool SSFX509DecodePubKeyDER()`](#functions-parse)

```c
bool SSFX509DecodePubKeyDER(const uint8_t *der, uint32_t derLen, SSFX509PubKey_t *keyOut);
```

Decodes a SubjectPublicKeyInfo with [`SSFX509Parse()`](#ssfx509parse)'s key rules: algorithm OID,
an EC curve OID or one other (skipped) parameter, a BIT STRING with no unused bits, and nothing
after. The key type is checked only at verification.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in | `const uint8_t *` | SubjectPublicKeyInfo DER; keep it valid while `*keyOut` is used. Non-`NULL`. |
| `derLen` | in | `uint32_t` | Exact length |
| `keyOut` | out | [`SSFX509PubKey_t *`](#type-pubkey) | Key, pointing into `der`; zeroed on failure. Non-`NULL`. |

**Returns:** `true` if `der` is exactly one well-formed SubjectPublicKeyInfo.

---

<a id="ssfx509decodepubkeypem"></a>

### [↑](#functions-parse) [`bool SSFX509DecodePubKeyPEM()`](#functions-parse)

```c
bool SSFX509DecodePubKeyPEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                            SSFX509PubKey_t *keyOut);
```

Decodes the one "PUBLIC KEY" block of `pem` into `derBuf`, then as
[`SSFX509DecodePubKeyDER()`](#ssfx509decodepubkeyder). Other well-formed blocks may be present;
none or two "PUBLIC KEY" blocks, or any malformed block, fail. "RSA PUBLIC KEY" (PKCS#1) is not
accepted.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pem` | in | `const char *` | PEM text, need not be NUL-terminated. Non-`NULL`. |
| `pemLen` | in | `size_t` | Text length |
| `derBuf` | out | `uint8_t *` | Key DER; `*keyOut` points into it. Non-`NULL`. |
| `derBufSize` | in | `size_t` | Size of `derBuf`. Needs 91 B for P-256, 80 for HSS, 294 for RSA-2048, 550 for RSA-4096, 1334 / 1974 / 2614 for ML-DSA-44 / 65 / 87, 50 / 66 / 82 for SLH-DSA 128 / 192 / 256 sets. |
| `keyOut` | out | [`SSFX509PubKey_t *`](#type-pubkey) | Key; zeroed on failure. Non-`NULL`. |

**Returns:** `true` if `pem` holds exactly one well-formed public key block.

---

<a id="ssfx509verifycertsignature"></a>

### [↑](#functions-verify) [`bool SSFX509VerifyCertSignature()`](#functions-verify)

```c
bool SSFX509VerifyCertSignature(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer);
```

Verifies `cert`'s signature over `cert->tbsRaw` with `issuer`'s key: the signature math only. It
does not check that the TBS and outer algorithm identifiers agree, the version, validity, names,
constraints, or that `issuer` is a CA allowed to sign; use
[`SSFX509VerifyChain()`](#ssfx509verifychain) for those.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed certificate. Non-`NULL`. |
| `issuer` | in | `const SSFX509Cert_t *` | Parsed issuer; `cert` itself if self-signed. Non-`NULL`. |

**Returns:** `true` if the signature verifies; `false` if not, or the algorithm is unsupported or
does not fit the key.

```c
void CheckRoot(const uint8_t *rootDer, uint32_t rootDerLen)
{
    SSFX509Cert_t root;

    if (SSFX509Parse(rootDer, rootDerLen, &root) && SSFX509VerifyCertSignature(&root, &root))
    {
        /* self-signature is good */
    }
}
```

---

<a id="ssfx509verifychain"></a>

### [↑](#functions-verify) [`bool SSFX509VerifyChain()`](#functions-verify)

```c
bool SSFX509VerifyChain(const uint8_t **chainDer, const uint32_t *chainDerLen,
                        uint8_t chainLen,
                        const uint8_t **trustDer, const uint32_t *trustDerLen,
                        uint8_t trustCount,
                        const char *hostnameStr, uint64_t nowUnixSec,
                        SSFX509VerifyErr_t *errOut);
```

Validates `chainDer` against the trust store and the leaf against `hostnameStr`, in the
[verification order](#notes). Certificates are parsed internally.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `chainDer` | in | `const uint8_t **` | DER certificates: `[0]` the leaf, then candidate issuers in any order. No `NULL` entries. |
| `chainDerLen` | in | `const uint32_t *` | Length of each |
| `chainLen` | in | `uint8_t` | Count, `1`–[`SSF_X509_CONFIG_MAX_CHAIN_DEPTH`](#cfg-max-chain-depth) |
| `trustDer` | in | `const uint8_t **` | DER trust anchors (CAs). No `NULL` entries. |
| `trustDerLen` | in | `const uint32_t *` | Length of each |
| `trustCount` | in | `uint8_t` | Count, `≥ 1` |
| `hostnameStr` | in | `const char *` | DNS name or dotted IPv4 the leaf must name. Non-`NULL`, non-empty. |
| `nowUnixSec` | in | `uint64_t` | Time for every validity check, Unix seconds |
| `errOut` | out | `SSFX509VerifyErr_t *` | Failure `code` and `certIdx`; `{ SSF_X509_VERIFY_OK, 0 }` on success. Non-`NULL`. |

**Returns:** `true` if every check passes; `false` at the first failure, named in `errOut` (and
traced, when tracing is on).

<a id="verify-errors"></a>

**Verification errors** (every build). `code` is the first check that failed; `certIdx` is the
`chainDer` index it rejected (`0` the leaf). When no issuer is found, `code` is the most specific
reason among the certificates sent under the issuer's name: a candidate's own check (naming that
candidate), else `ERR_SIGNATURE`, else `ERR_KEY_ID_MISMATCH`, else `ERR_UNKNOWN_CA`.

| `code` (`SSF_X509_VERIFY_`…) | `certIdx` | Meaning |
|------------------------------|-----------|---------|
| `OK` | `0` | The chain verified. |
| `ERR_PARSE` | the certificate | It does not parse. |
| `ERR_VERSION` | the certificate | It is not v3. |
| `ERR_SIG_ALG_MISMATCH` | the certificate | Its TBS and outer signature algorithm (OID or parameters) differ. |
| `ERR_NOT_YET_VALID` | the certificate | `nowUnixSec` is before its notBefore. |
| `ERR_EXPIRED` | the certificate | `nowUnixSec` is after its notAfter. |
| `ERR_SIGNATURE` | the certificate whose issuer was sought | Certificates were sent under its issuer's name with agreeing key identifiers, but no key verifies its signature; or no issuer was found and the signature uses MD2, MD5 or SHA-1. |
| `ERR_KEY_ID_MISMATCH` | the certificate whose issuer was sought | Certificates were sent under its issuer's name, but none has an SKID matching its AKID. |
| `ERR_UNKNOWN_CA` | the top of the path | No trust anchor issued it, and no certificate sent names its issuer. |
| `ERR_NOT_CA` | the intermediate, or `chainLen` | It lacks Basic Constraints with cA TRUE; `chainLen` means a v3 trust anchor that signed the top of the path. |
| `ERR_CA_KEY_USAGE` | the intermediate, or `chainLen` | Its Key Usage lacks keyCertSign; `chainLen` as for `ERR_NOT_CA`. |
| `ERR_PATH_LEN` | the CA, or `chainLen` | A pathLenConstraint is exceeded; `chainLen` means the trust anchor's own. |
| `ERR_NAME_CONSTRAINTS` | the violating certificate | Its names violate the Name Constraints of the anchor or of an intermediate. |
| `ERR_EKU` | `0` | The leaf's Extended Key Usage lacks the purpose. |
| `ERR_LEAF_KEY_USAGE` | `0` | The leaf's Key Usage lacks digitalSignature (server and client authentication) or has neither digitalSignature nor nonRepudiation (code signing, email protection). |
| `ERR_CRITICAL_EXT` | the certificate | It has a critical extension this verifier does not recognize. |
| `ERR_HOSTNAME` | `0` | Server authentication: the leaf's SANs do not name `hostnameStr`. |
| `ERR_LEAF_KEY` | `0` | The leaf's RSA key is below `SSF_X509_CONFIG_RSA_MIN_BITS` or its exponent is even, below 3 or wider than `SSF_X509_CONFIG_RSA_MAX_EXP_BITS`. |

```c
void CheckServer(const uint8_t *leafDer, uint32_t leafDerLen, const uint8_t *intermediateDer,
                 uint32_t intermediateDerLen, const uint8_t *rootDer, uint32_t rootDerLen,
                 uint64_t nowUnixSec)
{
    const uint8_t *chain[2]   = { leafDer, intermediateDer };
    uint32_t chainLen[2]      = { leafDerLen, intermediateDerLen };
    const uint8_t *trust[1]   = { rootDer };
    uint32_t trustLen[1]      = { rootDerLen };

    SSFX509VerifyErr_t err;

    if (SSFX509VerifyChain(chain, chainLen, 2u, trust, trustLen, 1u, "api.example.com", nowUnixSec,
                           &err))
    {
        /* leaf is trusted for api.example.com at nowUnixSec */
    }
    else if (err.code == SSF_X509_VERIFY_ERR_EXPIRED)
    {
        /* chain[err.certIdx] has expired: 0 is the leaf, 1 the intermediate */
    }
}
```

---

<a id="ssfx509verifychainpurpose"></a>

### [↑](#functions-verify) [`bool SSFX509VerifyChainPurpose()`](#functions-verify)

```c
bool SSFX509VerifyChainPurpose(const uint8_t **chainDer, const uint32_t *chainDerLen,
                               uint8_t chainLen,
                               const uint8_t **trustDer, const uint32_t *trustDerLen,
                               uint8_t trustCount, SSFX509Purpose_t purpose,
                               const char *hostnameStrOpt, uint64_t nowUnixSec,
                               SSFX509VerifyErr_t *errOut);
```

The chain verifier with steps 5 and 8 of the [verification order](#notes) (leaf EKU, Key Usage
and hostname) chosen by `purpose`:

| `purpose` | Extended Key Usage, when present | Key Usage, when present | Hostname |
|-----------|----------------------------------|--------------------------|----------|
| `SSF_X509_PURPOSE_SERVER_AUTH` | must include `serverAuth` or `anyExtendedKeyUsage` | must include `digitalSignature` | `hostnameStrOpt` required and matched against the leaf's SANs |
| `SSF_X509_PURPOSE_CODE_SIGNING` | must include `codeSigning` or `anyExtendedKeyUsage` | must include `digitalSignature` or `nonRepudiation` | ignored; may be `NULL` |
| `SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME` | must include `serverAuth` or `anyExtendedKeyUsage` | must include `digitalSignature` | `hostnameStrOpt` must be `NULL`; the leaf's SANs are not matched |
| `SSF_X509_PURPOSE_EMAIL_PROTECTION` | must include `emailProtection` or `anyExtendedKeyUsage` | must include `digitalSignature` or `nonRepudiation` | ignored; may be `NULL` |
| `SSF_X509_PURPOSE_CLIENT_AUTH` | must include `clientAuth` or `anyExtendedKeyUsage` | must include `digitalSignature` | must be `NULL`; a TLS client certificate names no host |

[`SSFX509VerifyChain()`](#ssfx509verifychain) is `SSF_X509_PURPOSE_SERVER_AUTH`;
[`ssfcms`](../_crypto/ssfcms.md) takes the purpose from its caller: `SSF_X509_PURPOSE_CODE_SIGNING`
for firmware and other signed data, `SSF_X509_PURPOSE_EMAIL_PROTECTION` for S/MIME.

**`SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME` accepts any server certificate that chains to
`trustDer`**: use it only with anchors dedicated to that server (a private RADIUS CA for EAP-TLS),
never public web roots. [`ssftlsc`](../../_net/README.md) uses it only after
`SSFTLSCSetNoServerName()`.

**Purpose is checked on the leaf only.** A leaf without EKU satisfies any purpose, and the EKU of
intermediates and anchors is ignored, so a CA restricted to `serverAuth` can issue a code-signing
leaf. Give each purpose its own trust store holding only roots trusted for it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `purpose` | in | `SSFX509Purpose_t` | A value above, else traps |
| `hostnameStrOpt` | in | `const char *` | As in the table; a violation traps |
| others | | | As [`SSFX509VerifyChain()`](#ssfx509verifychain) |

**Returns:** `true` if every check passes; `false` at the first failure ([errors](#verify-errors)).

---

<a id="ssfx509verifychainex"></a>

### [↑](#functions-verify) [`bool SSFX509VerifyChainEx()`](#functions-verify)

```c
bool SSFX509VerifyChainEx(const uint8_t **chainDer, const uint32_t *chainDerLen,
                          uint8_t chainLen,
                          const uint8_t **trustDer, const uint32_t *trustDerLen,
                          uint8_t trustCount, SSFX509Purpose_t purpose,
                          const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                          SSFX509VerifyErr_t *errOut);
```

[`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose) with the time by pointer. `NULL` skips
every validity-period check (leaf, intermediates, anchor); everything else still runs.

**Skipping dates is a real weakening:** an expired certificate, and its possibly retired or leaked
key, stays usable forever. Use it only where the time cannot be known and the product accepts
that, as [`ssftlsc`](../../_net/README.md) does after `SSFTLSCSetValidityPolicy()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nowUnixSecOpt` | in | `const uint64_t *` | Time, Unix seconds, or `NULL` to check no dates at all, the trust anchor's included |
| others | | | As [`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose) |

**Returns:** as [`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose).

---

<a id="ssfx509verifychainlimit"></a>

### [↑](#functions-verify) [`bool SSFX509VerifyChainLimit()`](#functions-verify)

```c
bool SSFX509VerifyChainLimit(const uint8_t **chainDer, const uint32_t *chainDerLen,
                             uint8_t chainLen,
                             const uint8_t **trustDer, const uint32_t *trustDerLen,
                             uint8_t trustCount, SSFX509Purpose_t purpose,
                             const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                             uint8_t *failedInOut, SSFX509VerifyErr_t *errOut);
```

[`SSFX509VerifyChainEx()`](#ssfx509verifychainex) with the count of failed signature checks kept
by the caller, for a caller that checks several chains in one operation, as
[`ssfcms`](../_crypto/ssfcms.md) does for each certificate that matches a signer. Every check of a
candidate or trust anchor whose key does not verify adds one; the eighth ends the search, and a
call that starts with 8 or more fails at once, so one operation costs at most 8 failed checks
however many chains it tries. Set the count to `0` before the first call.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `failedInOut` | in-out | `uint8_t *` | Failed signature checks so far. Non-`NULL`. |
| others | | | As [`SSFX509VerifyChainEx()`](#ssfx509verifychainex) |

**Returns:** as [`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose); `false` with
`SSF_X509_VERIFY_ERR_SIGNATURE` when the failed checks are used up.

---

<a id="ssfx509settracectx"></a>

### [↑](#functions-verify) [`void SSFX509SetTraceCtx()`](#functions-verify)

```c
void SSFX509SetTraceCtx(void (*fnOpt)(int, int, const char *, void *), void *userCtxOpt);
```

Installs the module-wide verifier trace callback. `fnOpt` is an
[`SSFTLSTraceFn_t`](../_crypto/ssftls.md): level (`SSF_TLS_TRACE_ERROR` or `_DEBUG`), category
(`SSF_TLS_TRACE_CERT`), message, `userCtxOpt`. With `SSF_TLS_CONFIG_ENABLE_TRACE` `0` it is a
macro that does nothing.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fnOpt` | in | `void (*)(int, int, const char *, void *)` | Callback, or `NULL` to disable |
| `userCtxOpt` | in | `void *` | Passed to `fnOpt`. May be `NULL`. |

**Returns:** nothing.

```c
/* Messages are sent only when _opt/ssftls_opt.h sets SSF_TLS_CONFIG_ENABLE_TRACE to 1 */
static void _trace(int level, int category, const char *msg, void *ctx)
{
    (void)category; (void)ctx;
    printf("x509 %s: %s\r\n", level == SSF_TLS_TRACE_ERROR ? "ERROR" : "debug", msg);
}

void InstallTrace(void)
{
    SSFX509SetTraceCtx(_trace, NULL);
}
```

---

<a id="ssfx509matchipaddress"></a>

### [↑](#functions-verify) [`bool SSFX509MatchIPAddress()`](#functions-verify)

```c
bool SSFX509MatchIPAddress(const char *hostnameStr, const uint8_t *sanIP, uint32_t sanIPLen);
```

Compares dotted-decimal IPv4 `hostnameStr` with a 4-byte `iPAddress` SAN, as the chain verifier
does. A leading-zero octet (`010.0.0.1`, octal to `inet_aton`) never matches.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hostnameStr` | in | `const char *` | NUL-terminated string, e.g. `"192.168.1.10"`. Non-`NULL`. |
| `sanIP` | in | `const uint8_t *` | SAN value. Non-`NULL`. |
| `sanIPLen` | in | `uint32_t` | SAN length; only `4` can match |

**Returns:** `true` if `hostnameStr` is a valid IPv4 literal equal to `sanIP`.

---

<a id="ssfx509checkskidakid"></a>

### [↑](#functions-verify) [`bool SSFX509CheckSKIDAKID()`](#functions-verify)

```c
bool SSFX509CheckSKIDAKID(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer);
```

RFC 5280 §4.2.1.1: if `cert` has an AKID and `issuer` an SKID, they must be equal.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed subordinate. Non-`NULL`. |
| `issuer` | in | `const SSFX509Cert_t *` | Parsed issuer. Non-`NULL`. |

**Returns:** `false` only if both are present and differ.
