# ssfx509 — X.509 Certificate Parser, Generator, and Chain Verifier

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

X.509 v3 certificate support per RFC 5280, built on [`ssfasn1`](ssfasn1.md):

- A **zero-copy parser** that decodes a DER certificate into an [`SSFX509Cert_t`](#type-cert)
  whose pointer fields reference the caller's DER buffer. Extracts the common Distinguished Name
  attributes, validity window, SubjectPublicKeyInfo, and the extensions a TLS client needs
  (Basic Constraints, Key Usage, Extended Key Usage, Subject Alternative Name, Subject / Authority
  Key Identifier, Name Constraints).
- A **certificate generator** that encodes a TBSCertificate and a complete Certificate from an
  [`SSFX509GenParams_t`](#type-genparams) using the measure-then-write pattern, for self-signed
  device certificates, test fixtures, and small embedded CAs.
- A **CSR generator** that encodes a PKCS#10 CertificationRequest (RFC 2986) for an EC key from
  an [`SSFX509CSRParams_t`](#type-csrparams), signed the same way, e.g. for AWS IoT
  `CreateCertificateFromCsr`.
- A **chain verifier** that checks signatures (ECDSA P-256 / P-384, RSA PKCS#1 v1.5 and RSA-PSS,
  Ed25519, HSS / LMS per RFC 9802, ML-DSA per RFC 9881), validity periods, CA constraints, path length, Key Usage, Extended Key Usage, Name
  Constraints, SKID / AKID consistency, unrecognized critical extensions, and the leaf's SAN
  against a hostname or IPv4 address, anchoring the chain in a caller-supplied trust store.
- A **public key file decoder** ("PUBLIC KEY" PEM or DER SubjectPublicKeyInfo) whose keys verify
  signatures without a certificate.

[Dependencies](#dependencies) | [Limitations](#limitations) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfasn1`](ssfasn1.md) — DER decoding and encoding
- [`ssfstr`](ssfstr.md) — bounded C-string length for every name the API receives as a string
- [`ssfutf8`](ssfutf8.md) — checks that every generated Name value is well-formed UTF-8
- [`ssfsha2`](../_crypto/ssfsha2.md) — SHA-256 / SHA-384 / SHA-512 TBS digests for signature verification
- [`ssfecdsa`](../_crypto/ssfecdsa.md) — ECDSA signature verification over P-256 / P-384
- [`ssfrsa`](../_crypto/ssfrsa.md) — RSA PKCS#1 v1.5 and RSA-PSS signature verification; an
  ECC-only build may disable every RSA key size
- [`ssfed25519`](../_crypto/ssfed25519.md) — Ed25519 signature verification
- [`ssflms`](../_crypto/ssflms.md) — HSS / LMS signature verification (RFC 9802), compiled in
  when at least one LMS hash family is enabled
- [`ssfmldsa`](../_crypto/ssfmldsa.md) — ML-DSA signature verification (RFC 9881), compiled in
  when at least one ML-DSA parameter set is enabled
- [`ssfpem`](ssfpem.md) — PEM armor for [public key files](#ssfx509decodepubkeypem)
- [`ssftls`](../_crypto/ssftls.md) — trace callback type and `SSF_TLS_TRACE_CERT_*` macros used
  to report verification diagnostics

<a id="limitations"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Limitations

- **DER only, bounded size.** Certificates larger than
  [`SSF_X509_CONFIG_MAX_CERT_SIZE`](#cfg-max-cert-size) cannot be generated; both the measuring
  and the writing call of each encoder return `0`. The parser itself is zero-copy and reads any
  length the caller presents.
- **Generation input bounds.** The encoders refuse, with `0` from both passes, any Distinguished
  Name attribute over its RFC 5280 Appendix A upper bound (CN, O, OU 64 characters; ST, L 128;
  C exactly 2), any `dNSName` over 253 octets, and any key identifier over 64 octets (the longest
  RFC 7093 method, SHA-512). Values are emitted as `UTF8String`, except `countryName`, which is
  a `PrintableString` (RFC 5280 Appendix A).
  **Name values must be well-formed UTF-8** (RFC 3629, checked with
  [`SSFUTF8IsValid()`](ssfutf8.md#ssfutf8isvalid)): a stray continuation byte, an overlong
  form, a surrogate (U+D800..U+DFFF), a value above U+10FFFF, or a multi-byte character cut off
  by the terminating NUL is refused with `0` from both passes, in certificates and CSRs alike,
  so the encoders never emit a `UTF8String` that strict parsers reject. Device data such as a
  serial number or thing name is therefore a data error to report, not a value to pass through.
  The bounds count bytes, not characters: a CN of 64 two-byte characters (128 bytes) is
  refused, which is stricter than RFC 5280's character count and never non-conforming.
  The parser does not check UTF-8: parsed name fields are the certificate's bytes as given.
  String lengths are measured with a bounded scan of at most the limit plus one byte, so an
  over-long or unterminated value is refused without reading past its bound; the same bound caps
  the `hostnameStr` scan in [`SSFX509VerifyChain()`](#ssfx509verifychain), where a hostname over
  253 characters simply never matches.
- **Distinguished Names.** Only CN, O, OU, C, ST, and L are extracted into named fields. When an
  attribute repeats, the last occurrence wins. Attributes whose value is not one of the six
  DirectoryString types (for example an INTEGER `serialNumber`) are skipped rather than failing
  the parse. The raw DER of the whole Name is always retained in `raw` / `rawLen`, and the
  verifier compares issuer / subject names byte-for-byte on that raw DER.
- **Subject Alternative Names.** Up to [`SSF_X509_CONFIG_MAX_SAN_ENTRIES`](#cfg-max-san-entries)
  GeneralName entries of any type are retained with their tag number in `type`; a certificate
  with more fails to parse, because a dropped SAN would escape the Name Constraints check
  (AUDIT X509-16). Only `dNSName` (`SSF_X509_SAN_DNS`) and `iPAddress` (`SSF_X509_SAN_IP`)
  are interpreted by hostname matching and Name Constraints. `iPAddress` matching is IPv4 only.
- **Extensions.** Up to [`SSF_X509_CONFIG_MAX_EXTENSIONS`](#cfg-max-extensions) raw extensions are
  retained in `exts[]`; a certificate with more fails to parse. Authority Key Identifier is read
  only in its `keyIdentifier [0]` form. Extended Key Usage is reduced to four flags:
  `id-kp-serverAuth`, `id-kp-clientAuth`, `id-kp-codeSigning`, and `anyExtendedKeyUsage`, the
  last of which satisfies whichever purpose the verifier is checking per RFC 5280 §4.2.1.12. Name
  Constraints are
  read from every certificate but enforced only from intermediates and the trust anchor, and
  only `dNSName` and `iPAddress` subtrees are enforced, up to
  [`SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS`](#cfg-max-name-constraints) permitted and the same
  number of excluded. A constraint on any other name form (`directoryName`, `rfc822Name`, URI,
  `otherName`, and so on) is recorded but not enforced, so, as RFC 5280 §4.2.1.10 allows, a
  subordinate certificate carrying an instance of that form is rejected: a non-empty subject DN
  is a `directoryName` instance, and an `rfc822Name` SAN or an `emailAddress` subject attribute
  is an `rfc822Name` instance. In practice a CA with a `directoryName` constraint therefore
  cannot issue certificates that have a subject. A `dNSName` constraint may use the leading-dot form (`.example.com`),
  which matches proper subdomains only, in line with OpenSSL, NSS, and Go. An `iPAddress`
  subtree is matched by address family: a 16-byte (IPv6) permitted subtree never matches a
  4-byte SAN, so a CA that permits only IPv6 space rejects every IPv4 `iPAddress` SAN while
  leaving `dNSName` SANs unconstrained, and a 16-byte excluded subtree never excludes an IPv4
  SAN. Only 8-byte IPv4 address-and-mask subtrees are evaluated. An excluded subtree that cannot
  be evaluated rejects every SAN it could cover: a 16- or 32-byte (IPv6) exclusion rejects every
  non-IPv4 `iPAddress` SAN, and an exclusion of any other length rejects every `iPAddress` SAN
  (AUDIT X509-18).
- **Not implemented.** Certificate revocation (CRL / OCSP), certificate policies and policy
  mappings, inhibit-anyPolicy, `issuerUniqueID` / `subjectUniqueID` (skipped), `otherName` /
  `rfc822Name` / URI SANs, IPv6 SANs and IPv6 Name Constraints, and Public Suffix List awareness
  for wildcard matching.
- **Server-authentication oriented.** [`SSFX509VerifyChain()`](#ssfx509verifychain) requires a
  hostname and, when the leaf carries an Extended Key Usage extension, requires it to include
  `serverAuth`. Verifying client certificates needs a caller-side check on `ekuClientAuth`
  instead.
- **Time.** Validity times are decoded by [`ssfasn1`](ssfasn1.md) into Unix seconds from either
  `UTCTime` or `GeneralizedTime`; the 1970 epoch is the floor. Any valid time after 2199,
  including RFC 5280's `99991231235959Z` "no expiry" convention, decodes to
  `SSF_ASN1_TIME_FAR_FUTURE` (see [`ssfasn1`](ssfasn1.md#ssfasn1decgettime)): a `notAfter` that
  far out never expires, and a `notBefore` that far out is never yet valid. The generator emits
  `UTCTime` only, so a `notBefore` or `notAfter` later than `2049-12-31T23:59:59Z` cannot be
  encoded and both encoder passes return `false`.

<a id="notes"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Notes

- **The parser is zero-copy.** Every pointer in [`SSFX509Cert_t`](#type-cert) points into the
  DER buffer passed to [`SSFX509Parse()`](#ssfx509parse). The buffer must outlive the parsed
  structure and must not be modified while it is in use. The struct itself is large (several
  hundred bytes, scaling with the SAN / extension / Name Constraints limits); allocate it
  statically or on a stack you have sized for it.
- **Parse is strict about DER but lenient about content.** Any structural DER error (bad tags,
  truncated lengths, non-minimal INTEGER, malformed serial number, missing mandatory field, a
  SAN GeneralName whose declared length overruns the extension) returns `false`, as does a
  version field above v3 or more extensions than
  [`SSF_X509_CONFIG_MAX_EXTENSIONS`](#cfg-max-extensions), since an extension that could not be
  retained would escape the critical-extension and duplicate checks. Trailing data is rejected
  everywhere: after the signature, after the certificate (so `derLen` must be exactly the
  certificate's length), after the TBS fields, after the Extensions SEQUENCE, after an
  extension's value, and after a recognized extension's decoded body. Inside the TBS the
  structures are also closed (AUDIT X509-19): nothing may follow `notAfter` in Validity, the
  subjectPublicKey BIT STRING, the key algorithm's single parameter (curve OID, RSA NULL or
  RSA-PSS parameters), or an attribute value in a Name; an Authority Key Identifier holds only
  `[0]`, `[1]`, `[2]` in that order; every Extended Key Usage element must be an OID; a Name
  Constraints GeneralSubtree carries no `minimum` or `maximum`; and an explicit `[0]` version of
  v1, a DEFAULT value DER omits, is rejected. Extensions in a v1 or v2
  certificate are rejected. A SAN entry must be a context-specific GeneralName choice `[0]`..`[8]`,
  constructed exactly for `otherName`, `x400Address`, `directoryName` and `ediPartyName`; any
  other element fails the parse. Unknown extensions and unknown SAN types are retained without
  interpretation rather than rejected; policy decisions
  are left to [`SSFX509VerifyChain()`](#ssfx509verifychain). Two values are normalized at parse
  time: a `dNSName` SAN that is empty or contains a NUL byte is dropped, because no hostname can
  match it safely, and a `pathLenConstraint` above 127 is clamped to 127 so it stays a constraint.
  A `pathLenConstraint` that is not a valid unsigned INTEGER, or any data after it or after the
  Basic Constraints SEQUENCE, fails the parse, and an RSA-PSS
  `saltLength` that is not one fails verification. Likewise, an extension's `critical` flag, the
  Basic Constraints `cA` flag, the Authority Key Identifier `keyIdentifier`, or the EC curve OID
  that is present but does not decode fails the parse rather than reading as absent or false.
  A public key or signature BIT STRING with a nonzero unused-bit count fails the parse, and a
  Key Usage BIT STRING whose padding bits are set is malformed, so it carries no key usage bits.
  A recognized extension whose body is not the structure RFC 5280 defines (for example a Basic
  Constraints value that is not a SEQUENCE) does not fail the parse; the extension's `has*` flag
  is set and its decoded fields keep their fail-closed defaults, so such a certificate cannot act
  as a CA, carries no key usage bits, no key purposes, no SANs, and no key identifier.
  Name Constraints are the exception, because "no constraints" is not a fail-closed default: a
  Name Constraints value that is not exactly one non-empty SEQUENCE of an optional non-empty
  `[0]` followed by an optional non-empty `[1]`, or whose GeneralSubtree or GeneralName does not
  decode, fails the parse. GeneralName forms other than `dNSName` and `iPAddress` are still
  skipped (not enforced).
- **Serial numbers** must be 1–20 bytes and non-negative (RFC 5280 §4.1.2.2). A zero serial is
  accepted, as the RFC asks verifiers to tolerate it.
- **Signature algorithm consistency.** Both the TBS `signature` AlgorithmIdentifier and the outer
  `signatureAlgorithm` are captured, OID and raw parameters (`sigAlgOidRaw` / `sigAlgParams`
  and `outerSigAlgOidRaw` / `outerSigAlgParams`). The chain verifier rejects certificates where
  either part differs (RFC 5280 §4.1.1.2 and §4.1.2.3); only the TBS copy is covered by the
  signature, so the outer copy is never used for verification decisions. The signature algorithm
  must also match the signing key's algorithm: ECDSA needs an `id-ecPublicKey` key, RSA PKCS#1
  v1.5 an `rsaEncryption` key, RSA-PSS an `rsaEncryption` or `id-RSASSA-PSS` key, and Ed25519 an
  `id-Ed25519` key; ECDSA and Ed25519 algorithm parameters must be absent (RFC 5758 §3.2,
  RFC 8410 §3), so a NULL there fails verification. RSA PKCS#1 v1.5 parameters
  (`rsaEncryption` and `sha256/384/512WithRSAEncryption`) must be NULL (RFC 4055 §5) or
  absent, which some signers write; anything else fails verification.
- **Trust anchors.** An anchor's own Basic Constraints and Key Usage are not checked (RFC 5280
  leaves anchor constraints to policy), so put only CA certificates in the trust store. A copy of
  an anchor sent in the chain, as many TLS servers send the root, is never on the path (the path
  ends at the certificate the anchor issued), so it is neither checked nor counted against the
  anchor's `pathLenConstraint`.
- **Chain layout and path building.** `chainDer[0]` is the leaf; the other entries are candidate
  issuers in any order, and extraneous ones are allowed (RFC 8446 §4.4.2): a cross-signed copy of
  the root, an unrelated CA, a duplicate, or one that does not parse. The verifier builds the
  path from the leaf. At each step, if a trust anchor issued the current certificate the path is
  complete; otherwise it takes the first unused certificate whose subject is the current
  issuer, whose SKID agrees with the current AKID when both are present, that passes its own
  checks (v3, matching signature algorithms, validity), and whose key verifies the signature.
  Each certificate is used at most once, so a loop ends. There is no backtracking past a
  completed step: a step that has more than one valid issuer takes the first, and a chain that
  only some other choice could complete fails. Certificates not on the path are never checked,
  so an expired or constrained extra certificate does no harm. A self-signed leaf is verified by
  passing it as a one-element chain **and** as a trust anchor.
- **Verification order.** The verifier runs these checks in this order and stops at the first
  failure: (1) the leaf parses, is v3, its TBS and outer signature algorithm identifiers agree,
  parameters included (§4.1.1.2), and it is within its validity window at `nowUnixSec`. (2) The
  path is built (see **Chain layout and path building**): each added issuer passes the same
  checks, names the current certificate's issuer as its subject (§6.1.3 (a)(4)), agrees on AKID /
  SKID, and verifies its signature. A trust anchor completes the path when its subject matches
  the current issuer, it is valid at `nowUnixSec`, its SKID agrees with the AKID when both are
  present, and its key verifies the signature (that anchor's path length and Name Constraints are
  enforced below; other anchors that merely share its subject name, as during a root key
  rollover, play no part). (3) Every intermediate on the path asserts `cA = TRUE` in Basic
  Constraints, includes `keyCertSign` if Key Usage is present, and is within its own path length;
  the path is within the anchor's path length (§6.1.4 (h), (k)). (4) The anchor's Name
  Constraints are satisfied by every path cert (§6.1.4 (g)). (5) If the leaf has Extended Key
  Usage it includes the purpose's key purpose (`serverAuth` or `codeSigning`) or
  `anyExtendedKeyUsage`; for code signing, a leaf Key Usage,
  when present, includes `digitalSignature` or `nonRepudiation`. (6) The Name Constraints of every
  intermediate on the path are satisfied by its subordinates. (7) No path cert carries a critical
  extension outside the recognized set (Basic Constraints, Key Usage, SAN, SKID, AKID, EKU, Name
  Constraints). (8) For server authentication, the hostname matches a `dNSName` or `iPAddress`
  SAN of the leaf.
- **Hostname matching** (RFC 6125 §6.4.3) is case-insensitive and exact against each `dNSName`. A
  single leading `*.` wildcard label is honored only when the hostname's leftmost label is
  non-empty and the base domain after `*.` contains at least one interior `.` (so `*.example.com`
  matches `www.example.com`, but matches neither `.example.com` nor, for `*.com`, anything). A
  hostname written as a dotted-decimal IPv4 address is matched against 4-byte `iPAddress` SANs
  only, never against `dNSName` SANs (RFC 9525 §6.3), so a `dNSName` of `8.8.8.8` or `*.0.0.1`
  cannot satisfy it. An octet with a leading zero (`010.0.0.1`, `10.0.0.01`) is rejected, because
  the C library's `inet_aton` reads it as octal (`010.0.0.1` is `8.0.0.1` there); such a hostname,
  like any hostname of only digits and dots that is not a canonical IPv4 address, matches no SAN
  (AUDIT X509-17). A hostname containing `:` (an IPv6 literal, not supported) matches no SAN. A
  trailing dot is not stripped, so `host.example.com.` never matches. The Common Name is never
  consulted. `hostname` must be non-empty; an empty string is a precondition violation and
  asserts.
- **Signature verification** derives the hash from the signature algorithm OID and the key type
  / curve from the **issuer's** SubjectPublicKeyInfo, so `ecdsa-with-SHA256` over a P-384 key
  (RFC 5758 §3.2) verifies correctly. The reverse, a hash longer than the key's curve order such as
  `ecdsa-with-SHA384` over a P-256 key, is truncated to the leftmost order-size bytes by
  [`ssfecdsa`](../_crypto/ssfecdsa.md) as RFC 5758 §3.2 specifies, and verifies too. Supported
  pairings: `ecdsa-with-SHA256` and `ecdsa-with-SHA384` with P-256 or P-384 keys
  (only curves enabled by `SSF_EC_CONFIG_ENABLE_P256` / `_P384`; a key on a curve compiled out of
  the build is treated as unsupported and verification returns `false`);
  `sha256WithRSAEncryption`, `sha384WithRSAEncryption`, `sha512WithRSAEncryption`; plain
  `rsaEncryption` when a separate digest algorithm names the hash, as CMS allows (RFC 3370);
  `id-RSASSA-PSS` with SHA-256, SHA-384, or SHA-512 parameters (the RSA pairings only when
  [`ssfrsa`](../_crypto/ssfrsa.md) enables at least one key size and the scheme,
  `SSF_RSA_CONFIG_ENABLE_PKCS1_V15` / `_PSS`; otherwise they are treated as unsupported and
  verification returns `false`); `id-Ed25519`, which when a
  digest algorithm is given accepts only SHA-512 (RFC 8419); `id-alg-hss-lms-hashsig`
  (HSS / LMS, see below); and `id-ml-dsa-44` / `-65` / `-87` (ML-DSA, see below). A digest algorithm given alongside
  any algorithm that already implies its hash must agree with it. Any other algorithm fails
  verification. All of this is [`SSFX509VerifySignature()`](#ssfx509verifysignature);
  [`SSFX509VerifyCertSignature()`](#ssfx509verifycertsignature) is that function applied to a
  certificate's own TBS and signature. RSA-PSS is
  verified with the `saltLength` declared in the certificate's PSS parameters, or 20 when the
  field is absent, since RFC 4055 declares `DEFAULT 20` and DER omits default values (OpenSSL
  writes salt-20 certificates this way). Salt lengths above the hash length are rejected. The
  parameters are parsed strictly and fail verification unless they are one SEQUENCE with, in
  order: `hashAlgorithm` SHA-256, SHA-384 or SHA-512 (NULL or absent parameters); a
  `maskGenAlgorithm` of MGF1 over that same hash; an optional valid `saltLength`; an optional
  `trailerField` of 1; and nothing else. Because `hashAlgorithm` and `maskGenAlgorithm` default
  to SHA-1 and MGF1-SHA-1 in RFC 4055, which this module does not support, absent parameters, or
  parameters that omit either field, fail to verify; no other hash is ever substituted.
- **HSS / LMS (RFC 9802).** `id-alg-hss-lms-hashsig` (1.2.840.113549.1.9.16.3.17) names both
  the key and the signature algorithm. The key's BIT STRING holds the raw HSS public key (`L`,
  then the top LMS public key) and the signature's the raw HSS signature, which
  [`ssflms`](../_crypto/ssflms.md) verifies over the whole TBS (or `data`), with no pre-hash. A
  signature verifies only if the key's algorithm is the same OID and the signature
  AlgorithmIdentifier has no parameters (NULL is refused, as RFC 9802 requires them absent). A
  digest algorithm given alongside it (CMS, RFC 9708) must be the tree's hash: `id-sha256` for
  the SHA-256 families, `id-shake256` for the SHAKE families, read from the key's LMS typecode.
  Which families, and how many HSS levels, are accepted follows
  [`ssflms`'s configuration](../_crypto/ssflms.md#configuration); with every family off the OID
  is treated as unsupported and ssflms is not linked. Two RFC 9802 rules are not checked, as for
  the other key types: the key usage bits a certificate with an HSS key may carry (an issuer's
  rule; chain verification still requires `keyCertSign` of every CA), and the key
  AlgorithmIdentifier's parameters, which the parser skips without recording them, as for
  Ed25519. XMSS / XMSS^MT keys are not supported.
- **ML-DSA (RFC 9881).** `id-ml-dsa-44`, `id-ml-dsa-65` and `id-ml-dsa-87`
  (2.16.840.1.101.3.4.3.17, .18 and .19) each name both the key and the signature algorithm of
  one FIPS 204 parameter set. The key's BIT STRING holds the raw public key (1312, 1952 or 2592
  bytes) and the signature's the raw signature (2420, 3309 or 4627 bytes), which
  [`ssfmldsa`](../_crypto/ssfmldsa.md) verifies over the whole TBS (or `data`) as pure ML-DSA
  with an empty context string; there is no pre-hash, and HashML-DSA (which RFC 9881 forbids in
  certificates) has no OID here. The parameter set is the signature algorithm's, and a
  signature verifies only if the key's algorithm is that same OID (a key labelled with another
  set is refused even when its bytes would fit) and the signature AlgorithmIdentifier has no
  parameters (NULL is refused, as RFC 9881 requires them absent). An issuer and a subject may
  use different sets, or different algorithms altogether. A digest algorithm given alongside it
  (CMS, RFC 9882 Table 1) must be at least as strong as the set: `id-sha512` or `id-shake256`
  for any set, `id-sha384` for ML-DSA-44 and -65, `id-sha256` for ML-DSA-44 only. Which sets are accepted follows
  [`ssfmldsa`'s configuration](../_crypto/ssfmldsa.md#configuration): the OID of a set that is
  off is treated as unsupported, and with every set off ssfmldsa is not linked. Two RFC 9881
  rules are not checked, as for the other key types: the key usage bits a certificate with an
  ML-DSA key may carry (an issuer's rule; chain verification still requires `keyCertSign` of
  every CA), and the key AlgorithmIdentifier's parameters, which the parser skips without
  recording them. The certificates are large (4 to 7.5 KB each); the parser has no size limit
  of its own, but buffers that hold a certificate or a chain must be sized for them.
- **Public key files.** [`SSFX509DecodePubKeyDER()`](#ssfx509decodepubkeyder) and
  [`SSFX509DecodePubKeyPEM()`](#ssfx509decodepubkeypem) read a standalone SubjectPublicKeyInfo
  (`openssl pkey -pubout` writes one; "-----BEGIN PUBLIC KEY-----") with the same parser
  [`SSFX509Parse()`](#ssfx509parse) uses for a certificate's key, into an
  [`SSFX509PubKey_t`](#type-pubkey) that [`SSFX509VerifySignatureKey()`](#ssfx509verifysignaturekey)
  takes. Any key type the verifier supports works this way (RSA, P-256, P-384, Ed25519, HSS,
  ML-DSA).
  Private key files are [`ssfpkey`](ssfpkey.md)'s, for signing.
- **Generation uses measure-then-write.** Call [`SSFX509EncodeTBS()`](#ssfx509encodetbs) or
  [`SSFX509EncodeCert()`](#ssfx509encodecert) with `bufOpt == NULL` to learn the exact size in
  `*lenOut`, then again with a buffer. The usual flow is: encode the TBS, sign those exact bytes with
  [`ssfecdsa`](../_crypto/ssfecdsa.md) / [`ssfrsa`](../_crypto/ssfrsa.md) /
  [`ssfed25519`](../_crypto/ssfed25519.md), then encode the Certificate with that signature.
  `SSFX509EncodeCert()` re-encodes the TBS internally, so the same `params` must be passed to
  both calls. The write pass emits every element directly into the caller's buffer, header first
  using the measured content length, and asserts that the bytes written equal the bytes measured,
  so a `true` return always leaves a complete, well-formed encoding of exactly `*lenOut` bytes.
- **CSR generation.** [`SSFX509EncodeCSRInfo()`](#ssfx509encodecsrinfo) and
  [`SSFX509EncodeCSR()`](#ssfx509encodecsr) follow the same pattern: encode the
  CertificationRequestInfo, hash and sign those exact bytes, then encode the CertificationRequest
  with the signature (the CSRInfo is re-encoded, so pass the same `params`). The output is laid
  out as `openssl req -new` writes it: version 0, the subject in C, ST, L, O, OU, CN order, the
  SubjectPublicKeyInfo, an empty attributes `[0]`, and a signature AlgorithmIdentifier without
  parameters; with RFC 6979 signing (`SSFECDSASign()`) a CSR is byte-identical to one from
  `openssl req -new -sigopt nonce-type:1`. EC keys only: `ecCurveOidRaw` is required, since an
  RSA SubjectPublicKeyInfo needs NULL algorithm parameters this encoder does not write. An
  empty subject (every name field `NULL`) is allowed. The subject follows the generation bounds
  under [Limitations](#limitations): a Common Name is at most 64 characters, so a longer
  identifier, such as a 128-byte AWS IoT thing name, must not go in `cn`. A CSR is public data:
  a failed buffer is not zeroed.
- **Generation parameters.** String fields in [`SSFX509GenName_t`](#type-genname) that are `NULL`
  are omitted from the Name. `sanDNSNames`, `sanIPAddrs`, and the four `nc*` arrays are
  `NULL`-terminated pointer arrays and may themselves be `NULL` when empty. `sanIPAddrs` entries
  are 4-byte IPv4 addresses; `ncPermittedIPs` / `ncExcludedIPs` entries are 8 bytes (address
  followed by mask). The Name Constraints extension is always emitted as critical, as RFC 5280
  requires. `pathLenConstraint = -1` omits the field. Key Usage is emitted as a DER named bit
  list covering both octets of `keyUsageBits` with trailing zero bits trimmed, so every bit
  including `decipherOnly` round-trips through the parser.
- **Trace output.** Verification failures and signature-dispatch decisions are reported through a
  module-wide [`ssftls`](../_crypto/ssftls.md) trace callback installed with
  [`SSFX509SetTraceCtx()`](#ssfx509settracectx) (category `SSF_TLS_TRACE_CERT`, levels `ERROR`
  and `DEBUG`). Messages are compiled in only when
  [`SSF_TLS_CONFIG_ENABLE_TRACE`](../_crypto/ssftls.md#configuration) is `1` (default `0`);
  otherwise `SSFX509SetTraceCtx()` and its static state are compiled out too, and calls to it do
  nothing. When no callback is installed, tracing is a no-op.
  This callback pointer is the module's only static state; set it before concurrent use rather
  than while verifications are in flight.
- **Stack usage is dominated by the chain verifier.** [`SSFX509VerifyChain()`](#ssfx509verifychain)
  holds two parsed certificates on the stack, whatever the chain depth: the one being checked and
  the one that issued or constrains it. Each certificate on the path is parsed again from its DER
  for the checks made after the path is built, which costs about 1% in time for a 3-certificate
  chain. Generation uses no scratch buffers: each nesting level of the encoder adds well under
  200 bytes, and the output goes straight into the caller's buffer. Reduce the chain depth or the
  SAN / extension / Name Constraints limits in [`_opt/ssfx509_opt.h`](../../_opt/ssfx509_opt.h) to
  fit smaller stacks; see the module's footnotes in the [SSF README](../../README.md#codecs).
- **Code not reached by the unit tests, by construction.**
  - The countryName encode failure: the DN encoder validates `c` (exactly two printable
    characters) before encoding it.
  - The over-length hostname check in the internal hostname matcher: chain verification
    treats a hostname longer than 253 characters as non-DNS, so it fails closed on the IP
    path and never reaches the matcher.
  - Most child-failure returns in the certificate encoder: every level measures its children
    and rejects a short buffer before writing, so a child can fail only on an internal
    constant OID or a length near 4 GB.
  - The chain verifier's certificate re-parse failure, which fires only if a certificate that
    already parsed fails to parse again.

<a id="configuration"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Configuration

Options live in [`_opt/ssfx509_opt.h`](../../_opt/ssfx509_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="cfg-max-cert-size"></a>`SSF_X509_CONFIG_MAX_CERT_SIZE` | `4096` | Largest DER TBSCertificate, Certificate, CertificationRequestInfo or CertificationRequest [`SSFX509EncodeTBS()`](#ssfx509encodetbs) / [`SSFX509EncodeCert()`](#ssfx509encodecert) / [`SSFX509EncodeCSRInfo()`](#ssfx509encodecsrinfo) / [`SSFX509EncodeCSR()`](#ssfx509encodecsr) will produce. Both the measuring and the writing call return `false` when the result would exceed it. No buffers are sized from it. |
| <a id="cfg-max-chain-depth"></a>`SSF_X509_CONFIG_MAX_CHAIN_DEPTH` | `6` | Maximum `chainLen` accepted by [`SSFX509VerifyChain()`](#ssfx509verifychain) (leaf plus intermediates, plus any root sent). The default covers a leaf, two intermediates, a cross-signed root and the root. Also the [`ssftlsc`](../../_net/ssftlsc.h) chain limit: a server's certificates past it are dropped, and a resulting verification failure is traced as a truncation. Costs 2 bytes of stack per certificate; the verifier parses at most two at a time. With [`ssfcms`](../_crypto/ssfcms.md) it must be at least `SSF_CMS_CONFIG_MAX_CERTS + 1`, which `ssfcms.c` enforces. Must be 1 to 255 (chain lengths and path indexes are `uint8_t`), enforced by `ssfx509.c`. Can be set on the compiler command line (`-DSSF_X509_CONFIG_MAX_CHAIN_DEPTH=10u`); every file that includes the SSF headers must then see the same value. |
| <a id="cfg-max-extensions"></a>`SSF_X509_CONFIG_MAX_EXTENSIONS` | `16` | Number of extension records retained in `SSFX509Cert_t.exts[]`. A certificate with more extensions fails to parse, so the critical-extension and duplicate checks always see every extension. Raise it if a deployment's certificates legitimately carry more. |
| <a id="cfg-max-name-constraints"></a>`SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS` | `8` | Number of `dNSName` / `iPAddress` permitted subtrees and, separately, excluded subtrees retained per CA certificate. A certificate with more fails to parse, because dropping an exclusion would loosen the constraint. Raise it if a deployment's CAs legitimately carry more. |
| <a id="cfg-max-san-entries"></a>`SSF_X509_CONFIG_MAX_SAN_ENTRIES` | `8` | Number of Subject Alternative Name entries retained in `SSFX509Cert_t.san[]`. A certificate with more fails to parse, because a dropped SAN would escape the Name Constraints check. Raise it if a deployment's certificates legitimately carry more. |
| <a id="cfg-rsa-min-bits"></a>`SSF_X509_CONFIG_RSA_MIN_BITS` | `2048` | Smallest RSA modulus, in bits, accepted for any RSA key used to verify a signature (certificate signatures, chains, CMS signers). Smaller keys are refused even when the signature is mathematically valid, because keys that short can be factored; keys whose public exponent is even or below 3 are refused too. Must be `>= 1024`; lower it to `1024` only to interoperate with legacy certificates you trust. |

The unit-test entry point is gated by `SSF_CONFIG_X509_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 15.7–16.5 KB | — | 5.8–10.0 KB | — |

- **Peak Stack:** chain verification holds two parsed certificates, whose size follows [`SSF_X509_CONFIG_MAX_EXTENSIONS`](#configuration), `MAX_SAN_ENTRIES` and `MAX_NAME_CONSTRAINTS`, plus the signature check, which follows the largest RSA key size enabled in ssfrsa and P-384 in ssfec. Min: P-256, RSA-2048 and ML-DSA-44 only, 8 extensions, 1 SAN entry, 1 name constraint; the ML-DSA check is the deepest there (with every ML-DSA set off the minimum is 3.7 KB). Max: every RSA size and P-384, the default limits; the RSA check is the deepest, above ML-DSA-87's.
- **Flash:** 15.7 KB at the minimum, 16.5 KB with RSA-3072/4096, P-384, every ML-DSA set and the
  larger limits. ML-DSA verification and its six helpers are 0.5 KB of that, plus
  [`ssfmldsa`](../_crypto/ssfmldsa.md#resources) itself. HSS / LMS
  verification and the public key file decoder add about 0.7 KB to these figures, plus
  [`ssflms`](../_crypto/ssflms.md#resources) itself; the HSS check's stack (ssflms's, at most
  1.3 KB) is below the RSA and ECDSA checks beside it, so it does not raise the peak.
- **Debug:** `SSF_TLS_CONFIG_ENABLE_TRACE` `1` adds three pointers of static RAM; it is off in every measured configuration.

<a id="api-summary"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) API Summary

<!-- doccheck: include ssfx509.h ssfsha2.h ssfecdsa.h ssfpem.h ssfpkey.h ssftls.h string.h stdio.h -->

### Constants

**SAN entry types** (GeneralName tag numbers, stored in `SSFX509SAN_t.type` and
`SSFX509NameConstraint_t.type`):

| Symbol | Value | GeneralName |
|--------|------:|-------------|
| `SSF_X509_SAN_DNS` | `2` | `dNSName` |
| `SSF_X509_SAN_IP` | `7` | `iPAddress` |

**Key Usage bits** (RFC 5280 §4.2.1.3; bit 0 of the BIT STRING is the MSB of `keyUsageBits`):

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
| <a id="type-name"></a>`SSFX509Name_t` | Struct | Parsed Distinguished Name: pointer / length pairs for `cn`, `o`, `ou`, `c`, `st`, `l` (each `NULL` / `0` when absent) plus `raw` / `rawLen`, the DER of the entire Name SEQUENCE. |
| <a id="type-ext"></a>`SSFX509Ext_t` | Struct | One raw extension: `oidRaw` / `oidRawLen` (OID body bytes), `critical`, and `value` / `valueLen` (the OCTET STRING contents). |
| <a id="type-san"></a>`SSFX509SAN_t` | Struct | One SAN entry: `type` (GeneralName tag number) and `val` / `valLen` (the entry's content bytes; a DNS name is **not** null-terminated). |
| <a id="type-nc"></a>`SSFX509NameConstraint_t` | Struct | One Name Constraints subtree: `type` is `SSF_X509_SAN_DNS` (`val` is a DNS suffix) or `SSF_X509_SAN_IP` (`val` is 8 bytes: IPv4 address then mask; IPv6-sized 16 / 32-byte values are kept as parsed and are handled as described in [Limitations](#limitations)). |
| <a id="type-cert"></a>`SSFX509Cert_t` | Struct | Parsed certificate. `version` (`0` = v1, `2` = v3); `serial`; TBS and outer signature algorithm OIDs plus their raw parameters (`sigAlgParams`, `outerSigAlgParams`); `issuer` / `subject` names; `notBefore` / `notAfter` in Unix seconds; `pubKeyAlgOidRaw`, `pubKey` / `pubKeyLen` / `pubKeyUnusedBits`, `ecCurveOidRaw`; `exts[]` / `extsLen`; decoded flags `hasBasicConstraints`, `isCA`, `pathLenConstraint` (`-1` = absent), `hasKeyUsage`, `keyUsageBits`, `hasExtKeyUsage`, `ekuServerAuth`, `ekuClientAuth`, `ekuCodeSigning`, `ekuAnyPurpose`; `san[]` / `sanLen`; `skid`, `akid`; `hasNameConstraints` with `permittedSubtrees[]` / `excludedSubtrees[]`; `tbsRaw` / `tbsRawLen` (bytes the signature covers); `signature` / `signatureLen` / `signatureUnusedBits`. All pointers reference the source DER buffer. |
| <a id="type-pubkey"></a>`SSFX509PubKey_t` | Struct | A public key alone, as [`SSFX509DecodePubKeyDER()`](#ssfx509decodepubkeyder) / [`PEM()`](#ssfx509decodepubkeypem) return it: `algOidRaw` / `algOidRawLen` (algorithm OID body), `ecCurveOidRaw` / `ecCurveOidRawLen` (EC curve OID body, `NULL` / `0` for other keys), `pubKey` / `pubKeyLen` (BIT STRING contents). Pointers reference the decoded DER. |
| <a id="type-genname"></a>`SSFX509GenName_t` | Struct | Name attributes for generation as null-terminated strings: `cn`, `o`, `ou`, `c`, `st`, `l`. `NULL` omits the attribute. |
| <a id="type-csrparams"></a>`SSFX509CSRParams_t` | Struct | Everything needed to build a CSR: `subject`, signature algorithm OID `sigAlgOidRaw` / `sigAlgOidRawLen`, public key algorithm OID `pubKeyAlgOidRaw` / `pubKeyAlgOidRawLen`, EC curve OID `ecCurveOidRaw` / `ecCurveOidRawLen`, and the uncompressed point `pubKey` / `pubKeyLen`. All pointers and lengths are required. |
| <a id="type-genparams"></a>`SSFX509GenParams_t` | Struct | Everything needed to build a certificate: `version` (`0` or `2`), `serial` / `serialLen` (an unsigned big-endian magnitude, written as a positive DER INTEGER), signature algorithm OID and optional parameters, `issuer` / `subject`, `notBefore` / `notAfter`, public key algorithm OID, optional EC curve OID, `pubKey` / `pubKeyLen`; extension controls `addBasicConstraints` / `isCA` / `pathLenConstraint`, `addKeyUsage` / `keyUsageBits`, `addExtKeyUsage` / `ekuServerAuth` / `ekuClientAuth` / `ekuCodeSigning`, `sanDNSNames` / `sanIPAddrs`, `skid` / `skidLen`, `akid` / `akidLen`, one optional raw extension (`addRawExt`, `rawExtOid*`, `rawExtValue*`, `rawExtCritical`), and Name Constraints (`addNameConstraints`, `ncPermittedDNS`, `ncPermittedIPs`, `ncExcludedDNS`, `ncExcludedIPs`). |

<a id="functions-parse"></a>

### Parsing and Inspection

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-parse) | [`bool SSFX509Parse(der, derLen, cert)`](#ssfx509parse) | Zero-copy parse of a DER certificate |
| [e.g.](#ex-parse) | [`bool SSFX509IsValid(cert, nowUnixSec)`](#ssfx509isvalid) | `notBefore <= now <= notAfter` |
| | [`bool SSFX509IsKeyRSA(cert)`](#ssfx509is-helpers) | Public key algorithm is `rsaEncryption` |
| | [`bool SSFX509IsKeyP256(cert)`](#ssfx509is-helpers) | EC public key curve is P-256 |
| | [`bool SSFX509IsKeyP384(cert)`](#ssfx509is-helpers) | EC public key curve is P-384 |
| | [`bool SSFX509IsKeyEd25519(cert)`](#ssfx509is-helpers) | Public key algorithm is `id-Ed25519` |
| | [`bool SSFX509IsSigECDSASHA256(cert)`](#ssfx509is-helpers) | Signature algorithm is `ecdsa-with-SHA256` |
| | [`bool SSFX509IsSigECDSASHA384(cert)`](#ssfx509is-helpers) | Signature algorithm is `ecdsa-with-SHA384` |
| | [`bool SSFX509IsSigRSAPSSSHA256(cert)`](#ssfx509is-helpers) | Signature algorithm is `id-RSASSA-PSS` with SHA-256 parameters (see note) |
| | [`bool SSFX509IsSigRSAPSSSHA384(cert)`](#ssfx509is-helpers) | Signature algorithm is `id-RSASSA-PSS` with SHA-384 parameters (see note) |
| | [`bool SSFX509IsSigRSAPKCS1SHA256(cert)`](#ssfx509is-helpers) | Signature algorithm is `sha256WithRSAEncryption` |
| | [`bool SSFX509IsSigRSAPKCS1SHA384(cert)`](#ssfx509is-helpers) | Signature algorithm is `sha384WithRSAEncryption` |
| | [`bool SSFX509IsSigRSAPKCS1SHA512(cert)`](#ssfx509is-helpers) | Signature algorithm is `sha512WithRSAEncryption` |
| | [`bool SSFX509IsSigEd25519(cert)`](#ssfx509is-helpers) | Signature algorithm is `id-Ed25519` |
| | [`bool SSFX509IsKeyHSSLMS(cert)`](#ssfx509is-helpers) | Public key algorithm is `id-alg-hss-lms-hashsig` |
| | [`bool SSFX509IsSigHSSLMS(cert)`](#ssfx509is-helpers) | Signature algorithm is `id-alg-hss-lms-hashsig` |
| | [`bool SSFX509IsKeyMLDSA44(cert)`](#ssfx509is-helpers) | Public key algorithm is `id-ml-dsa-44` (also `65`, `87`) |
| | [`bool SSFX509IsSigMLDSA44(cert)`](#ssfx509is-helpers) | Signature algorithm is `id-ml-dsa-44` (also `65`, `87`) |
| [e.g.](#ex-pubkey) | [`bool SSFX509DecodePubKeyDER(der, derLen, keyOut)`](#ssfx509decodepubkeyder) | Decode a DER public key file (SubjectPublicKeyInfo) |
| [e.g.](#ex-pubkey) | [`bool SSFX509DecodePubKeyPEM(pem, pemLen, derBuf, derBufSize, keyOut)`](#ssfx509decodepubkeypem) | Decode a PEM "PUBLIC KEY" file |

<a id="functions-gen"></a>

### Certificate Generation

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-generate) | [`bool SSFX509EncodeTBS(bufOpt, bufOptSize, params, lenOut)`](#ssfx509encodetbs) | Encode a TBSCertificate; `bufOpt == NULL` measures |
| [e.g.](#ex-generate) | [`bool SSFX509EncodeCert(bufOpt, bufOptSize, params, signature, signatureLen, lenOut)`](#ssfx509encodecert) | Encode a complete Certificate around a precomputed signature |
| [e.g.](#ex-csr) | [`bool SSFX509EncodeCSRInfo(bufOpt, bufOptSize, params, lenOut)`](#ssfx509encodecsrinfo) | Encode a CertificationRequestInfo; `bufOpt == NULL` measures |
| [e.g.](#ex-csr) | [`bool SSFX509EncodeCSR(bufOpt, bufOptSize, params, signature, signatureLen, lenOut)`](#ssfx509encodecsr) | Encode a complete CertificationRequest around a precomputed signature |

<a id="functions-verify"></a>

### Verification

| | Function | Description |
|---|----------|-------------|
| | [`bool SSFX509VerifySignature(keyCert, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt, sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, data, dataLen, sig, sigLen)`](#ssfx509verifysignature) | Verify a signature over arbitrary bytes with a certificate's key |
| [e.g.](#ex-pubkey) | [`bool SSFX509VerifySignatureKey(key, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt, sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, data, dataLen, sig, sigLen)`](#ssfx509verifysignaturekey) | The same with a public key alone, such as one from a key file |
| [e.g.](#ex-verify-sig) | [`bool SSFX509VerifyCertSignature(cert, issuer)`](#ssfx509verifycertsignature) | Verify `cert`'s signature with `issuer`'s public key |
| [e.g.](#ex-verify-chain) | [`bool SSFX509VerifyChain(chainDer, chainDerLen, chainLen, trustDer, trustDerLen, trustCount, hostnameStr, nowUnixSec, errOut)`](#ssfx509verifychain) | Full RFC 5280 path validation plus hostname match |
| | [`bool SSFX509VerifyChainPurpose(chainDer, chainDerLen, chainLen, trustDer, trustDerLen, trustCount, purpose, hostnameStrOpt, nowUnixSec, errOut)`](#ssfx509verifychainpurpose) | Path validation for TLS server authentication (with or without a hostname) or code signing |
| | [`bool SSFX509VerifyChainEx(chainDer, chainDerLen, chainLen, trustDer, trustDerLen, trustCount, purpose, hostnameStrOpt, nowUnixSecOpt, errOut)`](#ssfx509verifychainex) | As `SSFX509VerifyChainPurpose()`, with the validity-period checks optional |
| [e.g.](#ex-trace) | [`void SSFX509SetTraceCtx(fnOpt, userCtxOpt)`](#ssfx509settracectx) | Install the diagnostic trace callback |
| | [`bool SSFX509MatchIPAddress(hostnameStr, sanIP, sanIPLen)`](#ssfx509matchipaddress) | Match a dotted-decimal IPv4 string against an `iPAddress` SAN |
| | [`bool SSFX509CheckSKIDAKID(cert, issuer)`](#ssfx509checkskidakid) | AKID / SKID consistency between a cert and its issuer |

<a id="function-reference"></a>

## [↑](#ssfx509--x509-certificate-parser-generator-and-chain-verifier) Function Reference

<a id="ssfx509parse"></a>

### [↑](#functions-parse) [`bool SSFX509Parse()`](#functions-parse)

```c
bool SSFX509Parse(const uint8_t *der, uint32_t derLen, SSFX509Cert_t *cert);
```

Parses a DER-encoded X.509 certificate into `*cert`. The structure is zeroed first
(`pathLenConstraint` is set to `-1`), then filled with pointers into `der`. Decodes the version,
serial number, both signature AlgorithmIdentifiers, issuer and subject Names, validity, the
SubjectPublicKeyInfo (including the EC curve OID when present), the extensions listed in
[Limitations](#limitations), the raw TBS span, and the signature BIT STRING.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in | `const uint8_t *` | DER certificate. Must not be `NULL`. Must remain valid and unmodified while `*cert` is used. |
| `derLen` | in | `uint32_t` | Length of `der` in bytes. |
| `cert` | out | `SSFX509Cert_t *` | Receives the parsed certificate. Must not be `NULL`. |

**Returns:** `true` on success; `false` on any DER structure error, a serial number that is empty,
longer than 20 bytes, or negative, or a missing mandatory field. On `false` the contents of
`*cert` are undefined.

<a id="ex-parse"></a>

```c
void ShowCert(const uint8_t *der, uint32_t derLen, uint64_t nowUnixSec)
{
    SSFX509Cert_t cert;
    uint32_t i;

    if (SSFX509Parse(der, derLen, &cert) && SSFX509IsValid(&cert, nowUnixSec))
    {
        /* cert.subject.cn / cert.subject.cnLen point into der[] */
        if (cert.hasBasicConstraints && cert.isCA) { /* CA certificate */ }
        for (i = 0; i < cert.sanLen; i++)
        {
            if (cert.san[i].type == SSF_X509_SAN_DNS) { /* cert.san[i].val, cert.san[i].valLen */ }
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

Checks the validity window.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed certificate. Must not be `NULL`. |
| `nowUnixSec` | in | `uint64_t` | Current time in Unix seconds. |

**Returns:** `true` if `cert->notBefore <= nowUnixSec <= cert->notAfter`. Both ends are
inclusive per RFC 5280 §4.1.2.5.

---

<a id="ssfx509is-helpers"></a>

### [↑](#functions-parse) OID helpers [`SSFX509Is*()`](#functions-parse)

```c
/* Subject public key: what the certificate certifies */
bool SSFX509IsKeyRSA(const SSFX509Cert_t *cert);             /* pubKeyAlg == rsaEncryption         */
bool SSFX509IsKeyP256(const SSFX509Cert_t *cert);            /* ecCurveOid == secp256r1            */
bool SSFX509IsKeyP384(const SSFX509Cert_t *cert);            /* ecCurveOid == secp384r1            */
bool SSFX509IsKeyEd25519(const SSFX509Cert_t *cert);         /* pubKeyAlg == id-Ed25519            */
bool SSFX509IsKeyHSSLMS(const SSFX509Cert_t *cert);          /* pubKeyAlg == id-alg-hss-lms-hashsig */
bool SSFX509IsKeyMLDSA44(const SSFX509Cert_t *cert);         /* pubKeyAlg == id-ml-dsa-44          */
bool SSFX509IsKeyMLDSA65(const SSFX509Cert_t *cert);         /* pubKeyAlg == id-ml-dsa-65          */
bool SSFX509IsKeyMLDSA87(const SSFX509Cert_t *cert);         /* pubKeyAlg == id-ml-dsa-87          */

/* Signature algorithm: how the issuer signed it */
bool SSFX509IsSigECDSASHA256(const SSFX509Cert_t *cert);     /* sigAlg == ecdsa-with-SHA256        */
bool SSFX509IsSigECDSASHA384(const SSFX509Cert_t *cert);     /* sigAlg == ecdsa-with-SHA384        */
bool SSFX509IsSigRSAPSSSHA256(const SSFX509Cert_t *cert);    /* id-RSASSA-PSS, params name SHA-256 */
bool SSFX509IsSigRSAPSSSHA384(const SSFX509Cert_t *cert);    /* id-RSASSA-PSS, params name SHA-384 */
bool SSFX509IsSigRSAPKCS1SHA256(const SSFX509Cert_t *cert);  /* sigAlg == sha256WithRSAEncryption  */
bool SSFX509IsSigRSAPKCS1SHA384(const SSFX509Cert_t *cert);  /* sigAlg == sha384WithRSAEncryption  */
bool SSFX509IsSigRSAPKCS1SHA512(const SSFX509Cert_t *cert);  /* sigAlg == sha512WithRSAEncryption  */
bool SSFX509IsSigEd25519(const SSFX509Cert_t *cert);         /* sigAlg == id-Ed25519               */
bool SSFX509IsSigHSSLMS(const SSFX509Cert_t *cert);          /* sigAlg == id-alg-hss-lms-hashsig   */
bool SSFX509IsSigMLDSA44(const SSFX509Cert_t *cert);         /* sigAlg == id-ml-dsa-44             */
bool SSFX509IsSigMLDSA65(const SSFX509Cert_t *cert);         /* sigAlg == id-ml-dsa-65             */
bool SSFX509IsSigMLDSA87(const SSFX509Cert_t *cert);         /* sigAlg == id-ml-dsa-87             */
```

Byte-compare one OID field of a parsed certificate against a well-known OID. `IsKey*` test the
subject public key (`IsKeyRSA`, `IsKeyEd25519`, `IsKeyHSSLMS` and `IsKeyMLDSA*` its algorithm, `IsKeyP256` / `IsKeyP384` its EC
curve parameter); `IsSig*` test the TBS signature algorithm, the one the issuer signed with. The
two differ whenever a CA of one key type issues a certificate for another, such as an Ed25519
server key under an ECDSA CA: `IsKeyEd25519` true, `IsSigEd25519` false. `cert` must not be
`NULL`.

**Note:** for RSA-PSS the hash is not in the OID but in `sigAlgParams`.
`SSFX509IsSigRSAPSSSHA256()` and `SSFX509IsSigRSAPSSSHA384()` return `true` only when the signature
algorithm is `id-RSASSA-PSS` and its RSASSA-PSS-params parse with the same rules
[`SSFX509VerifyCertSignature()`](#ssfx509verifycertsignature) uses and name that hash; absent,
malformed or unsupported parameters return `false` from both. When RSA-PSS is compiled out
(`SSF_RSA_CONFIG_ENABLE_PSS` 0), the parameters cannot be decoded and both helpers fall back to
the OID check alone.

**Returns:** `true` if the OID matches (and, for the RSA-PSS helpers, the hash; see note).

---

<a id="ssfx509encodetbs"></a>

### [↑](#functions-gen) [`bool SSFX509EncodeTBS()`](#functions-gen)

```c
bool SSFX509EncodeTBS(uint8_t *bufOpt, uint32_t bufOptSize, const SSFX509GenParams_t *params,
                      uint32_t *lenOut);
```

Encodes a TBSCertificate SEQUENCE from `params`: version (omitted for v1), serial, signature
AlgorithmIdentifier, issuer, validity (UTCTime), subject, SubjectPublicKeyInfo, and, for v3, an
`extensions [3]` block containing whichever of Basic Constraints, Key Usage, Extended Key Usage,
SAN, SKID, AKID, the raw extension, and Name Constraints are enabled in `params`.

`params` must describe a certificate RFC 5280 allows; this function and
[`SSFX509EncodeCert()`](#ssfx509encodecert) treat anything else as a caller error
(`SSF_REQUIRE`), so sanitize externally supplied values before calling. Specifically: `version`
is 0 (v1) or 2 (v3); `skid` and `skidLen` (and `akid` / `akidLen`) are both set or both absent;
`addExtKeyUsage` needs at least one of `ekuServerAuth`, `ekuClientAuth`, `ekuCodeSigning`; a
non-`NULL` `sanDNSNames` or `sanIPAddrs` must hold at least one entry between them, and no
dNSName may be empty; `addNameConstraints` needs at least one non-empty subtree list; and a
`pathLenConstraint` of 0 or more needs `addBasicConstraints` with `isCA`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out (opt) | `uint8_t *` | Output buffer, or `NULL` to measure. |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt` in bytes; must be `0` when `bufOpt` is `NULL`. |
| `params` | in | `const SSFX509GenParams_t *` | Generation parameters. Must not be `NULL`. |
| `lenOut` | out | `uint32_t *` | Receives the bytes written, or the bytes required when measuring; `0` on `false`. Must not be `NULL`. |

**Returns:** `true` with `*lenOut` set on success. `false` if `bufOptSize` is too small, the
encoding would exceed `SSF_X509_CONFIG_MAX_CERT_SIZE`, or an input exceeds one of the generation
bounds listed under [Limitations](#limitations). A `true` return is always the complete encoding;
nothing is written past `bufOptSize` on `false`.

---

<a id="ssfx509encodecert"></a>

### [↑](#functions-gen) [`bool SSFX509EncodeCert()`](#functions-gen)

```c
bool SSFX509EncodeCert(uint8_t *bufOpt, uint32_t bufOptSize, const SSFX509GenParams_t *params,
                       const uint8_t *signature, uint32_t signatureLen, uint32_t *lenOut);
```

Encodes a complete Certificate: `SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`.
The TBS is re-encoded from `params`, the AlgorithmIdentifier is built from `params->sigAlgOidRaw`
and `params->sigAlgParams`, and `signature` is wrapped in a BIT STRING with zero unused bits.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out (opt) | `uint8_t *` | Output buffer, or `NULL` to measure. |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt` in bytes; must be `0` when `bufOpt` is `NULL`. |
| `params` | in | `const SSFX509GenParams_t *` | The same parameters used to encode the signed TBS. Must not be `NULL`. |
| `signature` | in | `const uint8_t *` | Signature over the TBS bytes, already in the algorithm's wire form (DER `ECDSA-Sig-Value` for ECDSA, raw octets for RSA and Ed25519). Must not be `NULL`. |
| `signatureLen` | in | `uint32_t` | Length of `signature`. |
| `lenOut` | out | `uint32_t *` | Receives the bytes written, or the bytes required when measuring; `0` on `false`. Must not be `NULL`. |

**Returns:** `true` with `*lenOut` set on success; `false` if `bufOptSize` is too small, the result
would exceed `SSF_X509_CONFIG_MAX_CERT_SIZE`, or `params` fails a generation bound. A `true`
return is always the complete encoding.

<a id="ex-generate"></a>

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
    { /* params too large for SSF_X509_CONFIG_MAX_CERT_SIZE or over a generation bound */ }

    /* Hash the exact TBS bytes with SHA-256 (matching ecdsa-with-SHA256) and sign the digest;  */
    /* ssfecdsa emits the DER ECDSA-Sig-Value that X.509 expects in signatureValue.             */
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
bool SSFX509EncodeCSRInfo(uint8_t *bufOpt, uint32_t bufOptSize, const SSFX509CSRParams_t *params,
                          uint32_t *lenOut);
```

Encodes the CertificationRequestInfo, the bytes the CSR signature covers:
`SEQUENCE { version 0, subject, subjectPKInfo, attributes [0] }` with no attributes.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out (opt) | `uint8_t *` | Output buffer, or `NULL` to measure. Must not overlap `params->pubKey`. |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt` in bytes; must be `0` when `bufOpt` is `NULL`. |
| `params` | in | `const SSFX509CSRParams_t *` | Subject and EC public key. Must not be `NULL`; every OID and `pubKey` must be non-`NULL` with a non-zero length. |
| `lenOut` | out | `uint32_t *` | Receives the bytes written, or the bytes required when measuring; `0` on `false`. Must not be `NULL`. |

**Returns:** `true` with `*lenOut` set on success; `false` if `bufOptSize` is too small, the result
would exceed `SSF_X509_CONFIG_MAX_CERT_SIZE`, or the subject fails a generation bound.

---

<a id="ssfx509encodecsr"></a>

### [↑](#functions-gen) [`bool SSFX509EncodeCSR()`](#functions-gen)

```c
bool SSFX509EncodeCSR(uint8_t *bufOpt, uint32_t bufOptSize, const SSFX509CSRParams_t *params,
                      const uint8_t *signature, uint32_t signatureLen, uint32_t *lenOut);
```

Encodes a complete CertificationRequest:
`SEQUENCE { certificationRequestInfo, signatureAlgorithm, signature }`. The CSRInfo is
re-encoded from `params`, the AlgorithmIdentifier is `params->sigAlgOidRaw` with no parameters,
and `signature` is wrapped in a BIT STRING with zero unused bits.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOpt` | out (opt) | `uint8_t *` | Output buffer, or `NULL` to measure. Must not overlap `signature` or `params->pubKey`. |
| `bufOptSize` | in | `uint32_t` | Size of `bufOpt` in bytes; must be `0` when `bufOpt` is `NULL`. |
| `params` | in | `const SSFX509CSRParams_t *` | The same parameters used to encode the signed CSRInfo. Must not be `NULL`. |
| `signature` | in | `const uint8_t *` | The DER `ECDSA-Sig-Value` over the CSRInfo bytes, as `SSFECDSASign()` writes it. Must not be `NULL`. |
| `signatureLen` | in | `uint32_t` | Length of `signature`; must not be `0`. |
| `lenOut` | out | `uint32_t *` | Receives the bytes written, or the bytes required when measuring; `0` on `false`. Must not be `NULL`. |

**Returns:** `true` with `*lenOut` set on success; `false` if `bufOptSize` is too small, the result
would exceed `SSF_X509_CONFIG_MAX_CERT_SIZE`, or the subject fails a generation bound.

<a id="ex-csr"></a>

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

Verifies `sig` over `data` with the public key in `keyCert`. The signature algorithm OID selects
the scheme and, where it implies one, the hash; the optional digest algorithm OID supplies the
hash for `rsaEncryption` and must agree with the implied hash everywhere else. This is the
primitive CMS and other detached-signature formats need; the supported pairings are listed under
**Signature verification** in [Notes](#notes). It is
[`SSFX509VerifySignatureKey()`](#ssfx509verifysignaturekey) given `keyCert`'s key.

For RSA (PKCS#1 v1.5 and PSS) the key must also pass a strength policy before the signature is
checked: the modulus must be at least [`SSF_X509_CONFIG_RSA_MIN_BITS`](#cfg-rsa-min-bits) bits
(default 2048) and the public exponent must be odd and at least 3. A key that fails returns
`false` even if the signature would verify: a short key can be factored and an exponent of 1
makes the padded message its own signature. Because certificate, chain and CMS verification all
go through this function, the policy applies to every RSA key they use.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `keyCert` | in | `const SSFX509Cert_t *` | Parsed certificate holding the verifying key. Must not be `NULL`. |
| `sigAlgOidRaw` | in | `const uint8_t *` | Signature algorithm OID content bytes. Must not be `NULL`. |
| `sigAlgOidRawLen` | in | `uint32_t` | Length of `sigAlgOidRaw`. |
| `sigAlgParamsOpt` | in (opt) | `const uint8_t *` | Raw DER algorithm parameters (RSA-PSS), or `NULL` with a length of `0`. |
| `sigAlgParamsLen` | in | `uint32_t` | Length of `sigAlgParamsOpt`. |
| `digestAlgOidRawOpt` | in (opt) | `const uint8_t *` | Digest algorithm OID content bytes, or `NULL` with a length of `0`. |
| `digestAlgOidRawLen` | in | `uint32_t` | Length of `digestAlgOidRawOpt`. |
| `data` | in | `const uint8_t *` | Signed bytes. May be `NULL` only when `dataLen` is `0`. |
| `dataLen` | in | `uint32_t` | Length of `data`. |
| `sig` | in | `const uint8_t *` | Signature in wire form: DER `ECDSA-Sig-Value`, raw RSA octets, 64 Ed25519 bytes, a raw HSS signature, or a raw ML-DSA signature. Must not be `NULL`. |
| `sigLen` | in | `uint32_t` | Length of `sig`. |

**Returns:** `true` if the signature verifies; `false` on a bad signature, an unsupported or
inconsistent algorithm pairing, or a key on an unsupported curve (including P-256 or P-384 when
that curve is disabled in `ssfec_opt.h`). A hash longer than the curve order is truncated, not
refused.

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

[`SSFX509VerifySignature()`](#ssfx509verifysignature) with the public key given alone, such as
one from [`SSFX509DecodePubKeyPEM()`](#ssfx509decodepubkeypem): the same algorithms, pairing
rules and RSA key policy. `key` must not be `NULL`; the other parameters and the return value are
as for `SSFX509VerifySignature()`.

<a id="ex-pubkey"></a>

```c
void VerifyImage(const char *pemStr, const uint8_t *image, uint32_t imageLen,
                 const uint8_t *sig, uint32_t sigLen)
{
    /* Verify an HSS signature over a firmware image with a key from a "PUBLIC KEY" PEM file */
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

<a id="ssfx509decodepubkeyder"></a>

### [↑](#functions-parse) [`bool SSFX509DecodePubKeyDER()`](#functions-parse)

```c
bool SSFX509DecodePubKeyDER(const uint8_t *der, uint32_t derLen, SSFX509PubKey_t *keyOut);
```

Decodes a DER SubjectPublicKeyInfo, the body of a public key file, with the rules
[`SSFX509Parse()`](#ssfx509parse) applies to a certificate's key: an algorithm OID, then an EC
curve OID or one other parameter (skipped), then a BIT STRING with no unused bits, and nothing
after it in the SEQUENCE or in `der`. The key type is not checked here; an unsupported one fails
verification.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in | `const uint8_t *` | SubjectPublicKeyInfo DER. Must not be `NULL`; must stay valid while `*keyOut` is used. |
| `derLen` | in | `uint32_t` | Length of `der`. |
| `keyOut` | out | `SSFX509PubKey_t *` | Receives pointers into `der`; zeroed on failure. Must not be `NULL`. |

**Returns:** `true` if `der` is exactly one well-formed SubjectPublicKeyInfo.

---

<a id="ssfx509decodepubkeypem"></a>

### [↑](#functions-parse) [`bool SSFX509DecodePubKeyPEM()`](#functions-parse)

```c
bool SSFX509DecodePubKeyPEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                            SSFX509PubKey_t *keyOut);
```

Finds the one "PUBLIC KEY" block in `pem`, decodes its Base64 into `derBuf`, and decodes that as
[`SSFX509DecodePubKeyDER()`](#ssfx509decodepubkeyder). Other blocks (a certificate in the same
file, say) are allowed but must be well-formed PEM; no "PUBLIC KEY" block, two of them, or any
malformed block fails, as in [`ssfpkey`](ssfpkey.md). Other labels, such as PKCS#1
"RSA PUBLIC KEY", are not public key files here.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pem` | in | `const char *` | PEM text; need not be null-terminated. Must not be `NULL`. |
| `pemLen` | in | `size_t` | Length of `pem`. |
| `derBuf` | out | `uint8_t *` | Receives the key's DER; `*keyOut` points into it, so it must outlive the key. Must not be `NULL`. |
| `derBufSize` | in | `size_t` | Size of `derBuf`; smaller than the key's DER fails. The DER is 91 bytes for a P-256 key, 80 for an HSS key, 294 for RSA-2048, 550 for RSA-4096, and 1334, 1974 and 2614 for ML-DSA-44, -65 and -87 keys. |
| `keyOut` | out | `SSFX509PubKey_t *` | Receives the key; zeroed on failure. Must not be `NULL`. |

**Returns:** `true` if `pem` holds exactly one well-formed public key block.

---

<a id="ssfx509verifycertsignature"></a>

### [↑](#functions-verify) [`bool SSFX509VerifyCertSignature()`](#functions-verify)

```c
bool SSFX509VerifyCertSignature(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer);
```

Verifies that `cert->signature` is a valid signature over `cert->tbsRaw` under `issuer`'s public
key. The hash is selected from `cert`'s signature algorithm OID (and PSS parameters); the key type
and curve come from `issuer`'s SubjectPublicKeyInfo. Supported algorithms are listed in
[Notes](#notes). No validity, name, or constraint checks are performed; use
[`SSFX509VerifyChain()`](#ssfx509verifychain) for those.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed certificate whose signature is checked. Must not be `NULL` and must have been successfully parsed. |
| `issuer` | in | `const SSFX509Cert_t *` | Parsed certificate supplying the public key. Pass `cert` itself for a self-signed certificate. Must not be `NULL`. |

**Returns:** `true` if the signature verifies; `false` on a bad signature, an unsupported
algorithm, or a key / algorithm mismatch.

<a id="ex-verify-sig"></a>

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

Validates a certificate chain against a trust store and checks the leaf against `hostnameStr`. The
full sequence of checks is given under **Verification order** in [Notes](#notes). Every
certificate is parsed internally from DER; the caller never needs to parse first.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `chainDer` | in | `const uint8_t **` | Array of DER certificates, `chainDer[0]` = leaf, the others candidate issuers in any order (see **Chain layout and path building**). No entry may be `NULL`. |
| `chainDerLen` | in | `const uint32_t *` | Length of each `chainDer[i]`. |
| `chainLen` | in | `uint8_t` | Number of chain certificates, `1` to `SSF_X509_CONFIG_MAX_CHAIN_DEPTH`. |
| `trustDer` | in | `const uint8_t **` | Array of DER trust-anchor (CA) certificates. No entry may be `NULL`. |
| `trustDerLen` | in | `const uint32_t *` | Length of each `trustDer[j]`. |
| `trustCount` | in | `uint8_t` | Number of trust anchors; must be at least `1`. |
| `hostnameStr` | in | `const char *` | Null-terminated DNS name or dotted-decimal IPv4 address the leaf must be issued for. Must not be `NULL` or empty. |
| `nowUnixSec` | in | `uint64_t` | Current time in Unix seconds used for every validity check. |
| `errOut` | out | `SSFX509VerifyErr_t *` | Receives why verification failed: `code` and `certIdx` (below). `{ SSF_X509_VERIFY_OK, 0 }` on success. Must not be `NULL`. |

**Returns:** `true` if every check passes; `false` at the first failure, which `errOut` names.
The trace callback, when tracing is compiled in and a callback is installed, also describes it.

<a id="verify-errors"></a>

**Verification errors.** `errOut->code` is the first check that rejected the chain, in
**Verification order**, and `errOut->certIdx` is the `chainDer` index of the certificate it
rejected (`0` is the leaf). When a path step finds no issuer, the code is the most specific
reason among the certificates sent under the issuer's name: a candidate's own check
(`ERR_NOT_YET_VALID`, `ERR_EXPIRED`, `ERR_VERSION` or `ERR_SIG_ALG_MISMATCH`, naming that
candidate), else `ERR_SIGNATURE`, else `ERR_KEY_ID_MISMATCH`, else `ERR_UNKNOWN_CA`. It is available in every build, including those with tracing
compiled out.

| `code` (`SSF_X509_VERIFY_`…) | `certIdx` | Meaning |
|------------------------------|-----------|---------|
| `OK` | `0` | The chain verified. |
| `ERR_PARSE` | the certificate | It does not parse. |
| `ERR_VERSION` | the certificate | It is not v3. |
| `ERR_SIG_ALG_MISMATCH` | the certificate | Its TBS and outer signature algorithm (OID or parameters) differ. |
| `ERR_NOT_YET_VALID` | the certificate | `nowUnixSec` is before its notBefore. |
| `ERR_EXPIRED` | the certificate | `nowUnixSec` is after its notAfter. |
| `ERR_SIGNATURE` | the certificate whose issuer was sought | Certificates were sent under its issuer's name with agreeing key identifiers, but no key verifies its signature. |
| `ERR_KEY_ID_MISMATCH` | the certificate whose issuer was sought | Certificates were sent under its issuer's name, but none has an SKID matching its AKID. |
| `ERR_UNKNOWN_CA` | the top of the path | No trust anchor issued it, and no certificate sent names its issuer. |
| `ERR_NOT_CA` | the intermediate | It lacks Basic Constraints with cA TRUE. |
| `ERR_CA_KEY_USAGE` | the intermediate | Its Key Usage lacks keyCertSign. |
| `ERR_PATH_LEN` | the CA, or `chainLen` | A pathLenConstraint is exceeded; `chainLen` means the trust anchor's own. |
| `ERR_NAME_CONSTRAINTS` | the violating certificate | Its names violate the Name Constraints of the anchor or of an intermediate. |
| `ERR_EKU` | `0` | The leaf's Extended Key Usage lacks the purpose. |
| `ERR_LEAF_KEY_USAGE` | `0` | Code signing: the leaf's Key Usage has neither digitalSignature nor nonRepudiation. |
| `ERR_CRITICAL_EXT` | the certificate | It has a critical extension this verifier does not recognize. |
| `ERR_HOSTNAME` | `0` | Server authentication: the leaf's SANs do not name `hostnameStr`. |

<a id="ex-verify-chain"></a>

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

The chain verifier with the leaf checks chosen by `purpose`. Every step listed under
**Verification order** in [Notes](#notes) runs for every purpose except the last three, which
depend on it:

| `purpose` | Extended Key Usage, when present | Key Usage, when present | Hostname |
|-----------|----------------------------------|--------------------------|----------|
| `SSF_X509_PURPOSE_SERVER_AUTH` | must include `serverAuth` or `anyExtendedKeyUsage` | not checked on the leaf | `hostnameStrOpt` required and matched against the leaf's SANs |
| `SSF_X509_PURPOSE_CODE_SIGNING` | must include `codeSigning` or `anyExtendedKeyUsage` | must include `digitalSignature` or `nonRepudiation` | ignored; may be `NULL` |
| `SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME` | must include `serverAuth` or `anyExtendedKeyUsage` | not checked on the leaf | `hostnameStrOpt` must be `NULL`; the leaf's SANs are not matched |

[`SSFX509VerifyChain()`](#ssfx509verifychain) is this function with
`SSF_X509_PURPOSE_SERVER_AUTH`. [`ssfcms`](../_crypto/ssfcms.md) uses
`SSF_X509_PURPOSE_CODE_SIGNING` for the signer of a SignedData message.

`SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME` is for a TLS server that has no name to check, such as
an EAP-TLS authentication server whose configuration names no server domain. Any server
certificate that chains to `trustDer` is accepted, so it is only as strong as the trust store:
use it only with anchors dedicated to that server, such as a private RADIUS CA, and never with
public web roots. [`ssftlsc`](../../_net/README.md) uses it only after
`SSFTLSCSetNoServerName()`.

**Purpose is enforced on the leaf only.** Both columns above apply to the leaf (`chainDer[0]`):
a leaf with no Extended Key Usage extension satisfies either purpose (RFC 5280 §4.2.1.12), and
the Extended Key Usage of intermediates and of the trust anchor is not consulted. A CA that is
EKU-restricted to `serverAuth` can therefore issue a leaf that verifies for code signing. The
trust store passed as `trustDer` is the policy boundary: give each purpose its own trust store
and put in it only roots trusted for that purpose (for code signing, only the roots allowed to
sign firmware). The anchor's own Basic Constraints and Key Usage are not checked either (see
**Trust anchors** in [Notes](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `purpose` | in | `SSFX509Purpose_t` | `SSF_X509_PURPOSE_SERVER_AUTH`, `SSF_X509_PURPOSE_CODE_SIGNING` or `SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME`; any other value asserts. |
| `hostnameStrOpt` | in (opt) | `const char *` | Required and non-empty for server authentication (asserts otherwise); ignored for code signing; must be `NULL` for server authentication with any name (asserts otherwise). |

The remaining parameters are those of [`SSFX509VerifyChain()`](#ssfx509verifychain).

**Returns:** `true` if every check passes; `false` at the first failure, which `errOut` names
(see [Verification errors](#verify-errors)).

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

[`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose) with the time passed by pointer.
With `nowUnixSecOpt` non-`NULL` it is exactly `SSFX509VerifyChainPurpose()` at
`*nowUnixSecOpt`, which is how that function and [`SSFX509VerifyChain()`](#ssfx509verifychain)
are implemented. With `nowUnixSecOpt` `NULL` no validity period is checked: not the leaf's, an
intermediate's or the trust anchor's, so an expired or not-yet-valid certificate is accepted and
`SSF_X509_VERIFY_ERR_EXPIRED` and `SSF_X509_VERIFY_ERR_NOT_YET_VALID` are never returned. Every
other check still runs.

Skipping the dates is a real weakening: a certificate, and so its private key, stays usable
forever after it expires, including one whose key was retired or leaked. Use it only where the
time cannot be known and the product has decided to accept that, as
[`ssftlsc`](../../_net/README.md) does after `SSFTLSCSetValidityPolicy()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nowUnixSecOpt` | in (opt) | `const uint64_t *` | Time to check validity periods at, in Unix seconds, or `NULL` to check none. |

The remaining parameters, preconditions and return value are those of
[`SSFX509VerifyChainPurpose()`](#ssfx509verifychainpurpose).

---

<a id="ssfx509settracectx"></a>

### [↑](#functions-verify) [`void SSFX509SetTraceCtx()`](#functions-verify)

```c
void SSFX509SetTraceCtx(void (*fnOpt)(int, int, const char *, void *), void *userCtxOpt);
```

Installs the module-wide trace callback used by the verifier. `fnOpt` has the shape of
[`SSFTLSTraceFn_t`](../_crypto/ssftls.md) and receives the level (`SSF_TLS_TRACE_ERROR` or
`SSF_TLS_TRACE_DEBUG`), the category (always `SSF_TLS_TRACE_CERT`), a formatted message, and
`userCtxOpt`. Pass `NULL` to disable tracing. Set this before starting concurrent verifications.
With [`SSF_TLS_CONFIG_ENABLE_TRACE`](../_crypto/ssftls.md#configuration) at its default `0` the
function is compiled out and calls to it compile to nothing.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fnOpt` | in (opt) | `void (*)(int, int, const char *, void *)` | Trace callback, or `NULL` to disable. |
| `userCtxOpt` | in (opt) | `void *` | Opaque pointer passed back to `fnOpt`; may be `NULL`. |

<a id="ex-trace"></a>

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

Parses `hostnameStr` as a dotted-decimal IPv4 address and compares it with a 4-byte `iPAddress`
SAN value. Used internally by the chain verifier and exposed for callers doing their own SAN
matching. An octet with a leading zero (`010.0.0.1`) is not accepted, since `inet_aton` would
read it as octal, so such a string never matches.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hostnameStr` | in | `const char *` | Null-terminated string such as `"192.168.1.10"`. Must not be `NULL`. |
| `sanIP` | in | `const uint8_t *` | SAN `iPAddress` content bytes. Must not be `NULL`. |
| `sanIPLen` | in | `uint32_t` | Length of `sanIP`; only `4` can match. |

**Returns:** `true` if `hostnameStr` is a valid IPv4 literal equal to `sanIP`; `false` otherwise,
including for IPv6 SANs and non-numeric hostnames.

---

<a id="ssfx509checkskidakid"></a>

### [↑](#functions-verify) [`bool SSFX509CheckSKIDAKID()`](#functions-verify)

```c
bool SSFX509CheckSKIDAKID(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer);
```

Checks RFC 5280 §4.2.1.1 key-identifier consistency: when `cert` carries an Authority Key
Identifier and `issuer` carries a Subject Key Identifier, the two must be identical.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed subordinate certificate. Must not be `NULL`. |
| `issuer` | in | `const SSFX509Cert_t *` | Parsed issuing certificate. Must not be `NULL`. |

**Returns:** `true` if the identifiers match or either is absent; `false` only when both are
present and differ.
