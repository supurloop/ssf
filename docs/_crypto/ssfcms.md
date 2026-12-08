# ssfcms — CMS SignedData Verifier

[SSF](../../README.md) | [Crypto](../../_crypto/README.md)

Verifies RFC 5652 Cryptographic Message Syntax `SignedData`, the format behind detached file
signatures, firmware manifests, S/MIME and PKCS#7. The parser is zero-copy over the caller's DER
and the verifier checks each signer's digest, signed attributes, signature and certificate chain
against a caller-supplied trust store. HSS / LMS hash-based signers (RFC 9708) and ML-DSA
signers (RFC 9882) are verified as well, and detached content of any size can be streamed through one signer. There is no encoder:
the module verifies, it does not sign.

[Dependencies](#dependencies) | [Limitations](#limitations) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfasn1`](../_codec/ssfasn1.md) — DER decoding
- [`ssfx509`](../_codec/ssfx509.md) — certificate parsing, `SSFX509VerifySignature()` for the
  signature itself and `SSFX509VerifyChainPurpose()` for the signer's chain
- [`ssfsha2`](ssfsha2.md) — SHA-256 / SHA-384 / SHA-512 digests of attached or streamed content
- [`ssfsha3`](ssfsha3.md) — SHAKE256 digests (RFC 8702), when `SSF_SHA3_CONFIG_ENABLE` is `1`
- [`ssflms`](ssflms.md) — the streaming verifier of HSS / LMS signers without signed attributes,
  when any LMS family is enabled (certificates and the other HSS signatures go through `ssfx509`)
- [`ssfmldsa`](ssfmldsa.md) — the streaming verifier of ML-DSA signers without signed
  attributes, when any ML-DSA parameter set is enabled (certificates and the other ML-DSA
  signatures go through `ssfx509`)
- [`ssfcrypt`](ssfcrypt.md) — `SSFCryptCTMemEq()` for the constant-time message-digest comparison
- [`ssftls`](ssftls.md) — trace callback type and `SSF_TLS_TRACE_CERT_*` macros

<a id="limitations"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Limitations

- **SignedData only.** `ContentInfo` must carry `id-signedData`. EnvelopedData, DigestedData,
  EncryptedData and AuthenticatedData are not recognized.
- **DER only, definite lengths.** BER indefinite-length encoding, which `openssl cms -sign` emits
  by default, fails to parse. Produce DER with `-noindef`, or convert BER to DER before calling.
  Constructed OCTET STRING content (`0x24`) is likewise rejected.
- **Bounded.** The message must be at most [`SSF_CMS_CONFIG_MAX_DER_LEN`](#cfg-max-der-len)
  bytes and hold at most [`SSF_CMS_CONFIG_MAX_SIGNERS`](#cfg-max-signers) signers,
  [`SSF_CMS_CONFIG_MAX_CERTS`](#cfg-max-certs) certificates and
  [`SSF_CMS_CONFIG_MAX_DIGEST_ALGS`](#cfg-max-digest-algs) digest algorithms; more of any of
  these fails the parse, since an unretained signer or certificate would be invisible to the
  verifier. A signer whose `signedAttrs` encoding exceeds
  [`SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN`](#cfg-max-signed-attrs-len) parses but cannot verify.
- **Algorithms.** Digests SHA-256, SHA-384 and SHA-512 (RFC 5754), and SHAKE256 with a 64-byte
  output (RFC 8702) when [`ssfsha3`](ssfsha3.md) is built. Signatures as
  [`ssfx509`](../_codec/ssfx509.md) supports them: `ecdsa-with-SHA256` / `-SHA384` on P-256 or
  P-384 keys (a hash longer than the curve order is truncated, as `ssfx509` does for
  certificates), `rsaEncryption` with the hash taken from the digest algorithm (RFC 3370),
  `sha256/384/512WithRSAEncryption` (for these four the parameters must be `NULL` or
  absent), `id-RSASSA-PSS` with parameters (RFC 4056),
  `id-Ed25519` paired with SHA-512 (RFC 8419), `id-alg-hss-lms-hashsig` paired with the
  tree's hash (RFC 9708; see **HSS / LMS signers** in [Notes](#notes)), and `id-ml-dsa-44` /
  `-65` / `-87` paired with a digest at least as strong as the set (RFC 9882; see **ML-DSA
  signers**). SHA-1 and MD5 are rejected.
- **Versions.** `SignedData` version 1 or 3; `SignerInfo` version 1 with `issuerAndSerialNumber`
  or version 3 with `subjectKeyIdentifier`. A version that disagrees with the identifier form
  fails the parse.
- **Not implemented.** Revocation (`crls` is skipped), countersignatures and timestamp tokens in
  `unsignedAttrs` (skipped unread), attribute certificates and other `CertificateChoices`
  (skipped), and verification of a signer that has no signed attributes from a bare digest
  (see [Notes](#notes)). The [streaming verifier](#ssfcmsverifystreambegin) takes one signer per
  pass, and over detached content without signed attributes only HSS / LMS and ML-DSA signers:
  RSA, ECDSA and Ed25519 signers without signed attributes verify only attached content.

<a id="notes"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Notes

- **Zero-copy.** Every pointer in [`SSFCMSSignedData_t`](#type-signeddata) and
  [`SSFCMSVerifyResult_t`](#type-result) points into the DER passed to
  [`SSFCMSParse()`](#ssfcmsparse), which must outlive them. Certificates are kept as DER spans and
  parsed on demand, so the structure stays a few hundred bytes.
- **Parse is strict.** Any structural DER error, trailing bytes at any level, an unexpected
  `contentType`, an unsupported version, a digest `AlgorithmIdentifier` (in `digestAlgorithms`,
  a SignerInfo, or a `CMSAlgorithmProtection` attribute) whose parameters are anything but
  absent or `NULL` (absent only, for `id-shake256`; RFC 8702 §2), a `signedAttrs` set missing `content-type` or `message-digest`
  (RFC 5652 §5.3) or carrying any of `content-type`, `message-digest`, `signing-time` or
  `CMSAlgorithmProtection` more than once or with other than exactly one value (§11), or a
  `CMSAlgorithmProtection` without its `signatureAlgorithm` (RFC 6211 §2) returns `false`.
  Unknown attributes such as S/MIME capabilities are left unread. Three places inside
  `signedAttrs` are not held to this: bytes after an `Attribute`'s value `SET` are not
  rejected; an unknown attribute is not checked for at least one value or for being
  repeated; and bytes after the `signatureAlgorithm` of a `CMSAlgorithmProtection`, such as
  a `macAlgorithm` beside it, are not rejected. All three lie inside the signed bytes, which
  are hashed verbatim, so they cannot alter what the signature covers. Two more are in the
  `certificates` set, which no signature covers: an entry with any tag other than `SEQUENCE`
  is skipped, not only the `[0]` to `[3]` of `CertificateChoices`; and a `SEQUENCE` that is
  not a certificate is retained, counts toward
  [`SSF_CMS_CONFIG_MAX_CERTS`](#cfg-max-certs), and is passed over when the signer is
  looked up and the chain is built. Neither changes which certificates are trusted.
- **The content digest comes from the caller.** The primary use is a detached signature over a
  file the caller has already hashed. [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) takes that
  digest and its algorithm; [`SSFCMSGetDigestAlg()`](#ssfcmsgetdigestalg) says which algorithm a
  signer used, so the natural order is parse, read the algorithm, hash the file, verify. When the
  message carries its content, [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached) hashes it
  internally. A digest supplied for a message with attached content is never ignored: without
  signed attributes it must equal the digest of that content; with signed attributes it is checked
  against the signed `message-digest` attribute, which is what the signature binds, and the
  attached copy of the content is not consulted. A caller who wants the attached copy itself
  checked uses [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached).
- **Verification order, per signer.** The signer's digest algorithm is supported and listed in
  `digestAlgorithms`; the supplied digest is for that algorithm and length (or attached content
  is digested); if `CMSAlgorithmProtection` is present its digest and signature algorithms,
  parameters included, equal the SignerInfo's (RFC 6211), which defeats algorithm substitution;
  with signed attributes, `content-type` equals `eContentType` and `message-digest` equals the
  content digest in constant time, then the attributes re-tagged from `[0] IMPLICIT` to `SET`
  (§5.4) are what the signature covers; without signed attributes the content itself is covered,
  so it must be attached `id-data`; the signer certificate is located by issuer and serial or by
  SKID among the embedded certificates and then the trust anchors; the signer certificate and the
  other embedded certificates, in any order, go to `SSFX509VerifyChainPurpose()`, which builds
  the path from the signer up to the first certificate a trust anchor issued (when several
  embedded certificates share the issuer name, as across a CA key rollover, it takes the one
  whose key identifier agrees and whose key verifies the signature; see **Chain layout and path
  building** in [`ssfx509`](../_codec/ssfx509.md#notes)), and that path passes it for
  `SSF_X509_PURPOSE_CODE_SIGNING` at
  `nowUnixSec`: validity, CA constraints, path length, Key Usage `digitalSignature` or
  `nonRepudiation` on the signer when Key Usage is present, EKU `codeSigning` or
  `anyExtendedKeyUsage` when EKU is present, Name Constraints and no unknown critical extension;
  only then does the signature verify with that certificate's key under the declared algorithms
  through `SSFX509VerifySignature()`, so a public key taken from the message is never used before
  its certificate is trusted (the same order as OpenSSL `CMS_verify`). The first signer that
  passes every step wins; the result reports which one.
- **Accept only the form your signer issues.** A signature covers either the signed attributes
  or the content, and nothing in it says which (RFC 5652 §5.4). So anyone holding a genuine
  message with signed attributes can build a second one: remove `signedAttrs` and give the
  attributes, encoded as a `SET`, as the content. The same signature verifies, for content the
  signer never issued as content. That content is not the attacker's choice (it is the 80 to
  200 bytes of attributes of one genuine signature), but it is not an image either. The module
  accepts both forms, as OpenSSL does, so the application makes the choice: after a verify
  returns `true`, compare `hasSignedAttrs` in the [result](#type-result) with the form its
  signer issues, and refuse the other. For a stream the same can be done before Begin, on
  `sd.signers[signerIndex].signedAttrs` being `NULL` or not.
- **Streaming detached content.** [`SSFCMSVerifyStreamBegin()`](#ssfcmsverifystreambegin),
  [`SSFCMSVerifyStreamUpdate()`](#ssfcmsverifystreamupdate) and
  [`SSFCMSVerifyStreamEnd()`](#ssfcmsverifystreamend) verify detached content fed in chunks of
  any size, for a firmware image that does not fit in RAM. The caller names the signer. Begin
  runs every check that does not need the content, in the order above: digest algorithm
  supported and listed, `CMSAlgorithmProtection`, `content-type` and the attribute length (or,
  without signed attributes, an HSS / LMS or ML-DSA signature algorithm with absent parameters
  over `id-data`), the signer certificate and its chain, and without signed attributes the key
  type and the signature's form (for HSS / LMS also the digest-to-tree pairing; for ML-DSA
  the signature's length and that the key is labelled with the signature's parameter set). So a message that cannot
  verify is refused before any content is read. End compares `message-digest` with the stream's
  digest in constant time and verifies the signature. A signer with signed attributes may use
  any algorithm above, since only the digest of the content is needed; a signer without them
  signs the content itself, which only HSS / LMS and ML-DSA can take in a stream, through
  [`ssflms`](ssflms.md)'s or [`ssfmldsa`](ssfmldsa.md)'s streaming verifier. A message with attached content is refused by
  Begin ([`SSFCMSVerifyAttached()`](#ssfcmsverifyattached) checks it). A Begin that returns
  `false` still leaves a context that Update ignores and End rejects, so a caller may check
  only End's result; End and [`SSFCMSVerifyStreamDeInit()`](#ssfcmsverifystreamdeinit) zero
  the context. The `SSFCMSSignedData_t`, the message DER, the trust anchors and the signer
  certificate (embedded or an anchor) must stay valid and unmodified until End, since the
  context points into them. To try another signer, stream the content again.
- **Buffers while streaming.** The usual way to break that rule is to receive the message
  into a buffer, call Begin, and then reuse the buffer for the content chunks. Begin keeps a
  SHA-256 of the bytes it checked and End reads again (the signer certificate, the signed
  attributes, the signer's algorithm identifiers and `eContentType`); End computes it again
  first and returns `false` if any of them differ, so a change cannot make End accept another
  signer, other attributes or other content, or report another signer name. A changed
  signature fails on its own. Two limits remain: the `SSFCMSSignedData_t` itself is the
  caller's and is not checked, and a change made while End is running (a receive interrupt
  writing the buffer) is not seen, as with the one-shot calls.
- **HSS / LMS signers (RFC 9708).** `signatureAlgorithm` is `id-alg-hss-lms-hashsig` with
  parameters absent and the signer's key an HSS public key (RFC 9802 certificates, decoded by
  [`ssfx509`](../_codec/ssfx509.md)). `digestAlgorithm` must be the tree's hash (§5):
  `id-sha256` for the SHA-256 and SHA-256/192 families, `id-shake256` for the two SHAKE256
  families, read from the key's top LMS type. With signed attributes the signature covers them
  as for any other algorithm, and `message-digest` is that hash of the content (64 bytes for
  SHAKE256). Without signed attributes the signature covers the content itself, not a digest of
  it, so such a signer verifies through [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached) or the
  streaming verifier, never through [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest). The
  [`ssflms`](ssflms.md) families and level limit in the build decide which keys verify.
- **ML-DSA signers (RFC 9882).** `signatureAlgorithm` is `id-ml-dsa-44`, `-65` or `-87` with
  parameters absent, and the signer's key must carry that same OID (RFC 9881 certificates,
  decoded by [`ssfx509`](../_codec/ssfx509.md)). The signature is pure ML-DSA with an empty
  context string; HashML-DSA is not defined for CMS. With signed attributes the signature
  covers them and `digestAlgorithm` names the hash of the content in `message-digest`; it must
  be one RFC 9882 Table 1 lists for the set among those built here, so that the digest is not
  weaker than the signature:

  | Signer | Digest algorithms accepted with signed attributes |
  |--------|---------------------------------------------------|
  | ML-DSA-44 | SHA-256, SHA-384, SHA-512, SHAKE256 |
  | ML-DSA-65 | SHA-384, SHA-512, SHAKE256 |
  | ML-DSA-87 | SHA-512, SHAKE256 |

  Without signed attributes the signature covers the content itself, so such a signer verifies
  through [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached) or the streaming verifier, never
  through [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest). `digestAlgorithm` then has no meaning
  (the RFC has signers write SHA-512 and verifiers ignore it): it is not compared with the set,
  but it must still be an algorithm this module knows and that `digestAlgorithms` lists, as
  for every signer, so a message naming, say, SHA3-256 there is refused. A parameter set
  that [`ssfmldsa`](ssfmldsa.md#configuration) does not build is an unsupported algorithm.
  The messages are large: an ML-DSA-87 signature is 4.6 KB and each ML-DSA-87 certificate
  7.5 KB, which is what the default [`SSF_CMS_CONFIG_MAX_DER_LEN`](#cfg-max-der-len) allows
  for.
- **Trust anchors.** The anchor is typically the root or an intermediate the caller trusts and is
  not usually embedded in the message. A signer certificate that is itself a trust anchor is
  accepted when it is self-signed. Anchors sharing a subject name are distinguished by the key
  that verifies, as in `ssfx509`.
- **Time.** Certificates are checked at the caller's `nowUnixSec`, never at the message's
  `signing-time`, which is reported in the result for the caller's own policy.
- **Trace output.** Failure reasons and the verified signer are reported through a module-wide
  [`ssftls`](ssftls.md) trace callback installed with [`SSFCMSSetTraceCtx()`](#ssfcmssettracectx),
  category `SSF_TLS_TRACE_CERT`. Messages begin with `CMS:`, and are compiled in only when
  [`SSF_TLS_CONFIG_ENABLE_TRACE`](ssftls.md#configuration) is `1` (default `0`). The callback
  pointer is the module's only static state, and it is compiled out along with the messages.
- **Stack usage.** Only the chain arrays and a few working values sit on top of whatever
  `SSFX509VerifyChainPurpose()` uses (see the `ssfx509` footnotes in the [SSF
  README](../../README.md#cryptography)). The parsed signer certificate (`SSFX509Cert_t`) and the
  re-tagging buffer of `SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN` bytes live in helper frames that
  run before and after chain verification, not during it; the signature step parses the
  chain-verified signer certificate again and fails closed if that fails.
- **Chain depth sizing.** The verifier is given the signer certificate plus every other
  embedded certificate, so at most `SSF_CMS_CONFIG_MAX_CERTS + 1` certificates. That happens when
  the signer certificate is held only as a trust anchor, so all embedded certificates follow it.
  [`SSF_X509_CONFIG_MAX_CHAIN_DEPTH`](../_codec/ssfx509.md#cfg-max-chain-depth) must be at
  least that, or the verifier's limit would be exceeded; `ssfcms.c` enforces this
  with `#error`. A larger depth costs only 2 bytes of stack per certificate, because
  `SSFX509VerifyChainPurpose()` parses at most two certificates at a time. For example, a firmware
  signature that embeds three certificates needs `SSF_CMS_CONFIG_MAX_CERTS` `3` and
  `SSF_X509_CONFIG_MAX_CHAIN_DEPTH` `4`. The depth is not capped, because
  [`SSFX509VerifyChain()`](../_codec/ssfx509.md#ssfx509verifychain) is also called directly
  with chains that have nothing to do with CMS.
- **Test fixtures.** `ssfcms_ut_fix.h` is generated by the scripts in `unittest/_crypto/ssfcms_ut_fixtures/`:
  `gen.sh` makes the keys, certificates and messages with OpenSSL 3.2, `gen_modeled.pl` the
  production-shaped message below, `gen_rollover.sh` the CA key-rollover messages (two
  intermediates with the same name and different keys), and `toc.sh` converts the DER into the
  header. The content is
  24 bytes; the ECDSA chain message is `openssl cms -sign -binary -noindef -outform DER -in
  content.bin -signer leaf.pem -inkey leaf.key -certfile int.pem -md sha256`, and variants add
  `-keyid`, `-nodetach`, `-noattr`, `-keyopt rsa_padding_mode:pss`, a second `-signer`, an RSA
  leaf issued by the P-256 intermediate, or drop `-noindef` for the rejected BER form. Regenerating changes every key, so the tests assert only
  on structure, names, serial prefixes and lengths. The unit test also builds its own messages for Ed25519,
  `CMSAlgorithmProtection`, the configured limits and malformed attribute sets. A further fixture
  models a production firmware signature: a root that is not embedded, two CA levels issued with
  `openssl ca` carrying ADCS-style 19-byte serials, Certificate Policies, CRL and AIA pointers and
  GeneralizedTime expiry in 2075, a leaf with a 20-byte serial and a CN-first subject, signed
  attributes including `CMSAlgorithmProtection`, and an RFC 3161 token from `openssl ts` in the
  unsigned attributes. OpenSSL produced every key, certificate, signature (`openssl pkeyutl -sign
  -rawin -digest sha256` over the DER `SET` of attributes) and token; a short script assembled the
  CMS around them, and `openssl cms -verify -purpose any` confirms the result against the root.
  The unit test also generates 100 chains of that shape at run time from a private root CA
  whose P-256 key it holds: each run issues a fresh signing CA, a `pathlen:0` master CA and a
  code-signing leaf with new keys, serials and validity dates from a fixed-seed
  [`ssfprng`](ssfprng.md) generator, so every run is reproducible. Each chain is used to sign a
  fresh image digest, and the result must verify against the signing CA alone (the anchor a
  bootloader would hold) and against the root. It must fail for a changed digest, before the
  leaf's `notBefore`, and under the previous chain's signing CA.
- **Code not reached by the unit tests, by construction.** The signer check's "detached
  content with no digest supplied" refusal cannot be reached through the public API:
  `SSFCMSVerifyDigest()` requires a digest and `SSFCMSVerifyAttached()` refuses detached
  content first. The signer certificate re-parse failure fires only if a certificate that
  already parsed during chain verification fails to parse again; the streaming verifier's two
  re-parses (the HSS key at Begin, the subject at End) are the same case. All are kept
  fail-closed. The streaming verifier's check that an HSS signer certificate holds an HSS key is
  not observable on its own: a non-HSS key also fails the digest pairing or
  [`ssflms`](ssflms.md)'s key checks. It is kept as the explicit RFC 9708 rule.
- **ML-DSA fixtures.** `ssfcms_ut_mldsa.h` is written by `unittest/tools/gen_cms_mldsa.py`
  (OpenSSL's command line tool as a black-box signer and checker). It holds the three RFC 9882
  Appendix B messages with the RFC 9881 certificates that signed them, and per parameter set
  six messages signed by a code-signing leaf under its own root: signed attributes under
  SHA-512 (attached, both certificates embedded), SHAKE256, SHA-256 and SHA-384 (detached),
  and no signed attributes attached and detached. The other negative cases are edits the test
  makes to these. OpenSSL's tool writes no `CMSAlgorithmProtection` attribute, so that check
  is exercised only by the other signers' tests.
- **HSS / LMS fixtures.** `ssfcms_ut_hss.h` is written by `unittest/tools/gen_cms_hss.py`
  (pyhsslms, used as a black-box signer; OpenSSL has no LMS). Per family it holds an HSS root
  and code-signing leaf (each one level, H5 W8) and four messages signed by the leaf over a
  1,000-byte content: signed attributes detached and attached, no signed attributes detached and
  attached. Negative messages are each signed so that one field alone is wrong: `id-shake256`
  with `NULL` parameters, a digest algorithm that is not the tree's hash, signature parameters
  `NULL`, no signed attributes over non-`id-data` content, a `CMSAlgorithmProtection` naming
  another algorithm, and signer certificates with a P-256 key or a 4-byte HSS key. Every
  signature is checked with pyhsslms and every message parsed by `openssl cms`.

<a id="configuration"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Configuration

Options live in [`_opt/ssfcms_opt.h`](../../_opt/ssfcms_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="cfg-max-der-len"></a>`SSF_CMS_CONFIG_MAX_DER_LEN` | `24576` | Longest `ContentInfo` [`SSFCMSParse()`](#ssfcmsparse) accepts; a bound only, it sizes nothing. The default holds an ML-DSA-87 signature with its signer and one CA certificate (about 20 KB); without ML-DSA `8192` is ample. A detached signature with a three-certificate chain is about 4 KB; one with an HSS signer (H5 W8) and its certificate about 3 KB, more with taller trees, larger `w` or more levels. |
| <a id="cfg-max-signers"></a>`SSF_CMS_CONFIG_MAX_SIGNERS` | `2` | `SignerInfo` entries retained; more fail the parse. 1 to 255, checked at compile time. |
| <a id="cfg-max-certs"></a>`SSF_CMS_CONFIG_MAX_CERTS` | `4` | Embedded certificates retained; more fail the parse. Sizes the chain the verifier can assemble, at most this + 1. [`SSF_X509_CONFIG_MAX_CHAIN_DEPTH`](../_codec/ssfx509.md#cfg-max-chain-depth) must be at least this + 1 (a compile-time `#error`); see **Chain depth sizing** in [Notes](#notes). |
| <a id="cfg-max-digest-algs"></a>`SSF_CMS_CONFIG_MAX_DIGEST_ALGS` | `2` | `digestAlgorithms` entries retained; more fail the parse. 1 to 255, checked at compile time. |
| <a id="cfg-max-signed-attrs-len"></a>`SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN` | `512` | Largest `signedAttrs` encoding the verifier can re-tag; sizes an on-stack buffer. OpenSSL's default set is about 150 bytes. |

The unit-test entry point is gated by `SSF_CONFIG_CMS_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 5.5–5.7 KB | — | 6.1–10.3 KB | — |

- **Peak Stack:** signer chain verification, which follows the [ssfx509](../_codec/ssfx509.md#resources) limits and the largest signature algorithm enabled. One signer and certificate with P-256, RSA-2048 and ML-DSA-44 only is the low end, where ssfx509's ML-DSA check is the deepest (3.9 KB with every ML-DSA set off).
- **Streaming context:** the caller's [`SSFCMSStreamContext_t`](#type-stream) is 352 bytes on Cortex-M with every LMS family, ML-DSA and SHA-3 enabled (360 on x86-64); it holds one hash, `ssflms` or `ssfmldsa` context and the 32-byte digest of what Begin checked.
- **Debug:** `SSF_TLS_CONFIG_ENABLE_TRACE` `1` adds three pointers of static RAM; it is off in every measured configuration.

<a id="api-summary"></a>

## [↑](#ssfcms--cms-signeddata-verifier) API Summary

<!-- doccheck: include ssfcms.h -->

### Types

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-digest"></a>`SSFCMSDigestAlg_t` | Enum | `SSF_CMS_DIGEST_SHA256`, `SSF_CMS_DIGEST_SHA384`, `SSF_CMS_DIGEST_SHA512`, `SSF_CMS_DIGEST_SHAKE256` (64 bytes; reported only when `ssfsha3` is built), bracketed by `_MIN` and `_MAX`. |
| <a id="type-cert"></a>`SSFCMSCert_t` | Struct | One embedded certificate as a DER span: `der` / `derLen`. |
| <a id="type-signer"></a>`SSFCMSSignerInfo_t` | Struct | One `SignerInfo`: `version`; the identifier as `sidIssuerRaw` / `sidSerial` (version 1) or `sidSkid` (version 3); `digestAlgOidRaw`; the whole `signedAttrs` TLV (`NULL` if absent) with the decoded `contentTypeOidRaw`, `messageDigest`, `hasSigningTime` / `signingTime`, and `hasAlgProtection` with `apDigestAlgOidRaw`, `apSigAlgOidRaw`, `apSigAlgParams`; `sigAlgOidRaw` / `sigAlgParams`; `signature`. Each pointer has its `Len`. |
| <a id="type-signeddata"></a>`SSFCMSSignedData_t` | Struct | Parsed `SignedData`: `version`; `digestAlgOidRaw[]` / `digestAlgsLen`; `eContentTypeOidRaw`; `hasEContent` with `eContent` / `eContentLen`; `certs[]` / `certsLen`; `signers[]` / `signersLen`. |
| <a id="type-result"></a>`SSFCMSVerifyResult_t` | Struct | `signerIndex`, `signerSubject` (an [`SSFX509Name_t`](../_codec/ssfx509.md#type-name) into the signer certificate), `hasSigningTime` / `signingTime`, and `hasSignedAttrs`: `true` when the signature covered the signed attributes, `false` when it covered the content itself (see **Accept only the form your signer issues** in [Notes](#notes)). |
| <a id="type-stream"></a>`SSFCMSStreamContext_t` | Struct | Caller-owned state of one streaming verification; zero it before the first Begin. Its fields are private. |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-verify) | [`bool SSFCMSParse(der, derLen, sdOut)`](#ssfcmsparse) | Zero-copy parse of a `ContentInfo` carrying `SignedData` |
| [e.g.](#ex-verify) | [`bool SSFCMSGetDigestAlg(sd, signerIndex, algOut)`](#ssfcmsgetdigestalg) | Digest algorithm a signer used, so the caller can hash the file |
| [e.g.](#ex-verify) | [`bool SSFCMSVerifyDigest(sd, digest, digestLen, digestAlg, trustDer, trustDerLen, trustCount, nowUnixSec, resultOut)`](#ssfcmsverifydigest) | Verify against the caller's content digest |
| | [`bool SSFCMSVerifyAttached(sd, trustDer, trustDerLen, trustCount, nowUnixSec, resultOut)`](#ssfcmsverifyattached) | Verify against content carried in the message |
| [e.g.](#ex-stream) | [`bool SSFCMSVerifyStreamBegin(ctx, sd, signerIndex, trustDer, trustDerLen, trustCount, nowUnixSec)`](#ssfcmsverifystreambegin) | Start streaming detached content through one signer |
| [e.g.](#ex-stream) | [`void SSFCMSVerifyStreamUpdate(ctx, dataOpt, dataLen)`](#ssfcmsverifystreamupdate) | Feed the next chunk of content |
| [e.g.](#ex-stream) | [`bool SSFCMSVerifyStreamEnd(ctx, resultOut)`](#ssfcmsverifystreamend) | Finish and report whether the signer verified |
| | [`void SSFCMSVerifyStreamDeInit(ctx)`](#ssfcmsverifystreamdeinit) | Abandon a stream without a result |
| | [`void SSFCMSSetTraceCtx(fnOpt, userCtxOpt)`](#ssfcmssettracectx) | Install the diagnostic trace callback |

<a id="function-reference"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Function Reference

<a id="ssfcmsparse"></a>

### [↑](#functions) [`bool SSFCMSParse()`](#functions)

```c
bool SSFCMSParse(const uint8_t *der, uint32_t derLen, SSFCMSSignedData_t *sdOut);
```

Parses a DER `ContentInfo` whose content is `SignedData` into `*sdOut`, zeroing the structure
first. Applies every check listed under **Parse is strict** in [Notes](#notes).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in | `const uint8_t *` | The CMS message. Must not be `NULL`, and must stay valid while `*sdOut` is used. |
| `derLen` | in | `uint32_t` | Length of `der`; at most `SSF_CMS_CONFIG_MAX_DER_LEN`. |
| `sdOut` | out | `SSFCMSSignedData_t *` | Receives the parsed message. Must not be `NULL`. |

**Returns:** `true` on success; `false` on any structural or profile violation, after which the
contents of `*sdOut` are undefined.

---

<a id="ssfcmsgetdigestalg"></a>

### [↑](#functions) [`bool SSFCMSGetDigestAlg()`](#functions)

```c
bool SSFCMSGetDigestAlg(const SSFCMSSignedData_t *sd, uint8_t signerIndex,
                        SSFCMSDigestAlg_t *algOut);
```

Reports the digest algorithm signer `signerIndex` declares, so the caller can hash the content
with it before calling [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sd` | in | `const SSFCMSSignedData_t *` | Parsed message. Must not be `NULL`. |
| `signerIndex` | in | `uint8_t` | Signer to query; must be less than `sd->signersLen`. |
| `algOut` | out | `SSFCMSDigestAlg_t *` | Receives the algorithm. Must not be `NULL`. |

**Returns:** `true` if the signer's digest algorithm is one the module supports; `false`
otherwise, in which case that signer can never verify.

---

<a id="ssfcmsverifydigest"></a>

### [↑](#functions) [`bool SSFCMSVerifyDigest()`](#functions)

```c
bool SSFCMSVerifyDigest(const SSFCMSSignedData_t *sd, const uint8_t *digest, uint32_t digestLen,
                        SSFCMSDigestAlg_t digestAlg, const uint8_t **trustDer,
                        const uint32_t *trustDerLen, uint8_t trustCount, uint64_t nowUnixSec,
                        SSFCMSVerifyResult_t *resultOut);
```

Verifies the message against a content digest the caller computed, running the steps under
**Verification order** in [Notes](#notes) for each signer until one passes.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sd` | in | `const SSFCMSSignedData_t *` | Parsed message. Must not be `NULL`. |
| `digest` | in | `const uint8_t *` | Digest of the signed content. Must not be `NULL`. |
| `digestLen` | in | `uint32_t` | Length of `digest`; must be the output size of `digestAlg`. Must be greater than `0`. |
| `digestAlg` | in | `SSFCMSDigestAlg_t` | Algorithm that produced `digest`. Must be a valid enumerator. |
| `trustDer` | in | `const uint8_t **` | Array of DER trust-anchor certificates. No entry may be `NULL`. |
| `trustDerLen` | in | `const uint32_t *` | Length of each `trustDer[j]`. |
| `trustCount` | in | `uint8_t` | Number of anchors; must be at least `1`. |
| `nowUnixSec` | in | `uint64_t` | Time at which every certificate must be valid. |
| `resultOut` | out | `SSFCMSVerifyResult_t *` | Receives which signer verified and what it asserted; zeroed on `false`. Must not be `NULL`. |

**Returns:** `true` if some signer verifies completely; `false` otherwise, with the reason
reported through the trace callback when one is installed.

<a id="ex-verify"></a>

```c
void VerifyFile(const uint8_t *sigDer, uint32_t sigDerLen, const uint8_t *rootDer,
                uint32_t rootDerLen, uint64_t nowUnixSec)
{
    SSFCMSSignedData_t sd;
    SSFCMSDigestAlg_t alg;
    SSFCMSVerifyResult_t res;
    uint8_t digest[SSF_SHA2_512_BYTE_SIZE] = { 0 };
    uint32_t digestLen = SSF_SHA2_256_BYTE_SIZE;
    const uint8_t *trust[1] = { rootDer };
    uint32_t trustLen[1] = { rootDerLen };

    if (SSFCMSParse(sigDer, sigDerLen, &sd) && SSFCMSGetDigestAlg(&sd, 0u, &alg))
    {
        /* Hash the file with alg (ssfsha2 or ssfsha3 Begin / Update / End, chunk by chunk) */
        /* into digest, and set digestLen to that algorithm's size (SHAKE256: 64 bytes)     */
        if (SSFCMSVerifyDigest(&sd, digest, digestLen, alg, trust, trustLen, 1u, nowUnixSec,
                               &res))
        {
            /* Signed by res.signerSubject, trusted via rootDer; res.signingTime if present */
            /* A signer that always signs attributes: also require res.hasSignedAttrs       */
        }
    }
}
```

---

<a id="ssfcmsverifyattached"></a>

### [↑](#functions) [`bool SSFCMSVerifyAttached()`](#functions)

```c
bool SSFCMSVerifyAttached(const SSFCMSSignedData_t *sd, const uint8_t **trustDer,
                          const uint32_t *trustDerLen, uint8_t trustCount, uint64_t nowUnixSec,
                          SSFCMSVerifyResult_t *resultOut);
```

Verifies a message that carries its content in `eContent`, digesting that content with each
signer's algorithm. Returns `false` without verifying anything when the content is detached.
Parameters are as for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) without the digest.

**Returns:** `true` if some signer verifies completely; `false` otherwise.

---

<a id="ssfcmsverifystreambegin"></a>

### [↑](#functions) [`bool SSFCMSVerifyStreamBegin()`](#functions)

```c
bool SSFCMSVerifyStreamBegin(SSFCMSStreamContext_t *ctx, const SSFCMSSignedData_t *sd,
                             uint8_t signerIndex, const uint8_t **trustDer,
                             const uint32_t *trustDerLen, uint8_t trustCount,
                             uint64_t nowUnixSec);
```

Starts verifying detached content through signer `signerIndex`, running every check that does
not need the content (see **Streaming detached content** in [Notes](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFCMSStreamContext_t *` | Stream state. Must not be `NULL` and must not be in use (zeroed, or after End or DeInit). |
| `sd` | in | `const SSFCMSSignedData_t *` | Parsed message with detached content. Must not be `NULL`; it, its DER and the trust anchors must stay valid and unmodified until End. |
| `signerIndex` | in | `uint8_t` | Signer to verify; an index at or past `sd->signersLen` makes Begin return `false`. |
| `trustDer` | in | `const uint8_t **` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest). |
| `trustDerLen` | in | `const uint32_t *` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest). |
| `trustCount` | in | `uint8_t` | Number of anchors; must be at least `1`. |
| `nowUnixSec` | in | `uint64_t` | Time at which every certificate must be valid. |

**Returns:** `true` if the content may be streamed; `false` if the signer cannot verify, in
which case Update ignores data and End returns `false`. Either way the context must be ended
with End or released with DeInit.

---

<a id="ssfcmsverifystreamupdate"></a>

### [↑](#functions) [`void SSFCMSVerifyStreamUpdate()`](#functions)

```c
void SSFCMSVerifyStreamUpdate(SSFCMSStreamContext_t *ctx, const uint8_t *dataOpt,
                              uint32_t dataLen);
```

Feeds the next `dataLen` bytes of the content. Chunks may be of any size, including `0`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFCMSStreamContext_t *` | A context Begin set up. Must not be `NULL`. |
| `dataOpt` | in | `const uint8_t *` | The next bytes; may be `NULL` only when `dataLen` is `0`. |
| `dataLen` | in | `uint32_t` | Number of bytes. |

---

<a id="ssfcmsverifystreamend"></a>

### [↑](#functions) [`bool SSFCMSVerifyStreamEnd()`](#functions)

```c
bool SSFCMSVerifyStreamEnd(SSFCMSStreamContext_t *ctx, SSFCMSVerifyResult_t *resultOut);
```

Finishes the stream: with signed attributes, compares `message-digest` with the content's digest
and verifies the signature over the attributes; without them, finishes the HSS / LMS or
ML-DSA verification of the content. Zeroes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFCMSStreamContext_t *` | A context Begin set up. Must not be `NULL`. |
| `resultOut` | out | `SSFCMSVerifyResult_t *` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest); `hasSigningTime` is `false` for a signer without signed attributes. Must not be `NULL`. |

**Returns:** `true` if the signer verifies the streamed content completely; `false` otherwise.

<a id="ex-stream"></a>

```c
uint32_t ReadImage(uint8_t *buf, uint32_t bufSize);  /* The application's reader, 0 at the end */

void VerifyImage(const uint8_t *sigDer, uint32_t sigDerLen, const uint8_t *rootDer,
                 uint32_t rootDerLen, uint64_t nowUnixSec)
{
    SSFCMSSignedData_t sd;
    SSFCMSStreamContext_t ctx;
    SSFCMSVerifyResult_t res;
    const uint8_t *trust[1] = { rootDer };
    uint32_t trustLen[1] = { rootDerLen };
    uint8_t chunk[256];
    uint32_t n;

    if (!SSFCMSParse(sigDer, sigDerLen, &sd)) return;
    memset(&ctx, 0, sizeof(ctx));
    if (SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u, nowUnixSec))
    {
        while ((n = ReadImage(chunk, sizeof(chunk))) > 0u)
        {
            SSFCMSVerifyStreamUpdate(&ctx, chunk, n);
        }
    }
    if (SSFCMSVerifyStreamEnd(&ctx, &res))
    {
        /* The image is signed by res.signerSubject, trusted via rootDer; refuse it if */
        /* res.hasSignedAttrs is not the form the signer issues                        */
    }
}
```

---

<a id="ssfcmsverifystreamdeinit"></a>

### [↑](#functions) [`void SSFCMSVerifyStreamDeInit()`](#functions)

```c
void SSFCMSVerifyStreamDeInit(SSFCMSStreamContext_t *ctx);
```

Releases a context Begin set up without producing a result, for a caller that abandons the
content part way. Zeroes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFCMSStreamContext_t *` | A context Begin set up. Must not be `NULL`. |

---

<a id="ssfcmssettracectx"></a>

### [↑](#functions) [`void SSFCMSSetTraceCtx()`](#functions)

```c
void SSFCMSSetTraceCtx(void (*fnOpt)(int, int, const char *, void *), void *userCtxOpt);
```

Installs the module-wide trace callback, with the shape of
[`SSFTLSTraceFn_t`](ssftls.md), receiving `SSF_TLS_TRACE_ERROR` or `SSF_TLS_TRACE_DEBUG`, the
category `SSF_TLS_TRACE_CERT`, a formatted message and `userCtxOpt`. Pass `NULL` to disable.
With [`SSF_TLS_CONFIG_ENABLE_TRACE`](ssftls.md#configuration) at its default `0` the function is
compiled out and calls to it compile to nothing.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fnOpt` | in (opt) | `void (*)(int, int, const char *, void *)` | Trace callback, or `NULL` to disable. |
| `userCtxOpt` | in (opt) | `void *` | Opaque pointer passed back to `fnOpt`; may be `NULL`. |
