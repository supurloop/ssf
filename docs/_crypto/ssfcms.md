# ssfcms — CMS SignedData Verifier

[SSF](../../README.md) | [Crypto](../../_crypto/README.md)

Verifies RFC 5652 CMS `SignedData` (detached signatures, firmware manifests, S/MIME; PKCS#7
only with content of type data) against a caller-supplied trust store,
including HSS / LMS (RFC 9708), ML-DSA (RFC 9882) and SLH-DSA (RFC 9814) signers. Zero-copy; verify only, no encoder.

[Dependencies](#dependencies) | [Limitations](#limitations) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Test Data](#test-data)

<a id="dependencies"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfasn1`](../_codec/ssfasn1.md) — DER decoding
- [`ssfx509`](../_codec/ssfx509.md) — certificates, signature and chain verification
- [`ssfsha2`](ssfsha2.md) — content digests
- [`ssfsha3`](ssfsha3.md) — SHAKE256 and SHAKE128 digests, when `SSF_SHA3_CONFIG_ENABLE` is `1`
- [`ssflms`](ssflms.md), [`ssfmldsa`](ssfmldsa.md), [`ssfslhdsa`](ssfslhdsa.md) — streaming
  verify of HSS / LMS, ML-DSA and SLH-DSA signers without signed attributes, when enabled
- [`ssfcrypt`](ssfcrypt.md) — constant-time digest comparison
- [`ssftls`](ssftls.md) — trace callback type and macros

<a id="limitations"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Limitations

- **SignedData only**; other `ContentInfo` types are not recognized.
- **DER only.** BER indefinite lengths (the `openssl cms -sign` default; use `-noindef`) and
  constructed OCTET STRING content fail to parse.
- **Bounded.** More than the configured [DER length](#cfg-max-der-len),
  [signers](#cfg-max-signers), [certificates](#cfg-max-certs) or
  [digest algorithms](#cfg-max-digest-algs) fails the parse. A `signedAttrs` longer than
  [`SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN`](#cfg-max-signed-attrs-len) parses but cannot verify.
- **Digests:** SHA-256, SHA-384, SHA-512, and SHAKE256 (64 bytes) and SHAKE128 (32 bytes) when
  `ssfsha3` is built. SHA-1 and MD5 are rejected. With signed attributes SHAKE128 verifies
  only [SLH-DSA](#slh-dsa) 128 signers; without them the digest algorithm of an ML-DSA or
  SLH-DSA signer is not compared with the set.
- **Signatures**, as [`ssfx509`](../_codec/ssfx509.md) supports them: `ecdsa-with-SHA256` /
  `-SHA384` (P-256, P-384); `rsaEncryption` (hash from the digest algorithm, RFC 3370);
  `sha256/384/512WithRSAEncryption` (parameters `NULL` or absent); `id-RSASSA-PSS` (RFC 4056),
  within the limits of the signer key's own parameters;
  `id-Ed25519` with SHA-512 (RFC 8419); [HSS / LMS](#hss-lms); [ML-DSA](#ml-dsa);
  [SLH-DSA](#slh-dsa).
- **Versions:** `SignerInfo` 1 with `issuerAndSerialNumber` or 3 with `subjectKeyIdentifier`;
  `SignedData` 5 when `certificates` or `crls` holds an `other` entry, else 4 when
  `certificates` holds a version 2 attribute certificate, else 3 when a `SignerInfo` is version
  3, `eContentType` is not `id-data` or `certificates` holds a version 1 attribute certificate,
  else 1 (RFC 5652 §5.1). A mismatch fails the parse.
- **Not implemented:** revocation (`crls` entries skipped), countersignatures and timestamps in
  `unsignedAttrs` (skipped), other `CertificateChoices` (skipped), and verifying a signer
  without signed attributes from a bare digest.
- **Not checked:** the `signing-certificate` attributes (RFC 5035 §5.4), which name the hash of
  the signer's certificate. If a signer has two certificates for one key, any that
  matches its issuer and serial or SKID and has a valid chain is used, whichever the attribute
  names. If your policy needs it, compare the result's certificate with the attribute.
- **Streaming** takes one signer per pass. Detached content without signed attributes streams
  only for HSS / LMS, ML-DSA and SLH-DSA; RSA, ECDSA and Ed25519 signers without signed
  attributes verify only attached content.

<a id="notes"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Notes

- **The DER passed to [`SSFCMSParse()`](#ssfcmsparse) must outlive** the
  [`SSFCMSSignedData_t`](#type-signeddata) and [`SSFCMSVerifyResult_t`](#type-result); their
  pointers point into it.
- **Parse is strict:** any DER error, trailing bytes, unexpected `contentType` or version, SHA-2
  digest parameters other than absent or `NULL`, any for `id-shake256` and `id-shake128` (not
  checked in a SignerInfo whose digest is ignored, [below](#ml-dsa)),
  `signedAttrs` missing `content-type` or `message-digest`, a repeated or multi-valued
  `content-type`, `message-digest`, `signing-time` or `CMSAlgorithmProtection`, or a
  `CMSAlgorithmProtection` without `signatureAlgorithm` or with `macAlgorithm` as well (RFC 6211
  allows exactly one), anything after an attribute's value `SET`, `signedAttrs` out of DER
  order, or an empty OID returns `false`. Unknown attributes are not interpreted, but each of
  their values must be one whole TLV; non-certificate entries in `certificates` are skipped.
  Neither can change what the signature covers or which chains are valid.
- **Accepted, though not RFC 5652:** the other sets out of DER order; anything in
  `unsignedAttrs`, which is skipped unread, `content-type` and `message-digest` included; a
  countersignature as a signed attribute; and a `signing-time` in either time form for any year
  (one before 1970 reads as `0`).
- **Which verify to call:** for a detached file, parse, read the algorithm with
  [`SSFCMSGetDigestAlg()`](#ssfcmsgetdigestalg), hash the file, then
  [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest); or stream it ([below](#streaming)). For
  content in the message use [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached).
  `SSFCMSVerifyDigest()` refuses a message with attached content: with signed attributes it
  would check only the given digest, so the attached copy could be replaced under a valid
  signature.
- **Signers it cannot use (RFC 5652 5.1):** a SignerInfo with a version other than 1 or 3 is
  skipped and counted in `signersSkipped`; one with an unknown digest or signature algorithm,
  such as Ed448, is kept in `signers[]` but never verifies. Neither stops another signer from
  verifying. If your policy needs every signer checked, require `signersSkipped` to be `0`.
- **Verification order, per signer:** digest algorithm supported and listed in
  `digestAlgorithms` (ignored for [ML-DSA](#ml-dsa) and [SLH-DSA](#slh-dsa) without signed
  attributes); digest matches; `CMSAlgorithmProtection`, if present, equals the
  SignerInfo's algorithms (RFC 6211; parameters byte for byte, absent and `NULL` alike, so a
  default written out on one side only, which is not DER, is refused); with signed attributes,
  `content-type` equals `eContentType` and `message-digest` equals the digest (constant time), and the signature
  covers the attributes; without them it covers the content, which must be attached `id-data`;
  the signer certificate is found by issuer and serial or SKID among the embedded certificates,
  then the anchors, and each match is tried in that order until one's chain passes
  `SSFX509VerifyChainPurpose()` for the caller's `purpose` at `nowUnixSec` (see
  [`ssfx509`](../_codec/ssfx509.md#notes)); only then is the signature verified with its key. The
  first signer that passes wins. The failed signature checks allowed in one chain are counted
  over the whole call, every match and signer included
  ([`SSFX509VerifyChainLimit()`](../_codec/ssfx509.md#ssfx509verifychainlimit)), so a file
  full of decoys costs at most 8 failed checks; once they are used up, the call returns `false`.
- **Accept only the form your signer issues.** A signature over signed attributes also verifies
  as a signature over content equal to those attributes (RFC 5652 §5.4). After a verify returns
  `true`, check `hasSignedAttrs` in the [result](#type-result) (for a stream, check
  `sd.signers[i].signedAttrs` before Begin) and refuse the other form.
- <a id="streaming"></a>**Streaming:** Begin runs every check that needs no content, the
  signer's algorithms, parameters and signature length against its key included
  ([`SSFX509CheckSignature()`](../_codec/ssfx509.md#ssfx509checksignature)), so a message that
  cannot verify is refused before any content is read; End checks the digest and the
  signature. Attached content is refused by Begin. After a `false` Begin, Update ignores
  data and End returns `false`, so checking only End is enough. To try another signer, stream
  again.
- **Keep the message, `SSFCMSSignedData_t`, trust anchors and signer certificate unmodified
  from Begin to End**; the context points into them. End rechecks a hash of the bytes Begin
  checked and fails if they changed, but does not check `SSFCMSSignedData_t` or catch changes
  made while End runs.
- <a id="hss-lms"></a>**HSS / LMS signers (RFC 9708):** `id-alg-hss-lms-hashsig`, parameters
  absent, HSS key (RFC 9802 certificate). `digestAlgorithm` must be the tree's hash: `id-sha256`
  for the SHA-256 families, `id-shake256` for the SHAKE256 families. Without signed attributes
  verify through [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached) or streaming, never
  [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest). The [`ssflms`](ssflms.md) build decides which
  keys verify.
- <a id="ml-dsa"></a>**ML-DSA signers (RFC 9882):** `id-ml-dsa-44` / `-65` / `-87`, parameters
  absent, key with the same OID (RFC 9881 certificate); pure ML-DSA, empty context. With signed
  attributes the digest must be at least as strong as the set:

  | Signer | Digests accepted with signed attributes |
  |--------|-----------------------------------------|
  | ML-DSA-44 | SHA-256, SHA-384, SHA-512, SHAKE256 |
  | ML-DSA-65 | SHA-384, SHA-512, SHAKE256 |
  | ML-DSA-87 | SHA-512, SHAKE256 |

  Without signed attributes verify through [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached) or
  streaming; the SignerInfo's `digestAlgorithm` is ignored, whatever it holds (RFC 9882 3.3).
  Sets not built in [`ssfmldsa`](ssfmldsa.md#configuration) are unsupported.
- <a id="slh-dsa"></a>**SLH-DSA signers (RFC 9814):** `id-slh-dsa-sha2-128s` ..
  `id-slh-dsa-shake-256f`, parameters absent, key with the same OID (RFC 9909 certificate);
  pure SLH-DSA, empty context. With signed attributes the digest must give at least twice the
  set's hash size, 2n bytes (RFC 9814 4); the set's own digest (RFC 9814's list) is marked *:

  | Signer | Digests accepted with signed attributes |
  |--------|-----------------------------------------|
  | SHA2-128s / f | SHA-256*, SHA-384, SHA-512, SHAKE128, SHAKE256 |
  | SHAKE-128s / f | SHA-256, SHA-384, SHA-512, SHAKE128*, SHAKE256 |
  | SHA2-192s / f | SHA-384, SHA-512*, SHAKE256 |
  | SHAKE-192s / f | SHA-384, SHA-512, SHAKE256* |
  | SHA2-256s / f, SHAKE-256s / f | SHA-512, SHAKE256 (SHA-512* for SHA2, SHAKE256* for SHAKE) |

  Without signed attributes verify through [`SSFCMSVerifyAttached()`](#ssfcmsverifyattached) or
  streaming (the signature, parsed first, gives R before the content); the SignerInfo's
  `digestAlgorithm` is ignored, whatever it holds (RFC 9814 4). Signatures are 7.9 to 49.9 KB
  and certificates 8.1 to 50.2 KB; see [`SSF_CMS_CONFIG_MAX_DER_LEN`](#cfg-max-der-len).
  Families not built in [`ssfslhdsa`](ssfslhdsa.md#configuration) are unsupported.
- **Trust anchors** are usually a root or intermediate not embedded in the message. A self-signed
  signer certificate that is itself an anchor is accepted.
- **Time:** certificates are checked at `nowUnixSec`, never at `signing-time`, which is only
  reported.
- **Trace:** failure reasons (prefixed `CMS:`) go to the [`ssftls`](ssftls.md) callback set by
  [`SSFCMSSetTraceCtx()`](#ssfcmssettracectx), category `SSF_TLS_TRACE_CERT`, only when
  [`SSF_TLS_CONFIG_ENABLE_TRACE`](ssftls.md#configuration) is `1`.

<a id="configuration"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Configuration

Options live in [`_opt/ssfcms_opt.h`](../../_opt/ssfcms_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="cfg-max-der-len"></a>`SSF_CMS_CONFIG_MAX_DER_LEN` | `155648` | Longest message accepted; sizes nothing. The default fits SLH-DSA-256f with two certificates (~150 KB); `24576` fits ML-DSA-87 with two certificates, and without ML-DSA and SLH-DSA `8192` is ample. |
| <a id="cfg-max-signers"></a>`SSF_CMS_CONFIG_MAX_SIGNERS` | `2` | Signers retained, 1 to 255. |
| <a id="cfg-max-certs"></a>`SSF_CMS_CONFIG_MAX_CERTS` | `4` | Embedded certificates retained. [`SSF_X509_CONFIG_MAX_CHAIN_DEPTH`](../_codec/ssfx509.md#cfg-max-chain-depth) must be at least this + 1 (`#error`); each extra depth costs 2 B of stack. |
| <a id="cfg-max-digest-algs"></a>`SSF_CMS_CONFIG_MAX_DIGEST_ALGS` | `2` | `digestAlgorithms` entries retained, 1 to 255. |
| <a id="cfg-max-signed-attrs-len"></a>`SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN` | `512` | Largest `signedAttrs` that can verify; sizes a stack buffer. OpenSSL's default set is ~150 B. |

The unit-test entry point is gated by `SSF_CONFIG_CMS_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 6.7–6.9 KB | — | 6.1–10.3 KB | — |

- **Peak Stack:** signer chain verification, which follows the [ssfx509](../_codec/ssfx509.md#resources) limits and the largest signature algorithm enabled. One signer and certificate with P-256, RSA-2048 and ML-DSA-44 only is the low end, where ssfx509's ML-DSA check is the deepest (3.9 KB with every ML-DSA set off).
- **Streaming context:** the caller's [`SSFCMSStreamContext_t`](#type-stream) is 400 bytes on Cortex-M with every LMS family, ML-DSA, SLH-DSA and SHA-3 enabled (408 on x86-64); it holds one hash, `ssflms`, `ssfmldsa` or `ssfslhdsa` context and the 32-byte digest of what Begin checked.
- **Debug:** `SSF_TLS_CONFIG_ENABLE_TRACE` `1` adds three pointers of static RAM; it is off in every measured configuration.


<a id="api-summary"></a>

## [↑](#ssfcms--cms-signeddata-verifier) API Summary

<!-- doccheck: include ssfcms.h -->

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFCMSParse(der, derLen, sdOut)`](#ssfcmsparse) | Parse a `SignedData` message |
| [`bool SSFCMSGetDigestAlg(sd, signerIndex, algOut)`](#ssfcmsgetdigestalg) | A signer's digest algorithm |
| [`bool SSFCMSVerifyDigest(sd, digest, digestLen, digestAlg, trustDer, trustDerLen, trustCount, purpose, nowUnixSec, resultOut)`](#ssfcmsverifydigest) | Verify against the caller's content digest |
| [`bool SSFCMSVerifyAttached(sd, trustDer, trustDerLen, trustCount, purpose, nowUnixSec, resultOut)`](#ssfcmsverifyattached) | Verify attached content |
| [`bool SSFCMSVerifyStreamBegin(ctx, sd, signerIndex, trustDer, trustDerLen, trustCount, purpose, nowUnixSec)`](#ssfcmsverifystreambegin) | Start streaming detached content through one signer |
| [`void SSFCMSVerifyStreamUpdate(ctx, dataOpt, dataLen)`](#ssfcmsverifystreamupdate) | Feed a chunk |
| [`bool SSFCMSVerifyStreamEnd(ctx, resultOut)`](#ssfcmsverifystreamend) | Finish and verify |
| [`void SSFCMSVerifyStreamDeInit(ctx)`](#ssfcmsverifystreamdeinit) | Abandon a stream |
| [`void SSFCMSSetTraceCtx(fnOpt, userCtxOpt)`](#ssfcmssettracectx) | Install the trace callback |

### Types

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-digest"></a>`SSFCMSDigestAlg_t` | Enum | `SSF_CMS_DIGEST_SHA256`, `_SHA384`, `_SHA512`, `_SHAKE256` (64 bytes), `_SHAKE128` (32 bytes; the SHAKEs only with `ssfsha3`); `_MIN` / `_MAX` are bounds. |
| <a id="type-cert"></a>`SSFCMSCert_t` | Struct | Embedded certificate DER span: `der` / `derLen`. |
| <a id="type-signer"></a>`SSFCMSSignerInfo_t` | Struct | One `SignerInfo`: `version`; `sidIssuerRaw` / `sidSerial` (v1) or `sidSkid` (v3); `digestAlgOidRaw`; `signedAttrs` TLV (`NULL` if absent) with `contentTypeOidRaw`, `messageDigest`, `hasSigningTime` / `signingTime`, `hasAlgProtection` / `apDigestAlgOidRaw` / `apSigAlgOidRaw` / `apSigAlgParams`; `sigAlgOidRaw` / `sigAlgParams`; `signature`. Each pointer has a `Len`. |
| <a id="type-signeddata"></a>`SSFCMSSignedData_t` | Struct | Parsed `SignedData`: `version`; `digestAlgOidRaw[]` / `digestAlgsLen`; `eContentTypeOidRaw`; `hasEContent` / `eContent`; `certs[]` / `certsLen`; `signers[]` / `signersLen`; `signersSkipped`, SignerInfos of an unknown version, not in `signers[]`. |
| <a id="type-result"></a>`SSFCMSVerifyResult_t` | Struct | `signerIndex`; `signerSubject` ([`SSFX509Name_t`](../_codec/ssfx509.md#type-name)); `hasSigningTime` / `signingTime`; `hasSignedAttrs` (`true` if the signature covered signed attributes, `false` if the content; [see Notes](#notes)). |
| <a id="type-stream"></a>`SSFCMSStreamContext_t` | Struct | Streaming context; zero before the first Begin. Opaque. |

<a id="function-reference"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Function Reference

<a id="ssfcmsparse"></a>

### [↑](#functions) [`bool SSFCMSParse()`](#functions)

```c
bool SSFCMSParse(const uint8_t *der, uint32_t derLen, SSFCMSSignedData_t *sdOut);
```

Parses a DER `ContentInfo` carrying `SignedData`, with the checks under **Parse is strict** in
[Notes](#notes).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in | `const uint8_t *` | Message. Non-`NULL`; must outlive `*sdOut`. |
| `derLen` | in | `uint32_t` | Length; at most [`SSF_CMS_CONFIG_MAX_DER_LEN`](#cfg-max-der-len) or `false` |
| `sdOut` | out | `SSFCMSSignedData_t *` | Parsed message. Non-`NULL`. |

**Returns:** `true` on success; `false` on any violation, leaving `*sdOut` undefined.

---

<a id="ssfcmsgetdigestalg"></a>

### [↑](#functions) [`bool SSFCMSGetDigestAlg()`](#functions)

```c
bool SSFCMSGetDigestAlg(const SSFCMSSignedData_t *sd, uint8_t signerIndex,
                        SSFCMSDigestAlg_t *algOut);
```

Reports a signer's digest algorithm, to hash the content for
[`SSFCMSVerifyDigest()`](#ssfcmsverifydigest).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sd` | in | `const SSFCMSSignedData_t *` | Parsed message. Non-`NULL`. |
| `signerIndex` | in | `uint8_t` | Signer. `< sd->signersLen` when there are signers. |
| `algOut` | out | `SSFCMSDigestAlg_t *` | Algorithm. Non-`NULL`. |

**Returns:** `true` if the algorithm is supported; `false` if not, and that signer cannot verify,
or if `sd` has no signers (a certs-only blob parses with `signersLen` 0, as does one whose signers
were all skipped).

---

<a id="ssfcmsverifydigest"></a>

### [↑](#functions) [`bool SSFCMSVerifyDigest()`](#functions)

```c
bool SSFCMSVerifyDigest(const SSFCMSSignedData_t *sd, const uint8_t *digest, uint32_t digestLen,
                        SSFCMSDigestAlg_t digestAlg, const uint8_t **trustDer,
                        const uint32_t *trustDerLen, uint8_t trustCount, SSFX509Purpose_t purpose,
                        uint64_t nowUnixSec, SSFCMSVerifyResult_t *resultOut);
```

Verifies against a content digest the caller computed, trying each signer in the
[verification order](#notes) until one passes.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sd` | in | `const SSFCMSSignedData_t *` | Parsed message. Non-`NULL`. |
| `digest` | in | `const uint8_t *` | Content digest. Non-`NULL`. |
| `digestLen` | in | `uint32_t` | `> 0`; must be `digestAlg`'s output size to verify |
| `digestAlg` | in | `SSFCMSDigestAlg_t` | Algorithm of `digest`; a valid enumerator |
| `trustDer` | in | `const uint8_t **` | Trust-anchor certificates (DER). Non-`NULL`, no `NULL` entries. |
| `trustDerLen` | in | `const uint32_t *` | Length of each anchor. Non-`NULL`. |
| `trustCount` | in | `uint8_t` | Number of anchors. `>= 1`. |
| `purpose` | in | `SSFX509Purpose_t` | What the signer's certificate must be issued for: `SSF_X509_PURPOSE_CODE_SIGNING` (firmware, signed data) or `SSF_X509_PURPOSE_EMAIL_PROTECTION` (S/MIME), else traps; see [`SSFX509VerifyChainPurpose()`](../_codec/ssfx509.md#ssfx509verifychainpurpose) |
| `nowUnixSec` | in | `uint64_t` | Time at which certificates must be valid |
| `resultOut` | out | `SSFCMSVerifyResult_t *` | Signer that verified; zeroed on `false`. Non-`NULL`. |

**Returns:** `true` if some signer verifies; `false` otherwise, including whenever the content
is attached (reason via the trace callback).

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

    /* A certs-only blob parses but has no signer: GetDigestAlg returns false */
    if (SSFCMSParse(sigDer, sigDerLen, &sd) && SSFCMSGetDigestAlg(&sd, 0u, &alg))
    {
        /* Hash the file with alg into digest; set digestLen (SHAKE256: 64, SHAKE128: 32) */
        if (SSFCMSVerifyDigest(&sd, digest, digestLen, alg, trust, trustLen, 1u,
                               SSF_X509_PURPOSE_CODE_SIGNING, nowUnixSec, &res))
        {
            /* Signed by res.signerSubject; also check res.hasSignedAttrs */
        }
    }
}
```

---

<a id="ssfcmsverifyattached"></a>

### [↑](#functions) [`bool SSFCMSVerifyAttached()`](#functions)

```c
bool SSFCMSVerifyAttached(const SSFCMSSignedData_t *sd, const uint8_t **trustDer,
                          const uint32_t *trustDerLen, uint8_t trustCount,
                          SSFX509Purpose_t purpose, uint64_t nowUnixSec,
                          SSFCMSVerifyResult_t *resultOut);
```

Verifies content carried in `eContent`, digesting it with each signer's algorithm.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `sd` | in | `const SSFCMSSignedData_t *` | Parsed message. Non-`NULL`. |
| `trustDer` | in | `const uint8_t **` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) |
| `trustDerLen` | in | `const uint32_t *` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) |
| `trustCount` | in | `uint8_t` | Number of anchors. `>= 1`. |
| `purpose` | in | `SSFX509Purpose_t` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) |
| `nowUnixSec` | in | `uint64_t` | Time at which certificates must be valid |
| `resultOut` | out | `SSFCMSVerifyResult_t *` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) |

**Returns:** `true` if some signer verifies; `false` otherwise, or if the content is detached.

---

<a id="ssfcmsverifystreambegin"></a>

### [↑](#functions) [`bool SSFCMSVerifyStreamBegin()`](#functions)

```c
bool SSFCMSVerifyStreamBegin(SSFCMSStreamContext_t *ctx, const SSFCMSSignedData_t *sd,
                             uint8_t signerIndex, const uint8_t **trustDer,
                             const uint32_t *trustDerLen, uint8_t trustCount,
                             SSFX509Purpose_t purpose, uint64_t nowUnixSec);
```

Starts verifying detached content through one signer; runs every check that needs no content
([streaming](#streaming)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | out | `SSFCMSStreamContext_t *` | Zeroed, after End or DeInit, or one a `false` Begin left. Non-`NULL`. |
| `sd` | in | `const SSFCMSSignedData_t *` | Parsed message, detached content. Non-`NULL`; unmodified until End. |
| `signerIndex` | in | `uint8_t` | Signer; out of range returns `false` |
| `trustDer` | in | `const uint8_t **` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) |
| `trustDerLen` | in | `const uint32_t *` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) |
| `trustCount` | in | `uint8_t` | Number of anchors. `>= 1`. |
| `purpose` | in | `SSFX509Purpose_t` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest) |
| `nowUnixSec` | in | `uint64_t` | Time at which certificates must be valid |

**Returns:** `true` if the content may be streamed; `false` if the signer cannot verify. After a
`false` Begin, `Update` ignores its data, `End` returns `false`, and `DeInit` or another `Begin`
may follow in place of `End`.

---

<a id="ssfcmsverifystreamupdate"></a>

### [↑](#functions) [`void SSFCMSVerifyStreamUpdate()`](#functions)

```c
void SSFCMSVerifyStreamUpdate(SSFCMSStreamContext_t *ctx, const uint8_t *dataOpt,
                              uint32_t dataLen);
```

Feeds the next chunk of content; any size, including `0`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFCMSStreamContext_t *` | Context after Begin. Non-`NULL`. |
| `dataOpt` | in | `const uint8_t *` | Chunk. May be `NULL` if `dataLen` is `0`. |
| `dataLen` | in | `uint32_t` | Chunk length |

**Returns:** nothing.

---

<a id="ssfcmsverifystreamend"></a>

### [↑](#functions) [`bool SSFCMSVerifyStreamEnd()`](#functions)

```c
bool SSFCMSVerifyStreamEnd(SSFCMSStreamContext_t *ctx, SSFCMSVerifyResult_t *resultOut);
```

Checks the content digest and the signature (or finishes the HSS / LMS, ML-DSA or SLH-DSA verify
of the content), then zeroes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFCMSStreamContext_t *` | Context after Begin. Non-`NULL`. |
| `resultOut` | out | `SSFCMSVerifyResult_t *` | As for [`SSFCMSVerifyDigest()`](#ssfcmsverifydigest). Non-`NULL`. |

**Returns:** `true` if the signer verifies the streamed content; `false` otherwise.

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
    if (SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u,
                                SSF_X509_PURPOSE_CODE_SIGNING, nowUnixSec))
    {
        while ((n = ReadImage(chunk, sizeof(chunk))) > 0u)
        {
            SSFCMSVerifyStreamUpdate(&ctx, chunk, n);
        }
    }
    if (SSFCMSVerifyStreamEnd(&ctx, &res))
    {
        /* Signed by res.signerSubject; also check res.hasSignedAttrs */
    }
}
```

---

<a id="ssfcmsverifystreamdeinit"></a>

### [↑](#functions) [`void SSFCMSVerifyStreamDeInit()`](#functions)

```c
void SSFCMSVerifyStreamDeInit(SSFCMSStreamContext_t *ctx);
```

Abandons a stream without a result and zeroes the context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `SSFCMSStreamContext_t *` | Context after Begin. Non-`NULL`. |

**Returns:** nothing.

---

<a id="ssfcmssettracectx"></a>

### [↑](#functions) [`void SSFCMSSetTraceCtx()`](#functions)

```c
void SSFCMSSetTraceCtx(void (*fnOpt)(int, int, const char *, void *), void *userCtxOpt);
```

Installs the module-wide trace callback ([`SSFTLSTraceFn_t`](ssftls.md) shape). Compiles to
nothing unless [`SSF_TLS_CONFIG_ENABLE_TRACE`](ssftls.md#configuration) is `1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fnOpt` | in | `void (*)(int, int, const char *, void *)` | Callback, or `NULL` to disable |
| `userCtxOpt` | in | `void *` | Passed back to `fnOpt` |

**Returns:** nothing.

<a id="test-data"></a>

## [↑](#ssfcms--cms-signeddata-verifier) Test Data

- [`ssfcms_ut_fix.h`](../../unittest/_crypto/ssfcms_ut_fix.h): OpenSSL 3.2 `cms -sign` messages
  (ECDSA, RSA, PSS, `-keyid`, attached, no attributes, two signers, BER), a production-shaped
  firmware signature with an RFC 3161 token, and CA key-rollover messages.
- [`ssfcms_ut_mldsa.h`](../../unittest/_crypto/ssfcms_ut_mldsa.h): the RFC 9882 Appendix B
  messages, plus OpenSSL-signed messages per ML-DSA set.
- [`ssfcms_ut_slhdsa.h`](../../unittest/_crypto/ssfcms_ut_slhdsa.h): OpenSSL-signed messages
  per SLH-DSA set (attached with both certificates, detached under three digests, and without
  signed attributes), from [`gen_cms_slhdsa.py`](../../unittest/tools/gen_cms_slhdsa.py).
- [`ssfcms_ut_hss.h`](../../unittest/_crypto/ssfcms_ut_hss.h): pyhsslms-signed HSS / LMS
  messages per family, including one-field-wrong negatives.
- [`ssfcms_ut_pss.h`](../../unittest/_crypto/ssfcms_ut_pss.h): `id-RSASSA-PSS` signer and root
  keys whose parameters fit the signature or not, checked with OpenSSL, from
  [`gen_cms_pss.py`](../../unittest/tools/gen_cms_pss.py).
- Built at run time: Ed25519, `CMSAlgorithmProtection`, limit and malformed-attribute messages,
  and 100 reproducible code-signing chains (fixed-seed [`ssfprng`](ssfprng.md)).
