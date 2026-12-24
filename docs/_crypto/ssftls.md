# ssftls — TLS 1.3 Core Building Blocks

[SSF](../../README.md) | [Cryptography](../../_crypto/README.md)

TLS 1.3 (RFC 8446) primitives: the key schedule, the transcript hash, the AEAD record layer,
the wire-format constants and a trace callback. No handshake, certificate or socket handling
here; the TLS client [`ssftlsc`](../../_net/ssftlsc.h) builds those on this module. RFC 9846
obsoletes RFC 8446 with the same protocol; section numbers here are RFC 8446's.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssftls.h -->

<a id="dependencies"></a>

## [↑](#ssftls--tls-13-core-building-blocks) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfstr`](../_codec/ssfstr.md) — label length
- [`ssfhkdf`](ssfhkdf.md), [`ssfhmac`](ssfhmac.md), [`ssfsha2`](ssfsha2.md) — key schedule and
  transcript hash
- [`ssfaesgcm`](ssfaesgcm.md), [`ssfaesccm`](ssfaesccm.md),
  [`ssfchacha20poly1305`](ssfchacha20poly1305.md) — AEAD backends ([suites](#suites))

A peer built on this module also needs `SSFHKDFExtract` from [`ssfhkdf`](ssfhkdf.md), a key
share ([`ssfx25519`](ssfx25519.md), [`ssfecdsa`](ssfecdsa.md#ecdh)) and a CertificateVerify
signature ([`ssfecdsa`](ssfecdsa.md), [`ssfed25519`](ssfed25519.md), [`ssfrsa`](ssfrsa.md)).

<a id="notes"></a>

## [↑](#ssftls--tls-13-core-building-blocks) Notes

- **Use the suite's hash everywhere:** `SSF_HMAC_HASH_SHA384` for `AES_256_GCM_SHA384`,
  `SSF_HMAC_HASH_SHA256` for the rest, in every key-schedule and transcript call.
- **Feed every handshake message to the transcript**, header included, once, in wire order. A
  missed or reordered message shows up later as a Finished mismatch. After a HelloRetryRequest the
  first ClientHello is replaced by a `message_hash` message holding its hash (RFC 8446 4.4.1). The
  handshake's transcript ends with the client's Finished; later messages are not added.
- **One record state per direction.** Zero it before the first `Init`; to re-key
  (`KeyUpdate`), `DeInit` then `Init` with the new key and IV.
- **Re-key before the AEAD limit.** The record layer does not count records; for AES-GCM,
  RFC 8446 §5.5 allows about 2^24.5 full-size records per key; for AES-CCM, RFC 9147 §4.5.3
  allows 2^23. `ssftlsrec` updates its keys within both.
- **A `false` from Encrypt/Decrypt is fatal:** close the connection. This includes the
  sequence number reaching `UINT64_MAX`, which would repeat a nonce.
- The record header always carries type `application_data` (`0x17`) and version `0x0303`; the
  real content type travels inside the ciphertext.
- Secrets outside this module (handshake, master and traffic secrets) are the caller's: wipe
  them with `SSFCryptSecureZero()` once used. The module wipes its own (record keys on
  `DeInit`, the finished key on return).
- ChaCha20-Poly1305 is the timing-hardened suite (on cores with a constant-time multiply; see
  [`ssfpoly1305`](ssfpoly1305.md)); AES-GCM and AES-CCM use table-based AES.

<a id="suites"></a>

| Value | Suite | AEAD | Key (bytes) | Tag (bytes) | Hash |
|-------|-------|------|-------------|-------------|------|
| `0x1301` | `SSF_TLS_CS_AES_128_GCM_SHA256` | `ssfaesgcm` | 16 | 16 | SHA-256 |
| `0x1302` | `SSF_TLS_CS_AES_256_GCM_SHA384` | `ssfaesgcm` | 32 | 16 | SHA-384 |
| `0x1303` | `SSF_TLS_CS_CHACHA20_POLY1305_SHA256` | `ssfchacha20poly1305` | 32 | 16 | SHA-256 |
| `0x1304` | `SSF_TLS_CS_AES_128_CCM_SHA256` | `ssfaesccm` | 16 | 16 | SHA-256 |
| `0x1305` | `SSF_TLS_CS_AES_128_CCM_8_SHA256` | `ssfaesccm` | 16 | 8 | SHA-256 |

`AES_128_CCM_8` has a short tag and is not "Recommended" (RFC 8447): use it only where a profile
requires it. `ssftlsc` never offers it and `ssftlsd` refuses it.

The IV is always `SSF_TLS_IV_SIZE` (12) bytes. A record is `5 + ptLen + 1 + tag` bytes.

<a id="configuration"></a>

## [↑](#ssftls--tls-13-core-building-blocks) Configuration

Options are in [`_opt/ssftls_opt.h`](../../_opt/ssftls_opt.h).

| Macro | Default | Description |
|-------|---------|-------------|
| `SSF_TLS_CONFIG_MAX_ALPN_LEN` | `32` | Largest ALPN list `SSFTLSCSetALPN()` accepts (names plus one length byte each). At most `SSF_TLSC_CH_SIZE - 6 - SSF_TLSC_CH1_MAX_NO_ALPN` ([ssftlsc](../../_net/README.md)), so the ClientHello fits the TLS client's buffer: `666` with the default hybrid groups, `217` with none or with `SSF_TLSC_CONFIG_MAX_HRR_COOKIE` set. Larger is a compile error. |
| `SSF_TLS_CONFIG_ENABLE_TRACE` | `0` (`1` when `SSF_CONFIG_X509_UNIT_TEST` or `SSF_CONFIG_CMS_UNIT_TEST` is `1`) | `1` compiles in the trace messages that `SSFX509SetTraceCtx()` / `SSFCMSSetTraceCtx()` callbacks receive; each call then formats into a 256-byte stack buffer. `0` saves about 3.7 KB flash in ssfx509 and 1.4 KB in ssfcms, the `snprintf` dependency (3.8 KB newlib-nano, 26 KB newlib) and 240-272 B of stack per tracing function; the `SetTraceCtx` calls still compile but do nothing. |

<a id="resources"></a>

## [↑](#ssftls--tls-13-core-building-blocks) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.0 KB | — | 2.5 KB | — |

- No levers move these figures. The peak is in the Finished computation (HMAC over SHA-384).
- **Debug:** `SSF_TLS_CONFIG_ENABLE_TRACE` is off in every measured configuration.

<a id="api-summary"></a>

## [↑](#ssftls--tls-13-core-building-blocks) API Summary

<a id="functions"></a>

### Functions

**[Key schedule](#key-schedule)**

| Function | Description |
|----------|-------------|
| [`void SSFTLSHkdfExpandLabel(hash, secret, secretLen, labelStr, context, contextLen, okmOut, okmLen)`](#ssftlshkdfexpandlabel) | `HKDF-Expand-Label` (§7.1) |
| [`void SSFTLSDeriveSecret(hash, secret, secretLen, labelStr, transcriptHash, transcriptHashLen, okmOut, okmLen)`](#ssftlsderivesecret) | `Derive-Secret` (§7.1) |
| [`void SSFTLSDeriveTrafficKeys(hash, trafficSecret, trafficSecretLen, keyOut, keyLen, ivOut, ivLen)`](#ssftlsderivetraffickeys) | Traffic key and IV (§7.3) |
| [`void SSFTLSComputeFinished(hash, baseKey, baseKeyLen, transcriptHash, transcriptHashLen, verifyDataOut, verifyDataLen)`](#ssftlscomputefinished) | Finished `verify_data` (§4.4.4) |

**[Transcript hash](#transcript-hash)**

| Function | Description |
|----------|-------------|
| [`void SSFTLSTranscriptInit(t, hash)`](#ssftlstranscriptinit) | Start a transcript hash |
| [`void SSFTLSTranscriptUpdate(t, data, dataLen)`](#ssftlstranscriptupdate) | Add handshake bytes |
| [`void SSFTLSTranscriptHash(t, hashOut, hashSize)`](#ssftlstranscripthash) | Current hash; the transcript continues |
| [`void SSFTLSTranscriptDeInit(t)`](#ssftlstranscriptdeinit) | Wipe a transcript |

**[Record layer](#record-layer)**

| Function | Description |
|----------|-------------|
| [`void SSFTLSRecordStateInit(state, cipherSuite, key, keyLen, iv, ivLen)`](#ssftlsrecordstateinit) | Install one direction's traffic key |
| [`void SSFTLSRecordStateDeInit(state)`](#ssftlsrecordstatedeinit) | Wipe a record state |
| [`bool SSFTLSRecordEncrypt(state, contentType, pt, ptLen, recordOut, recordSize, recordLenOut)`](#ssftlsrecordencrypt) | Build one protected record |
| [`bool SSFTLSRecordDecrypt(state, hdr, frag, fragLen, ptOut, ptSize, ptLenOut, contentTypeOut)`](#ssftlsrecorddecrypt) | Verify and decrypt one record |

### Definitions

Wire-format constants for callers that drive the handshake:

| Category | Constants |
|---|---|
| Protocol versions | `SSF_TLS_VERSION_12` (`0x0303`), `SSF_TLS_VERSION_13` (`0x0304`) |
| Record framing | `SSF_TLS_RECORD_HEADER_SIZE` (`5`), `SSF_TLS_AEAD_TAG_SIZE` (`16`), `SSF_TLS_MAX_HASH_SIZE` (`48`), `SSF_TLS_MAX_KEY_SIZE` (`32`), `SSF_TLS_IV_SIZE` (`12`) |
| Content types | `SSF_TLS_CT_CHANGE_CIPHER` (`20`), `SSF_TLS_CT_ALERT` (`21`), `SSF_TLS_CT_HANDSHAKE` (`22`), `SSF_TLS_CT_APPLICATION` (`23`) |
| Handshake types | `SSF_TLS_HS_CLIENT_HELLO`, `_SERVER_HELLO`, `_NEW_SESSION_TICKET`, `_CERTIFICATE_REQUEST`, `_KEY_UPDATE`, `_ENCRYPTED_EXTENSIONS`, `_CERTIFICATE`, `_CERTIFICATE_VERIFY`, `_FINISHED` |
| Cipher suites | `SSF_TLS_CS_*`; see the [suite table](#suites) |
| Named groups | `SSF_TLS_GROUP_SECP256R1`, `_SECP384R1`, `_X25519`, `_X25519MLKEM768`, `_SECP256R1MLKEM768`, `_SECP384R1MLKEM1024` |
| Signature schemes | `SSF_TLS_SIG_ECDSA_SECP256R1_SHA256`, `_ECDSA_SECP384R1_SHA384`, `_RSA_PSS_RSAE_SHA256`, `_RSA_PSS_RSAE_SHA384`, `_RSA_PKCS1_SHA256`, `_RSA_PKCS1_SHA384`, `_ED25519`, `_MLDSA44`, `_MLDSA65`, `_MLDSA87` |
| Extension types | `SSF_TLS_EXT_SERVER_NAME`, `_SUPPORTED_GROUPS`, `_SIGNATURE_ALGS`, `_SUPPORTED_VERSIONS`, `_ALPN`, `_PSK_KEY_EXCHANGE`, `_PRE_SHARED_KEY`, `_KEY_SHARE`, `_RECORD_SIZE_LIMIT`, `_COOKIE`, `_SIG_ALGS_CERT` |
| Alert codes | `SSF_TLS_ALERT_CLOSE_NOTIFY` (`0`), `_UNEXPECTED_MSG` (`10`), `_BAD_RECORD_MAC` (`20`), `_RECORD_OVERFLOW` (`22`), `_HANDSHAKE_FAILURE` (`40`), `_BAD_CERTIFICATE` (`42`), `_UNSUPPORTED_CERTIFICATE` (`43`), `_CERTIFICATE_EXPIRED` (`45`), `_CERTIFICATE_UNKNOWN` (`46`), `_ILLEGAL_PARAMETER` (`47`), `_UNKNOWN_CA` (`48`), `_DECODE_ERROR` (`50`), `_DECRYPT_ERROR` (`51`), `_PROTOCOL_VERSION` (`70`), `_INTERNAL_ERROR` (`80`), `_USER_CANCELED` (`90`), `_MISSING_EXTENSION` (`109`), `_UNSUPPORTED_EXT` (`110`), `_CERTIFICATE_REQUIRED` (`116`), `_NO_APPLICATION_PROTOCOL` (`120`) |
| CertificateVerify | `SSF_TLS_CV_SIGN_CONTENT_MAX_SIZE` (`146`) — largest signed-content buffer |

### Types

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssftlsrecordstate-t"></a>`SSFTLSRecordState_t` | Struct | One direction's record state; opaque. Zero before the first `Init`. |
| <a id="ssftlstranscript-t"></a>`SSFTLSTranscript_t` | Struct | Running transcript hash; opaque. Zero before the first `Init`. |
| `SSFTLSIOResult_t` | Enum | Transport result (`SUCCESS`, `WANT_READ`, `WANT_WRITE`, `ERROR`); used by the TLS client, not by this module's functions |
| `SSFTLSTraceLevel_t` / `SSFTLSTraceCategory_t` | Enum | Trace severity (`ERROR` / `WARN` / `INFO` / `DEBUG`) and category (`HANDSHAKE` / `RECORD` / `CRYPTO` / `CERT` / `ALERT`) |
| `SSFTLSTraceFn_t` | Typedef | Trace callback: `void (*)(level, category, msg, userCtx)` |
| `SSFTLSTraceCtx_t` | Struct | `{ fn, userCtx }`; passed to the `SSF_TLS_TRACE_*` macros. `fn` `NULL` disables tracing. |

<a id="function-reference"></a>

## [↑](#ssftls--tls-13-core-building-blocks) Function Reference

<a id="key-schedule"></a>

### [↑](#functions) Key Schedule

<a id="ssftlshkdfexpandlabel"></a>
```c
void SSFTLSHkdfExpandLabel(SSFHMACHash_t hash,
                           const uint8_t *secret, size_t secretLen,
                           const char *labelStr,
                           const uint8_t *context, size_t contextLen,
                           uint8_t *okmOut, size_t okmLen);
```
`HKDF-Expand-Label(secret, labelStr, context, okmLen)`; the `"tls13 "` prefix is added here.
Uses about 300 bytes of stack.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | Suite hash |
| `secret` | in | `const uint8_t *` | Secret. Non-`NULL`. |
| `secretLen` | in | `size_t` | Secret length |
| `labelStr` | in | `const char *` | Label without `"tls13 "`, NUL-terminated, 1 to 249 chars. Non-`NULL`. |
| `context` | in | `const uint8_t *` | Context. May be `NULL` if `contextLen` is `0`. |
| `contextLen` | in | `size_t` | Context length. `<= SSF_TLS_MAX_HASH_SIZE`. |
| `okmOut` | out | `uint8_t *` | Output. Non-`NULL`. |
| `okmLen` | in | `size_t` | Output length. `<= 255`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlsderivesecret"></a>
```c
void SSFTLSDeriveSecret(SSFHMACHash_t hash,
                        const uint8_t *secret, size_t secretLen,
                        const char *labelStr,
                        const uint8_t *transcriptHash, size_t transcriptHashLen,
                        uint8_t *okmOut, size_t okmLen);
```
`Derive-Secret`: [`SSFTLSHkdfExpandLabel()`](#ssftlshkdfexpandlabel) with the transcript hash
as context. Use it for `c hs traffic`, `s ap traffic`, `exp master` and the like.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | Suite hash |
| `secret` | in | `const uint8_t *` | Secret. Non-`NULL`. |
| `secretLen` | in | `size_t` | Secret length |
| `labelStr` | in | `const char *` | Label without `"tls13 "`. Non-`NULL`. |
| `transcriptHash` | in | `const uint8_t *` | Transcript hash. Non-`NULL`. |
| `transcriptHashLen` | in | `size_t` | Hash length. `<= SSF_TLS_MAX_HASH_SIZE`. |
| `okmOut` | out | `uint8_t *` | Derived secret. Non-`NULL`. |
| `okmLen` | in | `size_t` | Output length, normally the hash length |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlsderivetraffickeys"></a>
```c
void SSFTLSDeriveTrafficKeys(SSFHMACHash_t hash,
                             const uint8_t *trafficSecret, size_t trafficSecretLen,
                             uint8_t *keyOut, size_t keyLen,
                             uint8_t *ivOut, size_t ivLen);
```
Derives the record key (label `"key"`) and IV (label `"iv"`) from a traffic secret.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | Suite hash |
| `trafficSecret` | in | `const uint8_t *` | Handshake or application traffic secret. Non-`NULL`. |
| `trafficSecretLen` | in | `size_t` | Secret length |
| `keyOut` | out | `uint8_t *` | Record key. Non-`NULL`. |
| `keyLen` | in | `size_t` | The suite's [key size](#suites) |
| `ivOut` | out | `uint8_t *` | Static IV. Non-`NULL`. |
| `ivLen` | in | `size_t` | `SSF_TLS_IV_SIZE` |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t handshakeSecret[32] = { 0 };
uint8_t transcriptHashThroughServerHello[32] = { 0 };
uint8_t cHsTraffic[SSF_TLS_MAX_HASH_SIZE];
uint8_t cKey[16], cIv[12];

SSFTLSDeriveSecret(SSF_HMAC_HASH_SHA256,
                   handshakeSecret, 32,
                   "c hs traffic",
                   transcriptHashThroughServerHello, 32,
                   cHsTraffic, 32);

SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256,
                        cHsTraffic, 32,
                        cKey, sizeof(cKey),
                        cIv,  sizeof(cIv));
/* cKey and cIv go to SSFTLSRecordStateInit() */
```

<a id="ssftlscomputefinished"></a>
```c
void SSFTLSComputeFinished(SSFHMACHash_t hash,
                           const uint8_t *baseKey, size_t baseKeyLen,
                           const uint8_t *transcriptHash, size_t transcriptHashLen,
                           uint8_t *verifyDataOut, size_t verifyDataLen);
```
Computes `verify_data = HMAC(finished_key, transcriptHash)`, deriving `finished_key` from
`baseKey` internally. Pass the traffic secret, not a finished key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hash` | in | `SSFHMACHash_t` | Suite hash |
| `baseKey` | in | `const uint8_t *` | The sender's handshake traffic secret (RFC 8446 §4.4). Non-`NULL`. |
| `baseKeyLen` | in | `size_t` | Secret length |
| `transcriptHash` | in | `const uint8_t *` | Transcript hash up to, not including, this Finished. Non-`NULL`. |
| `transcriptHashLen` | in | `size_t` | Hash length |
| `verifyDataOut` | out | `uint8_t *` | `verify_data`. Non-`NULL`. |
| `verifyDataLen` | in | `size_t` | The hash length (32 or 48) |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t cHsTraffic[32] = { 0 };
uint8_t transcriptThroughServerFinished[32] = { 0 };
uint8_t verifyData[SSF_TLS_MAX_HASH_SIZE];

SSFTLSComputeFinished(SSF_HMAC_HASH_SHA256,
                      cHsTraffic, 32,
                      transcriptThroughServerFinished, 32,
                      verifyData, 32);
/* client Finished carries verifyData[0..31] */
```

---

<a id="transcript-hash"></a>

### [↑](#functions) Transcript Hash

<a id="ssftlstranscriptinit"></a>
```c
void SSFTLSTranscriptInit(SSFTLSTranscript_t *t, SSFHMACHash_t hash);
```
Starts a transcript. To restart one (HelloRetryRequest, or a SHA-384 suite chosen), call
[`SSFTLSTranscriptDeInit()`](#ssftlstranscriptdeinit) first. After a HelloRetryRequest feed the
[`message_hash`](#notes) message before it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `t` | out | `SSFTLSTranscript_t *` | Zeroed or de-initialized transcript. Non-`NULL`. |
| `hash` | in | `SSFHMACHash_t` | `SSF_HMAC_HASH_SHA256` or `SSF_HMAC_HASH_SHA384` |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlstranscriptupdate"></a>
```c
void SSFTLSTranscriptUpdate(SSFTLSTranscript_t *t, const uint8_t *data, size_t dataLen);
```
Adds handshake-message bytes to the transcript.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `t` | in-out | `SSFTLSTranscript_t *` | Transcript after `Init`. Non-`NULL`. |
| `data` | in | `const uint8_t *` | Message bytes, 4-byte header included. May be `NULL` if `dataLen` is `0`. |
| `dataLen` | in | `size_t` | Length. `<= UINT32_MAX`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlstranscripthash"></a>
```c
void SSFTLSTranscriptHash(const SSFTLSTranscript_t *t, uint8_t *hashOut, size_t hashSize);
```
Writes the hash of the messages so far; `t` is unchanged and can take more updates.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `t` | in | `const SSFTLSTranscript_t *` | Transcript after `Init`. Non-`NULL`. |
| `hashOut` | out | `uint8_t *` | Hash. Non-`NULL`. |
| `hashSize` | in | `size_t` | Size of `hashOut`. `>=` the hash length (32 or 48). |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlstranscriptdeinit"></a>
```c
void SSFTLSTranscriptDeInit(SSFTLSTranscript_t *t);
```
Securely zeroes the transcript; it can then be initialized again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `t` | in-out | `SSFTLSTranscript_t *` | Transcript after `Init`. Non-`NULL`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t clientHelloBytes[128] = { 0 }, serverHelloBytes[128] = { 0 }, encExtBytes[64] = { 0 };
size_t  clientHelloLen = 128u, serverHelloLen = 128u, encExtLen = 64u;
SSFTLSTranscript_t t = { 0 };
uint8_t            thHash[32];

SSFTLSTranscriptInit(&t, SSF_HMAC_HASH_SHA256);
SSFTLSTranscriptUpdate(&t, clientHelloBytes, clientHelloLen);
SSFTLSTranscriptUpdate(&t, serverHelloBytes, serverHelloLen);

SSFTLSTranscriptHash(&t, thHash, sizeof(thHash));  /* input to Derive-Secret */

SSFTLSTranscriptUpdate(&t, encExtBytes, encExtLen);
/* ... */
SSFTLSTranscriptDeInit(&t);
```

---

<a id="record-layer"></a>

### [↑](#functions) Record Layer

<a id="ssftlsrecordstateinit"></a>
```c
void SSFTLSRecordStateInit(SSFTLSRecordState_t *state, uint16_t cipherSuite,
                           const uint8_t *key, size_t keyLen,
                           const uint8_t *iv, size_t ivLen);
```
Installs one direction's key and IV and sets the sequence number to 0.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `state` | out | `SSFTLSRecordState_t *` | Zeroed or de-initialized state. Non-`NULL`. |
| `cipherSuite` | in | `uint16_t` | One of the five [suites](#suites) |
| `key` | in | `const uint8_t *` | Traffic key. Non-`NULL`. |
| `keyLen` | in | `size_t` | Must equal the suite's [key size](#suites) |
| `iv` | in | `const uint8_t *` | Static IV. Non-`NULL`. |
| `ivLen` | in | `size_t` | Must be `SSF_TLS_IV_SIZE` |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlsrecordstatedeinit"></a>
```c
void SSFTLSRecordStateDeInit(SSFTLSRecordState_t *state);
```
Securely zeroes the state. Call on close and before re-keying.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `state` | in-out | `SSFTLSRecordState_t *` | State after `Init`. Non-`NULL`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlsrecordencrypt"></a>
```c
bool SSFTLSRecordEncrypt(SSFTLSRecordState_t *state, uint8_t contentType,
                         const uint8_t *pt, size_t ptLen,
                         uint8_t *recordOut, size_t recordSize, size_t *recordLenOut);
```
Writes one record: header, encrypted `pt ‖ contentType` (no padding), tag. Data over 16384
bytes must be split across records. Not checked: handshake and alert records must not be empty, and
the type must be one TLS defines (RFC 8446 5.1, 5.4).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `state` | in-out | `SSFTLSRecordState_t *` | Sending state. Non-`NULL`. |
| `contentType` | in | `uint8_t` | Inner type (`SSF_TLS_CT_*`). Non-zero. |
| `pt` | in | `const uint8_t *` | Payload. Non-`NULL`. Either `&recordOut[5]` (encrypted in place) or not overlapping `recordOut`. |
| `ptLen` | in | `size_t` | Payload length. `<= 16384`. |
| `recordOut` | out | `uint8_t *` | Record. Non-`NULL`. |
| `recordSize` | in | `size_t` | Size of `recordOut`. `>= 5 + ptLen + 1 +` [tag](#suites). |
| `recordLenOut` | out | `size_t *` | Record length. Non-`NULL`. |

**Returns:** `true` and advances the sequence number; `false` if `ptLen` or `recordSize` is out
of range or the sequence number is exhausted. Invalid arguments trap via `SSF_REQUIRE`.

<a id="ssftlsrecorddecrypt"></a>
```c
bool SSFTLSRecordDecrypt(SSFTLSRecordState_t *state,
                         const uint8_t *hdr, const uint8_t *frag, size_t fragLen,
                         uint8_t *ptOut, size_t ptSize, size_t *ptLenOut,
                         uint8_t *contentTypeOut);
```
Verifies and decrypts one record, strips padding and returns the inner content type. The
header and fragment need not be adjacent. On failure no unauthenticated plaintext is left in
`ptOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `state` | in-out | `SSFTLSRecordState_t *` | Receiving state. Non-`NULL`. |
| `hdr` | in | `const uint8_t *` | 5-byte record header; its length field must equal `fragLen`. Non-`NULL`. |
| `frag` | in | `const uint8_t *` | Fragment (ciphertext and tag). Non-`NULL`. |
| `fragLen` | in | `size_t` | Fragment length. `<= 2^14 + 256`. |
| `ptOut` | out | `uint8_t *` | Payload. Non-`NULL`. Either `frag` (decrypted in place) or not overlapping `frag`; never overlapping `hdr`. |
| `ptSize` | in | `size_t` | Size of `ptOut`. `>= fragLen -` [tag](#suites). |
| `ptLenOut` | out | `size_t *` | Payload length, content type stripped. Non-`NULL`. |
| `contentTypeOut` | out | `uint8_t *` | Inner content type; `0` (invalid) when the plaintext was all padding. Non-`NULL`. |

**Returns:** `true` and advances the sequence number; `false` on a bad header, size or tag, or
an exhausted sequence number. Treat every `false` alike: reject the record and close (a size
failure warrants `record_overflow`). A record that authenticates but is all zero padding returns
`true` with content type `0` and no payload; refuse it with `unexpected_message` (RFC 8446 5.4),
as for any content type the caller does not expect. Invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t cAppKey[16] = { 0 }, cAppIv[12] = { 0 };  /* from SSFTLSDeriveTrafficKeys() */
SSFTLSRecordState_t txState = { 0 };
SSFTLSRecordStateInit(&txState, SSF_TLS_CS_AES_128_GCM_SHA256, cAppKey, 16, cAppIv, 12);

uint8_t record[5 + 256 + 1 + 16];                 /* header + pt + inner type + tag */
size_t  recordLen;

const uint8_t payload[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
if (!SSFTLSRecordEncrypt(&txState, SSF_TLS_CT_APPLICATION,
                         payload, sizeof(payload) - 1,
                         record, sizeof(record), &recordLen))
{
    /* close the connection */
}

/* The peer receives with the same (client-to-server) key and IV */
SSFTLSRecordState_t rxState = { 0 };
SSFTLSRecordStateInit(&rxState, SSF_TLS_CS_AES_128_GCM_SHA256, cAppKey, 16, cAppIv, 12);

uint8_t pt[256];
size_t  ptLen;
uint8_t innerCt;
if (!SSFTLSRecordDecrypt(&rxState, record, &record[5], recordLen - 5,
                         pt, sizeof(pt), &ptLen, &innerCt))
{
    /* close the connection with SSF_TLS_ALERT_BAD_RECORD_MAC */
}
/* innerCt may be SSF_TLS_CT_APPLICATION, _HANDSHAKE (e.g. KeyUpdate) or _ALERT */
```
