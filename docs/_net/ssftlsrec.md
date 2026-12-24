# ssftlsrec — TLS 1.3 Record Connection

[SSF](../../README.md) | [Network](../../_net/README.md)

The part of a TLS 1.3 connection (RFC 8446) that is the same for client and server: records
sent and received over an inner transport with partial I/O, handshake message reassembly,
alerts, close_notify, KeyUpdate, record_size_limit (RFC 8449), the application key schedule
and the exporter, and the certificate handling both sides share (the Certificate message, chain
alerts, CertificateVerify verification). Used by the TLS client
[`ssftlsc`](../../_net/README.md#ssftlsc-tls-13-client) and the TLS server [`ssftlsd`](ssftlsd.md); an application
calls only [`SSFTLSRecTrustFromPEM`](#ssftlsrectrustfrompem), to build a trust store for either.
RFC 9846 obsoletes RFC 8446 with the same protocol; section numbers here are RFC 8446's.

[Dependencies](#dependencies) | [Design](#design) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssftlsrec.h -->

<a id="dependencies"></a>

## [↑](#ssftlsrec--tls-13-record-connection) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssfassert.h`](../../ssfassert.h),
  [`ssfnet.h`](../../_net/ssfnet.h)
- [`ssftls`](../_crypto/ssftls.md) — key schedule, transcript, AEAD record protection
- [`ssfhkdf`](../_crypto/ssfhkdf.md), [`ssfcrypt`](../../_crypto/ssfcrypt.h)
- [`ssfx509`](../_codec/ssfx509.md), [`ssfpkey`](../_codec/ssfpkey.md),
  [`ssfasn1`](../_codec/ssfasn1.md), [`ssfsha3`](../_crypto/ssfsha3.md),
  [`ssfpem`](../_codec/ssfpem.md) — certificates, the key match and the trust store
- [`ssfsha2`](../_crypto/ssfsha2.md), [`ssfecdsa`](../_crypto/ssfecdsa.md),
  [`ssfrsa`](../_crypto/ssfrsa.md), [`ssfed25519`](../_crypto/ssfed25519.md),
  [`ssfmldsa`](../_crypto/ssfmldsa.md) — CertificateVerify verification, each algorithm as built

<a id="design"></a>

## [↑](#ssftlsrec--tls-13-record-connection) Design

- **A role embeds one `SSFTLSRec_t`** and, before any record moves, sets `role`, `inner`, its
  receive buffer (`buf`, `bufRoom` data bytes plus `SSF_TLS_AEAD_TAG_SIZE` behind),
  `io.sendBuf`/`io.sendBufSize` (a header, the largest record sent, the content type byte and
  the tag), and the limits `maxRecvRecord`, `maxSendRecord`, `maxHandshakeMsg` and
  `keyUpdateRecords`. The buffers stay the role's; nothing here allocates.
- **The role** sets `cipherSuite`, `hash`, `hashLen`, `keyLen` once negotiated, installs the
  handshake keys with [`SetKeys`](#ssftlsrecsetkeys), and sets `sendEncrypted`,
  `recvEncrypted`, `helloSent` and `connected` as its handshake advances.
- **Results:** `SUCCESS`, `WANT_READ` and `WANT_WRITE` mean call again later; `ERROR` means the
  connection must end with [`Fail`](#ssftlsrecfail), which sends the alert recorded by
  [`SetAlert`](#ssftlsrecsetalert) (the first one wins) unless the peer must not get one.
- **Directions follow the role:** the client sends with `clientAppTrafficSecret` and receives
  with `serverAppTrafficSecret`; the server the other way round. Only a client accepts a
  NewSessionTicket.
- **Bounded per call:** a receive consumes at most 4 records that give the caller nothing
  (change_cipher_spec, post-handshake messages, empty application records), so a flood of them
  cannot keep a call from returning.
- **0-RTT skipping:** a server sets `earlySkip` to the fragment bytes of a client's 0-RTT records it
  will skip (RFC 8446 4.2.10); 0 skips none, and the first record that deprotects clears it.
- **Secrets** are wiped with [`Scrub`](#ssftlsrecscrub); in a role's unit-test build each wipe
  is reported to `_ssftlsrecScrubTestHook`.
- **Certificate verification follows the build:** [`SchemeMatchesKey`](#ssftlsrecschemematcheskey)
  and [`VerifyCV`](#ssftlsrecverifycv) accept an algorithm when its module is built (P-256 /
  P-384 curves, RSA-PSS, each ML-DSA set). A role narrows that to what it offered.
- **No DBC in the byte helpers** `_SSFTLSRecGet16`, `_SSFTLSRecGet24` and `_SSFTLSRecPut24`: they
  run per field on buffers the callers have bounded.

<a id="api-summary"></a>

## [↑](#ssftlsrec--tls-13-record-connection) API Summary

<a id="functions"></a>

| Function | Description |
|---|---|
| [`SSFTLSRecTrustResult_t SSFTLSRecTrustFromPEM(pem, pemLen, poolOpt, poolSize, dersOpt, lensOpt, maxCount, storeOutOpt, poolUsedOut, countOut)`](#ssftlsrectrustfrompem) | Build a trust store from PEM, for an application |

For the TLS roles:


| Function | Description |
|---|---|
| [`void SSFTLSRecScrubBuf(buf, bufLen)`](#ssftlsrecscrubbuf) | Wipe a secret |
| [`void SSFTLSRecScrub(whatStr, buf, bufLen)`](#ssftlsrecscrub) | Wipe a secret and name it to the unit-test hook |
| [`void SSFTLSRecSetAlert(r, desc)`](#ssftlsrecsetalert) | Record the fatal alert for the first failure |
| [`SSFTLSIOResult_t SSFTLSRecSendPending(r)`](#ssftlsrecsendpending) | Continue writing a partly sent record |
| [`void SSFTLSRecSetKeys(r, stateInOut, initedInOut, key, iv)`](#ssftlsrecsetkeys) | Install keys in a record state |
| [`SSFTLSIOResult_t SSFTLSRecSendPlainOnce(r, ct, data, len)`](#ssftlsrecsendplainonce) | Send a plaintext record |
| [`SSFTLSIOResult_t SSFTLSRecSendEncOnce(r, ct, data, len)`](#ssftlsrecsendenconce) | Send a protected record |
| [`SSFTLSIOResult_t SSFTLSRecRecvHandshakeOnce(r, msgOut, bodyLenOut, hsTypeOut, addToTranscript)`](#ssftlsrecrecvhandshakeonce) | Receive one handshake message |
| [`bool SSFTLSRecHandshakeAtRecordEnd(r, whatStr)`](#ssftlsrechandshakeatrecordend) | Check a message ended its record |
| [`size_t SSFTLSRecSendRecordMax(r)`](#ssftlsrecsendrecordmax) | Largest content per sent record |
| [`bool SSFTLSRecPostHandshakeFeed(r, rec, recLen, alertOut, kuOut)`](#ssftlsrecposthandshakefeed) | Parse post-handshake messages |
| [`bool SSFTLSRecRecordTypeAllowed(r, contentType)`](#ssftlsrecrecordtypeallowed) | Check a record does not split a message |
| [`void SSFTLSRecNextTrafficSecret(r, secretInOut)`](#ssftlsrecnexttrafficsecret) | Next traffic secret generation |
| [`void SSFTLSRecSendAlert(r, level, desc)`](#ssftlsrecsendalert) | Send an alert, best effort |
| [`void SSFTLSRecWipe(r)`](#ssftlsrecwipe) | Wipe keys, secrets and buffers |
| [`SSFNetIOResult_t SSFTLSRecFail(r)`](#ssftlsrecfail) | End a failed connection |
| [`SSFTLSIOResult_t SSFTLSRecAppSend(r, buf, bufLen, sentOut)`](#ssftlsrecappsend) | Send application data |
| [`SSFTLSIOResult_t SSFTLSRecAppRecv(r, bufOut, bufSize, gotOut)`](#ssftlsrecapprecv) | Receive application data |
| [`SSFTLSIOResult_t SSFTLSRecShutdown(r)`](#ssftlsrecshutdown) | Send close_notify and shut the inner transport down |
| [`SSFTLSIOResult_t SSFTLSRecCloseAnswer(r)`](#ssftlsreccloseanswer) | Answer the peer's close_notify after the pending record |
| [`void SSFTLSRecClose(r, isHandshaking)`](#ssftlsrecclose) | Close without waiting |
| [`void SSFTLSRecDeriveAppSecrets(r, handshakeSecret)`](#ssftlsrecderiveappsecrets) | Application and exporter secrets |
| [`void SSFTLSRecEnterAppRecvKeys(r)`](#ssftlsrecenterapprecvkeys) | Receive with the peer's application keys |
| [`void SSFTLSRecEnterAppSendKeys(r)`](#ssftlsrecenterappsendkeys) | Send with this side's application keys |
| [`void SSFTLSRecExport(r, labelStr, contextOpt, contextLen, okmOut, okmLen)`](#ssftlsrecexport) | TLS-Exporter keying material |
| [`bool SSFTLSRecCertMatchesKey(der, derLen, key)`](#ssftlsreccertmatcheskey) | Check a leaf certificate holds a private key's public key |
| [`bool SSFTLSRecCertChainFits(chainDer, chainLens, count)`](#ssftlsreccertchainfits) | Check a chain fits a Certificate message |
| [`size_t SSFTLSRecCertMsgLen(chainLens, count)`](#ssftlsreccertmsglen) | Length of a chain's Certificate message |
| [`void SSFTLSRecCertMsgCopy(chainDer, chainLens, count, off, dstOut, dstSize)`](#ssftlsreccertmsgcopy) | Part of a chain's Certificate message |
| [`SSFTLSRecLeafKey_t SSFTLSRecLeafKeyType(cert)`](#ssftlsrecleafkeytype) | Key type of a certificate |
| [`bool SSFTLSRecSchemeMatchesKey(scheme, key)`](#ssftlsrecschemematcheskey) | Check a CertificateVerify scheme fits a key type |
| [`uint8_t SSFTLSRecChainAlert(code)`](#ssftlsrecchainalert) | Alert for a failed chain |
| [`bool SSFTLSRecIsKnownExt(eType)`](#ssftlsrecisknownext) | Tell whether an extension is recognized in any message |
| [`bool SSFTLSRecParseCertificate(body, bodyLen, chainDerPtrsOut, chainDerLensOut, chainLenOut, seenOut, alertOut)`](#ssftlsrecparsecertificate) | Parse a Certificate message |
| [`bool SSFTLSRecVerifyCV(scheme, pubKey, pubKeyLen, content, contentLen, sig, sigLen)`](#ssftlsrecverifycv) | Verify a CertificateVerify signature |

<a id="types"></a>

| Type | Description |
|---|---|
| `SSFTLSRecTrustStore_t` | Trust anchors: `caDer` / `caDerLen`, `count` DER CA certificates in caller memory |
| `SSFTLSRecTrustResult_t` | [`SSFTLSRecTrustFromPEM`](#ssftlsrectrustfrompem) results, `SSF_TLSREC_TRUST_*` |
| `SSFTLSRecLeafKey_t` | A certificate's key type, `SSF_TLSREC_LEAF_KEY_*`: `UNKNOWN`, `P256`, `P384`, `RSA`, `ED25519`, `MLDSA44`, `MLDSA65`, `MLDSA87` |

<a id="data"></a>

| Data | Description |
|---|---|
| `const uint8_t SSFTLSRecHrrRandom[32]` | The random that marks a HelloRetryRequest (RFC 8446 4.1.3): the server sends it, the client recognizes it |

<a id="function-reference"></a>

## [↑](#ssftlsrec--tls-13-record-connection) Function Reference

In every table `r` is the role's record connection, set up as in [Design](#design). Non-`NULL`.

<a id="ssftlsrectrustfrompem"></a>

### [↑](#functions) [`SSFTLSRecTrustResult_t SSFTLSRecTrustFromPEM()`](#functions)

```c
SSFTLSRecTrustResult_t SSFTLSRecTrustFromPEM(const char *pem, size_t pemLen, uint8_t *poolOpt,
                                             size_t poolSize, const uint8_t **dersOpt,
                                             uint32_t *lensOpt, uint8_t maxCount,
                                             SSFTLSRecTrustStore_t *storeOutOpt,
                                             size_t *poolUsedOut, uint8_t *countOut);
```

Builds a trust store from PEM text: one certificate or a bundle of them (RFC 7468), with text
allowed between blocks if it holds no `-----BEGIN` / `-----END` marker. Each certificate is
decoded as DER into `poolOpt`, one after another, and `*storeOutOpt` becomes
`{ dersOpt, lensOpt, count }`, ready for `SSFTLSCInit()` or the server's client authentication.
Pool and arrays must stay valid while a session uses the store.

- **Fails closed:** every block must be a CERTIFICATE that parses as exactly one X.509
  certificate, so a stray key, a malformed block (a damaged BEGIN line included: its END line is
  then a stray marker), one more certificate than `maxCount`, or a pool too small rejects the
  whole input. On an error the store is `{ NULL, NULL, 0 }`, `*poolUsedOut` is 0 and `*countOut`
  is the 0-based index of the certificate block at fault.
- **Measuring:** with `poolOpt` `NULL`, the pool size and count needed are reported, for up to
  255 certificates; this checks the PEM and labels but cannot parse the certificates.
- Anchors are not checked for the CA flag or validity here; the chain verifier does that on
  every handshake. On a host, read the file into a buffer first, e.g. `fread()` of a CA bundle.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `pem` | in-untrusted | `const char *` | PEM text; need not be NUL-terminated. Non-`NULL`. |
| `pemLen` | in | `size_t` | Bytes of `pem` |
| `poolOpt` | out | `uint8_t *` | Receives the DER certificates; must not overlap `pem` (asserts). `NULL` measures. |
| `poolSize` | in | `size_t` | Bytes at `poolOpt` |
| `dersOpt` | out | `const uint8_t **` | `maxCount` entries: each certificate's place in the pool. Non-`NULL` with `poolOpt`. |
| `lensOpt` | out | `uint32_t *` | `maxCount` entries: each certificate's length. Non-`NULL` with `poolOpt`. |
| `maxCount` | in | `uint8_t` | Most certificates; ignored when measuring (255) |
| `storeOutOpt` | out | `SSFTLSRecTrustStore_t *` | Receives the store. Non-`NULL` with `poolOpt`. |
| `poolUsedOut` | out | `size_t *` | Pool bytes used (or needed). Non-`NULL`. |
| `countOut` | out | `uint8_t *` | Certificates loaded (or found), or the index of the one at fault. Non-`NULL`. |

**Returns:** `SSF_TLSREC_TRUST_OK`; `SSF_TLSREC_TRUST_ERR_PEM` a malformed PEM block (BEGIN / END
lines, Base64); `_LABEL` a block that is not a CERTIFICATE; `_CERT` a CERTIFICATE that is not
exactly one X.509 certificate; `_COUNT` more certificates than `maxCount` (255 when measuring);
`_SIZE` the certificates do not fit `poolSize` bytes; `_EMPTY` no certificate in the input.

<a id="ssftlsrecscrubbuf"></a>

### [↑](#functions) [`void SSFTLSRecScrubBuf()`](#functions)

```c
void SSFTLSRecScrubBuf(void *buf, size_t bufLen);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `buf` | out | `void *` | Bytes to zero; may be `NULL` if `bufLen` is `0`. |
| `bufLen` | in | `size_t` | Bytes at `buf` |

**Returns:** nothing.

<a id="ssftlsrecscrub"></a>

### [↑](#functions) [`void SSFTLSRecScrub()`](#functions)

```c
void SSFTLSRecScrub(const char *whatStr, void *buf, size_t bufLen);
```

Wipes like [`SSFTLSRecScrubBuf()`](#ssftlsrecscrubbuf), then reports `whatStr` to the unit-test
hook. It is a function only in builds with `SSF_CONFIG_TLSC_UNIT_TEST` `1`. Elsewhere it is a
macro for `SSFTLSRecScrubBuf(buf, bufLen)`, so the name strings take no flash.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `whatStr` | in | `const char *` | Name reported to the unit-test hook. Non-`NULL` in unit-test builds; not evaluated otherwise. |
| `buf` | out | `void *` | Bytes to zero; may be `NULL` if `bufLen` is `0`. |
| `bufLen` | in | `size_t` | Bytes at `buf` |

**Returns:** nothing.

<a id="ssftlsrecsetalert"></a>

### [↑](#functions) [`void SSFTLSRecSetAlert()`](#functions)

```c
void SSFTLSRecSetAlert(SSFTLSRec_t *r, uint8_t desc);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |
| `desc` | in | `uint8_t` | Alert description (RFC 8446 6); ignored if one is already recorded |

**Returns:** nothing.

<a id="ssftlsrecsendpending"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecSendPending()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecSendPending(SSFTLSRec_t *r);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |

**Returns:** `SUCCESS` when no record is pending, `WANT_WRITE` while some of it remains, `ERROR`
if the inner transport failed.

<a id="ssftlsrecsetkeys"></a>

### [↑](#functions) [`void SSFTLSRecSetKeys()`](#functions)

```c
void SSFTLSRecSetKeys(SSFTLSRec_t *r, SSFTLSRecordState_t *stateInOut, bool *initedInOut,
                      const uint8_t *key, const uint8_t *iv);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in | `SSFTLSRec_t *` | Record connection; its `cipherSuite` and `keyLen` are used |
| `stateInOut` | in-out | `SSFTLSRecordState_t *` | `&r->sendState` or `&r->recvState`. Any keys it holds are de-initialized first. |
| `initedInOut` | in-out | `bool *` | The state's `Inited` flag; set `true` |
| `key` | in | `const uint8_t *` | `keyLen` bytes. Non-`NULL`. |
| `iv` | in | `const uint8_t *` | `SSF_TLS_IV_SIZE` bytes. Non-`NULL`. |

**Returns:** nothing.

<a id="ssftlsrecsendplainonce"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecSendPlainOnce()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecSendPlainOnce(SSFTLSRec_t *r, uint8_t ct, const uint8_t *data,
                                        size_t len);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |
| `ct` | in | `uint8_t` | Content type |
| `data` | in | `const uint8_t *` | Content; may be `NULL` if `len` is `0` |
| `len` | in | `size_t` | Content bytes; the record must fit `io.sendBufSize` |

While a record is pending, a call continues it and ignores `ct`, `data` and `len`.

**Returns:** `SUCCESS` once the whole record is with the inner transport, `WANT_WRITE` while
some remains, `ERROR` if it does not fit or the inner transport failed.

<a id="ssftlsrecsendenconce"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecSendEncOnce()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecSendEncOnce(SSFTLSRec_t *r, uint8_t ct, const uint8_t *data,
                                      size_t len);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection with send keys |
| `ct` | in | `uint8_t` | Inner content type |
| `data` | in | `const uint8_t *` | Content. Non-`NULL` |
| `len` | in | `size_t` | Content bytes |

The record is encrypted once, on the first call; while it is pending, a call continues it.

**Returns:** as [`SendPlainOnce`](#ssftlsrecsendplainonce); `ERROR` also if encryption fails.

<a id="ssftlsrecrecvhandshakeonce"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecRecvHandshakeOnce()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecRecvHandshakeOnce(SSFTLSRec_t *r, const uint8_t **msgOut,
                                            size_t *bodyLenOut, uint8_t *hsTypeOut,
                                            bool addToTranscript);
```

Reassembles the next handshake message in `buf` from as many records as it spans. A
change_cipher_spec between messages is dropped (at most 4 per call); any other record type, a
message larger than the room, or an empty handshake record fails.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |
| `msgOut` | out | `const uint8_t **` | The message, header included, in `buf`; valid until the next receive |
| `bodyLenOut` | out | `size_t *` | Body bytes after the 4-byte header |
| `hsTypeOut` | out | `uint8_t *` | Handshake type |
| `addToTranscript` | in | `bool` | `true` adds the whole message to `r->transcript` |

**Returns:** `SUCCESS` with a message, `WANT_READ`, or `ERROR` (alert recorded).

<a id="ssftlsrechandshakeatrecordend"></a>

### [↑](#functions) [`bool SSFTLSRecHandshakeAtRecordEnd()`](#functions)

```c
bool SSFTLSRecHandshakeAtRecordEnd(SSFTLSRec_t *r, const char *whatStr);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |
| `whatStr` | in | `const char *` | Message name for the trace. Non-`NULL`. |

**Returns:** `true` if the last message received ended its record, as one before a key change
must; `false` with unexpected_message recorded otherwise.

<a id="ssftlsrecsendrecordmax"></a>

### [↑](#functions) [`size_t SSFTLSRecSendRecordMax()`](#functions)

```c
size_t SSFTLSRecSendRecordMax(const SSFTLSRec_t *r);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in | `const SSFTLSRec_t *` | Record connection |

**Returns:** `maxSendRecord`, or less if the peer's record_size_limit is smaller (minus the
content type byte).

<a id="ssftlsrecposthandshakefeed"></a>

### [↑](#functions) [`bool SSFTLSRecPostHandshakeFeed()`](#functions)

```c
bool SSFTLSRecPostHandshakeFeed(SSFTLSRec_t *r, const uint8_t *rec, size_t recLen,
                                uint8_t *alertOut, uint8_t *kuOut);
```

Parses one record's plaintext of post-handshake messages (RFC 8446 4.6), which may span
records: KeyUpdate, and for a client NewSessionTicket (skipped).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection; keeps the partial message state |
| `rec` | in-untrusted | `const uint8_t *` | Record plaintext; may be `NULL` if `recLen` is `0` |
| `recLen` | in | `size_t` | Plaintext bytes |
| `alertOut` | out | `uint8_t *` | Alert on failure, else `0` |
| `kuOut` | out | `uint8_t *` | A KeyUpdate's request_update (0 or 1) if one ended the record, else `0xFF` |

**Returns:** `true` if the record is acceptable, else `false` with `*alertOut`.

<a id="ssftlsrecrecordtypeallowed"></a>

### [↑](#functions) [`bool SSFTLSRecRecordTypeAllowed()`](#functions)

```c
bool SSFTLSRecRecordTypeAllowed(const SSFTLSRec_t *r, uint8_t contentType);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in | `const SSFTLSRec_t *` | Record connection |
| `contentType` | in | `uint8_t` | The received record's content type |

**Returns:** `false` if a post-handshake message is part way and this record is not handshake
(RFC 8446 5.1), else `true`.

<a id="ssftlsrecnexttrafficsecret"></a>

### [↑](#functions) [`void SSFTLSRecNextTrafficSecret()`](#functions)

```c
void SSFTLSRecNextTrafficSecret(const SSFTLSRec_t *r, uint8_t *secretInOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in | `const SSFTLSRec_t *` | Record connection; its `hash` and `hashLen` are used |
| `secretInOut` | in-out | `uint8_t *` | `hashLen` bytes, replaced by HKDF-Expand-Label(secret, "traffic upd", "", Hash.length) (RFC 8446 7.2) |

**Returns:** nothing.

<a id="ssftlsrecsendalert"></a>

### [↑](#functions) [`void SSFTLSRecSendAlert()`](#functions)

```c
void SSFTLSRecSendAlert(SSFTLSRec_t *r, uint8_t level, uint8_t desc);
```

One attempt, protected once send keys are installed. A record still pending is finished first;
nothing follows if that does not complete, the transport failed, a handshake message is
part-sent, or the handshake is not complete (the pending record may hold this side's Finished,
after which the send key changes).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |
| `level` | in | `uint8_t` | 1 warning, 2 fatal |
| `desc` | in | `uint8_t` | Alert description |

**Returns:** nothing.

<a id="ssftlsrecwipe"></a>

### [↑](#functions) [`void SSFTLSRecWipe()`](#functions)

```c
void SSFTLSRecWipe(SSFTLSRec_t *r);
```

De-initializes both record states and wipes the application and exporter secrets, both buffers
and the partial I/O state. The buffer pointers, sizes and limits stay.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |

**Returns:** nothing.

<a id="ssftlsrecfail"></a>

### [↑](#functions) [`SSFNetIOResult_t SSFTLSRecFail()`](#functions)

```c
SSFNetIOResult_t SSFTLSRecFail(SSFTLSRec_t *r);
```

Sends what the failure owes the peer: nothing after this side's close_notify or a peer's fatal
alert, or before the peer has seen the handshake (`helloSent` false); close_notify in answer to
the peer's; else the recorded fatal alert (internal_error if none). Then wipes as
[`Wipe`](#ssftlsrecwipe) and closes the inner transport. The role wipes its own state.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |

**Returns:** `CLOSED` if the peer closed and every byte `send()` took was delivered
(`isSendLost` false), else `ERROR`.

<a id="ssftlsrecappsend"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecAppSend()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecAppSend(SSFTLSRec_t *r, const uint8_t *buf, size_t bufLen,
                                  size_t *sentOut);
```

Finishes any pending record, sends a KeyUpdate first if the peer asked for one or
`keyUpdateRecords` records went out on this key, then encrypts up to one record of `buf`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Connected record connection, close_notify not sent |
| `buf` | in | `const uint8_t *` | Application data. Non-`NULL`. |
| `bufLen` | in | `size_t` | Bytes at `buf`, at least 1 |
| `sentOut` | out | `size_t *` | Bytes accepted; an unsent record tail stays pending |

**Returns:** `SUCCESS` with `*sentOut` bytes accepted, `WANT_WRITE`, or `ERROR` (call
[`Fail`](#ssftlsrecfail)).

<a id="ssftlsrecapprecv"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecAppRecv()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecAppRecv(SSFTLSRec_t *r, uint8_t *bufOut, size_t bufSize,
                                  size_t *gotOut);
```

Returns buffered application data, else receives records: post-handshake messages are handled
(a KeyUpdate re-keys receiving and, if asked, owes one back), an alert ends the connection. It
first pushes on a part-written record ([`SendPending`](#ssftlsrecsendpending)), even for a
caller that is only reading.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Connected record connection |
| `bufOut` | out | `uint8_t *` | Application data. Non-`NULL`. |
| `bufSize` | in | `size_t` | Bytes at `bufOut`, at least 1 |
| `gotOut` | out | `size_t *` | Bytes written |

**Returns:** `SUCCESS` with `*gotOut` bytes; with none, `WANT_WRITE` while that record is still
part-written, else `WANT_READ`; or `ERROR` (call [`Fail`](#ssftlsrecfail); `peerClosed` is set
for a close_notify).

<a id="ssftlsrecshutdown"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecShutdown()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecShutdown(SSFTLSRec_t *r);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Connected record connection |

Sends the pending record, then close_notify (once), then calls the inner `shutdown()`.

**Returns:** the inner `shutdown()` result mapped to `SUCCESS`, `WANT_WRITE` or `WANT_READ`, or
`ERROR` (call [`Fail`](#ssftlsrecfail)).

<a id="ssftlsreccloseanswer"></a>

### [↑](#functions) [`SSFTLSIOResult_t SSFTLSRecCloseAnswer()`](#functions)

```c
SSFTLSIOResult_t SSFTLSRecCloseAnswer(SSFTLSRec_t *r);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Connected record connection whose peer sent close_notify (`peerCloseNotify`) |

Answers the peer's close_notify (RFC 8446 6.1) without losing bytes `send()` took: pushes the
pending record, then encrypts close_notify (once) and pushes it. Repeat it until it is no longer
`WANT_WRITE`, then call [`Fail`](#ssftlsrecfail), which then sends nothing more. A role routes
`recv()`, `send()` and `shutdown()` here from the peer's close_notify on, so no new data is taken.

**Returns:** `SUCCESS` once both are with the inner transport; `WANT_WRITE` (or `WANT_READ`, as
the inner transport says) while bytes remain; `ERROR` if the inner transport failed, which sets
`isSendLost`, so [`Fail`](#ssftlsrecfail) returns `ERROR`.

<a id="ssftlsrecclose"></a>

### [↑](#functions) [`void SSFTLSRecClose()`](#functions)

```c
void SSFTLSRecClose(SSFTLSRec_t *r, bool isHandshaking);
```

One best-effort push: the rest of a started shutdown, close_notify if connected, or
user_canceled and close_notify if a handshake the peer has seen is abandoned (none if a
handshake record was still pending, see [`SSFTLSRecSendAlert()`](#ssftlsrecsendalert)). Then
closes the inner transport. The role resets its own state.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |
| `isHandshaking` | in | `bool` | `true` if a handshake is in progress |

**Returns:** nothing.

<a id="ssftlsrecderiveappsecrets"></a>

### [↑](#functions) [`void SSFTLSRecDeriveAppSecrets()`](#functions)

```c
void SSFTLSRecDeriveAppSecrets(SSFTLSRec_t *r, const uint8_t *handshakeSecret);
```

Derives the master secret, both application traffic secrets and the exporter master secret
from `r->transcript` through the server Finished (RFC 8446 7.1). Installs no keys.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection |
| `handshakeSecret` | in | `const uint8_t *` | `hashLen` bytes. Non-`NULL`. |

**Returns:** nothing.

<a id="ssftlsrecenterapprecvkeys"></a>

### [↑](#functions) [`void SSFTLSRecEnterAppRecvKeys()`](#functions)

```c
void SSFTLSRecEnterAppRecvKeys(SSFTLSRec_t *r);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection with application secrets |

Installs receive keys from the peer's application traffic secret.

**Returns:** nothing.

<a id="ssftlsrecenterappsendkeys"></a>

### [↑](#functions) [`void SSFTLSRecEnterAppSendKeys()`](#functions)

```c
void SSFTLSRecEnterAppSendKeys(SSFTLSRec_t *r);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in-out | `SSFTLSRec_t *` | Record connection with application secrets |

Installs send keys from this side's application traffic secret.

**Returns:** nothing.

<a id="ssftlsrecexport"></a>

### [↑](#functions) [`void SSFTLSRecExport()`](#functions)

```c
void SSFTLSRecExport(const SSFTLSRec_t *r, const char *labelStr, const uint8_t *contextOpt,
                     size_t contextLen, uint8_t *okmOut, size_t okmLen);
```

TLS-Exporter (RFC 8446 7.5). The role checks the handshake is complete and the lengths.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `r` | in | `const SSFTLSRec_t *` | Record connection with an exporter master secret |
| `labelStr` | in | `const char *` | Label. Non-`NULL`. |
| `contextOpt` | in | `const uint8_t *` | Context; `NULL` with `contextLen` `0` is an empty one |
| `contextLen` | in | `size_t` | Context bytes |
| `okmOut` | out | `uint8_t *` | Keying material. Non-`NULL`. |
| `okmLen` | in | `size_t` | Bytes to write, at least 1 |

**Returns:** nothing.

<a id="ssftlsreccertmatcheskey"></a>

### [↑](#functions) [`bool SSFTLSRecCertMatchesKey()`](#functions)

```c
bool SSFTLSRecCertMatchesKey(const uint8_t *der, uint32_t derLen, const SSFPKey_t *key);
```

Checks that a role's own leaf certificate goes with its private key: the same key type, and the
same public key (RSA by modulus and exponent; ML-DSA by `tr`, the hash of the public key the
key holds; other types by the public key bytes). The certificate is parsed on the stack.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `der` | in-untrusted | `const uint8_t *` | DER leaf certificate. Non-`NULL`. |
| `derLen` | in | `uint32_t` | Bytes of `der` |
| `key` | in | `const SSFPKey_t *` | Private key, as decoded by ssfpkey. Non-`NULL`. |

**Returns:** true if the certificate parses and holds `key`'s public key; false otherwise,
including for a key of type `SSF_PKEY_TYPE_NONE`.

<a id="ssftlsreccertchainfits"></a>

### [↑](#functions) [`bool SSFTLSRecCertChainFits()`](#functions)

```c
bool SSFTLSRecCertChainFits(const uint8_t *const *chainDer, const uint32_t *chainLens,
                            uint8_t count);
```

Checks a chain the application gives can be sent as a Certificate message (RFC 8446 4.4.2):
each entry present, 1 to 2^24 - 1 bytes, the body within its 24-bit length, and the whole message
within this build's `size_t`, which may be 16 bits. Both roles' certificate setters apply it, so
[`SSFTLSRecCertMsgLen`](#ssftlsreccertmsglen) never wraps for a chain they keep.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `chainDer` | in-untrusted | `const uint8_t *const *` | DER certificates, leaf first; an entry may be `NULL` (refused); the array `NULL` only with `count` `0` |
| `chainLens` | in-untrusted | `const uint32_t *` | Their lengths; `NULL` only with `count` `0` |
| `count` | in | `uint8_t` | Certificates in the chain; `0` fits (an empty Certificate) |

**Returns:** `true` if the chain fits; `false` if an entry is `NULL`, empty or over 2^24 - 1
bytes, the body is over 2^24 - 1 bytes, or the message is over `SIZE_MAX`.

<a id="ssftlsreccertmsglen"></a>

### [↑](#functions) [`size_t SSFTLSRecCertMsgLen()`](#functions)

```c
size_t SSFTLSRecCertMsgLen(const uint32_t *chainLens, uint8_t count);
```

Length of the Certificate message (RFC 8446 4.4.2) for a chain: an empty
certificate_request_context, and each entry with no extensions. A role sends it record by record
with [`SSFTLSRecCertMsgCopy`](#ssftlsreccertmsgcopy), so it is never built whole.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `chainLens` | in | `const uint32_t *` | DER length of each certificate, leaf first; `NULL` only with `count` `0` |
| `count` | in | `uint8_t` | Certificates in the chain; `0` is an empty Certificate |

**Returns:** the message length, header included.

<a id="ssftlsreccertmsgcopy"></a>

### [↑](#functions) [`void SSFTLSRecCertMsgCopy()`](#functions)

```c
void SSFTLSRecCertMsgCopy(const uint8_t *const *chainDer, const uint32_t *chainLens,
                          uint8_t count, size_t off, uint8_t *dstOut, size_t dstSize);
```

Copies bytes `off` to `off + dstSize` of the chain's Certificate message, reading the
certificates in place.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `chainDer` | in | `const uint8_t *const *` | DER certificates, leaf first; `NULL` only with `count` `0` |
| `chainLens` | in | `const uint32_t *` | Their lengths; `NULL` only with `count` `0` |
| `count` | in | `uint8_t` | Certificates in the chain |
| `off` | in | `size_t` | First message byte to copy |
| `dstOut` | out | `uint8_t *` | Receives the bytes. Non-`NULL`. |
| `dstSize` | in | `size_t` | Bytes to copy; `off + dstSize` at most [`SSFTLSRecCertMsgLen`](#ssftlsreccertmsglen) |

**Returns:** nothing.

<a id="ssftlsrecleafkeytype"></a>

### [↑](#functions) [`SSFTLSRecLeafKey_t SSFTLSRecLeafKeyType()`](#functions)

```c
SSFTLSRecLeafKey_t SSFTLSRecLeafKeyType(const SSFX509Cert_t *cert);
```

The type of a parsed certificate's subject public key, for matching its CertificateVerify.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cert` | in | `const SSFX509Cert_t *` | Parsed certificate. Non-`NULL`. |

**Returns:** the key type; `SSF_TLSREC_LEAF_KEY_UNKNOWN` for any other key, or an ML-DSA set not
built.

<a id="ssftlsrecschemematcheskey"></a>

### [↑](#functions) [`bool SSFTLSRecSchemeMatchesKey()`](#functions)

```c
bool SSFTLSRecSchemeMatchesKey(uint16_t scheme, SSFTLSRecLeafKey_t key);
```

Checks a CertificateVerify signature scheme can be made with a key type: an ECDSA scheme fixes
its curve and an ML-DSA scheme its set (draft-ietf-tls-mldsa 3.2).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `scheme` | in-untrusted | `uint16_t` | Signature scheme (`SSF_TLS_SIG_*`) |
| `key` | in | `SSFTLSRecLeafKey_t` | Key type from [`LeafKeyType`](#ssftlsrecleafkeytype) |

**Returns:** true if the scheme is built and goes with `key`; false otherwise, `rsa_pkcs1_*`
included.

<a id="ssftlsrecchainalert"></a>

### [↑](#functions) [`uint8_t SSFTLSRecChainAlert()`](#functions)

```c
uint8_t SSFTLSRecChainAlert(SSFX509VerifyCode_t code);
```

The alert (RFC 8446 6.2) for a chain that failed verification: `unsupported_certificate`,
`certificate_expired`, `unknown_ca`, `certificate_unknown`, or `bad_certificate` for the rest.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `code` | in | `SSFX509VerifyCode_t` | Why verification failed; not `SSF_X509_VERIFY_OK` |

**Returns:** the alert description.

<a id="ssftlsrecisknownext"></a>

### [↑](#functions) [`bool SSFTLSRecIsKnownExt()`](#functions)

```c
bool SSFTLSRecIsKnownExt(uint16_t eType);
```

Tells which alert an extension not allowed in its message gets (RFC 9846 4.3):
`illegal_parameter` if it is recognized in some other message, else `unsupported_extension`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `eType` | in | `uint16_t` | extension_type |

**Returns:** `true` if a role reads or writes the extension in any message; else `false`.

<a id="ssftlsrecparsecertificate"></a>

### [↑](#functions) [`bool SSFTLSRecParseCertificate()`](#functions)

```c
bool SSFTLSRecParseCertificate(const uint8_t *body, size_t bodyLen,
                               const uint8_t **chainDerPtrsOut, uint32_t *chainDerLensOut,
                               uint8_t *chainLenOut, uint8_t *seenOut, uint8_t *alertOut);
```

Parses a Certificate message body (RFC 8446 4.4.2) with an empty certificate_request_context.
Every entry is checked; the first `SSF_X509_CONFIG_MAX_CHAIN_DEPTH` are kept, pointing into
`body`. An empty certificate_list fails with `decode_error`, as a server's must not be empty
(4.4.2.4); a server, to which a client may send an empty one, checks for that first.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `body` | in-untrusted | `const uint8_t *` | Message body, after the 4-byte header. Non-`NULL`. |
| `bodyLen` | in | `size_t` | Bytes of `body` |
| `chainDerPtrsOut` | out | `const uint8_t **` | `SSF_X509_CONFIG_MAX_CHAIN_DEPTH` entries: the certificates kept, leaf first. Non-`NULL`. |
| `chainDerLensOut` | out | `uint32_t *` | Their lengths. Non-`NULL`. |
| `chainLenOut` | out | `uint8_t *` | Certificates kept. Non-`NULL`. |
| `seenOut` | out | `uint8_t *` | Certificates in the message, saturating at 255. Non-`NULL`. |
| `alertOut` | out | `uint8_t *` | On failure, the alert: `decode_error`, `illegal_parameter` (a context, or an entry extension that belongs in another message) or `unsupported_extension` (any other entry extension). Non-`NULL`. |

**Returns:** true if the message is well formed and holds at least one certificate.

<a id="ssftlsrecverifycv"></a>

### [↑](#functions) [`bool SSFTLSRecVerifyCV()`](#functions)

```c
bool SSFTLSRecVerifyCV(uint16_t scheme, const uint8_t *pubKey, size_t pubKeyLen,
                       const uint8_t *content, size_t contentLen, const uint8_t *sig,
                       size_t sigLen);
```

Verifies a CertificateVerify signature (RFC 8446 4.4.3) over the signed content: 64 spaces,
the role's context string with its 0, and the transcript hash. ECDSA and RSA-PSS hash the
content with the scheme's hash (PSS with MGF1 of that hash and a salt of its length); Ed25519
and ML-DSA (empty context) take it whole.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `scheme` | in-untrusted | `uint16_t` | Signature scheme; the caller has matched it to the key with [`SchemeMatchesKey`](#ssftlsrecschemematcheskey) |
| `pubKey` | in-untrusted | `const uint8_t *` | The certificate's public key: an uncompressed point, an RSAPublicKey, or raw Ed25519 / ML-DSA bytes. Non-`NULL`. |
| `pubKeyLen` | in | `size_t` | Bytes of `pubKey` |
| `content` | in | `const uint8_t *` | Signed content. Non-`NULL`. |
| `contentLen` | in | `size_t` | Bytes of `content` |
| `sig` | in-untrusted | `const uint8_t *` | Signature. Non-`NULL`. |
| `sigLen` | in | `size_t` | Bytes of `sig` |

**Returns:** true if the signature verifies; false for a bad signature, a key or signature of
the wrong size, or a scheme not built.
