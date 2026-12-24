# ssfawsprov — AWS IoT Fleet Provisioning

[SSF](../../README.md) | [Network](../../_net/README.md)

Device-side AWS IoT Core [fleet provisioning by claim](https://docs.aws.amazon.com/iot/latest/developerguide/provision-wo-cert.html)
over MQTT: a device with a shared claim certificate gets AWS to sign a CSR for its own key
(CreateCertificateFromCsr) and registers as a thing (RegisterThing), then connects with that
identity. The private key never leaves the device, and the module allocates no memory.

> **Status: not yet validated against a live AWS account.** It is tested against a mock broker
> and a [local AWS IoT simulator](#local-simulator); see [Known Limitations](#known-limitations).

[Dependencies](#dependencies) | [Design](#design) | [AWS Setup](#aws-setup) | [Application Flow](#application-flow) | [Buffers and Memory](#buffers-and-memory) | [Security](#security) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Local Simulator](#local-simulator) | [Known Limitations](#known-limitations)

<!-- doccheck: include ssfawsprov.h ssfnetsock.h ssfsm.h ssfecdsa.h ssfrtc.h ssfpkey.h ssfcrypt.h -->

<a id="dependencies"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`ssfmqttc.h`](../../_net/ssfmqttc.h) — the MQTT client; a run owns it from `SSFMQTTCInit()` to
  `SSFMQTTCDeInit()`
- [`ssftlsc.h`](../../_net/ssftlsc.h) — TLS 1.3
- [`_fsm/ssfsm.h`](../../_fsm/ssfsm.h) — `SSFSMInit()` before `SSFAWSProvInit()`; `SSF_SM_AWSPROV`
  and the `SSF_SM_EVENT_AWSPROV_*` ids are already in [`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h)
- [`_codec/ssfjson.h`](../../_codec/ssfjson.h), [`_codec/ssfx509.h`](../../_codec/ssfx509.h),
  [`_codec/ssfpem.h`](../../_codec/ssfpem.h) — JSON, CSR, certificate
- [`_crypto/ssfecdsa.h`](../../_crypto/ssfecdsa.h), [`_codec/ssfpkey.h`](../../_codec/ssfpkey.h) — the
  P-256 or P-384 device key
- [`_edc/ssfcrc32.h`](../../_edc/ssfcrc32.h) — the credentials blob check
- [`_opt/ssfawsprov_opt.h`](../../_opt/ssfawsprov_opt.h) (aggregated through `ssfoptions.h`)

The state machine and the credentials need `SSF_ECDSA_CONFIG_ENABLE_SIGN` `1` and P-256 or P-384;
without signing only the [request builders and parsers](#request-builders-and-parsers) other than
the two CSR functions are compiled.

<a id="design"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Design

### The flow

```
 device                                                      AWS IoT Core
   |  TLS 1.3, claim certificate, clientId = app's choice          |
   |-- CONNECT ---------------------------------------------------->|
   |-- SUBSCRIBE (QoS 1) $aws/certificates/create-from-csr/json/    |
   |      accepted, .../rejected,                                   |
   |      $aws/provisioning-templates/<t>/provision/json/accepted,  |
   |      .../rejected ------------------------------------------->|
   |                                                                |
   |-- PUBLISH .../create-from-csr/json                             |
   |      {"certificateSigningRequest":"<CSR PEM>"} --------------->|
   |<- .../accepted {"certificateId","certificatePem",              |
   |                 "certificateOwnershipToken"} ------------------|
   |                                                                |
   |-- PUBLISH $aws/provisioning-templates/<t>/provision/json       |
   |      {"certificateOwnershipToken":"...","parameters":{...}} -->|
   |<- .../accepted {"thingName","deviceConfiguration"} ------------|
   |                                                                |
   |  done callback: keep the credentials, store the blob           |
   |  disconnect; reconnect with the new certificate,               |
   |  clientId = thingName                                          |
```

A `.../rejected` answer carries `{"statusCode","errorCode","errorMessage"}`.

### The state machine

`SSFAWSProvStart()` derives the public key, builds the topics and the CSR request once (a retry
resends the same bytes), and starts ssfmqttc. The steps are CreateCertificateFromCsr, then
RegisterThing.

| State | Waits for | Then |
|---|---|---|
| WAIT_READY | ssfmqttc READY with all four filters granted | sends the step's stored request (SENT) |
| SENT | an answer, or `responseTimeout` | accepted: next step or done; rejected 429/5xx, unparseable or timeout: BACKOFF; rejected other: fails |
| | (a request `SSFMQTTCTxPublish()` refuses never reaches SENT) | BACKOFF, as a failed try |
| BACKOFF | the backoff timer | sends again (or WAIT_READY if the link is down) |

Any answer for the current step counts, even one arriving late in BACKOFF or WAIT_READY; anything
else is ignored.

- **Backoff** doubles from `retryMinWait` to `retryMaxWait`, jittered within [w/2, w] from the
  public key so a fleet spreads out (provisioning is throttled account wide).
- **Link loss:** the session is clean, so after the next READY the step's request is resent. It
  does not cut a backoff short.
- **Token age:** if RegisterThing is about to be sent with a token older than `tokenLifetime`,
  the run returns to CreateCertificateFromCsr with the same CSR. An answer already received is
  acted on first.
- **Retries cost certificates:** each accepted CreateCertificateFromCsr issues one, so a retry
  can leave extras in PENDING_ACTIVATION (AWS deletes them after an hour). A RegisterThing request
  that can't be built is only found after the certificate exists: check the parameters before
  Start.
- **Every run ends:** `maxAttempts` counts tries per step over the whole run (each send and each
  failed connect); `deadline` counts from Start.
- **The result** goes to the done callback exactly once; then the work set is wiped and ssfmqttc
  is told to stop.

| Reason | Meaning |
|---|---|
| `SSF_AWSPROV_REASON_NONE` | Done: certificate issued, thing registered |
| `SSF_AWSPROV_REASON_BUILD` | A request could not be built: template name, private key, CSR over `SSF_AWSPROV_CONFIG_CSR_REQ_SIZE`, RegisterThing request too large or a parameter that can't be sent |
| `SSF_AWSPROV_REASON_REJECTED` | AWS rejected with a `statusCode` other than 429 or 5xx |
| `SSF_AWSPROV_REASON_ATTEMPTS` | `maxAttempts` used up on timeouts, retryable rejects, failed connects or resends |
| `SSF_AWSPROV_REASON_BAD_RESPONSE` | `maxAttempts` used up, the last answer unparseable |
| `SSF_AWSPROV_REASON_TX_REFUSED` | `maxAttempts` used up, the last request refused by `SSFMQTTCTxPublish()` (tx block too small, or a full pool) |
| `SSF_AWSPROV_REASON_DEADLINE` | `deadline` passed |
| `SSF_AWSPROV_REASON_SUBSCRIBE_REFUSED` | AWS refused a response filter: the claim policy is wrong |
| `SSF_AWSPROV_REASON_CONNECT_REFUSED` | CONNACK 1, 2, 4 or 5; CONNACK 3 and transport failures are retried |

### What the parsers check

Responses are untrusted input. Each is copied with a NUL into the work set's rx buffer, which is
zeroed after every parse.

- **CreateCertificateFromCsr accepted:** `certificateId` is 64 lowercase hex; the token is kept as
  raw escaped JSON; `certificatePem` is one CERTIFICATE that parses, with the device's public key.
- **RegisterThing accepted:** `thingName` is 1–128 of `[a-zA-Z0-9:_-]`, unescaped (it becomes the
  client id); `deviceConfiguration` is an object, copied whole (`{}` if absent). The response
  may nest at most `SSF_JSON_CONFIG_MAX_IN_DEPTH` levels, else BAD_RESPONSE.
- **Rejected:** `statusCode` three digits, 100–599; `errorCode` required, under 64 characters;
  `errorMessage` optional and cut to fit; both reduced to printable ASCII (`?` for other bytes). A
  reject failing these checks counts as unparseable and is retried.

<a id="aws-setup"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) AWS Setup

**Provisioning template:** name 1 to 36 of `[0-9A-Za-z_-]`. Its parameters are
`SSFAWSProvOpts_t.paramsOpt`: ASCII names and values (non-ASCII is refused; control bytes are
escaped).

**Claim certificate policy:** the AWS example policy names `$aws/certificates/create/*`, which does
**not** match the CreateCertificateFromCsr topics. Use a policy like this (replace region, account
and template):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "iot:Connect", "Resource": "*" },
    { "Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"],
      "Resource": [
        "arn:aws:iot:REGION:ACCOUNT:topic/$aws/certificates/create-from-csr/*",
        "arn:aws:iot:REGION:ACCOUNT:topic/$aws/provisioning-templates/TEMPLATE/provision/*" ] },
    { "Effect": "Allow", "Action": "iot:Subscribe",
      "Resource": [
        "arn:aws:iot:REGION:ACCOUNT:topicfilter/$aws/certificates/create-from-csr/*",
        "arn:aws:iot:REGION:ACCOUNT:topicfilter/$aws/provisioning-templates/TEMPLATE/provision/*" ] }
  ]
}
```

A refused subscription ends the run with `SSF_AWSPROV_REASON_SUBSCRIBE_REFUSED`; other policy
failures are retried as failed connects.

**Endpoint TLS policy:** ssftlsc is TLS 1.3 only. New domain configurations allow it
(`IoTSecurityPolicy_TLS13_1_2_2022_10`; GovCloud `IoTSecurityPolicy_TLS13_1_2_2022_01`); an older
endpoint may need changing:

```sh
aws iot describe-domain-configuration --domain-configuration-name "iot:Data-ATS"
aws iot update-domain-configuration --domain-configuration-name "iot:Data-ATS" \
    --tls-config securityPolicy=IoTSecurityPolicy_TLS13_1_2_2022_10
```

**Server trust:** Amazon Root CA 1 (RSA 2048) and CA 3 (ECC P-256), optionally CA 2 and 4, loaded
with `SSFTLSRecTrustFromPEM()`. Call `SSFRTCInit()` and set the clock before the handshake.

**Port:** 8883, or 443 with ALPN `x-amzn-mqtt-ca` (`SSFTLSCSetALPN()`).

**Trusted-user provisioning:** the temporary claim certificate lasts five minutes. Use the same
flow with `deadline` at most `SSF_AWSPROV_TRUSTED_USER_DEADLINE`, less the time the certificate
took to reach the device.

**JITP** needs no module: connect with a certificate from a CA registered with a JITP template
(`SSFTLSCSetClientCert()` with a one- or two-certificate chain).

<a id="application-flow"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Application Flow

First boot provisions and stores the credentials; later boots load them and connect. `App*`
functions are the application's. One thread runs `SSFSMTask()` and `SSFMQTTCTask()`; a real
application sleeps on their `nextTimeout`.

```c
#include <string.h>

/* The application's own (storage, claim credentials, logging) */
extern bool AppLoadBlob(uint8_t *blob, size_t size, size_t *len);
extern bool AppStoreBlob(const uint8_t *blob, size_t len);
extern const SSFTLSRecTrustStore_t *AppAmazonRoots(void);  /* From SSFTLSRecTrustFromPEM() */
extern const uint8_t *const appClaimChain[1];             /* Claim certificate DER */
extern const uint32_t appClaimChainLen[1];
extern const SSFPKey_t *AppClaimKey(void);                /* From SSFPKeyDecodeDER() */
extern void AppLogFailure(SSFAWSProvReason_t reason, uint16_t statusCode, SSFCStrIn_t code);
extern uint64_t AppGetUnixTime(void);                     /* NTP, GPS, a battery-backed RTC */

#define APP_ENDPOINT "xxxxxxxxxxxxxx-ats.iot.us-east-1.amazonaws.com"

static SSFNetSock_t _sock;
static SSFTLSCSession_t _tls;
static SSFAWSProvWork_t _work;           /* About 13.7 KB, only during provisioning */
static SSFAWSProvCred_t _cred;           /* Must outlive the operational session */
static uint8_t _blob[SSF_AWSPROV_CRED_BLOB_MAX_SIZE];
static uint8_t _devKey[32];              /* P-256 scalar; secret */
static bool _isProvisioned;
static const SSFAWSProvParam_t _params[] = { { "SerialNumber", "SN-0001" } };
static const SSFX509GenName_t _subject = { "SN-0001", NULL, NULL, NULL, NULL, NULL };

/* Keeps the credentials when provisioning succeeded; runs once per run */
static void AppProvDone(void *ctx, bool isDone, const SSFAWSProvResult_t *result)
{
    size_t len;

    (void)ctx;
    if (isDone == false)
    {
        AppLogFailure(result->reason, result->statusCode, result->errorCode);
        return;
    }
    /* The result is valid only here: copy it into the credentials, then store the blob */
    if (SSFAWSProvCredFromResult(result, SSF_EC_CURVE_P256, _devKey, sizeof(_devKey), &_cred) &&
        SSFAWSProvCredEncode(&_cred, _blob, sizeof(_blob), &len))
    {
        _isProvisioned = AppStoreBlob(_blob, len);
    }
    SSFCryptSecureZero(_blob, sizeof(_blob));     /* The blob holds the private key */
    if (_isProvisioned == false) SSFAWSProvCredWipe(&_cred);
}

/* Ends the claim connection: DeInit wipes ssfmqttc's buffers (they held the token) and the */
/* claim TLS session; the device key stays only where the credentials were kept */
static void AppClaimTeardown(bool isMqttInit)
{
    if (isMqttInit)
    {
        SSFAWSProvDeInit();
        SSFMQTTCDeInit();
    }
    SSFTLSCDeInit(&_tls);
    SSFNetSockDeInit(&_sock);
    SSFCryptSecureZero(_devKey, sizeof(_devKey));
}

/* Runs both tasks until the provisioning run is over and ssfmqttc has stopped */
static void AppRunProvisioning(void)
{
    while (SSFAWSProvIsStarted() || (SSFMQTTCGetState() != SSF_MQTTC_STATE_STOPPED))
    {
        (void)SSFSMTask(NULL);
        (void)SSFMQTTCTask(NULL);
    }
}

/* First boot: provision with the claim certificate. True if the credentials are stored. */
static bool AppProvision(void)
{
    SSFAWSProvOpts_t opts;
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    size_t pubLen;

    /* The device key: a new one per run, so a CSR is never signed twice; never leaves the device */
    if (SSFECDSAKeyGen(SSF_EC_CURVE_P256, _devKey, sizeof(_devKey), pub, sizeof(pub),
                       &pubLen) == false) return false;

    /* Claim connection: TLS with the claim certificate, ssfmqttc bound to ssfawsprov */
    SSFNetSockInit(&_sock, SSF_NETSOCK_TYPE_TCP);
    SSFTLSCInit(&_tls, &_sock.transport, AppAmazonRoots());
    if (SSFTLSCSetClientCert(&_tls, appClaimChain, appClaimChainLen, 1u, AppClaimKey()) == false)
    {
        AppClaimTeardown(false);
        return false;
    }
    SSFMQTTCInit(&_tls.transport, 2u, SSF_AWSPROV_MIN_TX_BLOCK_SIZE,
                 SSF_AWSPROV_MIN_RX_BLOCK_SIZE, SSFAWSProvRxPublish, NULL, SSFAWSProvEvent,
                 NULL);
    SSFAWSProvInit();

    memset(&opts, 0, sizeof(opts));
    opts.mqtt.host = APP_ENDPOINT;
    opts.mqtt.port = 8883u;
    opts.mqtt.clientId = "SN-0001";      /* Any id the claim policy allows */
    opts.mqtt.keepAliveSec = 300u;
    opts.mqtt.connectTimeout = SSF_TICKS_PER_SEC * 30u;
    opts.mqtt.subscribeTimeout = SSF_TICKS_PER_SEC * 10u;
    opts.mqtt.txPublishTimeout = SSF_TICKS_PER_SEC * 10u;
    opts.mqtt.reconnectMinWait = SSF_TICKS_PER_SEC;
    opts.mqtt.reconnectMaxWait = SSF_TICKS_PER_SEC * 60u;
    opts.templateName = "MyFleetTemplate";
    opts.curve = SSF_EC_CURVE_P256;
    opts.privKey = _devKey;
    opts.privKeyLen = sizeof(_devKey);
    opts.subjectOpt = &_subject;
    opts.paramsOpt = _params;
    opts.paramCount = sizeof(_params) / sizeof(_params[0]);
    opts.responseTimeout = SSF_AWSPROV_DEFAULT_RESPONSE_TIMEOUT;
    opts.retryMinWait = SSF_AWSPROV_DEFAULT_RETRY_MIN_WAIT;
    opts.retryMaxWait = SSF_AWSPROV_DEFAULT_RETRY_MAX_WAIT;
    opts.deadline = SSF_TICKS_PER_SEC * 15u * 60u;
    opts.tokenLifetime = SSF_AWSPROV_DEFAULT_TOKEN_LIFETIME;
    opts.maxAttempts = SSF_AWSPROV_DEFAULT_MAX_ATTEMPTS;

    _isProvisioned = false;
    SSFAWSProvStart(&_work, &opts, AppProvDone, NULL, NULL, NULL);
    AppRunProvisioning();

    AppClaimTeardown(true);              /* The key is now only in _cred and the stored blob */
    return _isProvisioned;
}

/* Every boot after: load the credentials and point a TLS session at them */
static bool AppLoadIdentity(void)
{
    size_t len;
    bool ok;

    if (AppLoadBlob(_blob, sizeof(_blob), &len) == false) return false;
    ok = SSFAWSProvCredDecode(_blob, len, &_cred);
    SSFCryptSecureZero(_blob, sizeof(_blob));
    return ok;
}

/* Operational connection with the device's own identity; the app's own MQTT callbacks */
static bool AppConnect(SSFMQTTCRxPublishFn_t rxFn, SSFMQTTCEventFn_t eventFn,
                       const SSFMQTTCSub_t *subs, uint32_t subCount)
{
    SSFMQTTCOpts_t opts;

    SSFNetSockInit(&_sock, SSF_NETSOCK_TYPE_TCP);
    SSFTLSCInit(&_tls, &_sock.transport, AppAmazonRoots());
    if (SSFAWSProvApplyTLS(&_tls, &_cred) == false) return false;
    SSFMQTTCInit(&_tls.transport, 4u, 512u, 1024u, rxFn, NULL, eventFn, NULL);

    memset(&opts, 0, sizeof(opts));
    opts.host = APP_ENDPOINT;
    opts.port = 8883u;
    opts.clientId = _cred.thingName;     /* Thing policies usually require it as client id */
    opts.subsOpt = subs;
    opts.subCount = subCount;
    opts.keepAliveSec = 300u;
    opts.connectTimeout = SSF_TICKS_PER_SEC * 30u;
    opts.subscribeTimeout = SSF_TICKS_PER_SEC * 10u;
    opts.txPublishTimeout = SSF_TICKS_PER_SEC * 10u;
    opts.reconnectMinWait = SSF_TICKS_PER_SEC;
    opts.reconnectMaxWait = SSF_TICKS_PER_SEC * 60u;
    SSFMQTTCStart(&opts);
    return true;
}

/* Start-up: SSFRTCInit() and SSFSMInit() once, then provision if there is no identity yet */
bool AppStart(SSFMQTTCRxPublishFn_t rxFn, SSFMQTTCEventFn_t eventFn, const SSFMQTTCSub_t *subs,
              uint32_t subCount)
{
    /* Certificate checks need the real time: a clock at 1970 fails every handshake */
    if ((SSFRTCInit() == false) || (SSFRTCSet(AppGetUnixTime()) == false)) return false;
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    if ((AppLoadIdentity() == false) && (AppProvision() == false)) return false;
    return AppConnect(rxFn, eventFn, subs, subCount);
}
```

- `AppProvDone()` may run before `SSFAWSProvStart()` returns (reason BUILD). It must not call
  Start or Stop; start a new run after ssfmqttc reports STOPPED.
- **`_cred` must outlive the TLS session that points into it.** Before wiping, re-decoding or
  freeing it, clear the session's client certificate (`SSFTLSCSetClientCert(&_tls, NULL, NULL, 0,
  NULL)`) or `SSFTLSCDeInit()` it.
- The work set is needed only during a run and may share memory with later buffers.
- A failed `SSFAWSProvCredDecode()` of a stored blob means it is corrupt or from another build;
  the device can provision again.

<a id="buffers-and-memory"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Buffers and Memory

| What | Size at defaults | Notes |
|---|---|---|
| `SSFAWSProvWork_t` | 13,696 B (Cortex-M4) | Caller owned, during a run only |
| `SSFAWSProvCred_t` | 2,808 B (Cortex-M4) | Caller owned, as long as the operational TLS session |
| Credentials blob | at most `SSF_AWSPROV_CRED_BLOB_MAX_SIZE` (1,790 B) | Holds the device's private key: store it in an encrypted [`ssffs`](../_storage/ssffs.md) volume. It fits one ssfcfg block, but ssfcfg keeps it in clear and a cut can lose it. |
| ssfmqttc `rxBlockSize` | at least `SSF_AWSPROV_MIN_RX_BLOCK_SIZE` (4,190 B) | Any response the parsers accept fits; smaller drops responses and the step times out |
| ssfmqttc `txBlockSize` | at least `SSF_AWSPROV_MIN_TX_BLOCK_SIZE` (2,645 B) | The largest request; smaller ends runs with `SSF_AWSPROV_REASON_TX_REFUSED` |

- ssfmqttc allocates `SSF_MQTTC_CONFIG_RX_PUBLISH_QUEUE_DEPTH + 1` rx blocks: about 21 KB at
  defaults. Both minimums follow `SSF_AWSPROV_CONFIG_RX_SIZE` and the queue depth.
- `SSF_AWSPROV_CONFIG_RX_SIZE` must hold the CreateCertificateFromCsr payload (about 2.1–2.5 KB),
  a NUL, the decoded certificate PEM and a NUL.
- ssfsm: 2 timers on top of ssfmqttc's 4 (default `SSF_SM_MAX_ACTIVE_TIMERS` 13 is enough) and a
  few events at once; see [ssfmqttc's sizing note](ssfmqttc.md#configuration).
- `#error` checks: `SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE` >= `SSF_AWSPROV_MAX_TOPIC_SIZE` (89),
  `SSF_MQTTC_CONFIG_MAX_CLIENT_ID_SIZE` >= `SSF_AWSPROV_CONFIG_THING_NAME_SIZE`,
  `SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS` >= 4, `SSF_JSON_CONFIG_MAX_IN_LEN` >=
  `SSF_AWSPROV_CONFIG_RX_SIZE` - 1 and `SSF_AWSPROV_CONFIG_REG_REQ_SIZE` - 1,
  `SSF_JSON_CONFIG_MAX_IN_DEPTH` >= 2.

<a id="security"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Security

- **The blob holds the private key:** store it as a secret and wipe RAM copies
  (`SSFAWSProvCredWipe()`, `memset`). The key is used only inside `SSFAWSProvStart()` and is not
  kept in the work set.
- **DeInit ssfmqttc and the claim TLS session after provisioning.** ssfmqttc wipes
  each block that held the ownership token (good for RegisterThing for an hour) when it is freed,
  and the rest in `SSFMQTTCDeInit()`; `SSFTLSCDeInit()` wipes the session.
- **Generate a new key per run:** ssfecdsa signs deterministically (RFC 6979), and re-signing the
  same CSR exposes the key to fault attacks. For field devices also set
  `SSF_ECDSA_CONFIG_VERIFY_AFTER_SIGN` `1`.
- **Not checked:** the issued certificate's CA signature (the TLS session authenticated AWS, and
  the certificate must carry the device's key); `certificateId` against the certificate. The
  blob's CRC detects corruption, not tampering. The jitter seed is public.
- **Threads:** every call and callback runs on the thread that runs `SSFSMTask()` and
  `SSFMQTTCTask()`; see [ssfmqttc's design notes](ssfmqttc.md#design).

<a id="configuration"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Configuration

Options are in [`ssfawsprov_opt.h`](../../_opt/ssfawsprov_opt.h). Sizes include the NUL.

| Option | Default | Range | Description |
|---|---|---|---|
| `SSF_AWSPROV_CONFIG_RX_SIZE` | 4096 | 2..65536 | Copy of one response payload; also the CSR build scratch |
| `SSF_AWSPROV_CONFIG_THING_NAME_SIZE` | 129 | 2..129 | Largest thing name (AWS allows 128) |
| `SSF_AWSPROV_CONFIG_TOKEN_SIZE` | 2048 | 2..RX_SIZE | Ownership token, raw escaped JSON (an estimate until measured) |
| `SSF_AWSPROV_CONFIG_CERT_DER_SIZE` | 1536 | 256..min(`SSF_X509_CONFIG_MAX_CERT_SIZE`, 65000) | Issued certificate DER |
| `SSF_AWSPROV_CONFIG_CSR_REQ_SIZE` | 1024 | 256..65536 | Stored CreateCertificateFromCsr request |
| `SSF_AWSPROV_CONFIG_REG_REQ_SIZE` | 2560 | 64..65536 | Stored RegisterThing request (token and parameters) |
| `SSF_AWSPROV_CONFIG_DEVICE_CONFIG_SIZE` | 512 | 3..RX_SIZE | `deviceConfiguration` object text |

### Start options (`SSFAWSProvOpts_t`)

Everything the options point to must stay valid until the done callback or `SSFAWSProvStop()`.
Every timeout is at most 2^62 ticks.

| Field | Rule | Recommended |
|---|---|---|
| `mqtt` | ssfmqttc options for the claim connection; `subsOpt`, `subCount` and `willOpt` NULL/0 | — |
| `templateName` | 1..36 of `[0-9A-Za-z_-]`, else the run ends with BUILD | — |
| `curve`, `privKey`, `privKeyLen` | P-256 (32 bytes) or P-384 (48); used only inside Start | — |
| `subjectOpt` | CSR subject, NULL for empty (AWS acceptance unverified); CN at most 64 characters | a serial number in CN |
| `paramsOpt`, `paramCount` | RegisterThing parameters, ASCII; NULL/0 for none | — |
| `responseTimeout` | > 0 | `SSF_AWSPROV_DEFAULT_RESPONSE_TIMEOUT` (10 s) |
| `retryMinWait`, `retryMaxWait` | > 0, max >= min | `SSF_AWSPROV_DEFAULT_RETRY_MIN_WAIT` (1 s), `_MAX_WAIT` (60 s) |
| `deadline` | from Start; 0 for none | at most `SSF_AWSPROV_TRUSTED_USER_DEADLINE` (5 min) for trusted-user claims |
| `tokenLifetime` | > 0 | `SSF_AWSPROV_DEFAULT_TOKEN_LIFETIME` (55 min) |
| `maxAttempts` | tries per step; 0 for none; `maxAttempts` or `deadline` > 0 | `SSF_AWSPROV_DEFAULT_MAX_ATTEMPTS` (8) |

<a id="resources"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 8.7–8.9 KB | 32 B | 3.7–9.0 KB | — |

- **Peak Stack:** parsing the service's JSON responses (about 220 B per level of `SSF_JSON_CONFIG_MAX_IN_DEPTH`) and checking the issued certificate (ssfx509, ssfecdsa). Min: JSON depth 4, P-256 and RSA-2048 only; max: JSON depth 10, every RSA size and P-384.
- Caller-owned buffers and the ssfmqttc block sizes are in [Buffers and Memory](#buffers-and-memory).

<a id="api-summary"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) API Summary

### Functions

| Function | Purpose |
|---|---|
| [`SSFAWSProvInit()`](#ssfawsprovinit), [`SSFAWSProvDeInit()`](#ssfawsprovdeinit) | Register and remove the state machine |
| [`SSFAWSProvStart()`](#ssfawsprovstart), [`SSFAWSProvStop()`](#ssfawsprovstop), [`SSFAWSProvIsStarted()`](#ssfawsprovisstarted) | Run provisioning |
| [`SSFAWSProvRxPublish()`](#ssfawsprovrxpublish), [`SSFAWSProvEvent()`](#ssfawsprovevent) | The ssfmqttc callbacks to pass to `SSFMQTTCInit()` |
| [`SSFAWSProvCredFromResult()`](#ssfawsprovcredfromresult) | Credentials from a successful run |
| [`SSFAWSProvCredEncode()`](#ssfawsprovcredencode), [`SSFAWSProvCredDecode()`](#ssfawsprovcreddecode) | The persistence blob |
| [`SSFAWSProvApplyTLS()`](#ssfawsprovapplytls), [`SSFAWSProvCredWipe()`](#ssfawsprovcredwipe) | Use and wipe the credentials |
| [`SSFAWSProvTemplateNameIsValid()`](#ssfawsprovtemplatenameisvalid), [`SSFAWSProvTopicsInit()`](#ssfawsprovtopicsinit), [`SSFAWSProvCsrRequestSizes()`](#ssfawsprovcsrrequestsizes), [`SSFAWSProvBuildCsrRequest()`](#ssfawsprovbuildcsrrequest), [`SSFAWSProvParseCsrAccepted()`](#ssfawsprovparsecsraccepted), [`SSFAWSProvBuildRegisterRequest()`](#ssfawsprovbuildregisterrequest), [`SSFAWSProvParseRegisterAccepted()`](#ssfawsprovparseregisteraccepted), [`SSFAWSProvParseRejected()`](#ssfawsprovparserejected), [`SSFAWSProvIsRetryable()`](#ssfawsprovisretryable) | [Request builders and parsers](#request-builders-and-parsers), for an application with its own MQTT flow |

### Types and macros

| Name | Purpose |
|---|---|
| `SSFAWSProvOpts_t` | Start options (above) |
| `SSFAWSProvWork_t` | The work set; caller owned, fields not part of the API |
| `SSFAWSProvResult_t` | The outcome passed to the done callback, valid only during it |
| `SSFAWSProvDoneFn_t` | `void (*)(void *ctx, bool isDone, const SSFAWSProvResult_t *result)` |
| `SSFAWSProvReason_t` | Why a run ended (above) |
| `SSFAWSProvCred_t` | The operational credentials; not copyable (its parsed certificate and chain point into it) |
| `SSFAWSProvTopics_t`, `SSFAWSProvCsrAccepted_t`, `SSFAWSProvParam_t` | Used by the builders and parsers |
| `SSF_AWSPROV_MIN_RX_BLOCK_SIZE`, `SSF_AWSPROV_MIN_TX_BLOCK_SIZE` | ssfmqttc block sizes |
| `SSF_AWSPROV_CRED_BLOB_MAX_SIZE`, `SSF_AWSPROV_CRED_BLOB_VERSION` | The blob |
| `SSF_AWSPROV_DEFAULT_*`, `SSF_AWSPROV_TRUSTED_USER_DEADLINE` | Recommended option values |

<a id="function-reference"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Function Reference

<a id="ssfawsprovinit"></a>

### [↑](#functions) `SSFAWSProvInit()`

```c
void SSFAWSProvInit(void);
```

Registers the state machine (`SSF_SM_AWSPROV`). Call after `SSFSMInit()`, once until `SSFAWSProvDeInit()`.

**Returns:** nothing.

<a id="ssfawsprovdeinit"></a>

### [↑](#functions) `SSFAWSProvDeInit()`

```c
void SSFAWSProvDeInit(void);
```

Removes the state machine. Traps unless the run has ended and ssfmqttc has reported STOPPED.

**Returns:** nothing.

<a id="ssfawsprovstart"></a>

### [↑](#functions) `SSFAWSProvStart()`

```c
void SSFAWSProvStart(SSFAWSProvWork_t *work, const SSFAWSProvOpts_t *opts,
                     SSFAWSProvDoneFn_t doneFn, void *doneCtxOpt,
                     SSFMQTTCEventFn_t appEventFnOpt, void *appEventCtxOpt);
```

Starts a run. ssfmqttc must be initialized with `SSFAWSProvRxPublish` and `SSFAWSProvEvent`
(contexts `NULL`) and be STOPPED, with no run started. `doneFn` is called exactly once, possibly
before Start returns (reason BUILD, ssfmqttc not started). Invalid arguments trap; an unusable
template name, key or curve ends the run with BUILD.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `work` | out | `SSFAWSProvWork_t *` | Work set, owned by the run until `doneFn` returns or Stop. Non-`NULL`. |
| `opts` | in | `const SSFAWSProvOpts_t *` | [Start options](#start-options-ssfawsprovopts_t); copied. Non-`NULL`. |
| `doneFn` | in | `SSFAWSProvDoneFn_t` | Result callback; must not call Start or Stop. Non-`NULL`. |
| `doneCtxOpt` | in | `void *` | Passed to `doneFn`. May be `NULL`. |
| `appEventFnOpt` | in | `SSFMQTTCEventFn_t` | Gets every ssfmqttc event after the module. May be `NULL`. |
| `appEventCtxOpt` | in | `void *` | Passed to `appEventFnOpt`; `NULL` if it is `NULL`. |

**Returns:** nothing.

<a id="ssfawsprovstop"></a>

### [↑](#functions) `SSFAWSProvStop()`

```c
void SSFAWSProvStop(void);
```

Ends a started run with no done callback. The work set is wiped before it returns; ssfmqttc reports STOPPED later. Not from inside `doneFn`.

**Returns:** nothing.

<a id="ssfawsprovisstarted"></a>

### [↑](#functions) `SSFAWSProvIsStarted()`

```c
bool SSFAWSProvIsStarted(void);
```

**Returns:** `true` from Start until the done callback runs or Stop.

<a id="ssfawsprovrxpublish"></a>

### [↑](#functions) `SSFAWSProvRxPublish()`

```c
bool SSFAWSProvRxPublish(void *ctx, const SSFMQTTCRxPublish_t *rxPublish);
```

The ssfmqttc inbound-publish callback; parses an answer for the current step.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | Unused; `NULL` |
| `rxPublish` | in | `const SSFMQTTCRxPublish_t *` | Inbound publish. Non-`NULL`; its `payload` may be `NULL` if `payloadLen` is `0`. |

**Returns:** always `true` (the publish is consumed).

<a id="ssfawsprovevent"></a>

### [↑](#functions) `SSFAWSProvEvent()`

```c
void SSFAWSProvEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason);
```

The ssfmqttc lifecycle callback; feeds READY, DISCONNECTED and CONNECT_FAILED to the state machine, then forwards the event to `appEventFnOpt`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in | `void *` | Unused; `NULL` |
| `event` | in | `SSFMQTTCEvent_t` | ssfmqttc event |
| `reason` | in | `SSFMQTTCReason_t` | ssfmqttc reason |

**Returns:** nothing.

<a id="ssfawsprovcredfromresult"></a>

### [↑](#functions) `SSFAWSProvCredFromResult()`

```c
bool SSFAWSProvCredFromResult(const SSFAWSProvResult_t *result, SSFECCurve_t curve,
                              const uint8_t *priv, size_t privLen, SSFAWSProvCred_t *credOut);
```

From the done callback of a successful run: copies the certificate, thing name and certificate id and builds the key, applying `SSFAWSProvCredDecode()`'s rules so the credentials always decode later.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `result` | in | `const SSFAWSProvResult_t *` | A done (`isDone`) result. Non-`NULL`. |
| `curve` | in | `SSFECCurve_t` | Curve given to Start |
| `priv` | in | `const uint8_t *` | Device key given to Start. Non-`NULL`. |
| `privLen` | in | `size_t` | 32 for P-256, 48 for P-384 |
| `credOut` | out | `SSFAWSProvCred_t *` | Credentials. Non-`NULL`. |

**Returns:** `false`, with `credOut` zeroed, if the certificate is not for the key or a field is invalid.

<a id="ssfawsprovcredencode"></a>

### [↑](#functions) `SSFAWSProvCredEncode()`

```c
bool SSFAWSProvCredEncode(const SSFAWSProvCred_t *cred, uint8_t *blobOut, size_t blobSize,
                          size_t *blobLenOut);
```

Writes the blob, version 1, lengths big-endian: `"AWSC"`, version, curve (1 P-256, 2 P-384),
scalar length and scalar, certificate length (2 bytes) and DER, thing name length and name,
certificate id (64), CRC-32 of everything before it. **The blob contains the private key.**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cred` | in | `const SSFAWSProvCred_t *` | Credentials. Non-`NULL`. |
| `blobOut` | out | `uint8_t *` | Blob. Non-`NULL`. |
| `blobSize` | in | `size_t` | Size of `blobOut`; `SSF_AWSPROV_CRED_BLOB_MAX_SIZE` always fits |
| `blobLenOut` | out | `size_t *` | Blob length. Non-`NULL`. |

**Returns:** `false`, with `blobOut` zeroed and `*blobLenOut` 0, if it does not fit.

<a id="ssfawsprovcreddecode"></a>

### [↑](#functions) `SSFAWSProvCredDecode()`

```c
bool SSFAWSProvCredDecode(const uint8_t *blob, size_t blobLen, SSFAWSProvCred_t *credOut);
```

Checks the CRC, magic, version, curve, every length (exactly), the thing name and certificate id formats, that the scalar is a valid key, and that the certificate parses and carries its public key.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `blob` | in-untrusted | `const uint8_t *` | Blob. Non-`NULL`. |
| `blobLen` | in | `size_t` | Blob length |
| `credOut` | out | `SSFAWSProvCred_t *` | Credentials. Non-`NULL`. |

**Returns:** `false`, with `credOut` zeroed, on any failure.

<a id="ssfawsprovapplytls"></a>

### [↑](#functions) `SSFAWSProvApplyTLS()`

```c
bool SSFAWSProvApplyTLS(SSFTLSCSession_t *session, SSFAWSProvCred_t *cred);
```

Sets the credentials as the session's client certificate and key (`SSFTLSCSetClientCert()`), before the handshake. The session points into `cred` ([Application Flow](#application-flow)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `session` | in-out | `SSFTLSCSession_t *` | TLS session. Non-`NULL`. |
| `cred` | in-out | `SSFAWSProvCred_t *` | Credentials; must outlive the session's use. Non-`NULL`. |

**Returns:** `false` if the session refuses them (for example wiped credentials).

<a id="ssfawsprovcredwipe"></a>

### [↑](#functions) `SSFAWSProvCredWipe()`

```c
void SSFAWSProvCredWipe(SSFAWSProvCred_t *cred);
```

Zeroes the credentials, private key included.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cred` | in-out | `SSFAWSProvCred_t *` | Credentials. Non-`NULL`. |

**Returns:** nothing.

<a id="request-builders-and-parsers"></a>

### [↑](#functions) Request builders and parsers

The pure functions the state machine uses, for an application with its own MQTT flow. Parsers
copy the payload with a NUL into `rxBuf`, which must be disjoint from every other argument, and
zero `rxBuf` on every return ([checks](#what-the-parsers-check)).

<a id="ssfawsprovtemplatenameisvalid"></a>

### [↑](#functions) `SSFAWSProvTemplateNameIsValid()`

```c
bool SSFAWSProvTemplateNameIsValid(SSFCStrIn_t nameStr, size_t nameSize);
```

Checks a provisioning template name: 1–36 characters of `[0-9A-Za-z_-]`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nameStr` | in-untrusted | `SSFCStrIn_t` | Name. Non-`NULL`. |
| `nameSize` | in | `size_t` | Size of `nameStr`; a NUL must fall within it |

**Returns:** `true` if the name is valid.

<a id="ssfawsprovtopicsinit"></a>

### [↑](#functions) `SSFAWSProvTopicsInit()`

```c
bool SSFAWSProvTopicsInit(SSFAWSProvTopics_t *topicsOut, SSFCStrIn_t templateNameStr,
                          size_t templateNameSize);
```

Fills the RegisterThing topics and the four QoS 1 response filters (`subs`). The `subs` point
into `topicsOut`, so it is not copyable and must outlive the MQTT connection.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `topicsOut` | out | `SSFAWSProvTopics_t *` | Topics. Non-`NULL`. |
| `templateNameStr` | in-untrusted | `SSFCStrIn_t` | Template name. Non-`NULL`. |
| `templateNameSize` | in | `size_t` | Size of `templateNameStr` |

**Returns:** `false`, writing nothing, if the name fails
[`SSFAWSProvTemplateNameIsValid()`](#ssfawsprovtemplatenameisvalid).

<a id="ssfawsprovcsrrequestsizes"></a>

### [↑](#functions) `SSFAWSProvCsrRequestSizes()`

```c
bool SSFAWSProvCsrRequestSizes(SSFECCurve_t curve, const SSFX509GenName_t *subjectOpt,
                               size_t *scratchSizeOut, size_t *reqStrSizeOut);
```

Upper bounds for the `scratch` and `reqStrOut` sizes of
[`SSFAWSProvBuildCsrRequest()`](#ssfawsprovbuildcsrrequest). Needs `SSF_ECDSA_CONFIG_ENABLE_SIGN`
`1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Device key curve |
| `subjectOpt` | in | `const SSFX509GenName_t *` | CSR subject. May be `NULL` (empty). |
| `scratchSizeOut` | out | `size_t *` | Scratch size. Non-`NULL`. |
| `reqStrSizeOut` | out | `size_t *` | Request size, NUL included. Non-`NULL`. |

**Returns:** `false`, with both sizes 0, if the curve is not built or the CSR cannot be encoded.

<a id="ssfawsprovbuildcsrrequest"></a>

### [↑](#functions) `SSFAWSProvBuildCsrRequest()`

```c
bool SSFAWSProvBuildCsrRequest(SSFECCurve_t curve, const uint8_t *privKey, size_t privKeyLen,
                               const SSFX509GenName_t *subjectOpt, uint8_t *scratch,
                               size_t scratchSize, char *reqStrOut, size_t reqStrSize,
                               size_t *reqStrLenOut);
```

Builds the CreateCertificateFromCsr request JSON around a PKCS#10 CSR signed with SHA-256 (P-256)
or SHA-384 (P-384). Needs `SSF_ECDSA_CONFIG_ENABLE_SIGN` `1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `curve` | in | `SSFECCurve_t` | Device key curve |
| `privKey` | in | `const uint8_t *` | Device private key. Non-`NULL`; disjoint from `scratch` and `reqStrOut`. |
| `privKeyLen` | in | `size_t` | Must equal the curve's size (32 or 48) |
| `subjectOpt` | in | `const SSFX509GenName_t *` | CSR subject. May be `NULL` (empty); its strings outside `scratch` and `reqStrOut`. |
| `scratch` | scratch | `uint8_t *` | Work buffer for the DER and PEM. Non-`NULL`; disjoint from `reqStrOut`. |
| `scratchSize` | in | `size_t` | Size of `scratch` ([`SSFAWSProvCsrRequestSizes()`](#ssfawsprovcsrrequestsizes)) |
| `reqStrOut` | out | `char *` | Request JSON. Non-`NULL`. |
| `reqStrSize` | in | `size_t` | Size of `reqStrOut`. `> 0`. |
| `reqStrLenOut` | out | `size_t *` | Request length. Non-`NULL`. |

**Returns:** `false`, with `reqStrOut` `""` and `*reqStrLenOut` 0, if the curve, key or sizes do not
work.

<a id="ssfawsprovparsecsraccepted"></a>

### [↑](#functions) `SSFAWSProvParseCsrAccepted()`

```c
bool SSFAWSProvParseCsrAccepted(const uint8_t *payload, size_t payloadLen, char *rxBuf,
                                size_t rxBufSize, SSFECCurve_t curve, const uint8_t *pubKey,
                                size_t pubKeyLen, SSFAWSProvCsrAccepted_t *acceptedOut);
```

Parses a CreateCertificateFromCsr accepted response and checks that the certificate carries
`pubKey`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `payload` | in-untrusted | `const uint8_t *` | Response. Non-`NULL`. |
| `payloadLen` | in | `size_t` | Response length |
| `rxBuf` | scratch | `char *` | Work buffer. Non-`NULL`. |
| `rxBufSize` | in | `size_t` | Must hold the payload, a NUL, the unescaped certificate PEM and a NUL |
| `curve` | in | `SSFECCurve_t` | Device key curve; a valid `SSFECCurve_t` |
| `pubKey` | in | `const uint8_t *` | Device public key, uncompressed. Non-`NULL`; disjoint from `acceptedOut`. |
| `pubKeyLen` | in | `size_t` | Must equal `1 + 2 ×` the curve's size |
| `acceptedOut` | out | `SSFAWSProvCsrAccepted_t *` | Certificate id, token and certificate. Non-`NULL`; disjoint from `payload`. |

**Returns:** `false`, with `acceptedOut` zeroed, on any failure (including a curve that is not
built).

<a id="ssfawsprovbuildregisterrequest"></a>

### [↑](#functions) `SSFAWSProvBuildRegisterRequest()`

```c
bool SSFAWSProvBuildRegisterRequest(const char *tokenStr, size_t tokenLen,
                                    const SSFAWSProvParam_t *paramsOpt, size_t paramCount,
                                    char *reqStrOut, size_t reqStrSize, size_t *reqStrLenOut);
```

Builds the RegisterThing request JSON. The raw token goes back as is; the result is checked so
the token cannot change the request's structure.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `tokenStr` | in-untrusted | `const char *` | Raw token from [`SSFAWSProvParseCsrAccepted()`](#ssfawsprovparsecsraccepted). Non-`NULL`; disjoint from `reqStrOut`. |
| `tokenLen` | in | `size_t` | Token length. `> 0`. |
| `paramsOpt` | in | `const SSFAWSProvParam_t *` | Template parameters; every key and value non-`NULL` and outside `reqStrOut`. May be `NULL` if `paramCount` is 0. |
| `paramCount` | in | `size_t` | Number of parameters |
| `reqStrOut` | out | `char *` | Request JSON. Non-`NULL`. |
| `reqStrSize` | in | `size_t` | Size of `reqStrOut`. `> 0`. |
| `reqStrLenOut` | out | `size_t *` | Request length. Non-`NULL`. |

**Returns:** `false`, with `reqStrOut` zeroed and `*reqStrLenOut` 0, if it does not fit, the token
has a control character or a parameter is not ASCII.

<a id="ssfawsprovparseregisteraccepted"></a>

### [↑](#functions) `SSFAWSProvParseRegisterAccepted()`

```c
bool SSFAWSProvParseRegisterAccepted(const uint8_t *payload, size_t payloadLen, char *rxBuf,
                                     size_t rxBufSize, char *thingNameOut, size_t thingNameSize,
                                     char *cfgOutOpt, size_t cfgSize, size_t *cfgLenOutOpt);
```

Parses a RegisterThing accepted response into the thing name and the device configuration.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `payload` | in-untrusted | `const uint8_t *` | Response. Non-`NULL`. |
| `payloadLen` | in | `size_t` | Response length |
| `rxBuf` | scratch | `char *` | Work buffer. Non-`NULL`. |
| `rxBufSize` | in | `size_t` | Must exceed `payloadLen` |
| `thingNameOut` | out | `char *` | Thing name. Non-`NULL`. |
| `thingNameSize` | in | `size_t` | Size of `thingNameOut`. `>= 2`. |
| `cfgOutOpt` | out | `char *` | `deviceConfiguration` object text. May be `NULL`. |
| `cfgSize` | in | `size_t` | Size of `cfgOutOpt`; `> 0` if it is given |
| `cfgLenOutOpt` | out | `size_t *` | Configuration length. May be `NULL`; must be if `cfgOutOpt` is. |

**Returns:** `false`, with every output zeroed, on any failure.

<a id="ssfawsprovparserejected"></a>

### [↑](#functions) `SSFAWSProvParseRejected()`

```c
bool SSFAWSProvParseRejected(const uint8_t *payload, size_t payloadLen, char *rxBuf,
                             size_t rxBufSize, uint16_t *statusCodeOut, char *errorCodeOut,
                             size_t errorCodeSize, char *errorMessageOut,
                             size_t errorMessageSize);
```

Parses a rejected response from either step.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `payload` | in-untrusted | `const uint8_t *` | Response. Non-`NULL`. |
| `payloadLen` | in | `size_t` | Response length |
| `rxBuf` | scratch | `char *` | Work buffer. Non-`NULL`. |
| `rxBufSize` | in | `size_t` | Must exceed `payloadLen` |
| `statusCodeOut` | out | `uint16_t *` | `statusCode`, 100–599. Non-`NULL`. |
| `errorCodeOut` | out | `char *` | `errorCode`; must fit. Non-`NULL`. |
| `errorCodeSize` | in | `size_t` | Size of `errorCodeOut`. `> 0`. |
| `errorMessageOut` | out | `char *` | `errorMessage`, cut to fit; `""` if absent. Non-`NULL`. |
| `errorMessageSize` | in | `size_t` | Size of `errorMessageOut`. `> 0`. |

**Returns:** `false`, with `*statusCodeOut` 0 and both strings zeroed, on any failure.

<a id="ssfawsprovisretryable"></a>

### [↑](#functions) `SSFAWSProvIsRetryable()`

```c
bool SSFAWSProvIsRetryable(uint16_t statusCode);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `statusCode` | in | `uint16_t` | Rejected `statusCode` |

**Returns:** `true` for 429 and 500–599, which may clear on retry; other codes are fatal.

<a id="local-simulator"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Local Simulator

The unit test runs the module against a local AWS IoT Core simulator
([`unittest/_net/ssfawsprov_sim.c`](../../unittest/_net/ssfawsprov_sim.c)) that stands in for the
endpoint behind TLS:

- An MQTT 3.1.1 server with AWS's client id and keepAlive limits.
- CreateCertificateFromCsr: checks the CSR and issues a real certificate for its key.
- RegisterThing: checks the token and required parameters and names the thing from a template rule.
- Authorization: claim certificates get only their template's topics; a thing only its own.

Scenarios cover the whole flow and reconnect as the thing, each documented rejection, faults at
each step (lost, duplicate or early answers, dropped links, one-byte reads, blocked writes), token
and client id limits, all at the minimum block sizes. What only a real account can show is marked
ASSUMED in [`ssfawsprov_sim.h`](../../unittest/_net/ssfawsprov_sim.h); one example: if AWS refuses a
repeated RegisterThing with the same token, a run that loses that answer ends with `REJECTED`.

<a id="known-limitations"></a>

## [↑](#ssfawsprov--aws-iot-fleet-provisioning) Known Limitations

- **Not yet validated against a live AWS account:** the endpoint TLS policy and key-exchange
  group, real response and token sizes (defaults are estimates), the claim policy above, and
  whether AWS accepts an empty CSR subject.
- One run at a time (ssfmqttc is a single client).
- JSON only, no CBOR; P-256 and P-384 device keys only.
- CreateKeysAndCertificate (AWS makes the key) is deliberately not supported.
- No certificate rotation after provisioning, and no MQTT 5.
