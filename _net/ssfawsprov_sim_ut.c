/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfawsprov_sim_ut.c                                                                           */
/* ssfawsprov against the local AWS IoT simulator (AWSPROV-V00): the whole flow, AWS's          */
/* rejections and limits, and faults at every step.                                              */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2026 Supurloop Software LLC                                                         */
/*                                                                                               */
/* Redistribution and use in source and binary forms, with or without modification, are          */
/* permitted provided that the following conditions are met:                                     */
/*                                                                                               */
/* 1. Redistributions of source code must retain the above copyright notice, this list of        */
/* conditions and the following disclaimer.                                                      */
/* 2. Redistributions in binary form must reproduce the above copyright notice, this list of     */
/* conditions and the following disclaimer in the documentation and/or other materials provided  */
/* with the distribution.                                                                        */
/* 3. Neither the name of the copyright holder nor the names of its contributors may be used to  */
/* endorse or promote products derived from this software without specific prior written         */
/* permission.                                                                                   */
/*                                                                                               */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS   */
/* OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF               */
/* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE    */
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,     */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfsm.h"
#include "ssfmqttc.h"
#include "ssfecdsa.h"
#include "ssfx509.h"
#include "ssfawsprov.h"
#include "ssfjson.h"
#include "ssfsha2.h"
#include "ssfhex.h"
#include "ssfpem.h"
#include "ssfmqttpkt.h"
#include "ssfawsprov_sim.h"

#if SSF_AWSPROV_SIM_ENABLE == 1

/* The documented minimums (ssfawsprov.md): the runs show they are enough */
#define SSF_AWSPROV_SIM_UT_TX_BLOCK  (SSF_AWSPROV_MIN_TX_BLOCK_SIZE)
#define SSF_AWSPROV_SIM_UT_RX_BLOCK  (SSF_AWSPROV_MIN_RX_BLOCK_SIZE)
#define SSF_AWSPROV_SIM_UT_SETTLE    (30000u)  /* Ticks a run may take on a loaded host */
/* Device timeouts long enough that a loaded host never fires one by accident: only the      */
/* no-answer scenarios wait for SSF_AWSPROV_SIM_UT_RESPONSE_TO                                */
#define SSF_AWSPROV_SIM_UT_LONG_TO   (5000u)
#define SSF_AWSPROV_SIM_UT_RESPONSE_TO (1000u)
#define SSF_AWSPROV_SIM_UT_TOPIC_MAX (64u)

/* The device: its key, its provisioning options and what it got back */
typedef struct
{
    uint8_t priv[32];
    uint8_t pub[65];
    uint32_t doneCount;
    SSFAWSProvReason_t reason;
    uint16_t statusCode;
    char errorCode[SSF_AWSPROV_ERROR_CODE_SIZE];
    char thingName[SSF_AWSPROV_CONFIG_THING_NAME_SIZE];
    char deviceConfig[SSF_AWSPROV_CONFIG_DEVICE_CONFIG_SIZE];
    char certificateId[SSF_AWSPROV_CERT_ID_SIZE];
    uint8_t certDer[SSF_AWSPROV_CONFIG_CERT_DER_SIZE];
    size_t certDerLen;
    uint8_t blob[SSF_AWSPROV_CRED_BLOB_MAX_SIZE];    /* What the device stores */
    size_t blobLen;
} SSFAWSProvSimUTDevice_t;

static SSFAWSProvSimUTDevice_t _utDev;
static SSFAWSProvCred_t _utCred;
static SSFAWSProvWork_t _utSimWork;
static SSFAWSProvOpts_t _utSimOpts;
static const SSFX509GenName_t _utSimSubject = { "dev-1", "SSF", NULL, "US", NULL, NULL };
static const SSFAWSProvParam_t _utSimParams[] = { { "SerialNumber", "SN-1" } };
static const SSFAWSProvParam_t _utSimParams2[] = { { "SerialNumber", "SN-2" } };
static const char *_utExpectThing = "dev-SN-1";
static uint32_t _utThingRxCount;
static char _utThingRxTopic[SSF_AWSPROV_SIM_UT_TOPIC_MAX];
static uint8_t _utThingRxPayload[32];
static size_t _utThingRxLen;
static uint32_t _utThingEvents[SSF_MQTTC_EVENT_MAX];

/* --------------------------------------------------------------------------------------------- */
/* Keeps what the provisioning run produced.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTDoneFn(void *ctx, bool isDone, const SSFAWSProvResult_t *r)
{
    SSF_ASSERT(ctx == &_utDev);
    SSF_ASSERT(r != NULL);

    _utDev.doneCount++;
    _utDev.reason = r->reason;
    _utDev.statusCode = r->statusCode;
    SSF_ASSERT(strlen(r->errorCode) < sizeof(_utDev.errorCode));
    strcpy(_utDev.errorCode, r->errorCode);
    if (isDone)
    {
        SSF_ASSERT(strlen(r->thingNameOpt) < sizeof(_utDev.thingName));
        strcpy(_utDev.thingName, r->thingNameOpt);
        SSF_ASSERT(r->deviceConfigLen < sizeof(_utDev.deviceConfig));
        memcpy(_utDev.deviceConfig, r->deviceConfigOpt, r->deviceConfigLen + 1u);
        strcpy(_utDev.certificateId, r->certOpt->certificateId);
        SSF_ASSERT(r->certOpt->certDerLen <= sizeof(_utDev.certDer));
        memcpy(_utDev.certDer, r->certOpt->certDer, r->certOpt->certDerLen);
        _utDev.certDerLen = r->certOpt->certDerLen;
        /* The device keeps its credentials as the stored blob, as an application would */
        SSF_ASSERT(SSFAWSProvCredFromResult(r, SSF_EC_CURVE_P256, _utDev.priv, sizeof(_utDev.priv),
                                            &_utCred));
        SSF_ASSERT(SSFAWSProvCredEncode(&_utCred, _utDev.blob, sizeof(_utDev.blob),
                                        &_utDev.blobLen));
        SSFAWSProvCredWipe(&_utCred);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs ssfsm, ssfmqttc and the simulator once around the loop.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTPump(void)
{
    uint32_t i;

    for (i = 0; i < 8u; i++)
    {
        (void)SSFSMTask(NULL);
        (void)SSFMQTTCTask(NULL);
        SSFAWSProvSimTask();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps until the provisioning run is over and ssfmqttc is STOPPED.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTPumpUntilStopped(void)
{
    SSFPortTick_t end = SSFPortGetTick64() + SSF_AWSPROV_SIM_UT_SETTLE;

    for (;;)
    {
        bool isLate = (SSFPortGetTick64() > end);

        _SSFAWSProvSimUTPump();
        if ((SSFAWSProvIsStarted() == false) &&
            (SSFMQTTCGetState() == SSF_MQTTC_STATE_STOPPED)) break;
        SSF_ASSERT(isLate == false);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Fresh simulator, ssfsm, ssfmqttc and ssfawsprov; the device's default options.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTBegin(void)
{
    size_t pubLen;

    SSFAWSProvSimInit(0x5EED1234ul);
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    memset(&_utDev, 0, sizeof(_utDev));
    _utExpectThing = "dev-SN-1";
    SSF_ASSERT(SSFECDSAKeyGen(SSF_EC_CURVE_P256, _utDev.priv, sizeof(_utDev.priv), _utDev.pub,
                              sizeof(_utDev.pub), &pubLen) && (pubLen == 65u));
    SSFMQTTCInit(SSFAWSProvSimTransport(), 4u, SSF_AWSPROV_SIM_UT_TX_BLOCK,
                 SSF_AWSPROV_SIM_UT_RX_BLOCK, SSFAWSProvRxPublish, NULL, SSFAWSProvEvent, NULL);
    SSFAWSProvInit();

    memset(&_utSimOpts, 0, sizeof(_utSimOpts));
    _utSimOpts.mqtt.host = "sim.iot.local";
    _utSimOpts.mqtt.port = 8883;
    _utSimOpts.mqtt.clientId = "claim-1";
    _utSimOpts.mqtt.keepAliveSec = 120;
    _utSimOpts.mqtt.connectTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
    _utSimOpts.mqtt.subscribeTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
    _utSimOpts.mqtt.txPublishTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
    _utSimOpts.mqtt.reconnectMinWait = 10;
    _utSimOpts.mqtt.reconnectMaxWait = 20;
    _utSimOpts.templateName = "sim-tmpl";
    _utSimOpts.curve = SSF_EC_CURVE_P256;
    _utSimOpts.privKey = _utDev.priv;
    _utSimOpts.privKeyLen = sizeof(_utDev.priv);
    _utSimOpts.subjectOpt = &_utSimSubject;
    _utSimOpts.paramsOpt = _utSimParams;
    _utSimOpts.paramCount = 1u;
    _utSimOpts.responseTimeout = SSF_AWSPROV_SIM_UT_RESPONSE_TO;
    _utSimOpts.retryMinWait = 10;
    _utSimOpts.retryMaxWait = 20;
    _utSimOpts.tokenLifetime = 100000ul;
    _utSimOpts.maxAttempts = 4u;
}

/* --------------------------------------------------------------------------------------------- */
/* Provisions with _utSimOpts and checks the reason.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTRun(SSFAWSProvReason_t reason)
{
    SSFAWSProvStart(&_utSimWork, &_utSimOpts, _SSFAWSProvSimUTDoneFn, &_utDev, NULL, NULL);
    _SSFAWSProvSimUTPumpUntilStopped();
    SSF_ASSERT(_utDev.doneCount == 1u);
    SSF_ASSERT(_utDev.reason == reason);
    SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == 0u);
    SSF_ASSERT(SSFAWSProvSimStats()->simLimitCount == 0u);
    /* Every answer the device took was acknowledged before it disconnected, with both     */
    /* thread settings (AWSPROV-G15: a Stop() from the rx callback waits for the PUBACK).   */
    /* With thread support 0 a duplicate that arrives behind the final answer is never     */
    /* offered (the client is STOPPING), so it is not taken and no PUBACK is owed for it.   */
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 0
    if (memchr(SSFAWSProvSimConfig()->regFaults, SSF_AWSPROV_SIM_F_DUPLICATE,
               sizeof(SSFAWSProvSimConfig()->regFaults)) != NULL)
    {
        SSF_ASSERT(SSFAWSProvSimStats()->unackedCount <= 1u);
    }
    else
#endif
    {
        SSF_ASSERT(SSFAWSProvSimStats()->unackedCount == 0u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Tears down what _SSFAWSProvSimUTBegin built.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTEnd(void)
{
    SSF_ASSERT(SSFAWSProvIsStarted() == false);
    SSF_ASSERT(SSFMQTTCGetState() == SSF_MQTTC_STATE_STOPPED);
    SSFAWSProvDeInit();
    SSFMQTTCDeInit();
    SSFSMDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks a successful run: the certificate and thing as the simulator registered them.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTExpectProvisioned(void)
{
    const SSFAWSProvSimStats_t *st = SSFAWSProvSimStats();
    const SSFAWSProvSimCert_t *c = NULL;
    SSFX509Cert_t leaf;
    SSFX509Cert_t ca;
    const uint8_t *caDer;
    size_t caDerLen;
    uint32_t i;

    SSF_ASSERT(_utDev.reason == SSF_AWSPROV_REASON_NONE);
    SSF_ASSERT(strcmp(_utDev.thingName, _utExpectThing) == 0);
    SSF_ASSERT(strcmp(_utDev.deviceConfig, "{\"region\":\"sim\",\"fleet\":\"a\"}") == 0);
    /* The certificate the device keeps is one the simulator issued and has made ACTIVE */
    for (i = 0; i < st->certCount; i++)
    {
        if (strcmp(st->certs[i].id, _utDev.certificateId) == 0) c = &st->certs[i];
    }
    SSF_ASSERT(c != NULL);
    SSF_ASSERT(c->status == SSF_AWSPROV_SIM_CERT_ACTIVE);
    SSF_ASSERT(strcmp(c->thingName, _utExpectThing) == 0);
    SSF_ASSERT(c->derLen == _utDev.certDerLen);
    SSF_ASSERT(memcmp(c->der, _utDev.certDer, c->derLen) == 0);
    /* It holds the device's own public key and chains to the simulator CA */
    SSF_ASSERT(memcmp(c->pub, _utDev.pub, sizeof(_utDev.pub)) == 0);
    caDer = SSFAWSProvSimCaDer(&caDerLen);
    SSF_ASSERT(SSFX509Parse(_utDev.certDer, (uint32_t)_utDev.certDerLen, &leaf));
    SSF_ASSERT(SSFX509Parse(caDer, (uint32_t)caDerLen, &ca));
    SSF_ASSERT(SSFX509VerifyCertSignature(&leaf, &ca));
}

/* --------------------------------------------------------------------------------------------- */
/* App callbacks for the provisioned thing's own connection.                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimUTThingRx(void *ctx, const SSFMQTTCRxPublish_t *rx)
{
    SSF_ASSERT(ctx == &_utThingRxCount);
    SSF_ASSERT(rx != NULL);

    _utThingRxCount++;
    SSF_ASSERT(rx->topicLen < sizeof(_utThingRxTopic));
    memcpy(_utThingRxTopic, rx->topic, rx->topicLen + 1u);
    SSF_ASSERT(rx->payloadLen <= sizeof(_utThingRxPayload));
    memcpy(_utThingRxPayload, rx->payload, rx->payloadLen);
    _utThingRxLen = rx->payloadLen;
    return true;
}

static void _SSFAWSProvSimUTThingEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    SSF_ASSERT(ctx == _utThingEvents);
    SSF_ASSERT((event > SSF_MQTTC_EVENT_MIN) && (event < SSF_MQTTC_EVENT_MAX));
    (void)reason;
    _utThingEvents[event]++;
}

/* --------------------------------------------------------------------------------------------- */
/* Connects with identity id as clientIdStr, subscribed to topicStr; publishes on pubTopicStr;   */
/* returns once that has had its effect. expectRx: the message comes back on the subscription.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTConnectAs(SSFAWSProvSimIdentity_t id, const char *certIdOpt,
                                      const char *clientIdStr, const char *topicStr,
                                      const char *pubTopicStr, bool expectRx)
{
    SSFMQTTCSub_t sub[1];
    SSFMQTTCOpts_t o;
    SSFAWSProvSimConfig_t *cfg = SSFAWSProvSimConfig();
    SSFPortTick_t end;

    SSFAWSProvDeInit();
    SSFMQTTCDeInit();
    cfg->identity = id;
    if (certIdOpt != NULL) strcpy(cfg->identityCertId, certIdOpt);
    _utThingRxCount = 0;
    memset(_utThingEvents, 0, sizeof(_utThingEvents));
    SSFMQTTCInit(SSFAWSProvSimTransport(), 4u, SSF_AWSPROV_SIM_UT_TX_BLOCK,
                 SSF_AWSPROV_SIM_UT_RX_BLOCK, _SSFAWSProvSimUTThingRx, &_utThingRxCount,
                 _SSFAWSProvSimUTThingEvent, _utThingEvents);

    sub[0].filter = topicStr;
    sub[0].qos = SSF_MQTTC_QOS_1;
    memset(&o, 0, sizeof(o));
    o.host = "sim.iot.local";
    o.port = 8883;
    o.clientId = clientIdStr;
    o.subsOpt = sub;
    o.subCount = 1u;
    o.keepAliveSec = 120;
    o.connectTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
    o.subscribeTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
    o.txPublishTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
    o.reconnectMinWait = 10;
    o.reconnectMaxWait = 20;
    SSFMQTTCStart(&o);
    end = SSFPortGetTick64() + SSF_AWSPROV_SIM_UT_SETTLE;
    while (SSFMQTTCIsReady() == false)
    {
        SSF_ASSERT(SSFPortGetTick64() < end);
        _SSFAWSProvSimUTPump();
    }
    SSF_ASSERT(SSFMQTTCTxPublish(pubTopicStr, (const uint8_t *)"hello", 5u, SSF_MQTTC_QOS_1, false,
                                 NULL, NULL));
    end = SSFPortGetTick64() + SSF_AWSPROV_SIM_UT_SETTLE;
    while ((expectRx && (_utThingRxCount == 0u)) ||
           ((expectRx == false) && (SSFAWSProvSimStats()->unauthorizedPublishCount == 0u)))
    {
        SSF_ASSERT(SSFPortGetTick64() < end);
        _SSFAWSProvSimUTPump();
    }
    SSFMQTTCStop();
    end = SSFPortGetTick64() + SSF_AWSPROV_SIM_UT_SETTLE;
    while (SSFMQTTCGetState() != SSF_MQTTC_STATE_STOPPED)
    {
        SSF_ASSERT(SSFPortGetTick64() < end);
        _SSFAWSProvSimUTPump();
    }
    /* Put the provisioning stack back for _SSFAWSProvSimUTEnd */
    SSFMQTTCDeInit();
    SSFMQTTCInit(SSFAWSProvSimTransport(), 4u, SSF_AWSPROV_SIM_UT_TX_BLOCK,
                 SSF_AWSPROV_SIM_UT_RX_BLOCK, SSFAWSProvRxPublish, NULL, SSFAWSProvEvent, NULL);
    SSFAWSProvInit();
}

/* --------------------------------------------------------------------------------------------- */
/* The whole flow: provision as the claim certificate, then work as the thing.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTWholeFlow(void)
{
    const SSFAWSProvSimStats_t *st;
    char topic[SSF_AWSPROV_SIM_UT_TOPIC_MAX];

    _SSFAWSProvSimUTBegin();
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    _SSFAWSProvSimUTExpectProvisioned();
    st = SSFAWSProvSimStats();
    SSF_ASSERT((st->csrCount == 1u) && (st->regCount == 1u) && (st->certCount == 1u));
    SSF_ASSERT(strcmp(st->clientId, "claim-1") == 0);
    SSF_ASSERT(st->subRefusedCount == 0u);

    /* The thing connects with the credential it stored: the blob decodes, its key is the */
    /* key of its certificate, and that certificate (by its id) is what TLS would present  */
    {
        static char id[SSF_AWSPROV_CERT_ID_SIZE];
        uint8_t hash[32];
        uint8_t pub[65];
        size_t pubLen;

        SSF_ASSERT(SSFAWSProvCredDecode(_utDev.blob, _utDev.blobLen, &_utCred));
        SSF_ASSERT(strcmp(_utCred.thingName, "dev-SN-1") == 0);
        SSF_ASSERT(SSFECDSAPubKeyFromPrivKey(SSF_EC_CURVE_P256, _utCred.key.priv,
                                             _utCred.key.privLen, pub, sizeof(pub), &pubLen));
        SSF_ASSERT(memcmp(pub, st->certs[0].pub, sizeof(pub)) == 0);
        SSFSHA256(_utCred.certDer, (uint32_t)_utCred.certDerLen, hash, sizeof(hash));
        SSF_ASSERT(SSFHexBinToBytes(hash, sizeof(hash), id, sizeof(id), NULL, false,
                                    SSF_HEX_CASE_LOWER));
        SSF_ASSERT(strcmp(id, _utCred.certificateId) == 0);
        strcpy(_utDev.certificateId, id);
        SSFAWSProvCredWipe(&_utCred);
    }
    strcpy(topic,
           SSF_AWSPROV_SIM_THING_TOPIC_PREFIX "dev-SN-1" SSF_AWSPROV_SIM_THING_TOPIC_SUFFIX);
    _SSFAWSProvSimUTConnectAs(SSF_AWSPROV_SIM_ID_ISSUED, _utDev.certificateId, "dev-SN-1", topic,
                              topic, true);
    SSF_ASSERT((_utThingRxCount == 1u) && (strcmp(_utThingRxTopic, topic) == 0));
    SSF_ASSERT((_utThingRxLen == 5u) && (memcmp(_utThingRxPayload, "hello", 5u) == 0));
    SSF_ASSERT(_utThingEvents[SSF_MQTTC_EVENT_READY] == 1u);
    SSF_ASSERT(st->subRefusedCount == 0u);
    SSF_ASSERT(st->unackedCount == 0u);                    /* The echo was acknowledged */

    /* The claim certificate may not use the thing's topic: subscribe refused, publish closes */
    _SSFAWSProvSimUTConnectAs(SSF_AWSPROV_SIM_ID_CLAIM, NULL, "claim-1", topic, topic, false);
    SSF_ASSERT(st->subRefusedCount == 1u);
    SSF_ASSERT(st->unauthorizedPublishCount == 1u);
    SSF_ASSERT(_utThingRxCount == 0u);

    /* The thing's certificate as another client id: the thing policy refuses the connection */
    {
        uint32_t refused = st->connAckRefusedCount;
        SSFAWSProvSimConfig_t *cfg = SSFAWSProvSimConfig();
        SSFMQTTCOpts_t o;

        SSFAWSProvDeInit();
        SSFMQTTCDeInit();
        cfg->identity = SSF_AWSPROV_SIM_ID_ISSUED;
        strcpy(cfg->identityCertId, _utDev.certificateId);
        SSFMQTTCInit(SSFAWSProvSimTransport(), 4u, SSF_AWSPROV_SIM_UT_TX_BLOCK,
                     SSF_AWSPROV_SIM_UT_RX_BLOCK, _SSFAWSProvSimUTThingRx, &_utThingRxCount,
                     _SSFAWSProvSimUTThingEvent, _utThingEvents);
        memset(&o, 0, sizeof(o));
        o.host = "sim.iot.local";
        o.port = 8883;
        o.clientId = "someone-else";
        o.keepAliveSec = 120;
        o.connectTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
        o.subscribeTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
        o.txPublishTimeout = SSF_AWSPROV_SIM_UT_LONG_TO;
        o.reconnectMinWait = 10;
        o.reconnectMaxWait = 20;
        SSFMQTTCStart(&o);
        SSFPortTick_t end = SSFPortGetTick64() + SSF_AWSPROV_SIM_UT_SETTLE;

        while (st->connAckRefusedCount == refused)
        {
            SSF_ASSERT(SSFPortGetTick64() < end);
            _SSFAWSProvSimUTPump();
        }
        SSF_ASSERT(SSFMQTTCIsConnected() == false);
        SSFMQTTCStop();
        while (SSFMQTTCGetState() != SSF_MQTTC_STATE_STOPPED)
        {
            SSF_ASSERT(SSFPortGetTick64() < end);
            _SSFAWSProvSimUTPump();
        }
        SSFMQTTCDeInit();
        SSFMQTTCInit(SSFAWSProvSimTransport(), 4u, SSF_AWSPROV_SIM_UT_TX_BLOCK,
                     SSF_AWSPROV_SIM_UT_RX_BLOCK, SSFAWSProvRxPublish, NULL, SSFAWSProvEvent,
                     NULL);
        SSFAWSProvInit();
    }

    /* A second device provisions on the same account: a second certificate and thing */
    SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_CLAIM;
    {
        size_t pubLen;

        _utDev.doneCount = 0;
        SSF_ASSERT(SSFECDSAKeyGen(SSF_EC_CURVE_P256, _utDev.priv, sizeof(_utDev.priv),
                                  _utDev.pub, sizeof(_utDev.pub), &pubLen));
        _utSimOpts.paramsOpt = _utSimParams2;
        _utExpectThing = "dev-SN-2";
    }
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    SSF_ASSERT((st->csrCount == 2u) && (st->certCount == 2u));
    _SSFAWSProvSimUTExpectProvisioned();
    SSF_ASSERT(memcmp(st->certs[0].pub, st->certs[1].pub, 65u) != 0);
    _SSFAWSProvSimUTEnd();
}

/* --------------------------------------------------------------------------------------------- */
/* Answers as some JSON writers make them (\u003d, \/) parse and the token goes back intact. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTEscapes(void)
{
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->isEscapeAnswers = true;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    _SSFAWSProvSimUTExpectProvisioned();
    /* Both escapes were used (fixed seed: the token holds '='; the PEM holds '/') */
    SSF_ASSERT(SSFAWSProvSimStats()->escapeEqCount > 0u);
    SSF_ASSERT(SSFAWSProvSimStats()->escapeSlashCount > 0u);
    _SSFAWSProvSimUTEnd();
}

/* --------------------------------------------------------------------------------------------- */
/* AWS's rejections, and how the device ends.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTRejections(void)
{
    const SSFAWSProvSimStats_t *st;

    /* Throttled, then an internal failure, then served */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->csrFaults[0] = SSF_AWSPROV_SIM_F_THROTTLE;
    SSFAWSProvSimConfig()->csrFaults[1] = SSF_AWSPROV_SIM_F_INTERNAL;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    st = SSFAWSProvSimStats();
    SSF_ASSERT((st->csrCount == 3u) && (st->regCount == 1u));
    _SSFAWSProvSimUTExpectProvisioned();
    _SSFAWSProvSimUTEnd();

    /* Throttled on every try: maxAttempts */
    _SSFAWSProvSimUTBegin();
    memset(SSFAWSProvSimConfig()->csrFaults, SSF_AWSPROV_SIM_F_THROTTLE,
           sizeof(SSFAWSProvSimConfig()->csrFaults));
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_ATTEMPTS);
    SSF_ASSERT((SSFAWSProvSimStats()->csrCount == 4u) && (_utDev.statusCode == 429u));
    SSF_ASSERT(strcmp(_utDev.errorCode, SSF_AWSPROV_SIM_ERR_THROTTLE) == 0);
    _SSFAWSProvSimUTEnd();

    /* An internal failure, then throttling, on RegisterThing: both retried */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->regFaults[0] = SSF_AWSPROV_SIM_F_INTERNAL;
    SSFAWSProvSimConfig()->regFaults[1] = SSF_AWSPROV_SIM_F_THROTTLE;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    SSF_ASSERT(SSFAWSProvSimStats()->regCount == 3u);
    _SSFAWSProvSimUTExpectProvisioned();
    _SSFAWSProvSimUTEnd();

    /* The CSR refused: fatal */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->csrFaults[0] = SSF_AWSPROV_SIM_F_REJECT;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_REJECTED);
    SSF_ASSERT((_utDev.statusCode == 400u) &&
               (strcmp(_utDev.errorCode, SSF_AWSPROV_SIM_ERR_CSR) == 0));
    SSF_ASSERT(SSFAWSProvSimStats()->regCount == 0u);
    _SSFAWSProvSimUTEnd();

    /* The token too old by the time RegisterThing arrives: fatal */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->tokenLifetime = 0;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_REJECTED);
    SSF_ASSERT((_utDev.statusCode == 400u) &&
               (strcmp(_utDev.errorCode, SSF_AWSPROV_SIM_ERR_TOKEN) == 0));
    SSF_ASSERT(SSFAWSProvSimStats()->certs[0].status == SSF_AWSPROV_SIM_CERT_PENDING);
    _SSFAWSProvSimUTEnd();

    /* A required template parameter missing: fatal */
    _SSFAWSProvSimUTBegin();
    _utSimOpts.paramsOpt = NULL;
    _utSimOpts.paramCount = 0;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_REJECTED);
    SSF_ASSERT((_utDev.statusCode == 400u) &&
               (strcmp(_utDev.errorCode, SSF_AWSPROV_SIM_ERR_PARAMS) == 0));
    _SSFAWSProvSimUTEnd();

    /* A second required parameter the device does not send: fatal */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->tmpl.requiredParams[1] = "Model";
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_REJECTED);
    SSF_ASSERT(strcmp(_utDev.errorCode, SSF_AWSPROV_SIM_ERR_PARAMS) == 0);
    _SSFAWSProvSimUTEnd();

    /* The template the claim policy names does not exist: fatal 404 */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->tmpl.name = "other-tmpl";
    SSFAWSProvSimConfig()->tmpl.policyTemplateName = "sim-tmpl";
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_REJECTED);
    SSF_ASSERT((_utDev.statusCode == 404u) &&
               (strcmp(_utDev.errorCode, SSF_AWSPROV_SIM_ERR_TEMPLATE) == 0));
    _SSFAWSProvSimUTEnd();

    /* A template name the claim policy does not allow: the subscribe is refused */
    _SSFAWSProvSimUTBegin();
    _utSimOpts.templateName = "not-allowed";
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_SUBSCRIBE_REFUSED);
    SSF_ASSERT(SSFAWSProvSimStats()->subRefusedCount > 0u);
    SSF_ASSERT(SSFAWSProvSimStats()->csrCount == 0u);
    _SSFAWSProvSimUTEnd();

    /* A thing name AWS would not take (a '"' from the serial): refused, not passed on */
    {
        static const SSFAWSProvParam_t quote[] = { { "SerialNumber", "SN\"1" } };

        _SSFAWSProvSimUTBegin();
        _utSimOpts.paramsOpt = quote;
        _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_REJECTED);
        SSF_ASSERT(strcmp(_utDev.errorCode, SSF_AWSPROV_SIM_ERR_PARAMS) == 0);
        _SSFAWSProvSimUTEnd();
    }

    /* If AWS closes the link on a refused SUBSCRIBE instead (ASSUMED V03): the device gives */
    /* up after maxAttempts connections                                                       */
    _SSFAWSProvSimUTBegin();
    _utSimOpts.templateName = "not-allowed";
    SSFAWSProvSimConfig()->isSubscribeRefuseByClose = true;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_ATTEMPTS);
    SSF_ASSERT(SSFAWSProvSimStats()->connectCount == _utSimOpts.maxAttempts);
    SSF_ASSERT(SSFAWSProvSimStats()->csrCount == 0u);
    _SSFAWSProvSimUTEnd();

    /* No client certificate: CONNACK 5, which the device does not retry */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_NONE;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_CONNECT_REFUSED);
    SSF_ASSERT(SSFAWSProvSimStats()->connAckRefusedCount == 1u);
    _SSFAWSProvSimUTEnd();
}

/* --------------------------------------------------------------------------------------------- */
/* Faults at every step: lost requests and answers, duplicates, slow and blocked links.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTFaults(void)
{
    static const uint8_t faults[] =
    {
        SSF_AWSPROV_SIM_F_NO_ANSWER, SSF_AWSPROV_SIM_F_DUPLICATE, SSF_AWSPROV_SIM_F_DROP_BEFORE,
        SSF_AWSPROV_SIM_F_DROP_AFTER
    };
    size_t fi;
    int step;

    for (step = 0; step < 2; step++)
    {
        for (fi = 0; fi < sizeof(faults); fi++)
        {
            _SSFAWSProvSimUTBegin();
            if (step == 0) SSFAWSProvSimConfig()->csrFaults[0] = faults[fi];
            else SSFAWSProvSimConfig()->regFaults[0] = faults[fi];
            _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
            _SSFAWSProvSimUTExpectProvisioned();
            /* The fault happened: a duplicate is one answer more than the two needed */
            if (faults[fi] == SSF_AWSPROV_SIM_F_DUPLICATE)
            {
                SSF_ASSERT(SSFAWSProvSimStats()->answerCount == 3u);
            }
            /* A lost CreateCertificateFromCsr answer leaves an orphaned certificate behind */
            if ((step == 0) && (faults[fi] == SSF_AWSPROV_SIM_F_DROP_AFTER))
            {
                SSF_ASSERT(SSFAWSProvSimStats()->certCount == 2u);
                SSF_ASSERT(SSFAWSProvSimStats()->certs[0].status == SSF_AWSPROV_SIM_CERT_PENDING);
            }
            _SSFAWSProvSimUTEnd();
        }
    }

    /* The answer before the PUBACK of the request (MQTT allows either order) */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->isAnswerBeforeAck = true;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    _SSFAWSProvSimUTExpectProvisioned();
    _SSFAWSProvSimUTEnd();

    /* A byte per read, and writes that stall before they go */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->readChunk = 1u;
    SSFAWSProvSimConfig()->writeBlockCount = 7u;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    _SSFAWSProvSimUTExpectProvisioned();
    SSF_ASSERT(SSFAWSProvSimStats()->maxReadReturned == 1u);
    SSF_ASSERT(SSFAWSProvSimStats()->writeBlockedCount == 7u);
    _SSFAWSProvSimUTEnd();

    /* The longest token the device keeps, and one byte longer */
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->tokenLen = SSF_AWSPROV_CONFIG_TOKEN_SIZE - 1u;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_NONE);
    _SSFAWSProvSimUTExpectProvisioned();
    _SSFAWSProvSimUTEnd();
    _SSFAWSProvSimUTBegin();
    SSFAWSProvSimConfig()->tokenLen = SSF_AWSPROV_CONFIG_TOKEN_SIZE;
    _SSFAWSProvSimUTRun(SSF_AWSPROV_REASON_BAD_RESPONSE);
    SSF_ASSERT(SSFAWSProvSimStats()->regCount == 0u);
    _SSFAWSProvSimUTEnd();
}

/* --------------------------------------------------------------------------------------------- */
/* Limits ssfmqttc cannot exceed, fed as raw packets: client id and keepAlive.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTLimits(void)
{
    static uint8_t pkt[256];
    uint8_t ack[8];
    SSFNetTransport_t *t;
    size_t idLen;
    size_t n;

    for (idLen = 127u; idLen <= 130u; idLen++)
    {
        uint16_t ka;

        for (ka = 0; ka < 3u; ka++)
        {
            static const uint16_t kas[3] = { 10u, 120u, 5000u };

            size_t idLenSent = (idLen == 130u) ? 200u : idLen;     /* Far past the limit too */

            SSFAWSProvSimInit(1u);
            SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_CLAIM;
            t = SSFAWSProvSimTransport();
            SSF_ASSERT(t->open(t, "sim.iot.local", 14u, 8883));
            n = 0;
            pkt[n++] = 0x10;
            /* Remaining length, over 127 here: two bytes (2.2.3) */
            pkt[n++] = (uint8_t)(((10u + 2u + idLenSent) & 0x7Fu) | 0x80u);
            pkt[n++] = (uint8_t)((10u + 2u + idLenSent) >> 7);
            memcpy(&pkt[n], "\x00\x04MQTT\x04\x02", 8u);
            n += 8u;
            pkt[n++] = (uint8_t)(kas[ka] >> 8);
            pkt[n++] = (uint8_t)kas[ka];
            pkt[n++] = 0;
            pkt[n++] = (uint8_t)idLenSent;
            memset(&pkt[n], 'c', idLenSent);
            n += idLenSent;
            SSFAWSProvSimClientBytes(pkt, n);
            SSFAWSProvSimTask();
            SSF_ASSERT(SSFAWSProvSimServerBytes(ack, sizeof(ack)) == 4u);
            SSF_ASSERT((ack[0] == 0x20) && (ack[1] == 0x02) && (ack[2] == 0x00));
            /* A client id over 128 bytes: CONNACK 2 (identifier rejected) */
            SSF_ASSERT(ack[3] == ((idLen <= SSF_AWSPROV_SIM_MAX_CLIENT_ID) ? 0x00u : 0x02u));
            if (idLen <= SSF_AWSPROV_SIM_MAX_CLIENT_ID)
            {
                uint16_t want = kas[ka];
                if (want < SSF_AWSPROV_SIM_MIN_KEEPALIVE) want = SSF_AWSPROV_SIM_MIN_KEEPALIVE;
                if (want > SSF_AWSPROV_SIM_MAX_KEEPALIVE) want = SSF_AWSPROV_SIM_MAX_KEEPALIVE;
                SSF_ASSERT(SSFAWSProvSimStats()->keepAliveUsed == want);
            }
            SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == 0u);
            t->close(t);
        }
    }

    /* A malformed packet is a protocol error and closes the link */
    SSFAWSProvSimInit(1u);
    t = SSFAWSProvSimTransport();
    SSF_ASSERT(t->open(t, "sim.iot.local", 14u, 8883));
    SSFAWSProvSimClientBytes((const uint8_t *)"\x10\x02\x00\x09", 4u);
    SSFAWSProvSimTask();
    SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == 1u);
    SSF_ASSERT(SSFAWSProvSimServerBytes(ack, sizeof(ack)) == 0u);
    t->close(t);
}

/* --------------------------------------------------------------------------------------------- */
/* Raw client for the simulator's own checks: packets ssfmqttc never sends.                      */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _utRaw[SSF_AWSPROV_SIM_IO_SIZE];
static size_t _utRawLen;

/* Sends pkt[0..len) and lets the simulator handle it; returns what it sent back in _utRaw. */
static size_t _SSFAWSProvSimUTRawSend(const uint8_t *pkt, size_t len)
{
    size_t n;

    SSF_REQUIRE(pkt != NULL);

    SSFAWSProvSimClientBytes(pkt, len);
    SSFAWSProvSimTask();
    _utRawLen = 0;
    while ((n = SSFAWSProvSimServerBytes(&_utRaw[_utRawLen], sizeof(_utRaw) - _utRawLen)) > 0)
    {
        _utRawLen += n;
    }
    return _utRawLen;
}

/* Opens the transport and connects as clientIdStr; returns the CONNACK return code. */
static uint8_t _SSFAWSProvSimUTRawConnect(const char *clientIdStr)
{
    static uint8_t pkt[200];
    SSFNetTransport_t *t = SSFAWSProvSimTransport();
    size_t idLen = strlen(clientIdStr);
    size_t n = 0;

    SSF_ASSERT(idLen < 100u);
    SSF_ASSERT(t->open(t, "sim.iot.local", 14u, 8883));
    pkt[n++] = 0x10;
    pkt[n++] = (uint8_t)(12u + idLen);
    memcpy(&pkt[n], "\x00\x04MQTT\x04\x02\x00\x78", 10u);
    n += 10u;
    pkt[n++] = 0;
    pkt[n++] = (uint8_t)idLen;
    memcpy(&pkt[n], clientIdStr, idLen);
    n += idLen;
    SSF_ASSERT(_SSFAWSProvSimUTRawSend(pkt, n) == 4u);
    SSF_ASSERT((_utRaw[0] == 0x20u) && (_utRaw[1] == 0x02u));
    return _utRaw[3];
}

/* Subscribes to filterStr at qos; returns the SUBACK code. */
static uint8_t _SSFAWSProvSimUTRawSubQos(const char *filterStr, uint8_t qos)
{
    static uint8_t pkt[200];
    size_t fLen = strlen(filterStr);
    size_t n = 0;

    SSF_ASSERT(fLen < 120u);
    pkt[n++] = 0x82;
    pkt[n++] = (uint8_t)(2u + 2u + fLen + 1u);
    pkt[n++] = 0x00;
    pkt[n++] = 0x01;
    pkt[n++] = 0;
    pkt[n++] = (uint8_t)fLen;
    memcpy(&pkt[n], filterStr, fLen);
    n += fLen;
    pkt[n++] = qos;
    SSF_ASSERT(_SSFAWSProvSimUTRawSend(pkt, n) == 5u);
    SSF_ASSERT((_utRaw[0] == 0x90u) && (_utRaw[1] == 0x03u));
    return _utRaw[4];
}

/* Subscribes to filterStr at QoS 1; returns the SUBACK code. */
static uint8_t _SSFAWSProvSimUTRawSub(const char *filterStr)
{
    return _SSFAWSProvSimUTRawSubQos(filterStr, 1u);
}

/* Publishes payload on topicStr at QoS 1; returns the payload of the first PUBLISH back (NUL */
/* terminated in a static buffer), or NULL if none came; *isAckedOut: a PUBACK came first.     */
static const char *_SSFAWSProvSimUTRawPub(const char *topicStr, const char *payload,
                                          bool *isAckedOut)
{
    static uint8_t pkt[SSF_AWSPROV_SIM_IO_SIZE];
    static char back[SSF_AWSPROV_SIM_IO_SIZE];
    size_t pktLen;
    size_t pos = 0;
    SSFMQTTPktPublish_t pub;

    SSFMQTTPktEncodePublish(pkt, sizeof(pkt), &pktLen, topicStr, strlen(topicStr) + 1u,
                            (const uint8_t *)payload, strlen(payload), SSF_MQTTC_QOS_1, false,
                            0x0102u);
    SSF_ASSERT(pktLen > 0);
    (void)_SSFAWSProvSimUTRawSend(pkt, pktLen);
    *isAckedOut = ((_utRawLen >= 4u) && (_utRaw[0] == 0x40u) && (_utRaw[2] == 0x01u) &&
                   (_utRaw[3] == 0x02u));
    if (*isAckedOut) pos = 4u;
    if ((_utRawLen - pos) < 2u) return NULL;
    SSF_ASSERT(SSFMQTTPktFrame(&_utRaw[pos], _utRawLen - pos, &pktLen) ==
               SSF_MQTT_PKT_FRAME_COMPLETE);
    SSF_ASSERT(SSFMQTTPktDecodePublish(&_utRaw[pos], pktLen, &pub));
    SSF_ASSERT(pub.payloadLen < sizeof(back));
    memcpy(back, pub.payload, pub.payloadLen);
    back[pub.payloadLen] = 0;
    /* Acknowledge it, as a client must (the simulator holds few unacknowledged deliveries) */
    if (pub.qos == SSF_MQTTC_QOS_1)
    {
        uint8_t ack[4] = { 0x40, 0x02, 0x00, 0x00 };

        ack[2] = (uint8_t)(pub.packetId >> 8);
        ack[3] = (uint8_t)pub.packetId;
        SSFAWSProvSimClientBytes(ack, sizeof(ack));
        SSFAWSProvSimTask();
    }
    return back;
}

/* Returns the string member keyStr of the JSON object jsStr (static buffer), or NULL. */
static const char *_SSFAWSProvSimUTMember(const char *jsStr, const char *keyStr)
{
    static char out[SSF_AWSPROV_SIM_TOKEN_MAX];
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    size_t len;

    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], keyStr);
    if (!SSFJsonGetString(jsStr, path, out, sizeof(out), &len)) return NULL;
    return out;
}

/* --------------------------------------------------------------------------------------------- */
/* The simulator's own refusals, on raw packets and requests.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimUTServer(void)
{
    static char csrJson[1024];
    static char reg[SSF_AWSPROV_SIM_TOKEN_MAX + 256u];
    static char token[SSF_AWSPROV_SIM_TOKEN_MAX];
    static uint8_t scratch[1024];
    static uint8_t der[1024];
    static char pem[1024];
    static char certId[SSF_AWSPROV_CERT_ID_SIZE];
    char topic[96];
    const char *back;
    SSFNetTransport_t *t = SSFAWSProvSimTransport();
    uint8_t priv[32];
    uint8_t pubKey[65];
    size_t len;
    size_t pubLen;
    size_t pos;
    size_t derLen;
    size_t pemLen;
    const char *label;
    size_t labelLen;
    bool isAcked;
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];

    SSF_ASSERT(SSFECDSAKeyGen(SSF_EC_CURVE_P256, priv, sizeof(priv), pubKey, sizeof(pubKey),
                              &pubLen));
    SSF_ASSERT(SSFAWSProvBuildCsrRequest(SSF_EC_CURVE_P256, priv, sizeof(priv), &_utSimSubject,
                                         scratch, sizeof(scratch), csrJson, sizeof(csrJson),
                                         &len));

    /* ---- Claim connection: the provisioning topics ---- */
    SSFAWSProvSimInit(7u);
    SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-1") == 0u);
    SSF_ASSERT(_SSFAWSProvSimUTRawSub(SSF_AWSPROV_TOPIC_CSR_ACCEPTED) == 1u);
    SSF_ASSERT(_SSFAWSProvSimUTRawSub(SSF_AWSPROV_TOPIC_CSR_REJECTED) == 1u);
    SSF_ASSERT(_SSFAWSProvSimUTRawSub("$aws/provisioning-templates/sim-tmpl/provision/json/"
                                      "accepted") == 1u);
    SSF_ASSERT(_SSFAWSProvSimUTRawSub("$aws/provisioning-templates/sim-tmpl/provision/json/"
                                      "rejected") == 1u);
    SSF_ASSERT(_SSFAWSProvSimUTRawSub("things/dev-SN-1/sim") == 0x80u);

    /* A CSR whose signature does not verify, and a CSR under the wrong PEM label */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "certificateSigningRequest");
    SSF_ASSERT(SSFJsonGetString(csrJson, path, pem, sizeof(pem), &pemLen));
    pos = 0;
    SSF_ASSERT(SSFPEMDecodeNext(pem, pemLen, &pos, &label, &labelLen, der, sizeof(der), &derLen) ==
               SSF_PEM_BLOCK);
    der[derLen - 1u] ^= 0x01u;                               /* Last byte of the signature's s */
    SSF_ASSERT(SSFPEMEncode("CERTIFICATE REQUEST", der, derLen, pem, sizeof(pem), &pemLen));
    {
        static char bad[1200];
        size_t end;
        bool comma = false;

        bad[0] = '{';
        end = 1;
        SSF_ASSERT(SSFJsonPrintLabel(bad, sizeof(bad), end, &end, "certificateSigningRequest",
                                     &comma));
        SSF_ASSERT(SSFJsonPrintString(bad, sizeof(bad), end, &end, pem, NULL));
        bad[end++] = '}';
        bad[end] = 0;
        back = _SSFAWSProvSimUTRawPub(SSF_AWSPROV_TOPIC_CSR, bad, &isAcked);
        SSF_ASSERT(isAcked && (back != NULL));
        SSF_ASSERT(strcmp(_SSFAWSProvSimUTMember(back, "errorCode"),
                          SSF_AWSPROV_SIM_ERR_CSR) == 0);

        der[derLen - 1u] ^= 0x01u;                           /* Good again, wrong label */
        SSF_ASSERT(SSFPEMEncode("CERTIFICATE", der, derLen, pem, sizeof(pem), &pemLen));
        comma = false;
        end = 1;
        SSF_ASSERT(SSFJsonPrintLabel(bad, sizeof(bad), end, &end, "certificateSigningRequest",
                                     &comma));
        SSF_ASSERT(SSFJsonPrintString(bad, sizeof(bad), end, &end, pem, NULL));
        bad[end++] = '}';
        bad[end] = 0;
        back = _SSFAWSProvSimUTRawPub(SSF_AWSPROV_TOPIC_CSR, bad, &isAcked);
        SSF_ASSERT(strcmp(_SSFAWSProvSimUTMember(back, "errorCode"),
                          SSF_AWSPROV_SIM_ERR_CSR) == 0);
    }
    SSF_ASSERT(SSFAWSProvSimStats()->certCount == 0u);

    /* The good CSR: a certificate, its id and a token */
    back = _SSFAWSProvSimUTRawPub(SSF_AWSPROV_TOPIC_CSR, csrJson, &isAcked);
    SSF_ASSERT(isAcked && (back != NULL));
    strcpy(certId, _SSFAWSProvSimUTMember(back, "certificateId"));
    strcpy(token, _SSFAWSProvSimUTMember(back, "certificateOwnershipToken"));
    SSF_ASSERT((strlen(certId) == 64u) && (strlen(token) == 256u));
    SSF_ASSERT(SSFAWSProvSimStats()->certCount == 1u);

    /* RegisterThing with a token it did not issue, then without the parameter */
    strcpy(topic, "$aws/provisioning-templates/sim-tmpl/provision/json");
    SSF_ASSERT(SSFAWSProvBuildRegisterRequest("nope", 4u, _utSimParams, 1u, reg, sizeof(reg),
                                              &len));
    back = _SSFAWSProvSimUTRawPub(topic, reg, &isAcked);
    SSF_ASSERT(strcmp(_SSFAWSProvSimUTMember(back, "errorCode"), SSF_AWSPROV_SIM_ERR_TOKEN) == 0);
    SSF_ASSERT(SSFAWSProvBuildRegisterRequest(token, strlen(token), NULL, 0, reg, sizeof(reg),
                                              &len));
    back = _SSFAWSProvSimUTRawPub(topic, reg, &isAcked);
    SSF_ASSERT(strcmp(_SSFAWSProvSimUTMember(back, "errorCode"), SSF_AWSPROV_SIM_ERR_PARAMS) == 0);
    SSF_ASSERT(SSFAWSProvSimStats()->certs[0].status == SSF_AWSPROV_SIM_CERT_PENDING);
    /* And correctly: the thing */
    SSF_ASSERT(SSFAWSProvBuildRegisterRequest(token, strlen(token), _utSimParams, 1u, reg,
                                              sizeof(reg), &len));
    back = _SSFAWSProvSimUTRawPub(topic, reg, &isAcked);
    SSF_ASSERT(strcmp(_SSFAWSProvSimUTMember(back, "thingName"), "dev-SN-1") == 0);
    SSF_ASSERT(SSFAWSProvSimStats()->certs[0].status == SSF_AWSPROV_SIM_CERT_ACTIVE);

    /* The registry holds SSF_AWSPROV_SIM_MAX_CERTS certificates; one more is an internal error */
    while (SSFAWSProvSimStats()->certCount < SSF_AWSPROV_SIM_MAX_CERTS)
    {
        back = _SSFAWSProvSimUTRawPub(SSF_AWSPROV_TOPIC_CSR, csrJson, &isAcked);
        SSF_ASSERT(_SSFAWSProvSimUTMember(back, "certificateId") != NULL);
    }
    back = _SSFAWSProvSimUTRawPub(SSF_AWSPROV_TOPIC_CSR, csrJson, &isAcked);
    SSF_ASSERT(strcmp(_SSFAWSProvSimUTMember(back, "errorCode"),
                      SSF_AWSPROV_SIM_ERR_INTERNAL) == 0);

    /* An unauthorized publish closes the link: no PUBACK, recv() CLOSED */
    back = _SSFAWSProvSimUTRawPub("things/dev-SN-1/sim", "x", &isAcked);
    SSF_ASSERT((isAcked == false) && (back == NULL));
    SSF_ASSERT(SSFAWSProvSimStats()->unauthorizedPublishCount == 1u);
    SSF_ASSERT(t->recv(t, (uint8_t *)pem, 8u, &len) == SSF_NET_IO_CLOSED);
    t->close(t);

    /* ---- As the thing: its topic only; nothing delivered without a subscription ---- */
    SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_ISSUED;
    strcpy(SSFAWSProvSimConfig()->identityCertId, certId);
    SSF_ASSERT(_SSFAWSProvSimUTRawConnect("dev-SN-1") == 0u);
    back = _SSFAWSProvSimUTRawPub("things/dev-SN-1/sim", "x", &isAcked);
    SSF_ASSERT(isAcked && (back == NULL));
    SSF_ASSERT(SSFAWSProvSimStats()->thingPublishCount == 1u);
    SSF_ASSERT(_SSFAWSProvSimUTRawSub("things/dev-SN-2/sim") == 0x80u);
    back = _SSFAWSProvSimUTRawPub("things/dev-SN-2/sim", "x", &isAcked);
    SSF_ASSERT((isAcked == false) && (SSFAWSProvSimStats()->unauthorizedPublishCount == 2u));
    t->close(t);

    /* ---- A blocked write takes nothing; the next one goes through ---- */
    SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_CLAIM;
    SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-9") == 0u);
    SSFAWSProvSimConfig()->writeBlockCount = 2u;
    len = 99;
    SSF_ASSERT((t->send(t, (const uint8_t *)"\xC0\x00", 2u, &len) == SSF_NET_IO_WANT_WRITE) &&
               (len == 0u));
    SSF_ASSERT((t->send(t, (const uint8_t *)"\xC0\x00", 2u, &len) == SSF_NET_IO_WANT_WRITE) &&
               (len == 0u));
    SSF_ASSERT((t->send(t, (const uint8_t *)"\xC0\x00", 2u, &len) == SSF_NET_IO_SUCCESS) &&
               (len == 2u));
    t->close(t);

    /* ---- A CONNECT with a will, a user name and a password is read whole ---- */
    {
        static const uint8_t full[] = {
            0x10, 0x1D, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0xC6, 0x00, 0x78,
            0x00, 0x02, 'w', '1',                                    /* client id */
            0x00, 0x03, 'w', '/', 't',                               /* will topic */
            0x00, 0x01, 'm',                                         /* will message */
            0x00, 0x01, 'u',                                         /* user name */
            0x00, 0x02, 0x00, 0xFF };                                /* password */

        SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_CLAIM;
        SSF_ASSERT(t->open(t, "sim.iot.local", 14u, 8883));
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(full, sizeof(full)) == 4u);
        SSF_ASSERT(_utRaw[3] == 0u);
        SSF_ASSERT(strcmp(SSFAWSProvSimStats()->clientId, "w1") == 0);
        t->close(t);
    }

    /* ---- UNSUBSCRIBE: no more deliveries; a full subscription table refuses ---- */
    {
        static const uint8_t unsub[] = { 0xA2, 0x17, 0x00, 0x09, 0x00, 0x13, 't', 'h', 'i', 'n',
                                         'g', 's', '/', 'd', 'e', 'v', '-', 'S', 'N', '-', '1',
                                         '/', 's', 'i', 'm' };
        uint32_t k;

        SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_ISSUED;
        SSF_ASSERT(_SSFAWSProvSimUTRawConnect("dev-SN-1") == 0u);
        SSF_ASSERT(_SSFAWSProvSimUTRawSub("things/dev-SN-1/sim") == 1u);
        back = _SSFAWSProvSimUTRawPub("things/dev-SN-1/sim", "x", &isAcked);
        SSF_ASSERT(isAcked && (back != NULL) && (strcmp(back, "x") == 0));
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(unsub, sizeof(unsub)) == 4u);
        SSF_ASSERT((_utRaw[0] == 0xB0u) && (_utRaw[2] == 0x00u) && (_utRaw[3] == 0x09u));
        back = _SSFAWSProvSimUTRawPub("things/dev-SN-1/sim", "y", &isAcked);
        SSF_ASSERT(isAcked && (back == NULL));
        /* Subscribed at QoS 0: delivered at QoS 0 (the lower of the two, 3.8.4), no PUBACK owed */
        SSF_ASSERT(_SSFAWSProvSimUTRawSubQos("things/dev-SN-1/sim", 0u) == 0u);
        back = _SSFAWSProvSimUTRawPub("things/dev-SN-1/sim", "z", &isAcked);
        SSF_ASSERT(isAcked && (back != NULL) && (_utRaw[4] == 0x30u));
        SSF_ASSERT(SSFAWSProvSimStats()->unackedCount == 0u);
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(unsub, sizeof(unsub)) == 4u);
        /* With isAnswerBeforeAck the delivery comes first, then the PUBACK */
        SSF_ASSERT(_SSFAWSProvSimUTRawSub("things/dev-SN-1/sim") == 1u);
        SSFAWSProvSimConfig()->isAnswerBeforeAck = true;
        back = _SSFAWSProvSimUTRawPub("things/dev-SN-1/sim", "w", &isAcked);
        SSF_ASSERT((isAcked == false) && (back != NULL) && (strcmp(back, "w") == 0));
        SSF_ASSERT((_utRawLen >= 4u) && (_utRaw[_utRawLen - 4u] == 0x40u) &&
                   (_utRaw[_utRawLen - 2u] == 0x01u) && (_utRaw[_utRawLen - 1u] == 0x02u));
        SSFAWSProvSimConfig()->isAnswerBeforeAck = false;
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(unsub, sizeof(unsub)) == 4u);
        for (k = 0; k < SSF_AWSPROV_SIM_MAX_SUBS; k++)
        {
            SSF_ASSERT(_SSFAWSProvSimUTRawSub("things/dev-SN-1/sim") == 1u);
        }
        SSF_ASSERT(_SSFAWSProvSimUTRawSub("things/dev-SN-1/sim") == 0x80u);  /* Table full */
        /* A PUBACK for nothing outstanding is a protocol error */
        SSF_ASSERT(_SSFAWSProvSimUTRawSend((const uint8_t *)"\x40\x02\x77\x77", 4u) == 0u);
        SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == 1u);
        t->close(t);
    }

    /* ---- Refused connections end once the CONNACK is read ---- */
    SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_NONE;
    SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-2") == 5u);
    SSF_ASSERT(t->recv(t, (uint8_t *)pem, 8u, &len) == SSF_NET_IO_CLOSED);
    t->close(t);

    /* ---- Protocol errors close the link: a reserved flag, a packet before CONNECT, a ---- */
    /* ---- second CONNECT                                                              ---- */
    {
        static const uint8_t reserved[] = { 0x10, 0x0E, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x03,
                                            0x00, 0x78, 0x00, 0x02, 'r', '3' };
        static const uint8_t ping[] = { 0xC0, 0x00 };
        static const uint8_t second[] = { 0x10, 0x0E, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02,
                                          0x00, 0x78, 0x00, 0x02, 'r', '5' };
        uint32_t errs = SSFAWSProvSimStats()->protocolErrorCount;

        SSFAWSProvSimConfig()->identity = SSF_AWSPROV_SIM_ID_CLAIM;
        SSF_ASSERT(t->open(t, "sim.iot.local", 14u, 8883));
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(reserved, sizeof(reserved)) == 0u);
        SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == (errs + 1u));
        t->close(t);
        SSF_ASSERT(t->open(t, "sim.iot.local", 14u, 8883));
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(ping, sizeof(ping)) == 0u);
        SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == (errs + 2u));
        t->close(t);
        SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-4") == 0u);
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(ping, sizeof(ping)) == 2u);       /* PINGRESP */
        SSF_ASSERT((_utRaw[0] == 0xD0u) && (_utRaw[1] == 0x00u));
        /* A remaining length of more than 4 bytes, and an unknown packet type */
        SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-6") == 0u);
        SSF_ASSERT(_SSFAWSProvSimUTRawSend((const uint8_t *)"\x30\xFF\xFF\xFF\xFF\x01", 6u) == 0u);
        SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == (errs + 3u));
        t->close(t);
        SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-7") == 0u);
        SSF_ASSERT(_SSFAWSProvSimUTRawSend((const uint8_t *)"\xF0\x00", 2u) == 0u);
        SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == (errs + 4u));
        t->close(t);
        errs += 2u;
        /* Packet id 0 on a QoS 1 PUBLISH and on a SUBSCRIBE; a password with no user name; */
        /* will flags with no will                                                          */
        {
            static const uint8_t pub0[] = { 0x32, 0x07, 0x00, 0x03, 'a', '/', 'b', 0x00, 0x00 };
            static const uint8_t sub0[] = { 0x82, 0x06, 0x00, 0x00, 0x00, 0x01, 'a', 0x01 };
            static const uint8_t pwNoUser[] = { 0x10, 0x12, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04,
                                                0x42, 0x00, 0x78, 0x00, 0x02, 'p', 'u', 0x00, 0x02,
                                                'p', 'w' };
            static const uint8_t willQos[] = { 0x10, 0x0E, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04,
                                               0x0A, 0x00, 0x78, 0x00, 0x02, 'w', 'q' };
            const uint8_t *bad[4] = { pub0, sub0, pwNoUser, willQos };
            size_t badLen[4] = { sizeof(pub0), sizeof(sub0), sizeof(pwNoUser), sizeof(willQos) };
            uint32_t k;

            for (k = 0; k < 4u; k++)
            {
                if (k < 2u) SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-8") == 0u);
                else SSF_ASSERT(t->open(t, "sim.iot.local", 14u, 8883));
                SSF_ASSERT(_SSFAWSProvSimUTRawSend(bad[k], badLen[k]) == 0u);
                SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == (errs + 3u + k));
                t->close(t);
            }
            errs += 4u;
        }
        SSF_ASSERT(_SSFAWSProvSimUTRawConnect("raw-4") == 0u);
        /* A well-formed second CONNECT, split across two writes */
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(second, 2u) == 0u);              /* Partial: waits */
        SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == (errs + 2u));
        SSF_ASSERT(_SSFAWSProvSimUTRawSend(&second[2], sizeof(second) - 2u) == 0u);
        SSF_ASSERT(SSFAWSProvSimStats()->protocolErrorCount == (errs + 3u));
        t->close(t);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the simulator scenarios.                                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvSimUnitTest(void)
{
    _SSFAWSProvSimUTLimits();
    _SSFAWSProvSimUTServer();
    _SSFAWSProvSimUTWholeFlow();
    _SSFAWSProvSimUTEscapes();
    _SSFAWSProvSimUTRejections();
    _SSFAWSProvSimUTFaults();
}
#endif /* SSF_AWSPROV_SIM_ENABLE */
