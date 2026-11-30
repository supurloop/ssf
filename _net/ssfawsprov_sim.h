/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfawsprov_sim.h                                                                              */
/* Unit-test only: a local AWS IoT Core simulator for ssfawsprov (AWSPROV-V00).                  */
/*                                                                                               */
/* It is an SSFNetTransport_t that stands where ssftlsc would be under ssfmqttc, and behaves     */
/* like the AWS IoT endpoint after TLS: an MQTT 3.1.1 server, the CreateCertificateFromCsr and   */
/* RegisterThing APIs of fleet provisioning, and the authorization of the certificate the       */
/* connection presents. TLS client authentication is not simulated: the test sets the identity  */
/* that TLS would have proved (the claim certificate, or a certificate the simulator issued).    */
/*                                                                                               */
/* AWS behaviour that is taken from the AWS docs rather than seen on a real account is marked    */
/* ASSUMED, with the task (V01, V02, V03) that is to confirm it.                                 */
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
#ifndef SSF_AWSPROV_SIM_H_INCLUDE
#define SSF_AWSPROV_SIM_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssfnet.h"
#include "ssfawsprov.h"

/* The simulator signs certificates (P-256 and ECDSA signing must be built), and its scenarios */
/* need the default-sized device buffers (the awsprovmin and json2k matrix rows have less).     */
/* Its static buffers (about 70 KB) are meant for hosted test builds; on a 16-bit target it is */
/* only compile-checked.                                                                      */
#if (SSF_CONFIG_AWSPROV_UNIT_TEST == 1) && (SSF_EC_CONFIG_ENABLE_P256 == 1) && \
    (SSF_ECDSA_CONFIG_ENABLE_SIGN == 1) && (SSF_AWSPROV_CONFIG_TOKEN_SIZE >= 1024u) && \
    (SSF_AWSPROV_CONFIG_CERT_DER_SIZE >= 1024u) && (SSF_AWSPROV_CONFIG_RX_SIZE >= 4096u) && \
    (SSF_JSON_CONFIG_MAX_IN_LEN >= 4095u)
#define SSF_AWSPROV_SIM_ENABLE (1u)
#else
#define SSF_AWSPROV_SIM_ENABLE (0u)
#endif

#if SSF_AWSPROV_SIM_ENABLE == 1
/* --------------------------------------------------------------------------------------------- */
/* Limits and AWS behaviour                                                                      */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_SIM_IO_SIZE       (8192u)   /* Each direction; under 32 KB for 16-bit */
#define SSF_AWSPROV_SIM_MAX_CERTS     (4u)      /* Issued certificates kept */
#define SSF_AWSPROV_SIM_MAX_THINGS    (4u)
#define SSF_AWSPROV_SIM_MAX_SUBS      (8u)
#define SSF_AWSPROV_SIM_MAX_PARAMS    (4u)      /* Required template parameters */
#define SSF_AWSPROV_SIM_TOKEN_MAX     (SSF_AWSPROV_CONFIG_TOKEN_SIZE + 8u)
#define SSF_AWSPROV_SIM_SCRIPT        (8u)      /* Faults per step, one per request */

/* [Q] client id 1..128 bytes; ASSUMED (V01): a longer id gets CONNACK 2 */
#define SSF_AWSPROV_SIM_MAX_CLIENT_ID (128u)
/* [Q] keepAlive 30..1200 s; ASSUMED (V01): accepted and clamped, recorded in keepAliveUsed */
#define SSF_AWSPROV_SIM_MIN_KEEPALIVE (30u)
#define SSF_AWSPROV_SIM_MAX_KEEPALIVE (1200u)
/* [Q] AWS accepts PUBLISH payloads up to 128 KB; the simulator takes what fits its buffers   */
/* and closes the link on more (counted in simLimitCount, which the scenarios keep at 0).       */
/* ASSUMED (V01): keepAlive is not enforced here (AWS drops a client silent for 1.5 x keepAlive) */
#define SSF_AWSPROV_SIM_MAX_OUTSTANDING (8u)     /* QoS 1 deliveries awaiting PUBACK */

/* The topic a provisioned thing may use, "things/<thingName>/sim" (the test policy) */
#define SSF_AWSPROV_SIM_THING_TOPIC_PREFIX "things/"
#define SSF_AWSPROV_SIM_THING_TOPIC_SUFFIX "/sim"

/* ASSUMED (V02): the rejection codes; [FPA] names the fields and gives no full list */
#define SSF_AWSPROV_SIM_ERR_CSR       "InvalidCSR"                       /* 400 */
#define SSF_AWSPROV_SIM_ERR_TOKEN     "InvalidCertificateOwnershipToken" /* 400 */
#define SSF_AWSPROV_SIM_ERR_PARAMS    "InvalidParameters"                /* 400 */
#define SSF_AWSPROV_SIM_ERR_TEMPLATE  "ResourceNotFound"                 /* 404 */
#define SSF_AWSPROV_SIM_ERR_THROTTLE  "ThrottlingException"              /* 429 */
#define SSF_AWSPROV_SIM_ERR_INTERNAL  "InternalFailure"                  /* 500 */

/* --------------------------------------------------------------------------------------------- */
/* Types                                                                                         */
/* --------------------------------------------------------------------------------------------- */
/* Faults, one per request of a step (CreateCertificateFromCsr or RegisterThing) */
typedef enum
{
    SSF_AWSPROV_SIM_F_NONE = 0,       /* Answer as AWS would */
    SSF_AWSPROV_SIM_F_THROTTLE,       /* 429 ThrottlingException */
    SSF_AWSPROV_SIM_F_INTERNAL,       /* 500 InternalFailure */
    SSF_AWSPROV_SIM_F_REJECT,         /* 400 with the step's code (InvalidCSR / token) */
    SSF_AWSPROV_SIM_F_NO_ANSWER,      /* The request is taken, nothing comes back */
    SSF_AWSPROV_SIM_F_DUPLICATE,      /* The answer, twice */
    SSF_AWSPROV_SIM_F_DROP_BEFORE,    /* The link drops before the request is handled */
    SSF_AWSPROV_SIM_F_DROP_AFTER,     /* The request is handled; the link drops instead of the */
                                      /* answer, which is lost */
} SSFAWSProvSimFault_t;

/* What the connection's TLS client certificate is (TLS itself is not simulated) */
typedef enum
{
    SSF_AWSPROV_SIM_ID_NONE = 0,      /* No certificate: the connection is refused (CONNACK 5) */
    SSF_AWSPROV_SIM_ID_CLAIM,         /* The claim certificate */
    SSF_AWSPROV_SIM_ID_ISSUED,        /* A certificate the simulator issued (by id) */
} SSFAWSProvSimIdentity_t;

typedef enum
{
    SSF_AWSPROV_SIM_CERT_NONE = 0,
    SSF_AWSPROV_SIM_CERT_PENDING,     /* Issued, PENDING_ACTIVATION until RegisterThing */
    SSF_AWSPROV_SIM_CERT_ACTIVE,
} SSFAWSProvSimCertStatus_t;

typedef struct
{
    SSFAWSProvSimCertStatus_t status;
    char id[SSF_AWSPROV_CERT_ID_SIZE];        /* 64 lowercase hex: SHA-256 of the DER */
    uint8_t pub[65];                          /* The CSR's P-256 public key */
    uint8_t der[SSF_AWSPROV_CONFIG_CERT_DER_SIZE];
    size_t derLen;
    SSFPortTick_t issuedAt;
    bool isTokenUsed;
    char thingName[SSF_AWSPROV_CONFIG_THING_NAME_SIZE];
} SSFAWSProvSimCert_t;

/* The fleet provisioning template the account has */
typedef struct
{
    SSFCStrIn_t name;                         /* Template name */
    SSFCStrIn_t policyTemplateName;           /* Template the claim policy allows; NULL: name */
    SSFCStrIn_t requiredParams[SSF_AWSPROV_SIM_MAX_PARAMS]; /* NULL-terminated */
    SSFCStrIn_t thingNamePrefix;              /* thingName = prefix + value of thingNameParam */
    SSFCStrIn_t thingNameParam;
    SSFCStrIn_t deviceConfigJson;             /* deviceConfiguration object text */
} SSFAWSProvSimTemplate_t;

typedef struct
{
    /* Account */
    SSFAWSProvSimTemplate_t tmpl;
    SSFPortTick_t tokenLifetime;              /* ASSUMED (V02): how long a token is good */
    size_t tokenLen;                          /* Length of the tokens issued */
    bool isEscapeAnswers;                     /* Answers escape '=' as \u003d, '/' as \/ */
    bool isAnswerBeforeAck;                   /* The answer is queued before the PUBACK */
    bool isSubscribeRefuseByClose;            /* ASSUMED (V03): an unauthorized SUBSCRIBE gets */
                                              /* SUBACK 0x80; true: the link is closed instead */
    /* Connection */
    SSFAWSProvSimIdentity_t identity;
    char identityCertId[SSF_AWSPROV_CERT_ID_SIZE];
    size_t readChunk;                         /* recv() returns at most this; 0: no limit */
    uint32_t writeBlockCount;                 /* send() returns WANT_WRITE this many times */
    bool openResult;                          /* open() result */
    /* Faults per request, per step; past the end: F_NONE */
    uint8_t csrFaults[SSF_AWSPROV_SIM_SCRIPT];
    uint8_t regFaults[SSF_AWSPROV_SIM_SCRIPT];
} SSFAWSProvSimConfig_t;

/* What happened, for the test to check */
typedef struct
{
    uint32_t openCount;
    uint32_t connectCount;
    uint32_t connAckRefusedCount;
    uint32_t subscribeCount;
    uint32_t subRefusedCount;                 /* Filters refused (SUBACK 0x80) */
    uint32_t csrCount;                        /* CreateCertificateFromCsr requests */
    uint32_t regCount;                        /* RegisterThing requests */
    uint32_t unauthorizedPublishCount;        /* The link was closed for each */
    uint32_t protocolErrorCount;              /* Malformed client packets (must stay 0) */
    uint32_t thingPublishCount;               /* PUBLISHes on a thing topic, delivered */
    uint32_t answerCount;                     /* Answers published to the client */
    uint32_t escapeEqCount;                   /* \u003d written into answers */
    uint32_t escapeSlashCount;                /* \/ written into answers */
    uint32_t writeBlockedCount;               /* send() calls answered WANT_WRITE */
    size_t maxReadReturned;                   /* Largest recv() result */
    uint32_t unackedCount;                    /* QoS 1 deliveries the client has not PUBACKed */
    uint32_t simLimitCount;                   /* Traffic past the simulator's buffers */
    uint16_t keepAliveUsed;                   /* After clamping */
    char clientId[SSF_AWSPROV_SIM_MAX_CLIENT_ID + 2u];
    uint32_t certCount;
    SSFAWSProvSimCert_t certs[SSF_AWSPROV_SIM_MAX_CERTS];
} SSFAWSProvSimStats_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Resets the simulator: account, registry, connection and statistics; config takes the defaults */
/* (template "sim-tmpl" requiring SerialNumber, thing "dev-<SerialNumber>", token 256 bytes).    */
void SSFAWSProvSimInit(uint32_t seed);

/* The transport to give SSFMQTTCInit(); valid until the next SSFAWSProvSimInit(). */
SSFNetTransport_t *SSFAWSProvSimTransport(void);

/* The configuration, changeable between runs. */
SSFAWSProvSimConfig_t *SSFAWSProvSimConfig(void);

/* What has happened so far. */
const SSFAWSProvSimStats_t *SSFAWSProvSimStats(void);

/* The simulator CA certificate (DER), which every issued certificate chains to. */
const uint8_t *SSFAWSProvSimCaDer(size_t *derLenOut);

/* Handles every complete packet the client has sent and any answer that is due; call in the  */
/* same loop as SSFSMTask() and SSFMQTTCTask().                                                 */
void SSFAWSProvSimTask(void);

/* Feeds raw bytes as if the client had sent them, for packets ssfmqttc cannot send.            */
void SSFAWSProvSimClientBytes(const uint8_t *bytes, size_t len);

/* Takes up to size bytes the simulator has queued for the client; returns how many.           */
size_t SSFAWSProvSimServerBytes(uint8_t *buf, size_t size);

/* Unit test entry, called from SSFAWSProvUnitTest(). */
void SSFAWSProvSimUnitTest(void);
#endif /* SSF_AWSPROV_SIM_ENABLE */

#ifdef __cplusplus
}
#endif

#endif /* SSF_AWSPROV_SIM_H_INCLUDE */
