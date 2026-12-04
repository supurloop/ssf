/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfawsprov_sim.c                                                                              */
/* Unit-test only: a local AWS IoT Core simulator for ssfawsprov (AWSPROV-V00); see the header.  */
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
#include <stdio.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfasn1.h"
#include "ssfsha2.h"
#include "ssfecdsa.h"
#include "ssfx509.h"
#include "ssfpem.h"
#include "ssfjson.h"
#include "ssfhex.h"
#include "ssfmqttpkt.h"
#include "ssfawsprov_sim.h"

#if SSF_AWSPROV_SIM_ENABLE == 1

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_SIM_TOPIC_MAX   (SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE)
#define SSF_AWSPROV_SIM_REQ_MAX     (4096u)   /* A request payload, NUL terminated */
#define SSF_AWSPROV_SIM_ANS_MAX     (6144u)   /* An answer, before and after escaping */
#define SSF_AWSPROV_SIM_PT_PREFIX   "$aws/provisioning-templates/"
#define SSF_AWSPROV_SIM_PT_REQ      "/provision/json"
#define SSF_AWSPROV_SIM_CA_DER_MAX  (512u)
#define SSF_AWSPROV_SIM_NOT_BEFORE  (1767225600ull)   /* 2026-01-01T00:00:00Z */
#define SSF_AWSPROV_SIM_NOT_AFTER   (2524607999ull)   /* 2049-12-31T23:59:59Z */

/* ecdsa-with-SHA256, id-ecPublicKey, prime256v1 (OID value bytes) */
static const uint8_t _ssfSimOidSig[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
static const uint8_t _ssfSimOidEc[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const uint8_t _ssfSimOidP256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };

/* --------------------------------------------------------------------------------------------- */
/* Local state                                                                                   */
/* --------------------------------------------------------------------------------------------- */
static SSFNetTransport_t _simT;
static SSFAWSProvSimConfig_t _simCfg;
static SSFAWSProvSimStats_t _simStats;
static uint8_t _simIn[SSF_AWSPROV_SIM_IO_SIZE];    /* Client to simulator */
static size_t _simInLen;
static uint8_t _simOut[SSF_AWSPROV_SIM_IO_SIZE];   /* Simulator to client */
static size_t _simOutLen;
static size_t _simOutPos;
static bool _simIsOpen;
static bool _simIsClosed;          /* The simulator ended the link: recv/send return CLOSED */
static bool _simIsCloseAfterOut;   /* End the link once the client has read what is queued */
static bool _simIsConnected;       /* CONNECT accepted */
static SSFAWSProvSimIdentity_t _simIdentity;
static const SSFAWSProvSimCert_t *_simThingCert;
static char _simSubs[SSF_AWSPROV_SIM_MAX_SUBS][SSF_AWSPROV_SIM_TOPIC_MAX];
static uint8_t _simSubQos[SSF_AWSPROV_SIM_MAX_SUBS];
static uint32_t _simSubCount;
static uint16_t _simPktId;
static uint16_t _simOutstanding[SSF_AWSPROV_SIM_MAX_OUTSTANDING]; /* 0: free */
static uint32_t _simRand;
static uint8_t _simCaPriv[32];
static uint8_t _simCaPub[65];
static uint8_t _simCaDer[SSF_AWSPROV_SIM_CA_DER_MAX];
static size_t _simCaDerLen;
static char _simTokens[SSF_AWSPROV_SIM_MAX_CERTS][SSF_AWSPROV_SIM_TOKEN_MAX];
static char _simReq[SSF_AWSPROV_SIM_REQ_MAX];
static char _simAns[SSF_AWSPROV_SIM_ANS_MAX];
static char _simEsc[SSF_AWSPROV_SIM_ANS_MAX];
static uint8_t _simPkt[SSF_AWSPROV_SIM_ANS_MAX + 512u];
static char _simPem[SSF_AWSPROV_SIM_REQ_MAX];
static uint8_t _simDer[SSF_AWSPROV_CONFIG_CERT_DER_SIZE];

void SSFAWSProvSimTask(void);

/* --------------------------------------------------------------------------------------------- */
/* Returns the next value of the simulator's xorshift generator.                                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFAWSProvSimRand(void)
{
    _simRand ^= _simRand << 13;
    _simRand ^= _simRand >> 17;
    _simRand ^= _simRand << 5;
    return _simRand;
}

/* --------------------------------------------------------------------------------------------- */
/* Queues bytes for the client.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimOut(const uint8_t *bytes, size_t len)
{
    SSF_REQUIRE(bytes != NULL);
    SSF_ASSERT((_simOutLen + len) <= sizeof(_simOut));

    memcpy(&_simOut[_simOutLen], bytes, len);
    _simOutLen += len;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the link now: what is queued for the client is lost, as on a dropped connection.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimDrop(void)
{
    _simIsClosed = true;
    _simIsConnected = false;
    _simOutLen = 0;
    _simOutPos = 0;
    _simInLen = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the template the claim policy allows.                                                 */
/* --------------------------------------------------------------------------------------------- */
static SSFCStrIn_t _SSFAWSProvSimPolicyTemplate(void)
{
    return (_simCfg.tmpl.policyTemplateName != NULL) ? _simCfg.tmpl.policyTemplateName :
                                                       _simCfg.tmpl.name;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the provisioning topic of the claim policy's template plus suffix into out.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimProvTopic(char *out, size_t outSize, SSFCStrIn_t suffixStr)
{
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(suffixStr != NULL);

    SSF_ASSERT((size_t)snprintf(out, outSize, "%s%s%s%s", SSF_AWSPROV_SIM_PT_PREFIX,
                                _SSFAWSProvSimPolicyTemplate(), SSF_AWSPROV_SIM_PT_REQ,
                                suffixStr) < outSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the connection's identity may subscribe (isSub) or publish to topicStr.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimIsAllowed(SSFCStrIn_t topicStr, bool isSub)
{
    char t[SSF_AWSPROV_SIM_TOPIC_MAX];

    SSF_REQUIRE(topicStr != NULL);

    /* Is it the claim certificate? */
    if (_simIdentity == SSF_AWSPROV_SIM_ID_CLAIM)
    {
        /* Yes, the fleet provisioning topics of its template only ([PWC] claim policy) */
        if (isSub)
        {
            if ((strcmp(topicStr, SSF_AWSPROV_TOPIC_CSR_ACCEPTED) == 0) ||
                (strcmp(topicStr, SSF_AWSPROV_TOPIC_CSR_REJECTED) == 0)) return true;
            _SSFAWSProvSimProvTopic(t, sizeof(t), "/accepted");
            if (strcmp(topicStr, t) == 0) return true;
            _SSFAWSProvSimProvTopic(t, sizeof(t), "/rejected");
            return (strcmp(topicStr, t) == 0);
        }
        if (strcmp(topicStr, SSF_AWSPROV_TOPIC_CSR) == 0) return true;
        _SSFAWSProvSimProvTopic(t, sizeof(t), "");
        return (strcmp(topicStr, t) == 0);
    }
    /* No, a provisioned thing: its own topic (the test thing policy) */
    SSF_ASSERT(_simThingCert != NULL);
    SSF_ASSERT((size_t)snprintf(t, sizeof(t), "%s%s%s", SSF_AWSPROV_SIM_THING_TOPIC_PREFIX,
                                _simThingCert->thingName, SSF_AWSPROV_SIM_THING_TOPIC_SUFFIX) <
               sizeof(t));
    return (strcmp(topicStr, t) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Queues a QoS 1 PUBLISH of payload on topicStr if the client subscribed to it (AWS delivers    */
/* only to subscribers; a response with no subscriber is lost).                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimDeliver(SSFCStrIn_t topicStr, const char *payload, size_t payloadLen)
{
    size_t pktLen;
    uint32_t i;

    SSF_REQUIRE(topicStr != NULL);
    SSF_REQUIRE(payload != NULL);

    for (i = 0; i < _simSubCount; i++)
    {
        if (strcmp(_simSubs[i], topicStr) == 0) break;
    }
    if (i == _simSubCount) return;
    /* At the QoS granted (MQTT 3.1.1 3.8.4: the lower of the two; these are sent at QoS 1) */
    if (_simSubQos[i] == 1u)
    {
        uint32_t k;

        _simPktId++;
        if (_simPktId == 0) _simPktId = 1;
        for (k = 0; (k < SSF_AWSPROV_SIM_MAX_OUTSTANDING) && (_simOutstanding[k] != 0); k++) { }
        if (k == SSF_AWSPROV_SIM_MAX_OUTSTANDING)
        {
            _simStats.simLimitCount++;
            _SSFAWSProvSimDrop();
            return;
        }
        _simOutstanding[k] = _simPktId;
        _simStats.unackedCount++;
    }
    SSFMQTTPktEncodePublish(_simPkt, sizeof(_simPkt), &pktLen, topicStr, strlen(topicStr) + 1u,
                            (const uint8_t *)payload, payloadLen, (SSFMQTTCQoS_t)_simSubQos[i],
                            false, (_simSubQos[i] == 1u) ? _simPktId : 0u);
    /* Past the simulator's buffers: the link is closed (counted; the scenarios keep it at 0) */
    if ((pktLen == 0) || ((_simOutLen + pktLen) > sizeof(_simOut)))
    {
        _simStats.simLimitCount++;
        _SSFAWSProvSimDrop();
        return;
    }
    _SSFAWSProvSimOut(_simPkt, pktLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Delivers an answer, escaping '=' as \u003d and '/' as \/ when configured (both occur only */
/* inside strings in these answers, so a plain rewrite is valid JSON).                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimAnswer(SSFCStrIn_t topicStr, const char *ans, size_t ansLen)
{
    size_t i;
    size_t n = 0;

    SSF_REQUIRE(topicStr != NULL);
    SSF_REQUIRE(ans != NULL);

    _simStats.answerCount++;
    if (_simCfg.isEscapeAnswers == false)
    {
        _SSFAWSProvSimDeliver(topicStr, ans, ansLen);
        return;
    }
    for (i = 0; i < ansLen; i++)
    {
        SSF_ASSERT((n + 6u) < sizeof(_simEsc));
        if (ans[i] == '=')
        {
            memcpy(&_simEsc[n], "\\u003d", 6u);
            n += 6u;
            _simStats.escapeEqCount++;
        }
        else if (ans[i] == '/')
        {
            memcpy(&_simEsc[n], "\\/", 2u);
            n += 2u;
            _simStats.escapeSlashCount++;
        }
        else _simEsc[n++] = ans[i];
    }
    _SSFAWSProvSimDeliver(topicStr, _simEsc, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Delivers a rejection {statusCode, errorCode, errorMessage} on topicStr.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimReject(SSFCStrIn_t topicStr, uint16_t status, SSFCStrIn_t codeStr)
{
    int n;

    SSF_REQUIRE(topicStr != NULL);
    SSF_REQUIRE(codeStr != NULL);

    n = snprintf(_simAns, sizeof(_simAns),
                 "{\"statusCode\":%u,\"errorCode\":\"%s\",\"errorMessage\":\"simulated %s\"}",
                 (unsigned)status, codeStr, codeStr);
    SSF_ASSERT((n > 0) && ((size_t)n < sizeof(_simAns)));
    _SSFAWSProvSimAnswer(topicStr, _simAns, (size_t)n);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if der[0..derLen) is a P-256 PKCS#10 CSR with a valid signature; sets pubOut.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimCsrCheck(const uint8_t *der, size_t derLen, uint8_t pubOut[65])
{
    SSFASN1Cursor_t cur = { der, (uint32_t)derLen };
    SSFASN1Cursor_t csr;
    SSFASN1Cursor_t next;
    SSFASN1Cursor_t info;
    SSFASN1Cursor_t afterInfo;
    SSFASN1Cursor_t spki;
    SSFASN1Cursor_t alg;
    const uint8_t *oid;
    uint32_t oidLen;
    const uint8_t *bits;
    uint32_t bitsLen;
    uint8_t unused;
    uint64_t version;
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    const uint8_t *infoStart;
    size_t infoLen;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(pubOut != NULL);

    if (!SSFASN1DecOpenConstructed(&cur, SSF_ASN1_TAG_SEQUENCE, &csr, &next)) return false;
    if (!SSFASN1DecIsEmpty(&next)) return false;
    /* certificationRequestInfo: kept whole, it is what was signed */
    infoStart = csr.buf;
    if (!SSFASN1DecSkip(&csr, &afterInfo)) return false;
    infoLen = (size_t)(afterInfo.buf - infoStart);
    if (!SSFASN1DecOpenConstructed(&csr, SSF_ASN1_TAG_SEQUENCE, &info, &next)) return false;
    if ((!SSFASN1DecGetIntU64(&info, &version, &info)) || (version != 0u)) return false;
    if (!SSFASN1DecSkip(&info, &info)) return false;                         /* subject */
    if (!SSFASN1DecOpenConstructed(&info, SSF_ASN1_TAG_SEQUENCE, &spki, &info)) return false;
    if (!SSFASN1DecOpenConstructed(&spki, SSF_ASN1_TAG_SEQUENCE, &alg, &spki)) return false;
    if ((!SSFASN1DecGetOIDRaw(&alg, &oid, &oidLen, &alg)) || (oidLen != sizeof(_ssfSimOidEc)) ||
        (memcmp(oid, _ssfSimOidEc, oidLen) != 0)) return false;
    if ((!SSFASN1DecGetOIDRaw(&alg, &oid, &oidLen, &alg)) ||
        (oidLen != sizeof(_ssfSimOidP256)) || (memcmp(oid, _ssfSimOidP256, oidLen) != 0))
    {
        return false;
    }
    if ((!SSFASN1DecGetBitString(&spki, &bits, &bitsLen, &unused, &spki)) || (unused != 0u) ||
        (bitsLen != 65u)) return false;
    memcpy(pubOut, bits, 65u);
    /* signatureAlgorithm ecdsa-with-SHA256, then the signature over the info */
    if (!SSFASN1DecOpenConstructed(&afterInfo, SSF_ASN1_TAG_SEQUENCE, &alg, &next)) return false;
    if ((!SSFASN1DecGetOIDRaw(&alg, &oid, &oidLen, &alg)) || (oidLen != sizeof(_ssfSimOidSig)) ||
        (memcmp(oid, _ssfSimOidSig, oidLen) != 0)) return false;
    if ((!SSFASN1DecGetBitString(&next, &bits, &bitsLen, &unused, &next)) || (unused != 0u) ||
        (!SSFASN1DecIsEmpty(&next))) return false;
    SSFSHA256(infoStart, (uint32_t)infoLen, hash, sizeof(hash));
    return SSFECDSAVerify(SSF_EC_CURVE_P256, pubOut, 65u, hash, sizeof(hash), bits, bitsLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes a certificate for pub (subject cnStr) signed by the simulator CA into der.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimIssue(const uint8_t pub[65], SSFCStrIn_t cnStr, bool isCA, uint8_t *der,
                                size_t derSize, size_t *derLenOut)
{
    SSFX509GenParams_t p;
    static uint8_t tbs[SSF_AWSPROV_CONFIG_CERT_DER_SIZE];
    uint8_t serial[8];
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    uint32_t tbsLen = 0;
    uint32_t len = 0;
    uint32_t i;

    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(cnStr != NULL);
    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    for (i = 0; i < sizeof(serial); i++) serial[i] = (uint8_t)_SSFAWSProvSimRand();
    serial[0] = (uint8_t)((serial[0] & 0x7Fu) | 0x01u);
    memset(&p, 0, sizeof(p));
    p.version = 2u;
    p.serial = serial;
    p.serialLen = sizeof(serial);
    p.sigAlgOidRaw = _ssfSimOidSig;
    p.sigAlgOidRawLen = sizeof(_ssfSimOidSig);
    p.issuer.cn = "SSF Simulated AWS IoT CA";
    p.subject.cn = cnStr;
    p.notBefore = SSF_AWSPROV_SIM_NOT_BEFORE;
    p.notAfter = SSF_AWSPROV_SIM_NOT_AFTER;
    p.pubKeyAlgOidRaw = _ssfSimOidEc;
    p.pubKeyAlgOidRawLen = sizeof(_ssfSimOidEc);
    p.ecCurveOidRaw = _ssfSimOidP256;
    p.ecCurveOidRawLen = sizeof(_ssfSimOidP256);
    p.pubKey = pub;
    p.pubKeyLen = 65u;
    p.isCA = isCA;
    p.pathLenConstraint = -1;
    p.addBasicConstraints = isCA;
    p.addKeyUsage = true;
    p.keyUsageBits = isCA ? SSF_X509_KU_KEY_CERT_SIGN : SSF_X509_KU_DIGITAL_SIGNATURE;
    if (!SSFX509EncodeTBS(tbs, sizeof(tbs), &p, &tbsLen)) return false;
    SSFSHA256(tbs, tbsLen, hash, sizeof(hash));
    if (!SSFECDSASign(SSF_EC_CURVE_P256, _simCaPriv, sizeof(_simCaPriv), hash, sizeof(hash), sig,
                      sizeof(sig), &sigLen)) return false;
    if (!SSFX509EncodeCert(der, (uint32_t)derSize, &p, sig, (uint32_t)sigLen, &len)) return false;
    *derLenOut = len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies a request payload into _simReq with a NUL; false if it does not fit.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimTakeReq(const uint8_t *payload, size_t payloadLen)
{
    SSF_REQUIRE(payload != NULL);

    if (payloadLen >= sizeof(_simReq)) return false;
    memcpy(_simReq, payload, payloadLen);
    _simReq[payloadLen] = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the fault for request n (0-based) of a step.                                          */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFAWSProvSimFault(const uint8_t *faults, uint32_t n)
{
    SSF_REQUIRE(faults != NULL);

    return (n < SSF_AWSPROV_SIM_SCRIPT) ? faults[n] : (uint8_t)SSF_AWSPROV_SIM_F_NONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Sends answer (or nothing, twice, or drops the link) as the step's fault says.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimFinish(uint8_t fault, SSFCStrIn_t topicStr, const char *ans,
                                 size_t ansLen)
{
    SSF_REQUIRE(topicStr != NULL);
    SSF_REQUIRE(ans != NULL);

    if (fault == SSF_AWSPROV_SIM_F_NO_ANSWER) return;
    if (fault == SSF_AWSPROV_SIM_F_DROP_AFTER) { _SSFAWSProvSimDrop(); return; }
    _SSFAWSProvSimAnswer(topicStr, ans, ansLen);
    if (fault == SSF_AWSPROV_SIM_F_DUPLICATE) _SSFAWSProvSimAnswer(topicStr, ans, ansLen);
}

/* --------------------------------------------------------------------------------------------- */
/* CreateCertificateFromCsr ([FPA]): checks the CSR, issues a certificate, answers.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimCreateFromCsr(const uint8_t *payload, size_t payloadLen)
{
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFAWSProvSimCert_t *c;
    uint8_t fault = _SSFAWSProvSimFault(_simCfg.csrFaults, _simStats.csrCount);
    uint8_t pub[65];
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    size_t pemLen;
    size_t pos = 0;
    const char *label;
    size_t labelLen;
    size_t derLen;
    size_t i;
    size_t end;
    bool comma = false;
    char *tok;

    _simStats.csrCount++;
    if (fault == SSF_AWSPROV_SIM_F_DROP_BEFORE) { _SSFAWSProvSimDrop(); return; }
    if (fault == SSF_AWSPROV_SIM_F_THROTTLE)
    {
        _SSFAWSProvSimReject(SSF_AWSPROV_TOPIC_CSR_REJECTED, 429u, SSF_AWSPROV_SIM_ERR_THROTTLE);
        return;
    }
    if (fault == SSF_AWSPROV_SIM_F_INTERNAL)
    {
        _SSFAWSProvSimReject(SSF_AWSPROV_TOPIC_CSR_REJECTED, 500u, SSF_AWSPROV_SIM_ERR_INTERNAL);
        return;
    }
    /* The CSR: {"certificateSigningRequest":"<PEM>"} that parses and verifies */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "certificateSigningRequest");
    if ((fault == SSF_AWSPROV_SIM_F_REJECT) || (!_SSFAWSProvSimTakeReq(payload, payloadLen)) ||
        (!SSFJsonGetString(_simReq, path, _simPem, sizeof(_simPem), &pemLen)) ||
        (SSFPEMDecodeNext(_simPem, pemLen, &pos, &label, &labelLen, _simDer, sizeof(_simDer),
                          &derLen) != SSF_PEM_BLOCK) ||
        (!SSFPEMLabelIs(label, labelLen, "CERTIFICATE REQUEST")) ||
        (!_SSFAWSProvSimCsrCheck(_simDer, derLen, pub)))
    {
        _SSFAWSProvSimReject(SSF_AWSPROV_TOPIC_CSR_REJECTED, 400u, SSF_AWSPROV_SIM_ERR_CSR);
        return;
    }
    /* Issue it: PENDING_ACTIVATION until RegisterThing; the id is the SHA-256 of the DER */
    if (_simStats.certCount >= SSF_AWSPROV_SIM_MAX_CERTS)
    {
        _SSFAWSProvSimReject(SSF_AWSPROV_TOPIC_CSR_REJECTED, 500u, SSF_AWSPROV_SIM_ERR_INTERNAL);
        return;
    }
    c = &_simStats.certs[_simStats.certCount];
    tok = _simTokens[_simStats.certCount];
    memset(c, 0, sizeof(*c));
    SSF_ASSERT(_SSFAWSProvSimIssue(pub, "AWS IoT Certificate", false, c->der, sizeof(c->der),
                                   &c->derLen));
    memcpy(c->pub, pub, sizeof(c->pub));
    SSFSHA256(c->der, (uint32_t)c->derLen, hash, sizeof(hash));
    SSF_ASSERT(SSFHexBinToBytes(hash, sizeof(hash), c->id, sizeof(c->id), NULL, false,
                                SSF_HEX_CASE_LOWER));
    c->status = SSF_AWSPROV_SIM_CERT_PENDING;
    c->issuedAt = SSFPortGetTick64();
    /* The token: printable base64 characters, of the configured length */
    SSF_ASSERT(_simCfg.tokenLen < SSF_AWSPROV_SIM_TOKEN_MAX);
    for (i = 0; i < _simCfg.tokenLen; i++)
    {
        static const char b64[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
        tok[i] = b64[_SSFAWSProvSimRand() % (sizeof(b64) - 1u)];
    }
    tok[_simCfg.tokenLen] = 0;
    _simStats.certCount++;

    /* {"certificateId":..., "certificatePem":..., "certificateOwnershipToken":...} ([FPA]) */
    SSF_ASSERT(SSFPEMEncode("CERTIFICATE", c->der, c->derLen, _simPem, sizeof(_simPem), &pemLen));
    _simAns[0] = '{';
    end = 1;
    SSF_ASSERT(SSFJsonPrintLabel(_simAns, sizeof(_simAns), end, &end, "certificateId", &comma));
    SSF_ASSERT(SSFJsonPrintString(_simAns, sizeof(_simAns), end, &end, c->id, NULL));
    SSF_ASSERT(SSFJsonPrintLabel(_simAns, sizeof(_simAns), end, &end, "certificatePem", &comma));
    SSF_ASSERT(SSFJsonPrintString(_simAns, sizeof(_simAns), end, &end, _simPem, NULL));
    SSF_ASSERT(SSFJsonPrintLabel(_simAns, sizeof(_simAns), end, &end, "certificateOwnershipToken",
                                 &comma));
    SSF_ASSERT(SSFJsonPrintString(_simAns, sizeof(_simAns), end, &end, tok, NULL));
    SSF_ASSERT((end + 1u) < sizeof(_simAns));
    _simAns[end++] = '}';
    _SSFAWSProvSimFinish(fault, SSF_AWSPROV_TOPIC_CSR_ACCEPTED, _simAns, end);
}

/* --------------------------------------------------------------------------------------------- */
/* RegisterThing ([FPA]): checks the template, the token and the parameters, creates the thing,  */
/* activates the certificate, answers.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSimRegisterThing(const uint8_t *payload, size_t payloadLen)
{
    static char tok[SSF_AWSPROV_SIM_TOKEN_MAX];
    static char value[SSF_AWSPROV_CONFIG_THING_NAME_SIZE];
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    char acc[SSF_AWSPROV_SIM_TOPIC_MAX];
    char rej[SSF_AWSPROV_SIM_TOPIC_MAX];
    uint8_t fault = _SSFAWSProvSimFault(_simCfg.regFaults, _simStats.regCount);
    SSFAWSProvSimCert_t *c = NULL;
    size_t len;
    uint32_t i;
    int n;

    _simStats.regCount++;
    _SSFAWSProvSimProvTopic(acc, sizeof(acc), "/accepted");
    _SSFAWSProvSimProvTopic(rej, sizeof(rej), "/rejected");
    if (fault == SSF_AWSPROV_SIM_F_DROP_BEFORE) { _SSFAWSProvSimDrop(); return; }
    if (fault == SSF_AWSPROV_SIM_F_THROTTLE)
    { _SSFAWSProvSimReject(rej, 429u, SSF_AWSPROV_SIM_ERR_THROTTLE); return; }
    if (fault == SSF_AWSPROV_SIM_F_INTERNAL)
    { _SSFAWSProvSimReject(rej, 500u, SSF_AWSPROV_SIM_ERR_INTERNAL); return; }
    /* The template must exist */
    if (strcmp(_SSFAWSProvSimPolicyTemplate(), _simCfg.tmpl.name) != 0)
    { _SSFAWSProvSimReject(rej, 404u, SSF_AWSPROV_SIM_ERR_TEMPLATE); return; }
    /* The token: one issued here, not expired (ASSUMED V03: reuse allowed, so a lost answer */
    /* can be asked for again)                                                               */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "certificateOwnershipToken");
    if ((fault != SSF_AWSPROV_SIM_F_REJECT) && _SSFAWSProvSimTakeReq(payload, payloadLen) &&
        SSFJsonGetString(_simReq, path, tok, sizeof(tok), &len))
    {
        for (i = 0; i < _simStats.certCount; i++)
        {
            if (strcmp(_simTokens[i], tok) == 0) c = &_simStats.certs[i];
        }
    }
    if ((c == NULL) || ((SSFPortGetTick64() - c->issuedAt) >= _simCfg.tokenLifetime))
    { _SSFAWSProvSimReject(rej, 400u, SSF_AWSPROV_SIM_ERR_TOKEN); return; }
    /* Every required parameter, and the one that names the thing */
    SSF_GPATH_SET_KEY(path[0], "parameters");
    for (i = 0; (i < SSF_AWSPROV_SIM_MAX_PARAMS) && (_simCfg.tmpl.requiredParams[i] != NULL); i++)
    {
        SSF_GPATH_SET_KEY(path[1], _simCfg.tmpl.requiredParams[i]);
        if (!SSFJsonGetString(_simReq, path, value, sizeof(value), &len))
        { _SSFAWSProvSimReject(rej, 400u, SSF_AWSPROV_SIM_ERR_PARAMS); return; }
    }
    SSF_GPATH_SET_KEY(path[1], _simCfg.tmpl.thingNameParam);
    if ((!SSFJsonGetString(_simReq, path, value, sizeof(value), &len)) ||
        ((strlen(_simCfg.tmpl.thingNamePrefix) + len) >= sizeof(c->thingName)))
    { _SSFAWSProvSimReject(rej, 400u, SSF_AWSPROV_SIM_ERR_PARAMS); return; }
    /* A thing name is 1..128 of [a-zA-Z0-9:_-] ([Q]); ASSUMED (V02): others are refused so */
    for (i = 0; i < len; i++)
    {
        char ch = value[i];

        if (!(((ch >= 'a') && (ch <= 'z')) || ((ch >= 'A') && (ch <= 'Z')) ||
              ((ch >= '0') && (ch <= '9')) || (ch == ':') || (ch == '_') || (ch == '-')))
        { _SSFAWSProvSimReject(rej, 400u, SSF_AWSPROV_SIM_ERR_PARAMS); return; }
    }
    /* The thing exists from here on, with the certificate attached and ACTIVE */
    SSF_ASSERT((size_t)snprintf(c->thingName, sizeof(c->thingName), "%s%s",
                                _simCfg.tmpl.thingNamePrefix, value) < sizeof(c->thingName));
    c->status = SSF_AWSPROV_SIM_CERT_ACTIVE;
    c->isTokenUsed = true;
    n = snprintf(_simAns, sizeof(_simAns), "{\"deviceConfiguration\":%s,\"thingName\":\"%s\"}",
                 _simCfg.tmpl.deviceConfigJson, c->thingName);
    SSF_ASSERT((n > 0) && ((size_t)n < sizeof(_simAns)));
    _SSFAWSProvSimFinish(fault, acc, _simAns, (size_t)n);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads a 2-byte length-prefixed string at v[*pos] of vLen into out; false if it does not fit.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimStr(const uint8_t *v, size_t vLen, size_t *pos, char *out,
                              size_t outSize, size_t *lenOut)
{
    size_t n;

    SSF_REQUIRE((v != NULL) && (pos != NULL) && (out != NULL) && (lenOut != NULL));

    if ((vLen - *pos) < 2u) return false;
    n = (((size_t)v[*pos]) << 8) | v[*pos + 1u];
    if (((vLen - *pos - 2u) < n) || (n >= outSize)) return false;
    memcpy(out, &v[*pos + 2u], n);
    out[n] = 0;
    *pos += n + 2u;
    *lenOut = n;
    return (memchr(out, 0, n) == NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Handles CONNECT: checks the packet, the client id and the identity; answers CONNACK.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimConnect(const uint8_t *v, size_t vLen)
{
    static const uint8_t proto[] = { 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04 };
    uint8_t ack[4] = { 0x20, 0x02, 0x00, 0x00 };
    char id[SSF_AWSPROV_SIM_MAX_CLIENT_ID + 2u];
    static char skip[SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE + SSF_MQTTC_CONFIG_MAX_PASSWORD_LEN];
    size_t pos = 10u;
    size_t idLen = 0;
    size_t n;
    uint8_t flags;
    uint16_t ka;
    uint32_t i;

    if ((vLen < 12u) || (memcmp(v, proto, sizeof(proto)) != 0)) return false;
    flags = v[7];
    if ((flags & 0x01u) != 0) return false;                  /* Reserved (3.1.2.3) */
    /* No will: will QoS and retain 0 (3.1.2.6, 3.1.2.7); a password needs a user name (3.1.2.9) */
    if (((flags & 0x04u) == 0) && ((flags & 0x38u) != 0)) return false;
    if (((flags & 0x40u) != 0) && ((flags & 0x80u) == 0)) return false;
    ka = (uint16_t)((((uint16_t)v[8]) << 8) | v[9]);
    /* The client id, compared at its full length (a 129-byte id must reach the check) */
    n = (((size_t)v[pos]) << 8) | v[pos + 1u];
    if ((vLen - pos - 2u) < n) return false;
    idLen = n;
    if (idLen < sizeof(id))
    {
        memcpy(id, &v[pos + 2u], idLen);
        id[idLen] = 0;
    }
    else id[0] = 0;
    pos += n + 2u;
    /* Will topic and message, user name, password: well formed, contents not used */
    if ((flags & 0x04u) != 0)
    {
        if (!_SSFAWSProvSimStr(v, vLen, &pos, skip, sizeof(skip), &n)) return false;
        if ((vLen - pos) < 2u) return false;
        n = (((size_t)v[pos]) << 8) | v[pos + 1u];
        if ((vLen - pos - 2u) < n) return false;
        pos += n + 2u;
    }
    if (((flags & 0x80u) != 0) && (!_SSFAWSProvSimStr(v, vLen, &pos, skip, sizeof(skip), &n)))
    {
        return false;
    }
    if ((flags & 0x40u) != 0)
    {
        if ((vLen - pos) < 2u) return false;
        n = (((size_t)v[pos]) << 8) | v[pos + 1u];
        if ((vLen - pos - 2u) < n) return false;
        pos += n + 2u;
    }
    if (pos != vLen) return false;

    _simStats.connectCount++;
    _simIdentity = _simCfg.identity;
    _simThingCert = NULL;
    /* Client id 1..128 bytes ([Q]); ASSUMED (V01): CONNACK 2 for others */
    if ((idLen == 0) || (idLen > SSF_AWSPROV_SIM_MAX_CLIENT_ID)) ack[3] = 0x02u;
    else
    {
        strcpy(_simStats.clientId, id);
        /* ASSUMED (V01): no or an unusable certificate ends at CONNACK 5 (TLS would refuse it) */
        if (_simIdentity == SSF_AWSPROV_SIM_ID_NONE) ack[3] = 0x05u;
        else if (_simIdentity == SSF_AWSPROV_SIM_ID_ISSUED)
        {
            for (i = 0; i < _simStats.certCount; i++)
            {
                if (strcmp(_simStats.certs[i].id, _simCfg.identityCertId) == 0)
                {
                    _simThingCert = &_simStats.certs[i];
                }
            }
            /* The thing policy: an ACTIVE certificate, its thing name as the client id */
            if ((_simThingCert == NULL) ||
                (_simThingCert->status != SSF_AWSPROV_SIM_CERT_ACTIVE) ||
                (strcmp(_simThingCert->thingName, id) != 0)) ack[3] = 0x05u;
        }
    }
    if (ack[3] != 0)
    {
        _simStats.connAckRefusedCount++;
        _simIsCloseAfterOut = true;
    }
    else
    {
        _simIsConnected = true;
        /* ASSUMED (V01): keepAlive outside 30..1200 s is clamped, not refused */
        if (ka < SSF_AWSPROV_SIM_MIN_KEEPALIVE) ka = SSF_AWSPROV_SIM_MIN_KEEPALIVE;
        if (ka > SSF_AWSPROV_SIM_MAX_KEEPALIVE) ka = SSF_AWSPROV_SIM_MAX_KEEPALIVE;
        _simStats.keepAliveUsed = ka;
    }
    _SSFAWSProvSimOut(ack, sizeof(ack));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Handles SUBSCRIBE: grants allowed filters at QoS 1 at most, refuses the rest (0x80).          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimSubscribe(const uint8_t *v, size_t vLen)
{
    uint8_t ack[4u + SSF_AWSPROV_SIM_MAX_SUBS];
    char f[SSF_AWSPROV_SIM_TOPIC_MAX];
    size_t pos = 2u;
    size_t len;
    uint32_t n = 0;

    if ((vLen < 5u) || ((v[0] == 0) && (v[1] == 0))) return false;  /* Packet id 0 (2.3.1) */
    _simStats.subscribeCount++;
    ack[0] = 0x90;
    ack[2] = v[0];
    ack[3] = v[1];
    while (pos < vLen)
    {
        uint8_t qos;

        if ((n >= SSF_AWSPROV_SIM_MAX_SUBS) ||
            (!_SSFAWSProvSimStr(v, vLen, &pos, f, sizeof(f), &len)) || (len == 0) ||
            (pos >= vLen)) return false;
        qos = v[pos++];
        if (qos > 2u) return false;
        if (_SSFAWSProvSimIsAllowed(f, true) && (_simSubCount < SSF_AWSPROV_SIM_MAX_SUBS))
        {
            /* AWS IoT Core supports QoS 0 and 1 */
            ack[4u + n] = (qos > 1u) ? 1u : qos;
            _simSubQos[_simSubCount] = ack[4u + n];
            strcpy(_simSubs[_simSubCount++], f);
        }
        else
        {
            /* ASSUMED (V03): SUBACK 0x80, or with isSubscribeRefuseByClose the link closed */
            _simStats.subRefusedCount++;
            if (_simCfg.isSubscribeRefuseByClose)
            {
                _SSFAWSProvSimDrop();
                return true;
            }
            ack[4u + n] = 0x80u;
        }
        n++;
    }
    ack[1] = (uint8_t)(2u + n);
    _SSFAWSProvSimOut(ack, 4u + n);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Handles a client PUBLISH: authorizes, acknowledges, routes.                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimPublish(uint8_t b0, const uint8_t *v, size_t vLen)
{
    char topic[SSF_AWSPROV_SIM_TOPIC_MAX];
    char t[SSF_AWSPROV_SIM_TOPIC_MAX];
    uint8_t qos = (uint8_t)((b0 >> 1) & 3u);
    uint8_t ack[4] = { 0x40, 0x02, 0x00, 0x00 };
    size_t pos = 0;
    size_t len;

    if (qos > 1u) return false;                              /* AWS IoT Core: QoS 0 and 1 */
    if (!_SSFAWSProvSimStr(v, vLen, &pos, topic, sizeof(topic), &len) || (len == 0)) return false;
    if (qos == 1u)
    {
        if ((vLen - pos) < 2u) return false;
        ack[2] = v[pos];
        ack[3] = v[pos + 1u];
        if ((ack[2] == 0) && (ack[3] == 0)) return false;   /* Packet id 0 (2.3.1) */
        pos += 2u;
    }
    /* [PWC] ASSUMED (V03): a PUBLISH the policy does not allow ends the connection */
    if (_SSFAWSProvSimIsAllowed(topic, false) == false)
    {
        _simStats.unauthorizedPublishCount++;
        _SSFAWSProvSimDrop();
        return true;
    }
    if ((qos == 1u) && (_simCfg.isAnswerBeforeAck == false)) _SSFAWSProvSimOut(ack, sizeof(ack));
    _SSFAWSProvSimProvTopic(t, sizeof(t), "");
    if (strcmp(topic, SSF_AWSPROV_TOPIC_CSR) == 0)
    {
        _SSFAWSProvSimCreateFromCsr(&v[pos], vLen - pos);
    }
    else if (strcmp(topic, t) == 0) _SSFAWSProvSimRegisterThing(&v[pos], vLen - pos);
    else
    {
        /* A thing's own topic: to its subscribers */
        _simStats.thingPublishCount++;
        _SSFAWSProvSimDeliver(topic, (const char *)&v[pos], vLen - pos);
    }
    /* The PUBACK after the answer, when configured (both orders are allowed) */
    if ((qos == 1u) && _simCfg.isAnswerBeforeAck && (_simIsClosed == false))
    {
        _SSFAWSProvSimOut(ack, sizeof(ack));
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Handles one complete client packet; false if it is malformed or not valid now.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimPacket(uint8_t b0, const uint8_t *v, size_t vLen)
{
    static const uint8_t pingResp[] = { 0xD0, 0x00 };

    /* CONNECT first, and only once (3.1.0) */
    if ((b0 >> 4) == 1u)
    {
        if ((b0 != 0x10u) || _simIsConnected) return false;
        return _SSFAWSProvSimConnect(v, vLen);
    }
    if (_simIsConnected == false) return false;
    switch (b0 >> 4)
    {
    case 3u:
        return _SSFAWSProvSimPublish(b0, v, vLen);
    case 4u:                                                   /* PUBACK of a delivery */
    {
        uint16_t pid;
        uint32_t k;

        if ((b0 != 0x40u) || (vLen != 2u)) return false;
        pid = (uint16_t)((((uint16_t)v[0]) << 8) | v[1]);
        /* It must acknowledge a QoS 1 delivery still outstanding */
        for (k = 0; k < SSF_AWSPROV_SIM_MAX_OUTSTANDING; k++)
        {
            if ((pid != 0) && (_simOutstanding[k] == pid)) break;
        }
        if (k == SSF_AWSPROV_SIM_MAX_OUTSTANDING) return false;
        _simOutstanding[k] = 0;
        _simStats.unackedCount--;
        return true;
    }
    case 10u:                                                  /* UNSUBSCRIBE */
    {
        static uint8_t unsubAck[4] = { 0xB0, 0x02, 0x00, 0x00 };
        char f[SSF_AWSPROV_SIM_TOPIC_MAX];
        size_t pos = 2u;
        size_t len;
        uint32_t k;

        if ((b0 != 0xA2u) || (vLen < 5u) || ((v[0] == 0) && (v[1] == 0))) return false;
        while (pos < vLen)
        {
            if ((!_SSFAWSProvSimStr(v, vLen, &pos, f, sizeof(f), &len)) || (len == 0))
            {
                return false;
            }
            for (k = 0; k < _simSubCount; k++)
            {
                if (strcmp(_simSubs[k], f) == 0)
                {
                    /* The last entry takes its place (none to move if it is the last) */
                    _simSubCount--;
                    if (k != _simSubCount)
                    {
                        memcpy(_simSubs[k], _simSubs[_simSubCount], sizeof(_simSubs[k]));
                        _simSubQos[k] = _simSubQos[_simSubCount];
                    }
                    break;
                }
            }
        }
        unsubAck[2] = v[0];
        unsubAck[3] = v[1];
        _SSFAWSProvSimOut(unsubAck, sizeof(unsubAck));
        return true;
    }
    case 8u:
        return ((b0 == 0x82u) && _SSFAWSProvSimSubscribe(v, vLen));
    case 12u:
        if ((b0 != 0xC0u) || (vLen != 0)) return false;
        _SSFAWSProvSimOut(pingResp, sizeof(pingResp));
        return true;
    case 14u:                                                  /* DISCONNECT */
        if ((b0 != 0xE0u) || (vLen != 0)) return false;
        _SSFAWSProvSimDrop();
        return true;
    default:
        return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Transport callbacks                                                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSimOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                               uint16_t port)
{
    SSF_REQUIRE(t == &_simT);
    SSF_REQUIRE(hostStr != NULL);
    (void)hostSize;
    (void)port;

    _simStats.openCount++;
    if (_simCfg.openResult == false) return false;
    _simIsOpen = true;
    _simIsClosed = false;
    _simIsCloseAfterOut = false;
    _simIsConnected = false;
    _simInLen = 0;
    _simOutLen = 0;
    _simOutPos = 0;
    _simSubCount = 0;
    memset(_simOutstanding, 0, sizeof(_simOutstanding));
    _simStats.unackedCount = 0;
    return true;
}

static SSFNetIOResult_t _SSFAWSProvSimPollOpen(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t == &_simT);
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _SSFAWSProvSimSend(SSFNetTransport_t *t, const uint8_t *buf, size_t len,
                                           size_t *sentOut)
{
    SSF_REQUIRE(t == &_simT);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(sentOut != NULL);
    SSF_ASSERT(_simIsOpen);

    *sentOut = 0;
    if (_simIsClosed) return SSF_NET_IO_CLOSED;
    if (_simCfg.writeBlockCount > 0u)
    {
        _simCfg.writeBlockCount--;
        _simStats.writeBlockedCount++;
        return SSF_NET_IO_WANT_WRITE;
    }
    /* Full: the client must wait, as on a slow link */
    if ((sizeof(_simIn) - _simInLen) < len)
    {
        if (_simInLen == sizeof(_simIn)) return SSF_NET_IO_WANT_WRITE;
        len = sizeof(_simIn) - _simInLen;
    }
    memcpy(&_simIn[_simInLen], buf, len);
    _simInLen += len;
    *sentOut = len;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _SSFAWSProvSimRecv(SSFNetTransport_t *t, uint8_t *buf, size_t size,
                                           size_t *gotOut)
{
    size_t n;

    SSF_REQUIRE(t == &_simT);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(gotOut != NULL);
    SSF_ASSERT(_simIsOpen);

    *gotOut = 0;
    if (_simIsClosed) return SSF_NET_IO_CLOSED;
    n = _simOutLen - _simOutPos;
    if (n == 0)
    {
        /* Everything queued has been read: a refused CONNECT ends the link here */
        if (_simIsCloseAfterOut) { _SSFAWSProvSimDrop(); return SSF_NET_IO_CLOSED; }
        return SSF_NET_IO_WANT_READ;
    }
    if (n > size) n = size;
    if ((_simCfg.readChunk != 0) && (n > _simCfg.readChunk)) n = _simCfg.readChunk;
    memcpy(buf, &_simOut[_simOutPos], n);
    _simOutPos += n;
    if (_simOutPos == _simOutLen) { _simOutPos = 0; _simOutLen = 0; }
    if (n > _simStats.maxReadReturned) _simStats.maxReadReturned = n;
    *gotOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _SSFAWSProvSimShutdown(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t == &_simT);
    return SSF_NET_IO_SUCCESS;
}

static void _SSFAWSProvSimClose(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t == &_simT);

    /* Bytes the client sent before closing reach the server, as on a real link (with thread */
    /* support 0 ssfmqttc can send PUBACK, DISCONNECT and close in one SSFMQTTCTask call)    */
    SSFAWSProvSimTask();
    _simIsOpen = false;
    _simIsConnected = false;
}

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvSimInit(uint32_t seed)
{
    size_t pubLen;
    uint32_t i;

    memset(&_simStats, 0, sizeof(_simStats));
    memset(&_simCfg, 0, sizeof(_simCfg));
    memset(_simTokens, 0, sizeof(_simTokens));
    _simRand = (seed == 0) ? 0x2545F491ul : seed;
    _simIsOpen = false;
    _simIsClosed = false;
    _simIsConnected = false;
    _simInLen = 0;
    _simOutLen = 0;
    _simOutPos = 0;
    _simSubCount = 0;
    _simPktId = 0;
    memset(_simOutstanding, 0, sizeof(_simOutstanding));

    _simCfg.tmpl.name = "sim-tmpl";
    _simCfg.tmpl.requiredParams[0] = "SerialNumber";
    _simCfg.tmpl.thingNamePrefix = "dev-";
    _simCfg.tmpl.thingNameParam = "SerialNumber";
    _simCfg.tmpl.deviceConfigJson = "{\"region\":\"sim\",\"fleet\":\"a\"}";
    _simCfg.tokenLifetime = (SSFPortTick_t)300u * SSF_TICKS_PER_SEC; /* ASSUMED (V02) */
    _simCfg.tokenLen = 256u;
    _simCfg.identity = SSF_AWSPROV_SIM_ID_CLAIM;
    _simCfg.openResult = true;

    /* The CA: a key from the seed, so a run replays; a self-signed certificate */
    for (i = 0; i < sizeof(_simCaPriv); i++) _simCaPriv[i] = (uint8_t)_SSFAWSProvSimRand();
    _simCaPriv[0] &= 0x7Fu;                                   /* Below the P-256 order */
    SSF_ASSERT(SSFECDSAPubKeyFromPrivKey(SSF_EC_CURVE_P256, _simCaPriv, sizeof(_simCaPriv),
                                         _simCaPub, sizeof(_simCaPub), &pubLen));
    SSF_ASSERT(_SSFAWSProvSimIssue(_simCaPub, "SSF Simulated AWS IoT CA", true, _simCaDer,
                                   sizeof(_simCaDer), &_simCaDerLen));

    memset(&_simT, 0, sizeof(_simT));
    _simT.open = _SSFAWSProvSimOpen;
    _simT.pollOpen = _SSFAWSProvSimPollOpen;
    _simT.send = _SSFAWSProvSimSend;
    _simT.recv = _SSFAWSProvSimRecv;
    _simT.shutdown = _SSFAWSProvSimShutdown;
    _simT.close = _SSFAWSProvSimClose;
}

SSFNetTransport_t *SSFAWSProvSimTransport(void)
{
    return &_simT;
}

SSFAWSProvSimConfig_t *SSFAWSProvSimConfig(void)
{
    return &_simCfg;
}

const SSFAWSProvSimStats_t *SSFAWSProvSimStats(void)
{
    return &_simStats;
}

const uint8_t *SSFAWSProvSimCaDer(size_t *derLenOut)
{
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = _simCaDerLen;
    return _simCaDer;
}

void SSFAWSProvSimTask(void)
{
    size_t pos = 0;

    while (_simIsOpen && (_simIsClosed == false) && (_simIsCloseAfterOut == false) &&
           (pos < _simInLen))
    {
        uint8_t b0 = _simIn[pos];
        uint32_t rem = 0;           /* 32-bit: four length bytes overflow a 16-bit size_t */
        uint32_t mul = 1;
        size_t hdr = 1;

        /* Remaining length: at most 4 bytes (2.2.3) */
        for (;;)
        {
            if ((pos + hdr) >= _simInLen) { hdr = 0; break; }
            rem += (uint32_t)(_simIn[pos + hdr] & 0x7Fu) * mul;
            mul <<= 7;
            if ((_simIn[pos + hdr++] & 0x80u) == 0) break;
            if (hdr > 4u)
            {
                _simStats.protocolErrorCount++;
                _SSFAWSProvSimDrop();
                return;
            }
        }
        if ((hdr == 0) || (rem > (uint32_t)(_simInLen - pos - hdr))) break;
        if (_SSFAWSProvSimPacket(b0, &_simIn[pos + hdr], rem) == false)
        {
            /* A malformed or out-of-order packet: AWS closes the connection */
            _simStats.protocolErrorCount++;
            _SSFAWSProvSimDrop();
            return;
        }
        /* A handler may have ended the link, which discards the rest */
        if (_simIsClosed) return;
        pos += hdr + rem;
    }
    if ((pos > 0) && (_simIsClosed == false))
    {
        memmove(_simIn, &_simIn[pos], _simInLen - pos);
        _simInLen -= pos;
    }
}

void SSFAWSProvSimClientBytes(const uint8_t *bytes, size_t len)
{
    size_t sent;

    SSF_REQUIRE(bytes != NULL);

    SSF_ASSERT(_SSFAWSProvSimSend(&_simT, bytes, len, &sent) == SSF_NET_IO_SUCCESS);
}

size_t SSFAWSProvSimServerBytes(uint8_t *buf, size_t size)
{
    size_t got = 0;

    SSF_REQUIRE(buf != NULL);

    (void)_SSFAWSProvSimRecv(&_simT, buf, size, &got);
    return got;
}
#endif /* SSF_AWSPROV_SIM_ENABLE */
