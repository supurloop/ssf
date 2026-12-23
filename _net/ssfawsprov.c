/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfawsprov.c                                                                                  */
/* AWS IoT Core Fleet Provisioning over MQTT (CreateCertificateFromCsr, RegisterThing).          */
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
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL      */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfstr.h"
#include "ssfsha2.h"
#include "ssfpem.h"
#include "ssfjson.h"
#include "ssfsm.h"
#include "ssfcrc32.h"
#include "ssfcrypt.h"
#include "ssfawsprov.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_PT_PREFIX   "$aws/provisioning-templates/"
#define SSF_AWSPROV_PT_REQ      "/provision/json"
#define SSF_AWSPROV_PT_ACCEPTED "/provision/json/accepted"
#define SSF_AWSPROV_PT_REJECTED "/provision/json/rejected"

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c is one of [0-9A-Za-z_-].                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvIsNameChar(char c)
{
    return (((c >= '0') && (c <= '9')) || ((c >= 'A') && (c <= 'Z')) ||
            ((c >= 'a') && (c <= 'z')) || (c == '_') || (c == '-'));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if prefix, name and suffixStr fit in topicStrOut as one NUL-terminated topic.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvBuildTopic(char *topicStrOut, size_t topicStrSize, SSFCStrIn_t nameStr,
                                  size_t nameSize, SSFCStrIn_t suffixStr)
{
    SSF_REQUIRE(topicStrOut != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(suffixStr != NULL);

    if (SSFStrCpy(topicStrOut, topicStrSize, NULL, SSF_AWSPROV_PT_PREFIX,
                  sizeof(SSF_AWSPROV_PT_PREFIX)) == false) return false;
    if (SSFStrCat(topicStrOut, topicStrSize, NULL, nameStr, nameSize) == false) return false;
    return SSFStrCat(topicStrOut, topicStrSize, NULL, suffixStr, SSF_AWSPROV_MAX_TOPIC_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if nameStr is a valid provisioning template name, else false.                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvTemplateNameIsValid(SSFCStrIn_t nameStr, size_t nameSize)
{
    size_t len;
    size_t i;

    SSF_REQUIRE(nameStr != NULL);

    if (SSFStrLen(nameStr, nameSize, &len) == false) return false;
    /* Is the name empty or longer than AWS allows? */
    if ((len < 1u) || (len >= SSF_AWSPROV_TEMPLATE_NAME_SIZE)) return false;
    for (i = 0; i < len; i++)
    {
        if (_SSFAWSProvIsNameChar(nameStr[i]) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the template topics and subscription set are built, else false.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvTopicsInit(SSFAWSProvTopics_t *topicsOut, SSFCStrIn_t templateNameStr,
                          size_t templateNameSize)
{
    bool ok;

    SSF_REQUIRE(topicsOut != NULL);
    SSF_REQUIRE(templateNameStr != NULL);

    if (SSFAWSProvTemplateNameIsValid(templateNameStr, templateNameSize) == false) return false;

    ok = _SSFAWSProvBuildTopic(topicsOut->provReq, sizeof(topicsOut->provReq), templateNameStr,
                               templateNameSize, SSF_AWSPROV_PT_REQ);
    SSF_ENSURE(ok);
    ok = _SSFAWSProvBuildTopic(topicsOut->provAccepted, sizeof(topicsOut->provAccepted),
                               templateNameStr, templateNameSize, SSF_AWSPROV_PT_ACCEPTED);
    SSF_ENSURE(ok);
    ok = _SSFAWSProvBuildTopic(topicsOut->provRejected, sizeof(topicsOut->provRejected),
                               templateNameStr, templateNameSize, SSF_AWSPROV_PT_REJECTED);
    SSF_ENSURE(ok);

    topicsOut->subs[SSF_AWSPROV_SUB_CSR_ACCEPTED].filter = SSF_AWSPROV_TOPIC_CSR_ACCEPTED;
    topicsOut->subs[SSF_AWSPROV_SUB_CSR_REJECTED].filter = SSF_AWSPROV_TOPIC_CSR_REJECTED;
    topicsOut->subs[SSF_AWSPROV_SUB_PROV_ACCEPTED].filter = topicsOut->provAccepted;
    topicsOut->subs[SSF_AWSPROV_SUB_PROV_REJECTED].filter = topicsOut->provRejected;
    topicsOut->subs[SSF_AWSPROV_SUB_CSR_ACCEPTED].qos = SSF_MQTTC_QOS_1;
    topicsOut->subs[SSF_AWSPROV_SUB_CSR_REJECTED].qos = SSF_MQTTC_QOS_1;
    topicsOut->subs[SSF_AWSPROV_SUB_PROV_ACCEPTED].qos = SSF_MQTTC_QOS_1;
    topicsOut->subs[SSF_AWSPROV_SUB_PROV_REJECTED].qos = SSF_MQTTC_QOS_1;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* CreateCertificateFromCsr responses: defines                                                   */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_CERT_LABEL     "CERTIFICATE"
#define SSF_AWSPROV_CERT_ID_LEN    (SSF_AWSPROV_CERT_ID_SIZE - 1u)
#define SSF_AWSPROV_STATUS_LEN     (3u)

/* id-ecPublicKey */
static const uint8_t _SSFAWSProvOidEC[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };

/* --------------------------------------------------------------------------------------------- */
/* Returns true if [a, a + aLen) and [b, b + bLen) do not overlap.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvIsDisjoint(const void *a, size_t aLen, const void *b, size_t bLen)
{
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);

    return ((((uintptr_t)a + aLen) <= (uintptr_t)b) || ((uintptr_t)a >= ((uintptr_t)b + bLen)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if payload is copied to rxBuf with a NUL and is valid JSON, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvRxCopy(const uint8_t *payload, size_t payloadLen, char *rxBuf,
                              size_t rxBufSize)
{
    size_t i;

    SSF_REQUIRE(payload != NULL);
    SSF_REQUIRE(rxBuf != NULL);

    if (payloadLen >= rxBufSize) return false;
    for (i = 0; i < payloadLen; i++)
    {
        if (payload[i] == 0u) return false;
        rxBuf[i] = (char)payload[i];
    }
    rxBuf[payloadLen] = 0;
    return SSFJsonIsValid(rxBuf);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets pathOut to the single top-level member keyStr.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvPath(SSFGPath_t *pathOut, size_t pathSize, const char *keyStr)
{
    SSF_REQUIRE(pathOut != NULL);
    SSF_REQUIRE(pathSize == (sizeof(SSFGPath_t) * (SSF_JSON_CONFIG_MAX_IN_DEPTH + 1u)));
    SSF_REQUIRE(keyStr != NULL);

    memset((void *)pathOut, 0, pathSize);
    SSF_GPATH_SET_KEY(pathOut[0], keyStr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the span of top-level string member keyStr, quotes excluded.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvStrSpan(const char *jsStr, const char *keyStr, size_t *startOut,
                               size_t *lenOut)
{
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFJsonType_t jt;
    size_t index;
    size_t start;
    size_t end;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(keyStr != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(lenOut != NULL);

    _SSFAWSProvPath(path, sizeof(path), keyStr);
    if (SSFJsonMessage(jsStr, &index, &start, &end, path, 0, &jt) == false) return false;
    if (jt != SSF_JSON_TYPE_STRING) return false;
    SSF_ASSERT(end > start);
    *startOut = start + 1u;
    *lenOut = (end - start) - 1u;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str[0..len) is lowercase hexadecimal.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvIsLowerHex(const char *str, size_t len)
{
    size_t i;

    SSF_REQUIRE(str != NULL);

    for (i = 0; i < len; i++)
    {
        /* Is it outside 0-9 and a-f? */
        if (((str[i] < '0') || (str[i] > '9')) && ((str[i] < 'a') || (str[i] > 'f')))
        {
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the certificate is on curve and its public key equals pubKey.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvCertKeyIs(const SSFX509Cert_t *cert, SSFECCurve_t curve,
                                 const uint8_t *pubKey, size_t pubKeyLen)
{
    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(pubKey != NULL);

    /* Is the device key on P-384? */
    if (curve == SSF_EC_CURVE_P384)
    {
        /* Yes, the certificate's key must be too */
        if (SSFX509KeyAlg(cert, NULL) != SSF_X509_KEY_ALG_P384) return false;
    }
    else
    {
        /* No, the certificate's key must be on P-256 */
        if (SSFX509KeyAlg(cert, NULL) != SSF_X509_KEY_ALG_P256) return false;
    }
    /* Is its algorithm other than id-ecPublicKey? */
    if ((cert->pubKeyAlgOidRawLen != sizeof(_SSFAWSProvOidEC)) ||
        (memcmp(cert->pubKeyAlgOidRaw, _SSFAWSProvOidEC, sizeof(_SSFAWSProvOidEC)) != 0))
    {
        return false;
    }
    /* Is the key not whole bytes, or of another length? */
    if ((cert->pubKeyUnusedBits != 0u) || (cert->pubKeyLen != pubKeyLen)) return false;
    return (memcmp(cert->pubKey, pubKey, pubKeyLen) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the accepted fields are taken from rxBuf into acceptedOut, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvCsrAcceptedFields(char *rxBuf, size_t rxBufSize, size_t payloadLen,
                                         SSFECCurve_t curve, const uint8_t *pubKey,
                                         size_t pubKeyLen, SSFAWSProvCsrAccepted_t *acceptedOut)
{
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFPEMResult_t pr;
    const char *label;
    char *pemStr;
    size_t labelLen;
    size_t pemSize;
    size_t pemLen;
    size_t start;
    size_t len;
    size_t pos;

    SSF_REQUIRE(rxBuf != NULL);
    SSF_REQUIRE(payloadLen < rxBufSize);
    SSF_REQUIRE(pubKey != NULL);
    SSF_REQUIRE(acceptedOut != NULL);

    /* certificateId */
    if (_SSFAWSProvStrSpan(rxBuf, "certificateId", &start, &len) == false) return false;
    /* Is it other than exactly 64 lowercase hex characters? */
    if ((len != SSF_AWSPROV_CERT_ID_LEN) || (_SSFAWSProvIsLowerHex(&rxBuf[start], len) == false))
    {
        return false;
    }
    memcpy(acceptedOut->certificateId, &rxBuf[start], len);
    acceptedOut->certificateId[len] = 0;

    /* certificateOwnershipToken: kept as its raw escaped JSON text */
    if (_SSFAWSProvStrSpan(rxBuf, "certificateOwnershipToken", &start, &len) == false)
    {
        return false;
    }
    /* Is the token empty or too long to keep? */
    if ((len == 0u) || (len >= sizeof(acceptedOut->token))) return false;
    memcpy(acceptedOut->token, &rxBuf[start], len);
    acceptedOut->token[len] = 0;
    acceptedOut->tokenLen = len;

    /* certificatePem: unescaped into rxBuf after the payload, one CERTIFICATE block */
    pemStr = &rxBuf[payloadLen + 1u];
    pemSize = rxBufSize - (payloadLen + 1u);
    if (pemSize == 0u) return false;
    _SSFAWSProvPath(path, sizeof(path), "certificatePem");
    if (SSFJsonGetString(rxBuf, path, pemStr, pemSize, &pemLen) == false) return false;
    pos = 0;
    pr = SSFPEMDecodeNext(pemStr, pemLen, &pos, &label, &labelLen, acceptedOut->certDer,
                          sizeof(acceptedOut->certDer), &acceptedOut->certDerLen);
    if (pr != SSF_PEM_BLOCK) return false;
    if (SSFPEMLabelIs(label, labelLen, SSF_AWSPROV_CERT_LABEL) == false) return false;
    if (SSFPEMDecodeNext(pemStr, pemLen, &pos, &label, &labelLen, NULL, 0, &len) !=
        SSF_PEM_END) return false;

    /* The certificate parses and holds the device public key */
    if (SSFX509Parse(acceptedOut->certDer, (uint32_t)acceptedOut->certDerLen,
                     &acceptedOut->cert) == false) return false;
    return _SSFAWSProvCertKeyIs(&acceptedOut->cert, curve, pubKey, pubKeyLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a CreateCertificateFromCsr accepted response is parsed into acceptedOut.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvParseCsrAccepted(const uint8_t *payload, size_t payloadLen, char *rxBuf,
                                size_t rxBufSize, SSFECCurve_t curve, const uint8_t *pubKey,
                                size_t pubKeyLen, SSFAWSProvCsrAccepted_t *acceptedOut)
{
    const SSFECCurveParams_t *c;
    bool ok = false;

    SSF_REQUIRE(payload != NULL);
    SSF_REQUIRE(rxBuf != NULL);
    SSF_REQUIRE(rxBufSize > 0u);
    SSF_REQUIRE(pubKey != NULL);
    SSF_REQUIRE(acceptedOut != NULL);
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(payload, payloadLen, rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(payload, payloadLen, acceptedOut, sizeof(*acceptedOut)));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(rxBuf, rxBufSize, acceptedOut, sizeof(*acceptedOut)));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(pubKey, pubKeyLen, rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(pubKey, pubKeyLen, acceptedOut, sizeof(*acceptedOut)));
    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));

    memset(acceptedOut, 0, sizeof(*acceptedOut));
    c = SSFECGetCurveParams(curve);
    /* Is the curve built? */
    if (c != NULL)
    {
        /* Yes, parse the copy */
        SSF_REQUIRE(pubKeyLen == (1u + (2u * (size_t)c->bytes)));
        ok = (_SSFAWSProvRxCopy(payload, payloadLen, rxBuf, rxBufSize) &&
              _SSFAWSProvCsrAcceptedFields(rxBuf, rxBufSize, payloadLen, curve, pubKey, pubKeyLen,
                                           acceptedOut));
    }
    SSFCryptSecureZero(rxBuf, rxBufSize);
    /* Did any step fail? */
    if (ok == false)
    {
        /* Yes, leave nothing behind, the token included */
        SSFCryptSecureZero(acceptedOut, sizeof(*acceptedOut));
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* RegisterThing request and response: defines and types                                         */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_TOKEN_KEY  "certificateOwnershipToken"
#define SSF_AWSPROV_EMPTY_CFG  "{}"

typedef struct
{
    const char *tokenStr;
    size_t tokenLen;
    const SSFAWSProvParam_t *params;
    size_t count;
} _SSFAWSProvRegReq_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no byte of str is 0x80 or above.                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvIsAscii(const char *str)
{
    SSF_REQUIRE(str != NULL);

    while (*str != 0)
    {
        if ((uint8_t)*str >= 0x80u) return false;
        str++;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the parameters object members fit in jsStrOut, else false.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvRegParamsFn(char *jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                                   void *ctx)
{
    const _SSFAWSProvRegReq_t *r = (const _SSFAWSProvRegReq_t *)ctx;
    bool comma = false;
    size_t i;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(r != NULL);

    for (i = 0; i < r->count; i++)
    {
        if (SSFJsonPrintLabel(jsStrOut, jsStrSize, start, &start, r->params[i].keyStr,
                              &comma) == false)
        {
            return false;
        }
        if (SSFJsonPrintString(jsStrOut, jsStrSize, start, &start, r->params[i].valueStr,
                               NULL) == false)
        {
            return false;
        }
    }
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the request members, the token written as is, fit in jsStrOut, else false.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvRegFn(char *jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                             void *ctx)
{
    const _SSFAWSProvRegReq_t *r = (const _SSFAWSProvRegReq_t *)ctx;
    bool comma = true;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(r != NULL);

    if (SSFJsonPrintLabel(jsStrOut, jsStrSize, start, &start, SSF_AWSPROV_TOKEN_KEY, NULL) == false)
    {
        return false;
    }
    /* Is there too little room for the token and its quotes? */
    if (((jsStrSize - start) < 2u) || (r->tokenLen > ((jsStrSize - start) - 2u))) return false;
    jsStrOut[start] = '"';
    memcpy(&jsStrOut[start + 1u], r->tokenStr, r->tokenLen);
    start += r->tokenLen + 1u;
    jsStrOut[start] = '"';
    start++;
    /* Are there template parameters? */
    if (r->count > 0u)
    {
        /* Yes, add the parameters object */
        if (SSFJsonPrintLabel(jsStrOut, jsStrSize, start, &start, "parameters", &comma) == false)
        {
            return false;
        }
        if (SSFJsonPrintObject(jsStrOut, jsStrSize, start, &start, _SSFAWSProvRegParamsFn,
                               (void *)r, NULL) == false) return false;
    }
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no parameter string starts inside [buf, buf + bufSize).                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvParamsOutside(const SSFAWSProvParam_t *paramsOpt, size_t paramCount,
                                     const void *buf, size_t bufSize)
{
    size_t i;

    SSF_REQUIRE((paramsOpt != NULL) || (paramCount == 0u));
    SSF_REQUIRE(buf != NULL);

    for (i = 0; i < paramCount; i++)
    {
        /* Does the key or the value overlap buf? */
        if ((_SSFAWSProvIsDisjoint(paramsOpt[i].keyStr, (strlen(paramsOpt[i].keyStr) + 1u), buf,
                                   bufSize) == false) ||
            (_SSFAWSProvIsDisjoint(paramsOpt[i].valueStr, (strlen(paramsOpt[i].valueStr) + 1u),
                                   buf, bufSize) == false))
        {
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the RegisterThing request JSON is built in reqStrOut, else false.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvBuildRegisterRequest(const char *tokenStr, size_t tokenLen,
                                    const SSFAWSProvParam_t *paramsOpt, size_t paramCount,
                                    char *reqStrOut, size_t reqStrSize, size_t *reqStrLenOut)
{
    _SSFAWSProvRegReq_t r;
    size_t end;
    size_t start;
    size_t len;
    size_t i;
    bool ok = false;

    SSF_REQUIRE(tokenStr != NULL);
    SSF_REQUIRE(tokenLen > 0u);
    SSF_REQUIRE((paramsOpt != NULL) || (paramCount == 0u));
    SSF_REQUIRE(reqStrOut != NULL);
    SSF_REQUIRE(reqStrSize > 0u);
    SSF_REQUIRE(reqStrLenOut != NULL);
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(tokenStr, tokenLen, reqStrOut, reqStrSize));
    SSF_REQUIRE((paramCount == 0u) ||
                _SSFAWSProvIsDisjoint(paramsOpt, (paramCount * sizeof(*paramsOpt)), reqStrOut,
                                      reqStrSize));
    for (i = 0; i < paramCount; i++)
    {
        SSF_REQUIRE(paramsOpt[i].keyStr != NULL);
        SSF_REQUIRE(paramsOpt[i].valueStr != NULL);
    }
    SSF_REQUIRE(_SSFAWSProvParamsOutside(paramsOpt, paramCount, reqStrOut, reqStrSize));

    *reqStrLenOut = 0;
    reqStrOut[0] = 0;
    for (i = 0; i < tokenLen; i++)
    {
        if ((uint8_t)tokenStr[i] < 0x20u) goto done;
    }
    for (i = 0; i < paramCount; i++)
    {
        /* Is the key or the value not ASCII? */
        if ((_SSFAWSProvIsAscii(paramsOpt[i].keyStr) == false) ||
            (_SSFAWSProvIsAscii(paramsOpt[i].valueStr) == false)) goto done;
    }
    r.tokenStr = tokenStr;
    r.tokenLen = tokenLen;
    r.params = paramsOpt;
    r.count = paramCount;
    if (SSFJsonPrintObject(reqStrOut, reqStrSize, 0, &end, _SSFAWSProvRegFn, &r, NULL) == false)
    {
        goto done;
    }

    /* The result must be valid JSON with a token member */
    if (_SSFAWSProvStrSpan(reqStrOut, SSF_AWSPROV_TOKEN_KEY, &start, &len) == false) goto done;
    /* Is the member not exactly tokenStr? */
    if ((len != tokenLen) || (memcmp(&reqStrOut[start], tokenStr, tokenLen) != 0)) goto done;
    *reqStrLenOut = end;
    ok = true;

done:
    /* Did any step fail? */
    if (ok == false)
    {
        /* Yes, leave nothing of the token behind */
        SSFCryptSecureZero(reqStrOut, reqStrSize);
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every character of str[0..len) is one of [a-zA-Z0-9:_-].                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvIsThingName(const char *str, size_t len)
{
    size_t i;
    char c;

    SSF_REQUIRE(str != NULL);

    for (i = 0; i < len; i++)
    {
        c = str[i];
        /* Is it outside [a-zA-Z0-9:_-]? */
        if (((c < 'a') || (c > 'z')) && ((c < 'A') || (c > 'Z')) && ((c < '0') || (c > '9')) &&
            (c != ':') && (c != '_') && (c != '-')) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the RegisterThing accepted fields are taken from rxBuf, else false.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvRegAcceptedFields(const char *rxBuf, char *thingNameOut,
                                         size_t thingNameSize, char *cfgOutOpt, size_t cfgSize,
                                         size_t *cfgLenOutOpt)
{
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFJsonType_t jt;
    size_t index;
    size_t start;
    size_t end;
    size_t len;

    SSF_REQUIRE(rxBuf != NULL);
    SSF_REQUIRE(thingNameOut != NULL);

    /* thingName: raw characters of [a-zA-Z0-9:_-], so no escapes */
    if (_SSFAWSProvStrSpan(rxBuf, "thingName", &start, &len) == false) return false;
    /* Is it empty or too long? */
    if ((len == 0u) || (len >= SSF_AWSPROV_CONFIG_THING_NAME_SIZE) || (len >= thingNameSize))
    {
        return false;
    }
    if (_SSFAWSProvIsThingName(&rxBuf[start], len) == false) return false;
    memcpy(thingNameOut, &rxBuf[start], len);
    thingNameOut[len] = 0;

    /* deviceConfiguration: an object, or "{}" when absent */
    _SSFAWSProvPath(path, sizeof(path), "deviceConfiguration");
    if (SSFJsonMessage(rxBuf, &index, &start, &end, path, 0, &jt) == false) return false;
    /* Is deviceConfiguration present? */
    if (jt != SSF_JSON_TYPE_ERROR)
    {
        /* Yes, it must be an object */
        if (jt != SSF_JSON_TYPE_OBJECT) return false;
        len = (end - start) + 1u;
    }
    else
    {
        /* No, an empty object */
        rxBuf = SSF_AWSPROV_EMPTY_CFG;
        start = 0;
        len = sizeof(SSF_AWSPROV_EMPTY_CFG) - 1u;
    }
    if (cfgOutOpt == NULL) return true;
    if (len >= cfgSize) return false;
    memcpy(cfgOutOpt, &rxBuf[start], len);
    cfgOutOpt[len] = 0;
    if (cfgLenOutOpt != NULL) *cfgLenOutOpt = len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a RegisterThing accepted response gives thingName and the configuration.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvParseRegisterAccepted(const uint8_t *payload, size_t payloadLen, char *rxBuf,
                                     size_t rxBufSize, char *thingNameOut, size_t thingNameSize,
                                     char *cfgOutOpt, size_t cfgSize, size_t *cfgLenOutOpt)
{
    bool ok;

    SSF_REQUIRE(payload != NULL);
    SSF_REQUIRE(rxBuf != NULL);
    SSF_REQUIRE(rxBufSize > 0u);
    SSF_REQUIRE(thingNameOut != NULL);
    SSF_REQUIRE(thingNameSize >= 2u);
    SSF_REQUIRE((cfgOutOpt == NULL) || (cfgSize > 0u));
    SSF_REQUIRE((cfgOutOpt != NULL) || (cfgLenOutOpt == NULL));
    SSF_REQUIRE((cfgLenOutOpt == NULL) ||
                _SSFAWSProvIsDisjoint(cfgLenOutOpt, sizeof(*cfgLenOutOpt), rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(payload, payloadLen, rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(thingNameOut, thingNameSize, rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(thingNameOut, thingNameSize, payload, payloadLen));
    SSF_REQUIRE((cfgOutOpt == NULL) || _SSFAWSProvIsDisjoint(cfgOutOpt, cfgSize, rxBuf, rxBufSize));
    SSF_REQUIRE((cfgOutOpt == NULL) ||
                _SSFAWSProvIsDisjoint(cfgOutOpt, cfgSize, payload, payloadLen));
    SSF_REQUIRE((cfgOutOpt == NULL) ||
                _SSFAWSProvIsDisjoint(cfgOutOpt, cfgSize, thingNameOut, thingNameSize));

    if (cfgLenOutOpt != NULL) *cfgLenOutOpt = 0;
    ok = (_SSFAWSProvRxCopy(payload, payloadLen, rxBuf, rxBufSize) &&
          _SSFAWSProvRegAcceptedFields(rxBuf, thingNameOut, thingNameSize, cfgOutOpt, cfgSize,
                                       cfgLenOutOpt));
    SSFCryptSecureZero(rxBuf, rxBufSize);
    /* Did any step fail? */
    if (ok == false)
    {
        /* Yes, every output zeroed */
        memset(thingNameOut, 0, thingNameSize);
        if (cfgOutOpt != NULL) memset(cfgOutOpt, 0, cfgSize);
        if (cfgLenOutOpt != NULL) *cfgLenOutOpt = 0;
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Replaces every byte of strInOut[0..strLen) outside 0x20..0x7E with a question mark.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSanitize(char *strInOut, size_t strLen)
{
    size_t i;

    SSF_REQUIRE(strInOut != NULL);

    for (i = 0; i < strLen; i++)
    {
        /* Is it not printable ASCII? */
        if (((uint8_t)strInOut[i] < 0x20u) || ((uint8_t)strInOut[i] > 0x7Eu)) strInOut[i] = '?';
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the rejected fields are taken from rxBuf, else false.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvRejectedFields(const char *rxBuf, uint16_t *statusCodeOut,
                                      char *errorCodeOut, size_t errorCodeSize,
                                      char *errorMessageOut, size_t errorMessageSize)
{
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFJsonType_t jt;
    size_t index;
    size_t start;
    size_t end;
    size_t len;
    const char *d;

    SSF_REQUIRE(rxBuf != NULL);
    SSF_REQUIRE(statusCodeOut != NULL);
    SSF_REQUIRE(errorCodeOut != NULL);
    SSF_REQUIRE(errorCodeSize > 0u);
    SSF_REQUIRE(errorMessageOut != NULL);
    SSF_REQUIRE(errorMessageSize > 0u);

    /* statusCode */
    _SSFAWSProvPath(path, sizeof(path), "statusCode");
    if (SSFJsonMessage(rxBuf, &index, &start, &end, path, 0, &jt) == false) return false;
    /* Is it other than a number of exactly three characters? */
    if ((jt != SSF_JSON_TYPE_NUMBER) || (((end - start) + 1u) != SSF_AWSPROV_STATUS_LEN))
    {
        return false;
    }
    d = &rxBuf[start];
    /* Is it outside 100..599, or written with a sign, fraction or exponent? */
    if ((d[0] < '1') || (d[0] > '5') || (d[1] < '0') || (d[1] > '9') || (d[2] < '0') ||
        (d[2] > '9')) return false;

    /* errorCode: a string that must fit */
    _SSFAWSProvPath(path, sizeof(path), "errorCode");
    if (SSFJsonGetString(rxBuf, path, errorCodeOut, errorCodeSize, &len) == false) return false;
    _SSFAWSProvSanitize(errorCodeOut, len);

    /* errorMessage: optional, as much as fits; a cut escape leaves zeros, sanitized below */
    memset(errorMessageOut, 0, errorMessageSize);
    _SSFAWSProvPath(path, sizeof(path), "errorMessage");
    len = 0;
    (void)SSFJsonGetString(rxBuf, path, errorMessageOut, errorMessageSize, &len);
    SSF_ASSERT(len < errorMessageSize);
    errorMessageOut[len] = 0;
    _SSFAWSProvSanitize(errorMessageOut, len);
    *statusCodeOut = (uint16_t)((((uint16_t)(d[0] - '0')) * 100u) +
                                (((uint16_t)(d[1] - '0')) * 10u) + ((uint16_t)(d[2] - '0')));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a rejected response is parsed: statusCode, errorCode, errorMessage.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvParseRejected(const uint8_t *payload, size_t payloadLen, char *rxBuf,
                             size_t rxBufSize, uint16_t *statusCodeOut, char *errorCodeOut,
                             size_t errorCodeSize, char *errorMessageOut,
                             size_t errorMessageSize)
{
    bool ok;

    SSF_REQUIRE(payload != NULL);
    SSF_REQUIRE(rxBuf != NULL);
    SSF_REQUIRE(rxBufSize > 0u);
    SSF_REQUIRE(statusCodeOut != NULL);
    SSF_REQUIRE(errorCodeOut != NULL);
    SSF_REQUIRE(errorCodeSize > 0u);
    SSF_REQUIRE(errorMessageOut != NULL);
    SSF_REQUIRE(errorMessageSize > 0u);
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(payload, payloadLen, rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(errorCodeOut, errorCodeSize, rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(errorMessageOut, errorMessageSize, rxBuf, rxBufSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(errorCodeOut, errorCodeSize, errorMessageOut,
                                      errorMessageSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(payload, payloadLen, errorCodeOut, errorCodeSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(payload, payloadLen, errorMessageOut, errorMessageSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(payload, payloadLen, statusCodeOut,
                                      sizeof(*statusCodeOut)));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(statusCodeOut, sizeof(*statusCodeOut), rxBuf, rxBufSize));

    *statusCodeOut = 0;
    errorCodeOut[0] = 0;
    errorMessageOut[0] = 0;
    ok = (_SSFAWSProvRxCopy(payload, payloadLen, rxBuf, rxBufSize) &&
          _SSFAWSProvRejectedFields(rxBuf, statusCodeOut, errorCodeOut, errorCodeSize,
                                    errorMessageOut, errorMessageSize));
    memset(rxBuf, 0, rxBufSize);
    /* Did any step fail? */
    if (ok == false)
    {
        /* Yes, all outputs empty */
        memset(errorCodeOut, 0, errorCodeSize);
        memset(errorMessageOut, 0, errorMessageSize);
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a rejected statusCode may clear on retry (429, 500..599), else false.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvIsRetryable(uint16_t statusCode)
{
    return ((statusCode == 429u) || ((statusCode >= 500u) && (statusCode <= 599u)));
}

#if SSF_ECDSA_CONFIG_ENABLE_SIGN == 1
/* --------------------------------------------------------------------------------------------- */
/* CreateCertificateFromCsr request: defines and data                                            */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_CSR_LABEL          "CERTIFICATE REQUEST"
#define SSF_AWSPROV_CSR_LABEL_LEN      (sizeof(SSF_AWSPROV_CSR_LABEL) - 1u)
#define SSF_AWSPROV_CSR_KEY            "certificateSigningRequest"
#define SSF_AWSPROV_CSR_JSON_OVERHEAD  (sizeof("{\"" SSF_AWSPROV_CSR_KEY "\":\"\"}"))
#define SSF_AWSPROV_PEM_FIXED_LINES    (2u)
#define SSF_AWSPROV_SIG_MAX_LEN(bytes) (8u + (2u * (size_t)(bytes)))

#if (SSF_X509_CONFIG_MAX_CERT_SIZE * 3u) >= SIZE_MAX
#error SSF_X509_CONFIG_MAX_CERT_SIZE is too large for this size_t to hold the CSR request sizes.
#endif

#define SSF_AWSPROV_MEASURE_SIZE \
    ((SSF_ECDSA_MAX_SIG_SIZE > SSF_ECDSA_MAX_PUB_KEY_SIZE) ? SSF_ECDSA_MAX_SIG_SIZE : \
     SSF_ECDSA_MAX_PUB_KEY_SIZE)

/* Stand-in public key and signature for measuring; only their lengths matter */
static const uint8_t _SSFAWSProvMeasure[SSF_AWSPROV_MEASURE_SIZE] = { 0 };
#if SSF_EC_CONFIG_ENABLE_P256 == 1
static const uint8_t _SSFAWSProvOidP256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const uint8_t _SSFAWSProvOidSHA256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
static const uint8_t _SSFAWSProvOidP384[] = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
static const uint8_t _SSFAWSProvOidSHA384[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

/* --------------------------------------------------------------------------------------------- */
/* Fills paramsOut with the CSR parameters of a built curve for pub.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvCsrParams(SSFECCurve_t curve, const SSFX509GenName_t *subjectOpt,
                                 const uint8_t *pub, size_t pubLen, SSFX509CSRParams_t *paramsOut)
{
    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(paramsOut != NULL);

    memset(paramsOut, 0, sizeof(*paramsOut));
    if (subjectOpt != NULL) paramsOut->subject = *subjectOpt;
    paramsOut->pubKeyAlgOidRaw = _SSFAWSProvOidEC;
    paramsOut->pubKeyAlgOidRawLen = (uint32_t)sizeof(_SSFAWSProvOidEC);
    paramsOut->pubKey = pub;
    paramsOut->pubKeyLen = (uint32_t)pubLen;
    switch (curve)
    {
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    case SSF_EC_CURVE_P256:
        paramsOut->ecCurveOidRaw = _SSFAWSProvOidP256;
        paramsOut->ecCurveOidRawLen = (uint32_t)sizeof(_SSFAWSProvOidP256);
        paramsOut->sigAlgOidRaw = _SSFAWSProvOidSHA256;
        paramsOut->sigAlgOidRawLen = (uint32_t)sizeof(_SSFAWSProvOidSHA256);
        break;
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    case SSF_EC_CURVE_P384:
        paramsOut->ecCurveOidRaw = _SSFAWSProvOidP384;
        paramsOut->ecCurveOidRawLen = (uint32_t)sizeof(_SSFAWSProvOidP384);
        paramsOut->sigAlgOidRaw = _SSFAWSProvOidSHA384;
        paramsOut->sigAlgOidRawLen = (uint32_t)sizeof(_SSFAWSProvOidSHA384);
        break;
#endif /* SSF_EC_CONFIG_ENABLE_P384 */
    default: SSF_ERROR(); break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no subject string starts inside [buf, buf + bufSize).                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvSubjectOutside(const SSFX509GenName_t *subjectOpt, const void *buf,
                                      size_t bufSize)
{
    const char *f[6];
    size_t i;

    SSF_REQUIRE(buf != NULL);

    if (subjectOpt == NULL) return true;
    f[0] = subjectOpt->cn;
    f[1] = subjectOpt->o;
    f[2] = subjectOpt->ou;
    f[3] = subjectOpt->c;
    f[4] = subjectOpt->st;
    f[5] = subjectOpt->l;
    for (i = 0; i < (sizeof(f) / sizeof(f[0])); i++)
    {
        /* Is the string given and does it start inside buf? */
        if ((f[i] != NULL) && (_SSFAWSProvIsDisjoint(f[i], 1u, buf, bufSize) == false))
        {
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the scratch size (DER then PEM with NUL) needed for a CSR of derLen bytes.            */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFAWSProvCsrScratchSize(size_t derLen)
{
    return (derLen + SSF_PEM_ENCODE_SIZE(SSF_AWSPROV_CSR_LABEL_LEN, derLen));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the JSON size with NUL for a CSR of derLen bytes; each PEM newline adds one byte.     */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFAWSProvCsrOutSize(size_t derLen)
{
    return (SSF_AWSPROV_CSR_JSON_OVERHEAD +
            (SSF_PEM_ENCODE_SIZE(SSF_AWSPROV_CSR_LABEL_LEN, derLen) - 1u) +
            SSF_AWSPROV_PEM_FIXED_LINES + ((derLen + 47u) / 48u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the request object member fits in jsStrOut, else false.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvCsrJsonFn(char *jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                                 void *ctx)
{
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(ctx != NULL);

    if (SSFJsonPrintLabel(jsStrOut, jsStrSize, start, &start, SSF_AWSPROV_CSR_KEY, NULL) == false)
    {
        return false;
    }
    return SSFJsonPrintString(jsStrOut, jsStrSize, start, endOut, (const char *)ctx, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the scratch and reqStrOut size bounds of a CSR request, else false.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvCsrRequestSizes(SSFECCurve_t curve, const SSFX509GenName_t *subjectOpt,
                               size_t *scratchSizeOut, size_t *reqStrSizeOut)
{
    const SSFECCurveParams_t *c;
    SSFX509CSRParams_t p;
    uint32_t derLen;

    SSF_REQUIRE(scratchSizeOut != NULL);
    SSF_REQUIRE(reqStrSizeOut != NULL);

    *scratchSizeOut = 0;
    *reqStrSizeOut = 0;
    c = SSFECGetCurveParams(curve);
    if (c == NULL) return false;
    SSF_ASSERT(SSF_AWSPROV_SIG_MAX_LEN(c->bytes) <= sizeof(_SSFAWSProvMeasure));
    SSF_ASSERT((1u + (2u * (size_t)c->bytes)) <= sizeof(_SSFAWSProvMeasure));
    _SSFAWSProvCsrParams(curve, subjectOpt, _SSFAWSProvMeasure, (1u + (2u * (size_t)c->bytes)),
                         &p);
    if (SSFX509EncodeCSR(NULL, 0, &p, _SSFAWSProvMeasure,
                         (uint32_t)SSF_AWSPROV_SIG_MAX_LEN(c->bytes),
                         &derLen) == false) return false;
    *scratchSizeOut = _SSFAWSProvCsrScratchSize(derLen);
    *reqStrSizeOut = _SSFAWSProvCsrOutSize(derLen);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the CreateCertificateFromCsr request JSON is built in reqStrOut, else false.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvBuildCsrRequest(SSFECCurve_t curve, const uint8_t *privKey, size_t privKeyLen,
                               const SSFX509GenName_t *subjectOpt, uint8_t *scratch,
                               size_t scratchSize, char *reqStrOut, size_t reqStrSize,
                               size_t *reqStrLenOut)
{
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    uint8_t hash[SSF_SHA2_384_BYTE_SIZE];
    const SSFECCurveParams_t *c;
    SSFX509CSRParams_t p;
    uint32_t scratch32;
    uint32_t criLen;
    uint32_t derLen;
    size_t pubLen;
    size_t sigLen;
    size_t hashLen;
    size_t pemLen;
    size_t end;
    bool ok = false;

    SSF_REQUIRE(privKey != NULL);
    SSF_REQUIRE(scratch != NULL);
    SSF_REQUIRE(reqStrOut != NULL);
    SSF_REQUIRE(reqStrSize > 0u);
    SSF_REQUIRE(reqStrLenOut != NULL);
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(reqStrOut, reqStrSize, scratch, scratchSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(privKey, privKeyLen, scratch, scratchSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(privKey, privKeyLen, reqStrOut, reqStrSize));
    SSF_REQUIRE(_SSFAWSProvSubjectOutside(subjectOpt, scratch, scratchSize));
    SSF_REQUIRE(_SSFAWSProvSubjectOutside(subjectOpt, reqStrOut, reqStrSize));

    *reqStrLenOut = 0;
    reqStrOut[0] = 0;
#if SIZE_MAX > UINT32_MAX
    scratch32 = (scratchSize > UINT32_MAX) ? UINT32_MAX : (uint32_t)scratchSize;
#else
    scratch32 = (uint32_t)scratchSize;
#endif

    c = SSFECGetCurveParams(curve);
    if (c == NULL) goto done;
    if (privKeyLen != c->bytes) goto done;
    if (SSFECDSAPubKeyFromPrivKey(curve, privKey, privKeyLen, pub, sizeof(pub), &pubLen) == false)
    {
        goto done;
    }
    _SSFAWSProvCsrParams(curve, subjectOpt, pub, pubLen, &p);

    /* Sign the CertificationRequestInfo with the curve's hash */
    if (SSFX509EncodeCSRInfo(scratch, scratch32, &p, &criLen) == false) goto done;
    /* Is the curve P-384? */
    if (curve == SSF_EC_CURVE_P384)
    {
        /* Yes, ecdsa-with-SHA384 */
        hashLen = SSF_SHA2_384_BYTE_SIZE;
        SSFSHA384(scratch, criLen, hash, (uint32_t)hashLen);
    }
    else
    {
        /* No, ecdsa-with-SHA256 */
        hashLen = SSF_SHA2_256_BYTE_SIZE;
        SSFSHA256(scratch, criLen, hash, (uint32_t)hashLen);
    }
    if (SSFECDSASign(curve, privKey, privKeyLen, hash, hashLen, sig, sizeof(sig), &sigLen) ==
        false) goto done;

    /* DER at the start of scratch, its PEM right after it, then the JSON in reqStrOut */
    if (SSFX509EncodeCSR(scratch, scratch32, &p, sig, (uint32_t)sigLen, &derLen) == false)
    {
        goto done;
    }
    if (SSFPEMEncode(SSF_AWSPROV_CSR_LABEL, scratch, derLen, (char *)&scratch[derLen],
                     (scratchSize - derLen), &pemLen) == false) goto done;
    if (SSFJsonPrintObject(reqStrOut, reqStrSize, 0, &end, _SSFAWSProvCsrJsonFn,
                           (void *)&scratch[derLen], NULL) == false) goto done;
    *reqStrLenOut = end;
    ok = true;

done:
    /* Did any step fail? */
    if (ok == false)
    {
        /* Yes, leave an empty string */
        reqStrOut[0] = 0;
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Provisioning state machine                                                                    */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_INIT_MAGIC (0x41575350ul)

/* Largest timeout option: ssfsm adds it to the current tick without an overflow check */
#define SSF_AWSPROV_MAX_TICKS (((SSFPortTick_t)1u) << 62)

/* work.step */
#define SSF_AWSPROV_STEP_CSR (0u)
#define SSF_AWSPROV_STEP_REG (1u)

/* work.response: what the rx callback stored for the state machine */
#define SSF_AWSPROV_RSP_NONE     (0u)
#define SSF_AWSPROV_RSP_ACCEPTED (1u)
#define SSF_AWSPROV_RSP_REJECTED (2u)
#define SSF_AWSPROV_RSP_BAD      (3u)

/* work.lastFail: why the last try failed */
#define SSF_AWSPROV_FAIL_NONE     (0u)
#define SSF_AWSPROV_FAIL_TIMEOUT  (1u)
#define SSF_AWSPROV_FAIL_REJECTED (2u)
#define SSF_AWSPROV_FAIL_CONNECT  (3u)
#define SSF_AWSPROV_FAIL_BAD      (4u)
#define SSF_AWSPROV_FAIL_TX       (5u)

typedef struct
{
    SSFAWSProvWork_t *work;
    SSFAWSProvDoneFn_t doneFn;
    void *doneCtx;
    SSFMQTTCEventFn_t appEventFn;
    void *appEventCtx;
    SSFSMHandler_t state;         /* Current state; ssfsm has no self transition, see Go */
    uint32_t magic;
    bool isStarted;
} SSFAWSProv_t;

static SSFAWSProv_t _awsprov;

static void _SSFAWSProvStateIdle(SSFSMEventId_t eid, const SSFSMData_t *data,
                                 SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFAWSProvSuperActive(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFAWSProvStateWaitReady(SSFSMEventId_t eid, const SSFSMData_t *data,
                                      SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFAWSProvStateSent(SSFSMEventId_t eid, const SSFSMData_t *data,
                                 SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFAWSProvStateBackoff(SSFSMEventId_t eid, const SSFSMData_t *data,
                                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFAWSProvOnResponse(void);

/* --------------------------------------------------------------------------------------------- */
/* Calls the done callback with the outcome, then wipes the work set and stops ssfmqttc.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvFinish(SSFAWSProvReason_t reason)
{
    SSFAWSProvWork_t *w = _awsprov.work;
    SSFAWSProvResult_t r;

    SSF_REQUIRE((reason > SSF_AWSPROV_REASON_MIN) && (reason < SSF_AWSPROV_REASON_MAX));
    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(_awsprov.isStarted);

    memset(&r, 0, sizeof(r));
    r.reason = reason;
    r.statusCode = w->statusCode;
    r.errorCode = w->errorCode;
    r.errorMessage = w->errorMessage;
    /* Did provisioning succeed? */
    if (reason == SSF_AWSPROV_REASON_NONE)
    {
        /* Yes, hand over the credentials */
        r.certOpt = &w->acc;
        r.thingNameOpt = w->thingName;
        r.deviceConfigOpt = w->deviceConfig;
        r.deviceConfigLen = w->deviceConfigLen;
    }
    _awsprov.isStarted = false;
    _awsprov.doneFn(_awsprov.doneCtx, (reason == SSF_AWSPROV_REASON_NONE), &r);
    memset(&r, 0, sizeof(r));
    SSFCryptSecureZero(w, sizeof(*w));
    _awsprov.work = NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a started run from a state handler: done callback, wipe, ssfmqttc stop, IDLE.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvEnd(SSFAWSProvReason_t reason)
{
    SSF_REQUIRE((reason > SSF_AWSPROV_REASON_MIN) && (reason < SSF_AWSPROV_REASON_MAX));

    _SSFAWSProvFinish(reason);
    SSFMQTTCStop();
    SSFSMTran(_SSFAWSProvStateIdle);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the reason a run ends with when tries are used up after lastFail.                     */
/* --------------------------------------------------------------------------------------------- */
static SSFAWSProvReason_t _SSFAWSProvTriesReason(uint8_t lastFail)
{
    SSF_REQUIRE(lastFail <= SSF_AWSPROV_FAIL_TX);

    if (lastFail == SSF_AWSPROV_FAIL_BAD) return SSF_AWSPROV_REASON_BAD_RESPONSE;
    if (lastFail == SSF_AWSPROV_FAIL_TX) return SSF_AWSPROV_REASON_TX_REFUSED;
    return SSF_AWSPROV_REASON_ATTEMPTS;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the step has used up maxAttempts tries, else false.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvIsOutOfTries(const SSFAWSProvWork_t *w)
{
    SSF_REQUIRE(w != NULL);
    return ((w->opts.maxAttempts > 0u) && (w->tries[w->step] >= w->opts.maxAttempts));
}

/* --------------------------------------------------------------------------------------------- */
/* Moves to step with a fresh backoff; its try count runs on, which bounds going back and forth. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSetStep(SSFAWSProvWork_t *w, uint8_t step)
{
    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE((step == SSF_AWSPROV_STEP_CSR) || (step == SSF_AWSPROV_STEP_REG));

    w->step = step;
    w->wait = 0;
    w->lastFail = SSF_AWSPROV_FAIL_NONE;
    w->response = SSF_AWSPROV_RSP_NONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the next backoff: doubling from retryMinWait to retryMaxWait, jittered to [w/2, w].   */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFAWSProvNextBackoff(SSFAWSProvWork_t *w)
{
    SSFPortTick_t half;
    uint32_t x;

    SSF_REQUIRE(w != NULL);

    /* Double without overflow: past half the cap, doubling would pass it */
    if (w->wait == 0u) w->wait = w->opts.retryMinWait;
    else if (w->wait > (w->opts.retryMaxWait >> 1)) w->wait = w->opts.retryMaxWait;
    else w->wait <<= 1;

    /* xorshift32; spreads a fleet's retries, not a secret */
    x = w->jitter;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    w->jitter = x;
    half = w->wait >> 1;
    return (w->wait - half) + (((SSFPortTick_t)x) % (half + 1u));
}

#if SSF_CONFIG_AWSPROV_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test access to the backoff sequence.                                                     */
/* --------------------------------------------------------------------------------------------- */
SSFPortTick_t _SSFAWSProvUTNextBackoff(SSFAWSProvWork_t *w)
{
    SSF_REQUIRE(w != NULL);

    return _SSFAWSProvNextBackoff(w);
}
#endif /* SSF_CONFIG_AWSPROV_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Starts the timer that SENT or BACKOFF runs on, from that state's own handler.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvArmTimer(void)
{
    SSFAWSProvWork_t *w = _awsprov.work;

    SSF_REQUIRE(w != NULL);

    if (_awsprov.state == _SSFAWSProvStateSent)
    { SSFSMStartTimer(SSF_SM_EVENT_AWSPROV_TO_RESPONSE, w->opts.responseTimeout); }
    else if (_awsprov.state == _SSFAWSProvStateBackoff)
    { SSFSMStartTimer(SSF_SM_EVENT_AWSPROV_TO_BACKOFF, _SSFAWSProvNextBackoff(w)); }
}

/* --------------------------------------------------------------------------------------------- */
/* Moves to next, or if already there re-arms the state's timer in place (no self transition).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvGo(SSFSMHandler_t next)
{
    SSF_REQUIRE(next != NULL);

    if (next != _awsprov.state) { SSFSMTran(next); return; }
    _SSFAWSProvArmTimer();
}

/* --------------------------------------------------------------------------------------------- */
/* Handles a failed try: ends the run if out of tries, else backs off.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvRetry(uint8_t fail)
{
    SSFAWSProvWork_t *w = _awsprov.work;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE((fail > SSF_AWSPROV_FAIL_NONE) && (fail <= SSF_AWSPROV_FAIL_TX));

    w->lastFail = fail;
    if (_SSFAWSProvIsOutOfTries(w)) { _SSFAWSProvEnd(_SSFAWSProvTriesReason(fail)); return; }
    _SSFAWSProvGo(_SSFAWSProvStateBackoff);
}

/* --------------------------------------------------------------------------------------------- */
/* Sends the step's stored request and enters SENT, or handles why it can't be sent.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvTry(void)
{
    SSFAWSProvWork_t *w = _awsprov.work;
    bool isQueued;

    SSF_REQUIRE(w != NULL);

    /* Is an answer stored whose event is still queued behind READY or the backoff's end? */
    if (w->response != SSF_AWSPROV_RSP_NONE)
    {
        /* Yes, act on it: a resend could drop an accepted RegisterThing; its event is ignored */
        _SSFAWSProvOnResponse();
        return;
    }
    /* No, is the link down? */
    if (SSFMQTTCIsReady() == false)
    {
        /* Yes, the next READY resends */
        _SSFAWSProvGo(_SSFAWSProvStateWaitReady);
        return;
    }
    /* Has the token aged out before its RegisterThing request? */
    if ((w->step == SSF_AWSPROV_STEP_REG) &&
        ((SSFPortGetTick64() - w->tokenTick) >= w->opts.tokenLifetime))
    {
        /* Yes, AWS deletes the unactivated certificate; ask for a new one with the same CSR */
        SSFCryptSecureZero(&w->acc, sizeof(w->acc));
        SSFCryptSecureZero(w->regReq, sizeof(w->regReq));
        w->regReqLen = 0;
        _SSFAWSProvSetStep(w, SSF_AWSPROV_STEP_CSR);
    }
    if (_SSFAWSProvIsOutOfTries(w)) { _SSFAWSProvEnd(_SSFAWSProvTriesReason(w->lastFail)); return; }
    w->tries[w->step]++;
    /* Send the stored bytes; a retry never signs again */
    if (w->step == SSF_AWSPROV_STEP_CSR)
    {
        isQueued = SSFMQTTCTxPublish(SSF_AWSPROV_TOPIC_CSR, (const uint8_t *)w->csrReq,
                                     w->csrReqLen, SSF_MQTTC_QOS_1, false, NULL, NULL);
    }
    else
    {
        isQueued = SSFMQTTCTxPublish(w->topics.provReq, (const uint8_t *)w->regReq,
                                     w->regReqLen, SSF_MQTTC_QOS_1, false, NULL, NULL);
    }
    /* Was the request queued? */
    if (isQueued) { _SSFAWSProvGo(_SSFAWSProvStateSent); return; }
    /* No, too large for txBlockSize or the pool is empty: a failed try */
    _SSFAWSProvRetry(SSF_AWSPROV_FAIL_TX);
}

/* --------------------------------------------------------------------------------------------- */
/* Acts on the response the rx callback stored for the current step.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvOnResponse(void)
{
    SSFAWSProvWork_t *w = _awsprov.work;
    uint8_t rsp;

    SSF_REQUIRE(w != NULL);

    rsp = w->response;
    w->response = SSF_AWSPROV_RSP_NONE;
    /* Was it already acted on (a try took it before its event got here)? */
    if (rsp == SSF_AWSPROV_RSP_NONE) return;
    /* No, accepted? */
    if (rsp == SSF_AWSPROV_RSP_ACCEPTED)
    {
        /* Yes, was it the certificate? */
        if (w->step == SSF_AWSPROV_STEP_CSR)
        {
            /* Yes, build the RegisterThing request once and send it */
            w->tokenTick = SSFPortGetTick64();
            if (SSFAWSProvBuildRegisterRequest(w->acc.token, w->acc.tokenLen, w->opts.paramsOpt,
                                               w->opts.paramCount, w->regReq,
                                               sizeof(w->regReq), &w->regReqLen) == false)
            { _SSFAWSProvEnd(SSF_AWSPROV_REASON_BUILD); return; }
            _SSFAWSProvSetStep(w, SSF_AWSPROV_STEP_REG);
            _SSFAWSProvTry();
            return;
        }
        /* No, the thing is registered */
        _SSFAWSProvEnd(SSF_AWSPROV_REASON_NONE);
    }
    /* No, rejected? */
    else if (rsp == SSF_AWSPROV_RSP_REJECTED)
    {
        /* Yes, fatal or a failed try */
        if (SSFAWSProvIsRetryable(w->statusCode) == false)
        { _SSFAWSProvEnd(SSF_AWSPROV_REASON_REJECTED); }
        else _SSFAWSProvRetry(SSF_AWSPROV_FAIL_REJECTED);
    }
    else
    {
        /* No, unparseable: a failed try. A RESPONSE event always has a response stored. */
        SSF_ASSERT(rsp == SSF_AWSPROV_RSP_BAD);
        _SSFAWSProvRetry(SSF_AWSPROV_FAIL_BAD);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in IDLE.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvStateIdle(SSFSMEventId_t eid, const SSFSMData_t *data,
                                 SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    if (eid == SSF_SM_EVENT_ENTRY) _awsprov.state = _SSFAWSProvStateIdle;
    /* A run starting; if it was stopped before this START, its STOP follows and returns here */
    if (eid == SSF_SM_EVENT_AWSPROV_START) SSFSMTran(_SSFAWSProvStateWaitReady);
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events common to every state of a run (ACTIVE).                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvSuperActive(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFAWSProvWork_t *w = _awsprov.work;

    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    /* Was the run stopped by SSFAWSProvStop()? */
    if (_awsprov.isStarted == false)
    {
        /* Yes, the work set is gone; only leave */
        if (eid == SSF_SM_EVENT_AWSPROV_STOP) SSFSMTran(_SSFAWSProvStateIdle);
        return;
    }
    SSF_ASSERT(w != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        /* The deadline counts from Start, so a link that never comes up also ends the run */
        if (w->opts.deadline > 0u)
        { SSFSMStartTimer(SSF_SM_EVENT_AWSPROV_TO_DEADLINE, w->opts.deadline); }
        break;
    case SSF_SM_EVENT_AWSPROV_TO_DEADLINE:
        _SSFAWSProvEnd(SSF_AWSPROV_REASON_DEADLINE);
        break;
    case SSF_SM_EVENT_AWSPROV_SUB_REFUSED:
        _SSFAWSProvEnd(SSF_AWSPROV_REASON_SUBSCRIBE_REFUSED);
        break;
    case SSF_SM_EVENT_AWSPROV_CONNECT_REFUSED:
        _SSFAWSProvEnd(SSF_AWSPROV_REASON_CONNECT_REFUSED);
        break;
    case SSF_SM_EVENT_AWSPROV_CONNECT_FAILED:
        /* A failed connect is a try, so a link that never comes up still ends the run */
        w->tries[w->step]++;
        w->lastFail = SSF_AWSPROV_FAIL_CONNECT;
        if (_SSFAWSProvIsOutOfTries(w)) _SSFAWSProvEnd(SSF_AWSPROV_REASON_ATTEMPTS);
        break;
    case SSF_SM_EVENT_AWSPROV_LINK_LOST:
        /* Any response is lost with the clean session; resend after READY (a backoff goes on) */
        w->lastFail = SSF_AWSPROV_FAIL_CONNECT;
        _SSFAWSProvGo(_SSFAWSProvStateWaitReady);
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in WAIT_READY, substate of ACTIVE.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvStateWaitReady(SSFSMEventId_t eid, const SSFSMData_t *data,
                                      SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    if (eid == SSF_SM_EVENT_ENTRY) { _awsprov.state = _SSFAWSProvStateWaitReady; return; }
    if (_awsprov.isStarted)
    {
        /* Link up with every filter granted: send (or resend) the step's request */
        if (eid == SSF_SM_EVENT_AWSPROV_READY) { _SSFAWSProvTry(); return; }
        /* Any answer for the step counts, also a late one */
        if (eid == SSF_SM_EVENT_AWSPROV_RESPONSE) { _SSFAWSProvOnResponse(); return; }
    }
    SSF_SM_SUPER(_SSFAWSProvSuperActive);
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in SENT, substate of ACTIVE.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvStateSent(SSFSMEventId_t eid, const SSFSMData_t *data,
                                 SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    if (eid == SSF_SM_EVENT_ENTRY)
    {
        _awsprov.state = _SSFAWSProvStateSent;
        _SSFAWSProvArmTimer();
        return;
    }
    if (_awsprov.isStarted)
    {
        /* No answer in time: a failed try */
        if (eid == SSF_SM_EVENT_AWSPROV_TO_RESPONSE)
        { _SSFAWSProvRetry(SSF_AWSPROV_FAIL_TIMEOUT); return; }
        if (eid == SSF_SM_EVENT_AWSPROV_RESPONSE) { _SSFAWSProvOnResponse(); return; }
    }
    SSF_SM_SUPER(_SSFAWSProvSuperActive);
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in BACKOFF, substate of ACTIVE.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAWSProvStateBackoff(SSFSMEventId_t eid, const SSFSMData_t *data,
                                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    if (eid == SSF_SM_EVENT_ENTRY)
    {
        _awsprov.state = _SSFAWSProvStateBackoff;
        _SSFAWSProvArmTimer();
        return;
    }
    if (_awsprov.isStarted)
    {
        /* Backoff over: try again (WAIT_READY if the link is down) */
        if (eid == SSF_SM_EVENT_AWSPROV_TO_BACKOFF) { _SSFAWSProvTry(); return; }
        if (eid == SSF_SM_EVENT_AWSPROV_RESPONSE) { _SSFAWSProvOnResponse(); return; }
        /* A link loss doesn't cut the backoff short */
        if (eid == SSF_SM_EVENT_AWSPROV_LINK_LOST) return;
    }
    SSF_SM_SUPER(_SSFAWSProvSuperActive);
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes the provisioning state machine in IDLE; SSFSMInit() must have been called.        */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvInit(void)
{
    SSF_REQUIRE(_awsprov.magic != SSF_AWSPROV_INIT_MAGIC);

    memset(&_awsprov, 0, sizeof(_awsprov));
    SSFSMInitHandler(SSF_SM_AWSPROV, _SSFAWSProvStateIdle);
    _awsprov.magic = SSF_AWSPROV_INIT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Deinitializes the provisioning state machine; not while a run is started.                     */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvDeInit(void)
{
    SSF_REQUIRE(_awsprov.magic == SSF_AWSPROV_INIT_MAGIC);
    SSF_REQUIRE(_awsprov.isStarted == false);
    SSF_REQUIRE(_awsprov.state == _SSFAWSProvStateIdle);

    SSFSMDeInitHandler(SSF_SM_AWSPROV);
    memset(&_awsprov, 0, sizeof(_awsprov));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if paramsOpt is NULL only with paramCount 0 and every param has key and value.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvParamsAreValid(const SSFAWSProvOpts_t *opts)
{
    size_t i;

    SSF_REQUIRE(opts != NULL);

    /* No params array? */
    if (opts->paramsOpt == NULL)
    {
        /* Yes, then no params */
        return opts->paramCount == 0u;
    }
    for (i = 0; i < opts->paramCount; i++)
    {
        /* Is a key or value missing? */
        if ((opts->paramsOpt[i].keyStr == NULL) || (opts->paramsOpt[i].valueStr == NULL))
        { return false; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the times are in range and attempts or a deadline bound the run, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvTimesAreValid(const SSFAWSProvOpts_t *opts)
{
    SSF_REQUIRE(opts != NULL);

    return ((opts->responseTimeout > 0u) && (opts->responseTimeout <= SSF_AWSPROV_MAX_TICKS) &&
            (opts->retryMinWait > 0u) && (opts->retryMaxWait >= opts->retryMinWait) &&
            (opts->retryMaxWait <= SSF_AWSPROV_MAX_TICKS) && (opts->tokenLifetime > 0u) &&
            (opts->tokenLifetime <= SSF_AWSPROV_MAX_TICKS) &&
            (opts->deadline <= SSF_AWSPROV_MAX_TICKS) &&
            ((opts->maxAttempts > 0u) || (opts->deadline > 0u)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the opts follow the Start rules, else false.                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvOptsAreValid(const SSFAWSProvOpts_t *opts)
{
    SSF_REQUIRE(opts != NULL);

    return ((opts->mqtt.subsOpt == NULL) && (opts->mqtt.subCount == 0u) &&
            (opts->mqtt.willOpt == NULL) && (opts->templateName != NULL) &&
            (opts->privKey != NULL) && (opts->privKeyLen > 0u) &&
            _SSFAWSProvParamsAreValid(opts) && _SSFAWSProvTimesAreValid(opts));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the topics, public key, CSR request and jitter seed are in work, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvPrepare(SSFAWSProvWork_t *w)
{
    size_t i;
    bool ok;

    SSF_REQUIRE(w != NULL);

    if (SSFAWSProvTopicsInit(&w->topics, w->opts.templateName,
                             SSF_AWSPROV_TEMPLATE_NAME_SIZE) == false) return false;
    if (SSFECDSAPubKeyFromPrivKey(w->opts.curve, w->opts.privKey, w->opts.privKeyLen, w->pub,
                                  sizeof(w->pub), &w->pubLen) == false) return false;
    /* The rx copy is idle until a response arrives, so it is the CSR scratch */
    ok = SSFAWSProvBuildCsrRequest(w->opts.curve, w->opts.privKey, w->opts.privKeyLen,
                                   w->opts.subjectOpt, (uint8_t *)w->rx, sizeof(w->rx), w->csrReq,
                                   sizeof(w->csrReq), &w->csrReqLen);
    SSFCryptSecureZero(w->rx, sizeof(w->rx));
    if (ok == false) return false;

    /* Jitter seed from the public key, unique per device; never zero */
    w->jitter = 0x9E3779B9ul;
    for (i = 0; i < w->pubLen; i++)
    {
        w->jitter = (w->jitter ^ w->pub[i]) * 16777619ul;
    }
    if (w->jitter == 0u) w->jitter = 1u;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts a provisioning run on the STOPPED ssfmqttc client.                                     */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvStart(SSFAWSProvWork_t *work, const SSFAWSProvOpts_t *opts,
                     SSFAWSProvDoneFn_t doneFn, void *doneCtxOpt,
                     SSFMQTTCEventFn_t appEventFnOpt, void *appEventCtxOpt)
{
    SSF_REQUIRE(_awsprov.magic == SSF_AWSPROV_INIT_MAGIC);
    SSF_REQUIRE(_awsprov.isStarted == false);
    SSF_REQUIRE(_awsprov.work == NULL);
    SSF_REQUIRE(work != NULL);
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(doneFn != NULL);
    SSF_REQUIRE((appEventFnOpt != NULL) || (appEventCtxOpt == NULL));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(work, sizeof(*work), opts, sizeof(*opts)));
    SSF_REQUIRE(_SSFAWSProvOptsAreValid(opts));
    SSF_REQUIRE(SSFMQTTCGetState() == SSF_MQTTC_STATE_STOPPED);

    memset(work, 0, sizeof(*work));
    memcpy(&work->opts, opts, sizeof(work->opts));
    _awsprov.work = work;
    _awsprov.doneFn = doneFn;
    _awsprov.doneCtx = doneCtxOpt;
    _awsprov.appEventFn = appEventFnOpt;
    _awsprov.appEventCtx = appEventCtxOpt;
    _awsprov.isStarted = true;
    _SSFAWSProvSetStep(work, SSF_AWSPROV_STEP_CSR);
    /* Did building the topics or the CSR request fail? */
    if (_SSFAWSProvPrepare(work) == false)
    {
        /* Yes, end now; ssfmqttc was never started */
        _SSFAWSProvFinish(SSF_AWSPROV_REASON_BUILD);
        return;
    }
    work->opts.mqtt.subsOpt = work->topics.subs;
    work->opts.mqtt.subCount = SSF_AWSPROV_SUB_COUNT;
    work->opts.privKey = NULL;
    work->opts.privKeyLen = 0;
    SSFSMPutEvent(SSF_SM_AWSPROV, SSF_SM_EVENT_AWSPROV_START);
    SSFMQTTCStart(&work->opts.mqtt);
}

/* --------------------------------------------------------------------------------------------- */
/* Stops a started run without a done callback; the work set is wiped before return.             */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvStop(void)
{
    SSF_REQUIRE(_awsprov.magic == SSF_AWSPROV_INIT_MAGIC);
    SSF_REQUIRE(_awsprov.isStarted);
    SSF_REQUIRE(_awsprov.work != NULL);

    _awsprov.isStarted = false;
    SSFCryptSecureZero(_awsprov.work, sizeof(*_awsprov.work));
    _awsprov.work = NULL;
    SSFSMPutEvent(SSF_SM_AWSPROV, SSF_SM_EVENT_AWSPROV_STOP);
    SSFMQTTCStop();
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a run is started and has not ended, else false.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvIsStarted(void)
{
    SSF_REQUIRE(_awsprov.magic == SSF_AWSPROV_INIT_MAGIC);
    return _awsprov.isStarted;
}

/* --------------------------------------------------------------------------------------------- */
/* Parses a response for the current step into the work set; always consumes the PUBLISH.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvRxPublish(void *ctx, const SSFMQTTCRxPublish_t *rxPublish)
{
    static const uint8_t emptyPayload[1] = { 0 };
    SSFAWSProvWork_t *w = _awsprov.work;
    const uint8_t *payload;
    const char *acceptedStr;
    const char *rejectedStr;
    bool ok;

    SSF_REQUIRE(_awsprov.magic == SSF_AWSPROV_INIT_MAGIC);
    SSF_REQUIRE(rxPublish != NULL);
    SSF_REQUIRE(rxPublish->topic != NULL);
    SSF_REQUIRE((rxPublish->payload != NULL) || (rxPublish->payloadLen == 0));
    (void)ctx;

    /* The parsers need a pointer, also to an empty payload */
    payload = (rxPublish->payload != NULL) ? rxPublish->payload : emptyPayload;

    /* Not running, or an earlier response not yet taken by the state machine? */
    if ((_awsprov.isStarted == false) || (w->response != SSF_AWSPROV_RSP_NONE)) return true;

    if (w->step == SSF_AWSPROV_STEP_CSR)
    {
        acceptedStr = SSF_AWSPROV_TOPIC_CSR_ACCEPTED;
        rejectedStr = SSF_AWSPROV_TOPIC_CSR_REJECTED;
    }
    else
    {
        acceptedStr = w->topics.provAccepted;
        rejectedStr = w->topics.provRejected;
    }
    /* An accepted response for the step? */
    if (SSFStrCmp(rxPublish->topic, SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE, acceptedStr,
                  SSF_AWSPROV_MAX_TOPIC_SIZE))
    {
        /* Yes */
        if (w->step == SSF_AWSPROV_STEP_CSR)
        {
            ok = SSFAWSProvParseCsrAccepted(payload, rxPublish->payloadLen, w->rx,
                                            sizeof(w->rx), w->opts.curve, w->pub, w->pubLen,
                                            &w->acc);
        }
        else
        {
            ok = SSFAWSProvParseRegisterAccepted(payload, rxPublish->payloadLen,
                                                 w->rx, sizeof(w->rx), w->thingName,
                                                 sizeof(w->thingName), w->deviceConfig,
                                                 sizeof(w->deviceConfig), &w->deviceConfigLen);
        }
        w->response = ok ? SSF_AWSPROV_RSP_ACCEPTED : SSF_AWSPROV_RSP_BAD;
    }
    /* No, a rejected response for the step? */
    else if (SSFStrCmp(rxPublish->topic, SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE, rejectedStr,
                       SSF_AWSPROV_MAX_TOPIC_SIZE))
    {
        /* Yes, parsed aside so an unparseable one keeps the last good reject for the result */
        uint16_t statusCode;
        char errorCode[SSF_AWSPROV_ERROR_CODE_SIZE];
        char errorMessage[SSF_AWSPROV_ERROR_MESSAGE_SIZE];

        ok = SSFAWSProvParseRejected(payload, rxPublish->payloadLen, w->rx,
                                     sizeof(w->rx), &statusCode, errorCode, sizeof(errorCode),
                                     errorMessage, sizeof(errorMessage));
        /* Parsed? */
        if (ok)
        {
            /* Yes, keep it */
            w->statusCode = statusCode;
            memcpy(w->errorCode, errorCode, sizeof(w->errorCode));
            memcpy(w->errorMessage, errorMessage, sizeof(w->errorMessage));
        }
        w->response = ok ? SSF_AWSPROV_RSP_REJECTED : SSF_AWSPROV_RSP_BAD;
    }
    /* No, another topic or the other step's response: ignored */
    else return true;
    SSFSMPutEvent(SSF_SM_AWSPROV, SSF_SM_EVENT_AWSPROV_RESPONSE);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Maps an ssfmqttc lifecycle event to the state machine, then forwards it to the app.           */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    SSFSMEventId_t eid = SSF_SM_EVENT_MAX;

    SSF_REQUIRE(_awsprov.magic == SSF_AWSPROV_INIT_MAGIC);
    SSF_REQUIRE((event > SSF_MQTTC_EVENT_MIN) && (event < SSF_MQTTC_EVENT_MAX));
    SSF_REQUIRE((reason > SSF_MQTTC_REASON_MIN) && (reason < SSF_MQTTC_REASON_MAX));
    (void)ctx;

    switch (event)
    {
    case SSF_MQTTC_EVENT_READY:
        eid = (reason == SSF_MQTTC_REASON_SUBSCRIBE_REFUSED) ?
              SSF_SM_EVENT_AWSPROV_SUB_REFUSED : SSF_SM_EVENT_AWSPROV_READY;
        break;
    case SSF_MQTTC_EVENT_DISCONNECTED:
        eid = SSF_SM_EVENT_AWSPROV_LINK_LOST;
        break;
    case SSF_MQTTC_EVENT_CONNECT_FAILED:
        /* Will retrying the connection never help? */
        if ((reason == SSF_MQTTC_REASON_CONNACK_PROTOCOL_VERSION) ||
            (reason == SSF_MQTTC_REASON_CONNACK_CLIENT_ID) ||
            (reason == SSF_MQTTC_REASON_CONNACK_BAD_CREDENTIALS) ||
            (reason == SSF_MQTTC_REASON_CONNACK_NOT_AUTHORIZED))
        {
            /* Yes */
            eid = SSF_SM_EVENT_AWSPROV_CONNECT_REFUSED;
        }
        else eid = SSF_SM_EVENT_AWSPROV_CONNECT_FAILED;
        break;
    default:
        break;
    }
    /* Is it for a run? After one nothing may stay queued, so the app can DeInit at once */
    if (_awsprov.isStarted && (eid != SSF_SM_EVENT_MAX)) SSFSMPutEvent(SSF_SM_AWSPROV, eid);
    if (_awsprov.appEventFn != NULL) _awsprov.appEventFn(_awsprov.appEventCtx, event, reason);
}

/* --------------------------------------------------------------------------------------------- */
/* Operational credentials                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AWSPROV_CRED_MAGIC      "AWSC"
#define SSF_AWSPROV_CRED_MAGIC_LEN  (4u)
#define SSF_AWSPROV_CRED_CURVE_P256 (1u)
#define SSF_AWSPROV_CRED_CURVE_P384 (2u)
#define SSF_AWSPROV_CRED_ID_LEN     (SSF_AWSPROV_CERT_ID_SIZE - 1u)
#define SSF_AWSPROV_CRED_CRC_LEN    (4u)

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the key type of a built curve, else false.                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvCurveKeyType(SSFECCurve_t curve, SSFPKeyType_t *typeOut)
{
    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));
    SSF_REQUIRE(typeOut != NULL);

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    if (curve == SSF_EC_CURVE_P256) { *typeOut = SSF_PKEY_TYPE_P256; return true; }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    if (curve == SSF_EC_CURVE_P384) { *typeOut = SSF_PKEY_TYPE_P384; return true; }
#endif /* SSF_EC_CONFIG_ENABLE_P384 */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cred's key builds from priv and its certDer parses for that key, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvCredFinish(SSFAWSProvCred_t *cred, SSFECCurve_t curve,
                                  const uint8_t *priv, size_t privLen)
{
    SSFPKeyType_t type;

    SSF_REQUIRE(cred != NULL);
    SSF_REQUIRE(priv != NULL);

    if (_SSFAWSProvCurveKeyType(curve, &type) == false) return false;
    if (SSFPKeyFromECPriv(type, priv, privLen, &cred->key) == false) return false;
    if (SSFX509Parse(cred->certDer, (uint32_t)cred->certDerLen, &cred->cert) == false)
    { return false; }
    return _SSFAWSProvCertKeyIs(&cred->cert, curve, cred->key.pub, cred->key.pubLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if name[0..nameLen) and id[0..64) are a valid thingName and certificateId.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvCredNamesAreValid(const char *name, size_t nameLen, const char *id)
{
    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE(id != NULL);

    return ((nameLen > 0u) && (nameLen < SSF_AWSPROV_CONFIG_THING_NAME_SIZE) &&
            _SSFAWSProvIsThingName(name, nameLen) &&
            _SSFAWSProvIsLowerHex(id, SSF_AWSPROV_CRED_ID_LEN));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if credOut holds the DONE result's certificate and names with the device key.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvCredFromResult(const SSFAWSProvResult_t *result, SSFECCurve_t curve,
                              const uint8_t *priv, size_t privLen, SSFAWSProvCred_t *credOut)
{
    const SSFAWSProvCsrAccepted_t *acc;
    size_t nameLen;

    SSF_REQUIRE(result != NULL);
    SSF_REQUIRE(result->certOpt != NULL);
    SSF_REQUIRE(result->thingNameOpt != NULL);
    SSF_REQUIRE(((curve == SSF_EC_CURVE_P256) && (privLen == 32u)) ||
                ((curve == SSF_EC_CURVE_P384) && (privLen == 48u)));
    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(credOut != NULL);
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(priv, privLen, credOut, sizeof(*credOut)));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(result->certOpt, sizeof(*result->certOpt), credOut,
                                      sizeof(*credOut)));

    acc = result->certOpt;
    memset(credOut, 0, sizeof(*credOut));
    /* Take the name's length, one past the limit if it is too long */
    (void)SSFStrLen(result->thingNameOpt, sizeof(credOut->thingName), &nameLen);
    /* Would Decode refuse any of these fields at the next boot? */
    if ((_SSFAWSProvCredNamesAreValid(result->thingNameOpt, nameLen,
                                      acc->certificateId) == false) ||
        (acc->certificateId[SSF_AWSPROV_CRED_ID_LEN] != 0) ||
        (acc->certDerLen > sizeof(credOut->certDer))) return false;     /* Empty: parse refuses */
    memcpy(credOut->certDer, acc->certDer, acc->certDerLen);
    credOut->certDerLen = acc->certDerLen;
    memcpy(credOut->thingName, result->thingNameOpt, nameLen + 1u);
    memcpy(credOut->certificateId, acc->certificateId, sizeof(credOut->certificateId));
    /* Is the certificate not for this key? */
    if (_SSFAWSProvCredFinish(credOut, curve, priv, privLen) == false)
    {
        /* Yes, keep nothing */
        SSFAWSProvCredWipe(credOut);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cred's v1 blob is in blobOut[0..*blobLenOut), else false, blobOut zeroed.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvCredEncode(const SSFAWSProvCred_t *cred, uint8_t *blobOut, size_t blobSize,
                          size_t *blobLenOut)
{
    size_t nameLen;
    size_t n;
    uint32_t crc;

    SSF_REQUIRE(cred != NULL);
    SSF_REQUIRE(blobOut != NULL);
    SSF_REQUIRE(blobLenOut != NULL);
    SSF_REQUIRE((cred->key.type == SSF_PKEY_TYPE_P256) || (cred->key.type == SSF_PKEY_TYPE_P384));
    SSF_REQUIRE((cred->certDerLen > 0u) && (cred->certDerLen <= sizeof(cred->certDer)));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(cred, sizeof(*cred), blobOut, blobSize));
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(blobLenOut, sizeof(*blobLenOut), blobOut, blobSize));

    *blobLenOut = 0;
    SSF_ASSERT(SSFStrLen(cred->thingName, sizeof(cred->thingName), &nameLen));
    SSF_ASSERT(nameLen > 0u);
    n = SSF_AWSPROV_CRED_MAGIC_LEN + 3u + cred->key.privLen + 2u + cred->certDerLen + 1u +
        nameLen + SSF_AWSPROV_CRED_ID_LEN + SSF_AWSPROV_CRED_CRC_LEN;
    SSF_ASSERT(n <= SSF_AWSPROV_CRED_BLOB_MAX_SIZE);
    if (n > blobSize) { memset(blobOut, 0, blobSize); return false; }

    n = 0;
    memcpy(&blobOut[n], SSF_AWSPROV_CRED_MAGIC, SSF_AWSPROV_CRED_MAGIC_LEN);
    n += SSF_AWSPROV_CRED_MAGIC_LEN;
    blobOut[n++] = SSF_AWSPROV_CRED_BLOB_VERSION;
    blobOut[n++] = (cred->key.type == SSF_PKEY_TYPE_P256) ? SSF_AWSPROV_CRED_CURVE_P256 :
               SSF_AWSPROV_CRED_CURVE_P384;
    blobOut[n++] = (uint8_t)cred->key.privLen;
    memcpy(&blobOut[n], cred->key.priv, cred->key.privLen);
    n += cred->key.privLen;
    blobOut[n++] = (uint8_t)(cred->certDerLen >> 8);
    blobOut[n++] = (uint8_t)cred->certDerLen;
    memcpy(&blobOut[n], cred->certDer, cred->certDerLen);
    n += cred->certDerLen;
    blobOut[n++] = (uint8_t)nameLen;
    memcpy(&blobOut[n], cred->thingName, nameLen);
    n += nameLen;
    memcpy(&blobOut[n], cred->certificateId, SSF_AWSPROV_CRED_ID_LEN);
    n += SSF_AWSPROV_CRED_ID_LEN;
    crc = SSFCRC32(blobOut, (uint32_t)n, SSF_CRC32_INITIAL);
    blobOut[n++] = (uint8_t)(crc >> 24);
    blobOut[n++] = (uint8_t)(crc >> 16);
    blobOut[n++] = (uint8_t)(crc >> 8);
    blobOut[n++] = (uint8_t)crc;
    *blobLenOut = n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every field of blob is valid and credOut holds it, else false (zeroed).       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAWSProvCredParse(const uint8_t *blob, size_t blobLen, SSFAWSProvCred_t *credOut)
{
    SSFECCurve_t curve;
    const uint8_t *priv;
    size_t privLen;
    size_t nameLen;
    size_t n;
    uint32_t crc;

    SSF_REQUIRE(blob != NULL);
    SSF_REQUIRE(credOut != NULL);

    /* Is it too short for every fixed field? */
    if (blobLen < (SSF_AWSPROV_CRED_MAGIC_LEN + 3u + 2u + 1u + SSF_AWSPROV_CRED_ID_LEN +
                   SSF_AWSPROV_CRED_CRC_LEN)) return false;
    n = blobLen - SSF_AWSPROV_CRED_CRC_LEN;
    crc = SSFCRC32(blob, (uint32_t)n, SSF_CRC32_INITIAL);
    /* Does the CRC not match? */
    if ((blob[n] != (uint8_t)(crc >> 24)) || (blob[n + 1u] != (uint8_t)(crc >> 16)) ||
        (blob[n + 2u] != (uint8_t)(crc >> 8)) || (blob[n + 3u] != (uint8_t)crc)) return false;

    /* Is it not a blob of this version? */
    if ((memcmp(blob, SSF_AWSPROV_CRED_MAGIC, SSF_AWSPROV_CRED_MAGIC_LEN) != 0) ||
        (blob[4] != SSF_AWSPROV_CRED_BLOB_VERSION)) return false;
    if (blob[5] == SSF_AWSPROV_CRED_CURVE_P256) { curve = SSF_EC_CURVE_P256; privLen = 32u; }
    else if (blob[5] == SSF_AWSPROV_CRED_CURVE_P384) { curve = SSF_EC_CURVE_P384; privLen = 48u; }
    else return false;
    if (blob[6] != privLen) return false;
    n = SSF_AWSPROV_CRED_MAGIC_LEN + 3u;

    /* The variable fields must fit exactly; the minimum length covers the scalar and certLen */
    priv = &blob[n];
    n += privLen;
    credOut->certDerLen = (((size_t)blob[n]) << 8) | blob[n + 1u];
    n += 2u;
    /* Is the certificate too long for credOut or for what is left? */
    if ((credOut->certDerLen > sizeof(credOut->certDer)) ||
        ((blobLen - n) < (credOut->certDerLen + 1u))) return false;
    memcpy(credOut->certDer, &blob[n], credOut->certDerLen);    /* Empty: SSFX509Parse refuses it */
    n += credOut->certDerLen;
    nameLen = blob[n++];
    /* Is anything missing or left over, or a name invalid? */
    if (((blobLen - n) != (nameLen + SSF_AWSPROV_CRED_ID_LEN + SSF_AWSPROV_CRED_CRC_LEN)) ||
        (_SSFAWSProvCredNamesAreValid((const char *)&blob[n], nameLen,
                                      (const char *)&blob[n + nameLen]) == false)) return false;
    memcpy(credOut->thingName, &blob[n], nameLen);
    n += nameLen;
    memcpy(credOut->certificateId, &blob[n], SSF_AWSPROV_CRED_ID_LEN);

    /* The key, and a certificate for it */
    return _SSFAWSProvCredFinish(credOut, curve, priv, privLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the blob is valid and credOut holds it, else false with credOut zeroed.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvCredDecode(const uint8_t *blob, size_t blobLen, SSFAWSProvCred_t *credOut)
{
    SSF_REQUIRE(blob != NULL);
    SSF_REQUIRE(credOut != NULL);
    SSF_REQUIRE(_SSFAWSProvIsDisjoint(blob, blobLen, credOut, sizeof(*credOut)));

    memset(credOut, 0, sizeof(*credOut));
    if (blobLen > SSF_AWSPROV_CRED_BLOB_MAX_SIZE) return false;
    /* Is the blob invalid? */
    if (_SSFAWSProvCredParse(blob, blobLen, credOut) == false)
    {
        /* Yes, keep nothing */
        SSFAWSProvCredWipe(credOut);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the session now uses cred's certificate and key for mutual TLS, else false.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFAWSProvApplyTLS(SSFTLSCSession_t *session, SSFAWSProvCred_t *cred)
{
    SSF_REQUIRE(session != NULL);
    SSF_REQUIRE(cred != NULL);

    cred->chain[0] = cred->certDer;
    cred->chainLen[0] = (uint32_t)cred->certDerLen;
    return SSFTLSCSetClientCert(session, cred->chain, cred->chainLen, 1u, &cred->key);
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the credentials, private key included.                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFAWSProvCredWipe(SSFAWSProvCred_t *cred)
{
    SSF_REQUIRE(cred != NULL);

    SSFPKeyWipe(&cred->key);
    SSFCryptSecureZero(cred, sizeof(*cred));
}
#endif /* SSF_ECDSA_CONFIG_ENABLE_SIGN */
