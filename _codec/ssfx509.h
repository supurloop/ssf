/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx509.h                                                                                     */
/* Provides X.509 v3 certificate parsing interface (RFC 5280).                                   */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2020 Supurloop Software LLC                                                         */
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
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_X509_H_INCLUDE
#define SSF_X509_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfslhdsa.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */

/* SAN entry types (GeneralName tag values) */
#define SSF_X509_SAN_DNS   ((uint8_t)2u)
#define SSF_X509_SAN_IP    ((uint8_t)7u)

/* Key usage bits (RFC 5280 section 4.2.1.3) */
#define SSF_X509_KU_DIGITAL_SIGNATURE  ((uint16_t)0x8000u)
#define SSF_X509_KU_NON_REPUDIATION    ((uint16_t)0x4000u)
#define SSF_X509_KU_KEY_ENCIPHERMENT   ((uint16_t)0x2000u)
#define SSF_X509_KU_DATA_ENCIPHERMENT  ((uint16_t)0x1000u)
#define SSF_X509_KU_KEY_AGREEMENT      ((uint16_t)0x0800u)
#define SSF_X509_KU_KEY_CERT_SIGN      ((uint16_t)0x0400u)
#define SSF_X509_KU_CRL_SIGN           ((uint16_t)0x0200u)

/* Distinguished Name */
typedef struct SSFX509Name
{
    const uint8_t *cn;             /* Common Name */
    uint32_t cnLen;
    const uint8_t *o;              /* Organization */
    uint32_t oLen;
    const uint8_t *ou;             /* Organizational Unit */
    uint32_t ouLen;
    const uint8_t *c;              /* Country */
    uint32_t cLen;
    const uint8_t *st;             /* State/Province */
    uint32_t stLen;
    const uint8_t *l;              /* Locality */
    uint32_t lLen;
    const uint8_t *raw;            /* Raw DER of the entire Name SEQUENCE */
    uint32_t rawLen;
    bool hasEmailAddress;          /* emailAddress (1.2.840.113549.1.9.1) attribute present */
} SSFX509Name_t;

/* Extension */
typedef struct SSFX509Ext
{
    const uint8_t *oidRaw;
    uint32_t oidRawLen;
    bool critical;
    const uint8_t *value;
    uint32_t valueLen;
} SSFX509Ext_t;

/* SAN entry */
typedef struct SSFX509SAN
{
    uint8_t type;             /* SSF_X509_SAN_DNS, SSF_X509_SAN_IP, etc. */
    const uint8_t *val;
    uint32_t valLen;
} SSFX509SAN_t;

/* Name Constraints subtree entry (RFC 5280 Section 4.2.1.10); val formats are in ssfx509.md */
typedef struct SSFX509NameConstraint
{
    uint8_t type;             /* SSF_X509_SAN_DNS or SSF_X509_SAN_IP */
    const uint8_t *val;
    uint32_t valLen;
} SSFX509NameConstraint_t;

/* Parsed certificate (all pointers into the original DER buffer) */
typedef struct SSFX509Cert
{
    uint8_t version;                /* 0=v1, 1=v2, 2=v3 */

    const uint8_t *serial;
    uint32_t serialLen;

    const uint8_t *sigAlgOidRaw;        /* From TBS */
    uint32_t sigAlgOidRawLen;
    const uint8_t *sigAlgParams;        /* Raw DER of algorithm parameters */
    uint32_t sigAlgParamsLen;
    const uint8_t *outerSigAlgOidRaw;   /* From Certificate */
    uint32_t outerSigAlgOidRawLen;
    const uint8_t *outerSigAlgParams;   /* Raw DER, Certificate */
    uint32_t outerSigAlgParamsLen;

    SSFX509Name_t issuer;
    SSFX509Name_t subject;

    uint64_t notBefore;            /* Unix seconds */
    uint64_t notAfter;             /* Unix seconds */

    /* Subject Public Key Info */
    const uint8_t *pubKeyAlgOidRaw;
    uint32_t pubKeyAlgOidRawLen;
    const uint8_t *pubKeyAlgParams;     /* DER of the key algorithm's parameters, or NULL */
    uint32_t pubKeyAlgParamsLen;
    const uint8_t *pubKey;
    uint32_t pubKeyLen;
    uint8_t pubKeyUnusedBits;
    const uint8_t *ecCurveOidRaw;
    uint32_t ecCurveOidRawLen;

    /* Extensions */
    SSFX509Ext_t exts[SSF_X509_CONFIG_MAX_EXTENSIONS];
    uint8_t extsLen;

    /* Parsed common extensions */
    bool hasBasicConstraints;
    bool isCA;
    int8_t pathLenConstraint;      /* -1 = absent */
    bool hasKeyUsage;
    uint16_t keyUsageBits;
    bool hasExtKeyUsage;
    bool ekuServerAuth;            /* 1.3.6.1.5.5.7.3.1 */
    bool ekuClientAuth;            /* 1.3.6.1.5.5.7.3.2 */
    bool ekuCodeSigning;           /* 1.3.6.1.5.5.7.3.3 */
    bool ekuEmailProtection;       /* 1.3.6.1.5.5.7.3.4 */
    bool ekuAnyPurpose;            /* 2.5.29.37.0 anyExtendedKeyUsage */

    const uint8_t *sanRaw;         /* Raw DER GeneralNames; read them with SSFX509SANNext */
    uint32_t sanRawLen;
    uint32_t sanLen;               /* Number of SANs SSFX509SANNext returns */
    uint16_t sanForms;             /* Bit n: a GeneralName [n] SAN is present (every entry) */

    const uint8_t *skid;
    uint32_t skidLen;
    const uint8_t *akid;
    uint32_t akidLen;

    /* Name Constraints (RFC 5280 Section 4.2.1.10), read from every cert */
    bool hasNameConstraints;
    SSFX509NameConstraint_t permittedSubtrees[SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS];
    uint8_t permittedLen;
    SSFX509NameConstraint_t excludedSubtrees[SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS];
    uint8_t excludedLen;
    uint16_t ncUnenforcedForms;    /* Bit n: NC constrains form [n], which is not enforced */

    /* TBSCertificate raw DER (for signature verification) */
    const uint8_t *tbsRaw;
    uint32_t tbsRawLen;

    /* Signature */
    const uint8_t *signature;
    uint32_t signatureLen;
    uint8_t signatureUnusedBits;
} SSFX509Cert_t;

/* A certificate's subject public key algorithm, as SSFX509KeyAlg reports it. */
typedef enum SSFX509KeyAlg
{
    SSF_X509_KEY_ALG_MIN = -1,
    SSF_X509_KEY_ALG_UNKNOWN,       /* Any algorithm not listed below */
    SSF_X509_KEY_ALG_RSA,           /* rsaEncryption */
    SSF_X509_KEY_ALG_P256,          /* id-ecPublicKey on secp256r1 */
    SSF_X509_KEY_ALG_P384,          /* id-ecPublicKey on secp384r1 */
    SSF_X509_KEY_ALG_ED25519,       /* id-Ed25519 (RFC 8410) */
    SSF_X509_KEY_ALG_HSSLMS,        /* id-alg-hss-lms-hashsig (RFC 9802) */
    SSF_X509_KEY_ALG_MLDSA44,       /* id-ml-dsa-44 (RFC 9881) */
    SSF_X509_KEY_ALG_MLDSA65,       /* id-ml-dsa-65 */
    SSF_X509_KEY_ALG_MLDSA87,       /* id-ml-dsa-87 */
    SSF_X509_KEY_ALG_SLHDSA,        /* id-slh-dsa-*, any of the twelve pure sets (RFC 9909) */
    SSF_X509_KEY_ALG_MAX
} SSFX509KeyAlg_t;

/* A certificate's signature algorithm (its issuer's), as SSFX509SigAlg reports it. */
typedef enum SSFX509SigAlg
{
    SSF_X509_SIG_ALG_MIN = -1,
    SSF_X509_SIG_ALG_UNKNOWN,           /* Any algorithm not listed below */
    SSF_X509_SIG_ALG_ECDSA_SHA256,      /* ecdsa-with-SHA256 */
    SSF_X509_SIG_ALG_ECDSA_SHA384,      /* ecdsa-with-SHA384 */
    SSF_X509_SIG_ALG_RSA_PSS_SHA256,    /* RSASSA-PSS, parameters naming SHA-256 */
    SSF_X509_SIG_ALG_RSA_PSS_SHA384,    /* RSASSA-PSS, parameters naming SHA-384 */
    SSF_X509_SIG_ALG_RSA_PKCS1_SHA256,  /* sha256WithRSAEncryption */
    SSF_X509_SIG_ALG_RSA_PKCS1_SHA384,  /* sha384WithRSAEncryption */
    SSF_X509_SIG_ALG_RSA_PKCS1_SHA512,  /* sha512WithRSAEncryption */
    SSF_X509_SIG_ALG_ED25519,           /* id-Ed25519 */
    SSF_X509_SIG_ALG_HSSLMS,            /* id-alg-hss-lms-hashsig */
    SSF_X509_SIG_ALG_MLDSA44,           /* id-ml-dsa-44 */
    SSF_X509_SIG_ALG_MLDSA65,           /* id-ml-dsa-65 */
    SSF_X509_SIG_ALG_MLDSA87,           /* id-ml-dsa-87 */
    SSF_X509_SIG_ALG_SLHDSA,            /* id-slh-dsa-*, any of the twelve pure sets */
    SSF_X509_SIG_ALG_MAX
} SSFX509SigAlg_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */

/* Parse a DER-encoded X.509 certificate. All pointer fields in cert point into der[]. */
bool SSFX509Parse(const uint8_t *der, uint32_t derLen, SSFX509Cert_t *certOut);

/* Validity check: returns true if notBefore <= nowUnixSec <= notAfter (RFC 5280, inclusive). */
bool SSFX509IsValid(const SSFX509Cert_t *cert, uint64_t nowUnixSec);

/* Get the next SAN of a parsed cert; *offsetInOut starts at 0. False when there are no more. */
bool SSFX509SANNext(const SSFX509Cert_t *cert, uint32_t *offsetInOut, SSFX509SAN_t *sanOut);

/* The subject public key's algorithm; an SLH-DSA key's set goes to slhdsaOutOpt if given. */
SSFX509KeyAlg_t SSFX509KeyAlg(const SSFX509Cert_t *cert, SSFSLHDSAParam_t *slhdsaOutOpt);

/* The issuer's signature algorithm; an SLH-DSA signature's set goes to slhdsaOutOpt if given. */
SSFX509SigAlg_t SSFX509SigAlg(const SSFX509Cert_t *cert, SSFSLHDSAParam_t *slhdsaOutOpt);

/* --------------------------------------------------------------------------------------------- */
/* Certificate generation                                                                        */
/* --------------------------------------------------------------------------------------------- */

/* Generation parameters for building a TBSCertificate / Certificate */
typedef struct SSFX509GenName
{
    SSFCStrIn_t cn;               /* Common Name (NULL if absent) */
    SSFCStrIn_t o;                /* Organization */
    SSFCStrIn_t ou;               /* Organizational Unit */
    SSFCStrIn_t c;                /* Country (2-letter code) */
    SSFCStrIn_t st;               /* State/Province */
    SSFCStrIn_t l;                /* Locality */
} SSFX509GenName_t;

typedef struct SSFX509GenParams
{
    uint8_t version;              /* 0=v1, 2=v3 (typically 2) */
    const uint8_t *serial;        /* Serial number bytes (big-endian) */
    uint32_t serialLen;
    const uint8_t *sigAlgOidRaw;  /* Signature algorithm OID (raw DER content) */
    uint32_t sigAlgOidRawLen;
    const uint8_t *sigAlgParams;  /* Optional algorithm parameters (e.g., PSS params) */
    uint32_t sigAlgParamsLen;
    SSFX509GenName_t issuer;
    const uint8_t *issuerRaw;     /* Optional issuer Name DER (CA's subject.raw), used verbatim */
    uint32_t issuerRawLen;        /* Length of issuerRaw (CA's subject.rawLen) */
    SSFX509GenName_t subject;
    uint64_t notBefore;           /* Unix seconds */
    uint64_t notAfter;            /* Unix seconds */
    const uint8_t *pubKeyAlgOidRaw; /* Public key algorithm OID */
    uint32_t pubKeyAlgOidRawLen;
    const uint8_t *ecCurveOidRaw; /* EC curve OID (NULL for non-EC) */
    uint32_t ecCurveOidRawLen;
    const uint8_t *pubKey;        /* Public key bytes (for BIT STRING) */
    uint32_t pubKeyLen;
    bool isCA;
    int8_t pathLenConstraint;     /* -1 = absent, 0+ = max subordinate CAs */
    bool addBasicConstraints;
    bool addKeyUsage;
    uint16_t keyUsageBits;
    bool addExtKeyUsage;
    bool ekuServerAuth;
    bool ekuClientAuth;
    bool ekuCodeSigning;
    const char **sanDNSNames;          /* NULL-terminated array of DNS name strings */
    const uint8_t **sanIPAddrs;        /* Array of 4-byte IPv4 addresses (NULL-terminated) */
    const uint8_t *skid;               /* Subject Key Identifier bytes (NULL if absent) */
    uint32_t skidLen;
    const uint8_t *akid;               /* Authority Key Identifier bytes (NULL if absent) */
    uint32_t akidLen;
    bool addRawExt;                   /* Add one raw extension (for testing) */
    const uint8_t *rawExtOid;
    uint32_t rawExtOidLen;
    const uint8_t *rawExtValue;       /* Pre-encoded OCTET STRING content */
    uint32_t rawExtValueLen;
    bool rawExtCritical;
    /* Name Constraints, always critical; NULL-terminated arrays, IPs are 4-byte addr + mask */
    bool addNameConstraints;
    const char **ncPermittedDNS;
    const uint8_t **ncPermittedIPs;
    const char **ncExcludedDNS;
    const uint8_t **ncExcludedIPs;
} SSFX509GenParams_t;

/* Encode a TBSCertificate into derOutOpt, or measure it when NULL; *derLenOut gets the size */
bool SSFX509EncodeTBS(uint8_t *derOutOpt, uint32_t derSize, const SSFX509GenParams_t *params,
                      uint32_t *derLenOut);

/* Encode a Certificate around a precomputed signature over the TBS; NULL derOutOpt measures. */
bool SSFX509EncodeCert(uint8_t *derOutOpt, uint32_t derSize, const SSFX509GenParams_t *params,
                       const uint8_t *signature, uint32_t signatureLen, uint32_t *derLenOut);

/* Inputs for a PKCS#10 CertificationRequest (RFC 2986) with an EC public key */
typedef struct SSFX509CSRParams
{
    SSFX509GenName_t subject;       /* All NULL gives an empty subject */
    const uint8_t *sigAlgOidRaw;    /* ecdsa-with-SHA256 / SHA384 OID (raw DER content) */
    uint32_t sigAlgOidRawLen;
    const uint8_t *pubKeyAlgOidRaw; /* id-ecPublicKey */
    uint32_t pubKeyAlgOidRawLen;
    const uint8_t *ecCurveOidRaw;   /* prime256v1 / secp384r1 */
    uint32_t ecCurveOidRawLen;
    const uint8_t *pubKey;          /* Uncompressed EC point */
    uint32_t pubKeyLen;
} SSFX509CSRParams_t;

/* Encode a CertificationRequestInfo into derOutOpt, or measure it when derOutOpt is NULL. */
bool SSFX509EncodeCSRInfo(uint8_t *derOutOpt, uint32_t derSize, const SSFX509CSRParams_t *params,
                          uint32_t *derLenOut);

/* Encode a CertificationRequest around a precomputed signature over the CSRInfo; NULL measures. */
bool SSFX509EncodeCSR(uint8_t *derOutOpt, uint32_t derSize, const SSFX509CSRParams_t *params,
                      const uint8_t *signature, uint32_t signatureLen, uint32_t *derLenOut);

/* --------------------------------------------------------------------------------------------- */
/* Chain verification                                                                            */
/* --------------------------------------------------------------------------------------------- */

/* What a chain is being validated for; selects the leaf checks SSFX509VerifyChainPurpose runs. */
typedef enum SSFX509Purpose
{
    SSF_X509_PURPOSE_MIN = -1,
    SSF_X509_PURPOSE_SERVER_AUTH,   /* TLS server: hostname must match a SAN, EKU serverAuth */
    SSF_X509_PURPOSE_CODE_SIGNING,  /* Signed data: no hostname, EKU codeSigning, KU digitalSig */
    SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME, /* TLS server, no hostname: EKU serverAuth, no SAN */
    SSF_X509_PURPOSE_EMAIL_PROTECTION, /* S/MIME: no hostname, EKU emailProtection, KU digitalSig */
    SSF_X509_PURPOSE_CLIENT_AUTH,   /* TLS client: no hostname, EKU clientAuth, KU digitalSig */
    SSF_X509_PURPOSE_MAX
} SSFX509Purpose_t;

/* Why chain verification failed: the first check that rejected the chain, in check order. */
typedef enum SSFX509VerifyCode
{
    SSF_X509_VERIFY_MIN = -1,
    SSF_X509_VERIFY_OK,                     /* The chain verified */
    SSF_X509_VERIFY_ERR_PARSE,              /* certIdx does not parse */
    SSF_X509_VERIFY_ERR_VERSION,            /* certIdx is not v3 */
    SSF_X509_VERIFY_ERR_SIG_ALG_MISMATCH,   /* certIdx TBS and outer signature algorithm differ */
    SSF_X509_VERIFY_ERR_NOT_YET_VALID,      /* certIdx notBefore is after nowUnixSec */
    SSF_X509_VERIFY_ERR_EXPIRED,            /* certIdx notAfter is before nowUnixSec */
    SSF_X509_VERIFY_ERR_SIGNATURE,          /* certIdx's named issuers' keys do not verify it */
    SSF_X509_VERIFY_ERR_KEY_ID_MISMATCH,    /* certIdx's named issuers' SKIDs differ from AKID */
    SSF_X509_VERIFY_ERR_UNKNOWN_CA,         /* No anchor or certificate sent issued certIdx */
    SSF_X509_VERIFY_ERR_NOT_CA,             /* Intermediate certIdx lacks basicConstraints cA */
    SSF_X509_VERIFY_ERR_CA_KEY_USAGE,       /* Intermediate certIdx Key Usage lacks keyCertSign */
    SSF_X509_VERIFY_ERR_PATH_LEN,           /* pathLenConstraint of certIdx (chainLen: anchor) */
    SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS,   /* certIdx SAN violates a CA's Name Constraints */
    SSF_X509_VERIFY_ERR_EKU,                /* Leaf Extended Key Usage lacks the purpose */
    SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE,     /* The leaf's Key Usage cannot sign */
    SSF_X509_VERIFY_ERR_CRITICAL_EXT,       /* certIdx has an unrecognized critical extension */
    SSF_X509_VERIFY_ERR_HOSTNAME,           /* The leaf's SANs do not name the hostname */
    SSF_X509_VERIFY_ERR_LEAF_KEY,           /* Leaf RSA key size or exponent refused */
    SSF_X509_VERIFY_MAX
} SSFX509VerifyCode_t;

/* Chain verification result detail: code and the chainDer index of the rejected certificate */
typedef struct SSFX509VerifyErr
{
    SSFX509VerifyCode_t code;
    uint8_t certIdx;
} SSFX509VerifyErr_t;

/* A public key from a SubjectPublicKeyInfo; every pointer references the decoded DER. */
typedef struct SSFX509PubKey
{
    const uint8_t *algOidRaw;     /* Public key algorithm OID (raw DER content) */
    uint32_t algOidRawLen;
    const uint8_t *algParams;     /* DER of the algorithm's parameters (NULL if absent) */
    uint32_t algParamsLen;
    const uint8_t *ecCurveOidRaw; /* EC curve OID (NULL for non-EC) */
    uint32_t ecCurveOidRawLen;
    const uint8_t *pubKey;        /* subjectPublicKey BIT STRING contents */
    uint32_t pubKeyLen;
} SSFX509PubKey_t;

/* Decode a DER SubjectPublicKeyInfo (a public key file); keyOut points into der[]. */
bool SSFX509DecodePubKeyDER(const uint8_t *der, uint32_t derLen, SSFX509PubKey_t *keyOut);

/* Decode the one "PUBLIC KEY" block of a PEM buffer into derBuf, then as the DER form. */
bool SSFX509DecodePubKeyPEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                            SSFX509PubKey_t *keyOut);

/* Verify sig over data with key under sigAlg; as SSFX509VerifySignature, from a key alone. */
bool SSFX509VerifySignatureKey(const SSFX509PubKey_t *key, const uint8_t *sigAlgOidRaw,
                               uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                               uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                               uint32_t digestAlgOidRawLen, const uint8_t *data,
                               uint32_t dataLen, const uint8_t *sig, uint32_t sigLen);

/* Verify sig over data with keyCert's key under sigAlg; see ssfx509.md for the digest rules. */
bool SSFX509VerifySignature(const SSFX509Cert_t *keyCert, const uint8_t *sigAlgOidRaw,
                            uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                            uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                            uint32_t digestAlgOidRawLen, const uint8_t *data, uint32_t dataLen,
                            const uint8_t *sig, uint32_t sigLen);

/* True if SSFX509VerifySignature could pass: every check but the math, for sigLen bytes. */
bool SSFX509CheckSignature(const SSFX509Cert_t *keyCert, const uint8_t *sigAlgOidRaw,
                           uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                           uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                           uint32_t digestAlgOidRawLen, uint32_t sigLen);

/* Verify cert's signature with issuer's key: ECDSA, RSA, Ed25519, HSS/LMS, ML-DSA, SLH-DSA. */
bool SSFX509VerifyCertSignature(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer);

/* Verify chainDer[0] (leaf) up to a trust anchor and match its SAN against hostnameStr */
bool SSFX509VerifyChain(const uint8_t **chainDer, const uint32_t *chainDerLen,
                        uint8_t chainLen,
                        const uint8_t **trustDer, const uint32_t *trustDerLen,
                        uint8_t trustCount,
                        const char *hostnameStr, uint64_t nowUnixSec,
                        SSFX509VerifyErr_t *errOut);

/* Verify chainDer[0] (leaf) up to a trust anchor for purpose; hostnameStrOpt is SERVER_AUTH only */
bool SSFX509VerifyChainPurpose(const uint8_t **chainDer, const uint32_t *chainDerLen,
                               uint8_t chainLen,
                               const uint8_t **trustDer, const uint32_t *trustDerLen,
                               uint8_t trustCount, SSFX509Purpose_t purpose,
                               const char *hostnameStrOpt, uint64_t nowUnixSec,
                               SSFX509VerifyErr_t *errOut);

/* As SSFX509VerifyChainPurpose; nowUnixSecOpt NULL skips every validity-period (date) check */
bool SSFX509VerifyChainEx(const uint8_t **chainDer, const uint32_t *chainDerLen,
                          uint8_t chainLen,
                          const uint8_t **trustDer, const uint32_t *trustDerLen,
                          uint8_t trustCount, SSFX509Purpose_t purpose,
                          const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                          SSFX509VerifyErr_t *errOut);

/* As SSFX509VerifyChainEx; *failedInOut counts failed signature checks over several calls */
bool SSFX509VerifyChainLimit(const uint8_t **chainDer, const uint32_t *chainDerLen,
                             uint8_t chainLen,
                             const uint8_t **trustDer, const uint32_t *trustDerLen,
                             uint8_t trustCount, SSFX509Purpose_t purpose,
                             const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                             uint8_t *failedInOut, SSFX509VerifyErr_t *errOut);

/* Match an IPv4 address string against a SAN iPAddress entry (4-byte raw). */
bool SSFX509MatchIPAddress(const char *hostnameStr, const uint8_t *sanIP, uint32_t sanIPLen);

/* Returns true if cert's AKID and issuer's SKID match or either is absent, else false. */
bool SSFX509CheckSKIDAKID(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer);

/* Set trace callback for chain verification; fnOpt is a SSFTLSTraceFn_t, NULL disables. */
#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
void SSFX509SetTraceCtx(void (*fnOpt)(int, int, const char *, void *), void *userCtxOpt);
#else
/* Tracing compiled out: calls still compile but do nothing */
#define SSFX509SetTraceCtx(fnOpt, userCtxOpt) do { (void)(fnOpt); (void)(userCtxOpt); } while (0)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_X509_UNIT_TEST == 1
void SSFX509UnitTest(void);
#endif /* SSF_CONFIG_X509_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_X509_H_INCLUDE */
