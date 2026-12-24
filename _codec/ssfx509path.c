/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx509path.c                                                                                 */
/* Provides X.509 certificate path validation and hostname matching (RFC 5280, RFC 9525).        */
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
#include "ssfassert.h"
#include "ssfx509.h"
#include "ssfx509_int.h"
#include "ssftls.h"
#include "ssfstr.h"

/* Failed signature checks that end a chain's search: a peer needs no trusted key to cause them */
#define _SSF_X509_MAX_FAILED_CHECKS (8u)

/* --------------------------------------------------------------------------------------------- */
/* CHAIN VERIFICATION                                                                            */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostnameStr matches a dNSName SAN value per RFC 6125 Sec. 6.4.3, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509HostnameMatch(const char *hostnameStr, const uint8_t *sanVal,
                                  uint32_t sanValLen)
{
    const char *dot;
    size_t hostLenSz;
    uint32_t hostLen;
    uint32_t domainLen;
    uint32_t sanDomainLen;
    uint32_t b;
    bool baseHasDot = false;

    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(sanVal != NULL);

    /* Is the hostname unterminated within the longest possible DNS name? */
    if (!SSFStrLen(hostnameStr, _UB_DNS_NAME + 1u, &hostLenSz))
    {
        /* Yes, nothing that long can match a dNSName */
        return false;
    }
    hostLen = (uint32_t)hostLenSz;

    /* Does the hostname hold a character no host name has, a "*" or a U-label (RFC 9525 6.3)? */
    for (b = 0; b < hostLen; b++)
    {
        /* Yes, it matches nothing, not even a SAN with the same bytes */
        if ((hostnameStr[b] == '*') || (((uint8_t)hostnameStr[b]) >= 0x80u)) return false;
    }

    /* No, does the hostname or the SAN end in "." (absolute form, refused: one spelling)? */
    if (((hostLen != 0u) && (hostnameStr[hostLen - 1u] == '.')) ||
        ((sanValLen != 0u) && (sanVal[sanValLen - 1u] == (uint8_t)'.')))
    {
        /* Yes, it matches nothing */
        return false;
    }

    /* No, is it a wildcard SAN of the form "*.base"? */
    if ((sanValLen >= 2u) && (sanVal[0] == (uint8_t)'*') && (sanVal[1] == (uint8_t)'.'))
    {
        /* Yes, the wildcard stands for exactly the leftmost hostname label */
        dot = hostnameStr;

        /* Is dot still inside the leftmost label? */
        while ((*dot != '\0') && (*dot != '.'))
        {
            /* Yes */
            dot++;
        }

        /* Is the leftmost label empty or not followed by a dot? */
        if ((*dot != '.') || (dot == hostnameStr))
        {
            /* Yes, nothing for the wildcard to match */
            return false;
        }

        /* Is the rest of the hostname exactly as long as ".base"? */
        domainLen = hostLen - (uint32_t)(dot - hostnameStr);
        sanDomainLen = sanValLen - 2u;
        if (domainLen != (sanDomainLen + 1u)) return false;

        /* Does base have an interior dot, so "*.com" never matches (CA/B Forum BR 3.2.2.6)? */
        for (b = 2u; b < sanValLen; b++)
        {
            /* Is this byte a dot? */
            if (sanVal[b] == (uint8_t)'.')
            {
                /* Yes */
                baseHasDot = true;
                break;
            }
        }
        if (!baseHasDot) return false;
        return _SSFX509MemEqI((const uint8_t *)dot, &sanVal[1], sanDomainLen + 1u);
    }

    /* No, exact match ignoring ASCII case */
    if (hostLen != sanValLen) return false;
    return _SSFX509MemEqI((const uint8_t *)hostnameStr, sanVal, hostLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ipStr is a dotted-decimal IPv4 address written into ipOut, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseIPv4(const char *ipStr, uint8_t ipOut[4])
{
    uint32_t octet;
    uint32_t i;
    uint32_t digitCount;

    SSF_REQUIRE(ipStr != NULL);
    SSF_REQUIRE(ipOut != NULL);

    for (i = 0; i < 4u; i++)
    {
        octet = 0;
        digitCount = 0;

        /* Is the next character a decimal digit? */
        while ((*ipStr >= '0') && (*ipStr <= '9'))
        {
            /* Yes, is it a second digit after a leading zero, which inet_aton reads as octal? */
            if ((digitCount == 1u) && (octet == 0u))
            {
                /* Yes, "010" is ambiguous, so it is not an IPv4 literal */
                return false;
            }
            /* No */
            octet = (octet * 10u) + (uint32_t)(*ipStr - '0');
            if (octet > 255u) return false;
            ipStr++;
            digitCount++;
        }
        if (digitCount == 0u) return false;
        ipOut[i] = (uint8_t)octet;

        /* Are more octets to come? */
        if (i < 3u)
        {
            /* Yes, a dot must separate them */
            if (*ipStr != '.') return false;
            ipStr++;
        }
    }
    return (*ipStr == '\0');
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostStr is only ASCII digits and dots (no DNS name is all-numeric).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsNumericHost(const char *hostStr)
{
    uint32_t n;

    SSF_REQUIRE(hostStr != NULL);

    for (n = 0; (hostStr[n] != '\0') && (n <= _UB_DNS_NAME); n++)
    {
        /* Is this character something other than a digit or a dot? */
        if (((hostStr[n] < '0') || (hostStr[n] > '9')) && (hostStr[n] != '.'))
        {
            /* Yes */
            return false;
        }
        /* No */
    }
    return (n > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostnameStr is an IPv4 literal equal to a 4-byte iPAddress SAN, else false.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IPAddressMatch(const char *hostnameStr, const uint8_t *sanIP,
                                   uint32_t sanIPLen)
{
    uint8_t parsedIP[4];

    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(sanIP != NULL);

    /* Is the SAN entry not IPv4, the only form supported? */
    if (sanIPLen != 4u) return false;
    if (!_SSFX509ParseIPv4(hostnameStr, parsedIP)) return false;
    return (memcmp(parsedIP, sanIP, 4u) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostnameStr is an IPv4 literal equal to the iPAddress SAN value, else false.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509MatchIPAddress(const char *hostnameStr, const uint8_t *sanIP, uint32_t sanIPLen)
{
    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(sanIP != NULL);

    return _SSFX509IPAddressMatch(hostnameStr, sanIP, sanIPLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if issuer and subject Names are byte-identical raw DER, else false.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NameEquals(const SSFX509Name_t *issuer, const SSFX509Name_t *subject)
{
    SSF_REQUIRE(issuer != NULL);
    SSF_REQUIRE(subject != NULL);

    /* Is either raw Name missing? */
    if ((issuer->raw == NULL) || (subject->raw == NULL))
    {
        /* Yes */
        return false;
    }
    /* No */
    if (issuer->rawLen != subject->rawLen) return false;
    return (memcmp(issuer->raw, subject->raw, issuer->rawLen) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cert's issuer and subject are the same Name (RFC 5280 6.1), else false.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsSelfIssued(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);

    return _SSFX509NameEquals(&cert->issuer, &cert->subject);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a dNSName satisfies a dNSName constraint (RFC 5280 4.2.1.10), else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCDNSMatch(const uint8_t *name, uint32_t nameLen, const uint8_t *constraint,
                               uint32_t constraintLen)
{
    uint32_t offset;

    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE((constraint != NULL) || (constraintLen == 0u));

    /* An empty constraint matches every name */
    if (constraintLen == 0u) return true;

    /* Is it the leading-dot form some CAs use, meaning proper subdomains only? */
    if (constraint[0] == (uint8_t)'.')
    {
        /* Yes, the name must be longer than the constraint and end with it */
        if (nameLen <= constraintLen) return false;
        return _SSFX509MemEqI(&name[nameLen - constraintLen], constraint, constraintLen);
    }

    /* No, the name is the constraint itself or ends with "." followed by the constraint */
    if (nameLen < constraintLen) return false;
    offset = nameLen - constraintLen;

    /* Is the name longer than the constraint without a "." before the suffix? */
    if ((offset != 0u) && (name[offset - 1u] != (uint8_t)'.'))
    {
        /* Yes */
        return false;
    }
    /* No */
    return _SSFX509MemEqI(&name[offset], constraint, constraintLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if wildcard dNSName "*.R" has a one-label expansion inside a constraint          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCDNSWildMatch(const uint8_t *name, uint32_t nameLen,
                                   const uint8_t *constraint, uint32_t constraintLen)
{
    const uint8_t *r;
    uint32_t rLen;
    uint32_t lLen;
    uint32_t i;

    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE((constraint != NULL) || (constraintLen == 0u));

    /* Is the name other than "*." followed by a non-empty base? */
    if ((nameLen < 3u) || (name[0] != (uint8_t)'*') || (name[1] != (uint8_t)'.'))
    {
        /* Yes, no wildcard to expand */
        return false;
    }
    /* No */
    r = &name[2];
    rLen = nameLen - 2u;

    /* An empty constraint matches every name */
    if (constraintLen == 0u) return true;

    /* Is it the leading-dot form ".D", proper subdomains of D only? */
    if (constraint[0] == (uint8_t)'.')
    {
        /* Yes, L.R is one exactly when R is D or ends with ".D"; is R D itself? */
        if ((rLen == (constraintLen - 1u)) && (_SSFX509MemEqI(r, &constraint[1], rLen)))
            return true;
        return ((rLen > constraintLen) &&
                _SSFX509MemEqI(&r[rLen - constraintLen], constraint, constraintLen));
    }

    /* No, L.R is C or under it when R is C or under it, ... */
    if (_SSFX509NCDNSMatch(r, rLen, constraint, constraintLen)) return true;

    /* ... or when C is itself "L.R" for some one label L */
    if (constraintLen <= (rLen + 1u)) return false;
    lLen = (constraintLen - rLen) - 1u;
    if (constraint[lLen] != (uint8_t)'.') return false;
    if (!_SSFX509MemEqI(&constraint[lLen + 1u], r, rLen)) return false;
    for (i = 0; i < lLen; i++)
    {
        /* Does the part before R hold a dot, so it is more than one label? */
        if (constraint[i] == (uint8_t)'.')
        {
            /* Yes, a wildcard expansion cannot be it */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a 4-byte IPv4 SAN lies within an 8-byte address plus mask constraint.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCIPMatch(const uint8_t *ip, uint32_t ipLen, const uint8_t *constraint,
                              uint32_t constraintLen)
{
    uint32_t i;

    SSF_REQUIRE(ip != NULL);
    SSF_REQUIRE(constraint != NULL);

    /* Is it other than an IPv4 SAN against an IPv4 constraint, the only form supported? */
    if ((ipLen != 4u) || (constraintLen != 8u))
    {
        /* Yes */
        return false;
    }
    /* No */
    for (i = 0; i < 4u; i++)
    {
        if ((ip[i] & constraint[4u + i]) != (constraint[i] & constraint[4u + i])) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if one SAN entry matches one Name Constraints subtree of the same type           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCSubtreeMatch(const SSFX509SAN_t *san, const SSFX509NameConstraint_t *subtree,
                                   bool excluded)
{
    uint32_t nameLen;

    SSF_REQUIRE(san != NULL);
    SSF_REQUIRE(subtree != NULL);

    if (subtree->type != san->type) return false;

    /* Is it a dNSName subtree? */
    if (subtree->type == SSF_X509_SAN_DNS)
    {
        /* Yes */
        nameLen = san->valLen;
        /* Does the name end in "." (the absolute form of the same name), which is ignored? */
        if ((nameLen != 0u) && (san->val[nameLen - 1u] == (uint8_t)'.')) nameLen--;
        if (_SSFX509NCDNSMatch(san->val, nameLen, subtree->val, subtree->valLen)) return true;
        return (excluded &&
                _SSFX509NCDNSWildMatch(san->val, nameLen, subtree->val, subtree->valLen));
    }
    /* No, is it an iPAddress subtree? */
    if (subtree->type == SSF_X509_SAN_IP)
    {
        /* Yes */
        return _SSFX509NCIPMatch(san->val, san->valLen, subtree->val, subtree->valLen);
    }
    /* No, no other form is enforced */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if an excluded iPAddress subtree cannot be evaluated against san, else false.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCIPExclUnchecked(const SSFX509SAN_t *san,
                                      const SSFX509NameConstraint_t *subtree)
{
    bool sanIsV4;
    bool sanIsV6;

    SSF_REQUIRE(san != NULL);
    SSF_REQUIRE(subtree != NULL);

    /* Is this anything other than an iPAddress subtree against an iPAddress SAN? */
    if ((subtree->type != SSF_X509_SAN_IP) || (san->type != SSF_X509_SAN_IP))
    {
        /* Yes, not an iPAddress pairing */
        return false;
    }
    /* No */
    sanIsV4 = (san->valLen == 4u);
    sanIsV6 = (san->valLen == 16u);

    /* Is the subtree an IPv4 address and mask, which _SSFX509NCIPMatch evaluates? */
    if (subtree->valLen == 8u)
    {
        /* Yes, only a malformed SAN length escapes it */
        return ((!sanIsV4) && (!sanIsV6));
    }
    /* No, is it IPv6-sized (32-byte address and mask, or a 16-byte address)? */
    if ((subtree->valLen == 32u) || (subtree->valLen == 16u))
    {
        /* Yes, it cannot be evaluated for any SAN that is not IPv4 */
        return (!sanIsV4);
    }
    /* No, a malformed length could cover any address */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every SAN of subCert satisfies ncCert's Name Constraints, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCValidateCert(const SSFX509Cert_t *subCert, const SSFX509Cert_t *ncCert)
{
    SSFX509SAN_t san;
    uint32_t sanOffset = 0;
    uint16_t forms;
    bool typeHasPermitted;
    bool typeMatched;
    uint8_t k;

    SSF_REQUIRE(subCert != NULL);
    SSF_REQUIRE(ncCert != NULL);

    /* Collect subCert's name forms: SANs, a non-empty subject (directoryName), rfc822Name */
    forms = subCert->sanForms;
    if (subCert->subject.rawLen > 2u) forms |= (uint16_t)(1u << 4);
    if (subCert->subject.hasEmailAddress) forms |= (uint16_t)(1u << 1);

    /* Does subCert carry an instance of a constrained form that is not enforced? */
    if ((ncCert->ncUnenforcedForms & forms) != 0u)
    {
        /* Yes, RFC 5280 4.2.1.10: process the constraint or reject the certificate */
        return false;
    }
    /* No */

    while (SSFX509SANNext(subCert, &sanOffset, &san))
    {
        /* Any excluded subtree matching this SAN rejects the certificate */
        for (k = 0; k < ncCert->excludedLen; k++)
        {
            if (_SSFX509NCSubtreeMatch(&san, &ncCert->excludedSubtrees[k], true)) return false;
            /* An exclusion that cannot be evaluated for this SAN rejects it */
            if (_SSFX509NCIPExclUnchecked(&san, &ncCert->excludedSubtrees[k])) return false;
        }

        /* With permitted subtrees of this SAN's type present, one of them must match */
        typeHasPermitted = false;
        typeMatched = false;
        for (k = 0; k < ncCert->permittedLen; k++)
        {
            if (ncCert->permittedSubtrees[k].type != san.type) continue;
            typeHasPermitted = true;
            /* Does this permitted subtree match? */
            if (_SSFX509NCSubtreeMatch(&san, &ncCert->permittedSubtrees[k], false))
            {
                /* Yes */
                typeMatched = true;
                break;
            }
        }
        /* Do permitted subtrees of this type exist with none matching? */
        if ((typeHasPermitted) && (!typeMatched))
        {
            /* Yes */
            return false;
        }
        /* No */
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a critical extension OID is one this verifier understands, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsKnownExtension(const uint8_t *oidRaw, uint32_t oidRawLen)
{
    SSF_REQUIRE(oidRaw != NULL);

    return ((_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidBasicConstraints,
                              sizeof(_SSFX509OidBasicConstraints))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidKeyUsage,
                              sizeof(_SSFX509OidKeyUsage))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSAN, sizeof(_SSFX509OidSAN))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSKID, sizeof(_SSFX509OidSKID))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidAKID, sizeof(_SSFX509OidAKID))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidEKU, sizeof(_SSFX509OidEKU))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidNameConstraints,
                              sizeof(_SSFX509OidNameConstraints))));
}

/* Records why chain verification failed: the check's code and the chain index it rejected. */
#define _SSF_X509_VERIFY_FAIL(errOut, failCode, failIdx) do { \
    (errOut)->code = (failCode); \
    (errOut)->certIdx = (uint8_t)(failIdx); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cert passes the per-certificate path checks, else false with *errOut set.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509PathCertCheck(const SSFX509Cert_t *cert, uint8_t idx,
                                  const uint64_t *nowUnixSecOpt, SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(errOut != NULL);

    /* Is it not v3, as RFC 5280 Sec. 6.1.1 (c) requires of every chain certificate? */
    if (cert->version != 2u)
    {
        /* Yes, v1 and v2 certificates cannot carry the extensions this path relies on */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "Chain: cert[%u] is v%u (must be v3)", idx,
                                 cert->version + 1u);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_VERSION, idx);
        return false;
    }

    /* Does the TBS signature algorithm OID differ from the outer one (Sec. 4.1.2.3)? */
    if ((cert->sigAlgOidRawLen != cert->outerSigAlgOidRawLen) ||
        (memcmp(cert->sigAlgOidRaw, cert->outerSigAlgOidRaw, cert->sigAlgOidRawLen) != 0))
    {
        /* Yes, the unsigned outer copy disagrees with the signed one */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: cert[%u] TBS sigAlg OID (%lu bytes) != outer sigAlg OID (%lu bytes)", idx,
            (unsigned long)cert->sigAlgOidRawLen, (unsigned long)cert->outerSigAlgOidRawLen);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_SIG_ALG_MISMATCH, idx);
        return false;
    }

    /* Do the TBS and outer signature algorithm parameters differ (Sec. 4.1.1.2)? */
    if ((cert->sigAlgParamsLen != cert->outerSigAlgParamsLen) ||
        ((cert->sigAlgParamsLen > 0u) &&
         (memcmp(cert->sigAlgParams, cert->outerSigAlgParams, cert->sigAlgParamsLen) != 0)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: cert[%u] TBS sigAlg params (%lu bytes) != outer params (%lu bytes)", idx,
            (unsigned long)cert->sigAlgParamsLen, (unsigned long)cert->outerSigAlgParamsLen);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_SIG_ALG_MISMATCH, idx);
        return false;
    }

    /* Is there a time, and is it outside the validity period? */
    if ((nowUnixSecOpt != NULL) && (!SSFX509IsValid(cert, *nowUnixSecOpt)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: cert[%u] not valid at time %llu (notBefore=%llu notAfter=%llu)", idx,
            (unsigned long long)*nowUnixSecOpt, (unsigned long long)cert->notBefore,
            (unsigned long long)cert->notAfter);
        _SSF_X509_VERIFY_FAIL(errOut, (*nowUnixSecOpt < cert->notBefore) ?
                              SSF_X509_VERIFY_ERR_NOT_YET_VALID : SSF_X509_VERIFY_ERR_EXPIRED,
                              idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a trust anchor issued cert, parsed into *anchorOut; *refusedOut says why not. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509FindAnchor(const SSFX509Cert_t *cert, const uint8_t *certDer,
                               uint32_t certDerLen, const uint8_t **trustDer,
                               const uint32_t *trustDerLen, uint8_t trustCount,
                               const uint64_t *nowUnixSecOpt, SSFX509Cert_t *anchorOut,
                               SSFX509VerifyCode_t *refusedOut, uint8_t *failedInOut)
{
    uint8_t j;

    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(certDer != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(anchorOut != NULL);
    SSF_REQUIRE(refusedOut != NULL);
    SSF_REQUIRE(failedInOut != NULL);

    for (j = 0; j < trustCount; j++)
    {
        SSF_REQUIRE(trustDer[j] != NULL);
        if (!SSFX509Parse(trustDer[j], trustDerLen[j], anchorOut)) continue;
        if (!_SSFX509NameEquals(&cert->issuer, &anchorOut->subject)) continue;
        /* Is there a time, and is it outside the anchor's validity period? */
        if ((nowUnixSecOpt != NULL) && (!SSFX509IsValid(anchorOut, *nowUnixSecOpt))) continue;
        if (!SSFX509CheckSKIDAKID(cert, anchorOut)) continue;
        /* Does the anchor's key fail to verify the signature? */
        if (!SSFX509VerifyCertSignature(cert, anchorOut))
        {
            /* Yes, is it one failed check too many for the chain? */
            (*failedInOut)++;
            if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
            {
                /* Yes, look no further */
                return false;
            }
            continue;
        }

        /* Is the anchor cert itself (pinned), or v1 or v2, whose CA status cannot be stated? */
        if (((certDerLen == trustDerLen[j]) && (memcmp(certDer, trustDer[j], certDerLen) == 0)) ||
            (anchorOut->version != 2u))
        {
            /* Yes, it is the issuer */
            return true;
        }
        /* No, is it a v3 certificate without Basic Constraints cA TRUE (RFC 5280 4.2.1.9)? */
        if ((!anchorOut->hasBasicConstraints) || (!anchorOut->isCA))
        {
            /* Yes, it cannot issue certificates */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: trust anchor[%u] issued a certificate but is not a CA (hasBC=%d isCA=%d)",
                j, anchorOut->hasBasicConstraints, anchorOut->isCA);
            *refusedOut = SSF_X509_VERIFY_ERR_NOT_CA;
            continue;
        }
        /* No, does Key Usage, when present, lack keyCertSign (RFC 5280 4.2.1.3)? */
        if ((anchorOut->hasKeyUsage) &&
            ((anchorOut->keyUsageBits & SSF_X509_KU_KEY_CERT_SIGN) == 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: trust anchor[%u] Key Usage lacks keyCertSign (KU=0x%04X)", j,
                anchorOut->keyUsageBits);
            *refusedOut = SSF_X509_VERIFY_ERR_CA_KEY_USAGE;
            continue;
        }
        /* No, it is the issuer */
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if path cert chainDer[idx] parses again into *cert, else false with *errOut set. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParsePathCert(const uint8_t **chainDer, const uint32_t *chainDerLen,
                                  uint8_t idx, SSFX509Cert_t *certOut, SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE(idx < SSF_X509_CONFIG_MAX_CHAIN_DEPTH);
    SSF_REQUIRE(chainDer[idx] != NULL);
    SSF_REQUIRE(certOut != NULL);
    SSF_REQUIRE(errOut != NULL);

    /* Does it fail to parse? */
    if (!SSFX509Parse(chainDer[idx], chainDerLen[idx], certOut))
    {
        /* Yes, it parsed when the path was built, so fail closed */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "Chain: re-parse cert[%u] failed", idx);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_PARSE, idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cert is signed with MD2, MD5 or SHA-1 (RSA PKCS#1 v1.5, or ECDSA), else false. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsWeakSig(const SSFX509Cert_t *cert)
{
    static const uint8_t rsa[] = { 0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u };
    static const uint8_t ecdsaSha1[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x01u };
    const uint8_t *oid;

    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(cert->sigAlgOidRaw != NULL);
    oid = cert->sigAlgOidRaw;

    /* Is it pkcs-1 2 (MD2), 4 (MD5) or 5 (SHA-1)? */
    if ((cert->sigAlgOidRawLen == (sizeof(rsa) + 1u)) && (memcmp(oid, rsa, sizeof(rsa)) == 0))
    {
        /* Yes, or another pkcs-1 algorithm */
        return ((oid[sizeof(rsa)] == 2u) || (oid[sizeof(rsa)] == 4u) || (oid[sizeof(rsa)] == 5u));
    }
    return ((cert->sigAlgOidRawLen == sizeof(ecdsaSha1)) &&
            (memcmp(oid, ecdsaSha1, sizeof(ecdsaSha1)) == 0));
}

/* A chain being verified: the certificates sent, the path built from them, two parse slots */
typedef struct
{
    const uint8_t **chainDer;
    const uint32_t *chainDerLen;
    uint8_t chainLen;
    uint8_t path[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t pathLen;
    SSFX509Cert_t *subj;
    SSFX509Cert_t *iss;
    SSFX509VerifyErr_t *errOut;
} _SSFX509Chain_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of a sent certificate that issued ch's *subj, else MAX_CHAIN_DEPTH.         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFX509FindIssuer(_SSFX509Chain_t *ch, uint8_t cur, const bool *onPath,
                                  SSFX509VerifyCode_t refused, const uint64_t *nowUnixSecOpt,
                                  uint8_t *failedInOut, SSFX509VerifyErr_t *bestOut)
{
    const SSFX509Cert_t *subj;
    SSFX509Cert_t *iss;
    uint8_t rank = 0u;                  /* 0 none named it, 1 key id, 2 signature, 3 own checks */
    uint8_t j;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->iss != NULL);
    SSF_REQUIRE(cur < ch->chainLen);
    SSF_REQUIRE(onPath != NULL);
    SSF_REQUIRE(failedInOut != NULL);
    SSF_REQUIRE(bestOut != NULL);
    subj = ch->subj;
    iss = ch->iss;

    bestOut->code = _SSFX509IsWeakSig(subj) ? SSF_X509_VERIFY_ERR_SIGNATURE :
                                              SSF_X509_VERIFY_ERR_UNKNOWN_CA;
    bestOut->certIdx = cur;
    /* Did an anchor sign cur but cannot issue (certIdx chainLen names an anchor)? */
    if (refused != SSF_X509_VERIFY_OK)
    {
        /* Yes, that is the reason unless a certificate sent gives a more specific one */
        rank = 1u;
        bestOut->code = refused;
        bestOut->certIdx = ch->chainLen;
    }
    for (j = 1u; j < ch->chainLen; j++)
    {
        SSFX509VerifyErr_t err;

        if (onPath[j]) continue;
        if (!SSFX509Parse(ch->chainDer[j], ch->chainDerLen[j], iss)) continue;
        if (!_SSFX509NameEquals(&subj->issuer, &iss->subject)) continue;
        /* Do the key identifiers disagree? */
        if (!SSFX509CheckSKIDAKID(subj, iss))
        {
            /* Yes, is no more specific reason recorded? */
            if (rank < 1u)
            {
                /* Yes */
                rank = 1u;
                bestOut->code = SSF_X509_VERIFY_ERR_KEY_ID_MISMATCH;
                bestOut->certIdx = cur;
            }
            continue;
        }
        /* Does the candidate fail its own checks? */
        if (!_SSFX509PathCertCheck(iss, j, nowUnixSecOpt, &err))
        {
            /* Yes, is no more specific reason recorded? */
            if (rank < 3u)
            {
                /* Yes */
                rank = 3u;
                *bestOut = err;
            }
            continue;
        }
        /* No, does its key fail to verify the signature? */
        if (!SSFX509VerifyCertSignature(subj, iss))
        {
            /* Yes, is no more specific reason recorded? */
            if (rank < 2u)
            {
                /* Yes */
                rank = 2u;
                bestOut->code = SSF_X509_VERIFY_ERR_SIGNATURE;
                bestOut->certIdx = cur;
            }
            /* Is this one failed check too many for the chain? */
            (*failedInOut)++;
            if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
            {
                /* Yes, look no further */
                SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                    "Chain: %u signature checks failed at cert[%u], giving up",
                    (unsigned int)*failedInOut, cur);
                break;
            }
            continue;
        }
        /* No, *iss holds the issuer */
        return j;
    }
    return SSF_X509_CONFIG_MAX_CHAIN_DEPTH;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ch's path runs from the leaf to a trust anchor, which *ch->iss then holds.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509BuildPath(_SSFX509Chain_t *ch, const uint8_t **trustDer,
                              const uint32_t *trustDerLen, uint8_t trustCount,
                              const uint64_t *nowUnixSecOpt, uint8_t *failedInOut)
{
    bool onPath[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t i;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->iss != NULL);
    SSF_REQUIRE(ch->errOut != NULL);
    SSF_REQUIRE((ch->chainLen >= 1u) && (ch->chainLen <= SSF_X509_CONFIG_MAX_CHAIN_DEPTH));
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(failedInOut != NULL);

    for (i = 0; i < ch->chainLen; i++) onPath[i] = false;

    /* Does the leaf fail to parse (a candidate issuer that fails is never on the path)? */
    if (!SSFX509Parse(ch->chainDer[0], ch->chainDerLen[0], ch->subj))
    {
        /* Yes, malformed */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "Chain: parse cert[0] failed (%lu bytes)",
                                 (unsigned long)ch->chainDerLen[0]);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_PARSE, 0u);
        return false;
    }
    if (!_SSFX509PathCertCheck(ch->subj, 0u, nowUnixSecOpt, ch->errOut)) return false;

    /* Build the path up from the leaf; *subj holds its top, each candidate is parsed into *iss */
    ch->path[0] = 0u;
    onPath[0] = true;
    ch->pathLen = 1u;
    for (;;)
    {
        uint8_t cur = ch->path[ch->pathLen - 1u];
        uint8_t next;
        SSFX509VerifyErr_t best;
        SSFX509VerifyCode_t refused = SSF_X509_VERIFY_OK;

        /* Did a trust anchor issue cur? */
        if (_SSFX509FindAnchor(ch->subj, ch->chainDer[cur], ch->chainDerLen[cur], trustDer,
                               trustDerLen, trustCount, nowUnixSecOpt, ch->iss, &refused,
                               failedInOut))
        {
            /* Yes, the path is complete, and *iss holds the anchor from here on */
            return true;
        }
        /* No, did too many checks against anchors fail? */
        if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
        {
            /* Yes, look no further */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: %u signature checks failed at cert[%u], giving up",
                (unsigned int)*failedInOut, cur);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_SIGNATURE, cur);
            return false;
        }

        /* No, look for its issuer among the certificates sent and not yet on the path */
        next = _SSFX509FindIssuer(ch, cur, onPath, refused, nowUnixSecOpt, failedInOut, &best);

        /* Was no issuer found? */
        if (next == SSF_X509_CONFIG_MAX_CHAIN_DEPTH)
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: no trust anchor or usable issuer for cert[%u] (code %d, cert[%u])", cur,
                (int)best.code, best.certIdx);
            _SSF_X509_VERIFY_FAIL(ch->errOut, best.code, best.certIdx);
            return false;
        }
        /* No */
        ch->path[ch->pathLen] = next;
        onPath[next] = true;
        ch->pathLen++;

        /* The issuer found is the new top of the path */
        {
            SSFX509Cert_t *t = ch->subj;

            ch->subj = ch->iss;
            ch->iss = t;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every CA on ch's path, and the anchor, may issue what is below it.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckCAs(_SSFX509Chain_t *ch)
{
    const SSFX509Cert_t *ca;
    const SSFX509Cert_t *anchor;
    uint8_t numSubCAs = 0; /* CAs below, self-issued ones (key rollover) not counted */
    uint8_t i;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->iss != NULL);
    SSF_REQUIRE(ch->errOut != NULL);
    ca = ch->subj;
    anchor = ch->iss;

    /* Every intermediate is a CA allowed to sign, within its path length (Sec. 6.1.4 (h), (k)) */
    for (i = 1; i < ch->pathLen; i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->subj,
                                   ch->errOut)) return false;

        /* Are Basic Constraints absent or cA FALSE? */
        if ((!ca->hasBasicConstraints) || (!ca->isCA))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] not a CA (hasBC=%d isCA=%d)",
                ch->path[i], ca->hasBasicConstraints, ca->isCA);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_NOT_CA, ch->path[i]);
            return false;
        }

        /* Does Key Usage, when present, lack keyCertSign? */
        if ((ca->hasKeyUsage) && ((ca->keyUsageBits & SSF_X509_KU_KEY_CERT_SIGN) == 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] is CA but Key Usage lacks keyCertSign (KU=0x%04X)", ch->path[i],
                ca->keyUsageBits);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_CA_KEY_USAGE, ch->path[i]);
            return false;
        }

        /* Is the subordinate CA count below it over its pathLenConstraint? */
        if ((ca->pathLenConstraint >= 0) &&
            ((uint32_t)numSubCAs > (uint32_t)ca->pathLenConstraint))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] pathLenConstraint=%d but %u subordinate CAs present",
                ch->path[i], ca->pathLenConstraint, numSubCAs);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_PATH_LEN, ch->path[i]);
            return false;
        }
        /* Does it count toward the path length of the CAs above it (Sec. 6.1.4 (l))? */
        if (!_SSFX509IsSelfIssued(ca))
        {
            /* Yes */
            numSubCAs++;
        }
    }

    /* Do the path's subordinate CAs exceed the anchor's pathLenConstraint (Sec. 6.1.4 (k))? */
    if ((anchor->pathLenConstraint >= 0) &&
        ((uint32_t)numSubCAs > (uint32_t)anchor->pathLenConstraint))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: trust anchor pathLenConstraint=%d but %u subordinate CAs in chain",
            anchor->pathLenConstraint, numSubCAs);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_PATH_LEN, ch->chainLen);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every path cert's SANs satisfy the anchor's Name Constraints (6.1.4 (g)).     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckAnchorNC(_SSFX509Chain_t *ch)
{
    uint8_t i;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->iss != NULL);
    SSF_REQUIRE(ch->errOut != NULL);

    for (i = 0; (ch->iss->hasNameConstraints) && (i < ch->pathLen); i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->subj,
                                   ch->errOut)) return false;

        /* Is it a self-issued CA, which they do not apply to (Sec. 6.1.3 (b), (c))? */
        if ((i > 0u) && (_SSFX509IsSelfIssued(ch->subj))) continue;

        /* Does it violate them? */
        if (!_SSFX509NCValidateCert(ch->subj, ch->iss))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] SAN violates nameConstraints of trust anchor", ch->path[i]);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS, ch->path[i]);
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every subordinate of a constrained CA satisfies its constraints (6.1.4 (g)).  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckCANC(_SSFX509Chain_t *ch)
{
    uint8_t i;
    uint8_t j;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->iss != NULL);
    SSF_REQUIRE(ch->errOut != NULL);

    for (i = 1; i < ch->pathLen; i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->iss,
                                   ch->errOut)) return false;
        for (j = 0; (ch->iss->hasNameConstraints) && (j < i); j++)
        {
            if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[j], ch->subj,
                                       ch->errOut)) return false;

            /* Is it a self-issued CA, which they do not apply to? */
            if ((j > 0u) && (_SSFX509IsSelfIssued(ch->subj))) continue;

            /* Does the subordinate violate them? */
            if (!_SSFX509NCValidateCert(ch->subj, ch->iss))
            {
                /* Yes */
                SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                    "Chain: cert[%u] SAN violates nameConstraints of cert[%u]", ch->path[j],
                    ch->path[i]);
                _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS,
                                      ch->path[j]);
                return false;
            }
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the EKU is absent, any, or lists purpose (RFC 5280 Sec. 4.2.1.12).            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509LeafEKUAllows(const SSFX509Cert_t *leaf, SSFX509Purpose_t purpose)
{
    SSF_REQUIRE(leaf != NULL);

    /* Is there no EKU, or one that allows any purpose? */
    if ((!leaf->hasExtKeyUsage) || (leaf->ekuAnyPurpose))
    {
        /* Yes */
        return true;
    }
    /* No, the purpose's own key purpose must be listed */
    switch (purpose)
    {
    case SSF_X509_PURPOSE_SERVER_AUTH:
    case SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME:
        return leaf->ekuServerAuth;
    case SSF_X509_PURPOSE_CODE_SIGNING:
        return leaf->ekuCodeSigning;
    case SSF_X509_PURPOSE_EMAIL_PROTECTION:
        return leaf->ekuEmailProtection;
    case SSF_X509_PURPOSE_CLIENT_AUTH:
        return leaf->ekuClientAuth;
    default:
        return true;
    }
}

#if (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1)
/* --------------------------------------------------------------------------------------------- */
/* Returns true unless leaf's key is RSA and empty or outside the size and exponent policy.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509LeafRSAKeyOK(const SSFX509Cert_t *leaf)
{
    SSF_REQUIRE(leaf != NULL);

    /* Is the key not RSA? */
    if ((!_SSFX509OIDMatch(leaf->pubKeyAlgOidRaw, leaf->pubKeyAlgOidRawLen, _SSFX509OidRSA,
                           sizeof(_SSFX509OidRSA))) &&
        (!_SSFX509OIDMatch(leaf->pubKeyAlgOidRaw, leaf->pubKeyAlgOidRawLen, _SSFX509OidRSAPSS,
                           sizeof(_SSFX509OidRSAPSS))))
    {
        /* Yes */
        return true;
    }
    /* No, is it present and within policy? */
    return ((leaf->pubKeyLen != 0u) &&
            (_SSFX509RSAKeyPolicyOK(leaf->pubKey, leaf->pubKeyLen)));
}
#endif /* (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1) */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ch's leaf, parsed into *ch->subj, may be used for purpose.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckLeafPurpose(_SSFX509Chain_t *ch, SSFX509Purpose_t purpose)
{
    const SSFX509Cert_t *leaf;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->errOut != NULL);
    SSF_REQUIRE((purpose > SSF_X509_PURPOSE_MIN) && (purpose < SSF_X509_PURPOSE_MAX));
    leaf = ch->subj;

    /* The anchor is not needed after this: *subj takes the leaf for the leaf checks */
    if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, 0u, ch->subj, ch->errOut))
        return false;

    /* Does leaf EKU, when present, lack the purpose and anyExtendedKeyUsage (Sec. 4.2.1.12)? */
    if (!_SSFX509LeafEKUAllows(leaf, purpose))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf EKU lacks the purpose %d (serverAuth=%d clientAuth=%d codeSigning=%d "
            "emailProtection=%d)", purpose, leaf->ekuServerAuth, leaf->ekuClientAuth,
            leaf->ekuCodeSigning, leaf->ekuEmailProtection);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_EKU, 0u);
        return false;
    }

    /* Signed data: does leaf KU, when present, lack digitalSignature and nonRepudiation? */
    if (((purpose == SSF_X509_PURPOSE_CODE_SIGNING) ||
         (purpose == SSF_X509_PURPOSE_EMAIL_PROTECTION)) && (leaf->hasKeyUsage) &&
        ((leaf->keyUsageBits &
          (SSF_X509_KU_DIGITAL_SIGNATURE | SSF_X509_KU_NON_REPUDIATION)) == 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf Key Usage lacks digitalSignature and nonRepudiation (KU=0x%04X)",
            leaf->keyUsageBits);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE, 0u);
        return false;
    }

    /* TLS server or client: does leaf KU, when present, lack digitalSignature (8446 4.4.2.2)? */
    if (((purpose == SSF_X509_PURPOSE_SERVER_AUTH) ||
         (purpose == SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME) ||
         (purpose == SSF_X509_PURPOSE_CLIENT_AUTH)) && (leaf->hasKeyUsage) &&
        ((leaf->keyUsageBits & SSF_X509_KU_DIGITAL_SIGNATURE) == 0u))
    {
        /* Yes, the key cannot sign CertificateVerify */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: TLS leaf Key Usage lacks digitalSignature (KU=0x%04X)",
            leaf->keyUsageBits);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE, 0u);
        return false;
    }

#if (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1)
    /* Is the leaf's key RSA, and outside the size and exponent policy its issuers met? */
    if (!_SSFX509LeafRSAKeyOK(leaf))
    {
        /* Yes, a peer could not rely on what it signs */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf RSA key outside policy (min %u bits, odd e of 3 to %u bits)",
            (unsigned int)SSF_X509_CONFIG_RSA_MIN_BITS,
            (unsigned int)SSF_X509_CONFIG_RSA_MAX_EXP_BITS);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_LEAF_KEY, 0u);
        return false;
    }
#endif /* (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1) */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no path cert carries a critical extension this verifier does not understand.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckCriticalExts(_SSFX509Chain_t *ch)
{
    const SSFX509Cert_t *c;
    uint8_t i;
    uint8_t e;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->errOut != NULL);
    c = ch->subj;

    /* RFC 5280 Sec. 4.2 */
    for (i = 0; i < ch->pathLen; i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->subj,
                                   ch->errOut)) return false;
        for (e = 0; e < c->extsLen; e++)
        {
            if (!c->exts[e].critical) continue;
            if (_SSFX509IsKnownExtension(c->exts[e].oidRaw, c->exts[e].oidRawLen)) continue;
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] has unrecognized critical extension (OID %lu bytes)",
                ch->path[i], (unsigned long)c->exts[e].oidRawLen);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_CRITICAL_EXT, ch->path[i]);
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ch's leaf names hostnameStr in a SAN (RFC 9525), else false.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckHostname(_SSFX509Chain_t *ch, const char *hostnameStr)
{
    const SSFX509Cert_t *leaf;
    uint8_t hostIP[4];
    size_t hostLen;
    bool hostIsIPv4;
    bool hostIsIPv6;
    bool hostIsNumeric;
    bool matched = false;
    SSFX509SAN_t san;
    uint32_t sanOffset = 0;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(ch->subj != NULL);
    SSF_REQUIRE(ch->errOut != NULL);
    SSF_REQUIRE(hostnameStr != NULL);
    leaf = ch->subj;

    /* *subj holds the last path certificate checked before this: parse the leaf again */
    if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, 0u, ch->subj, ch->errOut))
        return false;

    /* The reference identity type picks the one SAN type it may match (RFC 9525 6.3) */
    hostIsIPv4 = _SSFX509ParseIPv4(hostnameStr, hostIP);
    /* A ':' (IPv6, unsupported) or an over-long hostname matches nothing */
    hostIsIPv6 = ((!SSFStrLen(hostnameStr, _UB_DNS_NAME + 1u, &hostLen)) ||
                  (memchr(hostnameStr, ':', hostLen) != NULL));
    /* A non-canonical numeric host ("010.0.0.1") matches nothing */
    hostIsNumeric = _SSFX509IsNumericHost(hostnameStr);

    while ((!matched) && (SSFX509SANNext(leaf, &sanOffset, &san)))
    {
        /* Is the hostname a DNS name and this SAN a dNSName? */
        if ((!hostIsIPv4) && (!hostIsIPv6) && (!hostIsNumeric) &&
            (san.type == SSF_X509_SAN_DNS))
        {
            /* Yes */
            matched = _SSFX509HostnameMatch(hostnameStr, san.val, san.valLen);
        }
        /* No, is the hostname an IPv4 literal and this SAN an iPAddress? */
        else if ((hostIsIPv4) && (san.type == SSF_X509_SAN_IP))
        {
            /* Yes */
            matched = _SSFX509IPAddressMatch(hostnameStr, san.val, san.valLen);
        }
        /* No, the types differ, or an IPv6 literal, which is not supported, never matches */
    }

    /* Was the hostname not matched? */
    if (!matched)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: hostname '%s' not matched in SAN (sanLen=%lu)", hostnameStr,
            (unsigned long)leaf->sanLen);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_HOSTNAME, 0u);
        return false;
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* As SSFX509VerifyChainEx, with failed signature checks counted in *failedInOut over calls.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChainLimit(const uint8_t **chainDer, const uint32_t *chainDerLen,
                             uint8_t chainLen,
                             const uint8_t **trustDer, const uint32_t *trustDerLen,
                             uint8_t trustCount, SSFX509Purpose_t purpose,
                             const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                             uint8_t *failedInOut, SSFX509VerifyErr_t *errOut)
{
    SSFX509Cert_t slot[2];
    _SSFX509Chain_t ch;
    uint8_t i;

    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE(chainLen >= 1u);
    SSF_REQUIRE(chainLen <= SSF_X509_CONFIG_MAX_CHAIN_DEPTH);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(trustCount >= 1u);
    SSF_REQUIRE((purpose > SSF_X509_PURPOSE_MIN) && (purpose < SSF_X509_PURPOSE_MAX));
    SSF_REQUIRE((purpose != SSF_X509_PURPOSE_SERVER_AUTH) ||
                ((hostnameStrOpt != NULL) && (hostnameStrOpt[0] != '\0')));
    SSF_REQUIRE((purpose != SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME) || (hostnameStrOpt == NULL));
    SSF_REQUIRE((purpose != SSF_X509_PURPOSE_CLIENT_AUTH) || (hostnameStrOpt == NULL));
    SSF_REQUIRE(failedInOut != NULL);
    SSF_REQUIRE(errOut != NULL);

    errOut->code = SSF_X509_VERIFY_OK;
    errOut->certIdx = 0;

    /* Did earlier calls already use up the failed checks allowed? */
    if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
    {
        /* Yes, look no further */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: %u signature checks already failed, giving up", (unsigned int)*failedInOut);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_SIGNATURE, 0u);
        return false;
    }
    /* No */
    for (i = 0; i < chainLen; i++)
    {
        SSF_REQUIRE(chainDer[i] != NULL);
    }
    ch.chainDer = chainDer;
    ch.chainDerLen = chainDerLen;
    ch.chainLen = chainLen;
    ch.pathLen = 0u;
    ch.subj = &slot[0];
    ch.iss = &slot[1];
    ch.errOut = errOut;

    /* RFC 5280 6.1: build the path, then check it in the order the stages are listed */
    if (!_SSFX509BuildPath(&ch, trustDer, trustDerLen, trustCount, nowUnixSecOpt, failedInOut))
        return false;
    if (!_SSFX509CheckCAs(&ch)) return false;
    if (!_SSFX509CheckAnchorNC(&ch)) return false;
    if (!_SSFX509CheckLeafPurpose(&ch, purpose)) return false;
    if (!_SSFX509CheckCANC(&ch)) return false;
    if (!_SSFX509CheckCriticalExts(&ch)) return false;

    /* Is it server authentication, where the leaf must name hostnameStrOpt in a SAN? */
    if (purpose == SSF_X509_PURPOSE_SERVER_AUTH)
    {
        /* Yes */
        return _SSFX509CheckHostname(&ch, hostnameStrOpt);
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if chainDer[0] validates to a trust anchor for purpose; no time skips the dates. */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChainEx(const uint8_t **chainDer, const uint32_t *chainDerLen,
                          uint8_t chainLen,
                          const uint8_t **trustDer, const uint32_t *trustDerLen,
                          uint8_t trustCount, SSFX509Purpose_t purpose,
                          const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                          SSFX509VerifyErr_t *errOut)
{
    uint8_t failed = 0u;

    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(errOut != NULL);

    return SSFX509VerifyChainLimit(chainDer, chainDerLen, chainLen, trustDer, trustDerLen,
                                   trustCount, purpose, hostnameStrOpt, nowUnixSecOpt, &failed,
                                   errOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if chainDer[0] validates to a trust anchor for purpose at nowUnixSec.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChainPurpose(const uint8_t **chainDer, const uint32_t *chainDerLen,
                               uint8_t chainLen,
                               const uint8_t **trustDer, const uint32_t *trustDerLen,
                               uint8_t trustCount, SSFX509Purpose_t purpose,
                               const char *hostnameStrOpt, uint64_t nowUnixSec,
                               SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(errOut != NULL);

    return SSFX509VerifyChainEx(chainDer, chainDerLen, chainLen, trustDer, trustDerLen,
                                trustCount, purpose, hostnameStrOpt, &nowUnixSec, errOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if chainDer[0] validates to a trust anchor and is issued for hostnameStr.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChain(const uint8_t **chainDer, const uint32_t *chainDerLen, uint8_t chainLen,
                        const uint8_t **trustDer, const uint32_t *trustDerLen, uint8_t trustCount,
                        const char *hostnameStr, uint64_t nowUnixSec,
                        SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(hostnameStr[0] != '\0');

    return SSFX509VerifyChainPurpose(chainDer, chainDerLen, chainLen, trustDer, trustDerLen,
                                     trustCount, SSF_X509_PURPOSE_SERVER_AUTH, hostnameStr,
                                     nowUnixSec, errOut);
}
