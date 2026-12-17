/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfx509 configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_X509_OPT_H_INCLUDE
#define SSF_X509_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Largest DER TBSCertificate or Certificate in bytes the encoder will produce */
#ifndef SSF_X509_CONFIG_MAX_CERT_SIZE
#define SSF_X509_CONFIG_MAX_CERT_SIZE        (4096u)
#endif

/* Maximum certificates in a chain passed to SSFX509VerifyChain() and kept by ssftlsc, 1..255 */
#ifndef SSF_X509_CONFIG_MAX_CHAIN_DEPTH
#define SSF_X509_CONFIG_MAX_CHAIN_DEPTH      (6u)
#endif

/* Maximum extensions retained in SSFX509Cert_t.exts; a certificate with more fails to parse */
#ifndef SSF_X509_CONFIG_MAX_EXTENSIONS
#define SSF_X509_CONFIG_MAX_EXTENSIONS       (16u)
#endif

/* Maximum permitted and maximum excluded Name Constraints subtrees retained per certificate */
#ifndef SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS
#define SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS (8u)
#endif

/* Maximum SAN entries retained in SSFX509Cert_t.san; a certificate with more fails to parse */
#ifndef SSF_X509_CONFIG_MAX_SAN_ENTRIES
#define SSF_X509_CONFIG_MAX_SAN_ENTRIES      (8u)
#endif

/* Minimum RSA modulus size in bits for any RSA key used to verify a signature, >= 1024 and   */
/* >= SSF_RSA_CONFIG_VERIFY_MIN_BITS (ssfrsa_opt.h), below which RSA verify refuses any key    */
#ifndef SSF_X509_CONFIG_RSA_MIN_BITS
#define SSF_X509_CONFIG_RSA_MIN_BITS         (2048u)
#endif

/* Widest public exponent in bits of any RSA key used to verify a signature, 17..256. The time   */
/* to verify grows with it, and a peer chooses the keys in the chain it sends; nearly every key */
/* has 65537 (17 bits). Raise it only for a PKI that uses wider ones.                           */
#ifndef SSF_X509_CONFIG_RSA_MAX_EXP_BITS
#define SSF_X509_CONFIG_RSA_MAX_EXP_BITS     (32u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_X509_OPT_H_INCLUDE */
