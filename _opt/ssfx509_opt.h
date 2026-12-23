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

/* Minimum RSA modulus size in bits to verify with, >= 1024 and >= SSF_RSA_CONFIG_VERIFY_MIN_BITS */
#ifndef SSF_X509_CONFIG_RSA_MIN_BITS
#define SSF_X509_CONFIG_RSA_MIN_BITS         (2048u)
#endif

/* Widest RSA public exponent in bits to verify with, 17..256; the time to verify grows with it */
#ifndef SSF_X509_CONFIG_RSA_MAX_EXP_BITS
#define SSF_X509_CONFIG_RSA_MAX_EXP_BITS     (32u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_X509_OPT_H_INCLUDE */
