/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfcms configuration                                                */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_CMS_OPT_H_INCLUDE
#define SSF_CMS_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Longest CMS ContentInfo DER SSFCMSParse accepts, in bytes; longer inputs fail to parse. It   */
/* sizes nothing. The default holds an SLH-DSA-256f signature (49.9 KB) with its signer and one */
/* CA certificate (50.2 KB each); 24576 holds ML-DSA-87 with two certificates, 8192 is ample    */
/* without ML-DSA and SLH-DSA.                                                                  */
#ifndef SSF_CMS_CONFIG_MAX_DER_LEN
#define SSF_CMS_CONFIG_MAX_DER_LEN           (155648u)
#endif

/* Maximum SignerInfo entries retained; a SignedData with more fails to parse.                   */
/* 1 to 255 (enforced by ssfcms.c).                                                              */
#ifndef SSF_CMS_CONFIG_MAX_SIGNERS
#define SSF_CMS_CONFIG_MAX_SIGNERS           (2u)
#endif

/* Maximum embedded certificates retained; a SignedData with more fails to parse.                */
/* SSF_X509_CONFIG_MAX_CHAIN_DEPTH must be at least this + 1 (enforced by ssfcms.c).             */
#ifndef SSF_CMS_CONFIG_MAX_CERTS
#define SSF_CMS_CONFIG_MAX_CERTS             (4u)
#endif

/* Maximum digestAlgorithms entries retained; a SignedData with more fails to parse.             */
/* 1 to 255 (enforced by ssfcms.c).                                                              */
#ifndef SSF_CMS_CONFIG_MAX_DIGEST_ALGS
#define SSF_CMS_CONFIG_MAX_DIGEST_ALGS       (2u)
#endif

/* Largest signedAttrs encoding, header included, that can be re-tagged for signature checking;  */
/* a signer with a longer one fails verification. Sizes an on-stack buffer in the verifier.       */
#ifndef SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN
#define SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN  (512u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_CMS_OPT_H_INCLUDE */
