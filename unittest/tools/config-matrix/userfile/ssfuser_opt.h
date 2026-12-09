/* Test user option file for the config-matrix userfile row (wip/opt_override_plan.txt).   */
/* Built with -DSSF_CONFIG_USER_FILE=\"ssfuser_opt.h\": sets one option per module (or more)  */
/* to a non-default value. features.sh fails on a 'redefined' warning (an option SSF did not  */
/* guard) and check.c asserts every value took effect.                                       */
#ifndef SSF_USER_OPT_H_INCLUDE
#define SSF_USER_OPT_H_INCLUDE

/* Port code group: cfg on a port's NV storage, modeled as blank storage (as cfgnoram). The */
/* text differs from SSF's stubs, so a missing group guard is a 'redefined' warning.        */
#define SSF_CFG_ENABLE_STORAGE_RAM (0u)
#define SSF_CFG_ERASE_STORAGE(id) { (void)(id); }
#define SSF_CFG_WRITE_STORAGE(buf, len, id, off) { (void)(buf); (void)(len); (void)(id); (void)(off); }
#define SSF_CFG_READ_STORAGE(buf, len, id, off) { (void)(id); (void)(off); memset(buf, 0xff, len); }

/* Application state machines and events, appended to ssfsm's enums */
#define SSF_SM_USER_MACHINES SSF_SM_APP_TEST,
#define SSF_SM_USER_EVENTS SSF_SM_EVENT_APP_TEST_1, SSF_SM_EVENT_APP_TEST_2,

/* Options */
#define SSF_CONFIG_BN_MICROBENCH              (0u)
#define SSF_CONFIG_EC_MICROBENCH              (0u)
#define SSF_CONFIG_CRYPT_CT_TIMING_TEST       (0u)
#define SSF_CONFIG_MQTTC_UNIT_TEST_BROKER     (0u)
#define SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN  (2048u)
#define SSF_BFIFO_MULTI_BYTE_ENABLE           (0u)
#define SSF_CFG_MAX_SECTORS                   (4u)
#define SSF_CLI_MAX_CMD_HIST                  (8u)
#define SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN   (1024u)
#define SSF_CRYPT_CONFIG_PROFILE              SSF_CRYPT_PROFILE_MAX_PERF
#define SSF_DTIME_STRUCT_STRICT_CHECK         (0u)
#define SSF_EC_CONFIG_ENABLE_P384             (0u)
#define SSF_ED25519_CONFIG_STACK_SCRUB_SIZE   (2048u)
#define SSF_FS_WORK_BUF_SIZE                  (128u)
#define SSF_FSR_WORK_BUF_SIZE                 (128u)
#define SSF_GOBJ_CONFIG_MAX_IN_DEPTH          (6u)
#define SSF_HEAP_SET_BLOCK_CHECK              (1u)
#define SSF_HMAC_CONFIG_ENABLE_SHA3           (1u)
#define SSF_INI_CONFIG_MAX_IN_LEN             (4095u)
#define SSF_ISO8601_ERR_STR                   "9999-99-99T99:99:99"
#define SSF_JSON_CONFIG_ENABLE_FLOAT_GEN      (0u)
#define SSF_LMS_CONFIG_MAX_LEVELS             (2u)
#define SSF_LPTASK_CONFIG_MAX_QUEUE_DEPTH     (12u)
#define SSF_MLDSA_CONFIG_ENABLE_44            (1u)
#define SSF_MLKEM_CONFIG_ENABLE_512           (1u)
#define SSF_MPOOL_DEBUG                       (1u)
#define SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS    (12u)
#define SSF_NETSOCK_CONFIG_MAX_ADDRS          (6u)
#define SSF_PRNG_CONFIG_KEY_BITS              (256u)
#define SSF_RS_MAX_CHUNK_SIZE                 (100u)
#define SSF_RSA_CONFIG_MILLER_RABIN_ROUNDS    (8u)
#define SSF_SHA3_CONFIG_FAST_PERMUTATION      (1u)
#define SSF_SLHDSA_CONFIG_ENABLE_SHAKE        (0u)
#define SSF_SM_MAX_ACTIVE_EVENTS              (32u)
#define SSF_TLS_CONFIG_MAX_ALPN_LEN           (64u)
#define SSF_TLSC_CONFIG_GROUP_X25519MLKEM768  (1u)
#define SSF_TLV_ENABLE_FIXED_MODE             (1u)
#define SSF_UBJSON_CONFIG_MAX_IN_DEPTH        (6u)
#define SSF_VTED_PROMPT_BASE_STR              "app> "
#define SSF_X25519_CONFIG_STACK_SCRUB_SIZE    (2048u)
#define SSF_X509_CONFIG_MAX_EXTENSIONS        (20u)

#endif /* SSF_USER_OPT_H_INCLUDE */
