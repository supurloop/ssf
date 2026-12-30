#!/bin/sh
# Crypto configuration matrix on Linux / macOS: build the tree under each configuration below
# and confirm it builds warning-free and that the RSA/EC-dependent unit tests pass.
#
# One feature option off at a time (switches run.sh in this directory does not cover):
#
#   pkcs1off     SSF_RSA_CONFIG_ENABLE_PKCS1_V15 0
#   pssoff       SSF_RSA_CONFIG_ENABLE_PSS 0
#   keygenoff    SSF_RSA_CONFIG_ENABLE_KEYGEN 0
#   p256off      SSF_EC_CONFIG_ENABLE_P256 0 (also runs the HTTP tests: their https checks
#                switch the client certificate to Ed25519)
#   p384off      SSF_EC_CONFIG_ENABLE_P384 0
#   signoff      SSF_ECDSA_CONFIG_ENABLE_SIGN 0
#   fb256off     SSF_EC_CONFIG_FIXED_BASE_P256 0
#   fb384off     SSF_EC_CONFIG_FIXED_BASE_P384 0
#   rsamin1024   SSF_RSA_CONFIG_VERIFY_MIN_BITS 1024 (the RSA verify floor at its lowest: the
#                RFC 8448 traces, with their 1024-bit server key, run to the end; also runs
#                the HTTP tests)
#   comb4, comb5 SSF_EC_FIXED_BASE_COMB_H 4 and 5 (the smaller fixed-base tables)
#   signverify   SSF_ECDSA_CONFIG_VERIFY_AFTER_SIGN 1
#   scrub0       SSF_ECDSA_CONFIG_ENABLE_STACK_SCRUB, SSF_ED25519_CONFIG_ENABLE_STACK_SCRUB and
#                SSF_X25519_CONFIG_ENABLE_STACK_SCRUB 0
#   tlstrace0    SSF_TLS_CONFIG_ENABLE_TRACE 0 (its default when no unit tests are built)
#   ctmul32      SSF_CRYPT_CONFIG_CT_MUL32 1 (the branch-free 32 x 32 -> 64 multiply on the host;
#                runs the tests of every module that uses SSF_CT_MUL32 / SSF_CT_SMUL32)
#
# SHA-3 in HMAC / HKDF (wip/sha3_plan.txt 15.12); these rows run only the SHA-3, HMAC, HKDF, TLS
# and ECDSA tests:
#
#   hmacsha3     SSF_HMAC_CONFIG_ENABLE_SHA3 1 (HMAC-SHA3 and HKDF-SHA3; off by default)
#   sha3off      SSF_SHA3_CONFIG_ENABLE 0 (ssfsha3 compiled to nothing; ML-KEM, ML-DSA and the
#                LMS and SLH-DSA SHAKE families, which need it, off too; also runs the LMS,
#                SLH-DSA, X.509 and CMS tests)
#   sha3fast     SSF_SHA3_CONFIG_FAST_PERMUTATION 1 (the fused-round Keccak-f[1600] under every
#                SHA-3 user; also runs the ML-KEM, ML-DSA and SLH-DSA tests)
#
# ML-KEM parameter sets (ssfmlkem; default 768 and 1024); these rows run the ML-KEM and TLS
# server tests:
#
#   mlkem512     SSF_MLKEM_CONFIG_ENABLE_512 1, 768 0, 1024 0
#   mlkem768     SSF_MLKEM_CONFIG_ENABLE_768 1, 512 0, 1024 0
#   mlkem1024    SSF_MLKEM_CONFIG_ENABLE_1024 1, 512 0, 768 0
#   mlkemall     all three sets
#
# ML-DSA parameter sets (ssfmldsa; default 65 and 87, signing built); these rows run the
# ML-DSA, X.509, CMS, private key, TLS client and server tests (ML-DSA certificates, key files,
# signers and TLS authentication, wip/mldsa_plan.txt 13 to 15):
#
#   mldsa44      SSF_MLDSA_CONFIG_ENABLE_44 1, 65 0, 87 0
#   mldsa65only  SSF_MLDSA_CONFIG_ENABLE_65 1, 44 0, 87 0
#   mldsa87only  SSF_MLDSA_CONFIG_ENABLE_87 1, 44 0, 65 0
#   mldsaall     all three sets
#   mldsaverify  SSF_MLDSA_CONFIG_ENABLE_SIGN 0 (verify-only module), all three sets
#   mldsaoff     every set 0 (ssfmldsa compiled to nothing; ssfx509 refuses ML-DSA)
#
# LMS / HSS hash families and levels (ssflms; default all four families, 8 levels); these rows
# run the LMS, X.509 and CMS tests (HSS certificates and key files, wip/lms_plan.txt 12;
# sha3off above covers the SHA-256 families with SHA-3 off):
#
#   lmssha256    the SHA-256 families only (SHA-256 and SHA-256/192)
#   lmsm24       SHA-256/192 only (the CNSA 2.0 parameter family)
#   lmsshake     the SHAKE256 families only
#   lmsoff       every family 0 (ssflms compiled to nothing; the test is a stub)
#   lmslevels1   SSF_LMS_CONFIG_MAX_LEVELS 1 (HSS keys of one level only)
#
# SLH-DSA hash families (ssfslhdsa; default both); these rows run the SLH-DSA, X.509 and CMS
# tests (SLH-DSA certificates and key files, CMS signers, wip/slhdsa_plan.txt 12 and 13;
# sha3off above also covers SHA2 alone with SHA-3 off):
#
#   slhdsasha2   SSF_SLHDSA_CONFIG_ENABLE_SHA2 1, SHAKE 0
#   slhdsashake  SSF_SLHDSA_CONFIG_ENABLE_SHAKE 1, SHA2 0
#   slhdsaoff    both 0 (ssfslhdsa compiled to nothing; ssfx509 and ssfcms refuse SLH-DSA)
#
# Hybrid groups in the TLS client (ssftlsc, SSF_TLSC_CONFIG_GROUP_*; default X25519MLKEM768 2,
# SecP256r1MLKEM768 and SecP384r1MLKEM1024 1, wip/mlkem_plan.txt 19); these rows run the TLS,
# TLS client, HTTP, MQTT and AWS provisioning tests:
#
#   tlscpq0      every group 0 (classical groups only)
#   tlscpqxm     X25519MLKEM768 2, the NIST-curve hybrids 0
#   tlscpqonly   SSF_TLSC_CONFIG_PQ_ONLY 1 (the X25519MLKEM768 share only; classical groups
#                through a HelloRetryRequest)
#   tlscpq256    SecP256r1MLKEM768 2, X25519MLKEM768 1 (its share in ClientHello1)
#   tlscpq384    SecP384r1MLKEM1024 2, X25519MLKEM768 1, PQ_ONLY 1
#   tlscpqhrr    every group 1 (listed; each reached through a HelloRetryRequest)
#   tlsccookie   classical groups, ALPN at its 217 maximum, a 256-byte cookie promised (T19)
#
# ML-DSA authentication in the TLS client (ssftlsc; default 2 when a set and signing are built,
# wip/mldsa_plan.txt 15) and its handshake message limit; the same tests:
#
#   tlscmldsa0   SSF_TLSC_CONFIG_MLDSA 0 (no ML-DSA scheme offered)
#   tlscmldsa1   SSF_TLSC_CONFIG_MLDSA 1 (ML-DSA servers verified; no ML-DSA client key)
#   tlschsmsg    SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG 24000 (an ML-DSA-87 chain of three
#                certificates is received)
#
# The TLS server (ssftlsd; its tests, the ssftlsc loopback among them, also run in every row
# above that runs the TLS client or ML-KEM tests, and in the one-option-off rows); these rows
# run the TLS and TLS server tests:
#
#   tlsdhrr0     SSF_TLSD_CONFIG_HRR_FOR_PQ 0 (a classical share is used, no upgrade retry)
#   tlsdsmall    SSF_TLSD_CONFIG_MAX_RECV_RECORD 2048, MAX_SEND_RECORD 768
#   tlsdperm3    SSF_TLSD_CONFIG_MAX_HANDSHAKES 3
#   tlsdoptout0  SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT 0 (client certificate dates always checked)
#
# JSON parser limits (ssfjson), changed from their defaults:
#
#   json2k       SSF_JSON_CONFIG_MAX_IN_LEN 2047 with SSF_AWSPROV_CONFIG_RX_SIZE and _REG_REQ_SIZE
#                2048 (the limit before ssfawsprov; RX_SIZE - 1 and REG_REQ_SIZE - 1 must not
#                exceed it)
#   jsonbig      SSF_JSON_CONFIG_MAX_IN_LEN 65534
#   jsondepth4   SSF_JSON_CONFIG_MAX_IN_DEPTH 4 (the default before 10)
#   jsonascii    SSF_JSON_CONFIG_ASCII_OUTPUT 1 (non-ASCII written as \uXXXX; AWSPROV-G10)
#
# ssfawsprov buffers at their minimum (responses must then be refused):
#
#   awsprovmin   SSF_AWSPROV_CONFIG_TOKEN_SIZE 2, SSF_AWSPROV_CONFIG_CERT_DER_SIZE 256
#
# MQTT client string limits (ssfmqttc), these rows also run the ssfmqttc / ssfmqttpkt tests:
#
#   mqttcsmall   the pre-AWSPROV-G05 defaults: client id, host, user name, password 64; topic 128;
#                SSF_AWSPROV_CONFIG_THING_NAME_SIZE 64 to fit the client id
#   mqttcbig     client id, topic, user name 65536; password 65535 (the protocol maximums;
#                no inbound topic is too long, so the too-long-topic tests are skipped)
#   mqttctopic64k topic 65535, the largest at which an inbound topic can still be too long
#
# Bare metal (SSF_CONFIG_ENABLE_THREAD_SUPPORT in ssfport.h), also runs the MQTT, ssfsm, HTTP,
# SNTP, ssffs and ssffsr tests:
#
#   thread0      SSF_CONFIG_ENABLE_THREAD_SUPPORT 0 (ssfsm handles an event at once when no
#                handler is running; build-arm.sh builds this way but runs no tests)
#
# Configuration storage on a port's own NV storage instead of RAM (F3b), and at its smallest sizes;
# these rows run only the ssfcfg test (the dataId bound, and in cfgnoram reads of the shipped
# blank-storage port macros):
#
#   cfgnoram     SSF_CFG_ENABLE_STORAGE_RAM 0
#   cfgmin       SSF_CFG_MAX_STORAGE_SIZE 17, WRITE_CHECK_CHUNK_SIZE 1, MAX_SECTORS 1: the smallest
#   cfgsec2      SSF_CFG_MAX_SECTORS 2
#
# HTTP client and parser options at their edges (HTTPC-V03); these rows run only the ssfhttphdr
# and ssfhttpc tests (httpcmqttc also the MQTT ones), since the ssfsm pools may be too small for
# the other suites:
#
#   httpc1       SSF_HTTPC_CONFIG_MAX_CONNS 1, ssfsm pools at its floor (2 timers, 4 events)
#   httpc64      SSF_HTTPC_CONFIG_MAX_CONNS 64, pools at its floor (128 timers, 256 events)
#   httpcfloor   the default 4 connections, pools exactly at the floor (8 timers, 16 events)
#   httpcmqttc   the floor plus ssfmqttc's (4 timers; 5 events, 4 timer events and 3 packets)
#   fields1, fields24, fields255   SSF_HTTP_CONFIG_MAX_FIELDS (24 was the default before V02)
#   trailer0     SSF_HTTP_CONFIG_MAX_TRAILER_SIZE 0 (any trailer field refused)
#   chunkline1, chunkline64k       SSF_HTTP_CONFIG_MAX_CHUNK_LINE 1 and 65535 (chunkline1 runs no
#                ssfhttpd test: it reads the server's chunked responses with the same parser)
#   interim0, interim255           SSF_HTTPC_CONFIG_MAX_INTERIM
#   host2        SSF_HTTPC_CONFIG_MAX_HOST_SIZE 2 (a one-character host)
#   bufmin       SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE and _MIN_RX_BUF_SIZE 64, the lowest accepted
#   tls0         SSF_HTTPC_CONFIG_ENABLE_TLS 0 (plain TCP only; the https tests compile out)
#
# HTTP server options at their edges (HTTPD-V04); these rows run the ssfhttphdr and ssfhttpd
# tests (HTTP_TESTS above also runs ssfhttpd, so the parser rows reach the server too):
#
#   httpd1, httpd64              SSF_HTTPD_CONFIG_MAX_CONNS 1 and 64
#   httpdlis1, httpdlis8         SSF_HTTPD_CONFIG_MAX_LISTENERS 1 and 8
#   httpdrx256, httpdrx64k       SSF_HTTPD_CONFIG_RX_BUF_SIZE 256 and 65535
#   httpdtx512   SSF_HTTPD_CONFIG_TX_BUF_SIZE 512 with SSF_HTTPD_CONFIG_ENABLE_CORS 0 (CORS
#                needs 1024)
#   httpdtx8k, httpdtx64k        SSF_HTTPD_CONFIG_TX_BUF_SIZE 8192 and 65535
#   httpdparams1, httpdparams16  SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS 1 and 16
#   httpdlinger1 SSF_HTTPD_CONFIG_LINGER_TICKS 1
#   httpdpoll1   SSF_HTTPD_CONFIG_POLL_TICKS 1
#   httpdcors0, httpdsse0, httpdstatic0   one feature compiled out
#   httpdmin     every option at its floor and every feature out (1 connection, 1 listener,
#                RX 256, TX 512, 1 route parameter, linger and poll 1 tick)
#
# SNTP client options at their edges (SNTPC-V03); these rows run only the ssfsntpc tests:
#
#   sntpc1, sntpc2               SSF_SNTPC_CONFIG_MAX_SERVERS 1 and 2
#   sntpchost2, sntpchost256     SSF_SNTPC_CONFIG_MAX_HOST_SIZE 2 (a one-character host) and 256
#   sntpcdist1, sntpcdist16k     SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS 1 and 16000
#   sntpcpoll1   SSF_SNTPC_CONFIG_IO_POLL_TICKS 1
#   sntpcpivot0, sntpcpivotmax   SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX 0 (1970) and 2085978496 (2036)
#
# Time base and ISO 8601 options (wip/ssfiso8601_refactor_plan.txt I0); these rows run only the
# ssfdtime and ssfiso8601 tests:
#
#   ticksus, ticksns     SSF_TICKS_PER_SEC 1000000 and 1000000000 (second fractions of 6 and 9
#                        digits; the default 1000 gives 3)
#   isofsec0             SSF_ISO8601_ALLOW_FSEC_TRUNC 0 (more fraction digits than the system
#                        keeps fail the conversion)
#   isonozone0           SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX 0 (a string without a zone fails)
#
# (ssfsm's pools at ssfsntpc's own floor, 1 timer and 3 events, cannot be a row: ssfhttpc in the
# same build refuses pools below its floor at compile time. wip/sntpc_plan.txt 17.7 runs it apart.)
#
# ssffs options at their edges (wip/fs_plan.txt 29, FS-V04); these rows run the ssffs and ssffssim
# tests. Each fixed-geometry ssffs test runs only where the options it was written for hold; the
# model test runs at any options (D102):
#
#   fsp2, fsp4, fsp8   SSF_FS_PROGRAM_UNIT 2, 4, 8 (the main build's -D in the ninja file; the
#                      ssffs-p1 program covers 1)
#   fswb1        SSF_FS_WORK_BUF_SIZE 1 at program unit 1 (the buffer must hold a unit)
#   fswb16, fswb4k     SSF_FS_WORK_BUF_SIZE 16 and 4096
#   fsenc0       SSF_FS_ENABLE_ENCRYPTION 0
#   fssec512     SSF_FS_SECTOR_SIZE 512, SSF_FS_MAX_FILE_SIZE 1536, SSF_FS_MIN_EXTENT 32 (the
#                default file size and extent do not fit 512-byte sectors)
#   fssec512x2   the same with SSF_FS_MAX_SECTORS 2
#   fssec512big  SSF_FS_SECTOR_SIZE 512 with the largest file it takes, 7423
#   fsodd        SSF_FS_SECTOR_SIZE 4099 at program unit 1
#   fssec5000    SSF_FS_SECTOR_SIZE 5000 at program unit 8
#   fssec32k     SSF_FS_SECTOR_SIZE 32768
#   fssec64k     SSF_FS_SECTOR_SIZE 65536, the largest
#   fsfsize40k   SSF_FS_MAX_FILE_SIZE 40000 in the default sectors
#   fsfsize100k  SSF_FS_MAX_FILE_SIZE 100000 in 64 KB sectors (stored length past 16 bits)
#   fsmaxsec2    SSF_FS_MAX_SECTORS 2, the smallest
#   fsfiles1     SSF_FS_MAX_FILES 1
#   fsfiles128, fsfiles2000   SSF_FS_MAX_FILES 128 and 2000 (tests that fill the index run where
#                a full index fits their volume)
#   fsfiles2000s32k   SSF_FS_MAX_FILES 2000 in 32 KB sectors, where a full index of 2000 fits
#   fsfsize1     SSF_FS_MAX_FILE_SIZE 1
#   fsminext64   SSF_FS_MIN_EXTENT 64
#   fsminext1024 SSF_FS_MIN_EXTENT 1024 (the splits of a reclaim's victim differ there)
#   fsminext1p1, fsminext4095p1   SSF_FS_MIN_EXTENT 1 and 4095, its ends, at program unit 1
#   fssimunread1, fssimunread255  SSF_FS_SIM_MAX_UNREADABLE 1 and 255, its ends; these rows run
#                only the ssffssim test
#
# ssffsr options at their edges (wip/stream_plan.txt 23, SS-V04); these rows run the ssffsr and
# ssffssim tests, which scale with the options (S39). The main build sets program unit 16, 4 KB
# sectors and 1024-byte records on the ninja file's cflags line; the ssffsr-p1 program covers
# the defaults (program unit 1, 64 KB sectors, 4096-byte records):
#
#   fsrp2, fsrp4, fsrp8  SSF_FSR_PROGRAM_UNIT 2, 4, 8
#   fsrsec512    SSF_FSR_SECTOR_SIZE 512, SSF_FSR_MAX_RECORD 100 (the smallest sector)
#   fsr64kp2, fsr64kp4, fsr64kp8, fsr64kp16   SSF_FSR_PROGRAM_UNIT 2 to 16 in the module's default
#                sector and record sizes, 64 KB and 4 KB (the build's own are smaller)
#   fsrsec512big, fsrsec4kbig   512 and 4096 (at program unit 1) with a record that fills a sector
#   fsrsec512r1  SSF_FSR_SECTOR_SIZE 512 at program unit 8, SSF_FSR_MAX_RECORD 1
#   fsrodd       SSF_FSR_SECTOR_SIZE 4099 at program unit 1
#   fsrsec5000   SSF_FSR_SECTOR_SIZE 5000 at program unit 8
#   fsrsec128k   SSF_FSR_SECTOR_SIZE 131072
#   fsrsec128kp1 the same at program unit 1 with the default record maximum, 4096
#   fsrrec1      SSF_FSR_MAX_RECORD 1
#   fsrrec1p1    SSF_FSR_MAX_RECORD 1 at program unit 1 in 64 KB sectors: the most records a
#                sector holds, about 5,000
#   fsrrec64k    SSF_FSR_MAX_RECORD 65535 with SSF_FSR_SECTOR_SIZE 131072
#   fsrwb1       SSF_FSR_WORK_BUF_SIZE 1 at program unit 1 (the buffer must hold a unit)
#   fsrwb16, fsrwb4k   SSF_FSR_WORK_BUF_SIZE 16 (one unit) and 4096
#   fsrcons4     SSF_FSR_MAX_CONSUMERS 4, the most
#   fsrenc0      SSF_FSR_ENABLE_ENCRYPTION 0
#
# The NAND simulator's options at their ends, and its error list past 8 bits; these rows run only
# the ssfnandsim test:
#
#   nandsimerr1    SSF_NAND_SIM_MAX_ERRORS 1
#   nandsimerr257  SSF_NAND_SIM_MAX_ERRORS 257 (the default 16 compiles the test of 257 errors
#                  in one codeword out)
#   nandsimerr65535  SSF_NAND_SIM_MAX_ERRORS 65535
#   nandsimcw1     SSF_NAND_SIM_MAX_CODEWORDS 1
#
# ssfnand options at the ends of their ranges, or as near as the test's device fits; these rows
# run only the ssfnand test:
#
#   nandpre0, nandpre1       SSF_NAND_PRE_ERASED 0 and 1 (0: the task erases nothing ahead)
#   nandpre3     SSF_NAND_PRE_ERASED 3 (the most uneven wear)
#   nandpre65534 SSF_NAND_PRE_ERASED 65534 (the task erases every free block ahead)
#   nandspare0, nandspare2   SSF_NAND_SPARE_BLOCKS 0 and 2
#   nandspare32  SSF_NAND_SPARE_BLOCKS 32, the most the test's device holds with two bad blocks
#   nandspare65533  SSF_NAND_SPARE_BLOCKS 65533 (the test's device is too small: only the refusals
#                run)
#   nandupper2, nandupper4, nandupper8   ssffs and ssffsr on ssfnand at program units 2, 4 and 8
#                (the program ssfnand-upper-p16 alone, at that unit; the build runs 1 and 16)
#   nandparts255 SSF_NAND_MAX_PARTS 255
#   nandcw1      SSF_NAND_SIM_MAX_CODEWORDS 1 (the test's device then has 1 codeword, not 2)
#   nanderr1     SSF_NAND_SIM_MAX_ERRORS 1 (the cases that need more bit errors at once are left
#                out)
#   nandmin      SSF_NAND_MAX_BLOCKS 40, MAX_PAGES_PER_BLOCK 8, MAX_PAGE_SIZE 512, MAX_SPARE_SIZE
#                16, MAX_SECTORS 6: the test's own device exactly
#   nandmax      SSF_NAND_MAX_BLOCKS 15808, MAX_PAGES_PER_BLOCK 512, MAX_PAGE_SIZE 16384,
#                MAX_SPARE_SIZE 2048 (the geometry cases then reach the largest device)
#
# Slow parts of the storage tests (spec T12), each at program units 16 and 1; minutes each, so they
# run only when named. slow_runs.txt beside this directory has the last results:
#
#   fsexhaust    the decay test of ssffs on every bit
#   fsrexhaust, fsrexhaustp1   the same for ssffsr, in 4 KB sectors (64 KB: over 50 min)
#   fsendure, fsrendure     their endurance tests, with the wear reports
#   nandupperall  ssffs and ssffsr on ssfnand with a fault at every NAND operation (NUP_STRIDE 1)
#
# The curve / RSA-size combinations and crypto profiles of run.sh (which needs MSBuild on
# Windows and runs the full suite), here with the targeted tests:
#
#   ecc-both     RSA 2048 / 3072 / 4096 all off
#   ecc-p256     RSA all off, P-384 off
#   ecc-p384     RSA all off, P-256 off
#   rsa2048      RSA 3072 and 4096 off          rsa3072   2048 and 4096 off
#   rsa4096      RSA 2048 and 3072 off          embmin    RSA-2048 and P-256 only
#   prof-min     SSF_CRYPT_CONFIG_PROFILE SSF_CRYPT_PROFILE_MIN_MEMORY
#   prof-max     SSF_CRYPT_CONFIG_PROFILE SSF_CRYPT_PROFILE_MAX_PERF
#
# Application option file (wip/opt_override_plan.txt): the build passes
# -DSSF_CONFIG_USER_FILE pointing at userfile/ssfuser_opt.h, which sets one option per module
# (and the cfg storage port macros) to a non-default value. An option SSF failed to guard is a
# 'redefined' warning; userfile/check.c then asserts every value took effect, and
# tools/optcheck --user that every name it sets is one SSF reads. Runs the tests of each module
# it changes:
#
#   userfile     SSF_CONFIG_USER_FILE "ssfuser_opt.h"
#
# Each variant is exported from the working tree (including uncommitted edits and new
# untracked files) into its own directory under unittest/build-cov/variants/, so the working tree is
# never modified. Only the RSA/EC-dependent, JSON and ssfawsprov unit tests run (and the MQTT
# tests in the mqttc and thread0 rows), one process each, so a full sweep takes a few minutes on a multi-core host.
#
# Usage:  unittest/tools/config-matrix/features.sh [variant ...]   (default: all)
#
# Env:    SSF_NINJA_JOBS   compile jobs at once (default: ninja's own, about the number of CPUs)
# Exit:   0 if every selected variant builds with no errors or warnings and every test
#         passes; 1 otherwise; 2 if a variant named is not in the table (none is run).
#         Per-variant logs: unittest/build-cov/variants/<variant>/.

set -u

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
R=$(cd -- "$script_dir/../../.." && pwd)
V=$R/unittest/build-cov/variants
TESTS="SSFRSAUnitTest SSFECUnitTest SSFECDSAUnitTest SSFX509UnitTest SSFCMSUnitTest SSFTLSUnitTest SSFPKeyUnitTest SSFTLSCUnitTest SSFTLSDUnitTest SSFJsonUnitTest SSFGObjUnitTest SSFAWSProvUnitTest"
MQTTC_TESTS="SSFMQTTPktUnitTest SSFMQTTCUnitTest"
HTTP_TESTS="SSFHTTPHdrUnitTest SSFHTTPCUnitTest SSFHTTPDUnitTest"
HTTPD_TESTS="SSFHTTPHdrUnitTest SSFHTTPDUnitTest"
SNTP_TESTS="SSFSNTPCUnitTest"
FS_TESTS="SSFFSUnitTest SSFFSSimUnitTest"
FSR_TESTS="SSFFSRUnitTest SSFFSSimUnitTest"
HMAC_TESTS="SSFSHA3UnitTest SSFHMACUnitTest SSFHKDFUnitTest SSFTLSUnitTest SSFTLSCUnitTest SSFECDSAUnitTest"

case "$(uname -s)" in
    Linux)  ninja_file=build-linux.ninja ;;
    Darwin) ninja_file=build.ninja ;;
    *)      echo "[features] unsupported host: $(uname -s)" >&2; exit 65 ;;
esac

# name|MACRO=value ... (each MACRO's #define in its _opt header is rewritten to the value)
RSA_OFF="SSF_RSA_CONFIG_ENABLE_2048=0 SSF_RSA_CONFIG_ENABLE_3072=0 SSF_RSA_CONFIG_ENABLE_4096=0"
MLKEM_OFF="SSF_MLKEM_CONFIG_ENABLE_512=0 SSF_MLKEM_CONFIG_ENABLE_768=0 SSF_MLKEM_CONFIG_ENABLE_1024=0"
MLDSA_OFF="SSF_MLDSA_CONFIG_ENABLE_44=0 SSF_MLDSA_CONFIG_ENABLE_65=0 SSF_MLDSA_CONFIG_ENABLE_87=0"
LMS_SHA256_OFF="SSF_LMS_CONFIG_ENABLE_SHA256_M32=0 SSF_LMS_CONFIG_ENABLE_SHA256_M24=0"
LMS_SHAKE_OFF="SSF_LMS_CONFIG_ENABLE_SHAKE_M32=0 SSF_LMS_CONFIG_ENABLE_SHAKE_M24=0"
SLHDSA_SHAKE_OFF="SSF_SLHDSA_CONFIG_ENABLE_SHAKE=0"
NAND_MIN="SSF_NAND_MAX_BLOCKS=40 SSF_NAND_MAX_PAGES_PER_BLOCK=8 SSF_NAND_MAX_PAGE_SIZE=512"
NAND_MIN="$NAND_MIN SSF_NAND_MAX_SPARE_SIZE=16 SSF_NAND_MAX_SECTORS=6"
NAND_MAX="SSF_NAND_MAX_BLOCKS=15808 SSF_NAND_MAX_PAGES_PER_BLOCK=512"
NAND_MAX="$NAND_MAX SSF_NAND_MAX_PAGE_SIZE=16384 SSF_NAND_MAX_SPARE_SIZE=2048"
HTTPD_MIN=""
HTTPD_MIN="$HTTPD_MIN SSF_HTTPD_CONFIG_MAX_CONNS=1 SSF_HTTPD_CONFIG_MAX_LISTENERS=1"
HTTPD_MIN="$HTTPD_MIN SSF_HTTPD_CONFIG_RX_BUF_SIZE=256 SSF_HTTPD_CONFIG_TX_BUF_SIZE=512"
HTTPD_MIN="$HTTPD_MIN SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS=1 SSF_HTTPD_CONFIG_LINGER_TICKS=1"
HTTPD_MIN="$HTTPD_MIN SSF_HTTPD_CONFIG_POLL_TICKS=1 SSF_HTTPD_CONFIG_ENABLE_CORS=0"
HTTPD_MIN="$HTTPD_MIN SSF_HTTPD_CONFIG_ENABLE_SSE=0 SSF_HTTPD_CONFIG_ENABLE_STATIC=0"
VARIANTS="
pkcs1off|SSF_RSA_CONFIG_ENABLE_PKCS1_V15=0
pssoff|SSF_RSA_CONFIG_ENABLE_PSS=0
keygenoff|SSF_RSA_CONFIG_ENABLE_KEYGEN=0
p256off|SSF_EC_CONFIG_ENABLE_P256=0
p384off|SSF_EC_CONFIG_ENABLE_P384=0
signoff|SSF_ECDSA_CONFIG_ENABLE_SIGN=0
fb256off|SSF_EC_CONFIG_FIXED_BASE_P256=0
fb384off|SSF_EC_CONFIG_FIXED_BASE_P384=0
rsamin1024|SSF_RSA_CONFIG_VERIFY_MIN_BITS=1024
comb4|SSF_EC_FIXED_BASE_COMB_H=4
comb5|SSF_EC_FIXED_BASE_COMB_H=5
signverify|SSF_ECDSA_CONFIG_VERIFY_AFTER_SIGN=1
scrub0|SSF_ECDSA_CONFIG_ENABLE_STACK_SCRUB=0 SSF_ED25519_CONFIG_ENABLE_STACK_SCRUB=0 SSF_X25519_CONFIG_ENABLE_STACK_SCRUB=0
tlstrace0|SSF_TLS_CONFIG_ENABLE_TRACE=0
ctmul32|SSF_CRYPT_CONFIG_CT_MUL32=1
hmacsha3|SSF_HMAC_CONFIG_ENABLE_SHA3=1
sha3off|SSF_SHA3_CONFIG_ENABLE=0 $MLKEM_OFF $MLDSA_OFF $LMS_SHAKE_OFF $SLHDSA_SHAKE_OFF
sha3fast|SSF_SHA3_CONFIG_FAST_PERMUTATION=1
mlkem512|SSF_MLKEM_CONFIG_ENABLE_512=1 SSF_MLKEM_CONFIG_ENABLE_768=0 SSF_MLKEM_CONFIG_ENABLE_1024=0
mlkem768|SSF_MLKEM_CONFIG_ENABLE_512=0 SSF_MLKEM_CONFIG_ENABLE_768=1 SSF_MLKEM_CONFIG_ENABLE_1024=0
mlkem1024|SSF_MLKEM_CONFIG_ENABLE_512=0 SSF_MLKEM_CONFIG_ENABLE_768=0 SSF_MLKEM_CONFIG_ENABLE_1024=1
mlkemall|SSF_MLKEM_CONFIG_ENABLE_512=1 SSF_MLKEM_CONFIG_ENABLE_768=1 SSF_MLKEM_CONFIG_ENABLE_1024=1
mldsa44|SSF_MLDSA_CONFIG_ENABLE_44=1 SSF_MLDSA_CONFIG_ENABLE_65=0 SSF_MLDSA_CONFIG_ENABLE_87=0
mldsa65only|SSF_MLDSA_CONFIG_ENABLE_44=0 SSF_MLDSA_CONFIG_ENABLE_65=1 SSF_MLDSA_CONFIG_ENABLE_87=0
mldsa87only|SSF_MLDSA_CONFIG_ENABLE_44=0 SSF_MLDSA_CONFIG_ENABLE_65=0 SSF_MLDSA_CONFIG_ENABLE_87=1
mldsaall|SSF_MLDSA_CONFIG_ENABLE_44=1 SSF_MLDSA_CONFIG_ENABLE_65=1 SSF_MLDSA_CONFIG_ENABLE_87=1
mldsaverify|SSF_MLDSA_CONFIG_ENABLE_44=1 SSF_MLDSA_CONFIG_ENABLE_65=1 SSF_MLDSA_CONFIG_ENABLE_87=1 SSF_MLDSA_CONFIG_ENABLE_SIGN=0
mldsaoff|SSF_MLDSA_CONFIG_ENABLE_44=0 SSF_MLDSA_CONFIG_ENABLE_65=0 SSF_MLDSA_CONFIG_ENABLE_87=0
lmssha256|$LMS_SHAKE_OFF
lmsm24|SSF_LMS_CONFIG_ENABLE_SHA256_M32=0 $LMS_SHAKE_OFF
lmsshake|$LMS_SHA256_OFF
lmsoff|$LMS_SHA256_OFF $LMS_SHAKE_OFF
lmslevels1|SSF_LMS_CONFIG_MAX_LEVELS=1
slhdsasha2|SSF_SLHDSA_CONFIG_ENABLE_SHA2=1 SSF_SLHDSA_CONFIG_ENABLE_SHAKE=0
slhdsashake|SSF_SLHDSA_CONFIG_ENABLE_SHA2=0 SSF_SLHDSA_CONFIG_ENABLE_SHAKE=1
slhdsaoff|SSF_SLHDSA_CONFIG_ENABLE_SHA2=0 SSF_SLHDSA_CONFIG_ENABLE_SHAKE=0
tlscpq0|SSF_TLSC_CONFIG_GROUP_X25519MLKEM768=0 SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768=0 SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024=0
tlscpqxm|SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768=0 SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024=0
tlscpqonly|SSF_TLSC_CONFIG_PQ_ONLY=1
tlscpq256|SSF_TLSC_CONFIG_GROUP_X25519MLKEM768=1 SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768=2
tlscpq384|SSF_TLSC_CONFIG_GROUP_X25519MLKEM768=1 SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024=2 SSF_TLSC_CONFIG_PQ_ONLY=1
tlscpqhrr|SSF_TLSC_CONFIG_GROUP_X25519MLKEM768=1
tlsccookie|SSF_TLSC_CONFIG_GROUP_X25519MLKEM768=0 SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768=0 SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024=0 SSF_TLS_CONFIG_MAX_ALPN_LEN=217 SSF_TLSC_CONFIG_MAX_HRR_COOKIE=256
tlscmldsa0|SSF_TLSC_CONFIG_MLDSA=0
tlscmldsa1|SSF_TLSC_CONFIG_MLDSA=1
tlschsmsg|SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG=24000
tlsdhrr0|SSF_TLSD_CONFIG_HRR_FOR_PQ=0
tlsdsmall|SSF_TLSD_CONFIG_MAX_RECV_RECORD=2048 SSF_TLSD_CONFIG_MAX_SEND_RECORD=768
tlsdperm3|SSF_TLSD_CONFIG_MAX_HANDSHAKES=3
tlsdoptout0|SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT=0
json2k|SSF_JSON_CONFIG_MAX_IN_LEN=2047 SSF_AWSPROV_CONFIG_RX_SIZE=2048 SSF_AWSPROV_CONFIG_REG_REQ_SIZE=2048
awsprovmin|SSF_AWSPROV_CONFIG_TOKEN_SIZE=2 SSF_AWSPROV_CONFIG_CERT_DER_SIZE=256
jsonbig|SSF_JSON_CONFIG_MAX_IN_LEN=65534
jsondepth4|SSF_JSON_CONFIG_MAX_IN_DEPTH=4
jsonascii|SSF_JSON_CONFIG_ASCII_OUTPUT=1
mqttcsmall|SSF_AWSPROV_CONFIG_THING_NAME_SIZE=64 SSF_MQTTC_CONFIG_MAX_CLIENT_ID_SIZE=64 SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE=128 SSF_MQTTC_CONFIG_MAX_HOST_SIZE=64 SSF_MQTTC_CONFIG_MAX_USERNAME_SIZE=64 SSF_MQTTC_CONFIG_MAX_PASSWORD_LEN=64
mqttctopic64k|SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE=65535
thread0|SSF_CONFIG_ENABLE_THREAD_SUPPORT=0
cfgnoram|SSF_CFG_ENABLE_STORAGE_RAM=0
cfgmin|SSF_CFG_MAX_STORAGE_SIZE=17 SSF_CFG_WRITE_CHECK_CHUNK_SIZE=1 SSF_CFG_MAX_SECTORS=1
cfgsec2|SSF_CFG_MAX_SECTORS=2
fsp2|SSF_FS_PROGRAM_UNIT=2
fsp4|SSF_FS_PROGRAM_UNIT=4
fsp8|SSF_FS_PROGRAM_UNIT=8
fswb1|SSF_FS_PROGRAM_UNIT=1 SSF_FS_WORK_BUF_SIZE=1
fswb16|SSF_FS_WORK_BUF_SIZE=16
fswb4k|SSF_FS_WORK_BUF_SIZE=4096
fsenc0|SSF_FS_ENABLE_ENCRYPTION=0
fssec512|SSF_FS_SECTOR_SIZE=512 SSF_FS_MAX_FILE_SIZE=1536 SSF_FS_MIN_EXTENT=32
fssec512x2|SSF_FS_SECTOR_SIZE=512 SSF_FS_MAX_FILE_SIZE=1536 SSF_FS_MIN_EXTENT=32 SSF_FS_MAX_SECTORS=2
fssec512big|SSF_FS_SECTOR_SIZE=512 SSF_FS_MAX_FILE_SIZE=7423 SSF_FS_MIN_EXTENT=32
fsodd|SSF_FS_SECTOR_SIZE=4099 SSF_FS_PROGRAM_UNIT=1
fssec5000|SSF_FS_SECTOR_SIZE=5000 SSF_FS_PROGRAM_UNIT=8
fssec32k|SSF_FS_SECTOR_SIZE=32768
fssec64k|SSF_FS_SECTOR_SIZE=65536
fsfsize40k|SSF_FS_MAX_FILE_SIZE=40000
fsfsize100k|SSF_FS_SECTOR_SIZE=65536 SSF_FS_MAX_FILE_SIZE=100000 SSF_FS_MIN_EXTENT=1024
fsmaxsec2|SSF_FS_MAX_SECTORS=2
fsfiles1|SSF_FS_MAX_FILES=1
fsfiles128|SSF_FS_MAX_FILES=128
fsfiles2000|SSF_FS_MAX_FILES=2000
fsfiles2000s32k|SSF_FS_SECTOR_SIZE=32768 SSF_FS_MAX_FILES=2000
fsfsize1|SSF_FS_MAX_FILE_SIZE=1
fsminext64|SSF_FS_MIN_EXTENT=64
fsminext1024|SSF_FS_MIN_EXTENT=1024
fsminext1p1|SSF_FS_PROGRAM_UNIT=1 SSF_FS_MIN_EXTENT=1
fsminext4095p1|SSF_FS_PROGRAM_UNIT=1 SSF_FS_MIN_EXTENT=4095
fsrp2|SSF_FSR_PROGRAM_UNIT=2
fsrp4|SSF_FSR_PROGRAM_UNIT=4
fsrp8|SSF_FSR_PROGRAM_UNIT=8
fsr64kp2|SSF_FSR_PROGRAM_UNIT=2 SSF_FSR_SECTOR_SIZE=65536 SSF_FSR_MAX_RECORD=4096
fsr64kp4|SSF_FSR_PROGRAM_UNIT=4 SSF_FSR_SECTOR_SIZE=65536 SSF_FSR_MAX_RECORD=4096
fsr64kp8|SSF_FSR_PROGRAM_UNIT=8 SSF_FSR_SECTOR_SIZE=65536 SSF_FSR_MAX_RECORD=4096
fsr64kp16|SSF_FSR_PROGRAM_UNIT=16 SSF_FSR_SECTOR_SIZE=65536 SSF_FSR_MAX_RECORD=4096
fsrsec512|SSF_FSR_SECTOR_SIZE=512 SSF_FSR_MAX_RECORD=100
fsrsec512big|SSF_FSR_SECTOR_SIZE=512 SSF_FSR_MAX_RECORD=200
fsrsec4kbig|SSF_FSR_SECTOR_SIZE=4096 SSF_FSR_PROGRAM_UNIT=1 SSF_FSR_MAX_RECORD=3944
fsrsec512r1|SSF_FSR_SECTOR_SIZE=512 SSF_FSR_PROGRAM_UNIT=8 SSF_FSR_MAX_RECORD=1
fsrodd|SSF_FSR_SECTOR_SIZE=4099 SSF_FSR_PROGRAM_UNIT=1 SSF_FSR_MAX_RECORD=1000
fsrsec5000|SSF_FSR_SECTOR_SIZE=5000 SSF_FSR_PROGRAM_UNIT=8 SSF_FSR_MAX_RECORD=1000
fsrsec128k|SSF_FSR_SECTOR_SIZE=131072
fsrsec128kp1|SSF_FSR_PROGRAM_UNIT=1 SSF_FSR_SECTOR_SIZE=131072 SSF_FSR_MAX_RECORD=4096
fsrrec1|SSF_FSR_MAX_RECORD=1
fsrrec1p1|SSF_FSR_PROGRAM_UNIT=1 SSF_FSR_SECTOR_SIZE=65536 SSF_FSR_MAX_RECORD=1
fsrrec64k|SSF_FSR_SECTOR_SIZE=131072 SSF_FSR_MAX_RECORD=65535
fsrwb1|SSF_FSR_PROGRAM_UNIT=1 SSF_FSR_WORK_BUF_SIZE=1
fsrwb16|SSF_FSR_WORK_BUF_SIZE=16
fsrwb4k|SSF_FSR_WORK_BUF_SIZE=4096
fsrcons4|SSF_FSR_MAX_CONSUMERS=4
fsrenc0|SSF_FSR_ENABLE_ENCRYPTION=0
fssimunread1|SSF_FS_SIM_MAX_UNREADABLE=1
fssimunread255|SSF_FS_SIM_MAX_UNREADABLE=255
nandsimerr1|SSF_NAND_SIM_MAX_ERRORS=1
nandsimerr257|SSF_NAND_SIM_MAX_ERRORS=257
nandsimerr65535|SSF_NAND_SIM_MAX_ERRORS=65535
nandsimcw1|SSF_NAND_SIM_MAX_CODEWORDS=1
nandpre0|SSF_NAND_PRE_ERASED=0
nandpre1|SSF_NAND_PRE_ERASED=1
nandpre3|SSF_NAND_PRE_ERASED=3
nandpre65534|SSF_NAND_PRE_ERASED=65534
nandspare0|SSF_NAND_SPARE_BLOCKS=0
nandspare2|SSF_NAND_SPARE_BLOCKS=2
nandspare32|SSF_NAND_SPARE_BLOCKS=32
nandspare65533|SSF_NAND_SPARE_BLOCKS=65533
nandupper2|SSF_FS_PROGRAM_UNIT=2 SSF_FSR_PROGRAM_UNIT=2
nandupper4|SSF_FS_PROGRAM_UNIT=4 SSF_FSR_PROGRAM_UNIT=4
nandupper8|SSF_FS_PROGRAM_UNIT=8 SSF_FSR_PROGRAM_UNIT=8
fsexhaust|SSF_FS_EXHAUSTIVE_UNIT_TEST=1
fsendure|SSF_FS_ENDURANCE_TEST=1
fsrexhaust|SSF_FSR_EXHAUSTIVE_UNIT_TEST=1
fsrexhaustp1|SSF_FSR_PROGRAM_UNIT=1 SSF_FSR_EXHAUSTIVE_UNIT_TEST=1
fsrendure|SSF_FSR_ENDURANCE_TEST=1
nandupperall|NUP_STRIDE=1
nandparts255|SSF_NAND_MAX_PARTS=255
nandcw1|SSF_NAND_SIM_MAX_CODEWORDS=1
nanderr1|SSF_NAND_SIM_MAX_ERRORS=1
nandmin|$NAND_MIN
nandmax|$NAND_MAX
mqttcbig|SSF_MQTTC_CONFIG_MAX_CLIENT_ID_SIZE=65536 SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE=65536 SSF_MQTTC_CONFIG_MAX_USERNAME_SIZE=65536 SSF_MQTTC_CONFIG_MAX_PASSWORD_LEN=65535
ecc-both|$RSA_OFF
ecc-p256|$RSA_OFF SSF_EC_CONFIG_ENABLE_P384=0
ecc-p384|$RSA_OFF SSF_EC_CONFIG_ENABLE_P256=0
rsa2048|SSF_RSA_CONFIG_ENABLE_3072=0 SSF_RSA_CONFIG_ENABLE_4096=0
rsa3072|SSF_RSA_CONFIG_ENABLE_2048=0 SSF_RSA_CONFIG_ENABLE_4096=0
rsa4096|SSF_RSA_CONFIG_ENABLE_2048=0 SSF_RSA_CONFIG_ENABLE_3072=0
embmin|SSF_RSA_CONFIG_ENABLE_3072=0 SSF_RSA_CONFIG_ENABLE_4096=0 SSF_EC_CONFIG_ENABLE_P384=0
prof-min|SSF_CRYPT_CONFIG_PROFILE=SSF_CRYPT_PROFILE_MIN_MEMORY
prof-max|SSF_CRYPT_CONFIG_PROFILE=SSF_CRYPT_PROFILE_MAX_PERF
httpc1|SSF_HTTPC_CONFIG_MAX_CONNS=1 SSF_SM_MAX_ACTIVE_TIMERS=2 SSF_SM_MAX_ACTIVE_EVENTS=4
httpc64|SSF_HTTPC_CONFIG_MAX_CONNS=64 SSF_SM_MAX_ACTIVE_TIMERS=128 SSF_SM_MAX_ACTIVE_EVENTS=256
httpcfloor|SSF_SM_MAX_ACTIVE_TIMERS=8 SSF_SM_MAX_ACTIVE_EVENTS=16
httpcmqttc|SSF_SM_MAX_ACTIVE_TIMERS=12 SSF_SM_MAX_ACTIVE_EVENTS=24
fields1|SSF_HTTP_CONFIG_MAX_FIELDS=1
fields24|SSF_HTTP_CONFIG_MAX_FIELDS=24
fields255|SSF_HTTP_CONFIG_MAX_FIELDS=255
trailer0|SSF_HTTP_CONFIG_MAX_TRAILER_SIZE=0
chunkline1|SSF_HTTP_CONFIG_MAX_CHUNK_LINE=1
chunkline64k|SSF_HTTP_CONFIG_MAX_CHUNK_LINE=65535
interim0|SSF_HTTPC_CONFIG_MAX_INTERIM=0
interim255|SSF_HTTPC_CONFIG_MAX_INTERIM=255
host2|SSF_HTTPC_CONFIG_MAX_HOST_SIZE=2
bufmin|SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE=64 SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE=64
tls0|SSF_HTTPC_CONFIG_ENABLE_TLS=0
httpd1|SSF_HTTPD_CONFIG_MAX_CONNS=1
httpd64|SSF_HTTPD_CONFIG_MAX_CONNS=64
httpdlis1|SSF_HTTPD_CONFIG_MAX_LISTENERS=1
httpdlis8|SSF_HTTPD_CONFIG_MAX_LISTENERS=8
httpdrx256|SSF_HTTPD_CONFIG_RX_BUF_SIZE=256
httpdrx64k|SSF_HTTPD_CONFIG_RX_BUF_SIZE=65535
httpdtx512|SSF_HTTPD_CONFIG_TX_BUF_SIZE=512 SSF_HTTPD_CONFIG_ENABLE_CORS=0
httpdtx8k|SSF_HTTPD_CONFIG_TX_BUF_SIZE=8192
httpdtx64k|SSF_HTTPD_CONFIG_TX_BUF_SIZE=65535
httpdparams1|SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS=1
httpdparams16|SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS=16
httpdlinger1|SSF_HTTPD_CONFIG_LINGER_TICKS=1
httpdpoll1|SSF_HTTPD_CONFIG_POLL_TICKS=1
httpdcors0|SSF_HTTPD_CONFIG_ENABLE_CORS=0
httpdsse0|SSF_HTTPD_CONFIG_ENABLE_SSE=0
httpdstatic0|SSF_HTTPD_CONFIG_ENABLE_STATIC=0
httpdmin|$HTTPD_MIN
sntpc1|SSF_SNTPC_CONFIG_MAX_SERVERS=1
sntpc2|SSF_SNTPC_CONFIG_MAX_SERVERS=2
userfile|SSF_CONFIG_USER_FILE=ssfuser_opt.h
sntpchost2|SSF_SNTPC_CONFIG_MAX_HOST_SIZE=2
sntpchost256|SSF_SNTPC_CONFIG_MAX_HOST_SIZE=256
sntpcdist1|SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS=1
sntpcdist16k|SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS=16000
sntpcpoll1|SSF_SNTPC_CONFIG_IO_POLL_TICKS=1
sntpcpivot0|SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX=0
sntpcpivotmax|SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX=2085978496
ticksus|SSF_TICKS_PER_SEC=(1000000ull)
ticksns|SSF_TICKS_PER_SEC=(1000000000ull)
isofsec0|SSF_ISO8601_ALLOW_FSEC_TRUNC=0
isonozone0|SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX=0
"

# Header that holds a macro's #define, from its prefix
_opt_header() {
    case "$1" in
        SSF_RSA_CONFIG_*)   echo _opt/ssfrsa_opt.h ;;
        SSF_ECDSA_CONFIG_*) echo _opt/ssfecdsa_opt.h ;;
        SSF_EC_CONFIG_*|SSF_EC_FIXED_BASE_*) echo _opt/ssfec_opt.h ;;
        SSF_ED25519_CONFIG_*) echo _opt/ssfed25519_opt.h ;;
        SSF_X25519_CONFIG_*) echo _opt/ssfx25519_opt.h ;;
        SSF_CRYPT_CONFIG_*) echo _opt/ssfcrypt_opt.h ;;
        SSF_JSON_CONFIG_*)  echo _opt/ssfjson_opt.h ;;
        SSF_MQTTC_CONFIG_*) echo _opt/ssfmqttc_opt.h ;;
        SSF_AWSPROV_CONFIG_*) echo _opt/ssfawsprov_opt.h ;;
        SSF_HTTPC_CONFIG_*) echo _opt/ssfhttpc_opt.h ;;
        SSF_HTTP_CONFIG_*)  echo _opt/ssfhttp_opt.h ;;
        SSF_HTTPD_CONFIG_*) echo _opt/ssfhttpd_opt.h ;;
        SSF_SNTPC_CONFIG_*) echo _opt/ssfsntpc_opt.h ;;
        SSF_HMAC_CONFIG_*)  echo _opt/ssfhmac_opt.h ;;
        SSF_SHA3_CONFIG_*)  echo _opt/ssfsha3_opt.h ;;
        SSF_MLKEM_CONFIG_*) echo _opt/ssfmlkem_opt.h ;;
        SSF_MLDSA_CONFIG_*) echo _opt/ssfmldsa_opt.h ;;
        SSF_LMS_CONFIG_*) echo _opt/ssflms_opt.h ;;
        SSF_SLHDSA_CONFIG_*) echo _opt/ssfslhdsa_opt.h ;;
        SSF_TLSC_CONFIG_*)  echo _opt/ssftlsc_opt.h ;;
        SSF_TLSD_CONFIG_*)  echo _opt/ssftlsd_opt.h ;;
        SSF_TLS_CONFIG_*)   echo _opt/ssftls_opt.h ;;
        SSF_SM_MAX_ACTIVE_*) echo _opt/ssfsm_opt.h ;;
        SSF_FS_*)           echo _opt/ssffs_opt.h ;;
        SSF_FSR_*)          echo _opt/ssffsr_opt.h ;;
        SSF_CFG_*)          echo _opt/ssfcfg_opt.h ;;
        SSF_NAND_*)         echo _opt/ssfnand_opt.h ;;
        SSF_ISO8601_*)      echo _opt/ssfiso8601_opt.h ;;
        SSF_TICKS_PER_SEC)  echo ssfport.h ;;
        SSF_CONFIG_*)       echo ssfport.h ;;
        *)                  echo "" ;;
    esac
}

want="$*"
slow=" fsexhaust fsrexhaust fsrexhaustp1 fsendure fsrendure nandupperall "   # Not in a run of all
fail=0
# A row name that is not in the table would be skipped, and the run would pass without it
for name in $want; do
    if ! echo "$VARIANTS" | grep -q "^$name|"; then
        echo "[features] unknown row: $name" >&2; exit 2
    fi
done
# Working tree as a commit object, without touching the index or stash list (HEAD if clean)
if ! tree=$(cd "$R" && git stash create); then
    echo "[features] no snapshot of the working tree (is another git command running?)" >&2; exit 1
fi
[ -n "$tree" ] || tree=HEAD

for name in $(echo "$VARIANTS" | cut -d'|' -f1); do
    edits=$(echo "$VARIANTS" | grep "^$name|" | cut -d'|' -f2-)
    if [ -n "$want" ]; then case " $want " in *" $name "*) ;; *) continue ;; esac
    else case "$slow" in *" $name "*) continue ;; esac; fi
    d=$V/$name
    rm -rf -- "$d"
    mkdir -p "$d"
    (cd "$R" && git archive "$tree") | tar -x -C "$d"
    (cd "$R" && git ls-files --others --exclude-standard -z | xargs -0 -r cp --parents -t "$d")
    bad=""
    for kv in $edits; do
        mac=${kv%%=*}; val=${kv#*=}
        # The application option file: no _opt edit, the build includes userfile/$val instead
        if [ "$mac" = SSF_CONFIG_USER_FILE ]; then
            nf=$d/unittest/$ninja_file
            sed -i.bak "s|^cflags_common = |&-DSSF_CONFIG_USER_FILE=\\\\\"$val\\\\\" -Itools/config-matrix/userfile |" \
                "$nf" && rm -f "$nf.bak"
            grep -q "^cflags_common = -DSSF_CONFIG_USER_FILE=" "$nf" || bad="$bad $mac"
            continue
        fi
        # A define of the ssfnand-upper test, in no header
        if [ "$mac" = NUP_STRIDE ]; then
            nf=$d/unittest/$ninja_file
            sed -i.bak "s/^cflags_common = /&-D$mac=$val /" "$nf" && rm -f "$nf.bak"
            grep -q "^cflags_common = -D$mac=$val " "$nf" || bad="$bad $mac"
            continue
        fi
        # The main build sets the ssffs program unit on its command line, over the header
        if [ "$mac" = SSF_FS_PROGRAM_UNIT ]; then
            nf=$d/unittest/$ninja_file
            sed -i.bak "s/^\(cflags = .*\)-DSSF_FS_PROGRAM_UNIT=16/\1-DSSF_FS_PROGRAM_UNIT=$val/" "$nf" &&
                rm -f "$nf.bak"
            grep -q "^cflags = .*-DSSF_FS_PROGRAM_UNIT=$val\( \|\$\)" "$nf" || bad="$bad $mac"
            continue
        fi
        # ... and ssffsr's program unit, sector size and record maximum (on the line after)
        case "$mac" in
            SSF_FSR_PROGRAM_UNIT|SSF_FSR_SECTOR_SIZE|SSF_FSR_MAX_RECORD)
                nf=$d/unittest/$ninja_file
                sed -i.bak "s/-D$mac=[0-9]*/-D$mac=$val/" "$nf" && rm -f "$nf.bak"
                grep -q -- "-D$mac=$val\( \|\$\)" "$nf" || bad="$bad $mac"
                continue ;;
        esac
        case "$val" in [0-9]*) val="(${val}u)" ;; esac
        hdr=$(_opt_header "$mac")
        if [ -z "$hdr" ] || ! grep -q "^#define $mac " "$d/$hdr"; then bad="$bad $mac"; continue; fi
        sed -i.bak "s/^#define $mac .*/#define $mac $val/" "$d/$hdr" && rm -f "$d/$hdr.bak"
        grep -q "^#define $mac $val\$" "$d/$hdr" || bad="$bad $mac"
    done
    if [ -n "$bad" ]; then
        echo "[$name] option edit did not apply:$bad"; fail=1; continue
    fi
    u=$d/unittest
    (cd "$u" && ninja ${SSF_NINJA_JOBS:+-j "$SSF_NINJA_JOBS"} -f "$ninja_file" -k 0 \
        > build.log 2>&1)
    if [ "$name" = userfile ]; then
        # Compile check.c as the build compiles its first source (its warnings count below)
        chk=$(cd "$u" && ninja -f "$ninja_file" -t commands | grep -m1 -- ' -c ' | \
              sed -e 's/ -MMD -MF [^ ]*//' \
                  -e 's| -c [^ ]* -o [^ ]*| -fsyntax-only tools/config-matrix/userfile/check.c|')
        if ! (cd "$u" && eval "$chk") >> "$u/build.log" 2>&1; then
            echo "[$name] user option check failed (see $u/build.log)"; fail=1; continue
        fi
        # ... and every name it sets is one the library reads
        if ! sh "$R/tools/optcheck/run.sh" --user "$u/tools/config-matrix/userfile/ssfuser_opt.h" \
                >> "$u/build.log" 2>&1; then
            echo "[$name] optcheck --user failed (see $u/build.log)"; fail=1; continue
        fi
    fi
    errs=$(grep -c ' error: ' "$u/build.log")
    warns=$(grep -c ' warning: ' "$u/build.log")
    if [ "$errs" -ne 0 ] || [ ! -x "$u/ssf" ]; then
        echo "[$name] BUILD FAILED: $errs errors, $warns warnings (see $u/build.log)"
        fail=1; continue
    fi
    [ "$warns" -ne 0 ] && fail=1
    # The other storage programs of the build that this row changes: ssffs and ssffsr at program
    # unit 1, and both on ssfnand
    progs=""
    case "$name" in
        thread0)  progs="ssffs-p1 ssffsr-p1 ssfnand-upper-p16 ssfnand-upper-p1" ;;
        fsenc0|fsexhaust|fsendure) progs="ssffs-p1" ;;
        fsrenc0|fsrendure)  progs="ssffsr-p1" ;;
        nandupperall) progs="ssfnand-upper-p16 ssfnand-upper-p1" ;;
        fsrcons4) progs="ssffsr-p1 ssfnand-upper-p16" ;;
        nandpre0|nandupper*) progs="ssfnand-upper-p16" ;;
    esac
    vt=$TESTS
    case "$name" in
        mqttc*)  vt="$TESTS $MQTTC_TESTS" ;;
        thread0) vt="$TESTS $MQTTC_TESTS SSFSMUnitTest $HTTP_TESTS $SNTP_TESTS $FS_TESTS"
                 vt="$vt SSFFSRUnitTest" ;;
        cfg*) vt="SSFCfgUnitTest" ;;
        fssim*) vt="SSFFSSimUnitTest" ;;
        fsexhaust|fsendure) vt="SSFFSUnitTest" ;;
        fsrexhaust*|fsrendure) vt="SSFFSRUnitTest" ;;
        fsr*) vt="$FSR_TESTS" ;;
        fs*) vt="$FS_TESTS" ;;
        nandupper*) vt="" ;;
        nandsim*) vt="SSFNANDSimUnitTest" ;;
        nand*) vt="SSFNANDUnitTest" ;;
        sntpc*) vt="$SNTP_TESTS" ;;
        ticks*|iso*) vt="SSFDTimeUnitTest SSFISO8601UnitTest" ;;
        hmacsha3) vt="$HMAC_TESTS" ;;
        sha3off) vt="$HMAC_TESTS SSFLMSUnitTest SSFSLHDSAUnitTest SSFX509UnitTest"
                 vt="$vt SSFCMSUnitTest" ;;
        sha3fast) vt="$HMAC_TESTS SSFMLKEMUnitTest SSFMLDSAUnitTest SSFSLHDSAUnitTest" ;;
        mlkem*) vt="SSFMLKEMUnitTest SSFTLSDUnitTest" ;;
        mldsa*) vt="SSFMLDSAUnitTest SSFX509UnitTest SSFCMSUnitTest SSFPKeyUnitTest"
                vt="$vt SSFTLSCUnitTest SSFTLSDUnitTest" ;;
        lms*) vt="SSFLMSUnitTest SSFX509UnitTest SSFCMSUnitTest" ;;
        slhdsa*) vt="SSFSLHDSAUnitTest SSFX509UnitTest SSFCMSUnitTest" ;;
        p256off|rsamin1024) vt="$TESTS $HTTP_TESTS" ;;
        scrub0) vt="$TESTS SSFX25519UnitTest SSFEd25519UnitTest" ;;
        ctmul32) vt="SSFCryptUnitTest SSFBNUnitTest SSFRSAUnitTest SSFMLDSAUnitTest"
                 vt="$vt SSFPoly1305UnitTest SSFAESGCMUnitTest SSFFE25519UnitTest"
                 vt="$vt SSFX25519UnitTest SSFEd25519UnitTest" ;;
        tlsc*) vt="SSFTLSUnitTest SSFTLSCUnitTest SSFTLSDUnitTest $HTTP_TESTS $MQTTC_TESTS"
               vt="$vt SSFAWSProvUnitTest" ;;
        tlsd*) vt="SSFTLSUnitTest SSFTLSDUnitTest" ;;
        httpd*) vt="$HTTPD_TESTS" ;;
        httpcmqttc) vt="$HTTP_TESTS $MQTTC_TESTS" ;;
        chunkline1) vt="SSFHTTPHdrUnitTest SSFHTTPCUnitTest" ;;
        httpc*|fields*|trailer*|chunkline*|interim*|host2|bufmin|tls0) vt="$HTTP_TESTS" ;;
        userfile) vt="SSFBase64URLUnitTest SSFBFifoUnitTest SSFCfgUnitTest SSFCLIUnitTest"
                  vt="$vt SSFCMSUnitTest SSFDTimeUnitTest SSFECUnitTest SSFEd25519UnitTest"
                  vt="$vt $FS_TESTS SSFFSRUnitTest SSFGObjUnitTest SSFHeapUnitTest"
                  vt="$vt SSFHMACUnitTest SSFINIUnitTest SSFISO8601UnitTest SSFJsonUnitTest"
                  vt="$vt SSFLMSUnitTest SSFLPTaskUnitTest SSFMLDSAUnitTest SSFMLKEMUnitTest"
                  vt="$vt SSFMPoolUnitTest $MQTTC_TESTS SSFNetSockUnitTest SSFPRNGUnitTest"
                  vt="$vt SSFRSUnitTest SSFRSAUnitTest SSFSHA3UnitTest SSFSLHDSAUnitTest"
                  vt="$vt SSFSMUnitTest SSFTLSUnitTest SSFTLSCUnitTest SSFTLVUnitTest"
                  vt="$vt SSFUBJsonUnitTest SSFVTEdUnitTest SSFX25519UnitTest SSFX509UnitTest"
                  vt="$vt SSFCryptUnitTest" ;;
    esac
    # One-test-per-process harness linked against the variant's own objects (build/p1/ holds
    # the separate ssffs-p1 and ssffsr-p1 programs, with their own mains, ssffs and ssffsr;
    # build/nand/ the ssfnand-upper programs, likewise)
    {
        echo '#include <stdio.h>'
        echo '#include <string.h>'
        for t in $vt; do echo "void $t(void);"; done
        echo 'int main(int c, char **v){'
        for t in $vt; do echo "    if ((c == 2) && (strcmp(v[1], \"$t\") == 0)) { $t(); return 0; }"; done
        echo '    return 2; }'
    } > "$u/h.c"
    if ! (cd "$u" && gcc -O1 -c h.c -o h.o && \
          gcc -o h h.o $(find build -name '*.o' ! -name main.o ! -path 'build/p1/*' ! -path 'build/nand/*') \
          -lm -lpthread -lcrypto) \
          >> "$u/build.log" 2>&1; then
        echo "[$name] harness link failed (see $u/build.log)"; fail=1; continue
    fi
    res=""
    for t in $vt; do
        if (cd "$u" && ./h "$t" > "$t.log" 2>&1); then
            res="$res ${t%UnitTest}=ok"
        else
            res="$res ${t%UnitTest}=FAIL"; fail=1
        fi
    done
    for t in $progs; do
        (cd "$u" && rm -f "$t.ok" && "./$t" > "$t.log" 2>&1 && : > "$t.ok") &
    done
    wait
    for t in $progs; do
        if [ -e "$u/$t.ok" ]; then res="$res $t=ok"; else res="$res $t=FAIL"; fail=1; fi
    done
    echo "[$name] build ok ($warns warnings):$res"
done
exit $fail
