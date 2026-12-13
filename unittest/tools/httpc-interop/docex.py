#!/usr/bin/env python3
"""Extracts the TLS examples of ssfhttpc.md (ex-open's https part and ex-mtls) and writes them as
programs that run against the local servers: doc_open.c and doc_mtls.c in OUT_DIR. Each example
is taken verbatim except for the rewrites listed below, each of which must apply exactly once, so
an example that changes fails here instead of silently testing something else.

  docex.py SSFHTTPC_MD CERT_DIR OUT_DIR

The programs read DOC_PORT (the server's port) and DOC_CA (the CA bundle) from the environment and
print the driver's "done" and "end" lines.
"""
import re, subprocess, sys

MD, CERTS, OUT = sys.argv[1:4]
md = open(MD).read()


def block(anchor):
    """The first ```c block after <a id="anchor">."""
    m = re.search(r'<a id="%s"></a>.*?```c\n(.*?)```' % anchor, md, re.S)
    if not m: sys.exit('docex: no example ' + anchor)
    return m.group(1)


def rewrite(code, rules, what):
    for old, new in rules:
        if code.count(old) != 1: sys.exit('docex: %s: expected one "%s"' % (what, old))
        code = code.replace(old, new)
    return code


def c_bytes(name, data):
    return 'const uint8_t %s[] = {%s};\nconst uint32_t %sLen = %d;\n' % (
        name, ','.join(str(b) for b in data), name, len(data))


def c_str(name, text):
    return 'const char %s[] = %s;\n' % (name, ' '.join('"%s\\n"' % ln for ln in text.strip().split('\n')))


HEAD = '''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ssfport.h"
#include "ssfhttpc.h"
#include "ssfsm.h"
#include "ssfnetsock.h"
#include "ssfpkey.h"
#include "ssfrtc.h"
#include "ssfsha2.h"
'''

# What the programs add around an example: a GET on the opened connection, pumped as the
# examples' main loop does, and its result printed in the driver's format
COMMON = r'''
static uint64_t docLen;
static SSFSHA2_32Context_t docSha;
static int docDone = -1;

static uint16_t DocPort(void) { return (uint16_t)atoi(getenv("DOC_PORT")); }

static bool DocBody(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                    size_t *takenOut)
{
    (void)ctx; (void)conn;
    SSFSHA256Update(&docSha, data, (uint32_t)dataLen);
    docLen += dataLen;
    *takenOut = dataLen;
    return true;
}

static const char *docNames[] = { "OK", "CONNECT_FAILED", "CONNECT_TIMEOUT", "TLS_FAILED",
    "TRANSPORT_ERROR", "PEER_CLOSED", "TRUNCATED", "RESPONSE_TIMEOUT", "IDLE_TIMEOUT",
    "TOTAL_TIMEOUT", "MALFORMED", "HEAD_TOO_LARGE", "BAD_FRAMING", "UNSUPPORTED_CODING",
    "BODY_TOO_LARGE", "ABORTED", "CANCELLED" };

static void DocDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    uint8_t h[32];
    int i;

    (void)ctx; (void)conn;
    SSFSHA256End(&docSha, h, sizeof(h));
    printf("done result=%s status=%u len=%llu sha256=", docNames[result], status,
           (unsigned long long)docLen);
    for (i = 0; i < 32; i++) printf("%02x", h[i]);
    printf(" conn=0 req=0\n");
    docDone = (result == SSF_HTTPC_RESULT_OK);
}

static void DocUse(SSFHTTPCConn_t *conn)
{
    SSFHTTPCReq_t req = { 0 };
    SSFPortTick_t end = SSFPortGetTick64() + (30u * SSF_TICKS_PER_SEC);

    req.method = "GET";
    req.target = "/";
    req.bodyInFnOpt = DocBody;
    req.doneFn = DocDone;
    SSFSHA256Begin(&docSha);
    if (SSFHTTPCRequest(conn, &req) == false) { printf("error request\n"); return; }
    while (SSFHTTPCIsBusy(conn) && (SSFPortGetTick64() < end))
    {
        SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

        if (SSFHTTPCTask(&to)) to = 0;
        (void)SSFSMTask(&to);
    }
}

static void DocTrust(SSFTLSRecTrustStore_t *trust)
{
    static uint8_t pool[4096];
    static const uint8_t *ders[4];
    static uint32_t lens[4];
    static char pem[8192];
    size_t used, n;
    uint8_t count;
    FILE *f = fopen(getenv("DOC_CA"), "rb");

    if (f == NULL) { printf("error ca\n"); exit(3); }
    n = fread(pem, 1, sizeof(pem) - 1u, f);
    fclose(f);
    if (SSFTLSRecTrustFromPEM(pem, n, pool, sizeof(pool), ders, lens, 4u, trust, &used, &count) !=
        SSF_TLSREC_TRUST_OK) { printf("error trust\n"); exit(3); }
}

static void DocInit(void)
{
    SSFRTCInit();
    SSFRTCSet((uint64_t)time(NULL));
}
'''

# ---- ex-open: a function body; its https connection gets trust and a GET before its Close ----
body = rewrite(block('ex-open'), [
    ('opts.host = "files.example.com";', 'opts.host = "localhost";'),
    ('opts.portOpt = 8443u;', 'opts.portOpt = DocPort();'),
    ('tls.trust = &trust;', 'DocTrust(&trust);\ntls.trust = &trust;'),
    ('    SSFHTTPCClose(files);', '    DocUse(files);\n    SSFHTTPCClose(files);'),
], 'ex-open')
with open(OUT + '/doc_open.c', 'w') as f:
    f.write(HEAD + COMMON + '\nstatic void ExampleOpen(void)\n{\n' + body + '}\n\n' +
            'int main(void)\n{\n    DocInit();\n    ExampleOpen();\n    printf("end ok=%d\\n", docDone == 1);\n'
            '    return 0;\n}\n')

# ---- ex-mtls: as written, with the provisioning data from the test certificates ----
code = rewrite(block('ex-mtls'), [
    ('opts.host = "devices.example.com";', 'opts.host = "localhost";'),
    ('opts.tlsOpt = &mtls;', 'opts.portOpt = DocPort();\n    opts.tlsOpt = &mtls;'),
], 'ex-mtls')
der = subprocess.run(['openssl', 'x509', '-in', CERTS + '/p256.pem', '-outform', 'DER'], capture_output=True,
                     check=True).stdout
data = (c_str('caPem', open(CERTS + '/ca.pem').read()) + c_str('keyPem', open(CERTS + '/p256.key').read()) +
        c_bytes('deviceCertDer', der))
with open(OUT + '/doc_mtls.c', 'w') as f:
    f.write(HEAD + COMMON + '\n' + code + '\n' + data + '\n' +
            'int main(void)\n{\n    SSFHTTPCConn_t *conn;\n\n    DocInit();\n'
            '    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);\n    SSFHTTPCInit();\n'
            '    if (ExampleOpenMTLS(&conn) == false) { printf("error open\\n"); return 3; }\n'
            '    DocUse(conn);\n    SSFHTTPCClose(conn);\n    (void)SSFSMTask(NULL);\n    SSFHTTPCDeInit();\n'
            '    printf("end ok=%d\\n", docDone == 1);\n    return 0;\n}\n')
