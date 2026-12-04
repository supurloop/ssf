#!/usr/bin/env python3
"""Extracts the Example of ssfsntpc.md and writes it as doc_example.c in OUT_DIR, a program that
runs it against the local chronyd. The example is taken verbatim except for the rewrites listed
below, each of which must apply exactly once, so an example that changes fails here instead of
silently testing something else.

  docex.py SSFSNTPC_MD OUT_DIR

The program reads DOC_PORT (chronyd's port) from the environment, runs SNTPExample() (which gets
one time, sets ssfrtc from it and stops), then prints "example rtc_offset_ms=N": ssfrtc's time
minus CLOCK_REALTIME, which the example's rounding to the nearest second keeps within 500 ms
plus the time's uncertainty.
"""
import re, sys

MD, OUT = sys.argv[1:3]
md = open(MD).read()

m = re.search(r'<a id="example"></a>.*?```c\n(.*?)```', md, re.S)
if not m: sys.exit('docex: no Example block')
code = m.group(1)

RULES = [
    # The first server becomes the local chronyd; the others are never reached (it answers)
    ('{ "0.vendor.pool.ntp.org", 0 },', '{ "127.0.0.1", 0 },'),
    ('static const SSFSNTPCServer_t servers[] =', 'static SSFSNTPCServer_t servers[] ='),
    ('opts.servers = servers;',
     'opts.servers = servers;\n    servers[0].port = (uint16_t)atoi(getenv("DOC_PORT"));'),
]
for old, new in RULES:
    if code.count(old) != 1: sys.exit('docex: expected one "%s"' % old)
    code = code.replace(old, new)

HEAD = '''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfsm.h"
#include "ssfnetsock.h"
#include "ssfsntpc.h"
#include "ssfrtc.h"
'''

MAIN = r'''
int main(void)
{
    SSFPortTick_t rtc;
    struct timespec real;
    double ms;

    SNTPExample();
    if (!SSFRTCGetUnixNow(&rtc)) { printf("error rtc not set\n"); return 1; }
    clock_gettime(CLOCK_REALTIME, &real);
    ms = ((double)rtc * 1000.0 / SSF_TICKS_PER_SEC) -
         (((double)real.tv_sec * 1000.0) + ((double)real.tv_nsec / 1e6));
    printf("example rtc_offset_ms=%.3f\n", ms);
    return 0;
}
'''

open(OUT + '/doc_example.c', 'w').write(HEAD + code + MAIN)
