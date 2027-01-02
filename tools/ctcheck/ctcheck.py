#!/usr/bin/env python3
"""Constant-time trace check: secret-handling code must run the same instructions for every secret.

Each case calls one public function once per secret (six secrets) under qemu-arm, between two
marker functions in tools/ctcheck/driver.c. The qemu exec trace (-d exec,nochain) between the
markers gives each call a rolling hash of its translation-block start addresses. A case passes
when every call's hash and block count equal the first call's. On a failure the addresses whose
counts differ are mapped to functions and lines with addr2line.

The library is built from the working tree with the compiler, core and -O level under test,
-ffunction-sections, unit tests and thread support off, ssffs and ssffsr encryption on, other
options at their defaults (clang with -fshort-enums, as arm-none-eabi-gcc). The driver is built
at -O0, so each case has one call site. Build output goes under unittest/build-cov/ctcheck/.

Cases (the name selects it on the command line):
  ecdh-p256, ecdh-p384           SSFECDHComputeSecret, secret private key
  ecpub-p256, ecpub-p384         SSFECDSAPubKeyFromPrivKey (fixed-base comb when enabled)
  ecdsa-sign-p256, -p384         SSFECDSASign. Keys are picked outside the measured calls so
                                 that every signature has the same DER shape (the lengths of
                                 the public r and s).
  x25519                         SSFX25519ComputeSecret
  ed25519-pub, ed25519-sign      SSFEd25519PubKeyFromSeed, SSFEd25519Sign. Sign's verify-after-
                                 sign runs on the public signature and key, so the trace from
                                 _SSFEd25519VerifyCore's entry until control is back in
                                 SSFEd25519Sign is not compared. If a compiler inlines the
                                 verify into Sign, the case fails (no false pass).
  poly1305                       SSFPoly1305Mac, secret key
  aesgcm                         SSFAESGCMEncrypt, secret key
  ctmemeq                        SSFCryptCTMemEq, equal and unequal inputs
  fs-mount, fs-write, fs-read    SSFFSMount, SSFFSWriteFile (a new file), SSFFSReadFile on an
                                 encrypted volume. Each secret (key and content) has its own
                                 volume, set up outside the measured call.
  fs-rewrite                     SSFFSWriteFile of a file's content again (UNCHANGED).
  fsr-mount, fsr-append,         SSFFSRMount, SSFFSRAppend, SSFFSRReadRecord on an encrypted
  fsr-read                       volume; each secret is a key and a payload.
  fsr-forged                     SSFFSRReadRecord of a record whose stored tag matches the true
                                 one up to a byte that differs per secret, its CRC rewritten as
                                 a forger would (RA25 of wip/ssffsr_standard.txt).
  fs-forged-dir                  SSFFSMount over a newest sector whose header tag is forged that
                                 way, CRC rewritten (LA25 of wip/ssffs_standard.txt).
  fs-forged-data                 SSFFSReadFile over stored data forged with its CRC-32 kept, so
                                 that only the SIV check fails (LA25).
  fsr-forged-head,               SSFFSRMount over a forged header of the newest sector; a
  fsr-forged-header,             reader's first read through a forged header of the oldest;
  fsr-forged-mount               SSFFSRMount over a forged cursor record, the one kind Mount
                                 opens with the key. CRCs rewritten as a forger would (RA25).
                                 The CTR counter blocks of the storage cases are public, stored
                                 on flash, but follow from the secrets; ssfaesctr's increment
                                 takes a longer path when the low byte carries. The driver uses
                                 only secrets whose counters do not carry in the call.
  planted                        self-test: a branch on the secret in the driver. It must FAIL;
                                 it runs with every invocation, and if it passes the tool exits 1.

Not covered: internal ssfbn / ssffe25519 functions (wip/ct_branch_audit.txt has the method),
the key check value compares of ssffs and ssffsr (the value is stored in the clear in every
header), ssffs's compares of what it writes with what flash holds (ciphertext, both on flash), ECDSA sign with SSF_ECDSA_CONFIG_VERIFY_AFTER_SIGN 1 (its verify runs on public data, which
the comparison would not exclude), memory access patterns seen by a cache, operand-dependent
instruction timing (such as an early-terminating multiply or divide), and secrets not tried.

Needs arm-none-eabi-gcc (with newlib and rdimon.specs), qemu-arm and, for --cc clang, clang.

Usage:  ./tools/ctcheck/ctcheck.py [--cc gcc,clang] [--cpu cortex-m4,cortex-m0plus]
                                   [--opt=-Os,-O2] [--jobs N] [--patch FILE] [case ...]
        Defaults: gcc, cortex-m4 and cortex-m0plus, -Os, every case.
        Cores: cortex-m0plus, cortex-m3, cortex-m4, cortex-m33.
        --patch applies a patch (as in unittest/tools/mutants) to copies of the sources it
        touches and builds from them; a mutant is caught if a case fails.

Exit:   0 if every case passes and the planted case fails; 1 otherwise, each failure listed;
        2 on a usage or build error.
"""

import argparse
import collections
import multiprocessing
import os
import shutil
import subprocess
import sys
import zlib

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TOOL = os.path.join(REPO, 'tools', 'ctcheck')
OUT = os.path.join(REPO, 'unittest', 'build-cov', 'ctcheck')

# Name -> CTCHECK_CASE number in driver.c.
CASES = collections.OrderedDict([
    ('ecdh-p256', 1), ('ecdh-p384', 2), ('ecpub-p256', 3), ('ecpub-p384', 4),
    ('ecdsa-sign-p256', 5), ('ecdsa-sign-p384', 6), ('x25519', 7), ('ed25519-pub', 8),
    ('ed25519-sign', 9), ('poly1305', 10), ('aesgcm', 11), ('ctmemeq', 12), ('planted', 13),
    ('fs-mount', 14), ('fs-write', 15), ('fs-read', 16), ('fs-rewrite', 17), ('fsr-mount', 18),
    ('fsr-append', 19), ('fsr-read', 20), ('fsr-forged', 21),
    ('fs-forged-dir', 22), ('fsr-forged-head', 24),
    ('fsr-forged-header', 25), ('fsr-forged-mount', 26), ('fs-forged-data', 27),
])

# Name -> (callee, caller): the trace from callee's entry until control is back in caller is
# public-data work and is not compared.
SKIPS = {'ed25519-sign': ('_SSFEd25519VerifyCore', 'SSFEd25519Sign')}

# Core -> (qemu -cpu name, clang target triple prefix).
CPUS = {
    'cortex-m0plus': ('cortex-m0', 'thumbv6m'),
    'cortex-m3': ('cortex-m3', 'thumbv7m'),
    'cortex-m4': ('cortex-m4', 'thumbv7em'),
    'cortex-m33': ('cortex-m33', 'thumbv8m.main'),
}

INC_DIRS = ['.', '_time', '_codec', '_crypto', '_ecc', '_edc', '_fsm', '_debug', '_storage',
            '_struct', '_ui', '_osal', '_opt', '_net']
DEFS = ['-DSSF_CONFIG_ENABLE_UNIT_TESTS=0', '-DSSF_CONFIG_HAVE_OPENSSL=0',
        '-DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0', '-DSSF_FS_ENABLE_ENCRYPTION=1',
        '-DSSF_FS_SECTOR_SIZE=4096',
        '-DSSF_FSR_ENABLE_ENCRYPTION=1']
LIB_SRCS = ['_crypto/' + f for f in sorted(os.listdir(os.path.join(REPO, '_crypto')))
            if f.endswith('.c')] + ['_codec/ssfasn1.c', '_codec/ssfstr.c', '_edc/ssfcrc32.c',
                                    '_storage/ssffs.c', '_storage/ssffsr.c',
                                    '_storage/ssffssim.c']


def _inc():
    return ['-I' + os.path.join(REPO, d) for d in INC_DIRS]


def _src(s, patched):
    """Path of library source s: its copy in patched (--patch) if there is one, else the tree's."""
    if patched is not None and os.path.exists(os.path.join(patched, s)):
        return os.path.join(patched, s)
    return os.path.join(REPO, s)


def _dir(cfg):
    """Build directory of cfg (cc, cpu, opt, patched copy or None)."""
    cc, cpu, opt, patched = cfg
    tail = '' if patched is None else '_' + os.path.basename(patched)
    return os.path.join(OUT, '%s_%s_%s%s' % (cc, cpu, opt.lstrip('-'), tail))


def _patch(path):
    """Copies the sources a patch touches under OUT and applies it there; returns the copy's
    directory, or None if it does not apply."""
    d = os.path.join(OUT, 'patched_' + os.path.basename(path).rsplit('.', 1)[0])
    shutil.rmtree(d, ignore_errors=True)
    with open(path) as f:
        files = [ln[6:].strip() for ln in f if ln.startswith('+++ b/')]
    for s in files:
        os.makedirs(os.path.dirname(os.path.join(d, s)), exist_ok=True)
        shutil.copy(os.path.join(REPO, s), os.path.join(d, s))
    r = subprocess.run(['git', 'apply', os.path.abspath(path)], cwd=d, capture_output=True,
                       text=True)
    return d if (files and r.returncode == 0) else None


def _cc_cmd(cc, cpu, opt):
    """Compiler command prefix for the library at cc / cpu / opt."""
    base = ['-mcpu=' + cpu, '-mthumb', '-mfloat-abi=soft', '-std=gnu11', opt,
            '-ffunction-sections', '-fdata-sections'] + _inc() + DEFS
    if cc == 'gcc':
        return ['arm-none-eabi-gcc'] + base
    # Short enums as arm-none-eabi-gcc, which builds the driver and newlib: one struct layout
    return ['clang', '--target=%s-none-eabi' % CPUS[cpu][1], '--sysroot=/usr/arm-none-eabi',
            '-fshort-enums', '-Wno-unused-command-line-argument'] + base


def _build_lib(cfg):
    """Compiles every library source for one (cc, cpu, opt); returns an error string or None."""
    cc, cpu, opt, patched = cfg
    d = _dir(cfg)
    os.makedirs(d, exist_ok=True)
    # Objects built with other flags are not reused
    stamp = os.path.join(d, 'flags.txt')
    flags = ' '.join(_cc_cmd(cc, cpu, opt))
    old = open(stamp).read() if os.path.exists(stamp) else None
    for s in LIB_SRCS:
        o = os.path.join(d, os.path.basename(s)[:-2] + '.o')
        src = _src(s, patched)
        if (old == flags and os.path.exists(o) and
                os.path.getmtime(o) >= _newest_input(src)):
            continue
        r = subprocess.run(_cc_cmd(cc, cpu, opt) + ['-c', src, '-o', o],
                           capture_output=True, text=True)
        if r.returncode != 0:
            return '%s %s %s: %s failed:\n%s' % (cc, cpu, opt, s, r.stderr[-2000:])
    with open(stamp, 'w') as f:
        f.write(flags)
    return None


def _newest_input(src):
    """Newest mtime of src and every header and option file it may include."""
    t = os.path.getmtime(src)
    for d in ('_crypto', '_opt', '_codec', '_edc', '_storage', '.'):
        p = os.path.join(REPO, d)
        for f in os.listdir(p):
            if f.endswith('.h'):
                t = max(t, os.path.getmtime(os.path.join(p, f)))
    return t


def _symbols(elf):
    """Symbol name -> (address, size) from nm -S."""
    syms = {}
    nm = subprocess.run(['arm-none-eabi-nm', '-S', elf], capture_output=True, text=True).stdout
    for line in nm.splitlines():
        f = line.split()
        if len(f) == 4:
            syms[f[3]] = (int(f[0], 16) & ~1, int(f[1], 16))
    return syms


def _compare(elf, trace, skip):
    """Reads a qemu exec trace; returns (passed, message). skip: (callee, caller) or None."""
    syms = _symbols(elf)
    start, end = syms['MarkStart'][0], syms['MarkEnd'][0]
    skipAt, back = None, None
    if skip is not None:
        # An inlined or renamed function has no symbol: nothing would be skipped
        missing = [n for n in skip if n not in syms]
        if missing:
            trace.read()
            return False, 'no symbol %s: the skipped call cannot be found' % ' '.join(missing)
        skipAt = syms[skip[0]][0]
        back = (syms[skip[1]][0], syms[skip[1]][0] + syms[skip[1]][1])
    skipping = False
    calls = []
    cur = None
    for line in trace:
        if not line.startswith('Trace'):
            continue
        pc = int(line.split('[', 1)[1].split('/')[1], 16)
        if skipping:
            if back[0] <= pc < back[1]:
                skipping = False
            else:
                continue
        elif pc == skipAt:
            skipping = True
            continue
        if pc == start:
            cur = [0, 0, collections.Counter()]
        elif pc == end:
            if cur is not None:
                calls.append(cur)
            cur = None
        elif cur is not None:
            cur[0] = zlib.crc32(pc.to_bytes(4, 'little'), cur[0])
            cur[1] += 1
            cur[2][pc] += 1
    if len(calls) < 2:
        return False, 'only %d measured calls' % len(calls)
    ref = calls[0]
    bad = [i for i, c in enumerate(calls) if (c[0], c[1]) != (ref[0], ref[1])]
    if not bad:
        return True, 'calls=%d blocks=%d' % (len(calls), ref[1])
    other = calls[bad[0]][2]
    diff = sorted(pc for pc in set(ref[2]) | set(other) if ref[2][pc] != other[pc])[:8]
    a2l = subprocess.run(['arm-none-eabi-addr2line', '-f', '-s', '-e', elf] +
                         ['0x%x' % p for p in diff], capture_output=True, text=True).stdout
    a2l = a2l.splitlines()
    msg = ['calls %s differ from call 0; first differing blocks (count in call 0 vs call %d):'
           % (bad, bad[0])]
    for k, pc in enumerate(diff):
        fn = a2l[2 * k] if 2 * k < len(a2l) else '?'
        ln = a2l[2 * k + 1] if 2 * k + 1 < len(a2l) else '?'
        msg.append('    0x%x %s %s (%d vs %d)' % (pc, fn, ln, ref[2][pc], other[pc]))
    return False, '\n'.join(msg)


def _run_case(job):
    """Builds and traces one case; returns (label, passed, message)."""
    (cc, cpu, opt, patched), name = job
    num = CASES[name]
    d = _dir((cc, cpu, opt, patched))
    label = '%-5s %-13s %-3s %s' % (cc, cpu, opt, name)
    drv = os.path.join(d, 'drv_%s.o' % name)
    elf = os.path.join(d, '%s.elf' % name)
    gcc = ['arm-none-eabi-gcc', '-mcpu=' + cpu, '-mthumb', '-mfloat-abi=soft']
    r = subprocess.run(gcc + ['-std=gnu11', '-O0'] + _inc() + DEFS +
                       ['-DCTCHECK_CASE=%d' % num, '-c', os.path.join(TOOL, 'driver.c'),
                        '-o', drv], capture_output=True, text=True)
    if r.returncode != 0:
        return label, None, 'driver build failed:\n' + r.stderr[-2000:]
    libs = sorted(os.path.join(d, f) for f in os.listdir(d)
                  if f.endswith('.o') and not f.startswith('drv_'))
    r = subprocess.run(gcc + ['--specs=rdimon.specs', '-Wl,--gc-sections', drv] + libs +
                       ['-o', elf], capture_output=True, text=True)
    if r.returncode != 0:
        return label, None, 'link failed:\n' + r.stderr[-2000:]
    p = subprocess.Popen(['qemu-arm', '-cpu', CPUS[cpu][0], '-d', 'exec,nochain', elf],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         errors='replace')
    passed, msg = _compare(elf, p.stderr, SKIPS.get(name))
    out = p.stdout.read()
    p.wait()
    if (p.returncode != 0) or ('ok=1' not in out):
        return label, None, 'the case itself failed (exit %d): %s' % (p.returncode, out.strip())
    return label, passed, msg


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--cc', default='gcc')
    ap.add_argument('--cpu', default='cortex-m4,cortex-m0plus')
    ap.add_argument('--opt', default='-Os')
    ap.add_argument('--jobs', type=int, default=os.cpu_count() or 4)
    ap.add_argument('--patch')
    ap.add_argument('cases', nargs='*')
    a = ap.parse_args()
    patched = None
    if a.patch:
        patched = _patch(a.patch)
        if patched is None:
            print('[ctcheck] the patch does not apply: %s' % a.patch)
            return 2
    ccs = a.cc.split(',')
    cpus = a.cpu.split(',')
    opts = a.opt.split(',')
    names = a.cases or [n for n in CASES if n != 'planted']
    bad = [x for x in ccs if x not in ('gcc', 'clang')] + \
        [x for x in cpus if x not in CPUS] + \
        [x for x in opts if not x.startswith('-O')] + [x for x in names if x not in CASES]
    if bad:
        print('[ctcheck] unknown: %s' % ' '.join(bad))
        return 2
    if 'planted' not in names:
        names.append('planted')
    cfgs = [(cc, cpu, opt, patched) for cc in ccs for cpu in cpus for opt in opts]
    with multiprocessing.Pool(a.jobs) as pool:
        for err in pool.map(_build_lib, cfgs):
            if err:
                print('[ctcheck] build error: ' + err)
                return 2
        jobs = [(cfg, n) for cfg in cfgs for n in names]
        results = pool.map(_run_case, jobs)
    fails = 0
    for label, passed, msg in results:
        planted = label.endswith('planted')
        if passed is None:
            status = 'ERROR'
            fails += 1
        elif planted:
            status = 'ok' if not passed else 'FAIL'
            msg = 'self-test caught' if not passed else 'self-test NOT caught: ' + msg
            fails += 0 if not passed else 1
        else:
            status = 'ok' if passed else 'FAIL'
            fails += 0 if passed else 1
        print('%-5s %s  %s' % (status, label, msg))
    print('[ctcheck] %d cases, %d failed: %s' % (len(results), fails,
                                                'pass' if fails == 0 else 'FAIL'))
    return 0 if fails == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
