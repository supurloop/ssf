#!/usr/bin/env python3
"""Flash, static RAM and peak stack of every SSF module at each configuration in ranges.cfg.

Usage: tools/stack-usage/ranges.py [--commit REV] [--cpu CPU] [--only CFG,...] [--keep]
Env:   ARM_CC   compiler (default arm-none-eabi-gcc)

ranges.cfg directives inside a section: @base=NAME starts from section NAME's settings (later
lines override); @modules=a b ... reports only those modules; @skip=a b ... leaves them out.

For each configuration ([name] section of ranges.cfg: MACRO=value lines) the committed tree at
REV (default HEAD; the working tree is not used) is exported to
unittest/build/ranges/<cpu>/<name>/, every SSF_CONFIG_*_UNIT_TEST is set to 0, each MACRO's
#define is rewritten to the value, and every library source of unittest/build-linux.ninja
except ssfport.c and ssfnetsock.c (POSIX) is compiled with arm-none-eabi-gcc -Os
-ffunction-sections -fdata-sections -fstack-usage -fcallgraph-info=su, thread support 0.
One image is linked (--gc-sections) that takes the address of every public function, and the
linker map attributes each kept section to its module:
  flash  = .text + .rodata + .data of the module's own object (dependencies not included)
  ram    = .data + .bss of the module's own object
  stack  = the largest worst-case stack (stack.py) over the module's public functions; this
           includes the frames of the SSF functions it calls. Modules built on ssfsm also count
           SSFSMTask with their own state handlers. A recursive module adds (depth - 1) x its
           recursion bound (UNROLL table below; stack.py follows the recursion that deep).
Prints one row per module and configuration, and writes ranges.tsv next to the trees.
Method and figures: wip/resources_plan.txt."""
import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# Module -> state handler regex (modules whose work runs in ssfsm handlers)
HANDLERS = {
    'ssfawsprov': r'^_SSFAWSProvState',
    'ssfhttpc': r'^_SSFHTTPCState',
    'ssfmqttc': r'^_SSFMQTTC(Super)?State',
    'ssfsntpc': r'^_SSFSNTPCState',
}
# Static functions a module exports through a function table (the SSFNetTransport_t vtable):
# callers reach them only indirectly, so they are added as stack entry points.
VTABLE = {
    'ssftlsc': ['_SSFTLSC' + op for op in ('Open', 'PollOpen', 'Send', 'Recv', 'Shutdown', 'Close')],
    'ssfnetws': ['_SSFNetWS' + op for op in ('Open', 'PollOpen', 'Send', 'Recv', 'Shutdown', 'Close')],
    'ssftlsd': ['_SSFTLSD' + op for op in ('Open', 'PollOpen', 'Send', 'Recv', 'Shutdown', 'Close',
                                           'Listen', 'Accept', 'ListenerClose')],
}

# Recursive functions -> their recursion bound: a depth macro of the tree, or a fixed count
UNROLL = {
    '_SSFJsonValue': 'SSF_JSON_CONFIG_MAX_IN_DEPTH',
    '_SSFJsonArray': 'SSF_JSON_CONFIG_MAX_IN_DEPTH',
    '_SSFJsonObject': 'SSF_JSON_CONFIG_MAX_IN_DEPTH',
    '_SSFJsonNameValue': 'SSF_JSON_CONFIG_MAX_IN_DEPTH',
    '_SSFJsonGObjValue': 'SSF_JSON_CONFIG_MAX_IN_DEPTH',
    '_SSFUBJsonValue': 'SSF_UBJSON_CONFIG_MAX_IN_DEPTH',
    '_SSFUBJsonArray': 'SSF_UBJSON_CONFIG_MAX_IN_DEPTH',
    '_SSFUBJsonObject': 'SSF_UBJSON_CONFIG_MAX_IN_DEPTH',
    '_SSFUBJsonNameValue': 'SSF_UBJSON_CONFIG_MAX_IN_DEPTH',
    '_SSFUBJsonTypeField': 2,           # A typed container's type marker: one nested call
    'SSFGObjDeInit': 'SSF_GOBJ_CONFIG_MAX_IN_DEPTH',
    '_SSFGObjIterate': 'SSF_GOBJ_CONFIG_MAX_IN_DEPTH',
    '_SSFGObjRebaseDepth': 'SSF_GOBJ_CONFIG_MAX_IN_DEPTH',
    '_SSFGObjSubtreeHeight': 'SSF_GOBJ_CONFIG_MAX_IN_DEPTH',
    '_SSFDecUIntToStr': 5,              # Four digits per call: 20 digits of uint64_t
}
PRUNE = '_SSFBNModMulNISTFast:_SSFBNKaratsubaMul'


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, check=True, text=True, capture_output=True, **kw).stdout


def read_cfg(path):
    """({config: [(macro, value)]}, {config: (only modules, skipped modules)})."""
    cfgs, scope, cur = {}, {}, None
    for line in open(path):
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        m = re.match(r'^\[(\S+)\]$', line)
        if m:
            cur = cfgs.setdefault(m.group(1), [])
            scope[m.group(1)] = (set(), set())
            continue
        mac, val = line.split('=', 1)
        if mac.strip() == '@base':
            cur.extend(cfgs[val.strip()])
            continue
        if mac.strip() in ('@modules', '@skip'):
            scope[list(cfgs)[-1]][mac.strip() == '@skip'].update(val.split())
            continue
        cur.append((mac.strip(), val.strip()))
    return cfgs, scope


def export(rev, d):
    if os.path.isdir(d):
        shutil.rmtree(d)
    os.makedirs(d)
    subprocess.run('git -C "%s" archive "%s" | tar -x -C "%s"' % (ROOT, rev, d), shell=True,
                   check=True)


def edit_headers(tree, edits):
    headers = []
    for dp, dn, fn in os.walk(tree):
        if os.path.relpath(dp, tree).startswith('unittest'):
            continue
        headers += [os.path.join(dp, f) for f in fn if f.endswith('.h')]
    texts = {h: open(h, errors='replace').read() for h in headers}
    for h in headers:
        texts[h] = re.sub(r'^(#define SSF_CONFIG_[A-Z0-9_]*_UNIT_TEST[A-Z_]*\s+)\(1u\)',
                          r'\g<1>(0u)', texts[h], flags=re.M)
    for mac, val in edits:
        if re.match(r'^\d+$', val):
            val = '(%su)' % val
        pat = re.compile(r'^#define %s\s.*$' % re.escape(mac), re.M)
        hit = [h for h in headers if pat.search(texts[h])]
        if not hit:
            sys.exit('ranges: no #define %s in the tree' % mac)
        for h in hit:
            texts[h] = pat.sub(lambda m: '#define %s %s' % (mac, val), texts[h])
    for h in headers:
        open(h, 'w').write(texts[h])


def sources(tree):
    ninja = open(os.path.join(tree, 'unittest', 'build-linux.ninja')).read()
    srcs = re.findall(r'cc_obj\s+\.\./(\S+\.c)', ninja)
    return [s for s in srcs if s not in ('ssfport.c',) and not s.endswith('ssfnetsock.c')]


def build(tree, cc, cpu):
    fp = '-mfpu=fpv4-sp-d16 -mfloat-abi=hard' if cpu == 'cortex-m4' else '-mfloat-abi=soft'
    fl = ('-mcpu=%s -mthumb %s -std=gnu11 -Os -ffunction-sections -fdata-sections '
          '-DSSF_CONFIG_HAVE_OPENSSL=0 -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0' % (cpu, fp))
    inc = ' '.join('-I' + x for x in ['.'] + sorted(
        d for d in os.listdir(tree) if d.startswith('_') and os.path.isdir(os.path.join(tree, d))))
    o = os.path.join(tree, 'o')
    os.makedirs(o, exist_ok=True)

    def one(src):
        b = os.path.basename(src)[:-2]
        r = subprocess.run('%s %s %s -fstack-usage -fcallgraph-info=su -c %s -o o/%s.o '
                           '-dumpbase %s.c -dumpdir o/' % (cc, fl, inc, src, b, b),
                           shell=True, cwd=tree, text=True, capture_output=True)
        return src, r.returncode, r.stderr
    errs = []
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as ex:
        for src, rc, err in ex.map(one, sources(tree)):
            if rc != 0:
                errs.append('%s:\n%s' % (src, err))
    if errs:
        sys.exit('ranges: compile failed in %s\n%s' % (tree, '\n'.join(errs)[:4000]))
    return fl


def publics(tree, cc):
    """{module: [public function]} from the global text symbols of each object."""
    nm = cc[:-3] + 'nm'
    mods = {}
    for f in sorted(os.listdir(os.path.join(tree, 'o'))):
        if not f.endswith('.o'):
            continue
        out = sh('%s --defined-only o/%s' % (nm, f), cwd=tree)
        fns = [l.split()[2] for l in out.splitlines()
               if len(l.split()) == 3 and l.split()[1] == 'T' and not l.split()[2].endswith('UnitTest')]
        mods[f[:-2]] = fns
    return mods


def link(tree, cc, fl, mods):
    fns = sorted({f for v in mods.values() for f in v})
    app = ['#include <stdint.h>', '#include <stdbool.h>', '#include <stddef.h>',
           'void SSFPortAssert(const char *f, unsigned int l) { (void)f; (void)l; for (;;) {} }',
           'uint64_t SSFPortGetTick64(void) { return 0; }',
           'bool SSFPortGetEntropy(uint8_t *b, uint16_t n) { (void)b; (void)n; return true; }',
           'void *ssfUnusedPtr;', 'uint64_t ssfUnusedInt;']
    app += ['extern void %s(void);' % f for f in fns]
    app += ['const void *volatile const keep[] = {'] + ['    (const void *)%s,' % f for f in fns]
    app += ['};', 'int main(void) { uintptr_t s = 0; size_t i;',
            '    for (i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) s += (uintptr_t)keep[i];',
            '    return (int)s; }']
    open(os.path.join(tree, 'app.c'), 'w').write('\n'.join(app) + '\n')
    sh('%s %s -c app.c -o app.o' % (cc, fl), cwd=tree)
    sh('%s %s -specs=nano.specs -specs=nosys.specs -Wl,--gc-sections -Wl,-Map=app.map '
       '-o app.elf app.o o/*.o -lm' % (cc, fl), cwd=tree)


def obj_sections(obj):
    """{section name: size} of an object file."""
    out = subprocess.run(['arm-none-eabi-readelf', '-S', '-W', obj], capture_output=True,
                         text=True).stdout
    secs = {}
    for l in out.splitlines():
        m = re.match(r'\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)', l)
        if m:
            secs[m.group(1)] = int(m.group(2), 16)
    return secs


def map_sizes(tree):
    """{module: [flash, ram]} from the kept input sections of the link map."""
    text = open(os.path.join(tree, 'app.map')).read()
    text = text.split('Linker script and memory map', 1)[1]
    sizes = {}
    pat = re.compile(r'^ (\.(?:text|rodata|data|bss)[^\s]*|COMMON)\s*\n?\s+0x[0-9a-f]+\s+'
                     r'(0x[0-9a-f]+)\s+o/(\w+)\.o$', re.M)
    own = {}
    for m in pat.finditer(text):
        sec, size, mod = m.group(1), int(m.group(2), 16), m.group(3)
        if '.str' in sec:
            # Merged string sections: the map gives the whole merged pool to the first object
            # that contributes; count the object's own (pre-merge) section size instead.
            if mod not in own:
                own[mod] = obj_sections(os.path.join(tree, 'o', mod + '.o'))
            size = own[mod].get(sec, 0)
        s = sizes.setdefault(mod, [0, 0])
        if sec.startswith(('.text', '.rodata')):
            s[0] += size
        elif sec.startswith('.data'):
            s[0] += size
            s[1] += size
        else:
            s[1] += size
    return sizes


def macro_value(tree, mac):
    for dp, dn, fn in os.walk(tree):
        for f in fn:
            if f.endswith('.h'):
                m = re.search(r'^#define %s\s+\(?(\d+)u?\)?' % re.escape(mac),
                              open(os.path.join(dp, f), errors='replace').read(), re.M)
                if m:
                    return int(m.group(1))
    return None


def unroll(tree):
    out = []
    for fn, n in UNROLL.items():
        v = n if isinstance(n, int) else macro_value(tree, n)
        out.append('%s=%d' % (fn, v or 1))
    return ','.join(out)


def stacks(tree, mod, fns, unr):
    """(peak, entry, recursion cycles) of a module over its public functions."""
    entries = list(fns) + (['SSFSMTask'] if mod in HANDLERS else []) + VTABLE.get(mod, [])
    if not entries:
        return 0, '', []
    env = dict(os.environ, HANDLERS=HANDLERS.get(mod, r'^$NONE'), PRUNE=PRUNE, UNROLL=unr)
    out = subprocess.run([sys.executable, os.path.join(HERE, 'stack.py'), 'o'] + entries,
                         cwd=tree, env=env, text=True, capture_output=True, check=True).stdout
    best, who = 0, ''
    for m in re.finditer(r'^(\S+): peak (\d+) B', out, re.M):
        if int(m.group(2)) > best:
            best, who = int(m.group(2)), m.group(1)
    cycles = re.findall(r'^recursion cut: (.*)$', out, re.M)
    return best, who, cycles


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--commit', default='HEAD')
    ap.add_argument('--cpu', default='cortex-m4')
    ap.add_argument('--only', default='')
    ap.add_argument('--keep', action='store_true', help='reuse an existing build of each tree')
    a = ap.parse_args()
    cc = os.environ.get('ARM_CC', 'arm-none-eabi-gcc')
    cfgs, scope = read_cfg(os.path.join(HERE, 'ranges.cfg'))
    want = [c for c in cfgs if not a.only or c in a.only.split(',')]
    base = os.path.join(ROOT, 'unittest', 'build', 'ranges', a.cpu)
    rows = []
    for name in want:
        tree = os.path.join(base, name)
        if not (a.keep and os.path.exists(os.path.join(tree, 'app.map'))):
            export(a.commit, tree)
            edit_headers(tree, cfgs[name])
            fl = build(tree, cc, a.cpu)
            mods = publics(tree, cc)
            link(tree, cc, fl, mods)
        mods = publics(tree, cc)
        sizes = map_sizes(tree)
        unr = unroll(tree)
        only, skip = scope[name]
        for mod in sorted(mods):
            if (only and mod not in only) or mod in skip:
                continue
            peak, who, cyc = stacks(tree, mod, mods[mod], unr)
            note = ('recursion cut: ' + '; '.join(cyc)) if cyc else ''
            fl_, ram = sizes.get(mod, [0, 0])
            rows.append((name, mod, fl_, ram, peak, who, note))
            print('%-8s %-20s flash %7d  ram %6d  stack %6d  %s  %s' %
                  (name, mod, fl_, ram, peak, who, note))
    with open(os.path.join(base, 'ranges.tsv'), 'w') as f:
        f.write('config\tmodule\tflash\tram\tstack\tpeak_entry\tnote\n')
        for r in rows:
            f.write('\t'.join(str(x) for x in r) + '\n')
    print('wrote %s' % os.path.join(base, 'ranges.tsv'))


if __name__ == '__main__':
    main()
