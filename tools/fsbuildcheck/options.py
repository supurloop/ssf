#!/usr/bin/env python3
"""Compare the option tables of the storage documents with the option files (audit 3, C8-08).

For each row "| `OPTION` | `default` | text |" of the Configuration section of ssfcfg.md, ssffs.md,
ssffsr.md, ssfnand.md, ssffssim.md and ssfnandsim.md in docs/_storage:
  - the option is one an _opt file defines, and the default is the value it has in a build without
    unit tests (compiled, so an expression counts by its value)
  - the range is that of its guard: "A to B" in the text, first match, against the A..B (or A to B)
    of "#error OPTION must be", and both ends against the numbers of the guard's own #if. An end
    that is a name in the #error is compared in the #if alone. A guard "0 or 1" needs no text
Each option of the _opt files that has a default is in some table.
That each guard holds at its ends is run.sh's part.

Usage:  tools/fsbuildcheck/options.py      run by tools/fsbuildcheck/run.sh
Env:    CC   compiler (default gcc)
Exit:   0 if all agree; 1 otherwise, each difference listed.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
DOCS = {'ssfcfg': 'ssfcfg', 'ssffs': 'ssffs', 'ssffsr': 'ssffsr', 'ssfnand': 'ssfnand',
        'ssffssim': 'ssffs', 'ssfnandsim': 'ssfnand'}
RANGE = re.compile(r'\b(\d+) to (`?\w+`?)')


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def options():
    """{option: its text after the name, in the last #define} of the four option files."""
    found = {}
    for mod in sorted(set(DOCS.values())):
        text = read('_opt', mod + '_opt.h')
        for name in re.findall(r'^#ifndef (\w+)$', text, re.M):
            if '_PORT_' in name or name.endswith(('_OPT_H_INCLUDE', '_ERASE_STORAGE')):
                continue
            last = re.findall(r'^#define %s\b(.*?)(?:/\*.*)?$' % name, text, re.M)[-1]
            found[name] = last.strip()
    return found


def guards():
    """{option: (low, high, numbers of the #if)} of each "must be A..B" guard."""
    found = {}
    for mod in sorted(set(DOCS.values())):
        text = read('_opt', mod + '_opt.h') + read('_storage', mod + '.c')
        text = text.replace('\\\n', ' ')
        for cond, name, low, high in re.findall(
                r'^#if (.*)\n(?:#if .*\n)?#error (\w+) must be (\d+)(?:\.\.| to )(\w+)', text,
                re.M):
            found[name] = (low, high, set(re.findall(r'\b(\d+)[uUlL]*\b', cond)))
    return found


def rows(doc):
    """(option, default cell, text) of each row of the document's option tables."""
    text = read('docs', '_storage', doc + '.md')
    text = text[text.index('<a id="configuration">'):text.index('<a id="resources">')]
    for line in text.split('\n'):
        cells = [c.strip() for c in line.replace('\\|', '').strip('|').split('|')]
        name = re.fullmatch(r'`(SSF_\w+)`', cells[0])
        if name and len(cells) == 3 and cells[1]:
            yield name.group(1), cells[1], cells[2]


def main():
    opts, guard, seen, bad = options(), guards(), set(), []
    checks = ['#include "%s.h"' % m for m in sorted(set(DOCS.values()))]
    for doc in DOCS:
        for name, default, text in rows(doc):
            where = '%s.md: %s' % (doc, name)
            if name not in opts:
                bad.append(where + ' is not in the option files')
                continue
            seen.add(name)
            value = re.match(r'`([^`]*)`', default)
            if value and value.group(1).isdigit():
                checks.append('_Static_assert((%s) == (%sul), "%s: default is not %s");' %
                              (name, value.group(1), where, value.group(1)))
            elif not value or value.group(1) != opts[name]:
                bad.append('%s: default is "%s", not %s' % (where, opts[name], default))
            said = RANGE.search(text)
            if name not in guard:
                continue
            low, high, numbers = guard[name]
            if not said:
                bad.append('%s: no range; the guard has %s to %s' % (where, low, high))
                continue
            ends = (said.group(1), said.group(2).strip('`'))
            if ends[0] != low or (high.isdigit() and ends[1] != high):
                bad.append('%s: %s to %s, but the guard says %s to %s' %
                           ((where,) + ends + (low, high)))
            for end in ends:
                if end.isdigit() and end != '0' and high.isdigit() and end not in numbers:
                    bad.append('%s: %s is not in the condition of its guard' % (where, end))
    bad += ['%s: in no option table' % n for n in sorted(set(opts) - seen)]

    cmd = [os.environ.get('CC', 'gcc'), '-fsyntax-only', '-x', 'c', '-std=gnu11',
           '-DSSF_CONFIG_ENABLE_UNIT_TESTS=0', '-DSSF_CONFIG_HAVE_OPENSSL=0', '-I.']
    cmd += ['-I_' + d for d in ('opt', 'debug', 'osal', 'storage', 'crypto', 'time', 'edc',
                                'struct', 'codec')] + ['-']
    res = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=False,
                         input='#include "ssfport.h"\n' + '\n'.join(checks) + '\n')
    if res.returncode != 0:
        bad += re.findall(r'static assertion failed: "(.*)"', res.stderr) or [res.stderr]
    for b in bad:
        print('options: ' + b)
    print('options: %d options in %d tables, %d wrong' % (len(seen), len(DOCS), len(bad)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
