#!/usr/bin/env python3
"""Check the outcome contract table against the docs (spec C01).

unittest/_storage/fs_contract.h holds, for each ssffs and ssffsr call with an outcome, the
outcomes allowed with true and with false; the test harnesses check every call against it. This
script reads each call's **Returns:** paragraph in docs/_storage/ssffs.md and ssffsr.md, takes
the backticked outcome names before `false` as the true set and those after as the false set,
and checks they equal the table's rows. Every documented call that returns true or false must
have a row, and every row a documented call.

Usage:  tools/fscontract/check.py
Exit:   0 if the table and the docs agree; 1 otherwise, each difference listed.
"""
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TABLE = os.path.join(ROOT, 'unittest', '_storage', 'fs_contract.h')


def doc_rows(mod, outcomes):
    """{CALL: (true set, false set)} from the Returns paragraphs of docs/_storage/<mod>.md."""
    text = open(os.path.join(ROOT, 'docs', '_storage', mod + '.md')).read()
    parts = re.split(r'<a id="(%s[a-z]*)"></a>' % mod, text)
    rows = {}
    for i in range(1, len(parts), 2):
        body = parts[i + 1]
        m = re.search(r'\*\*Returns:\*\*(.*?)(?:\n\n|\n<a |\n#|\Z)', body, re.S)
        if not m or '`false`' not in m.group(1):
            continue
        para = ' '.join(m.group(1).split())
        name = re.search(r'bool (SSFFSR?\w+)\(', body)
        if not name:
            continue
        call = name.group(1)
        before, after = para.split('`false`', 1)
        pick = lambda s: {t for t in re.findall(r'`([A-Z_]+)`', s) if t in outcomes}
        rows[call[len('SSFFSR' if mod == 'ssffsr' else 'SSFFS'):].upper()] = (pick(before),
                                                                               pick(after))
    return rows


def table_rows(kind):
    """{CALL: (true set, false set)} from the FSC_<kind>_<CALL>_TRUE / _FALSE defines."""
    text = open(TABLE).read().replace('\\\n', ' ')
    rows = {}
    for m in re.finditer(r'#define FSC_%s_(\w+?)_(TRUE|FALSE) \((.*)\)\n' % kind, text):
        names = set(re.findall(r'FSC_%s\((\w+)\)' % kind, m.group(3)))
        t, f = rows.get(m.group(1), (set(), set()))
        rows[m.group(1)] = (names, f) if m.group(2) == 'TRUE' else (t, names)
    return rows


def enum_names(header, prefix):
    text = open(os.path.join(ROOT, '_storage', header)).read()
    return set(re.findall(r'\b%s([A-Z_]+)\b' % prefix, text)) - {'MIN', 'MAX'}


def main():
    bad = 0
    for mod, kind, header, prefix in (('ssffs', 'FS', 'ssffs.h', 'SSF_FS_OUTCOME_'),
                                      ('ssffsr', 'FSR', 'ssffsr.h', 'SSF_FSR_OUTCOME_')):
        docs = doc_rows(mod, enum_names(header, prefix))
        table = table_rows(kind)
        for call in sorted(set(docs) | set(table)):
            if call not in table:
                print('%s %s: documented, no row in fs_contract.h' % (mod, call))
                bad += 1
            elif call not in docs:
                print('%s %s: row in fs_contract.h, no Returns line in the doc' % (mod, call))
                bad += 1
            elif docs[call] != table[call]:
                print('%s %s: doc true %s false %s; table true %s false %s' %
                      (mod, call, sorted(docs[call][0]), sorted(docs[call][1]),
                       sorted(table[call][0]), sorted(table[call][1])))
                bad += 1
        print('%s: %d calls checked' % (mod, len(docs)))
    print('fscontract: %s' % ('pass' if bad == 0 else '%d differences' % bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
