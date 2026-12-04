#!/usr/bin/env python3
"""Worst-case static stack per entry point, from gcc -fstack-usage -fcallgraph-info=su output.

Usage: stack.py <dir with .ci files> <entry> [<entry> ...]
Env:   HANDLERS  regex of the state handlers ssfsm dispatches (default '^_SSFHTTPCState')
       PRUNE     comma-separated 'under:callee' pairs: calls to callee are not followed while
                 under is on the path (calls the code cannot make, e.g. ECC into Karatsuba)
       UNROLL    comma-separated 'function=N' pairs: a recursive function is followed until it
                 is N deep on the path (its recursion bound, e.g. a parser's depth limit)

Each entry's peak is the sum of frames along its deepest static call path. Rules:
  - An indirect call made in _fsm/ssfsm.c resolves to every handler matching HANDLERS.
  - An event posted while a handler runs is queued (thread support 0), so under a handler
    SSFSMPutEventData does not reach _SSFSMProcessEvent.
  - Every other indirect call (app callback, transport) is a leaf; each such call site is
    listed with the stack in use at it, so the callee's own need can be added.
  - A recursive call is cut and reported, except that a function in UNROLL recurses N deep.
Frames are as gcc reports them: libc and any function without a .ci entry count as 0."""
import glob
import os
import re
import sys


def load(cidir):
    frame, edges, name, fil = {}, {}, {}, {}
    for path in glob.glob(os.path.join(cidir, '*.ci')):
        text = open(path).read()
        for m in re.finditer(r'node: \{ title: "([^"]+)" label: "([^"]*)"', text):
            title, parts = m.group(1), m.group(2).split('\\n')
            b = re.search(r'(\d+) bytes \((\w+)', m.group(2))
            if title in frame and not b: continue     # A declaration seen after the definition
            name[title] = parts[0]
            fil[title] = parts[1] if len(parts) > 1 else ''
            if b:
                frame[title] = int(b.group(1))
                if b.group(2) != 'static':
                    print('warning: %s frame is %s' % (parts[0], b.group(2)))
        for m in re.finditer(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)" '
                             r'label: "([^"]+)"', text):
            edges.setdefault(m.group(1), set()).add((m.group(2), m.group(3)))
    return frame, edges, name, fil


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    frame, edges, name, fil = load(sys.argv[1])
    handler_re = re.compile(os.environ.get('HANDLERS', '^_SSFHTTPCState'))
    prune = [tuple(p.split(':')) for p in os.environ.get('PRUNE', '').split(',') if p]
    unroll = {k: int(v) for k, v in
              (p.split('=') for p in os.environ.get('UNROLL', '').split(',') if p)}
    byname = {}
    for t in frame:
        byname.setdefault(name[t], []).append(t)

    def resolve(t):
        return [t] if t in frame else byname.get(t, [])

    handlers = [t for t in frame if handler_re.search(name[t])]
    memo, cycles = {}, set()

    def depth(t, inh, stack, act):
        """(peak, path, {indirect call site: stack in use at it})"""
        act = act | frozenset(u for u, _ in prune if name.get(t) == u)
        # How deep each unrolled function is on the path; part of the memo key
        deep = tuple(sum(1 for k in stack if name.get(k[0]) == u) for u in sorted(unroll))
        key = (t, inh, act, deep)
        if key in memo:
            return memo[key]
        if sum(1 for k in stack if k[0] == t) >= unroll.get(name.get(t), 1):
            cycles.add(' -> '.join(name.get(k[0], k[0]) for k in stack + (key,)))
            return (0, [], {})
        fr = frame.get(t, 0)
        best, bpath, sites = 0, [], {}
        for callee, site in sorted(edges.get(t, ())):
            if callee == '__indirect_call':
                if not fil.get(t, '').startswith('_fsm/ssfsm.c'):
                    sites[site] = max(sites.get(site, 0), fr)
                    continue
                targets, sub = handlers, True
            else:
                if inh and name.get(t) == 'SSFSMPutEventData' and \
                   callee.endswith('_SSFSMProcessEvent'):
                    continue
                targets, sub = resolve(callee), inh
                targets = [c for c in targets
                           if not any(u in act and name.get(c) == v for u, v in prune)]
            for c in targets:
                d, p, si = depth(c, sub, stack + (key,), act)
                if d > best:
                    best, bpath = d, p
                for k, v in si.items():
                    sites[k] = max(sites.get(k, 0), fr + v)
        r = (fr + best, [(name.get(t, t), fr)] + bpath, sites)
        memo[key] = r
        return r

    for e in sys.argv[2:]:
        found = resolve(e)
        if not found:
            print('%s: not found' % e)
        for t in found:
            d, p, si = depth(t, False, (), frozenset())
            print('%s: peak %d B' % (name[t], d))
            print('  path: ' + ' > '.join('%s(%d)' % x for x in p))
            for k, v in sorted(si.items(), key=lambda x: (-x[1], x[0])):
                print('  indirect call at %s: %d B in use' % (k, v))
    for c in sorted(cycles):
        print('recursion cut: ' + c)


if __name__ == '__main__':
    main()
