#!/usr/bin/env python3
"""Exhaustive check of the rules of ssffs on a small abstract model (wip/ssffs_standard.txt, HR03 to
HR05, test HT10).

One file, two halves. A half reads as a copy (generation, content, is it marked, is it whole) or as
nothing. Weak bits make a half read as one of several copies, another one at each Mount. Every order
of Mount, write, unchanged write and remove is followed, with the faults a case allows at every place
they can fall, until no new state is found. In each state every reading must give one good copy, of a
content that the calls so far allow. The model does not cover several files: the unit test and
fsfuzz.c do.

Usage:  tools/fsfuzz/fsmodel.py       (a few seconds)
Exit:   0 if each case holds or fails as listed in CASES, else 1.
"""
import sys

GEN, CONTENT, MARKED, WHOLE = range(4)

# A state is (half 0, half 1, contents allowed, directory in RAM or None, cuts, failures and decay
# events left); a half is the set of copies it can read as.


def best(copies):
    """(index, copy) of the half Mount takes (HR03: whole, marked, newer, half 0), None if none."""
    got = [((c[WHOLE], c[MARKED], c[GEN], i == 0), i, c) for i, c in enumerate(copies) if c]
    return max(got)[1:] if got else None


def cut_erase(half):
    """What a half reads as after its erase was cut."""
    s = set(half) | {None}
    for c in half:
        if c:
            g, v, m, w = c
            s |= {(g, v, False, w), (g, v, m, False), (g, v, False, False)}
    return frozenset(s)


def write(half, gen, content, can_cut, can_fail):
    """Yields (what happened, the half after it) for writing a copy to a half."""
    unmarked, done = (gen, content, False, True), (gen, content, True, True)
    yield 'ok', frozenset([done])
    if can_cut:
        yield 'cut', cut_erase(half)
        yield 'cut', frozenset([None])
        yield 'cut', frozenset([None, unmarked, (gen, content, False, False)])
        yield 'cut', frozenset([unmarked, done])
    if can_fail:
        yield 'fail', frozenset(half)
        yield 'fail', frozenset([None])
        yield 'fail', frozenset([unmarked])


def decays(half):
    """What one decay event makes of a half that reads one way."""
    c = next(iter(half))
    if len(half) == 1 and c:
        yield frozenset([None])
        yield frozenset([(c[GEN], c[CONTENT], False, c[WHOLE])])
        yield frozenset([(c[GEN], c[CONTENT], c[MARKED], False)])


def normal(state):
    """The state with generations counted from the newest and contents renumbered, 0: no file."""
    a, b, allowed, ram, cuts, fails, decay = state
    top = max([c[GEN] for h in (a, b) for c in h if c] + ([ram[0]] if ram else []), default=0)
    names = {0: 0}

    def name(v):
        return names.setdefault(v, len(names))

    for v in sorted(allowed):
        name(v)
    if ram:
        name(ram[1])

    def half(h):
        order = sorted(h, key=lambda c: (c is not None, c or ()))
        return frozenset(c and (c[GEN] - top, name(c[CONTENT]), c[MARKED], c[WHOLE]) for c in order)

    return (half(a), half(b), frozenset(name(v) for v in allowed),
            (ram[0] - top, name(ram[1])) if ram else None, cuts, fails, decay)


def changes(state, copies, either):
    """Yields (state, step) for each change the mounted volume can make, seeing these copies."""
    a, b, allowed, ram, cuts, fails, decay = state
    halves = (a, b)
    good = [((c[WHOLE], c[MARKED], i == 0), i) for i, c in enumerate(copies)
            if c and c[:2] == ram]
    if not good:
        return      # DEVICE, nothing written
    match = len(good) == 2 and all(c[MARKED] and c[WHOLE] for c in copies)
    fresh = max([0] + list(allowed) + [c[CONTENT] for h in halves for c in h if c]) + 1

    def after(h0, h1, can, mem, what):
        return (h0, h1, frozenset(can), mem, cuts - (what == 'cut'), fails - (what == 'fail'), decay)

    for src in ((0, 1) if either and match else (max(good)[1],)):
        dst = 1 - src
        for v in (ram[1], fresh, 0):
            if v == ram[1] and match:
                yield after(a, b, {v}, ram, ''), 'unchanged'
                continue
            new = (ram[0] + 1, v)
            kept = allowed if (v == ram[1] or len(allowed) > 1) else {ram[1]}
            if any(c is None or not c[WHOLE] for c in halves[src]):
                h = list(halves)
                h[dst] = frozenset([None])
                yield after(h[0], h[1], allowed, ram, ''), 'the copy does not read'
            for what, first in write(halves[dst], *new, cuts > 0, fails > 0):
                h = list(halves)
                h[dst] = first
                if what == 'cut':
                    yield after(h[0], h[1], allowed | {v}, None, what), 'cut in the first half'
                    continue
                if what == 'fail':
                    yield after(h[0], h[1], kept, ram, what), 'failure in the first half'
                    continue
                for what2, second in write(halves[src], *new, cuts > 0, fails > 0):
                    h[src] = second
                    if what2 == 'cut':
                        yield (after(h[0], h[1], allowed | {v}, None, what2),
                               'cut in the second half')
                    else:
                        yield after(h[0], h[1], {v}, new, what2), 'changed, ' + what2


def check(cuts, fails, decay, weak=True, either=False, no_mark=False):
    """Follows every history. Returns (number of states, None or what went wrong)."""
    first = frozenset([(0, 0, True, True)])
    start = normal((first, first, frozenset([0]), None, cuts, fails, decay))
    seen, todo = {start}, [(start, ())]
    while todo:
        state, path = todo.pop()
        a, b, allowed, ram, cu, fa, de = state
        nxt = []
        if de:
            nxt += [((d, b, allowed, ram, cu, fa, de - 1), 'decay in half 0') for d in decays(a)]
            nxt += [((a, d, allowed, ram, cu, fa, de - 1), 'decay in half 1') for d in decays(b)]
        for ca in a:
            for cb in b:
                copies = [ca, cb]
                if no_mark:
                    copies = [c and (c[GEN], c[CONTENT], True, c[WHOLE]) for c in copies]
                got = best(copies)
                if got is None:
                    return len(seen), 'nothing left: ' + ', '.join(path)
                if not got[1][WHOLE]:
                    return len(seen), 'damaged: ' + ', '.join(path)
                if got[1][CONTENT] not in allowed:
                    return len(seen), 'a wrong content: ' + ', '.join(path)
                nxt.append(((a, b, allowed, got[1][:2], cu, fa, de), 'mount'))
                if ram is not None:
                    nxt += changes(state, copies, either)
        if not weak:
            nxt = [((frozenset([x]), frozenset([y])) + s[2:], step)
                   for s, step in nxt for x in s[0] for y in s[1]]
        for s, step in nxt:
            s = normal(s)
            if s not in seen:
                seen.add(s)
                todo.append((s, path + (step,)))
    return len(seen), None


# What may happen, (cuts, failures, decay events), options, and whether the rules then hold
CASES = [
    ('1 cut, weak bits', (1, 0, 0), {}, True),
    ('1 failure', (0, 1, 0), {}, True),
    ('2 failures', (0, 2, 0), {}, True),
    ('1 decay event', (0, 0, 1), {}, True),
    ('6 cuts, no weak bits', (6, 0, 0), {'weak': False}, True),
    ('1 failure and 4 cuts, no weak bits', (4, 1, 0), {'weak': False}, True),
    ('limit HN05: 2 cuts, weak bits', (2, 0, 0), {}, False),
    ('control: no confirm mark, 1 cut', (1, 0, 0), {'no_mark': True}, False),
    ('control: either half written first, 1 cut', (1, 0, 0), {'either': True}, False),
]


def main():
    bad = 0
    for name, faults, options, holds in CASES:
        states, why = check(*faults, **options)
        right = (why is None) == holds
        bad += not right
        print('%-44s %6d states  %s%s' % (name, states, 'holds' if why is None else 'fails, ' + why,
                                          '' if right else '   WRONG'))
    print('fsmodel: %d cases, %d not as expected' % (len(CASES), bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
