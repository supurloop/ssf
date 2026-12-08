#!/usr/bin/env python3
"""Check the relative links and #anchors of SSF markdown files, so the docs can't link to nothing.

Usage: tools/linkcheck/linkcheck.py [file.md ...]

With no arguments every .md file in the repository is checked (tracked, plus untracked files git
does not ignore). For each [text](target) outside code blocks and inline code:
  - a relative target must name an existing file or directory (resolved from the linking file's
    directory; backslash escapes such as \\_ are removed first);
  - a #anchor, on its own or after a .md target, must exist in that file: a heading's GitHub slug
    (lowercase, punctuation dropped, spaces to hyphens, -1, -2 ... for repeats) or the id or name
    of an <a> tag. Anchors match exactly, as on GitHub.
Links with a scheme (https:, mailto:, ...) are not checked.

Exit: 0 if every link resolves; 1 if any does not (each is listed as file:line: reason target);
      2 on a usage error. Run from anywhere; paths are relative to the repo root."""
import os
import re
import subprocess
import sys

LINK = re.compile(r'\]\(([^)\s]+)\)')
CODE_SPAN = re.compile(r'(`+).*?\1')
HEADING = re.compile(r'#{1,6}\s+(.*?)\s*#*\s*$')
HTML_ANCHOR = re.compile(r'<a\s+(?:name|id)="([^"]+)"')


def text_lines(path):
    """Yield (line number, line) for lines outside fenced code blocks."""
    fence = None
    with open(path, encoding='utf-8', errors='replace') as f:
        for n, line in enumerate(f, 1):
            m = re.match(r'\s{0,3}(`{3,}|~{3,})', line)
            if m:
                if fence is None:
                    fence = m.group(1)
                    continue
                # Only a bare fence at least as long closes the block (not ```c)
                if re.fullmatch(re.escape(fence[0]) + '{%d,}' % len(fence), line.strip()):
                    fence = None
                continue
            if fence is None:
                yield n, line


def slug(heading):
    """GitHub heading slug."""
    text = re.sub(r'!?\[([^\]]*)\]\([^)]*\)', r'\1', heading)
    text = text.replace('`', '').replace('*', '').strip().lower()
    text = re.sub(r'[^\w\- ]', '', text)
    return text.replace(' ', '-')


_anchors = {}


def anchors(path):
    """Set of anchors defined in a markdown file."""
    if path not in _anchors:
        found, seen = set(), {}
        for _, line in text_lines(path):
            m = HEADING.match(line)
            if m:
                s = slug(m.group(1))
                k = seen.get(s, 0)
                seen[s] = k + 1
                found.add(s if k == 0 else f'{s}-{k}')
            found.update(HTML_ANCHOR.findall(line))
        _anchors[path] = found
    return _anchors[path]


def check(md):
    """List of 'file:line: reason target' for the broken links of one file."""
    bad = []
    for n, line in text_lines(md):
        for target in LINK.findall(CODE_SPAN.sub('', line)):
            if re.match(r'[A-Za-z][A-Za-z0-9+.-]*:', target):
                continue
            path, _, anchor = target.replace('\\', '').partition('#')
            dest = os.path.normpath(os.path.join(os.path.dirname(md), path)) if path else md
            if not os.path.exists(dest):
                bad.append(f'{md}:{n}: missing {target}')
            elif anchor and dest.endswith('.md') and anchor not in anchors(dest):
                bad.append(f'{md}:{n}: no anchor {target}')
    return bad


def main():
    if any(a.startswith('-') for a in sys.argv[1:]):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    files = [os.path.abspath(a) for a in sys.argv[1:]]
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
    if files:
        files = [os.path.relpath(f) for f in files]
        for f in files:
            if not os.path.isfile(f):
                print(f'{sys.argv[0]}: {f}: no such file', file=sys.stderr)
                sys.exit(2)
    else:
        files = subprocess.run(['git', 'ls-files', '-co', '--exclude-standard', '*.md'],
                               capture_output=True, text=True, check=True).stdout.split()
    bad = [b for f in files for b in check(f)]
    for b in bad:
        print(b)
    print(f'[linkcheck] {len(files)} files, {len(bad)} broken: {"FAIL" if bad else "pass"}')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
