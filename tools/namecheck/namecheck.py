#!/usr/bin/env python3
"""Check variable, parameter, struct field, file-static and #define names against claude.ssf.

Names come from universal-ctags (kinds: parameter, local, member, variable, externvar, macro).
Function, type, enumerator and macro-parameter names are not checked.

Rules (wip/naming_plan.txt section 1; findings fail the run):
  R1  lower camel case: first letter lower case, no '_' after any leading '_'. A file static
      keeps its leading '_' (D2); a local, parameter or field has none. A file-scope or global const variable is instead upper camel
      case with the module prefix: _SSFCRC16Table, SSFBNNistP256 (D14).
  R2  no Hungarian prefix (p, pp, sz, u8.., i8.., b, g_, m_). is/has/can/should and n ("number
      of") are allowed (D3); so are bLen, pLen, nLen and the like, the length of b, p or n.
  R3  qualifier suffixes in the order Str, Size, Len, Out|InOut, Opt, each at most once.
  R4  'cstr' / 'CStr' not used.
  R6  a Size or Len suffix does not carry the Out, InOut or Opt of the parameter it describes
      (macOutSize -> macSize).
  R9  an object-like #define is UPPER_SNAKE, unless its value is a single function name it
      aliases (#define SSFChaCha20Decrypt SSFChaCha20Encrypt). Function-like macros are not
      checked (D14).
Candidates (reported, never fail; R7 needs reading the function):
  OUT  a non-const pointer parameter without Out/InOut that is not the function's own object
       (D5: the first parameter, when its type belongs to the module or it is named ctx /
       context; a void * ctx anywhere).
  OPT  a pointer parameter whose function never asserts it non-NULL (SSF_REQUIRE or SSF_ASSERT)
       but has no Opt, or one with Opt that the function asserts non-NULL.

Exemptions: tools/namecheck/exempt.txt, one per line: "name [path-glob ...] # reason". With no
glob the name is exempt everywhere; name '*' exempts every name in the globbed files. A blank
line or a line starting with '#' is ignored.

Usage:  tools/namecheck/namecheck.py                  library (phase A)
        tools/namecheck/namecheck.py --phase b        unittest/ (D21: new or changed test code
                                                      follows the rules; existing names stay)
        tools/namecheck/namecheck.py ssfjson [...]    modules (library files only)
        tools/namecheck/namecheck.py FILE.c [...]     files
        tools/ is not checked (D21).
        --candidates   also list OUT / OPT candidates
        --audit        write wip/naming_audit.txt (findings and candidates by module)
Exit:   0 no findings; 1 findings; 2 usage error or ctags missing.
"""

import fnmatch
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
EXEMPT = os.path.join(ROOT, "tools", "namecheck", "exempt.txt")
AUDIT = os.path.join(ROOT, "wip", "naming_audit.txt")

# NM-03 order: groups, then modules within _codec as listed in the plan
GROUP_ORDER = ["_edc", "_ecc", "_fsm", "_debug", "_osal", "_time", "_ui", "_struct", "_codec",
               "_crypto", "_net", ".", "_storage", "unittest", "tools"]
CODEC_ORDER = ["ssfstr", "ssfdec", "ssfhex", "ssfbase64", "ssfbase64url", "ssfutf8", "ssfmatch",
               "ssfgpath", "ssfgobj", "ssfjson", "ssfubjson", "ssfini", "ssfuri", "ssftlv",
               "ssfasn1", "ssfpem", "ssfpkey", "ssfx509"]

QUALS = ["Str", "Size", "Len", "InOut", "Out", "Opt"]
RANK = {"Str": 0, "Size": 1, "Len": 2, "Out": 3, "InOut": 3, "Opt": 4}
HUNGARIAN = re.compile(r"^(pp|p|sz|[ui](8|16|32|64)|b|g_|m_)(?=[A-Z_])")
LENGTH_OF = re.compile(r"^[bpn](Len|Size|Bits|Bytes)?$")
PRIMITIVE = re.compile(r"^(u?int(8|16|32|64)_t|char|size_t|bool|void|int|unsigned|long|short|"
                       r"uintptr_t|SSFCStr(In|Out)_t)$")


def die(msg):
    print("[namecheck] " + msg, file=sys.stderr)
    sys.exit(2)


def git_files(*pats):
    try:
        out = subprocess.run(["git", "ls-files", *pats], cwd=ROOT, capture_output=True,
                             text=True)
    except FileNotFoundError:
        die("git not found")
    if out.returncode != 0:
        die("git ls-files failed: " + out.stderr.strip())
    return [f for f in out.stdout.split() if f.endswith((".c", ".h"))]


def library_files():
    return [f for f in git_files("_*/*.c", "_*/*.h", "ssf*.c", "ssf*.h")
            if not re.search(r"_ut(_[a-z0-9_]+)?\.[ch]$", f)]


def module_of(path):
    base = os.path.splitext(os.path.basename(path))[0]
    base = re.sub(r"_(ut|opt)(_.*)?$", "", base)
    return base


def group_of(path):
    parts = path.split("/")
    if parts[0] in ("unittest", "tools"):
        return parts[0]
    return parts[0] if len(parts) > 1 else "."


def select_files(args):
    phase = "a"
    names = []
    i = 0
    while i < len(args):
        if args[i] == "--phase":
            if i + 1 >= len(args) or args[i + 1] not in ("a", "b"):
                die("--phase takes a or b")
            phase = args[i + 1]
            i += 2
            continue
        names.append(args[i])
        i += 1
    if not names:
        if phase == "a":
            return library_files()
        return git_files("unittest/*.c", "unittest/*.h")
    files = []
    alls = git_files("*.c", "*.h")
    for n in names:
        if n.endswith((".c", ".h")):
            if not os.path.isfile(os.path.join(ROOT, n)):
                die("no such file: " + n)
            files.append(n)
            continue
        hit = [f for f in alls if module_of(f) == n and not f.startswith(("tools/", "unittest/"))]
        if not hit:
            die("no module named " + n)
        files.extend(hit)
    return sorted(set(files))


def run_ctags(files):
    try:
        ver = subprocess.run(["ctags", "--version"], capture_output=True, text=True).stdout
    except FileNotFoundError:
        die("ctags not found (universal-ctags is required)")
    if "Universal Ctags" not in ver:
        die("ctags is not universal-ctags")
    cmd = ["ctags", "--output-format=json", "--languages=C", "--language-force=C",
           "--c-kinds=zlmvxfd", "--fields=+{kind}{line}{scope}{scopeKind}{typeref}{end}{file}{signature}",
           "-o", "-", *files]
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        die("ctags failed: " + out.stderr.strip())
    tags = []
    for line in out.stdout.splitlines():
        try:
            t = json.loads(line)
        except ValueError:
            continue
        if t.get("_type") == "tag":
            tags.append(t)
    return tags


def load_exempt():
    ex = []
    if not os.path.isfile(EXEMPT):
        return ex
    with open(EXEMPT, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.split("#", 1)[0].strip()
            if not ln:
                continue
            parts = ln.split()
            ex.append((parts[0], parts[1:]))
    return ex


def is_exempt(ex, name, path):
    for n, globs in ex:
        if n != name and n != "*":
            continue
        if not globs or any(fnmatch.fnmatch(path, g) for g in globs):
            return True
    return False


def split_quals(name):
    """Return (base, [qualifiers left to right]) by peeling known suffixes off the end."""
    quals = []
    base = name
    while True:
        for q in QUALS:
            if base.endswith(q) and len(base) > len(q) and base[-len(q) - 1] != "_":
                quals.insert(0, q)
                base = base[:-len(q)]
                break
        else:
            break
    return base, quals


def camel(name):
    lead = len(name) - len(name.lstrip("_"))
    body = name[lead:]
    words = [w for w in body.split("_") if w]
    if not words:
        return name
    allcaps = re.fullmatch(r"[A-Z][A-Z0-9_]*", body) is not None
    out = []
    for i, w in enumerate(words):
        if (allcaps and w.isupper()) or w.isdigit():
            w = w.lower()
        elif i == 0:
            # Leading acronym run: SSFSpot -> ssfSpot, Abc -> abc
            m = re.match(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]+", w)
            if m:
                w = w[:m.end()].lower() + w[m.end():]
        out.append(w if i == 0 else w[0].upper() + w[1:])
    return "_" * lead + "".join(out)


def fix_quals(name):
    """(rule, fixed name) for R3 / R6 on name's qualifier suffixes, or (None, name)."""
    base, quals = split_quals(name)
    if not quals:
        return None, name
    bad6 = any(q in ("Size", "Len") and any(p in ("Out", "InOut", "Opt") for p in quals[:i])
               for i, q in enumerate(quals))
    dup = len(set(quals)) != len(quals) or ("Out" in quals and "InOut" in quals)
    order = [RANK[q] for q in quals] != sorted(RANK[q] for q in quals)
    if bad6:
        # Keep Str; drop the Out/InOut/Opt before the last Size/Len; keep those after it
        last = max(i for i, q in enumerate(quals) if q in ("Size", "Len"))
        keep = [q for i, q in enumerate(quals) if i >= last or q == "Str"]
        return "R6", base + "".join(sorted(dict.fromkeys(keep), key=lambda q: RANK[q]))
    if dup or order:
        return "R3", base + "".join(sorted(dict.fromkeys(quals), key=lambda q: RANK[q]))
    return None, name


def check_name(t):
    """(rules, suggestion) for one tag; rules is empty when the name passes. The suggestion
    applies every mechanical fix; '?' marks one that needs a person (R2)."""
    name = t["name"]
    kind = t["kind"]
    typeref = t.get("typeref", "")
    rules = []
    body = name.lstrip("_")
    if not body:
        return rules, name
    sug = name

    # R4: CStr -> Str; a leading cstr becomes the Str qualifier (cstrDstOut -> dstStrOut)
    if re.match(r"_*cstr", name) or "CStr" in name:
        rules.append("R4")
        sug = sug.replace("CStr", "Str")
        m = re.match(r"(_*)cstr(.*)$", sug)
        if m:
            lead, rest = m.group(1), m.group(2)
            if not rest or not rest[0].isupper():
                sug = lead + "str" + rest
            else:
                b, q = split_quals("x" + rest)
                b = b[1:]
                if not b:
                    sug = lead + "str" + "".join(q)
                else:
                    q = ["Str"] + q
                    sug = lead + b[0].lower() + b[1:] + "".join(q)

    # R3 / R6
    rule, sug = fix_quals(sug)
    if rule:
        rules.append(rule)

    # R1: file-scope / global const is upper camel with the module prefix; the rest lower camel
    if kind in ("variable", "externvar") and object_const(typeref):
        if not (body.startswith("SSF") and body[3:4].isalnum() and "_" not in body and
                not re.fullmatch(r"[A-Z0-9_]+", body)):
            rules.append("R1")
            sug = upper_camel(sug, module_of(t.get("path", "")))
    elif body[0].isupper() or "_" in body:
        rules.append("R1")
        sug = camel(sug)
    # A leading '_' marks a file static (D2); a local, parameter or field doesn't take one
    if kind not in ("variable", "externvar") and name.startswith("_"):
        if "R1" not in rules:
            rules.append("R1")
        sug = sug.lstrip("_")

    # R2
    if not LENGTH_OF.match(body) and HUNGARIAN.match(body):
        rules.append("R2")
        sug = "?"
    return sorted(rules), sug


def object_const(typeref):
    """True when the declared object itself is const (const T x, T *const x), not a pointee."""
    tr = typeref.replace("typename:", "").strip()
    if "*" in tr:
        return re.search(r"\*\s*const\s*$", tr) is not None
    return "const" in tr.split()


_PREFIX = {}


def module_prefix(module):
    """The module's own spelling of its prefix, from its header: ssfpkey -> SSFPKey."""
    if module in _PREFIX:
        return _PREFIX[module]
    pre = "SSF" + module[3:].upper() if module.startswith("ssf") else "SSF"
    hdrs = [f for f in git_files("*/" + module + ".h", module + ".h")]
    counts = {}
    for h in hdrs:
        with open(os.path.join(ROOT, h), encoding="utf-8", errors="replace") as fh:
            for tok in re.findall(r"\bSSF[A-Za-z0-9]+", fh.read()):
                if tok.lower().startswith(module) and len(tok) > len(module):
                    c = tok[:len(module)]
                    counts[c] = counts.get(c, 0) + 1
    if counts:
        pre = max(counts, key=counts.get)
    _PREFIX[module] = pre
    return pre


def upper_camel(name, module):
    """_ssfcrc16Table -> _SSFCRC16Table; SSF_BN_NIST_P256 -> SSFBNNistP256; _derNull ->
    _SSFCMSDerNull (module ssfcms)."""
    lead = len(name) - len(name.lstrip("_"))
    words = [w for w in name[lead:].split("_") if w]
    allcaps = all(re.fullmatch(r"[A-Z0-9]+", w) for w in words)
    parts = []
    for w in words:
        if allcaps:
            w = w.lower()
        parts.append(w)
    body = "".join(p[0].upper() + p[1:] for p in parts)
    pre = module_prefix(module)
    if body.lower().startswith(pre.lower()):
        body = pre + body[len(pre):]
        if body[len(pre):len(pre) + 1].islower():
            body = pre + body[len(pre)].upper() + body[len(pre) + 1:]
    elif body.lower().startswith("ssf"):
        # A bare ssf prefix (_ssfOutEscLeft) takes the module's prefix: _SSFVTEdOutEscLeft
        rest = body[3:]
        body = pre + rest[0].upper() + rest[1:] if rest else pre
    else:
        body = pre + body
    return "_" * lead + body


def check_define(t, lines_of):
    """(rules, suggestion) for an object-like #define (R9)."""
    name = t["name"]
    if "signature" in t or re.fullmatch(r"_*[A-Z][A-Z0-9_]*", name):
        return [], name
    line = lines_of(t["path"])[t["line"] - 1]
    m = re.match(r"\s*#\s*define\s+" + re.escape(name) + r"\s+([A-Za-z_][A-Za-z0-9_]*)\s*(/\*.*)?$",
                 line)
    if m and re.search(r"[a-z]", m.group(1)):
        return [], name
    return ["R9"], re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).upper()


def pointerish(typeref):
    tr = typeref.replace("typename:", "")
    return "*" in tr or tr.endswith("Out_t") or tr == "SSFCStrOut_t"


def pointee_const(typeref):
    tr = typeref.replace("typename:", "").strip()
    if tr == "SSFCStrIn_t":
        return True
    if tr.endswith("Out_t"):
        return False
    # "const T *" or "T const *": pointee const. "T * const": only the pointer is const.
    star = tr.find("*")
    head = tr[:star] if star >= 0 else tr
    return "const" in head.split()


def base_type(typeref):
    tr = typeref.replace("typename:", "")
    tr = re.sub(r"\b(const|struct|union|volatile)\b", "", tr).replace("*", "")
    return tr.strip()


def candidates(tags, lines_of, ex):
    """R7 candidates from function definitions in .c files."""
    funcs = {}
    for t in tags:
        if t["kind"] == "function" and t["path"].endswith(".c"):
            funcs[(t["path"], t["name"])] = t
    params = {}
    for t in tags:
        if t["kind"] == "parameter" and t.get("scopeKind") == "function" and \
                t["path"].endswith(".c") and (t["path"], t["scope"]) in funcs:
            params.setdefault((t["path"], t["scope"]), []).append(t)
    out = []
    for key, ps in params.items():
        f = funcs[key]
        path = key[0]
        src = lines_of(path)
        body = "\n".join(src[f["line"] - 1:f.get("end", f["line"])])
        ps.sort(key=lambda t: (t["line"], src[t["line"] - 1].find(t["name"])))
        mod = module_of(path).lower().replace("ssf", "", 1)
        for idx, t in enumerate(ps):
            name, tr = t["name"], t.get("typeref", "")
            if not pointerish(tr) or is_exempt(ex, name, path):
                continue
            _, quals = split_quals(name)
            bt = base_type(tr)
            own = (idx == 0) and (not PRIMITIVE.match(bt)) and \
                bt.lower().startswith("ssf" + mod[:3])
            # D5: a callback's opaque context, or a first parameter named as a context
            own = own or (re.fullmatch(r"(ctx|context)(Opt)?", name, re.I) is not None and
                          (idx == 0 or bt == "void"))
            req = re.search(r"SSF_(REQUIRE|ASSERT)\([^;]*\b" + re.escape(name) + r"\s*!=\s*NULL",
                            body)
            if not pointee_const(tr) and not own and not ({"Out", "InOut"} & set(quals)):
                b, q = split_quals(name)
                sug = [b + "".join(sorted(q + [w], key=lambda x: RANK[x])) for w in ("Out", "InOut")]
                out.append((t, "OUT", "written? " + " / ".join(sug)))
            if "Opt" not in quals and not req:
                out.append((t, "OPT", "no non-NULL REQUIRE; Opt?"))
            elif "Opt" in quals and req:
                out.append((t, "OPT", "Opt but REQUIRE(!= NULL)"))
    return out


def main():
    args = sys.argv[1:]
    want_cand = "--candidates" in args
    audit = "--audit" in args
    args = [a for a in args if a not in ("--candidates", "--audit")]
    if any(a.startswith("-") and a != "--phase" for a in args):
        die("usage: namecheck.py [--phase a|b] [--candidates] [--audit] [MODULE|FILE ...]")
    files = select_files(args)
    if not files:
        die("no files")
    tags = run_ctags(files)
    ex = load_exempt()

    cache = {}

    def lines_of(path):
        if path not in cache:
            with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as fh:
                cache[path] = fh.read().split("\n")
        return cache[path]

    seen = set()
    names = 0
    findings = []
    for t in tags:
        if t["kind"] not in ("parameter", "local", "member", "variable", "externvar", "macro"):
            continue
        key = (t["path"], t["line"], t["name"])
        if key in seen:
            continue
        seen.add(key)
        names += 1
        if is_exempt(ex, t["name"], t["path"]):
            continue
        if t["kind"] == "macro":
            rules, sug = check_define(t, lines_of)
        else:
            rules, sug = check_name(t)
        if rules:
            findings.append((t, ",".join(rules), sug))

    cands = candidates(tags, lines_of, ex) if (want_cand or audit) else []

    def where(t):
        return "%s:%d" % (t["path"], t["line"])

    def owner(t):
        s = t.get("scope", "")
        return (" (" + s + ")") if s and not s.startswith("__anon") else ""

    findings.sort(key=lambda x: (x[0]["path"], x[0]["line"], x[0]["name"], x[1]))
    for t, rule, sug in findings:
        print("%s: %s %s %s%s -> %s" % (where(t), rule, t["kind"], t["name"], owner(t), sug))
    if want_cand:
        for t, rule, note in sorted(cands, key=lambda x: (x[0]["path"], x[0]["line"])):
            print("%s: cand-%s %s%s: %s" % (where(t), rule, t["name"], owner(t), note))

    if audit:
        write_audit(findings, cands, files)

    print("[namecheck] %d names, %d findings, %d candidates: %s" %
          (names, len(findings), len(cands), "fail" if findings else "pass"))
    return 1 if findings else 0


def scope(t):
    s = t.get("scope", "")
    return (" (" + s + ")") if s and not s.startswith("__anon") else ""


def write_audit(findings, cands, files):
    def gkey(path):
        g = group_of(path)
        m = module_of(path)
        gi = GROUP_ORDER.index(g) if g in GROUP_ORDER else len(GROUP_ORDER)
        mi = CODEC_ORDER.index(m) if (g == "_codec" and m in CODEC_ORDER) else len(CODEC_ORDER)
        return (gi, g, mi, m)

    by = {}
    for t, rule, sug in findings:
        by.setdefault(gkey(t["path"]), ([], []))[0].append((t, rule, sug))
    for t, rule, note in cands:
        by.setdefault(gkey(t["path"]), ([], []))[1].append((t, rule, note))
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                         text=True).stdout.strip()
    nf = len(findings)
    nc = len(cands)
    with open(AUDIT, "w", encoding="utf-8") as fh:
        fh.write("SSF naming audit (NM worklist)\n")
        fh.write("==============================\n")
        fh.write("Generated by tools/namecheck/namecheck.py --audit at %s over %d files.\n"
                 % (rev, len(files)))
        fh.write("Rules and decisions: wip/naming_plan.txt. Do not edit by hand; regenerate.\n")
        fh.write("Findings (R1-R4, R6) fail namecheck; candidates (OUT, OPT) need reading the\n")
        fh.write("function (R7) and never fail. Exempt names go in tools/namecheck/exempt.txt.\n")
        fh.write("Totals: %d findings, %d candidates.\n" % (nf, nc))
        last_g = None
        for k in sorted(by):
            g, m = k[1], k[3]
            fs, cs = by[k]
            if g != last_g:
                fh.write("\n\n%s\n%s\n" % (g, "-" * len(g)))
                last_g = g
            counts = {}
            for _, rs, _ in fs:
                for r in rs.split(","):
                    counts[r] = counts.get(r, 0) + 1
            summ = ", ".join("%s %d" % (r, counts[r]) for r in sorted(counts))
            fh.write("\n%s: %d findings%s, %d candidates\n" %
                     (m, len(fs), (" (" + summ + ")") if summ else "", len(cs)))
            for t, rule, sug in sorted(fs, key=lambda x: (x[0]["path"], x[0]["line"])):
                fh.write("  %s:%d %s %s %s%s -> %s\n" %
                         (t["path"], t["line"], rule, t["kind"], t["name"],
                          scope(t), sug))
            for t, rule, note in sorted(cs, key=lambda x: (x[0]["path"], x[0]["line"])):
                fh.write("  %s:%d cand-%s %s%s: %s\n" %
                         (t["path"], t["line"], rule, t["name"],
                          scope(t), note))


if __name__ == "__main__":
    sys.exit(main())
