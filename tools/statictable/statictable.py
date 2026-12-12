#!/usr/bin/env python3
"""Turn a directory of web files into an ssfhttpd static table (SSFHTTPDStatic_t) in C.

Usage:
    statictable.py <dir> -o <out.c> [--name NAME] [--both | --no-gzip] [--min-gain PCT]
                   [--cache GLOB=VALUE]... [--auth GLOB]... [--type EXT=TYPE]...

Writes <out.c> and <out.h>. The header declares

    extern const SSFHTTPDStatic_t NAME[];       (default NAME: staticFiles)
    extern const uint16_t NAMECount;

for opts.staticOpt and opts.staticCount. Each file under <dir> is served at its path relative
to <dir> ("/app.js", "/img/logo.svg"); an index.html is also served at its directory's path
("/", "/docs/"), from the same bytes. Names starting with "." are skipped.

  Coding     One entry per file: gzip (level 9, no name or time, so output is reproducible)
             if it is at least --min-gain percent (default 10) smaller, else plain. A gzip-only
             path answers 406 to a client that refuses gzip (every browser takes it; curl needs
             --compressed). --both adds the plain file beside each gzip one; --no-gzip never
             compresses.
  ETag       A strong tag from SHA-256 of the bytes stored, so the two codings of a path and
             every changed file get different tags.
  Caching    Cache-Control is "no-cache" (the browser revalidates with the tag: 304, no body),
             or the VALUE of the first --cache GLOB that matches the relative path, such as
             --cache 'assets/*=max-age=31536000, immutable' for files whose names change with
             their content.
  Auth       Files matching an --auth GLOB get isAuth (opts.staticAuthFnOpt must accept).
  Types      Content-Type from the extension, with "; charset=utf-8" for text; --type EXT=TYPE
             adds or overrides one (--type md=text/markdown). An unknown extension is an error.

Paths must be at most 128 bytes, of letters, digits and -._~!$&'()*+,;=:@ only, as a browser
sends them unencoded; other names are an error. Globs match the relative path with fnmatch, so
"*" also matches "/".

Exit: 0 on success; 1 on an error in the input (message on stderr); 2 on a usage error.
"""

import argparse
import base64
import fnmatch
import gzip
import hashlib
import os
import sys

PATH_MAX_LEN = 128           # SSF_HTTPD_STATIC_PATH_MAX_LEN
VALUE_MAX_LEN = 64           # SSF_HTTPD_STATIC_VALUE_MAX_LEN
PATH_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
                 "-._~!$&'()*+,;=:@/")

TYPES = {
    "html": "text/html", "htm": "text/html", "css": "text/css", "js": "text/javascript",
    "mjs": "text/javascript", "json": "application/json", "map": "application/json",
    "webmanifest": "application/manifest+json", "txt": "text/plain", "csv": "text/csv",
    "xml": "application/xml", "svg": "image/svg+xml", "png": "image/png",
    "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp",
    "avif": "image/avif", "ico": "image/x-icon", "bmp": "image/bmp", "woff": "font/woff",
    "woff2": "font/woff2", "ttf": "font/ttf", "otf": "font/otf", "wasm": "application/wasm",
    "pdf": "application/pdf", "mp3": "audio/mpeg", "wav": "audio/wav", "mp4": "video/mp4",
    "webm": "video/webm", "bin": "application/octet-stream",
}
TEXT_TYPES = ("text/", "application/xml", "image/svg+xml")   # JSON has no charset (RFC 8259)


class InputError(Exception):
    """An error in the input directory or the options."""


def is_value(s):
    """True if s may be a static field value: 1..64 of ' '..'~', no space at either end."""
    return (1 <= len(s) <= VALUE_MAX_LEN and all(" " <= c <= "~" for c in s) and
            s[0] != " " and s[-1] != " ")


def pair(text, what):
    """Splits 'KEY=VALUE' into (KEY, VALUE)."""
    key, sep, value = text.partition("=")
    if not sep or not key or not value:
        raise InputError(f"{what} {text!r}: expected KEY=VALUE")
    return key, value


def content_type(rel, types):
    """The Content-Type of relative path rel."""
    ext = rel.rsplit(".", 1)[1].lower() if "." in os.path.basename(rel) else ""
    if not ext:
        raise InputError(f"{rel}: no extension, so no Content-Type; rename it")
    if ext not in types:
        raise InputError(f"{rel}: unknown extension {ext!r}; give --type {ext or 'EXT'}=TYPE")
    ctype = types[ext]
    if ctype.startswith(TEXT_TYPES) and "charset" not in ctype:
        ctype += "; charset=utf-8"
    if not is_value(ctype):
        raise InputError(f"{rel}: Content-Type {ctype!r} is not 1..64 visible characters")
    return ctype


def etag(data):
    """A strong entity tag for data: 16 base64url characters of its SHA-256."""
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode()
    return '"' + digest[:16] + '"'


def c_string(s):
    """s as a C string literal (s is printable ASCII)."""
    # "?" escaped so no "??x" trigraph forms
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("?", "\\?") + '"'


def c_bytes(name, data):
    """A static const uint8_t array definition holding data."""
    lines = [f"static const uint8_t {name}[] =", "{"]
    for i in range(0, len(data), 16):
        lines.append("    " + "".join(f"0x{b:02x}," for b in data[i:i + 16]))
    lines.append("};")
    return "\n".join(lines)


def walk(root):
    """Sorted relative paths ('a/b.js') of the files under root, skipping '.' names."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for f in sorted(filenames):
            if f.startswith("."):
                continue
            rel = os.path.relpath(os.path.join(dirpath, f), root)
            out.append(rel.replace(os.sep, "/"))
    return sorted(out)


def build(args):
    """Returns (c source, header source, summary lines) for args."""
    types = dict(TYPES)
    for t in args.type:
        ext, ctype = pair(t, "--type")
        types[ext.lower().lstrip(".")] = ctype
    caches = []
    for c in args.cache:
        glob, value = pair(c, "--cache")
        if not is_value(value):
            raise InputError(f"--cache {c!r}: value is not 1..64 visible characters")
        caches.append((glob, value))
    if not os.path.isdir(args.dir):
        raise InputError(f"{args.dir}: not a directory")
    rels = walk(args.dir)
    if not rels:
        raise InputError(f"{args.dir}: no files")

    arrays = []              # C array definitions
    entries = []             # C initializers of SSFHTTPDStatic_t
    summary = []
    for n, rel in enumerate(rels):
        bad = sorted(set(rel) - PATH_CHARS)
        if bad:
            raise InputError(f"{rel}: characters {''.join(bad)!r} are not allowed in a path")
        paths = ["/" + rel]
        if os.path.basename(rel) == "index.html":
            paths.insert(0, "/" + rel[:-len("index.html")])
        for p in paths:
            if len(p) > PATH_MAX_LEN:
                raise InputError(f"{p}: longer than {PATH_MAX_LEN} bytes")
        ctype = content_type(rel, types)
        cache = next((v for g, v in caches if fnmatch.fnmatchcase(rel, g)), "no-cache")
        is_auth = any(fnmatch.fnmatchcase(rel, g) for g in args.auth)
        with open(os.path.join(args.dir, rel), "rb") as f:
            plain = f.read()

        codings = [(False, plain)]
        gz = gzip.compress(plain, compresslevel=9, mtime=0) if not args.no_gzip else None
        if gz is not None and len(gz) * 100 <= len(plain) * (100 - args.min_gain):
            codings = [(True, gz)] + ([(False, plain)] if args.both else [])
        for is_gzip, data in codings:
            if data:
                arr = f"_{args.name}{n}{'Gz' if is_gzip else ''}"
                arrays.append(c_bytes(arr, data))
                ref = f"{arr}, sizeof({arr})"
            else:
                ref = "NULL, 0"
            for p in paths:
                entries.append(
                    f"    {{ {c_string(p)}, {c_string(ctype)},\n"
                    f"      {ref}, {'true' if is_gzip else 'false'},\n"
                    f"      {c_string(etag(data))}, {c_string(cache)}, "
                    f"{'true' if is_auth else 'false'} }}")
            summary.append(f"{' '.join(paths):40} {'gzip' if is_gzip else 'plain':5} "
                           f"{len(data):8} of {len(plain):8}")
    if len(entries) > 65535:
        raise InputError("more than 65535 entries")

    header_name = os.path.basename(os.path.splitext(args.output)[0]) + ".h"
    guard = header_name.upper().replace(".", "_").replace("-", "_")
    src_name = os.path.basename(os.path.normpath(args.dir))
    src = (f"/* Generated by tools/statictable/statictable.py from {src_name}; do not edit. */\n"
           f"#include \"ssfport.h\"\n#include \"{header_name}\"\n\n" +
           "\n\n".join(arrays) + "\n\n" +
           f"const SSFHTTPDStatic_t {args.name}[] =\n{{\n" + ",\n".join(entries) + "\n};\n" +
           f"const uint16_t {args.name}Count = (uint16_t)(sizeof({args.name}) / "
           f"sizeof({args.name}[0]));\n")
    hdr = (f"/* Generated by tools/statictable/statictable.py; do not edit. */\n"
           f"#ifndef {guard}\n#define {guard}\n\n#include \"ssfhttpd.h\"\n\n"
           f"extern const SSFHTTPDStatic_t {args.name}[];     /* For opts.staticOpt */\n"
           f"extern const uint16_t {args.name}Count;          /* For opts.staticCount */\n\n"
           f"#endif /* {guard} */\n")
    return src, hdr, summary


def main(argv):
    """Parses argv, writes the table, and returns the exit status."""
    ap = argparse.ArgumentParser(description="Directory -> ssfhttpd static table in C.")
    ap.add_argument("dir", help="directory of the files to serve")
    ap.add_argument("-o", "--output", required=True,
                    help="C file to write; a .h is written beside it")
    ap.add_argument("--name", default="staticFiles", help="C name of the table")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--both", action="store_true", help="keep plain beside each gzip file")
    group.add_argument("--no-gzip", action="store_true", help="never compress")
    ap.add_argument("--min-gain", type=int, default=10,
                    help="percent smaller gzip must be to be used (default 10)")
    ap.add_argument("--cache", action="append", default=[], metavar="GLOB=VALUE",
                    help="Cache-Control for matching paths; first match wins")
    ap.add_argument("--auth", action="append", default=[], metavar="GLOB",
                    help="matching paths need opts.staticAuthFnOpt")
    ap.add_argument("--type", action="append", default=[], metavar="EXT=TYPE",
                    help="Content-Type for an extension")
    args = ap.parse_args(argv)
    if not args.name.isidentifier():
        ap.error(f"--name {args.name!r} is not a C identifier")
    if not 0 <= args.min_gain < 100:
        ap.error("--min-gain must be 0..99")
    if not args.output.endswith(".c"):
        ap.error("--output must end in .c")
    try:
        src, hdr, summary = build(args)
    except (InputError, OSError) as e:
        print(f"statictable: {e}", file=sys.stderr)
        return 1
    with open(args.output, "w", encoding="ascii") as f:
        f.write(src)
    with open(os.path.splitext(args.output)[0] + ".h", "w", encoding="ascii") as f:
        f.write(hdr)
    for line in summary:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
