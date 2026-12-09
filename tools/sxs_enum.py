#!/usr/bin/env python3
"""Read-only enumeration of PoC stock targets in C:\\Windows\\WinSxS over SMB (admin share).

Lists every component directory, finds page-type files, reads their first bytes and classifies them:

  compressed   starts with DCS\\x01: ASP.NET reads it as a directive-less VB page (runnable target)
  plain-vb     plain text with no <%@ directive, no <% and no runat: default-language page (runnable target)
  plain-dep    plain text with a directive / code / controls: not usable as a stock target

Nothing is written to or executed on the host. Auth: Kerberos from KRB5CCNAME (-k) or user/password/hash.

    KRB5CCNAME=user.ccache python3 tools/sxs_enum.py -k -d corp.example HOST.corp.example [...] -o out.json
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import re
import sys
import time

from impacket.smbconnection import SMBConnection, SessionError

PAGE_EXT = (".aspx", ".ascx", ".asmx", ".ashx", ".master")
HANDLER_EXT = (".aspx", ".asmx", ".ashx")     # handler-mapped on a stock site; .ascx/.master are not requestable
SXS = "Windows\\WinSxS"
DIRECTIVE = re.compile(rb"<%|runat\s*=", re.I)
# Constructs the ASP.NET template parser acts on even in a file with no directive. In a compressed blob they
# can appear by chance and would make the parse fail (or pull in a dependency), so such a file is not clean.
PARSER_HAZARD = re.compile(rb"<%|runat|<!--\s*#\s*include", re.I)
STORE_FORMATS = {b"DCS": "compressed", b"DCN": "compressed", b"DCH": "stub"}   # DCH: 12-byte superseded-content stub


def connect(host: str, args) -> SMBConnection:
    conn = SMBConnection(host, host, timeout=30)
    if args.kerberos:
        conn.kerberosLogin(args.user or "", args.password or "", args.domain, "", "", useCache=True,
                           kdcHost=args.dc_ip)
    else:
        lm, nt = (args.hashes.split(":") if args.hashes else ("", ""))
        conn.login(args.user, args.password or "", args.domain, lm, nt)
    return conn


def read_head(conn: SMBConnection, path: str, size: int = 8192) -> bytes:
    tid = conn.connectTree("C$")
    try:
        fid = conn.openFile(tid, path, desiredAccess=0x80000000 | 0x80, shareMode=7)  # GENERIC_READ, read-attrs
        try:
            return conn.readFile(tid, fid, 0, size)
        finally:
            conn.closeFile(tid, fid)
    finally:
        conn.disconnectTree(tid)


def classify(data: bytes) -> str:
    """compressed (DCS = store compression, DCN = PA30 delta against an empty base), then a parser check."""
    if len(data) >= 4 and data[:3] in STORE_FORMATS and data[3] == 1:
        kind = STORE_FORMATS[data[:3]]
        return kind if not PARSER_HAZARD.search(data) else kind + "-hazard"
    for bom, codec in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if data.startswith(bom):
            data = data[2:].decode(codec, errors="replace").encode("utf-8")
            break
    return "plain-dep" if DIRECTIVE.search(data) else "plain-vb"


def enumerate_host(host: str, args) -> dict:
    started = time.time()
    out = {"host": host, "files": [], "error": None}
    try:
        conn = connect(host, args)
        comps = [e.get_longname() for e in conn.listPath("C$", SXS + "\\*")
                 if e.is_directory() and e.get_longname() not in (".", "..")]
        if args.component_filter:
            rx = re.compile(args.component_filter, re.I)
            comps = [c for c in comps if rx.search(c)]
        out["components_scanned"] = len(comps)
        for comp in comps:
            try:
                entries = conn.listPath("C$", f"{SXS}\\{comp}\\*")
            except SessionError:
                continue
            for e in entries:
                name = e.get_longname()
                if e.is_directory() or not name.lower().endswith(PAGE_EXT):
                    continue
                rel = f"{SXS}\\{comp}\\{name}"
                try:
                    data = read_head(conn, rel, max(e.get_filesize(), 4) + 16)
                    kind = classify(data)
                    fmt = data[:4].decode("latin-1") if data[:3] in STORE_FORMATS else "text"
                except SessionError as exc:
                    kind, fmt = f"unreadable:{exc.getErrorString()[0]}", "?"
                out["files"].append({"path": rel.replace("\\", "/"), "component": comp, "name": name,
                                     "size": e.get_filesize(), "kind": kind, "format": fmt.strip(chr(1)),
                                     "handler": name.lower().endswith(HANDLER_EXT)})
        conn.logoff()
    except Exception as exc:  # noqa: BLE001 - report and continue with the next host
        out["error"] = f"{type(exc).__name__}: {exc}"
    out["seconds"] = round(time.time() - started, 1)
    return out


def reclassify(prev: dict, args) -> dict:
    """Re-read only the files found by an earlier full scan (no directory walk)."""
    out = {"host": prev["host"], "files": [], "error": None, "components_scanned": prev.get("components_scanned")}
    started = time.time()
    try:
        conn = connect(prev["host"], args)
        for f in prev["files"]:
            rel = f["path"].replace("/", "\\")
            try:
                data = read_head(conn, rel, max(f["size"], 4) + 16)
                f = dict(f, kind=classify(data),
                         format=data[:3].decode("latin-1") if data[:3] in STORE_FORMATS else "text")
            except SessionError as exc:
                f = dict(f, kind=f"unreadable:{exc.getErrorString()[0]}", format="?")
            out["files"].append(f)
        conn.logoff()
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    out["seconds"] = round(time.time() - started, 1)
    return out


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("hosts", nargs="*")
    p.add_argument("--from-json", help="reclassify the files listed in an earlier output instead of walking WinSxS")
    p.add_argument("-d", "--domain", default="")
    p.add_argument("-u", "--user", default="")
    p.add_argument("-p", "--password", default="")
    p.add_argument("-H", "--hashes", default="")
    p.add_argument("-k", "--kerberos", action="store_true")
    p.add_argument("--dc-ip", default=None)
    p.add_argument("--component-filter", default=None, help="regex on component dir names (speeds up rescans)")
    p.add_argument("-o", "--output", default="-")
    p.add_argument("-j", "--jobs", type=int, default=5)
    args = p.parse_args()
    with cf.ThreadPoolExecutor(args.jobs) as pool:
        if args.from_json:
            prev = json.load(open(args.from_json))
            results = list(pool.map(lambda r: reclassify(r, args), prev))
        else:
            results = list(pool.map(lambda h: enumerate_host(h, args), args.hosts))
    for r in results:
        usable = [f for f in r["files"] if f["handler"] and f["kind"] in ("compressed", "plain-vb")]
        sys.stderr.write(f"{r['host']}: {r.get('components_scanned', 0)} components, {len(r['files'])} page files, "
                         f"{len(usable)} usable, {r['seconds']}s{'  ERROR ' + r['error'] if r['error'] else ''}\n")
    data = json.dumps(results, indent=1)
    if args.output == "-":
        print(data)
    else:
        with open(args.output, "w") as fh:
            fh.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
