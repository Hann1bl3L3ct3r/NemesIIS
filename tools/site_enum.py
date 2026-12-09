#!/usr/bin/env python3
"""Read-only enumeration of IIS application pages usable as PoC targets (--target), over SMB admin shares.

For hosts whose component store holds no usable page (Windows 10/11, Azure Stack HCI), the target has to be
a page of a deployed application. Per host this reads applicationHost.config, lists every site/application
and its physical path, reads each application's web.config, then walks the content for page files and
classifies each one:

  vb           directive declares Language="VB" (or vb/visualbasic)
  default-vb   no Language attribute and the application does not set compilation defaultLanguage to C#
  csharp       C# page (not usable; see "C# sinks" in analysis.md)
  default-cs   no Language attribute but the application's defaultLanguage is C#
  marker       aspnet_compiler marker file (no markup at all) inside a precompiled tree: compiled as a
               directive-less VB page when the requesting application itself is not precompiled
Applications whose own root holds PrecompiledApp.config with updatable="false" do not compile at runtime and
are marked "precompiled" (not usable as the entry application).
Applications whose httpRuntime targetFramework is 4.6.2 or later do not get legacy path handling: marked
"blocked". Nothing is written to or executed on the host.

    KRB5CCNAME=... python3 tools/site_enum.py -k -d corp.example --dc-ip DC HOST [HOST ...] -o sites.json
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sxs_enum  # noqa: E402
from impacket.smbconnection import SessionError  # noqa: E402

PAGE_EXT = (".aspx", ".ashx", ".asmx")          # handler-mapped on a stock site
MAX_FILES = 4000
MAX_DEPTH = 8
SKIP_DIRS = {"node_modules", ".git", "bin", "obj", "app_data", "packages", "aspnet_client"}
DIRECTIVE = re.compile(r"<%@\s*(Page|Control|WebHandler|WebService|Master)\b([^%]*)%>", re.I | re.S)
LANG_ATTR = re.compile(r"\bLanguage\s*=\s*[\"']?([^\"'\s>]+)", re.I)


def decode(data: bytes) -> str:
    for bom, codec in ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if data.startswith(bom):
            return data[len(bom):].decode(codec, errors="replace")
    return data.decode("utf-8", errors="replace")


def expand(path: str) -> str:
    """%SystemDrive%\\inetpub\\wwwroot -> (share, relative path)."""
    path = re.sub(r"%SystemDrive%", "C:", path, flags=re.I)
    path = re.sub(r"%windir%|%SystemRoot%", r"C:\\Windows", path, flags=re.I)
    return path


def split_unc(path: str):
    if len(path) >= 2 and path[1] == ":":
        return path[0].upper() + "$", path[3:] if len(path) > 3 else ""
    return None, None


def read_text(conn, share: str, rel: str, size: int = 2_000_000):
    tid = conn.connectTree(share)
    try:
        fid = conn.openFile(tid, rel, desiredAccess=0x80000000 | 0x80, shareMode=7)
        try:
            return decode(conn.readFile(tid, fid, 0, size))
        finally:
            conn.closeFile(tid, fid)
    finally:
        conn.disconnectTree(tid)


def app_config(conn, share: str, rel: str) -> dict:
    out = {"targetFramework": None, "defaultLanguage": None, "web_config": False}
    try:
        text = read_text(conn, share, (rel + "\\" if rel else "") + "web.config")
    except SessionError:
        return out
    out["web_config"] = True
    m = re.search(r"<httpRuntime\b[^>]*\btargetFramework\s*=\s*\"([^\"]+)\"", text, re.I)
    out["targetFramework"] = m[1] if m else None
    m = re.search(r"<compilation\b[^>]*\bdefaultLanguage\s*=\s*\"([^\"]+)\"", text, re.I)
    out["defaultLanguage"] = m[1] if m else None
    return out


def legacy_paths(target_framework):
    """True when the app gets 4.0 quirks (legacy path handling): no targetFramework or one below 4.6.2."""
    if not target_framework:
        return True
    nums = [int(x) for x in re.findall(r"\d+", target_framework)[:3]] + [0, 0, 0]
    return tuple(nums[:3]) < (4, 6, 2)


def classify(text: str, default_cs: bool, in_precompiled_tree: bool = False) -> str:
    if in_precompiled_tree and "<" not in text and len(text) < 512:
        return "default-cs" if default_cs else "marker"
    m = DIRECTIVE.search(text)
    lang = None
    if m:
        lm = LANG_ATTR.search(m[2])
        lang = lm[1].lower() if lm else None
    if lang is None:                     # also <script runat=server language=...> blocks count
        sm = re.search(r"<script\b[^>]*runat\s*=\s*\"?server\"?[^>]*language\s*=\s*\"?(\w+)", text, re.I)
        lang = sm[1].lower() if sm else None
    if lang in ("vb", "visualbasic", "vbs"):
        return "vb"
    if lang in ("c#", "cs", "csharp"):
        return "csharp"
    if lang:
        return "other:" + lang
    return "default-cs" if default_cs else "default-vb"


def precompiled_state(conn, share: str, rel: str):
    """None, "updatable" or "non-updatable" for PrecompiledApp.config in this directory."""
    try:
        text = read_text(conn, share, (rel + "\\" if rel else "") + "PrecompiledApp.config", 4096)
    except SessionError:
        return None
    return "non-updatable" if re.search(r'updatable\s*=\s*"false"', text, re.I) else "updatable"


def walk(conn, share: str, root: str, budget: list, depth: int = 0):
    if depth > MAX_DEPTH or budget[0] <= 0:
        return
    try:
        entries = conn.listPath(share, (root + "\\" if root else "") + "*")
    except SessionError:
        return
    for e in entries:
        name = e.get_longname()
        if name in (".", ".."):
            continue
        rel = (root + "\\" if root else "") + name
        if e.is_directory():
            if name.lower() not in SKIP_DIRS:
                yield from walk(conn, share, rel, budget, depth + 1)
        elif name.lower().endswith(PAGE_EXT):
            budget[0] -= 1
            yield rel, e.get_filesize()


def enumerate_host(host: str, args) -> dict:
    out = {"host": host, "apps": [], "error": None}
    try:
        conn = sxs_enum.connect(host, args)
        cfg = read_text(conn, "C$", r"Windows\System32\inetsrv\config\applicationHost.config", 8_000_000)
        root = ET.fromstring(cfg.encode("utf-8")) if not cfg.startswith("\ufeff") else ET.fromstring(cfg[1:].encode())
        for site in root.iter("site"):
            bindings = [b.get("protocol", "") + "://" + b.get("bindingInformation", "")
                        for b in site.iter("binding")]
            for app in site.iter("application"):
                vdir = next((v for v in app.iter("virtualDirectory") if v.get("path") == "/"), None)
                if vdir is None:
                    continue
                phys = expand(vdir.get("physicalPath", ""))
                share, rel = split_unc(phys)
                entry = {"site": site.get("name"), "bindings": bindings, "app_path": app.get("path"),
                         "app_pool": app.get("applicationPool"), "physical_path": phys, "pages": []}
                out["apps"].append(entry)
                if not share:
                    entry["note"] = "physical path is not a local drive (UNC); not walked"
                    continue
                conf = app_config(conn, share, rel)
                entry.update(conf)
                entry["legacy_path_handling"] = legacy_paths(conf["targetFramework"])
                entry["precompiled"] = precompiled_state(conn, share, rel)
                default_cs = (conf["defaultLanguage"] or "").lower() in ("c#", "cs", "csharp")
                budget = [MAX_FILES]
                pc_dirs: dict = {}
                for page_rel, size in walk(conn, share, rel, budget):
                    # nearest ancestor (below the app root) holding PrecompiledApp.config
                    parts = page_rel.split("\\")[:-1]
                    in_pc = False
                    for i in range(len(parts), 0, -1):
                        d = "\\".join(parts[:i])
                        if d not in pc_dirs:
                            pc_dirs[d] = precompiled_state(conn, share, d)
                        if pc_dirs[d]:
                            in_pc = True
                            break
                    try:
                        kind = classify(read_text(conn, share, page_rel, 65536), default_cs, in_pc)
                    except SessionError as exc:
                        kind = "unreadable:" + exc.getErrorString()[0]
                    entry["pages"].append({"path": f"{share[0]}:\\{page_rel}", "size": size, "kind": kind})
        conn.logoff()
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


USABLE = ("vb", "default-vb", "marker")


def entry_usable(app: dict) -> bool:
    return bool(app.get("legacy_path_handling")) and app.get("precompiled") != "non-updatable"


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("hosts", nargs="+")
    p.add_argument("-d", "--domain", default="")
    p.add_argument("-u", "--user", default="")
    p.add_argument("-p", "--password", default="")
    p.add_argument("-H", "--hashes", default="")
    p.add_argument("-k", "--kerberos", action="store_true")
    p.add_argument("--dc-ip")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--targets-dir", help="write <host>.targets (for universal_poc.py --targets-file) here")
    args = p.parse_args()
    with cf.ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda h: enumerate_host(h, args), args.hosts))
    json.dump(results, open(args.output, "w"), indent=1)
    for r in results:
        print(f"== {r['host']} {r['error'] or ''}")
        entry_apps = [a for a in r["apps"] if entry_usable(a)]
        targets = []
        for a in r["apps"]:
            usable = [pg for pg in a["pages"] if pg["kind"] in USABLE]
            print(f"  [{a['site']}] {a['app_path']:<20} {a['physical_path']:<45} tfm={a.get('targetFramework')} "
                  f"lang={a.get('defaultLanguage')} legacy={a.get('legacy_path_handling')} "
                  f"precompiled={a.get('precompiled')} pages={len(a['pages'])} usable={len(usable)}")
            for pg in usable[:5]:
                print(f"      {pg['kind']:10} {pg['path']} ({pg['size']})")
            # a target is reached through any entry app on the same drive; the page's own app comes first
            targets += [pg["path"] for pg in sorted(usable, key=lambda pg: (pg["kind"] != "vb", pg["size"]))]
        if args.targets_dir and targets and entry_apps:
            os.makedirs(args.targets_dir, exist_ok=True)
            with open(os.path.join(args.targets_dir, r["host"].split(".")[0] + ".targets"), "w") as fh:
                fh.write(f"# {r['host']}: entry apps " + ", ".join(
                    f"{a['site']}{a['app_path']}" for a in entry_apps) + "\n")
                fh.write("\n".join(dict.fromkeys(targets)) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
