#!/usr/bin/env python3
"""Fast, read-only, org-wide check of the component families that hold stock targets (SMB admin share).

Instead of walking every WinSxS directory (15-37k per host), lists only directories matching known
component families with a server-side wildcard, then reads their .aspx files in full and classifies them
with sxs_enum.classify. Output has the sxs_verify.py format, so build_targets_db.py can merge it.

    KRB5CCNAME=... python3 tools/sxs_quick.py -k -d corp.example --dc-ip DC hosts.txt -o quick.json
hosts.txt: "<host> <build>" per line.
"""
import argparse
import concurrent.futures as cf
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sxs_enum  # noqa: E402
from impacket.smbconnection import SessionError  # noqa: E402

FAMILIES = (                      # every family that held a usable page on any scanned build, plus .NET 3.5
    "*netfx4-aspnet_webadmin*", "*netfx4-defaultwsdlhelpgenerator*", "*netfx-aspnet_webadmin*",
    "*netfx-aspnet_defwsdlhlpgen*", "*tsportalweb*", "*clientdeployment-connectsite*", "*ram-site-*",
    "*ram-media-*", "*p..ccess-web*", "*powershellwebaccess*",
)
SXS = "Windows\\WinSxS"


def scan(host: str, build: str, args) -> dict:
    res = {"host": host, "build": build, "results": {}, "error": None}
    try:
        conn = sxs_enum.connect(host, args)
        dirs = set()
        for pattern in FAMILIES:
            try:
                dirs.update(e.get_longname() for e in conn.listPath("C$", f"{SXS}\\{pattern}") if e.is_directory())
            except SessionError:
                pass
        for d in sorted(dirs):
            try:
                files = [e for e in conn.listPath("C$", f"{SXS}\\{d}\\*.aspx") if not e.is_directory()]
            except SessionError:
                continue
            for f in files:
                rel = f"{SXS}\\{d}\\{f.get_longname()}"
                try:
                    kind = sxs_enum.classify(sxs_enum.read_head(conn, rel, max(f.get_filesize(), 4) + 16))
                except SessionError as exc:
                    kind = exc.getErrorString()[0]
                res["results"][rel.replace("\\", "/")] = kind
        conn.logoff()
    except Exception as exc:  # noqa: BLE001
        res["error"] = f"{type(exc).__name__}: {exc}"
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("-d", "--domain", default="")
    ap.add_argument("-k", "--kerberos", action="store_true")
    ap.add_argument("--dc-ip")
    ap.add_argument("-u", "--user", default="")
    ap.add_argument("-p", "--password", default="")
    ap.add_argument("-H", "--hashes", default="")
    ap.add_argument("-j", "--jobs", type=int, default=16)
    args = ap.parse_args()
    hosts = [line.split() for line in open(args.hosts) if line.strip() and not line.startswith("#")]
    with cf.ThreadPoolExecutor(args.jobs) as pool:
        out = list(pool.map(lambda hb: scan(hb[0], hb[1], args), hosts))
    json.dump(out, open(args.output, "w"), indent=1)
    for r in out:
        ok = sum(1 for v in r["results"].values() if v in ("compressed", "plain-vb"))
        print(f"{r['host']:32} {r['build']:6} {ok:3} usable / {len(r['results']):3} pages {r['error'] or ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
