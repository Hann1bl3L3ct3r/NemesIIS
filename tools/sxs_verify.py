#!/usr/bin/env python3
"""Check a set of candidate WinSxS target paths on many hosts (read-only, targeted reads, no directory walk).

    KRB5CCNAME=... python3 tools/sxs_verify.py candidates.json hosts.txt -o verify.json
candidates.json: {"<build>": ["Windows/WinSxS/<dir>/<file>.aspx", ...]}; hosts.txt: "<host> <build>" per line.
"""
import argparse, concurrent.futures as cf, json, sys
sys.path.insert(0, __import__("os").path.dirname(__file__))
import sxs_enum
from impacket.smbconnection import SessionError

def check(host, build, paths, args):
    res = {"host": host, "build": build, "results": {}, "error": None}
    try:
        conn = sxs_enum.connect(host, args)
        for p in paths:
            try:
                data = sxs_enum.read_head(conn, p.replace("/", "\\"), 65536)
                res["results"][p] = sxs_enum.classify(data)
            except SessionError as exc:
                res["results"][p] = "missing" if "NOT_FOUND" in exc.getErrorString()[0] else exc.getErrorString()[0]
        conn.logoff()
    except Exception as exc:  # noqa: BLE001
        res["error"] = f"{type(exc).__name__}: {exc}"
    return res

ap = argparse.ArgumentParser()
ap.add_argument("candidates"); ap.add_argument("hosts"); ap.add_argument("-o", "--output", required=True)
ap.add_argument("-d", "--domain", default=""); ap.add_argument("-k", "--kerberos", action="store_true")
ap.add_argument("--dc-ip"); ap.add_argument("-u", "--user", default=""); ap.add_argument("-p", "--password", default="")
ap.add_argument("-H", "--hashes", default="")
args = ap.parse_args()
cands = json.load(open(args.candidates))
hosts = [l.split() for l in open(args.hosts) if l.strip()]
with cf.ThreadPoolExecutor(8) as pool:
    out = list(pool.map(lambda hb: check(hb[0], hb[1], cands.get(hb[1], []), args), hosts))
json.dump(out, open(args.output, "w"), indent=1)
for r in out:
    ok = sum(1 for v in r["results"].values() if v in ("compressed", "plain-vb"))
    print(f"{r['host']:28} {r['build']:6} {ok}/{len(r['results'])} present+usable {r['error'] or ''}")
