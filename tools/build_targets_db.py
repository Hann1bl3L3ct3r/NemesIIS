#!/usr/bin/env python3
"""Merge sxs_verify.py output into a per-build targets database for universal_poc.py --targets-db.

    python3 tools/build_targets_db.py enum/verify.json -o targets_db.json
Each entry: path, build, kind, hosts_present / hosts_scanned. Sorted: present on every host first, amd64/msil
before x86, then smaller files (fewer chances of a parser surprise, faster compile).
"""
import argparse, collections, json
ap = argparse.ArgumentParser(); ap.add_argument("verify"); ap.add_argument("-o", "--output", required=True)
args = ap.parse_args()
by_build = collections.defaultdict(list)
for r in json.load(open(args.verify)):
    if not r["error"]:
        by_build[r["build"]].append(r)
db = {}
for build, hosts in sorted(by_build.items()):
    # A path can be a real compressed copy on one host and a 12-byte DCH stub on another (servicing state), so
    # usable copies and stubs are counted separately; "kind" is the best form seen.
    seen = collections.defaultdict(collections.Counter)
    for h in hosts:
        for path, kind in h["results"].items():
            seen[path][kind] += 1
    rows = []
    for path, c in seen.items():
        usable = c["compressed"] + c["plain-vb"]
        if not usable and not c["stub"]:
            continue
        kind = "compressed" if c["compressed"] else "plain-vb" if c["plain-vb"] else "stub"
        rows.append({"path": path, "build": int(build), "kind": kind, "hosts_present": usable,
                     "hosts_stub": c["stub"], "hosts_scanned": len(hosts)})
    rank = {"compressed": 0, "plain-vb": 1, "stub": 2}
    rows.sort(key=lambda e: (-e["hosts_present"], rank[e["kind"]],
                             "/x86_" in e["path"], e["path"]))
    db[build] = rows
json.dump({"generated_from": args.verify, "builds": db}, open(args.output, "w"), indent=1)
for b, rows in db.items():
    print(b, len(rows), "entries,", sum(1 for e in rows if e["hosts_present"] == e["hosts_scanned"]), "on every host")
