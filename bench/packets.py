#!/usr/bin/env python3
"""Build the packet of every case with one or two versions of the skill, without a session.

  packets.py [--split dev] [--ids ...] [--old .work/runs/ci@<hash>/skill] [--new skills/security-audit/diff-review]

With one version it is a smoke test of the packet builder over real changes:
exit codes, packet sizes, and the files that are not reviewed. With `--old` it
lists what an edit to the builder or to the lenses changes in the packets
(exit code, file roles, shown diffs, lenses, signals, size, and the bytes of
the text), so the effect of the edit is known before sessions are spent on it.
For the cases with the same packet, the numbers of a run of the old version
are numbers of the new version.
"""
import argparse
import hashlib
import json
import shutil
import statistics
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import arms
import caselib
import tm


def build(case, skill_dir, scratch, tm_set=None):
    out = Path(tempfile.mkdtemp(dir=scratch))
    tm_text = tm.load(tm_set, case) if tm_set else None
    ws = caselib.make_workspace(case, out / "ws", {tm.TM_FILE: tm_text} if tm_text else None)
    rc, packet, meta = arms.build_packet(ws, out, (), skill_dir)
    log = (out / "build-packet.log").read_text()[-300:]
    shutil.rmtree(out, ignore_errors=True)
    files = {f["path"]: (f["role"], f.get("reason"), f.get("included")) for f in (meta or {}).get("files") or []}
    return {"rc": rc, "bytes": len(packet.encode()) if packet else 0, "files": files, "log": log,
            "sha": hashlib.sha256(packet.encode()).hexdigest() if packet else None,
            "lenses": (meta or {}).get("lenses") or [], "signals": (meta or {}).get("signals") or 0,
            "surfaces": (meta or {}).get("surfaces") or [],
            "warnings": (meta or {}).get("warnings") or []}


def differences(old, new):
    out = []
    if old["rc"] != new["rc"]:
        out.append(f"exit {old['rc']} -> {new['rc']}")
    for path in sorted(set(old["files"]) | set(new["files"])):
        a, b = old["files"].get(path), new["files"].get(path)
        if a != b:
            out.append(f"{path}: {a and ':'.join(str(x) for x in a if x)} -> {b and ':'.join(str(x) for x in b if x)}")
    if old["lenses"] != new["lenses"]:
        out.append(f"lenses {','.join(old['lenses'])} -> {','.join(new['lenses'])}")
    if old["surfaces"] != new["surfaces"]:
        out.append(f"surfaces {','.join(old['surfaces']) or 'none'} -> {','.join(new['surfaces']) or 'none'}")
    if old["signals"] != new["signals"]:
        out.append(f"signals {old['signals']} -> {new['signals']}")
    if old["warnings"] != new["warnings"]:
        out.append(f"warnings {old['warnings']} -> {new['warnings']}")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--ids", nargs="*")
    ap.add_argument("--old", help="directory with an older copy of the diff-review files")
    ap.add_argument("--new", default=str(arms.DIFF_REVIEW))
    ap.add_argument("--tm-set", help="build the packets with the threat models of this set")
    ap.add_argument("--concurrency", type=int, default=8)
    opts = ap.parse_args()
    cases = caselib.load_cases(opts.cases, opts.split, set(opts.ids) if opts.ids else None)
    if not cases:
        sys.exit("no cases selected")
    caselib.WORK.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="packets-", dir=caselib.WORK))
    try:
        with ThreadPoolExecutor(opts.concurrency) as pool:
            new = list(pool.map(lambda c: build(c, opts.new, scratch, opts.tm_set), cases))
            old = list(pool.map(lambda c: build(c, opts.old, scratch, opts.tm_set), cases)) if opts.old else None
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    failed = 0
    for case, n in zip(cases, new):
        if n["rc"] not in (0, 10):
            failed += 1
            print(f"{case['id']}: exit {n['rc']} {n['log'].strip()}")
    sizes = [n["bytes"] for n in new if n["rc"] == 0]
    roles = {}
    for n in new:
        for role, reason, _included in n["files"].values():
            key = f"{role}:{reason}" if reason else role
            roles[key] = roles.get(key, 0) + 1
    print(json.dumps({"cases": len(cases), "packets": len(sizes), "nothing_to_review": sum(1 for n in new if n["rc"] == 10),
                      "failed": failed, "packet_bytes_median": int(statistics.median(sizes)) if sizes else 0,
                      "packet_bytes_max": max(sizes, default=0), "file_roles": dict(sorted(roles.items()))}))
    if old:
        changed = 0
        for case, o, n in zip(cases, old, new):
            diff = differences(o, n)
            if not diff and o["sha"] != n["sha"]:
                diff = [f"the text of the packet is different ({n['bytes'] - o['bytes']:+d} bytes)"]
            if diff:
                changed += 1
            for line in diff:
                print(f"{case['id']} ({case['kind']}): {line}")
        deltas = [n["bytes"] - o["bytes"] for o, n in zip(old, new) if o["rc"] == 0 and n["rc"] == 0]
        usual = statistics.median(deltas) if deltas else 0
        for case, o, n in zip(cases, old, new):
            if o["rc"] == 0 and n["rc"] == 0 and abs(n["bytes"] - o["bytes"] - usual) > 200:
                print(f"{case['id']} ({case['kind']}): packet bytes {o['bytes']} -> {n['bytes']}")
        print(json.dumps({"cases_with_the_same_packet": len(cases) - changed, "cases_with_a_different_packet": changed,
                          "packet_bytes_delta_median": int(statistics.median(deltas)) if deltas else 0,
                          "packet_bytes_delta_max": max(deltas, default=0), "packet_bytes_delta_min": min(deltas, default=0)}))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
