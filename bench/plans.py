#!/usr/bin/env python3
"""Plan the unit review of every audit target with one or two versions of the skill, without a session.

  plans.py [--split dev] [--ids ...] [--old .work/audits/units@<hash>/skill] [--write-ids <file>]

With one version it is a smoke test of the planner over real trees: exit codes, files, units, and packet sizes.
With `--old` (the `skill` directory of a run) it says for how many targets the packets of the working tree are
the same bytes as the packets of that run. The numbers of a run are numbers of the working tree for those
targets. For each other target it lists what is different. `--write-ids` writes the ids of those targets to a
file, one for each line: the input of `audit.py run --ids` for a run that measures the difference.
"""
import argparse
from collections import Counter
import hashlib
import json
import shutil
import statistics
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import audit
import caselib


def plan(skill, ws, rel, out):
    cmd = ["node", str(Path(skill) / "unit-review" / "plan-units.cjs"), "--repo", str(ws), "--out", str(out)]
    proc = subprocess.run(cmd + ([] if rel == "." else ["--scope", rel]), capture_output=True, text=True, timeout=600)
    if proc.returncode not in (0, 10):
        return {"rc": proc.returncode, "log": (proc.stderr or proc.stdout)[-300:], "files": set(), "packets": {}}
    doc = json.loads((out / "plan.json").read_text())
    packets = {}
    for unit in doc["units"]:
        if unit.get("packet"):
            data = (out / "packets" / f"{unit['id']}.md").read_bytes()
            # The files of a unit are its name here: an id moves when a unit before it changes.
            packets[tuple(unit["files"])] = (hashlib.sha256(data).hexdigest(), len(data))
    return {"rc": proc.returncode, "log": "", "files": set(doc["files"]), "packets": packets}


def one(target, skills, scratch):
    group, fix_case, truth_case = target
    tmp = Path(tempfile.mkdtemp(dir=scratch))
    try:
        ws = caselib.make_workspace(fix_case, tmp / "ws", only_base=True)
        rel, _n, _size = audit.scope_for(ws, truth_case["truth"])
        return [plan(skill, ws, rel, tmp / f"plan{i}") for i, skill in enumerate(skills)]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def shape(path):
    """A name for the kind of a path that does not name its repository."""
    return caselib.path_kind(path) or f"other {Path(path).suffix.lower() or '(no suffix)'}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--ids", nargs="*")
    ap.add_argument("--old", help="the `skill` directory of a run of a unit review arm")
    ap.add_argument("--write-ids", help="write the ids of the targets with a different packet to this file")
    ap.add_argument("--quiet", action="store_true", help="print the totals only, and no line for a target")
    ap.add_argument("--concurrency", type=int, default=6)
    opts = ap.parse_args()
    targets = audit.targets(opts)
    if not targets:
        sys.exit("no targets selected")
    audit.WS.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="plans-", dir=audit.WS))
    try:
        new_skill = audit.compose("units", scratch / "skill")
        skills = [new_skill] + ([Path(opts.old)] if opts.old else [])
        with ThreadPoolExecutor(opts.concurrency) as pool:
            rows = list(pool.map(lambda t: one(t, skills, scratch), targets))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    failed = 0
    for (group, _f, _t), row in zip(targets, rows):
        if row[0]["rc"] not in (0, 10):
            failed += 1
            print(f"{group}: exit {row[0]['rc']} {row[0]['log'].strip()}")
    sizes = [size for row in rows for _sha, size in row[0]["packets"].values()]
    print(json.dumps({"targets": len(targets), "failed": failed, "files": sum(len(r[0]["files"]) for r in rows),
                      "packets": len(sizes), "packet_bytes_median": int(statistics.median(sizes)) if sizes else 0,
                      "packet_bytes_max": max(sizes, default=0)}))
    if opts.old:
        different, totals = [], {"packets_old": 0, "packets_same": 0, "packets_new_or_changed": 0, "files_added": 0, "files_removed": 0}
        shapes, spread = Counter(), []
        for (group, _f, _t), (new, old) in zip(targets, rows):
            same = sum(1 for key, value in new["packets"].items() if old["packets"].get(key) == value)
            changed = len(new["packets"]) - same
            added, removed = new["files"] - old["files"], old["files"] - new["files"]
            totals["packets_old"] += len(old["packets"])
            totals["packets_same"] += same
            totals["packets_new_or_changed"] += changed
            totals["files_added"] += len(added)
            totals["files_removed"] += len(removed)
            shapes.update(f"+ {shape(path)}" for path in added)
            shapes.update(f"- {shape(path)}" for path in removed)
            if added or removed:
                spread.append(len(added) + len(removed))
            if new["rc"] != old["rc"] or changed or len(old["packets"]) != same:
                different.append(group)
                if not opts.quiet:
                    print(f"{group}: exit {old['rc']} -> {new['rc']}, packets {len(old['packets'])} -> {len(new['packets'])} "
                          f"({same} the same bytes), files +{len(added)} -{len(removed)}: "
                          f"{', '.join(sorted(added | removed)[:6])}")
        print(json.dumps(dict(targets_with_the_same_packets=len(targets) - len(different),
                              targets_with_a_different_packet=len(different), **totals)))
        print(json.dumps({"files_by_kind": dict(shapes.most_common()), "files_for_each_different_target": sorted(spread, reverse=True)}))
        if opts.write_ids:
            Path(opts.write_ids).write_text("".join(f"{g}\n" for g in different))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
