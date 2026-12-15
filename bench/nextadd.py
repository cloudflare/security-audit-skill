#!/usr/bin/env python3
"""The incremental audit after a commit that adds the vulnerable file, derived from the stored cells of a unit review.
No session.

  nextadd.py <unit run> [<unit run> ...] [--diff <diff review run>] [--split dev] [--ids ...] [--cells]

The head of an `added` case is the tree that the unit review runs audited. Its base is the same tree without the
files that hold the weakness. For each advisory group with an `added` case the script

1. makes a baseline of the base tree with the scripts of the skill: a plan, and the merge of a review with no finding
   for each unit;
2. plans the head with that baseline and `--stale-only`: the units that an incremental audit reads after the commit;
3. compares the packet of each such unit with the packet of the complete plan of the head. When the bytes are the
   same, the stored reply of that unit is a reply that the incremental audit could get;
4. reads the stored cell of the first run that has one: the known weakness is "stated by the incremental audit" when
   a finding that the grader gave `full` is in one of those units, and the cost is the sum of those unit sessions.

With `--diff` the diff review of the same commit (the cell of the `added` case, repetition 1) is in the table.
The numbers of the incremental audit are derived from a complete audit, not measured with new sessions: the
baseline has no finding, so no packet has a list of findings of the last audit.
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import audit
import caselib
import report

RUNS = caselib.WORK / "runs"


def node(skill, script, *args):
    return subprocess.run(["node", str(skill / "unit-review" / script), *map(str, args)], capture_output=True, text=True, timeout=600)


def packets(plan_dir):
    """The packet bytes of a plan by the files of the unit, and the plan."""
    plan = json.loads((plan_dir / "plan.json").read_text())
    return {tuple(u["files"]): (plan_dir / u["packet"]).read_bytes() for u in plan["units"] if u.get("packet")}, plan


def stored_cell(runs, group):
    for run in runs:
        path = run / group / "r1" / "result.json"
        try:
            if json.loads(path.read_text()).get("status") == "ok":
                return path
        except (OSError, ValueError):
            pass
    return None


def one(target, added, runs, skill, scratch):
    group, fix_case, _truth = target
    row = {"group": group}
    path = stored_cell(runs, group)
    if not path:
        return dict(row, skip="no stored cell")
    cell = audit.cell_row(path)
    if not cell["graded"]:
        return dict(row, skip="the stored cell is not graded")
    d, base_ref, _h = caselib.ensure_case_refs(fix_case)
    d2, _b, head_ref = caselib.ensure_case_refs(added)
    tree = lambda repo, ref: caselib.git(["rev-parse", f"{ref}^{{tree}}"], cwd=repo).strip()
    if tree(d, base_ref) != tree(d2, head_ref):
        return dict(row, skip="the head of the added case is not the audited tree")
    tmp = Path(tempfile.mkdtemp(dir=scratch))
    try:
        ws = caselib.make_workspace(added, tmp / "ws")
        rel = cell["scope"]["path"]
        scope = [] if rel == "." else ["--scope", rel]
        caselib.git(["checkout", "--quiet", "base"], cwd=ws)
        baseline = []
        proc = node(skill, "plan-units.cjs", "--repo", ws, "--out", tmp / "a", *scope) if rel == "." or (ws / rel).exists() else None
        if proc and proc.returncode == 0:
            (tmp / "empty").mkdir()
            for unit in json.loads((tmp / "a" / "plan.json").read_text())["units"]:
                if unit.get("packet"):
                    (tmp / "empty" / f"{unit['id']}.json").write_text('{"findings": []}')
            proc = node(skill, "merge-units.cjs", "--plan", tmp / "a" / "plan.json", "--results", tmp / "empty", "--out", tmp / "b",
                        "--repo", ws)
            if proc.returncode != 0:
                return dict(row, skip=f"merge of the base tree exit {proc.returncode}")
            baseline = ["--baseline", tmp / "b" / "baseline.json", "--stale-only"]
        elif proc and proc.returncode != 10:
            return dict(row, skip=f"plan of the base tree exit {proc.returncode}")
        # No baseline: the scope has no file to review before the commit, so the first audit of it is a complete audit.
        caselib.git(["checkout", "--quiet", "head"], cwd=ws)
        proc = node(skill, "plan-units.cjs", "--repo", ws, "--out", tmp / "full", *scope)
        if proc.returncode != 0:
            return dict(row, skip=f"plan of the head exit {proc.returncode}")
        full, full_plan = packets(tmp / "full")
        proc = node(skill, "plan-units.cjs", "--repo", ws, "--out", tmp / "next", *(baseline or scope), *(scope if baseline else []))
        if proc.returncode not in (0, 10):
            return dict(row, skip=f"incremental plan exit {proc.returncode}")
        stale, _plan = packets(tmp / "next")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    stored = {tuple(u["files"]): u["id"] for u in json.loads((path.parent / "plan.json").read_text())["units"]}
    if set(full) != {k for k in stored if k in full} or len(full) != len(cell["units"]):
        return dict(row, skip="the plan of the working tree has other units than the stored cell")
    if not set(stale) <= set(full):
        return dict(row, skip="the incremental plan has a unit that the complete plan does not have")
    ids = {stored[k] for k in stale}
    new_files = [f for f in added["derived"]["files"] if rel == "." or f.startswith(rel + "/")]
    verdicts = [v["verdict"] for v in json.loads((path.parent / "judge.json").read_text())["verdicts"]] if cell["findings"] else []
    hit = {f.get("unit") for f, v in zip(cell["findings"], verdicts) if v == "full"}
    units = {u["id"]: u for u in cell["units"]}
    tok = lambda rows, key: sum((u.get("tokens") or {}).get(key) or 0 for u in rows)
    read = [units[i] for i in ids]
    row.update(run=path.parent.parent.parent.name, units=len(full), stale=len(stale), first_audit=not baseline,
               same_bytes=sum(full[k] == stale[k] for k in stale), files=len(full_plan["files"]),
               stale_files=sum(len(k) for k in stale), added_in_stale=sum(f in k for k in stale for f in new_files),
               added_files=len(new_files),
               audit_full=bool(hit), next_full=bool(hit & ids),
               s=sum(u.get("wall_s") or 0 for u in read), s_all=sum(u.get("wall_s") or 0 for u in cell["units"]),
               uncached=tok(read, "cache_write") + tok(read, "in"), uncached_all=tok(cell["units"], "cache_write") + tok(cell["units"], "in"),
               out=tok(read, "out"), out_all=tok(cell["units"], "out"),
               findings=sum(f.get("unit") in ids for f in cell["findings"]), findings_all=len(cell["findings"]))
    return row


def diff_cell(run, case_id):
    """(the review stated the known weakness, session s, uncached input, output) of a diff review cell, or None."""
    path = run / case_id / "r1" / "result.json"
    try:
        r = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if r.get("status") != "ok":
        return None
    findings, verdicts = r.get("findings") or [], []
    if findings:
        try:
            verdicts = [v["verdict"] for v in json.loads((path.parent / "judge.json").read_text())["verdicts"]]
        except (OSError, ValueError, KeyError):
            return None
        if len(verdicts) != len(findings):
            return None
    tok = r.get("tokens") or {}
    return ("full" in verdicts, r.get("wall_s") or 0, (tok.get("cache_write") or 0) + (tok.get("in") or 0), tok.get("out") or 0,
            len(findings))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+", help="unit review runs; the first run with a cell for a target is used")
    ap.add_argument("--diff", help="a diff review run: its cells of the `added` cases go into the table")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--ids", nargs="*", help="advisory groups")
    ap.add_argument("--cells", action="store_true", help="one row for each target")
    ap.add_argument("--concurrency", type=int, default=6)
    opts = ap.parse_args()
    runs = audit.run_dirs(opts.runs)
    added = {c["group"]: c for c in caselib.load_cases(opts.cases, opts.split) if c["kind"] == "added"}
    targets = [t for t in audit.targets(opts) if t[0] in added]
    if not targets:
        sys.exit("no target with an `added` case selected")
    audit.WS.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="nextadd-", dir=audit.WS))
    try:
        skill = audit.compose("next", scratch / "skill")
        with ThreadPoolExecutor(opts.concurrency) as pool:
            rows = list(pool.map(lambda t: one(t, added[t[0]], runs, skill, scratch), targets))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    skipped = {}
    for r in rows:
        if r.get("skip"):
            skipped[r["skip"]] = skipped.get(r["skip"], 0) + 1
    rows = [r for r in rows if not r.get("skip")]
    print(json.dumps({"targets with an added case": len(targets), "used": len(rows), "left out": skipped}))
    if not rows:
        sys.exit(1)
    total = lambda key, of=None: sum(r[key] for r in (rows if of is None else of))
    share = lambda a, b: f"{100 * a / b:.0f}%" if b else "-"
    n = len(rows)
    shares = sorted(r["stale"] / r["units"] for r in rows)
    print(report.table([[n, sum(r["first_audit"] for r in rows), total("units"), total("stale"), share(total("stale"), total("units")),
                         f"{100 * shares[n // 2]:.0f}%", share(total("stale_files"), total("files")),
                         f"{total('same_bytes')} of {total('stale')}", f"{total('added_in_stale')} of {total('added_files')}"]],
                       ["targets", "no file in the scope before the commit", "units", "units that the incremental audit reads",
                        "share", "median share of a target", "share of the files", "packets with the bytes of the complete plan",
                        "added files of the scope in those units"]))
    print()
    table = [["complete audit (stored)", n, share(total("audit_full"), n), f"{total('findings_all') / n:.1f}", f"{total('s_all') / n:.0f}",
              f"{total('uncached_all') / n:,.0f}", f"{total('out_all') / n:,.0f}"],
             ["incremental audit (derived)", n, share(total("next_full"), n), f"{total('findings') / n:.1f}", f"{total('s') / n:.0f}",
              f"{total('uncached') / n:,.0f}", f"{total('out') / n:,.0f}"]]
    pairs = None
    if opts.diff:
        run = RUNS / opts.diff
        if not run.is_dir():
            sys.exit(f"no run {opts.diff}")
        both = [(r, diff_cell(run, added[r["group"]]["id"])) for r in rows]
        both = [(r, d) for r, d in both if d]
        m = len(both)
        if m:
            sub = [r for r, _d in both]
            table.append([f"incremental audit (derived), the {m} targets with a diff review cell", m, share(total("next_full", sub), m),
                          f"{total('findings', sub) / m:.1f}", f"{total('s', sub) / m:.0f}", f"{total('uncached', sub) / m:,.0f}",
                          f"{total('out', sub) / m:,.0f}"])
            table.append([f"diff review {opts.diff}", m, share(sum(d[0] for _r, d in both), m), f"{sum(d[4] for _r, d in both) / m:.1f}",
                          f"{sum(d[1] for _r, d in both) / m:.0f}", f"{sum(d[2] for _r, d in both) / m:,.0f}",
                          f"{sum(d[3] for _r, d in both) / m:,.0f}"])
            a = sum(r["next_full"] and not d[0] for r, d in both)
            b = sum(d[0] and not r["next_full"] for r, d in both)
            pairs = [m, a, b, m - a - b, f"{report.sign_test(a, b):.3f}"]
    print(report.table(table, ["way", "targets", "states the known weakness", "findings", "session s", "uncached input", "output"]))
    print("session s and tokens: the mean for one target. The incremental audit is derived: the stored replies of the units "
          "that it reads, from the complete audit of the same tree.")
    if pairs:
        print()
        print(report.table([pairs], ["targets in both", "only the incremental audit states it", "only the diff review states it",
                                     "equal", "sign test p"]))
    if opts.cells:
        print()
        print(report.table([[r["group"], r["run"], f"{r['stale']}/{r['units']}", f"{r['same_bytes']}/{r['stale']}",
                             f"{r['added_in_stale']}/{r['added_files']}", "yes" if r["audit_full"] else "no",
                             "yes" if r["next_full"] else "no", f"{r['s']:.0f}", f"{r['s_all']:.0f}"] for r in rows],
                           ["target", "stored run", "units read", "same bytes", "added files in them", "complete audit states it",
                            "incremental audit states it", "session s", "session s of the complete audit"]))


if __name__ == "__main__":
    main()
