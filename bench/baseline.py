#!/usr/bin/env python3
"""Baselines for the diff-review benchmark: a unit review of the files of each change, at the base of the change.

  baseline.py build --set b1 --split dev [--kinds intro fix ...] [--ids ...] [--dry-run]
  baseline.py table --set b1

Diff review mode can read the baseline that the full audit (unit review) writes: the findings of the last audit in
the files of a change go into the packet as known findings. To measure that, each case needs the baseline that an
audit of its base commit gives. The diff mode reads only the entries of the files that the change touches, so the
benchmark reviews only those files: the scope of the plan is the base path of each file that the change modifies,
deletes, or renames. The reviewer sees the base commit alone (no trace of the change).

A set is one version of the unit review: <work>/baselines/<set>/skill is the copy of the skill files that every case
of the set uses, made the first time. Results go to <work>/baselines/<set>/<case>/. A case with a result is not run
again. An arm with `"baseline": True` (run.py --baseline-set) gives <case>/baseline.json to the packet builder.
"""
import argparse
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import arms
import caselib
import runner

BASELINES = caselib.WORK / "baselines"
WS = caselib.WORK / "ws"
SKILL_DIRS = ("diff-review", "unit-review")
READ_TOOLS = "Read,Grep,Glob"
# A case in one of these states is finished. `partial`: at least one unit has no usable output, and its files are
# not in the baseline (the same as in a real audit).
TERMINAL = {"ok", "partial", "no-files"}
SESSIONS, LOCK = [0], threading.Lock()


def set_dir(name):
    return BASELINES / name


def tree_digest(directory):
    h = hashlib.sha256()
    for path in sorted(p for p in Path(directory).rglob("*") if p.is_file()):
        h.update(str(path.relative_to(directory)).encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def set_sha(name):
    """Identity of a set for the hash of an arm that reads it: the skill files and the effort of its unit reviews,
    the name of the set, and its model."""
    path = set_dir(name) / "set.json"
    if not path.exists():
        sys.exit(f"no baseline set {name}: run baseline.py build --set {name}")
    record = json.loads(path.read_text())
    # A set from before the model was recorded has no `set` entry and keeps its hash.
    keys = ("skill", "effort", "budget") + (("set", "model") if "set" in record else ())
    return hashlib.sha256(json.dumps({k: record[k] for k in keys}, sort_keys=True).encode()).hexdigest()


def path_for(name, case):
    return set_dir(name) / case["id"] / "baseline.json"


def open_set(opts):
    d = set_dir(opts.set)
    skill = d / "skill"
    if not skill.exists():
        if not opts.model:
            sys.exit("set --model or BENCH_MODEL: a new set records its model")
        d.mkdir(parents=True, exist_ok=True)
        for part in SKILL_DIRS:
            shutil.copytree(arms.SKILL / part, skill / part)
        (d / "set.json").write_text(json.dumps({"set": opts.set, "model": opts.model, "skill": tree_digest(skill),
                                                "effort": opts.effort, "budget": opts.budget, "created": int(time.time())}, indent=1))
    record = json.loads((d / "set.json").read_text())
    if record["skill"] != tree_digest(skill) or record["effort"] != opts.effort or record["budget"] != opts.budget:
        sys.exit(f"{d} was made with other skill files, effort, or budget; give a new --set name")
    if opts.model and caselib.record_model(record) != opts.model:  # a set holds the unit reviews of one model
        sys.exit(f"{d} is the work of another model; give a new --set name")
    return skill


def base_paths(case, scratch):
    """The base paths of the files that the change modifies, deletes, or renames."""
    ws = caselib.make_workspace(case, scratch / "full")
    out = subprocess.run(["git", "diff", "--name-status", "-M", "-z", "base", "head"], cwd=ws, capture_output=True, check=True,
                         timeout=120).stdout.decode("utf-8", "replace").split("\0")
    paths, i = [], 0
    while i < len(out) and out[i]:
        status = out[i]
        if status[0] in "RC":
            if status[0] == "R":
                paths.append(out[i + 1])
            i += 3
        else:
            if status[0] in "MDT":
                paths.append(out[i + 1])
            i += 2
    shutil.rmtree(ws, ignore_errors=True)
    return sorted(set(paths))


def plan_case(case, skill, scratch, opts):
    paths = base_paths(case, scratch)
    ws = caselib.make_workspace(case, scratch / "ws", only_base=True)
    paths = [p for p in paths if (ws / p).is_symlink() or not (ws / p).is_dir()]  # a submodule: the planner has no file of it
    plan_dir = scratch / "plan"
    if not paths:
        return ws, plan_dir, None, paths
    cmd = ["node", str(skill / "unit-review" / "plan-units.cjs"), "--repo", str(ws), "--out", str(plan_dir), "--no-threat-model",
           "--budget", str(opts.budget)]
    for path in paths:
        cmd += ["--scope", path]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if proc.returncode not in (0, 10):
        raise RuntimeError(f"plan-units exit {proc.returncode}: {(proc.stderr or proc.stdout)[-400:]}")
    return ws, plan_dir, json.loads((plan_dir / "plan.json").read_text()), paths


def run_case(case, skill, opts):
    out = set_dir(opts.set) / case["id"]
    result_path = out / "result.json"
    if result_path.exists():
        try:
            old = json.loads(result_path.read_text())
            if old.get("status") in TERMINAL:
                return dict(old, cached=True)
        except ValueError:
            pass
    shutil.rmtree(out, ignore_errors=True)
    result = {"case": case["id"], "kind": case["kind"], "set": opts.set, "model": opts.model, "started": int(time.time())}
    scratch = Path(tempfile.mkdtemp(prefix="baseline-", dir=WS))
    try:
        ws, plan_dir, plan, paths = plan_case(case, skill, scratch, opts)
        units = [u for u in (plan or {}).get("units", []) if u.get("packet")]
        result.update(changed_base_files=len(paths), files=len((plan or {}).get("files", {})), units=len(units))
        if opts.dry_run:
            return dict(result, status="dry-run")
        if len(units) > opts.max_units:
            raise RuntimeError(f"{len(units)} units is over --max-units {opts.max_units}")
        with LOCK:
            if SESSIONS[0] + len(units) > opts.max_sessions:
                raise RuntimeError(f"over --max-sessions {opts.max_sessions} ({SESSIONS[0]} started)")
            SESSIONS[0] += len(units)
        out.mkdir(parents=True)
        (out / "units").mkdir()
        if not units:
            (out / "baseline.json").write_text(json.dumps({"version": 1, "commit": None, "files": {}, "findings": []}))
            result.update(status="no-files", findings=0)
        else:
            shutil.copyfile(plan_dir / "plan.json", out / "plan.json")
            tokens, rows = {}, []
            for unit in units:
                cfg = scratch / f"cfg-{unit['id']}"
                cfg.mkdir()
                stream = out / "units" / f"{unit['id']}.stream.jsonl"
                rec = runner.run_with_retry((plan_dir / unit["packet"]).read_text(), ws, cfg, opts.model,
                                            ["--tools", READ_TOOLS, "--disable-slash-commands"], stream, opts.timeout,
                                            effort=opts.effort, live=True)
                (out / "units" / f"{unit['id']}.txt").write_text(rec.get("text") or "" if rec["status"] == "ok" else "")
                rows.append({"id": unit["id"], "status": rec["status"], "wall_s": rec.get("wall_s"), "turns": rec.get("turns")})
                for key, n in (rec.get("tokens") or {}).items():
                    if isinstance(n, (int, float)):
                        tokens[key] = tokens.get(key, 0) + n
                if stream.exists():
                    with open(stream, "rb") as src, gzip.open(str(stream) + ".gz", "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    stream.unlink()
                stream.with_suffix(".stderr").unlink(missing_ok=True)
            proc = subprocess.run(["node", str(skill / "unit-review" / "merge-units.cjs"), "--plan", str(out / "plan.json"),
                                   "--results", str(out / "units"), "--out", str(out), "--repo", str(ws)],
                                  capture_output=True, text=True, timeout=300)
            if proc.returncode not in (0, 3):
                raise RuntimeError(f"merge-units exit {proc.returncode}: {proc.stderr[-400:]}")
            baseline = json.loads((out / "baseline.json").read_text())
            result.update(status="ok" if proc.returncode == 0 else "partial", findings=len(baseline["findings"]),
                          baseline_files=len(baseline["files"]), unit_rows=rows, tokens=tokens,
                          wall_s=round(sum(r["wall_s"] or 0 for r in rows), 1))
    except Exception as e:  # a harness fault is recorded and the case runs again next time
        result.update(status="harness-error", error=f"{type(e).__name__}: {e}"[:800])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    result["finished"] = int(time.time())
    if not opts.dry_run:
        out.mkdir(parents=True, exist_ok=True)
        tmp = result_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(result, indent=1))
        tmp.rename(result_path)
    return result


def select(opts):
    cases = caselib.load_cases(opts.cases, opts.split, set(opts.ids) if opts.ids else None)
    if opts.kinds:
        cases = [c for c in cases if c["kind"] in opts.kinds]
    if not cases:
        sys.exit("no cases selected")
    return cases


def cmd_build(opts):
    if not opts.model and not opts.dry_run:
        sys.exit("set --model or BENCH_MODEL")
    runner.become_subreaper()
    WS.mkdir(parents=True, exist_ok=True)
    cases, skill = select(opts), open_set(opts)
    print(f"{len(cases)} cases, set {opts.set}, effort {opts.effort}, concurrency {opts.concurrency}", flush=True)
    counts, done, t0 = {}, 0, time.time()
    with ThreadPoolExecutor(opts.concurrency) as pool:
        for fut in as_completed([pool.submit(run_case, c, skill, opts) for c in cases]):
            r = fut.result()
            done += 1
            counts[r["status"]] = counts.get(r["status"], 0) + 1
            if r.get("cached"):
                continue
            tok = r.get("tokens") or {}
            print(f"[{done}/{len(cases)}] {r['case']} {r['status']} files={r.get('files')} units={r.get('units')} "
                  f"findings={r.get('findings')} {r.get('wall_s', '-')}s in={tok.get('in')} cw={tok.get('cache_write')} "
                  f"cr={tok.get('cache_read')} out={tok.get('out')}{' ERR ' + str(r.get('error'))[:200] if r.get('error') else ''}",
                  flush=True)
    print(f"done in {time.time() - t0:.0f}s: {json.dumps(counts, sort_keys=True)}")


def cmd_table(opts):
    rows = []
    for case in select(opts):
        path = set_dir(opts.set) / case["id"] / "result.json"
        rows.append(json.loads(path.read_text()) if path.exists() else {"case": case["id"], "kind": case["kind"], "status": "missing"})
    by = {}
    for r in rows:
        k = by.setdefault(r["kind"], {"cases": 0, "status": {}, "units": 0, "findings": 0, "with_findings": 0})
        k["cases"] += 1
        k["status"][r["status"]] = k["status"].get(r["status"], 0) + 1
        k["units"] += r.get("units") or 0
        k["findings"] += r.get("findings") or 0
        k["with_findings"] += 1 if r.get("findings") else 0
    print(f"{'kind':12} {'cases':>5} {'units':>5} {'findings':>8} {'cases with findings':>19}  status")
    for kind, k in sorted(by.items()):
        print(f"{kind:12} {k['cases']:>5} {k['units']:>5} {k['findings']:>8} {k['with_findings']:>19}  {json.dumps(k['status'], sort_keys=True)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["build", "table"])
    ap.add_argument("--set", default="b1")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--ids", nargs="*")
    ap.add_argument("--kinds", nargs="*")
    ap.add_argument("--model", default=os.environ.get("BENCH_MODEL"))
    ap.add_argument("--effort", default="low")
    ap.add_argument("--budget", type=int, default=12)
    ap.add_argument("--concurrency", type=int, default=6)
    ap.add_argument("--timeout", type=int, default=900, help="seconds for one unit session")
    ap.add_argument("--max-units", type=int, default=6, help="a case with more units is a harness error")
    ap.add_argument("--max-sessions", type=int, default=250, help="refuse to start more unit sessions than this")
    ap.add_argument("--dry-run", action="store_true", help="plan only: the number of files and units of each case")
    opts = ap.parse_args()
    (cmd_build if opts.command == "build" else cmd_table)(opts)


if __name__ == "__main__":
    main()
