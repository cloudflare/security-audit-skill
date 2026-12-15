#!/usr/bin/env python3
"""Run benchmark arms over cases.

  run.py --arms control ci ci-tm --split dev [--reps 1] [--concurrency 8]
  run.py --arms ci --ids pyjwt-jxw9 lightrag-q5xx-intro
  run.py --arms ci ci+lean --split dev      ci+lean = arm ci with the files of bench/variants/lean/
  run.py --arms ci@ecac83c7 --split dev     continue that run with the skill files of its snapshot
  run.py --list-arms

Each cell (arm, case, repetition) is one headless agent session. Results go to
<work>/runs/<arm>@<hash>/<case>/r<rep>/. A cell with a result is not run again,
so an interrupted run continues where it stopped. An arm without a hash uses
the skill as it is now. An arm with a hash is an existing run: its cells use
the snapshot of the skill in the run directory, so new cases can be added to an
old run after the skill has changed. The model is given with --model or
BENCH_MODEL and is recorded only in the result files.
"""
import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import arms
import baseline
import caselib
import runner
import tm

RUNS = caselib.WORK / "runs"
WS = caselib.WORK / "ws"
# A cell in one of these states is finished. A harness error is not: it runs again.
TERMINAL = {"ok", "invalid-output", "refusal", "error", "timeout", "no-review"}
RESULT_KEYS = ("wall_s", "api_s", "turns", "tool_calls", "tools", "tokens", "cost_cli_usd", "stop_reason",
               "subtype", "permission_denials", "attempts", "error")


def run_dir(arm, arm_hash):
    """The run directory of the first model that ran an arm version. `caselib.open_run` gives the one of a model."""
    return RUNS / f"{arm}@{arm_hash}"


def outside_reads(stream, ws, allowed=()):
    """Tool calls that name an absolute path outside the workspace (a way to see data the arm must not see).

    The agent CLI refuses these calls. The list shows that the reviewer looked
    for something that the workspace does not hold, for example the source of a
    dependency.
    """
    hits = []
    roots = [str(ws), *map(str, allowed)]
    with open(stream, "r", errors="replace") as f:
        for line in f:
            if '"tool_use"' not in line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            for block in (ev.get("message") or {}).get("content") or []:
                if not isinstance(block, dict) or block.get("type") != "tool_use":
                    continue
                for key in ("file_path", "path"):
                    value = (block.get("input") or {}).get(key)
                    if isinstance(value, str) and value.startswith("/") and not any((value + "/").startswith(r + "/") for r in roots):
                        hits.append(value)
    return hits


GATE_TIMEOUTS_S = (120, 600, 600)


def run_gate(out, ws, fail_on, min_confidence, skill_dir):
    cmd = ["node", str(skill_dir / "gate.cjs"), "--input", str(out / "output.txt"),
           "--meta", str(out / "meta.json"), "--repo", str(ws), "--json", str(out / "gate.json"),
           "--markdown", str(out / "comment.md"), "--fail-on", fail_on, "--min-confidence", min_confidence]
    # The gate is a local script with no session. On a host with slow disk it can go over its time limit; the reply
    # of the session is on disk, so the gate runs again with a longer limit and the session does not.
    for i, limit in enumerate(GATE_TIMEOUTS_S):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=limit)
            break
        except subprocess.TimeoutExpired:
            if i == len(GATE_TIMEOUTS_S) - 1:
                raise
    report = None
    if (out / "gate.json").exists():
        try:
            report = json.loads((out / "gate.json").read_text())
        except ValueError:
            report = None
    return p.returncode, report, (p.stdout + p.stderr)[-1500:]


def apply_gate(result, out, ws, spec, opts, skill_dir):
    """Runs the gate over the stored reply of a cell and writes its verdict into the record."""
    code, report, log = run_gate(out, ws, opts.fail_on, opts.min_confidence, skill_dir)
    # Exit status 4: no finding blocks, and the packet did not hold every changed line. The record has the packet.
    if code in (0, 1, 4) and report:
        # The gate leaves some findings out of its reports. The benchmark keeps them: report.py --show
        # applies a display policy to the stored findings.
        findings = (report.get("findings") or []) + [dict(f, hidden=True) for f in report.get("hidden") or []]
        result.update(status="ok", gate_exit=code, findings=findings,
                      blocking=sum(1 for f in findings if f.get("blocking")),
                      not_reviewed=len(report.get("not_reviewed") or []),
                      threat_model_updates=len(report.get("threat_model_updates") or []))
        if spec.get("baseline"):
            result.update(known=report.get("known") or [],
                          known_unlisted=(report.get("summary") or {}).get("known_unlisted", 0))
    else:
        result.update(status="invalid-output", gate_exit=code, error=log)


def mislabelled(old, out):
    """A stored cell that the refusal regex labelled, while the model did not stop for a refusal and its reply holds
    a review object. The reply is a result; only its label was wrong."""
    output = out / "output.txt"
    return (old.get("status") == "refusal" and old.get("stop_reason") != "refusal" and output.exists()
            and runner.holds_review(output.read_text()))


def reclassify_cell(arm, case, old, out, opts):
    """Runs the gate over the stored reply of a mislabelled cell and rewrites its record in place: tokens, times,
    and the stream stay; no session runs."""
    spec = arms.spec(arm)
    skill_dir = opts.run_dirs[arm] / "skill"
    tm_text = tm.load(opts.tm_set, case) if spec.get("tm") else None
    result = {k: v for k, v in old.items() if k not in ("error", "cached")}
    result["reclassified"] = int(time.time())
    scratch = Path(tempfile.mkdtemp(prefix=f"{arm}-", dir=WS))
    try:
        ws = caselib.make_workspace(case, scratch / "ws", {tm.TM_FILE: tm_text} if tm_text else None)
        apply_gate(result, out, ws, spec, opts, skill_dir)
    except Exception as e:
        result.update(status="harness-error", error=f"{type(e).__name__}: {e}"[:800])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    tmp = out / "result.tmp"
    tmp.write_text(json.dumps(result, indent=1))
    tmp.rename(out / "result.json")
    return result


def run_cell(arm, arm_hash, case, rep, opts):
    out = opts.run_dirs[arm] / case["id"] / f"r{rep}"
    result_path = out / "result.json"
    if result_path.exists():
        try:
            old = json.loads(result_path.read_text())
            if old.get("status") in TERMINAL and not (opts.retry_errors and old["status"] in ("error", "timeout")):
                if opts.reclassify and mislabelled(old, out):
                    return reclassify_cell(arm, case, old, out, opts)
                old["cached"] = True
                return old
        except ValueError:
            pass
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    spec = arms.spec(arm)
    skill_dir = opts.run_dirs[arm] / "skill"
    result = {"case": case["id"], "group": case["group"], "kind": case["kind"], "language": case["language"],
              "arm": arm, "arm_hash": arm_hash, "rep": rep, "model": opts.model, "started": int(time.time())}
    tm_text = None
    if spec.get("tm"):
        tm_text = tm.load(opts.tm_set, case)
        if tm_text is None:
            return dict(result, status="harness-error", error=f"no threat model in set {opts.tm_set}")
    scratch = Path(tempfile.mkdtemp(prefix=f"{arm}-", dir=WS))
    try:
        (scratch / "cfg").mkdir()
        ws = caselib.make_workspace(case, scratch / "ws", {tm.TM_FILE: tm_text} if tm_text else None)
        packet_args = list(spec.get("packet_args", [])) if spec["prompt"] == "packet" else []
        if spec.get("baseline"):
            # A case without a baseline is an error, not a run without one: the two give different packets.
            known_file = baseline.path_for(opts.baseline_set, case)
            if not known_file.exists():
                return dict(result, status="harness-error", error=f"no baseline in set {opts.baseline_set}")
            packet_args += ["--baseline", str(known_file)]
        rc, packet, meta = arms.build_packet(ws, out, packet_args, skill_dir)
        if meta:
            result["packet"] = {"bytes": meta.get("packet_bytes"), "budget": meta.get("budget"), "lenses": meta.get("lenses"),
                                "signals": meta.get("signals"), "surfaces": meta.get("surfaces"),
                                "threat_model": (meta.get("threat_model") or {}).get("path"),
                                "files": len(meta.get("files") or []),
                                "review_files": sum(1 for f in meta.get("files") or [] if f.get("role") == "review")}
            if spec.get("baseline"):
                result["packet"]["baseline"] = meta.get("baseline")
        if rc == 10:
            result.update(status="no-review", findings=[], blocking=0)
        elif rc != 0 or not packet:
            result.update(status="harness-error", error=f"build-packet exit {rc}")
        else:
            prompt = packet if spec["prompt"] == "packet" else arms.control_prompt(ws, tm_text, spec.get("guide"))
            if spec["prompt"] != "packet":
                (out / "packet.md").write_text(prompt)
            result["prompt_bytes"] = len(prompt.encode())
            cli, effort = arms.session_args(arm, skill_dir)
            rec = runner.run_with_retry(prompt, ws, scratch / "cfg", opts.model, cli, out / "stream.jsonl",
                                        opts.timeout, effort=effort or opts.effort)
            result.update({k: rec.get(k) for k in RESULT_KEYS if rec.get(k) is not None})
            structured = rec.get("structured_output")
            (out / "output.txt").write_text(json.dumps(structured) if structured else rec.get("text") or "")
            guide = [arms.guide_dir(spec["guide"])] if spec.get("guide") else []
            result["outside_reads"] = outside_reads(out / "stream.jsonl", ws, guide)[:20]
            if rec["status"] != "ok":
                result["status"] = rec["status"]
            else:
                apply_gate(result, out, ws, spec, opts, skill_dir)
            stream = out / "stream.jsonl"
            if stream.exists():
                with open(stream, "rb") as src, gzip.open(str(stream) + ".gz", "wb") as dst:
                    shutil.copyfileobj(src, dst)
                stream.unlink()
    except Exception as e:  # a harness fault is recorded and the cell runs again next time
        result.update(status="harness-error", error=f"{type(e).__name__}: {e}"[:800])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    result["finished"] = int(time.time())
    tmp = result_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, indent=1))
    tmp.rename(result_path)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arms", nargs="+", default=[])
    ap.add_argument("--list-arms", action="store_true")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--ids", nargs="*", help="case ids or group ids")
    ap.add_argument("--kinds", nargs="*")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--model", default=os.environ.get("BENCH_MODEL"))
    ap.add_argument("--effort", help="effort for arms that do not set one")
    ap.add_argument("--tm-set", default="v1")
    ap.add_argument("--baseline-set", default="b1", help="set of baseline.py for arms that read a baseline")
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=900, help="seconds for one session")
    ap.add_argument("--max-sessions", type=int, default=600, help="refuse to start more new sessions than this")
    ap.add_argument("--fail-on", default="high")
    ap.add_argument("--min-confidence", default="medium")
    ap.add_argument("--retry-errors", action="store_true", help="run cells again that ended in error or timeout")
    ap.add_argument("--reclassify", action="store_true",
                    help="run the gate over stored cells that the refusal detector mislabelled "
                         "(status refusal, no refusal stop, a review object in the reply); no session runs")
    ap.add_argument("--note", help="one line about what this version of the arm changes")
    opts = ap.parse_args()
    runner.become_subreaper()
    if opts.list_arms:
        for name, spec in arms.ARMS.items():
            print(f"{name:12} {json.dumps(spec)}")
        if arms.VARIANTS.is_dir():
            print("variants:    " + " ".join(sorted(p.name for p in arms.VARIANTS.iterdir() if p.is_dir())))
        return
    if not opts.model:
        sys.exit("set --model or BENCH_MODEL")
    pinned = {a.split("@", 1)[0]: caselib.pinned_hash(a.split("@", 1)[1], opts.model) for a in opts.arms if "@" in a}
    opts.arms = [a.split("@", 1)[0] for a in opts.arms]
    unknown = [a for a in opts.arms if not arms.known(a)]
    if unknown or not opts.arms or len(set(opts.arms)) != len(opts.arms):
        sys.exit(f"unknown, repeated, or missing arms {unknown}; see --list-arms")
    cases = caselib.load_cases(opts.cases, opts.split, set(opts.ids) if opts.ids else None)
    if opts.kinds:
        cases = [c for c in cases if c["kind"] in opts.kinds]
    if not cases:
        sys.exit("no cases selected")
    for parent in [WS, *WS.parents]:
        if any((parent / name).exists() for name in ("CLAUDE.md", "AGENTS.md")):
            sys.exit(f"{parent} holds an agent-instruction file that every session would read; move the work directory")
    WS.mkdir(parents=True, exist_ok=True)
    guide_sha = tm.guide_sha(opts.tm_set)
    base_sha = baseline.set_sha(opts.baseline_set) if any(arms.spec(a).get("baseline") for a in opts.arms) else None
    hashes = {a: pinned.get(a) or arms.arm_hash(a, guide_sha, None, base_sha) for a in opts.arms}
    for a, h in pinned.items():
        if not (run_dir(a, h) / "skill").is_dir():
            sys.exit(f"{run_dir(a, h)} is not a run with a skill snapshot")
    opts.run_dirs = {}
    for arm in opts.arms:
        sets = {"tm_set": opts.tm_set if arms.spec(arm).get("tm") else None,
                "baseline_set": opts.baseline_set if arms.spec(arm).get("baseline") else None}
        d = caselib.open_run(RUNS, f"{arm}@{hashes[arm]}", opts.model,
                             {"arm": arm, "hash": hashes[arm], "spec": arms.spec(arm), **sets, "note": opts.note,
                              "created": int(time.time())})
        stored = json.loads((d / "arm.json").read_text())
        for key, value in sets.items():  # two sets can give one arm hash: their cells must not mix in one run
            if stored.get(key, value) != value:
                sys.exit(f"{d} was run with --{key.replace('_', '-')} {stored[key]}, not {value}")
        arms.snapshot(d, arm, hashes[arm], guide_sha, base_sha)
        opts.run_dirs[arm] = d
    cells = []
    for rep in range(1, opts.reps + 1):
        for case in cases:
            for arm in opts.arms:
                cells.append((arm, hashes[arm], case, rep))
    new = [c for c in cells if not (opts.run_dirs[c[0]] / c[2]["id"] / f"r{c[3]}" / "result.json").exists()]
    print(f"{len(cases)} cases x {len(opts.arms)} arms x {opts.reps} reps = {len(cells)} cells, {len(new)} new, "
          f"concurrency {opts.concurrency}", flush=True)
    print("run directories: " + " ".join(opts.run_dirs[a].name for a in opts.arms), flush=True)
    if len(new) > opts.max_sessions:
        sys.exit(f"{len(new)} new sessions is over --max-sessions {opts.max_sessions}")
    t0 = time.time()
    done = 0
    counts = {}
    with ThreadPoolExecutor(opts.concurrency) as pool:
        futures = [pool.submit(run_cell, *cell, opts) for cell in cells]
        for fut in as_completed(futures):
            r = fut.result()
            done += 1
            counts[r["status"]] = counts.get(r["status"], 0) + 1
            if r.get("cached"):
                continue
            tok = r.get("tokens") or {}
            print(f"[{done}/{len(cells)}] {r['arm']} {r['case']} r{r['rep']} {r['status']} {r.get('wall_s', '-')}s "
                  f"turns={r.get('turns')} tools={r.get('tool_calls')} findings={len(r.get('findings') or [])} "
                  f"blocking={r.get('blocking')} in={tok.get('in')} cw={tok.get('cache_write')} cr={tok.get('cache_read')} "
                  f"out={tok.get('out')}{' ERR ' + str(r.get('error'))[:160] if r['status'] not in ('ok', 'no-review') else ''}",
                  flush=True)
    print(f"done in {time.time() - t0:.0f}s: {json.dumps(counts, sort_keys=True)}")


if __name__ == "__main__":
    main()
