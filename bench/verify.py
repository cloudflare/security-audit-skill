#!/usr/bin/env python3
"""Run the second check (diff-review/verify.md) on the findings of finished runs.

  verify.py <arm>@<hash> [...] [--split dev] [--fail-on medium] [--min-confidence medium]

The check uses the two steps of the gate of the skill in the working tree,
so the bench measures the path that a pipeline runs. For each finished cell:

1. `gate.cjs --check-packet` reads the stored reviewer output at the selection
   policy and writes the prompt for the checker.
2. One read-only session in the workspace of the case answers the prompt.
3. `gate.cjs --verdicts` reads the answer and decides.

The verdicts go to <cell>/verify.json by index of the finding in result.json.
`report.py --verify` applies them to the gate decision, so the same reviewer
run can be read with and without the second check, at each gate policy. The
record also holds the decision of step 3: verify.py counts the cells where it
is not the decision of `report.py --verify confirmed` at the selection policy.

A cell has one record for each checker variant. `--tag <name>` writes
<cell>/verify.<name>.json: use one tag for each other checker (another model,
another effort), and the records stay side by side. `report.py --verify-tag`
reads one tagged record, or two or more as a panel.

The selection policy is wider than the default gate policy on purpose: the
verdicts then cover every gate policy that the report can ask for. Each cell
with a blocking finding gets a check, also when the gate does not ask for one
(exit status 1 of step 1): `report.py --verify-unsure` applies that rule.

  verify.py <arm>@<hash> [...] --evidence [--tag <name>]

starts no session. It sets the stored verdicts against the evidence that the
bench has for a finding: the judge says that it states the known weakness of
a vulnerable case; a later upstream commit fixed it (later.py); or the judge
says that it states the weakness that a clean change removed (judge.py,
fixed.json). When the last two are both true, the fix of the case was not
complete and upstream corrected it again. A checker that works confirms each
kind but the removed weakness that no later commit touches, which it refutes.
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import arms
import caselib
import report
import runner
import tm

RUNS = caselib.WORK / "runs"
WS = caselib.WORK / "ws"
GATE = arms.DIFF_REVIEW / "gate.cjs"
TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}")
VERIFY_VERSION = 2
EXIT_SECOND_CHECK = 3
EXIT_INCOMPLETE = 4   # no finding blocks, and the packet did not hold every changed line
PACKET_HEADING = "\n## Threat model\n"
MATCH_FIELDS = ("file", "line", "category", "title", "severity", "confidence")


def change_data(packet):
    """The threat model and the change of a prompt that is not a packet of the skill (the control arm), or None."""
    for mark in (f"\n{arms.CONTROL_TM_MARK}\n", f"\n{arms.CONTROL_CHANGE_MARK}\n"):
        start = packet.find(mark)
        if start >= 0:
            return packet[start:].strip()
    return None


def selected(findings, opts):
    return [i for i, f in enumerate(findings) if report.blocks(f, opts)]


def gate(cell, ws, opts, out_json, extra):
    """One run of the gate on the stored reviewer output of a cell: (exit status, result or None, last output)."""
    cmd = ["node", str(GATE), "--input", str(cell / "output.txt"), "--repo", str(ws), "--fail-on", opts.fail_on,
           "--min-confidence", opts.min_confidence, "--scope", opts.scope, "--json", str(out_json), *extra]
    if (cell / "meta.json").exists():
        cmd += ["--meta", str(cell / "meta.json")]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    try:
        result = json.loads(out_json.read_text())
    except (OSError, ValueError):
        result = None
    return p.returncode, result, (p.stdout + p.stderr)[-600:]


def match(gate_findings, findings):
    """For each finding of the gate result, the index of the same finding in result.json, or None."""
    key = lambda f: tuple(f.get(k) for k in MATCH_FIELDS)
    free = {}
    for i, f in enumerate(findings):
        free.setdefault(key(f), []).append(i)
    return [(free.get(key(f)) or [None]).pop(0) for f in gate_findings]


def report_blocks(findings, rows, opts):
    """The decision of `report.py --verify confirmed` at the selection policy for these verdicts."""
    mode = argparse.Namespace(verify="confirmed", verify_tag=None, fail_on=opts.fail_on, min_confidence=opts.min_confidence, scope=opts.scope)
    by_index = {row["index"]: row for row in rows}
    out = []
    for i, f in enumerate(findings):
        row = by_index.get(i)
        if row:
            f = dict(f, verify=row["verdict"])
            if row.get("severity") in report.SEVERITIES:
                f["severity"] = min(f["severity"], row["severity"], key=report.SEVERITIES.index)
        out.append(f)
    return any(report.blocks(f, mode) for f in out)


def graded(path, count):
    """The verdict of each finding in a record of the judge (a list by finding index), or None for each."""
    try:
        verdicts = [v["verdict"] for v in json.loads(path.read_text())["verdicts"]]
    except (OSError, ValueError, KeyError):
        verdicts = []
    return verdicts if len(verdicts) == count else [None] * count


def evidence(opts, cases):
    """One table for each run: the verdicts of the checker against the evidence that the bench has for the finding."""
    kinds = ["known weakness", "fixed later", "fix not complete", "removed weakness", "none"]
    share = lambda part, whole: f"{100 * part / whole:.0f}% ({part} / {whole})" if whole else "-"
    for d in report.select_dirs(opts.runs):
        counts = {}                                            # (group of the case, evidence) -> {verdict: findings}
        for path in sorted(d.glob("*/r*/result.json")):
            result = json.loads(path.read_text())
            case = cases.get(result["case"])
            if not case or result.get("status") != "ok" or (opts.kinds and case["kind"] not in opts.kinds):
                continue
            record = report.read_check(path.parent, [opts.tag] if opts.tag else None)
            findings = result.get("findings") or []
            if not record or not record.get("verdicts"):
                continue
            positive = case["kind"] in report.POSITIVE
            known = graded(path.parent / "judge.json", len(findings)) if positive else [None] * len(findings)
            removed = [None] * len(findings) if positive else graded(path.parent / "fixed.json", len(findings))
            later = report.fixed_later(findings, path.parent) or [False] * len(findings)
            for row in record["verdicts"]:
                i = row["index"]
                kind = ("known weakness" if known[i] in ("full", "partial")
                        else ("fix not complete" if later[i] else "removed weakness") if removed[i] == "full"
                        else "fixed later" if later[i] else "none")
                for group in ("all", "vulnerable" if positive else case["kind"]):
                    cell = counts.setdefault((group, kind), dict.fromkeys(("confirmed", "refuted", "unclear"), 0))
                    cell[row["verdict"]] += 1
        rows = []
        for group in ["all", "vulnerable"] + [k for k in caselib.KINDS if k not in report.POSITIVE]:
            for kind in kinds:
                cell = counts.get((group, kind))
                if cell:
                    n = sum(cell.values())
                    rows.append([group, kind, n, share(cell["confirmed"], n), share(cell["refuted"], n), share(cell["unclear"], n)])
        print(f"{d.name}, record {report.verify_record(opts.tag)}")
        print(report.table(rows, ["cases", "evidence for the finding", "findings", "confirmed", "refuted", "unclear"]))
        print()
    print("known weakness: the judge grades the finding `full` or `partial` on a vulnerable case. fixed later: a later upstream "
          "commit removes the defect (later.py). fix not complete: on a clean case the judge says that the finding states the "
          "weakness that the change removed, and a later upstream commit fixed the finding. removed weakness: the same, and no "
          "later commit fixed it. none: no evidence for or against the finding. Expect `confirmed` for the first three and "
          "`refuted` for `removed weakness`.")


def verify_cell(result_path, case, opts):
    cell = result_path.parent
    result = json.loads(result_path.read_text())
    findings = result.get("findings") or []
    if not selected(findings, opts) or not (cell / "packet.md").exists() or not (cell / "output.txt").exists():
        return "skipped"
    out_path = cell / report.verify_record(opts.tag)
    tm_text = tm.load(opts.tm_set, case) if arms.spec(result["arm"]).get("tm") else None
    scratch = Path(tempfile.mkdtemp(prefix="verify-", dir=WS))
    try:
        (scratch / "cfg").mkdir()
        packet = cell / "packet.md"
        if PACKET_HEADING not in packet.read_text():
            data = change_data(packet.read_text())
            if data is None:
                return "skipped"
            packet = scratch / "data.md"
            packet.write_text(data + "\n")
        ws = caselib.make_workspace(case, scratch / "ws", {tm.TM_FILE: tm_text} if tm_text else None)
        code1, first, text1 = gate(cell, ws, opts, scratch / "step1.json",
                                   ["--check-packet", str(scratch / "check.md"), "--packet", str(packet), "--check-instructions", str(opts.instructions)])
        if code1 in (0, EXIT_INCOMPLETE):
            return "gate-no-block"
        if code1 not in (1, EXIT_SECOND_CHECK) or first is None:
            return f"harness-error: gate step 1 exit {code1}: {text1}"[:300]
        prompt = (scratch / "check.md").read_text()
        key = hashlib.sha256(f"{VERIFY_VERSION}\0{prompt}".encode()).hexdigest()[:24]
        if caselib.cell_cached(out_path, key, opts.model):
            return "cached"
        rec = runner.run_with_retry(prompt, ws, scratch / "cfg", opts.model,
                                    ["--tools", arms.READ_TOOLS, "--disable-slash-commands"],
                                    scratch / "stream.jsonl", opts.timeout, effort=opts.effort)
        with open(scratch / "stream.jsonl", "rb") as src, gzip.open(out_path.with_suffix(".stream.jsonl.gz"), "wb") as dst:
            shutil.copyfileobj(src, dst)
        record = {"key": key, "model": opts.model, "status": rec["status"], "policy": [opts.fail_on, opts.min_confidence],
                  "prompt_bytes": len(prompt.encode()), "effort": opts.effort, "gate_sha": opts.gate_sha,
                  **{k: rec.get(k) for k in ("wall_s", "turns", "tool_calls", "tokens", "cost_cli_usd", "error") if rec.get(k) is not None}}
        shipped = {"step1_exit": code1, "needed": code1 == EXIT_SECOND_CHECK}
        if rec["status"] == "ok":
            (scratch / "verdicts.txt").write_text(rec.get("text") or "")
            code2, second, text2 = gate(cell, ws, opts, scratch / "step2.json", ["--verdicts", str(scratch / "verdicts.txt")])
            if code2 not in (0, 1, EXIT_INCOMPLETE) or second is None:
                return f"harness-error: gate step 2 exit {code2}: {text2}"[:300]
            check = second["summary"]["second_check"]
            checked = [f for f in second["findings"] if f.get("check_id")]
            indexes = match(checked, findings)
            record["picks"] = [i for i in indexes if i is not None]
            shipped.update(step2_exit=code2, missing=check["missing"], unmatched=indexes.count(None))
            if check.get("error"):
                record["status"] = "invalid-output"
                record["text"] = (rec.get("text") or "")[-2000:]
                shipped["error"] = check["error"]
            else:
                record["verdicts"] = [{"index": i, **f["check"]} for i, f in zip(indexes, checked) if i is not None and f.get("check")]
                # The decision of the gate against the decision that the report makes from the stored verdicts.
                shipped["agrees"] = (code2 == 1) == report_blocks(findings, record["verdicts"], opts)
        record["shipped"] = shipped
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    tmp = out_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=1))
    tmp.rename(out_path)
    if record["status"] == "ok" and not shipped["agrees"]:
        return "ok-differs"
    return record["status"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--kinds", nargs="*")
    ap.add_argument("--instructions", default=str(arms.DIFF_REVIEW / "verify.md"))
    ap.add_argument("--model", default=os.environ.get("BENCH_MODEL"))
    ap.add_argument("--effort")
    ap.add_argument("--tag", help="name of this checker variant: the record goes to verify.<tag>.json")
    ap.add_argument("--tm-set", default="v1")
    ap.add_argument("--fail-on", default="medium", help="lowest severity that is checked")
    ap.add_argument("--min-confidence", default="medium", help="lowest confidence that is checked")
    ap.add_argument("--scope", default="any", choices=["any", "file", "hunk"])
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--max-sessions", type=int, default=400)
    ap.add_argument("--evidence", action="store_true", help="no session: the table of the stored verdicts against the evidence for each finding")
    opts = ap.parse_args()
    if opts.tag and not TAG.fullmatch(opts.tag):
        sys.exit("--tag: letters, digits, `_` and `-`, at most 40 characters")
    if opts.evidence:
        return evidence(opts, {c["id"]: c for c in caselib.load_cases(opts.cases, opts.split)})
    runner.become_subreaper()
    if not opts.model:
        sys.exit("set --model or BENCH_MODEL")
    opts.instructions = Path(opts.instructions).resolve()
    opts.gate_sha = hashlib.sha256(GATE.read_bytes() + opts.instructions.read_bytes()).hexdigest()[:12]
    cases = {c["id"]: c for c in caselib.load_cases(opts.cases, opts.split)}
    WS.mkdir(parents=True, exist_ok=True)
    todo = []
    for d in report.select_dirs(opts.runs):
        for path in sorted(d.glob("*/r*/result.json")):
            result = json.loads(path.read_text())
            case = cases.get(result["case"])
            if not case or result.get("status") != "ok" or (opts.kinds and case["kind"] not in opts.kinds):
                continue
            if selected(result.get("findings") or [], opts):
                todo.append((path, case))
    print(f"{len(todo)} cells with findings to check, record {report.verify_record(opts.tag)}, concurrency {opts.concurrency}", flush=True)
    if len(todo) > opts.max_sessions:
        sys.exit(f"{len(todo)} is over --max-sessions {opts.max_sessions}")
    counts = {}
    t0 = time.time()
    with ThreadPoolExecutor(opts.concurrency) as pool:
        futures = {pool.submit(verify_cell, path, case, opts): path for path, case in todo}
        for n, fut in enumerate(as_completed(futures), 1):
            try:
                status = fut.result()
            except Exception as e:
                status = f"harness-error: {type(e).__name__}: {e}"[:200]
            counts[status] = counts.get(status, 0) + 1
            if status not in ("cached", "ok", "skipped"):
                print(f"{futures[fut].parent}: {status}", flush=True)
            if n % 25 == 0:
                print(f"[{n}/{len(todo)}] {time.time() - t0:.0f}s", flush=True)
    print(f"done in {time.time() - t0:.0f}s: {json.dumps(counts, sort_keys=True)}", flush=True)


if __name__ == "__main__":
    main()
