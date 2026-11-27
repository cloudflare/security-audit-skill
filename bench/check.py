#!/usr/bin/env python3
"""Second check of a sample of the findings of audit runs: how much of what an audit reports is there?

  check.py run <arm>@<hash> [...] [--per-cell 9] [--reps 1 | --rep N] [--ids ...]    one read-only session for each cell
  check.py table <arm>@<hash> [...] [--cells] [--kinds]                    tables, no session
  check.py agree <arm>@<hash> [...] --models A B                           two checkers on the same findings, no session
  check.py order <arm>@<hash> [...] [--first 5]                            the order of the report against other orders, no session
  check.py skill <arm>@<hash> [...] --ids ... [--rep N]                    the second check as the skill documents it, on stored unit-review cells

The judge of `audit.py` grades an audit against one known weakness. It says
nothing about the other findings. This script takes a sample of the findings
of each cell and gives it to one read-only session in the tree of the target
with `unit-review/verify.md`. Each finding gets a verdict: confirmed, refuted,
or unclear, and the checker's own severity.

The sample of a cell: the findings are in three groups by the reviewer's
severity (critical and high, medium, low). The script takes one finding from
each group in turn, in an order that a hash of the finding decides, until it
has `--per-cell` findings. The finding that the judge graded `full` is always
checked and is counted on its own: it is a defect that is known to be there,
so the share of these that the checker confirms shows how far a `refuted`
verdict can be trusted.

The estimate for a whole audit weights each group by its size. The checker is
a model, and when it is the model of the audit, the two can make the same
mistake: read the numbers as an upper bound of the correct share.

The record of a cell is <cell>/check.<model>.json, so two checker models can
grade the same audit.

`skill` runs the path that `UNIT-REVIEW.md` gives to a user, with the merge
script of the working tree and the plan and the reviewer outputs of a stored
cell: the merge writes the check prompts, one read-only session answers each
prompt, the merge puts the verdicts on the findings. It makes no review
session. Its files are in <cell>/check-skill.<model>/. The table shows if the
replies hold the ids of the report, and how often a verdict is the verdict
that `run` has for the same finding.
"""
import argparse
import gzip
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import audit
import caselib
import report
import runner

CHECK_VERSION = 1
VERDICTS = ("confirmed", "refuted", "unclear")
MARK = "=== FINDINGS TO CHECK ==="
INSTRUCTIONS = audit.diff_arms.SKILL / "unit-review" / "verify.md"
FINDING_FIELDS = ("title", "severity", "confidence", "category", "file", "line", "attacker", "path", "missing_control", "impact")
GROUPS = ("high", "medium", "low")
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def parse(text, count):
    """The verdict list of the reply, or None. Every finding needs one verdict."""
    value = None
    try:
        value = json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if 0 <= start < end:
            try:
                value = json.loads(text[start:end + 1])
            except ValueError:
                return None
    rows = value.get("verdicts") if isinstance(value, dict) else None
    if not isinstance(rows, list):
        return None
    by_id = {}
    for row in rows:
        if isinstance(row, dict) and row.get("verdict") in VERDICTS and isinstance(row.get("id"), str):
            by_id[row["id"].strip().upper()] = row
    if set(by_id) != {f"F{n + 1}" for n in range(count)}:
        return None
    return [by_id[f"F{n + 1}"] for n in range(count)]


def group_of(finding):
    severity = str(finding.get("severity") or "").lower()
    return "high" if severity in ("critical", "high") else "medium" if severity == "medium" else "low"


def sample(findings, verdicts, per_cell):
    """(index of the finding that the judge graded `full` or None, indexes of the other findings to check)."""
    known = next((i for i, v in enumerate(verdicts or []) if v == "full"), None)
    order = lambda i: hashlib.sha256("\0".join(str(findings[i].get(k)) for k in ("title", "file", "line")).encode()).hexdigest()
    queues = {g: sorted((i for i, f in enumerate(findings) if i != known and group_of(f) == g), key=order) for g in GROUPS}
    picks = []
    while len(picks) < per_cell and any(queues.values()):
        for g in GROUPS:
            if queues[g] and len(picks) < per_cell:
                picks.append(queues[g].pop(0))
    return known, picks


def record_path(cell, model):
    return cell / f"check.{caselib.model_tag(model)}.json"


def check_cell(result_path, case, opts):
    cell = result_path.parent
    row = audit.cell_row(result_path)
    findings = row.get("findings") or []
    verdicts = None
    try:
        verdicts = [v["verdict"] for v in json.loads((cell / "judge.json").read_text())["verdicts"]]
    except (OSError, ValueError, KeyError):
        pass
    known, picks = sample(findings, verdicts if verdicts and len(verdicts) == len(findings) else None, opts.per_cell)
    order = ([known] if known is not None else []) + picks
    if not order:
        return "skipped"
    rows = [{"id": f"F{n + 1}", **{k: findings[i].get(k) for k in FINDING_FIELDS if findings[i].get(k) not in (None, "")}}
            for n, i in enumerate(order)]
    scope = (row.get("scope") or {}).get("path") or "."
    prompt = (f"{opts.instructions.strip()}\n\n{MARK}\n\nThe audit read the directory `{scope}` of this repository.\n\n"
              f"{json.dumps(rows, indent=1)}\n")
    key = hashlib.sha256(f"{CHECK_VERSION}\0{prompt}".encode()).hexdigest()[:24]
    out_path = record_path(cell, opts.model)
    if caselib.cell_cached(out_path, key, opts.model):
        return "cached"
    scratch = Path(tempfile.mkdtemp(prefix="check-", dir=audit.WS))
    try:
        (scratch / "cfg").mkdir()
        ws = caselib.make_workspace(case, scratch / "ws", only_base=True)
        rec = runner.run_with_retry(prompt, ws, scratch / "cfg", opts.model,
                                    ["--tools", audit.READ_TOOLS, "--disable-slash-commands"],
                                    scratch / "stream.jsonl", opts.timeout, effort=opts.effort)
        with open(scratch / "stream.jsonl", "rb") as src, gzip.open(out_path.with_suffix(".stream.jsonl.gz"), "wb") as dst:
            shutil.copyfileobj(src, dst)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    sizes = {g: sum(1 for i, f in enumerate(findings) if i != known and group_of(f) == g) for g in GROUPS}
    record = {"key": key, "model": opts.model, "status": rec["status"], "known": known, "picks": picks, "group_sizes": sizes,
              "per_cell": opts.per_cell, "effort": opts.effort, "prompt_bytes": len(prompt.encode()),
              **{k: rec.get(k) for k in ("wall_s", "turns", "tool_calls", "tokens", "cost_cli_usd", "error") if rec.get(k) is not None}}
    if rec["status"] == "ok":
        answers = parse(rec.get("text") or "", len(order))
        if answers is None:
            record["status"] = "invalid-output"
            record["text"] = (rec.get("text") or "")[-2000:]
        else:
            record["verdicts"] = [{"index": i, "verdict": a["verdict"], "severity": a.get("severity"),
                                   "reason": str(a.get("reason") or "")[:1200], "evidence": str(a.get("evidence") or "")[:400]}
                                  for i, a in zip(order, answers)]
    tmp = out_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=1))
    tmp.rename(out_path)
    return record["status"]


MERGE = caselib.ROOT / "skills" / "security-audit" / "unit-review" / "merge-units.cjs"


def skill_cell(result_path, case, opts, budget):
    cell = result_path.parent
    out = cell / f"check-skill.{caselib.model_tag(opts.model)}"
    if not (cell / "plan.json").is_file() or not (cell / "units").is_dir():
        return "skipped"
    scratch = Path(tempfile.mkdtemp(prefix="check-skill-", dir=audit.WS))
    try:
        (scratch / "cfg").mkdir()
        ws = caselib.make_workspace(case, scratch / "ws", only_base=True)
        merge = ["node", str(MERGE), "--plan", str(cell / "plan.json"), "--results", str(cell / "units"), "--out", str(scratch / "report"), "--repo", str(ws),
                 "--check-severity", opts.check_severity]
        one = subprocess.run(merge + ["--check-packets", str(scratch / "check")], capture_output=True, text=True)
        if one.returncode not in (0, 3):
            return f"merge exit {one.returncode}"
        packets = sorted((scratch / "check").glob("check-*.md"))
        key = hashlib.sha256("\0".join([str(CHECK_VERSION), opts.effort or ""] + [q.read_text() for q in packets]).encode()).hexdigest()[:24]
        if caselib.cell_cached(out / "summary.json", key, opts.model):
            return "cached"
        if not budget.take(len(packets)):
            return "over --max-sessions"
        shutil.rmtree(out, ignore_errors=True)
        (out / "verdicts").mkdir(parents=True)
        sessions, tokens = [], {}
        for packet in packets:
            rec = runner.run_with_retry(packet.read_text(), ws, scratch / "cfg", opts.model, ["--tools", audit.READ_TOOLS, "--disable-slash-commands"],
                                        scratch / f"{packet.stem}.jsonl", opts.timeout, effort=opts.effort)
            sessions.append(rec["status"])
            for k, v in (rec.get("tokens") or {}).items():
                tokens[k] = tokens.get(k, 0) + (v or 0)
            if rec["status"] == "ok":
                (out / "verdicts" / f"{packet.stem}.txt").write_text(rec.get("text") or "")
        two = subprocess.run(merge + ["--verdicts", str(out / "verdicts")], capture_output=True, text=True)
        if two.returncode not in (0, 3):
            return f"merge exit {two.returncode}"
        shutil.copytree(scratch / "check", out / "check")
        shutil.copytree(scratch / "report", out / "report")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    merged = json.loads((out / "report" / "findings.json").read_text())
    # The verdicts of `run` for the same cell and the same checker, by the file and the title of the finding.
    same = both = 0
    try:
        bench = json.loads(record_path(cell, opts.model).read_text())
        stored = audit.cell_row(result_path).get("findings") or []
        mine = {(f["file"], f["title"].lower()): (f.get("check") or {}).get("verdict") for f in merged["findings"]}
        for v in bench.get("verdicts") or []:
            f = stored[v["index"]]
            got = mine.get((str(f.get("file") or "").removeprefix("./"), str(f.get("title") or "").lower()))
            if got:
                both += 1
                same += got == v["verdict"]
    except (OSError, ValueError, KeyError, IndexError):
        pass
    record = {"key": key, "model": opts.model, "status": "ok" if all(x == "ok" for x in sessions) else "session-failed", "effort": opts.effort,
              "findings": merged["summary"]["findings"], "prompts": len(packets), "sessions": sessions, "tokens": tokens,
              "second_check": merged["summary"].get("second_check"), "same_as_run": same, "in_both": both, "log": one.stderr + two.stderr}
    tmp = out / "summary.tmp"
    tmp.write_text(json.dumps(record, indent=1))
    tmp.rename(out / "summary.json")
    return record["status"]


class Budget:
    """The number of sessions that one command can start."""

    def __init__(self, left):
        self.left, self.lock = left, threading.Lock()

    def take(self, n):
        with self.lock:
            if n > self.left:
                return False
            self.left -= n
            return True


def cmd_skill(opts):
    if not opts.model:
        sys.exit("set --model, BENCH_JUDGE_MODEL or BENCH_MODEL")
    if not opts.ids:
        sys.exit("give --ids: this command is for a small number of cells")
    runner.become_subreaper()
    audit.WS.mkdir(parents=True, exist_ok=True)
    todo = [(path, case) for _, path, case in cells_of(opts)]
    budget = Budget(opts.max_sessions)
    print(f"{len(todo)} cells, at most {opts.max_sessions} sessions, model {opts.model}", flush=True)
    failed = 0
    with ThreadPoolExecutor(opts.concurrency) as pool:
        futures = {pool.submit(skill_cell, path, case, opts, budget): path for path, case in todo}
        for fut in as_completed(futures):
            try:
                status = fut.result()
            except Exception as e:
                status = f"harness-error: {type(e).__name__}: {e}"[:200]
            failed += status.startswith(("harness-error", "merge exit"))
            print(f"{futures[fut].parent}: {status}", flush=True)
    rows = []
    for path, _case in todo:
        cell = path.parent
        try:
            rec = json.loads((cell / f"check-skill.{caselib.model_tag(opts.model)}" / "summary.json").read_text())
        except (OSError, ValueError):
            continue
        sc = rec.get("second_check") or {}
        rows.append([cell.parent.parent.name, cell.parent.name, cell.name, rec["findings"], rec["prompts"], " ".join(rec["sessions"]) or "-",
                     sc.get("checked", 0), sc.get("confirmed", 0), sc.get("refuted", 0), sc.get("unclear", 0), sc.get("missing", 0),
                     f"{rec['same_as_run']} / {rec['in_both']}"])
    print(report.table(rows, ["run", "tree", "rep", "findings", "prompts", "sessions", "checked", "confirmed", "refuted", "unclear", "no verdict",
                              "same verdict as `run` / findings in both"]))
    print(f"checked: the findings of severity {opts.check_severity} or above. no verdict: a finding that the reply of the checker does not hold under its id of the report. "
          "same verdict as `run`: the findings that `check.py run` also checked with this model, and how many have the same verdict there.")
    if failed:
        sys.exit(f"{failed} cells have a harness error")


def cells_of(opts):
    cases = {c["id"]: c for c in caselib.load_cases(opts.cases, None)}
    for run in audit.run_dirs(opts.runs):
        for path in sorted(run.glob("*/r*/result.json")):
            rep = int(path.parent.name[1:])
            # `--rep N` selects that repetition also when it is above the default of `--reps`.
            if (rep != opts.rep if opts.rep else rep > opts.reps) or (opts.ids and path.parent.parent.name not in opts.ids):
                continue
            result = json.loads(path.read_text())
            if result.get("status") == "ok" and result.get("findings") and result.get("case") in cases:
                yield run, path, cases[result["case"]]


def cmd_run(opts):
    if not opts.model:
        sys.exit("set --model, BENCH_JUDGE_MODEL or BENCH_MODEL")
    runner.become_subreaper()
    opts.instructions = Path(opts.instructions).read_text()
    audit.WS.mkdir(parents=True, exist_ok=True)
    todo = [(path, case) for _, path, case in cells_of(opts)]
    print(f"{len(todo)} cells with findings, at most {opts.per_cell} + 1 findings for each, model {opts.model}", flush=True)
    if len(todo) > opts.max_sessions:
        sys.exit(f"{len(todo)} is over --max-sessions {opts.max_sessions}")
    counts, t0 = {}, time.time()
    with ThreadPoolExecutor(opts.concurrency) as pool:
        futures = {pool.submit(check_cell, path, case, opts): path for path, case in todo}
        for fut in as_completed(futures):
            try:
                status = fut.result()
            except Exception as e:
                status = f"harness-error: {type(e).__name__}: {e}"[:200]
            counts[status] = counts.get(status, 0) + 1
            # One line for each cell that had a session, so that the log shows that the run is alive.
            if status not in ("cached", "skipped"):
                print(f"[{sum(counts.values())}/{len(todo)}] {futures[fut].parent}: {status}", flush=True)
    print(f"done in {time.time() - t0:.0f}s: {json.dumps(counts, sort_keys=True)}", flush=True)


def share(part, whole):
    return f"{100 * part / whole:.0f}% ({part} / {whole})" if whole else "-"


def spread(per_tree, draws=2000):
    """5th and 95th percentile of the mean over cells, when the trees are drawn again with replacement."""
    trees = sorted(per_tree)
    if len(trees) < 2:
        return "-"
    rng = random.Random(0)
    means = []
    for _ in range(draws):
        values = [x for t in rng.choices(trees, k=len(trees)) for x in per_tree[t]]
        means.append(sum(values) / len(values))
    means.sort()
    return f"{means[int(0.05 * draws)]:.1f} to {means[int(0.95 * draws)]:.1f}"


def cmd_table(opts):
    if not opts.model:
        sys.exit("set --model, BENCH_JUDGE_MODEL or BENCH_MODEL: the checker whose records the tables show")
    summary, by_group, severity_rows, cell_rows, spread_rows = [], [], [], [], []
    kind_rows = []
    for run in audit.run_dirs(opts.runs):
        cells = with_findings = bad = 0
        total = dict.fromkeys(GROUPS, 0)                       # findings of the checked cells, the known one not counted
        seen = {g: dict.fromkeys(VERDICTS, 0) for g in GROUPS}
        known = dict.fromkeys(VERDICTS, 0)
        estimate = dict.fromkeys(VERDICTS, 0.0)
        serious = 0.0                                          # estimate: confirmed, and high or critical for the checker
        moved = {"lower": 0, "same": 0, "higher": 0}
        per_tree = {verdict: {} for verdict in VERDICTS}       # tree -> the estimate of each of its cells
        kinds = {}                                             # kind of file -> findings, and the verdicts on them
        for _, path, _ in cells_of(argparse.Namespace(**{**vars(opts), "runs": [run.name]})):
            with_findings += 1
            findings = json.loads(path.read_text())["findings"]
            try:
                rec = json.loads(record_path(path.parent, opts.model).read_text())
            except (OSError, ValueError):
                continue
            if rec.get("status") != "ok":
                bad += 1
                continue
            cells += 1
            got = {g: [] for g in GROUPS}
            before = dict(estimate)
            kind_of = [caselib.path_kind(f.get("file") or "") or "other files" for f in findings]
            for kind in kind_of:
                kinds.setdefault(kind, {"findings": 0, **dict.fromkeys(VERDICTS, 0)})["findings"] += 1
            for v in rec["verdicts"]:
                finding = findings[v["index"]]
                kinds[kind_of[v["index"]]][v["verdict"]] += 1
                if v["index"] == rec["known"]:
                    known[v["verdict"]] += 1
                    estimate[v["verdict"]] += 1
                    serious += v["verdict"] == "confirmed" and RANK.get(v.get("severity"), 3) <= 1
                    continue
                got[group_of(finding)].append(v)
                seen[group_of(finding)][v["verdict"]] += 1
                if v["verdict"] == "confirmed" and v.get("severity") in RANK and str(finding.get("severity")).lower() in RANK:
                    delta = RANK[v["severity"]] - RANK[str(finding["severity"]).lower()]
                    moved["lower" if delta > 0 else "higher" if delta < 0 else "same"] += 1
            for g in GROUPS:
                size = rec["group_sizes"][g]
                total[g] += size
                for verdict in VERDICTS:
                    if got[g]:
                        estimate[verdict] += size * sum(v["verdict"] == verdict for v in got[g]) / len(got[g])
                if got[g]:
                    serious += size * sum(v["verdict"] == "confirmed" and RANK.get(v.get("severity"), 3) <= 1 for v in got[g]) / len(got[g])
            for verdict in VERDICTS:
                per_tree[verdict].setdefault(path.parent.parent.name, []).append(estimate[verdict] - before[verdict])
            if opts.cells:
                cell_rows.append([run.name, path.parent.parent.name, len(findings), len(rec["verdicts"]),
                                  " ".join(f"{v['verdict'][:4]}{'*' if v['index'] == rec['known'] else ''}" for v in rec["verdicts"])])
        checked = {g: sum(seen[g].values()) for g in GROUPS}
        all_seen = {verdict: sum(seen[g][verdict] for g in GROUPS) for verdict in VERDICTS}
        n = max(cells, 1)
        summary.append([run.name, f"{cells} / {with_findings}", bad, f"{(sum(total.values()) + sum(known.values())) / n:.1f}",
                        sum(checked.values()), share(all_seen["confirmed"], sum(checked.values())),
                        share(all_seen["refuted"], sum(checked.values())), share(all_seen["unclear"], sum(checked.values())),
                        f"{estimate['confirmed'] / n:.1f}", f"{serious / n:.1f}", f"{estimate['refuted'] / n:.1f}",
                        f"{estimate['unclear'] / n:.1f}", share(known["confirmed"], sum(known.values()))])
        spread_rows.append([run.name, len(per_tree["confirmed"]), *(spread(per_tree[verdict]) for verdict in VERDICTS)])
        for g in GROUPS:
            by_group.append([run.name, g, total[g], checked[g], share(seen[g]["confirmed"], checked[g]),
                             share(seen[g]["refuted"], checked[g]), share(seen[g]["unclear"], checked[g])])
        for kind, row in sorted(kinds.items(), key=lambda item: -item[1]["findings"]):
            done = sum(row[verdict] for verdict in VERDICTS)
            kind_rows.append([run.name, kind, row["findings"], done, *(share(row[verdict], done) for verdict in VERDICTS)])
        severity_rows.append([run.name, sum(moved.values()), share(moved["lower"], sum(moved.values())),
                              share(moved["same"], sum(moved.values())), share(moved["higher"], sum(moved.values()))])
    print(f"checker: {opts.model}\n")
    print(report.table(summary, ["run", "cells checked / with findings", "check failed", "findings / audit", "other findings checked",
                                 "confirmed", "refuted", "unclear", "est. confirmed / audit", "est. confirmed and serious / audit",
                                 "est. refuted / audit", "est. unclear / audit", "known defect confirmed"]))
    print("other findings: all findings but the one that the judge graded `full`. est.: the sample of each severity group, weighted "
          "by the size of the group, plus the known defect. serious: the checker rates it high or critical. known defect confirmed: "
          "the checker's verdict on the finding that the judge graded `full`; a value below 100% is the rate of wrong `refuted` "
          "or `unclear` verdicts on defects that are there.\n")
    print(report.table(spread_rows, ["run", "trees", "est. confirmed / audit, range", "est. refuted / audit, range", "est. unclear / audit, range"]))
    print("range: the 5th and the 95th percentile of the estimate when the trees are drawn again with replacement (2,000 draws). "
          "Two runs whose ranges overlap much are not shown to differ.\n")
    print(report.table(by_group, ["run", "reviewer's severity", "findings", "checked", "confirmed", "refuted", "unclear"]))
    print()
    print(report.table(severity_rows, ["run", "confirmed with both severities", "checker lower", "same", "checker higher"]))
    if opts.kinds:
        print()
        print(report.table(kind_rows, ["run", "kind of file", "findings", "checked", *VERDICTS]))
        print("kind of file: a text file that steers a pipeline, an agent, or the install of dependencies has the kind of its "
              "path rule. The known defect is counted here.")
    if opts.cells:
        print()
        print(report.table(cell_rows, ["run", "target", "findings", "checked", "verdicts (* = the known defect)"]))


def cmd_agree(opts):
    """Two checker models on the same findings: the cross table of their verdicts."""
    first, second = opts.models
    rows, known_rows = [], []
    for run in audit.run_dirs(opts.runs):
        cross = {(a, b): 0 for a in VERDICTS for b in VERDICTS}
        known = dict(cross)
        for _, path, _ in cells_of(argparse.Namespace(**{**vars(opts), "runs": [run.name]})):
            try:
                recs = [json.loads(record_path(path.parent, m).read_text()) for m in (first, second)]
            except (OSError, ValueError):
                continue
            if any(r.get("status") != "ok" for r in recs):
                continue
            answers = [{v["index"]: v["verdict"] for v in r["verdicts"]} for r in recs]
            for index in sorted(set(answers[0]) & set(answers[1])):
                (known if index == recs[0]["known"] else cross)[answers[0][index], answers[1][index]] += 1
        for table, out in ((cross, rows), (known, known_rows)):
            n = sum(table.values())
            same = sum(table[v, v] for v in VERDICTS)
            out.append([run.name, n, share(same, n), share(table["confirmed", "confirmed"], n),
                        table["confirmed", "refuted"] + table["refuted", "confirmed"],
                        table["refuted", "refuted"], share(n - table["confirmed", "confirmed"], n),
                        " ".join(f"{a[:4]}/{b[:4]}={table[a, b]}" for a in VERDICTS for b in VERDICTS if table[a, b])])
    header = ["run", "findings with two verdicts", "same verdict", "confirmed by both", "one confirmed, one refuted",
              "refuted by both", "not confirmed by both", f"all pairs ({first} / {second})"]
    print("other findings\n" + report.table(rows, header))
    print("\nthe known defect\n" + report.table(known_rows, header))


CONFIDENCE = {"high": 0, "medium": 1, "low": 2}
# The rules that `order` compares. Each gives the sort key of a finding from the ranks of its severity and confidence.
ORDERS = (("severity, then confidence (the merge)", lambda s, c: (s, c)),
          ("severity", lambda s, c: (s,)),
          ("confidence, then severity", lambda s, c: (c, s)),
          ("the order of the units", lambda s, c: ()))


def cmd_order(opts):
    """Where is the known defect in the list of an audit, and how much of the start of the list does the checker confirm?"""
    sev = lambda f: RANK.get(str(f.get("severity")).lower(), 3)
    conf = lambda f: CONFIDENCE.get(str(f.get("confidence")).lower(), 2)
    rows, tiers = [], []
    for run in audit.run_dirs(opts.runs):
        cells = []
        for _, path, _ in cells_of(argparse.Namespace(**{**vars(opts), "runs": [run.name]})):
            findings = json.loads(path.read_text())["findings"]
            try:
                grades = [v["verdict"] for v in json.loads((path.parent / "judge.json").read_text())["verdicts"]]
            except (OSError, ValueError, KeyError):
                continue
            if len(grades) != len(findings):
                continue
            answers = {}
            if opts.model:
                try:
                    rec = json.loads(record_path(path.parent, opts.model).read_text())
                    if rec.get("status") == "ok":
                        answers = {v["index"]: v["verdict"] for v in rec["verdicts"]}
                except (OSError, ValueError):
                    pass
            cells.append((findings, grades, answers))
        for label, rule in ORDERS:
            places, checked, confirmed = [], 0, 0
            for findings, grades, answers in cells:
                # A tie keeps the order of the merge script: the file, then the line. The last rule keeps the stored order.
                tie = (lambda i: (str(findings[i].get("file")), findings[i].get("line") or 0)) if label != ORDERS[-1][0] else (lambda i: i)
                order = sorted(range(len(findings)), key=lambda i: (rule(sev(findings[i]), conf(findings[i])), tie(i)))
                if "full" in grades:
                    places.append(order.index(grades.index("full")) + 1)
                first = [i for i in order[:opts.first] if grades[i] != "full" and i in answers]
                checked += len(first)
                confirmed += sum(answers[i] == "confirmed" for i in first)
            places.sort()
            rows.append([run.name, label, len(cells), len(places), places[len(places) // 2] if places else "-",
                         *(share(sum(p <= n for p in places), len(places)) for n in (1, 3, 5, 10)), share(confirmed, checked)])
        tier = {}
        for findings, grades, answers in cells:
            for i, f in enumerate(findings):
                t = tier.setdefault((sev(f), conf(f)), [0, 0, 0, 0])
                t[0] += 1
                t[1] += grades[i] == "full"
                if grades[i] != "full" and i in answers:
                    t[2] += 1
                    t[3] += answers[i] == "confirmed"
        names = lambda ranks: {v: k for k, v in ranks.items()}
        tiers += [[run.name, names(RANK)[s], names(CONFIDENCE)[c], n, share(known, n), share(ok, seen)]
                  for (s, c), (n, known, seen, ok) in sorted(tier.items())]
    print(f"checker: {opts.model or 'none'}\n")
    print(report.table(rows, ["run", "order rule", "cells", "known defect found", "median place", "place 1", "in the first 3",
                              "in the first 5", "in the first 10", f"other findings in the first {opts.first}: checked, confirmed"]))
    print("place: the position of the finding that the judge graded `full` in the list of its audit under the rule. "
          "the order of the units: the order in which the bench stores the findings. the last column: the findings in the first "
          "places that are not the known defect and that the sample of `check.py run` holds, and the share that the checker confirmed.\n")
    print(report.table(tiers, ["run", "severity", "confidence", "findings", "the known defect", "other findings: checked, confirmed"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    t = sub.add_parser("table")
    a = sub.add_parser("agree")
    a.add_argument("--models", nargs=2, required=True, help="the two checker models")
    o = sub.add_parser("order")
    o.add_argument("--first", type=int, default=5, help="the number of first places for the checked share")
    k = sub.add_parser("skill")
    k.add_argument("--check-severity", default="high", help="the lowest severity that the merge sends to the check")
    k.add_argument("--effort")
    k.add_argument("--concurrency", type=int, default=3)
    k.add_argument("--timeout", type=int, default=1800)
    k.add_argument("--max-sessions", type=int, default=12)
    for parser in (r, t, a, o, k):
        parser.add_argument("runs", nargs="+")
    for parser in (r, t, o, k):
        parser.add_argument("--model", default=os.environ.get("BENCH_JUDGE_MODEL") or os.environ.get("BENCH_MODEL"),
                            help="the checker model")
    for parser in (r, t, a, o, k):
        parser.add_argument("--cases", default=str(caselib.CASES))
        parser.add_argument("--ids", nargs="*", help="advisory groups")
        parser.add_argument("--reps", type=int, default=1, help="the repetitions up to this number")
        parser.add_argument("--rep", type=int, help="this repetition only")
    r.add_argument("--per-cell", type=int, default=9, help="findings of one cell to check, the known defect not counted")
    r.add_argument("--instructions", default=str(INSTRUCTIONS))
    r.add_argument("--effort")
    r.add_argument("--concurrency", type=int, default=6)
    r.add_argument("--timeout", type=int, default=1800)
    r.add_argument("--max-sessions", type=int, default=60)
    t.add_argument("--cells", action="store_true", help="one row for each cell")
    t.add_argument("--kinds", action="store_true", help="a table by the kind of the file of a finding")
    opts = ap.parse_args()
    {"run": cmd_run, "table": cmd_table, "agree": cmd_agree, "order": cmd_order, "skill": cmd_skill}[opts.command](opts)


if __name__ == "__main__":
    main()
