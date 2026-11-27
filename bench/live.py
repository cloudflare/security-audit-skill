#!/usr/bin/env python3
"""Check the serious findings of audit runs again at the head of the upstream repository.

  live.py run <arm>@<hash> [...] [--split dev] [--ids ...] [--reps 2] [--min-severity high] [--refresh]
  live.py table <arm>@<hash> [...] [--models A B] [--markdown FILE]
  live.py run|table <arm>@<hash> [...] --source diff [--kinds ...] [--confirmed]

An audit of the bench reads the tree of an advisory before its fix, so a
finding can be a defect that the maintainers corrected a long time ago. This
script takes the findings at or over `--min-severity` from the named runs,
joins the findings of the repetitions that name the same place, and gives them
to read-only sessions in a tree of the upstream default branch as it is now,
with `unit-review/verify.md`. Each finding gets a verdict: confirmed (the
defect is in the code now), refuted (it was never there, or it is corrected),
or unclear.

The control: the finding that the judge graded `full` states the weakness of
the advisory, and upstream has a fix for it. The checker gets it with the
others and does not know which one it is. The share of these that the checker
confirms at the head is the rate of wrong `confirmed` verdicts (or, sometimes,
a fix that is not complete or is not on the default branch).

A finding whose file is not in the tree of the head gets no session: the code
moved or is gone, and the table counts it as `absent`.

When `check.py` has a record for the cell of a finding, `table` also shows the
verdict in the audited tree against the verdict at the head: a finding that is
confirmed there and refuted here was a defect that the code no longer has.

`--source diff` takes the findings of diff-review runs in place of audit
runs. A target is then an advisory group: the findings of the reviews of all
its cases that name the same place are one row. The control is larger: the
finding that states the known weakness, and each finding that a later
upstream commit fixed (later.py). `--confirmed` takes only the other findings
that the second check of the run confirmed (verify.py), which are the findings
that can stop a merge with the two-step gate. The default record directory is
`diff`, and the default lowest severity is `medium`.

`--reviewed-only` is for the runs of an incremental audit (arm `next`): it
takes only the findings of the units that the audit reviewed, not the ones
that it carried over. Such a cell read the tree after the fix commit of the
advisory. A control finding there says that the fix is not complete, so
`confirmed` at the head agrees with the reviewer: the weakness, or a part of
it, is in the code now.

The record of a target is <work>/live/<name>/<target>.<model>.json, so two
checker models can check the same findings. `table --models A B` lists the
findings that each of the models confirmed. The list is a set of source
claims for a person to read. The script sends nothing to a project.
"""
import argparse
import gzip
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import audit
import caselib
import check
import later
import report
import runner

LIVE = caselib.WORK / "live"
LIVE_VERSION = 1
SAME_PLACE = 3          # two findings in one file whose lines are this near are one row
NOTE = ("The findings come from an audit of the directory `{scope}` at an earlier commit of this repository. The repository "
        "is now at a later commit: a line number can be different, and the maintainers can have corrected a defect. Check "
        "each finding against the code as it is now. When the code that a finding names is not there now, or the control "
        "is there now, the verdict is `refuted`, and the reason says which of the two it is.")
NOTE_DIFF = ("The findings come from reviews of changes to this repository at earlier commits. The repository is now at a "
             "later commit: a line number can be different, and the maintainers can have corrected a defect. Check each "
             "finding against the code as it is now. When the code that a finding names is not there now, or the control "
             "is there now, the verdict is `refuted`, and the reason says which of the two it is.")

_guard = threading.Lock()
_locks = {}


def _lock(key):
    with _guard:
        return _locks.setdefault(key, threading.Lock())


def _line(finding):
    try:
        return int(finding.get("line"))
    except (TypeError, ValueError):
        return None


def same_place(a, b):
    if a.get("file") != b.get("file"):
        return False
    if a.get("title") == b.get("title"):
        return True
    la, lb = _line(a), _line(b)
    return la is not None and lb is not None and abs(la - lb) <= SAME_PLACE


def _grades(path, count):
    """The verdict of the judge for each finding of a cell, or None for each."""
    try:
        grades = [v["verdict"] for v in json.loads(path.read_text())["verdicts"]]
    except (OSError, ValueError, KeyError):
        grades = []
    return grades if len(grades) == count else [None] * count


def run_dirs(opts):
    return report.select_dirs(opts.runs) if opts.source == "diff" else audit.run_dirs(opts.runs)


def _add(entry, finding, source, known, **more):
    row = next((r for r in entry["rows"] if same_place(r["finding"], finding)), None)
    if row:
        row["sources"].append(source)
        row["known"] = row["known"] or known
    else:
        entry["rows"].append({"finding": {k: finding.get(k) for k in check.FINDING_FIELDS if finding.get(k) not in (None, "")},
                              "sources": [source], "known": known, **more})


def diff_candidates(opts):
    """The same for diff-review runs. A target is an advisory group. `trees` gives the reviewed tree of each case."""
    cases = {c["id"]: c for c in caselib.load_cases(opts.cases, opts.split)}
    floor = check.RANK[opts.min_severity]
    out = {}
    for run in run_dirs(opts):
        for path in sorted(run.glob("*/r*/result.json")):
            result = json.loads(path.read_text())
            case, rep = cases.get(result.get("case")), int(path.parent.name[1:])
            if not case or result.get("status") != "ok" or rep > opts.reps or (opts.ids and case["group"] not in opts.ids):
                continue
            if opts.kinds and case["kind"] not in opts.kinds:
                continue
            findings = result.get("findings") or []
            grades = _grades(path.parent / "judge.json", len(findings)) if case["kind"] in report.POSITIVE else [None] * len(findings)
            fixed = report.fixed_later(findings, path.parent) or [False] * len(findings)
            checked = {v["index"]: v["verdict"] for v in (report.read_check(path.parent, None) or {}).get("verdicts") or []}
            entry = out.setdefault(case["group"], {"case": case, "scope": ".", "note": NOTE_DIFF, "trees": {}, "rows": []})
            entry["trees"][case["id"]] = case["head"]
            for index, finding in enumerate(findings):
                known = grades[index] == "full" or fixed[index]
                if not finding.get("file"):
                    continue
                if not known and (check.RANK.get(str(finding.get("severity")).lower(), 9) > floor
                                  or (opts.confirmed and checked.get(index) != "confirmed")):
                    continue
                _add(entry, finding, f"{run.name}/{case['id']}/r{rep}#{index}", known, case=case["id"])
    return {target: entry for target, entry in out.items() if entry["rows"]}


def candidates(opts):
    """{target: {"case", "scope", "rows"}}. A row is one place: the first finding that names it, and each cell that reported it."""
    if opts.source == "diff":
        return diff_candidates(opts)
    cases = {c["id"]: c for c in caselib.load_cases(opts.cases, opts.split)}
    floor = check.RANK[opts.min_severity]
    out = {}
    for run in audit.run_dirs(opts.runs):
        for path in sorted(run.glob("*/r*/result.json")):
            target, rep = path.parent.parent.name, int(path.parent.name[1:])
            if rep > opts.reps or (opts.ids and target not in opts.ids):
                continue
            cell = audit.cell_row(path)
            if cell.get("status") != "ok" or cell.get("case") not in cases:
                continue
            findings = cell.get("findings") or []
            grades = _grades(path.parent / "judge.json", len(findings))
            entry = out.setdefault(target, {"case": cases[cell["case"]], "scope": (cell.get("scope") or {}).get("path") or ".",
                                            "trees": {}, "rows": []})
            # An incremental audit (arm `next`) read the tree after the commit of the case, not the tree before it.
            more = {}
            if cell.get("next"):
                entry["trees"][cell["case"]] = cases[cell["case"]]["head"]
                more = {"case": cell["case"]}
            reviewed = {u.get("id") for u in cell.get("units") or []}
            for index, (finding, grade) in enumerate(zip(findings, grades)):
                known = grade == "full"
                if not known and check.RANK.get(str(finding.get("severity")).lower(), 9) > floor:
                    continue
                if not finding.get("file"):
                    continue
                if opts.reviewed_only and finding.get("unit") not in reviewed:
                    continue
                _add(entry, finding, f"{run.name}/r{rep}#{index}", known, **more)
    return {target: entry for target, entry in out.items() if entry["rows"]}


def file_state(case, commit, path, tree=None):
    """`absent`, `same` (the content is that of the audited tree), or `changed`, for a file at the head commit."""
    d = caselib.repo_dir(case["repo"])
    now = caselib.git(["rev-parse", "--verify", "--quiet", f"{commit}:{path}"], cwd=d, check=False)
    if now.returncode != 0:
        return "absent"
    base, overlay_from, overlay_paths = caselib._spec(tree or case["base"])
    then = caselib.git(["rev-parse", "--verify", "--quiet", f"{overlay_from if path in overlay_paths else base}:{path}"],
                       cwd=d, check=False)
    return "same" if then.returncode == 0 and then.stdout.strip() == now.stdout.strip() else "changed"


def head_workspace(repo, commit, root):
    """A tree of the commit, made once and read by all sessions of the repository."""
    dest = root / f"{caselib.repo_dir(repo).name}@{commit[:12]}"
    with _lock(str(dest)):
        if not dest.exists():
            tmp = Path(tempfile.mkdtemp(prefix="head-", dir=root))
            caselib.materialize(repo, commit, tmp)
            caselib._strip_agent_files(tmp)
            caselib.git(["init", "--quiet", "."], cwd=tmp)
            try:
                tmp.rename(dest)
            except OSError:                                    # a second `live.py` process made the same tree
                if not dest.exists():
                    raise
                shutil.rmtree(tmp, ignore_errors=True)
    return dest


def record_path(opts, target, model):
    return LIVE / opts.name / f"{target}.{caselib.model_tag(model)}.json"


def check_target(target, entry, opts):
    """All sessions of one target. Returns the list of the session states."""
    case = entry["case"]
    commit = later.tip(case["repo"], opts.refresh)
    rows = entry["rows"]
    for row in rows:
        row["file_at_head"] = file_state(case, commit, row["finding"]["file"], entry.get("trees", {}).get(row.get("case")))
    order = lambda r: hashlib.sha256("\0".join(str(r["finding"].get(k)) for k in ("title", "file", "line")).encode()).hexdigest()
    present = sorted((r for r in rows if r["file_at_head"] != "absent"), key=order)
    out_path = record_path(opts, target, opts.model)
    try:
        old = json.loads(out_path.read_text())
        old = {b["key"]: b for b in old.get("batches", []) if b.get("status") == "ok" and caselib.record_model(old) == opts.model}
    except (OSError, ValueError):
        old = {}
    batches, states = [], []
    for start in range(0, len(present), opts.per_session):
        part = present[start:start + opts.per_session]
        listed = [{"id": f"F{n + 1}", **r["finding"]} for n, r in enumerate(part)]
        prompt = (f"{opts.instructions.strip()}\n\n{check.MARK}\n\n{entry.get('note') or NOTE.format(scope=entry['scope'])}\n\n"
                  f"{json.dumps(listed, indent=1)}\n")
        key = hashlib.sha256(f"{LIVE_VERSION}\0{commit}\0{prompt}".encode()).hexdigest()[:24]
        if key in old:
            batches.append(old[key])
            states.append("cached")
            continue
        scratch = Path(tempfile.mkdtemp(prefix="live-", dir=audit.WS))
        try:
            (scratch / "cfg").mkdir()
            ws = head_workspace(case["repo"], commit, opts.ws)
            rec = runner.run_with_retry(prompt, ws, scratch / "cfg", opts.model,
                                        ["--tools", audit.READ_TOOLS, "--disable-slash-commands"],
                                        scratch / "stream.jsonl", opts.timeout, effort=opts.effort)
            with open(scratch / "stream.jsonl", "rb") as src, \
                    gzip.open(out_path.with_suffix(f".{key}.stream.jsonl.gz"), "wb") as dst:
                shutil.copyfileobj(src, dst)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        batch = {"key": key, "status": rec["status"], "rows": part, "prompt_bytes": len(prompt.encode()),
                 **{k: rec.get(k) for k in ("wall_s", "turns", "tool_calls", "tokens", "cost_cli_usd", "error")
                    if rec.get(k) is not None}}
        if rec["status"] == "ok":
            answers = check.parse(rec.get("text") or "", len(part))
            if answers is None:
                batch["status"] = "invalid-output"
                batch["text"] = (rec.get("text") or "")[-2000:]
            else:
                batch["verdicts"] = [{"verdict": a["verdict"], "severity": a.get("severity"),
                                      "reason": str(a.get("reason") or "")[:1200], "evidence": str(a.get("evidence") or "")[:400]}
                                     for a in answers]
        batches.append(batch)
        states.append(batch["status"])
    record = {"model": opts.model, "target": target, "repo": case["repo"], "head": commit, "scope": entry["scope"],
              "runs": sorted({s.split("/")[0] for r in rows for s in r["sources"]}), "min_severity": opts.min_severity,
              "effort": opts.effort, "absent": [r for r in rows if r["file_at_head"] == "absent"], "batches": batches}
    tmp = out_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=1))
    tmp.rename(out_path)
    return states


def cmd_run(opts):
    if not opts.model:
        sys.exit("set --model, BENCH_JUDGE_MODEL or BENCH_MODEL")
    runner.become_subreaper()
    opts.instructions = Path(opts.instructions).read_text()
    opts.ws = LIVE / "ws"
    for d in (audit.WS, opts.ws, LIVE / opts.name):
        d.mkdir(parents=True, exist_ok=True)
    todo = candidates(opts)
    rows = sum(len(e["rows"]) for e in todo.values())
    sessions = sum(-(-len(e["rows"]) // opts.per_session) for e in todo.values())
    print(f"{len(todo)} targets, {rows} places, at most {sessions} sessions, model {opts.model}", flush=True)
    if sessions > opts.max_sessions:
        sys.exit(f"{sessions} is over --max-sessions {opts.max_sessions}")
    counts, t0 = {}, time.time()
    with ThreadPoolExecutor(opts.concurrency) as pool:
        futures = {pool.submit(check_target, target, entry, opts): target for target, entry in sorted(todo.items())}
        for fut in as_completed(futures):
            try:
                states = fut.result()
            except Exception as e:
                states = [f"harness-error: {type(e).__name__}: {e}"[:200]]
            for state in states:
                counts[state] = counts.get(state, 0) + 1
            if any(s not in ("cached", "ok") for s in states):
                print(f"{futures[fut]}: {' '.join(states)}", flush=True)
    if not opts.keep_ws:
        shutil.rmtree(opts.ws, ignore_errors=True)
    print(f"done in {time.time() - t0:.0f}s: {json.dumps(counts, sort_keys=True)}", flush=True)


def place(finding):
    return f"{finding.get('file')}:{finding.get('line')}" if finding.get("line") not in (None, "") else str(finding.get("file"))


def load(opts, models):
    """{(target, title, file, line): {"row", "repo", "head", "answers": {model: verdict record}}} for the targets of the runs."""
    wanted = set(candidates(opts))
    places, absent, bad, tokens = {}, 0, 0, {m: {} for m in models}
    for model in models:
        for target in sorted(wanted):
            try:
                rec = json.loads(record_path(opts, target, model).read_text())
            except (OSError, ValueError):
                continue
            if model == models[0]:
                absent += len(rec.get("absent") or [])
            for batch in rec["batches"]:
                for k, v in (batch.get("tokens") or {}).items():
                    if isinstance(v, (int, float)):
                        tokens[model][k] = tokens[model].get(k, 0) + v
                if batch.get("status") != "ok":
                    bad += 1
                    continue
                for row, answer in zip(batch["rows"], batch["verdicts"]):
                    f = row["finding"]
                    item = places.setdefault((target, f.get("title"), f.get("file"), f.get("line")),
                                             {"row": row, "target": target, "repo": rec["repo"], "head": rec["head"], "answers": {}})
                    item["answers"][model] = answer
    return places, absent, bad, tokens


def audited(opts, item, model):
    """The verdict of the second check for a place in the tree that the run read: one of its verdicts, `differ`, or None."""
    runs = {run.name: run for run in run_dirs(opts)}
    seen = set()
    for source in item["row"]["sources"]:
        cell, _, index = source.partition("#")
        name, _, rest = cell.partition("/")
        try:
            if opts.source == "diff":
                rec = report.read_check(runs[name] / rest, None) or {}
            else:
                rec = json.loads(check.record_path(runs[name] / item["target"] / rest, model).read_text())
        except (OSError, ValueError, KeyError):
            continue
        if rec.get("status") == "ok":
            seen |= {v["verdict"] for v in rec.get("verdicts") or [] if v.get("index") == int(index)}
    return None if not seen else seen.pop() if len(seen) == 1 else "differ"


def cmd_table(opts):
    models = opts.models or [opts.model]
    if not models[0]:
        sys.exit("set --models, --model, BENCH_JUDGE_MODEL or BENCH_MODEL: the checkers whose records the tables show")
    places, absent, bad, tokens = load(opts, models)
    without = [m for m in models if not any(m in p["answers"] for p in places.values())]
    if places and without:
        sys.exit(f"no record of the checker {', '.join(without)} for these runs: run `live.py run ... --model <checker>` first")
    items = [p for p in places.values() if all(m in p["answers"] for m in models)]
    agreed = lambda p: (lambda vs: vs.pop() if len(vs) == 1 else "mixed")({p["answers"][m]["verdict"] for m in models})
    rows = []
    for label, part in (("other findings", [p for p in items if not p["row"]["known"]]),
                        ("the known weakness (control)", [p for p in items if p["row"]["known"]])):
        n = len(part)
        count = lambda verdict, state=None: sum(agreed(p) == verdict and state in (None, p["row"]["file_at_head"]) for p in part)
        rows.append([label, n, check.share(count("confirmed"), n), check.share(count("refuted"), n),
                     check.share(count("unclear"), n), check.share(count("mixed"), n),
                     check.share(count("confirmed", "same"), sum(p["row"]["file_at_head"] == "same" for p in part)),
                     check.share(count("confirmed", "changed"), sum(p["row"]["file_at_head"] == "changed" for p in part))])
    print(f"checkers: {', '.join(models)}; targets with a record: {len({p['target'] for p in items})}; "
          f"places whose file is absent at the head: {absent}; sessions without a usable reply: {bad}\n")
    print(report.table(rows, ["findings", "places checked", "confirmed", "refuted", "unclear", "checkers differ",
                              "confirmed, file not changed", "confirmed, file changed"]))
    print("a place: the findings of all repetitions that name the same file and line (within "
          f"{SAME_PLACE} lines) or the same file and title. confirmed, refuted, unclear: the verdict of each checker. "
          "the control: upstream has a fix for the known weakness (with `--source diff` also for each finding that a later commit "
          "fixed), so `confirmed` there is a wrong verdict or a fix that is not complete.\n")
    # A `refuted` at the head is a defect that the maintainers corrected, or a finding that was wrong. The check in the
    # audited tree says which, for the findings that were in its sample.
    then = {id(p): audited(opts, p, models[0]) for p in items if not p["row"]["known"]}
    if any(then.values()):
        heads = ["confirmed", "refuted", "unclear", "mixed"]
        cols = ["confirmed", "refuted", "unclear", "differ", None]
        print(report.table([[label] + [sum(agreed(p) == label and then[id(p)] == col for p in items if id(p) in then) for col in cols]
                            for label in heads if any(agreed(p) == label for p in items if id(p) in then)],
                           ["at the head", "audited tree: confirmed", "refuted", "unclear", "repetitions differ", "not in the sample"]))
        print(f"other findings only. audited tree: the verdict of the second check of the run (`check.py`, checker {models[0]}; "
              "with `--source diff`, `verify.py`) for the same finding in the tree that the run read. `refuted` at the head and `confirmed` in the audited tree: the defect was there, and the code "
              "changed.\n")
    for model in models:
        print(f"tokens {model}: {json.dumps(tokens[model], sort_keys=True)}")
    # The order: the severity that every checker gives at least, then the highest severity of a checker, then the places that
    # more cells report, then the files that did not change since the audited commit.
    ranks = lambda p: [check.RANK.get(p["answers"][m].get("severity"), 3) for m in models]
    floor = lambda p: {v: k for k, v in check.RANK.items()}[max(ranks(p))]
    order = lambda p: (max(ranks(p)), min(ranks(p)), -len(p["row"]["sources"]), p["row"]["file_at_head"] != "same",
                       p["repo"], str(p["row"]["finding"].get("file")))
    live = sorted((p for p in items if not p["row"]["known"] and agreed(p) == "confirmed"), key=order)
    # The control places that every checker confirms: upstream has a fix, and the checkers say that the defect is in the code
    # at the head. A fix that is not complete, or a wrong verdict: a person reads these first.
    control = sorted((p for p in items if p["row"]["known"] and agreed(p) == "confirmed"), key=order)
    heads = ["#", "repository", "head", "all checkers at least", "checker severity", "reports", "file", "place", "title"]
    line = lambda i, p: [i, p["repo"], p["head"][:10], floor(p), " / ".join(str(p["answers"][m].get("severity")) for m in models),
                         len(p["row"]["sources"]), p["row"]["file_at_head"], place(p["row"]["finding"])[:70],
                         str(p["row"]["finding"].get("title"))[:90]]
    print()
    print(report.table([line(i, p) for i, p in enumerate(live, 1)], heads))
    if control:
        print("\nthe known weakness (control), confirmed at the head:")
        print(report.table([line(f"C{i}", p) for i, p in enumerate(control, 1)], heads))
    if opts.markdown:
        lines = [f"# Findings that are confirmed at the head of the upstream default branch\n",
                 f"Checkers: {', '.join(models)}. Runs: {', '.join(r.name for r in run_dirs(opts))}. "
                 f"{len(live)} places" + (f", and {len(control)} places of the control (the last part of this file)" if control else "") +
                 ". Each entry is a source claim: no code was executed. Nothing was sent to a project.\n"]
        cell = lambda text: str(text).replace("|", "\\|").replace("\n", " ")
        index = lambda part, tag: [
            "| # | repository | all checkers at least | reviewer | reports | file | place | title |",
            "|---|------------|-----------------------|----------|---------|------|-------|-------|"] + [
            f"| {tag}{i} | {p['repo']} | {floor(p)} | {p['row']['finding'].get('severity')} | {len(p['row']['sources'])} | "
            f"{p['row']['file_at_head']} | `{cell(place(p['row']['finding']))}` | {cell(p['row']['finding'].get('title'))} |"
            for i, p in enumerate(part, 1)] + [""]
        lines += ["The order: the severity that every checker gives at least, then the highest severity of a checker, then the number of "
                  "cells that report the place, then the files that did not change since the audited commit.\n"]
        lines += index(live, "")
        if control:
            lines += ["## The known weakness (control), confirmed at the head\n",
                      "Upstream has a fix for each of these weaknesses. Each checker says that the defect is in the code at the head: "
                      "the fix is not complete, or the verdict is wrong. The entries are at the end of this file.\n"]
            lines += index(control, "C")
        for tag, i, p in [("", i, p) for i, p in enumerate(live, 1)] + [("C", i, p) for i, p in enumerate(control, 1)]:
            f = p["row"]["finding"]
            lines += [f"## {tag}{i}. {p['repo']}: {f.get('title')}\n",
                      f"- Place: `{place(f)}` at head `{p['head']}` (file {p['row']['file_at_head']} since the audited commit)",
                      f"- Severity: reviewer {f.get('severity')}; " +
                      "; ".join(f"checker {m} {p['answers'][m].get('severity')}" for m in models),
                      f"- Reported by: {', '.join(p['row']['sources'])} (target {p['target']})"]
            lines += [f"- {label}: {f[k]}" for k, label in (("category", "Class"), ("attacker", "Attacker"), ("path", "Path"),
                                                            ("missing_control", "Missing control"), ("impact", "Impact")) if f.get(k)]
            lines += [f"- Checker {m}: {p['answers'][m].get('reason')} (`{p['answers'][m].get('evidence')}`)" for m in models]
            lines.append("")
        Path(opts.markdown).write_text("\n".join(lines))
        print(f"\nwrote {opts.markdown}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    t = sub.add_parser("table")
    for parser in (r, t):
        parser.add_argument("runs", nargs="+")
        parser.add_argument("--model", default=os.environ.get("BENCH_JUDGE_MODEL") or os.environ.get("BENCH_MODEL"),
                            help="the checker model")
        parser.add_argument("--cases", default=str(caselib.CASES))
        parser.add_argument("--split", choices=["dev", "test"])
        parser.add_argument("--ids", nargs="*", help="advisory groups")
        parser.add_argument("--reps", type=int, default=2, help="the repetitions up to this number")
        parser.add_argument("--min-severity", choices=["critical", "high", "medium", "low"],
                            help="the lowest severity of the reviewer that is checked (default: high; medium with --source diff)")
        parser.add_argument("--name", help="the directory of the records below <work>/live (default: head; diff with --source diff)")
        parser.add_argument("--source", choices=["audit", "diff"], default="audit", help="the runs are audit runs or diff-review runs")
        parser.add_argument("--kinds", nargs="*", help="with --source diff: only the cases of these kinds")
        parser.add_argument("--reviewed-only", action="store_true",
                            help="audit runs: only the findings of the units that the cell reviewed (for an incremental audit: "
                                 "not the findings that it carried over)")
        parser.add_argument("--confirmed", action="store_true",
                            help="with --source diff: of the findings without evidence, only those that the second check confirmed")
    r.add_argument("--per-session", type=int, default=10, help="findings in one session")
    r.add_argument("--instructions", default=str(check.INSTRUCTIONS))
    r.add_argument("--effort")
    r.add_argument("--refresh", action="store_true", help="fetch the upstream default branch again")
    r.add_argument("--keep-ws", action="store_true", help="keep the trees of the head commits after the run")
    r.add_argument("--concurrency", type=int, default=4)
    r.add_argument("--timeout", type=int, default=1800)
    r.add_argument("--max-sessions", type=int, default=60)
    t.add_argument("--models", nargs="+", help="list the findings that each of these checkers confirmed")
    t.add_argument("--markdown", help="write the confirmed findings with all fields to this file (the confirmed control places "
                                      "are a second list in the same file)")
    opts = ap.parse_args()
    opts.min_severity = opts.min_severity or ("medium" if opts.source == "diff" else "high")
    opts.name = opts.name or ("diff" if opts.source == "diff" else "head")
    {"run": cmd_run, "table": cmd_table}[opts.command](opts)


if __name__ == "__main__":
    main()
