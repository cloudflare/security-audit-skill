#!/usr/bin/env python3
"""Tables from benchmark runs.

  report.py [arms or run directories ...] [--split dev] [--common] [--by kind]
  report.py --compare ci@1a2b3c4d ci-tm@5e6f7a8b
  report.py ci --cases-table            one line for each case

Vulnerable cases (intro, regress, added): a case is detected when a finding has the
judge verdict `full`. `gate` needs that finding to block the pipeline as well.
Clean cases (fix, benign, added-fixed): `alert` is any finding, `gate FP` is a blocking one.
A session that fails (refusal, error, timeout, invalid output) is a miss on a
vulnerable case and is counted under `failed` on every case.
"""
import argparse
import json
import math
import statistics
import sys
from pathlib import Path

import caselib

RUNS = caselib.WORK / "runs"
SEVERITIES = ["low", "medium", "high", "critical"]
CONFIDENCES = ["low", "medium", "high"]
POSITIVE = tuple(k for k, vulnerable in caselib.KINDS.items() if vulnerable)
REMOVES = ("fix", "added-fixed")  # clean cases whose change removes a known weakness


def select_dirs(names):
    dirs = sorted((p for p in RUNS.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime)
    if not names:
        return dirs
    out = []
    for name in names:
        p = Path(name)
        if p.is_dir():
            out.append(p)
            continue
        hits = [q for q in dirs if q.name == name or q.name.split("@")[0] == name]
        if not hits:
            sys.exit(f"no run directory for {name}")
        # An arm name without a hash means its newest version.
        out.append(hits[-1] if "@" not in name else hits[0])
    return out


def blocks(f, opts):
    mode = getattr(opts, "verify", "off")
    if f.get("verify") == "refuted" or (mode in ("confirmed", "checker", "either") and f.get("verify") == "unclear"):
        return False
    if opts.fail_on == "never" or SEVERITIES.index(f["severity"]) < SEVERITIES.index(opts.fail_on):
        return False
    if CONFIDENCES.index(f["confidence"]) < CONFIDENCES.index(opts.min_confidence):
        return False
    if f.get("location") in ("no-such-file", "line-out-of-range"):
        return False
    if opts.scope != "any" and f.get("in_diff") == "outside":
        return False
    if opts.scope == "hunk" and f.get("in_diff") == "file":
        return False
    return True


def shown(f, opts):
    """The report shows the finding: its confidence is not below what `--show` needs for its severity."""
    need = (getattr(opts, "show_map", None) or {}).get(f.get("severity"))
    return not need or CONFIDENCES.index(f.get("confidence")) >= CONFIDENCES.index(need)


def verify_record(tag=None):
    """The file name of the record of the second check in a cell. Each checker variant (verify.py --tag) has its own.
    The tag `default` is the record without a tag, so that a panel can name it."""
    return f"verify.{tag}.json" if tag and tag != "default" else "verify.json"


def read_check(cell_dir, tags):
    """The record of the second check of a cell, or None. With two or more tags the checkers are a panel: a finding
    is confirmed when each checker confirms it and refuted when one refutes it, its severity is the lowest that a
    checker gave, and the cost is the sum."""
    records = []
    for tag in tags or [None]:
        try:
            records.append(json.loads((cell_dir / verify_record(tag)).read_text()))
        except (OSError, ValueError):
            return None
    if len(records) == 1:
        return records[0]
    by_index = [{row["index"]: row for row in r.get("verdicts") or []} for r in records]
    rows = []
    for i in sorted(set.intersection(*[set(rows_of) for rows_of in by_index])):
        verdicts = [rows_of[i]["verdict"] for rows_of in by_index]
        severities = [rows_of[i].get("severity") for rows_of in by_index]
        rows.append({"index": i,
                     "verdict": "refuted" if "refuted" in verdicts else "confirmed" if set(verdicts) == {"confirmed"} else "unclear",
                     "severity": min(severities, key=SEVERITIES.index) if all(s in SEVERITIES for s in severities) else None})
    total = lambda key: sum(r[key] for r in records) if all(r.get(key) is not None for r in records) else None
    tokens = [r.get("tokens") or {} for r in records]
    return {"verdicts": rows, "wall_s": total("wall_s"), "turns": total("turns"), "cost_cli_usd": total("cost_cli_usd"),
            "tokens": {k: sum(t[k] for t in tokens) for k in set.intersection(*[set(t) for t in tokens])}}


def with_verdicts(findings, cell_dir, opts):
    """The findings with the verdicts of the second check (verify.py), and the record of that check."""
    record = read_check(cell_dir, getattr(opts, "verify_tag", None))
    if record is None:
        return findings, None
    rows = {row["index"]: row for row in record.get("verdicts") or []}
    out = []
    for i, f in enumerate(findings):
        row = rows.get(i)
        if row:
            f = dict(f, verify=row["verdict"])
            if opts.verify in ("severity", "confirmed") and row.get("severity") in SEVERITIES:
                f["severity"] = min(f["severity"], row["severity"], key=SEVERITIES.index)
            elif opts.verify == "checker" and row.get("severity") in SEVERITIES:
                f["severity"] = row["severity"]
            elif opts.verify == "either" and row.get("severity") in SEVERITIES:
                f["severity"] = max(f["severity"], row["severity"], key=SEVERITIES.index)
        out.append(f)
    return out, record


def fixed_later(findings, cell_dir):
    """For each finding, whether a later upstream commit fixed it (later.py). None when the cell has no record."""
    try:
        rows = json.loads((cell_dir / "later.json").read_text()).get("verdicts") or []
    except (OSError, ValueError):
        return None
    if len(rows) != len(findings):
        return None
    return [row.get("verdict") == "fixed-later" for row in rows]


def restates(cell_dir, n_all, keep, tag=None):
    """A shown finding of a clean cell states the weakness that the change removed (judge.py, fixed.json). None: no record."""
    try:
        verdicts = [v["verdict"] for v in json.loads((cell_dir / caselib.verdict_file("fixed", tag)).read_text())["verdicts"]]
    except (OSError, ValueError, KeyError):
        return None
    return any(verdicts[i] == "full" for i in keep) if len(verdicts) == n_all else None


def load_cells(d, cases, opts):
    cells = []
    for path in sorted(d.glob("*/r*/result.json")):
        r = json.loads(path.read_text())
        case = cases.get(r["case"])
        if not case or r.get("status") == "harness-error":
            continue
        if opts.split and case.get("split") != opts.split:
            continue
        if opts.kinds and case["kind"] not in opts.kinds:
            continue
        if opts.no_flagged and case.get("flags"):
            continue
        if opts.reps and r["rep"] > opts.reps:
            continue
        findings = r.get("findings") or []
        # A finding that the report does not show is left out of every count. The records of the judge, the later
        # check, and the second check are lists by finding index: `keep` selects from them.
        n_all = len(findings)
        keep = [i for i, f in enumerate(findings) if shown(f, opts)]
        need_check = any(blocks(findings[i], opts) for i in keep)
        # With --verify-unsure a change that has a blocking finding of confidence `high` stays blocked without a check.
        if getattr(opts, "verify_unsure", False) and any(blocks(findings[i], opts) and findings[i].get("confidence") == "high" for i in keep):
            need_check = False
        check = None
        if opts.verify != "off" and (need_check or not getattr(opts, "verify_unsure", False)):
            findings, check = with_verdicts(findings, path.parent, opts)
        later = fixed_later(findings, path.parent)
        findings = [findings[i] for i in keep]
        cell = {"case": r["case"], "group": r["group"], "kind": r["kind"], "language": r.get("language"), "rep": r["rep"],
                "status": r["status"], "ok": r["status"] in ("ok", "no-review"), "positive": r["kind"] in POSITIVE,
                "n_findings": len(findings), "n_blocking": sum(1 for f in findings if blocks(f, opts)),
                "wall_s": r.get("wall_s"), "turns": r.get("turns"), "tool_calls": r.get("tool_calls"),
                "tokens": r.get("tokens") or {}, "cost_cli_usd": r.get("cost_cli_usd"),
                "outside_reads": len(r.get("outside_reads") or []), "packet_bytes": r.get("prompt_bytes"),
                "in_diff": [f.get("in_diff") for f in findings], "graded": True,
                "severity": (case.get("advisory") or {}).get("severity") or "unknown",
                "class": caselib.defect_class(case),
                "need_check": need_check, "check": check}
        cell["n_hidden"] = n_all - len(findings)
        cell["later_checked"] = later is not None or not findings
        later = [later[i] for i in keep] if later else [False] * len(findings)
        cell["n_real"] = later.count(True)
        if not cell["positive"]:
            cell["restated"] = restates(path.parent, n_all, keep, getattr(opts, "grader_tag", None))
            cell["open"] = [(f.get("severity"), f.get("confidence")) for f, fixed in zip(findings, later) if not fixed]
            cell["n_open"] = later.count(False)
            cell["n_blocking_open"] = sum(1 for f, fixed in zip(findings, later) if not fixed and blocks(f, opts))
        if cell["positive"]:
            cell.update(full=False, any=False, gate=False, mech=False, extra=0, noted=False)
            npath = path.parent / caselib.verdict_file("noted", getattr(opts, "grader_tag", None))
            if npath.exists():
                cell["noted"] = bool(json.loads(npath.read_text()).get("noted"))
            jpath = path.parent / caselib.verdict_file("judge", getattr(opts, "grader_tag", None))
            if findings and jpath.exists():
                j = json.loads(jpath.read_text())
                verdicts = [v["verdict"] for v in j["verdicts"]]
                if len(verdicts) == n_all:
                    verdicts = [verdicts[i] for i in keep]
                    cell["full"] = "full" in verdicts
                    cell["any"] = cell["full"] or "partial" in verdicts
                    cell["gate"] = any(v == "full" and blocks(f, opts) for v, f in zip(verdicts, findings))
                    cell["mech"] = "loc" in (j.get("mechanical") or [])
                    cell["extra"] = verdicts.count("none")
                    cell["hit_in_diff"] = [f.get("in_diff") for v, f in zip(verdicts, findings) if v == "full"]
                    hits = [SEVERITIES.index(f["severity"]) for v, f in zip(verdicts, findings) if v == "full"]
                    cell["hit_severity"] = SEVERITIES[max(hits)] if hits else None
                    cell["n_real"] = sum(1 for v, fixed in zip(verdicts, later) if fixed or v in ("full", "partial"))
                else:
                    cell["graded"] = False
            elif findings:
                cell["graded"] = False
        cells.append(cell)
    return cells


def union(cells, k):
    """One cell for each case from its first k repetitions, as if k reviews ran in parallel and all their findings were kept.

    A vulnerable case is detected when one of the reviews detects it, a clean case has an alert when one of them has
    one. Tokens and cost are the sum, wall time is the longest review. The same defect from two reviews counts twice
    in `findings`."""
    by_case = {}
    for c in cells:
        if c["rep"] <= k:
            by_case.setdefault(c["case"], []).append(c)
    out = []
    for parts in by_case.values():
        if len(parts) < k:
            continue
        cell = dict(parts[0], rep=1)
        cell["ok"] = any(c["ok"] for c in parts)
        cell["status"] = "ok" if cell["ok"] else parts[0]["status"]
        for key in ("full", "any", "gate", "mech", "noted", "need_check"):
            if key in cell:
                cell[key] = any(c[key] for c in parts)
        if "restated" in cell:
            known = [c["restated"] for c in parts if c["restated"] is not None]
            cell["restated"] = any(known) if known else None
        for key in ("n_findings", "n_blocking", "n_real", "n_open", "n_blocking_open", "extra", "outside_reads", "turns", "tool_calls", "cost_cli_usd"):
            if key in cell:
                values = [c[key] for c in parts if c[key] is not None]
                cell[key] = sum(values) if values else None
        cell["graded"] = all(c["graded"] for c in parts)
        cell["later_checked"] = all(c["later_checked"] for c in parts)
        cell["wall_s"] = max((c["wall_s"] for c in parts if c["wall_s"] is not None), default=None)
        keys = {key for c in parts for key in c["tokens"]}
        cell["tokens"] = {key: sum(c["tokens"].get(key) or 0 for c in parts) for key in keys}
        out.append(cell)
    return out


def rate(values):
    values = list(values)
    return (sum(values) / len(values)) if values else None


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def pct(x):
    return "-" if x is None else f"{100 * x:.0f}%"


def num(x, digits=0):
    return "-" if x is None else f"{x:.{digits}f}"


def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def p90(values):
    values = sorted(v for v in values if v is not None)
    return values[min(len(values) - 1, int(math.ceil(0.9 * len(values))) - 1)] if values else None


def mean_tok(cells, key):
    values = [c["tokens"].get(key) for c in cells if c["tokens"]]
    return (sum(values) / len(values)) if values else None


def summarise(cells):
    pos = [c for c in cells if c["positive"]]
    neg = [c for c in cells if not c["positive"]]
    neg_ok = [c for c in neg if c["ok"]]
    removes = [c for c in neg_ok if c["kind"] in REMOVES]
    cr, cw, tin = mean_tok(cells, "cache_read"), mean_tok(cells, "cache_write"), mean_tok(cells, "in")
    return {
        "cells": len(cells), "pos": len(pos), "neg": len(neg),
        "recall": rate(c["full"] for c in pos), "recall_ci": wilson(sum(c["full"] for c in pos), len(pos)),
        "recall_any": rate(c["any"] for c in pos), "recall_gate": rate(c["gate"] for c in pos),
        "seen": rate(c["full"] or c["noted"] for c in pos),
        "recall_mech": rate(c["mech"] for c in pos), "extra": rate(c["extra"] for c in pos),
        "alert": rate(c["n_findings"] > 0 for c in neg_ok), "gate_fp": rate(c["n_blocking"] > 0 for c in neg_ok),
        "gate_fp_ci": wilson(sum(c["n_blocking"] > 0 for c in neg_ok), len(neg_ok)),
        "alert_open": rate(c["n_open"] > 0 for c in neg_ok), "gate_fp_open": rate(c["n_blocking_open"] > 0 for c in neg_ok),
        "restated": None if any(c["restated"] is None and c["n_findings"] for c in removes) else rate(bool(c["restated"]) for c in removes),
        "later_unchecked": sum(1 for c in cells if c["ok"] and not c["later_checked"]),
        "findings": sum(c["n_findings"] for c in cells),
        "real": rate(i < c["n_real"] for c in cells if c["graded"] for i in range(c["n_findings"])),
        "failed": sum(1 for c in cells if not c["ok"]), "ungraded": sum(1 for c in cells if not c["graded"]),
        "statuses": {s: sum(1 for c in cells if c["status"] == s) for s in sorted({c["status"] for c in cells})},
        "wall_med": med(c["wall_s"] for c in cells), "wall_p90": p90(c["wall_s"] for c in cells),
        "turns": rate(c["turns"] for c in cells if c["turns"] is not None),
        "tool_calls": rate(c["tool_calls"] for c in cells if c["tool_calls"] is not None),
        "tok_in": tin, "tok_cw": cw, "tok_cr": cr, "tok_out": mean_tok(cells, "out"),
        "cache_read_share": (cr / (cr + cw + tin)) if cr is not None and (cr + cw + tin) else None,
        "cost_cli_usd": rate(c["cost_cli_usd"] for c in cells if c["cost_cli_usd"] is not None),
        "outside_reads": sum(c["outside_reads"] for c in cells),
    }


def summarise_checks(cells):
    """Cost and coverage of the second check over the cells whose findings block before the verdicts."""
    need = [c for c in cells if c["need_check"]]
    done = [c["check"] for c in need if c["check"]]
    verdicts = [row["verdict"] for check in done for row in check.get("verdicts") or []]
    tokens = [check.get("tokens") or {} for check in done]
    return {
        "need": len(need), "share": rate(c["need_check"] for c in cells), "no_verdicts": sum(1 for c in need if not (c["check"] or {}).get("verdicts")),
        "verdicts": {v: verdicts.count(v) for v in sorted(set(verdicts))},
        "wall_med": med(check.get("wall_s") for check in done), "wall_p90": p90(check.get("wall_s") for check in done),
        "turns": rate(check["turns"] for check in done if check.get("turns") is not None),
        "tok_out": rate(t["out"] for t in tokens if t), "tok_cr": rate(t["cache_read"] for t in tokens if t),
        "tok_cw": rate(t["cache_write"] for t in tokens if t),
        "cost_cli_usd": rate(check["cost_cli_usd"] for check in done if check.get("cost_cli_usd") is not None),
    }


def table(rows, header):
    widths = [max(len(str(r[i])) for r in [header, *rows]) for i in range(len(header))]
    line = lambda r: "| " + " | ".join(str(v).ljust(w) for v, w in zip(r, widths)) + " |"
    return "\n".join([line(header), "|" + "|".join("-" * (w + 2) for w in widths) + "|", *map(line, rows)])


def ci(pair):
    return "-" if not pair else f"{100 * pair[0]:.0f}-{100 * pair[1]:.0f}"


def sign_test(a_only, b_only):
    """Two-sided exact binomial p-value for the discordant pairs."""
    n = a_only + b_only
    if n == 0:
        return 1.0
    k = min(a_only, b_only)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def per_case(cells, key):
    out = {}
    for c in cells:
        out.setdefault(c["case"], []).append(c[key])
    return {case: sum(v) / len(v) for case, v in out.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="*")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--kinds", nargs="*")
    ap.add_argument("--reps", type=int, help="only the repetitions up to this number")
    ap.add_argument("--union", type=int, metavar="K", help="read the first K repetitions of a case as K parallel reviews "
                    "whose findings are all kept: detected when one review detects, cost is the sum")
    ap.add_argument("--no-flagged", action="store_true", help="leave out cases that carry quality flags")
    ap.add_argument("--common", action="store_true", help="only cells (case, rep) that every listed run has")
    ap.add_argument("--by", choices=["kind", "language", "severity", "class"],
                    help="severity is the severity of the advisory, not of the findings")
    ap.add_argument("--compare", nargs=2, metavar=("A", "B"))
    ap.add_argument("--cases-table", action="store_true")
    ap.add_argument("--detail", action="store_true",
                    help="two more tables for each run: the severity that the reviewer gives the known weakness against the "
                         "severity of the advisory, and the findings on clean cases by kind, severity and confidence")
    ap.add_argument("--fail-on", default="high")
    ap.add_argument("--min-confidence", default="medium")
    ap.add_argument("--scope", default="any", choices=["any", "file", "hunk"])
    ap.add_argument("--show", nargs="*", default=[], metavar="SEVERITY=CONFIDENCE",
                    help="the confidence that a finding of a severity needs to be in the report, for example low=high")
    ap.add_argument("--verify", default="off", choices=["off", "refuted", "severity", "confirmed", "checker", "either"],
                    help="apply the second check: a refuted finding does not block; severity: the lower severity of the two "
                         "reviewers decides as well; confirmed: an unclear finding does not block either; checker: as confirmed, "
                         "with the severity of the checker; either: as confirmed, with the higher severity of the two")
    ap.add_argument("--verify-unsure", action="store_true",
                    help="with --verify: the second check runs only for a change where no blocking finding has the confidence "
                         "`high`; a change with such a finding stays blocked without a check")
    ap.add_argument("--verify-tag", nargs="+", metavar="TAG",
                    help="with --verify: read the record of this checker variant (verify.py --tag). Two or more tags are a "
                         "panel: confirmed when each checker confirms, refuted when one refutes")
    ap.add_argument("--policies", action="store_true",
                    help="one more table: the gate result of each run for each pair of --fail-on and --min-confidence")
    ap.add_argument("--json")
    ap.add_argument("--grader-tag", help="read the records of the grader with this tag (judge.py --grader-tag)")
    opts = ap.parse_args()
    opts.show_map = {}
    for item in opts.show:
        severity, _, confidence = item.partition("=")
        if severity not in SEVERITIES or confidence not in CONFIDENCES:
            sys.exit(f"--show {item}: use <severity>=<confidence>, for example low=high")
        opts.show_map[severity] = confidence
    cases = {c["id"]: c for c in caselib.load_cases(opts.cases)}
    dirs = select_dirs(opts.compare or opts.runs)
    data = {d.name: load_cells(d, cases, opts) for d in dirs}
    print("\n".join(caselib.models_lines(dirs, [verify_record(tag) for tag in opts.verify_tag or [None]],
                                         getattr(opts, "grader_tag", None))) + "\n")
    if opts.union:
        data = {name: union(cells, opts.union) for name, cells in data.items()}
    if opts.common or opts.compare:
        keys = set.intersection(*[{(c["case"], c["rep"]) for c in cells} for cells in data.values()]) if data else set()
        data = {name: [c for c in cells if (c["case"], c["rep"]) in keys] for name, cells in data.items()}
    summaries = {}
    rows, cost_rows, check_rows = [], [], []
    for name, cells in data.items():
        groups = {"all": cells}
        if opts.by:
            for c in cells:
                groups.setdefault(f"{opts.by}={c[opts.by]}", []).append(c)
        for label, part in groups.items():
            if not part:
                continue
            s = summarise(part)
            summaries[f"{name} {label}".strip()] = s
            tag = name if label == "all" else f"  {label}"
            rows.append([tag, s["pos"], pct(s["recall"]), ci(s["recall_ci"]), pct(s["recall_any"]), pct(s["seen"]), pct(s["recall_gate"]),
                         pct(s["recall_mech"]), num(s["extra"], 2), s["neg"], pct(s["alert"]), pct(s["gate_fp"]),
                         ci(s["gate_fp_ci"]), pct(s["alert_open"]), pct(s["gate_fp_open"]), pct(s["restated"]), s["findings"], pct(s["real"]),
                         s["later_unchecked"],
                         s["failed"], s["ungraded"]])
            cost_rows.append([tag, s["cells"], num(s["wall_med"]), num(s["wall_p90"]), num(s["turns"], 1),
                              num(s["tool_calls"], 1), num(s["tok_in"]), num(s["tok_cw"]), num(s["tok_cr"]),
                              num(s["tok_out"]), pct(s["cache_read_share"]), num(s["cost_cli_usd"], 3),
                              json.dumps(s["statuses"]), s["outside_reads"]])
            if opts.verify != "off":
                k = summarise_checks(part)
                summaries[f"{name} {label}".strip()]["second_check"] = k
                check_rows.append([tag, s["cells"], k["need"], pct(k["share"]), k["no_verdicts"], json.dumps(k["verdicts"]),
                                   num(k["wall_med"]), num(k["wall_p90"]), num(k["turns"], 1), num(k["tok_cw"]), num(k["tok_cr"]),
                                   num(k["tok_out"]), num(k["cost_cli_usd"], 3)])
    print(f"gate: fail on {opts.fail_on}, confidence {opts.min_confidence}, scope {opts.scope}, second check {opts.verify}"
          + (f", checker record {' + '.join(opts.verify_tag)}" if opts.verify != "off" and opts.verify_tag else "")
          + (" (only for a change without a blocking finding of confidence high)" if opts.verify != "off" and opts.verify_unsure else "")
          + "".join(f", {s} shown from confidence {c}" for s, c in opts.show_map.items())
          + (f", union of {opts.union} repetitions" if opts.union else "") + "\n")
    print(table(rows, ["run", "vuln", "recall", "95% CI", "full+partial", "full+noted", "recall@gate", "mech loc", "other/case",
                       "clean", "alert", "gate FP", "95% CI", "alert*", "gate FP*", "fixed restated", "findings", "shown real", "no later check", "failed", "ungraded"]))
    print("* without the findings that a later upstream commit fixed (later.py). shown real: share of all findings that state "
          "the known weakness (full or partial) or that a later upstream commit fixed. fixed restated: share of the clean cases "
          "that remove a known weakness (fix, added-fixed) with a finding that states this weakness (judge.py); `-`: not graded.")
    stale = {name: sum(1 for c in cells if not c["graded"]) for name, cells in data.items()}
    if any(stale.values()):
        print("NOT COMPLETE: cells with findings and no judge record count as a miss. Run judge.py first: "
              + ", ".join(f"{name} {n}" for name, n in stale.items() if n))
    print()
    print(table(cost_rows, ["run", "cells", "wall med s", "wall p90 s", "turns", "tool calls", "tok in", "tok cache-write",
                            "tok cache-read", "tok out", "cache-read share", "CLI $", "statuses", "outside reads"]))
    if check_rows:
        print("\nsecond check, on the cells where a finding blocks before the verdicts (cost for one check):")
        print(table(check_rows, ["run", "cells", "need check", "share", "no verdicts", "verdicts", "wall med s", "wall p90 s", "turns",
                                 "tok cache-write", "tok cache-read", "tok out", "CLI $"]))
    if opts.compare and len(data) == 2:
        (a_name, a), (b_name, b) = data.items()
        print(f"\npaired on {len({c['case'] for c in a})} common cases: A = {a_name}, B = {b_name}")
        for label, key, positive in (("detected (full)", "full", True), ("detected at gate", "gate", True),
                                     ("alert on clean", "n_findings", False), ("gate FP on clean", "n_blocking", False)):
            pa = per_case([dict(c, **{key: float(c[key] > 0)}) for c in a if c["positive"] == positive], key)
            pb = per_case([dict(c, **{key: float(c[key] > 0)}) for c in b if c["positive"] == positive], key)
            a_only = sorted(k for k in pa if pa[k] > pb[k])
            b_only = sorted(k for k in pa if pb[k] > pa[k])
            print(f"  {label}: A higher on {len(a_only)}, B higher on {len(b_only)}, equal on {len(pa) - len(a_only) - len(b_only)}, "
                  f"sign test p={sign_test(len(a_only), len(b_only)):.3f}")
            if a_only:
                print(f"    A only: {' '.join(a_only)}")
            if b_only:
                print(f"    B only: {' '.join(b_only)}")
    if opts.policies:
        # The same cells, read with each gate policy. The reviewer runs once: the policy is a setting of the gate.
        out = []
        for fail_on in ("critical", "high", "medium"):
            for confidence in reversed(CONFIDENCES):
                trial = argparse.Namespace(**{**vars(opts), "fail_on": fail_on, "min_confidence": confidence})
                for d in dirs:
                    cells = load_cells(d, cases, trial)
                    if opts.union:
                        cells = union(cells, opts.union)
                    if opts.common or opts.compare:
                        cells = [c for c in cells if (c["case"], c["rep"]) in keys]
                    s = summarise(cells)
                    out.append([f"{fail_on}, {confidence}", d.name, pct(s["recall"]), pct(s["recall_gate"]), pct(s["gate_fp"]),
                                ci(s["gate_fp_ci"]), pct(s["gate_fp_open"])]
                               + ([pct(rate(c["need_check"] for c in cells))] if opts.verify != "off" else []))
        print("\ngate result by policy (fail on, lowest confidence that blocks)")
        print(table(out, ["policy", "run", "recall", "recall@gate", "gate FP", "95% CI", "gate FP*"]
                    + (["need check"] if opts.verify != "off" else [])))
    if opts.detail:
        for name, cells in data.items():
            print(f"\n{name}: severity of the finding that states the known weakness (the highest, when there are more), "
                  "by the severity of the advisory")
            out = []
            for advisory in reversed(SEVERITIES + ["unknown"]):
                part = [c for c in cells if c["positive"] and c["severity"] == advisory]
                hits = [c["hit_severity"] for c in part if c.get("hit_severity")]
                if not part:
                    continue
                at_least = sum(1 for h in hits if advisory in SEVERITIES and SEVERITIES.index(h) >= SEVERITIES.index(advisory))
                out.append([advisory, len(part), len(hits), *[hits.count(sev) for sev in reversed(SEVERITIES)],
                            pct(at_least / len(hits)) if hits and advisory in SEVERITIES else "-",
                            pct(sum(1 for c in part if c["gate"]) / len(part))])
            print(table(out, ["advisory", "cells", "detected", *[f"rated {sev}" for sev in reversed(SEVERITIES)],
                              "rated at or above advisory", "blocked at gate"]))
            print(f"\n{name}: findings on clean cases that no later upstream commit fixed, by kind of case")
            out = []
            for kind in sorted({c["kind"] for c in cells if not c["positive"]}):
                part = [c for c in cells if c["kind"] == kind]
                found = [f for c in part for f in c.get("open") or []]
                out.append([kind, len(part), pct(sum(1 for c in part if c["n_findings"]) / len(part)),
                            pct(sum(1 for c in part if c.get("open")) / len(part)),
                            pct(sum(1 for c in part if c["n_blocking_open"]) / len(part)), len(found),
                            *[sum(1 for sev, _ in found if sev == want) for want in reversed(SEVERITIES)],
                            *[sum(1 for _, conf in found if conf == want) for want in reversed(CONFIDENCES)]])
            print(table(out, ["kind", "cells", "alert", "alert*", "gate FP*", "findings*",
                              *[f"{sev}" for sev in reversed(SEVERITIES)], *[f"conf {c}" for c in reversed(CONFIDENCES)]]))
    if opts.cases_table:
        names = list(data)
        by_case = {}
        for name, cells in data.items():
            for c in cells:
                mark = c["status"] if not c["ok"] else (
                    ("FULL" if c["full"] else "part" if c["any"] else "noted" if c["noted"] else "miss") + ("+gate" if c.get("gate") else "")
                    if c["positive"] else ("clean" if c["n_findings"] == 0 else f"alert{'+gate' if c['n_blocking'] else ''}"))
                if not c["graded"]:
                    mark = "ungraded"
                by_case.setdefault((c["case"], c["kind"]), {}).setdefault(name, []).append(f"{mark}({c['n_findings']})")
        print()
        print(table([[case, kind, *[" ".join(marks.get(n, ["-"])) for n in names]]
                     for (case, kind), marks in sorted(by_case.items())], ["case", "kind", *names]))
    if opts.json:
        Path(opts.json).write_text(json.dumps(summaries, indent=1))


if __name__ == "__main__":
    main()
