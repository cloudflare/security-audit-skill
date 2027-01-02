"""Agreement of two graders on the same cells.

  graders.py <runs ...> --tags "" <tag> [--split dev] [--reps N] [--ids ...]      diff runs (<work>/runs)
  graders.py --audits <runs ...> --tags "" <tag> [--ids <groups> ...]              audit runs (<work>/audits)

The first tag is the grader of the run (judge.json); a tag names a second grader (judge.<tag>.json, written by
`judge.py --grader-tag` or `audit.py judge --grader-tag`). For each cell with findings that both graded, the verdict
of each finding is compared: a table over full, partial, none, and the share of equal verdicts. For each cell,
`detected` is a finding with the verdict full: both, first only, second only, neither. For diff runs the `noted`
and `fixed` records are compared as well where both graders have one.
"""
import argparse, json, sys
from pathlib import Path

import caselib

RUNS, AUDITS = caselib.WORK / "runs", caselib.WORK / "audits"
VERDICTS = ("full", "partial", "none")


def read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def select_dirs(root, names):
    out = []
    for name in names:
        p = Path(name)
        hits = [p] if p.is_dir() else sorted(q for q in root.iterdir() if q.is_dir() and q.name == name)
        if not hits:
            sys.exit(f"no run {name} under {root}")
        out += hits
    return out


def compare_diff_records(cell, tags, findings, noted, fixed):
    """judge.py can write noted without findings and writes fixed instead of judge."""
    def values(stem, field):
        for tag in tags:
            record = read(cell / caselib.verdict_file(stem, tag))
            yield record.get(field) if isinstance(record, dict) else None

    a, b = values("noted", "noted")
    if isinstance(a, bool) and isinstance(b, bool):
        noted["both" if a and b else "first only" if a else "second only" if b else "neither"] += 1
    if not findings:
        return
    a, b = values("fixed", "verdicts")
    if not all(isinstance(v, list) and len(v) == len(findings) for v in (a, b)):
        return
    for x, y in zip(a, b):
        if all(isinstance(v, dict) and v.get("verdict") in VERDICTS for v in (x, y)):
            fixed[(x["verdict"], y["verdict"])] += 1


def compare(run, tags, wanted, reps, audits):
    matrix = {(a, b): 0 for a in VERDICTS for b in VERDICTS}
    detected = {"both": 0, "first only": 0, "second only": 0, "neither": 0}
    noted = {"both": 0, "first only": 0, "second only": 0, "neither": 0}
    fixed = dict(matrix)
    cells = graded = 0
    for path in sorted(run.glob("*/r*/result.json")):
        if reps and int(path.parent.name[1:]) > reps:
            continue
        r = read(path) or {}
        key = path.parent.parent.name if audits else r.get("case")
        if wanted is not None and key not in wanted:
            continue
        findings = r.get("findings") or []
        if not audits and r.get("status") == "ok":
            compare_diff_records(path.parent, tags, findings, noted, fixed)
        if not findings:
            continue
        cells += 1
        a, b = (read(path.parent / caselib.verdict_file("judge", t)) for t in tags)
        if not (a and b) or len(a.get("verdicts") or []) != len(findings) or len(b.get("verdicts") or []) != len(findings):
            continue
        graded += 1
        va, vb = ([v.get("verdict") for v in x["verdicts"]] for x in (a, b))
        for x, y in zip(va, vb):
            if x in VERDICTS and y in VERDICTS:
                matrix[(x, y)] += 1
        da, db = "full" in va, "full" in vb
        detected["both" if da and db else "first only" if da else "second only" if db else "neither"] += 1
    return cells, graded, matrix, detected, noted, fixed


def table(matrix, first, second):
    total = sum(matrix.values())
    equal = sum(matrix[(v, v)] for v in VERDICTS)
    head = "first / second"
    lines = [f"  {head:16}" + "".join(f"{v:>9}" for v in VERDICTS)]
    for a in VERDICTS:
        lines.append(f"  {a:16}" + "".join(f"{matrix[(a, b)]:>9}" for b in VERDICTS))
    lines.append(f"  equal verdicts {equal} of {total}" + (f" ({100 * equal / total:.0f}%)" if total else ""))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--tags", nargs=2, required=True, metavar=("FIRST", "SECOND"), help='"" is the grader of the run')
    ap.add_argument("--audits", action="store_true", help="the runs are audit runs")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--ids", nargs="*", help="case ids (diff runs) or groups (audit runs)")
    ap.add_argument("--reps", type=int)
    opts = ap.parse_args()
    tags = [t or None for t in opts.tags]
    wanted = None
    if opts.split or opts.ids:
        cases = caselib.load_cases(opts.cases, opts.split, set(opts.ids) if opts.ids else None)
        wanted = {c["group"] for c in cases} if opts.audits else {c["id"] for c in cases}
    names = [t or "grader of the run" for t in opts.tags]
    for run in select_dirs(AUDITS if opts.audits else RUNS, opts.runs):
        cells, graded, matrix, detected, noted, fixed = compare(run, tags, wanted, opts.reps, opts.audits)
        print(f"{run.name}: {cells} cells with findings, {graded} graded by both ({names[0]} | {names[1]})")
        print(table(matrix, *names))
        print("  detected (a finding graded full): " + ", ".join(f"{k} {v}" for k, v in detected.items()))
        if sum(noted.values()):
            print("  noted: " + ", ".join(f"{k} {v}" for k, v in noted.items()))
        if sum(fixed.values()):
            print("  fixed-code findings against the removed weakness:")
            print(table(fixed, *names))
        print()


if __name__ == "__main__":
    main()
