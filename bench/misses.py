#!/usr/bin/env python3
"""The vulnerable cases that a run does not detect, with what the packet gave the reviewer. No session.

  misses.py <arm>@<hash> [--split dev] [--reps N] [--kinds intro added] [--show low=high]

A case is in one of three groups: detected in every repetition, in some, or in
none. For each group the table gives what can explain a miss without a look at
the session: whether the file of the weakness was in the change, whether the
packet held its diff, whether the lines of the weakness were changed lines, the
size of the packet, and how much the reviewer read. The second table lists the
cases that are not detected in every repetition.
"""
import argparse
import json
import statistics
from pathlib import Path

import caselib
import report

POSITIVE = report.POSITIVE


def packet_facts(cell_dir, truth):
    """What the packet of this case held for the files and lines of the known weakness."""
    try:
        meta = json.loads((cell_dir / "meta.json").read_text())
    except (OSError, ValueError):
        return {}
    files = {f["path"]: f for f in meta.get("files") or []}
    locs = truth.get("locations") or []
    hit = [files[l["file"]] for l in locs if l.get("file") in files]
    lines_changed = False
    for l in locs:
        f, span = files.get(l.get("file")), l.get("lines")
        if f and span:
            lo, hi = span[0], span[-1]
            lines_changed |= any(a <= hi and b >= lo for a, b in f.get("ranges") or [])
    review = [f for f in files.values() if f.get("role") == "review"]
    return {
        "in_change": bool(hit),
        "included": sorted({f.get("included", "no") for f in hit}),
        "role": sorted({f.get("role", "?") for f in hit}),
        "lines_changed": lines_changed,
        "review_files": len(review),
        "added": sum(f.get("added", 0) for f in review),
    }


def cell_facts(cell_dir, opts):
    result = json.loads((cell_dir / "result.json").read_text())
    findings = [f for f in result.get("findings") or []]
    verdicts = []
    try:
        verdicts = [v["verdict"] for v in json.loads((cell_dir / "judge.json").read_text())["verdicts"]]
    except (OSError, ValueError, KeyError):
        pass
    if len(verdicts) != len(findings):
        verdicts = ["ungraded"] * len(findings)
    kept = [(f, v) for f, v in zip(findings, verdicts) if report.shown(f, opts)]
    best = "full" if any(v == "full" for _, v in kept) else "partial" if any(v == "partial" for _, v in kept) else \
        "ungraded" if any(v == "ungraded" for _, v in kept) else "none"
    noted = False
    try:
        noted = bool(json.loads((cell_dir / "noted.json").read_text()).get("noted"))
    except (OSError, ValueError):
        pass
    return {"status": result.get("status"), "best": best, "noted": noted and best != "full", "findings": len(kept),
            "turns": result.get("turns") or 0, "tool_calls": result.get("tool_calls") or 0,
            "bytes": (result.get("packet") or {}).get("bytes") or 0,
            "outside": len(result.get("outside_reads") or [])}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--kinds", nargs="*")
    ap.add_argument("--reps", type=int)
    ap.add_argument("--show", nargs="*", default=[], metavar="SEVERITY=CONFIDENCE")
    opts = ap.parse_args()
    opts.show_map = dict(item.split("=", 1) for item in opts.show)
    cases = {c["id"]: c for c in caselib.load_cases(opts.cases, opts.split)}
    run = report.select_dirs([opts.run])[0]
    by_case = {}
    for path in sorted(run.glob("*/r*/result.json")):
        case = cases.get(path.parent.parent.name)
        rep = int(path.parent.name[1:])
        if not case or case["kind"] not in POSITIVE or (opts.kinds and case["kind"] not in opts.kinds) or (opts.reps and rep > opts.reps):
            continue
        by_case.setdefault(case["id"], []).append(path.parent)
    rows = []
    for cid, cells in by_case.items():
        case = cases[cid]
        facts = [cell_facts(c, opts) for c in cells]
        rows.append({"case": case, "cells": facts, "packet": packet_facts(cells[0], case.get("truth") or {}),
                     "hits": sum(f["best"] == "full" for f in facts)})
    groups = {"every repetition": [r for r in rows if r["hits"] == len(r["cells"])],
              "some repetitions": [r for r in rows if 0 < r["hits"] < len(r["cells"])],
              "no repetition": [r for r in rows if r["hits"] == 0]}

    def share(sel, fn):
        return report.pct(sum(1 for r in sel if fn(r)) / len(sel)) if sel else "-"

    def mean(sel, key):
        values = [f[key] for r in sel for f in r["cells"]]
        return f"{statistics.mean(values):.1f}" if values else "-"

    def median(sel, fn):
        values = [fn(r) for r in sel]
        return f"{statistics.median(values):.0f}" if values else "-"

    out = []
    for name, sel in groups.items():
        out.append([name, len(sel),
                    share(sel, lambda r: r["packet"].get("in_change")),
                    share(sel, lambda r: "full" in (r["packet"].get("included") or [])),
                    share(sel, lambda r: r["packet"].get("lines_changed")),
                    share(sel, lambda r: r["case"]["kind"] == "added"),
                    median(sel, lambda r: r["cells"][0]["bytes"]),
                    median(sel, lambda r: r["packet"].get("review_files", 0)),
                    median(sel, lambda r: r["packet"].get("added", 0)),
                    mean(sel, "turns"), mean(sel, "tool_calls"), mean(sel, "findings"),
                    sum(f["noted"] for r in sel for f in r["cells"]),
                    sum(f["best"] == "partial" for r in sel for f in r["cells"]),
                    sum(f["status"] != "ok" for r in sel for f in r["cells"])])
    print(f"{run.name}: {len(rows)} vulnerable cases, detected (judge verdict `full`) in\n")
    print(report.table(out, ["group", "cases", "file in change", "diff of file in packet", "weak lines changed", "kind added",
                             "packet bytes med", "review files med", "added lines med", "turns", "tool calls",
                             "findings/review", "cells noted", "cells partial", "cells failed"]))
    print("file in change: a file of the known weakness is a changed file. diff of file in packet: the packet holds its full "
          "diff. weak lines changed: the lines of the weakness overlap changed lines of the head tree.\n")
    detail = []
    for r in sorted(groups["no repetition"] + groups["some repetitions"], key=lambda r: (r["hits"], r["case"]["id"])):
        case, p = r["case"], r["packet"]
        detail.append([case["id"], case["language"], (case.get("advisory") or {}).get("severity", "?"),
                       ",".join((case.get("advisory") or {}).get("cwe") or [])[:24],
                       f"{r['hits']}/{len(r['cells'])}", " ".join(f["best"][0] + ("n" if f["noted"] else "") for f in r["cells"]),
                       "yes" if p.get("in_change") else "no", ",".join(p.get("included") or []) or "-",
                       "yes" if p.get("lines_changed") else "no", r["cells"][0]["bytes"], p.get("review_files", 0),
                       f"{statistics.mean(f['tool_calls'] for f in r['cells']):.0f}"])
    print(report.table(detail, ["case", "language", "advisory", "cwe", "detected", "by repetition", "file in change",
                                "included", "weak lines changed", "packet bytes", "review files", "tool calls"]))
    print("by repetition: f full, p partial, n none, u not graded; a second letter n: the reviewer stated the weakness in its notes.")


if __name__ == "__main__":
    main()
