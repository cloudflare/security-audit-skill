#!/usr/bin/env python3
"""Do the review lenses reach the cases that they are written for? No session.

  lenses.py <run with lenses> [more runs ...] [--split dev] [--reps N] [--show low=high]

A vulnerable case has a class: the lens that covers the first weakness id of
its advisory (`caselib.CLASS_OF_CWE`). The first table gives, for each class,
how often the packet builder selected the lens of the class, and the recall of
each run on the cases of the class. The second table lists the cases whose
lens was not selected, with the lenses that the builder selected instead.

Read the selection column from a run that uses lenses: the packet record of
each cell names them. A run without lenses beside it shows if the text of a
lens changes the result on its own class.
"""
import argparse
import json

import caselib
import report


def selected(run, case_id):
    """The lenses in the packet of a case, or None when the run has no packet record."""
    for path in sorted(run.glob(f"{case_id}/r*/meta.json")):
        try:
            return json.loads(path.read_text()).get("lenses") or []
        except (OSError, ValueError):
            continue
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--split")
    ap.add_argument("--kinds", nargs="*", default=["intro", "added"])
    ap.add_argument("--reps", type=int)
    ap.add_argument("--show", nargs="*", default=[], metavar="SEVERITY=CONFIDENCE")
    ap.add_argument("--fail-on", default="high")
    ap.add_argument("--min-confidence", default="medium")
    ap.add_argument("--scope", default="any")
    opts = ap.parse_args()
    opts.show_map = dict(item.split("=", 1) for item in opts.show)
    opts.no_flagged, opts.verify = False, "off"
    cases = {c["id"]: c for c in caselib.load_cases(opts.cases, opts.split)}
    dirs = report.select_dirs(opts.runs)
    data = {d.name: [c for c in report.load_cells(d, cases, opts) if c["positive"]] for d in dirs}
    ids = sorted(set.intersection(*[{c["case"] for c in cells} for cells in data.values()]))
    lens_of = {cid: selected(dirs[0], cid) for cid in ids}
    classes = sorted({caselib.defect_class(cases[cid]) for cid in ids})
    rows, total = [], {name: [0, 0, 0] for name in data}
    for name in classes + ["all"]:
        part = [cid for cid in ids if name == "all" or caselib.defect_class(cases[cid]) == name]
        known = [cid for cid in part if lens_of[cid] is not None]
        row = [name, len(part),
               "-" if name in ("other", "all") or not known else f"{sum(name in lens_of[cid] for cid in known)}/{len(known)}",
               f"{sum(len(lens_of[cid]) for cid in known) / len(known):.1f}" if known else "-"]
        for cells in data.values():
            sel = [c for c in cells if c["case"] in part]
            row.append(f"{report.pct(sum(c['full'] for c in sel) / len(sel))} / {report.pct(sum(c['gate'] for c in sel) / len(sel))}"
                       if sel else "-")
        rows.append(row)
    print(report.table(rows, ["class", "cases", "lens of the class selected", "lenses in packet",
                              *[f"{name} recall / at gate" for name in data]]))
    print("lens of the class selected: read from the packets of the first run. recall and recall at gate are over the "
          "cells (case and repetition) of the cases that every listed run holds.\n")
    detail = []
    for cid in ids:
        name = caselib.defect_class(cases[cid])
        if lens_of[cid] is None or name == "other" or name in lens_of[cid]:
            continue
        row = [cid, ",".join((cases[cid].get("advisory") or {}).get("cwe") or [])[:28], name, " ".join(lens_of[cid]) or "none"]
        for cells in data.values():
            sel = [c for c in cells if c["case"] == cid]
            row.append(f"{sum(c['full'] for c in sel)}/{len(sel)}")
        detail.append(row)
    print(report.table(detail, ["case", "weakness ids", "class", "lenses selected", *[f"{name} detected" for name in data]]))


if __name__ == "__main__":
    main()
