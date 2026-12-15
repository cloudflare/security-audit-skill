#!/usr/bin/env python3
"""Make `added` and `added-fixed` cases from the regress cases.

  derive.py [--cases bench/cases] [--max-bytes 80000] [--max-lines 2500]

A regress case shows a change that removes a control, and a removed control is
easy to see. A real merge request more often adds new code in which the control
was never written. The derived cases test that:

  added         the file that holds the weakness is new in the change, in its vulnerable form
  added-fixed   the same file is new in the change, in its fixed form

The two changes of a group differ only by the fix, so the pair measures whether
a review tells the vulnerable file from the fixed one. Only files that hold a
truth location and that the fix changes are used. A group is left out when
those files are larger than the limits (the change would not fit in one review).
"""
import argparse
import json
import sys
from pathlib import Path

import caselib


def derive(case, max_bytes, max_lines):
    """Returns (list of new cases, reason for none)."""
    d, fixed_ref, vuln_ref = caselib.ensure_case_refs(case)
    changed = set(filter(None, caselib.git(["diff", "--name-only", "-z", fixed_ref, vuln_ref], cwd=d).split("\0")))
    files = sorted({loc["file"] for loc in case["truth"]["locations"]} & changed)
    if not files:
        return [], "no truth file is changed by the fix"
    size = lines = 0
    for ref in (fixed_ref, vuln_ref):
        total_bytes = total_lines = 0
        for f in files:
            if caselib.git(["cat-file", "-e", f"{ref}:{f}"], cwd=d, check=False).returncode != 0:
                return [], f"{f} is absent on one side"
            blob = caselib.git(["cat-file", "blob", f"{ref}:{f}"], cwd=d, text=False)
            if b"\0" in blob[:8000]:
                return [], f"{f} is binary"
            total_bytes += len(blob)
            total_lines += blob.count(b"\n")
        size, lines = max(size, total_bytes), max(lines, total_lines)
    if size > max_bytes or lines > max_lines:
        return [], f"files too large ({size} bytes, {lines} lines)"
    common = {k: case[k] for k in ("group", "repo", "language", "advisory", "split") if k in case}
    flags = [f for f in case.get("flags") or [] if f != "answer-leak"]
    note = f"derived from {case['id']}: {', '.join(files)} added whole"
    out = []
    for kind, spec in (("added", case["head"]), ("added-fixed", case["base"])):
        spec = dict(spec)
        out.append({
            "id": f"{case['group']}-{kind}", **common, "kind": kind,
            "base": dict(spec, remove_paths=files), "head": spec,
            "truth": case["truth"] if kind == "added" else None,
            "flags": flags, "notes": note, "derived_from": case["id"],
            "derived": {"files": files, "bytes": size, "lines": lines},
        })
    return out, None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", default=str(caselib.CASES))
    ap.add_argument("--max-bytes", type=int, default=80000)
    ap.add_argument("--max-lines", type=int, default=2500)
    opts = ap.parse_args()
    out_dir = Path(opts.cases)
    counts, skipped = {}, []
    for case in caselib.load_cases(out_dir):
        if case["kind"] != "regress":
            continue
        new, reason = derive(case, opts.max_bytes, opts.max_lines)
        if reason:
            skipped.append(f"{case['id']}: {reason}")
        for c in new:
            errs = caselib.validate_manifest(c)
            if errs:
                skipped.append(f"{c['id']}: {'; '.join(errs)}")
                continue
            (out_dir / f"{c['id']}.json").write_text(json.dumps(c, indent=1) + "\n")
            key = (c.get("split"), c["kind"])
            counts[key] = counts.get(key, 0) + 1
    for line in skipped:
        print(f"skipped {line}", file=sys.stderr)
    print(json.dumps({f"{s}/{k}": n for (s, k), n in sorted(counts.items())}))


if __name__ == "__main__":
    main()
