#!/usr/bin/env python3
"""Put curated case manifests into the case directory with a split and quality flags.

  assemble.py <curation directory> [--out bench/cases] [--dev-share 4]

The curation directory holds batch directories, each with case manifests and a
SUMMARY.json, and can hold flags.json ({case id: [flag, ...]}) for flags that a
person adds after a look at the diff. The split is by group, so every case of one advisory is in the
same split: a group is `dev` when the hash of its id modulo --dev-share is 0,
else `test`. Change the skill on dev numbers; read test numbers only to confirm.

Flags (a case with flags can be left out with `report.py --no-flagged`):
  medium-confidence   the curator was not sure that the commits are the right ones
  answer-leak         the diff holds text that states the weakness
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import caselib

def split_of(group, dev_share):
    return "dev" if int(hashlib.sha256(group.encode()).hexdigest(), 16) % dev_share == 0 else "test"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("curation")
    ap.add_argument("--out", default=str(caselib.CASES))
    ap.add_argument("--dev-share", type=int, default=4)
    opts = ap.parse_args()
    out = Path(opts.out)
    out.mkdir(parents=True, exist_ok=True)
    seen, bad = {}, []
    extra_path = Path(opts.curation) / "flags.json"
    extra = json.loads(extra_path.read_text()) if extra_path.exists() else {}
    counts = {}
    for batch in sorted(p for p in Path(opts.curation).iterdir() if p.is_dir() and (p / "SUMMARY.json").exists()):
        summary = {cid: g for g in json.loads((batch / "SUMMARY.json").read_text()) for cid in g.get("cases") or []}
        for path in sorted(batch.glob("*.json")):
            if path.name == "SUMMARY.json":
                continue
            case = json.loads(path.read_text())
            errs = caselib.validate_manifest(case)
            if case.get("id") in seen:
                errs.append(f"duplicate of {seen[case['id']]}")
            if errs:
                bad.append(f"{path}: {'; '.join(errs)}")
                continue
            seen[case["id"]] = path
            group = summary.get(case["id"], {})
            flags = []
            if group.get("confidence") not in (None, "high"):
                flags.append(f"{group['confidence']}-confidence")
            flags += [f for f in extra.get(case["id"], []) if f not in flags]
            case["split"] = split_of(case["group"], opts.dev_share)
            case["flags"] = flags
            if group.get("note"):
                case["curation_note"] = group["note"]
            (out / f"{case['id']}.json").write_text(json.dumps(case, indent=1) + "\n")
            key = (case["split"], case["kind"])
            counts[key] = counts.get(key, 0) + 1
    for line in bad:
        print(f"skipped {line}", file=sys.stderr)
    for split in ("dev", "test"):
        row = {kind: counts.get((split, kind), 0) for kind in caselib.KINDS}
        print(f"{split}: {sum(row.values())} cases {json.dumps(row)}")
    flagged = sorted(p.stem for p in out.glob("*.json") if json.loads(p.read_text()).get("flags"))
    print(f"{len(flagged)} flagged cases")


if __name__ == "__main__":
    main()
