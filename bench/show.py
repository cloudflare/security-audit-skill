#!/usr/bin/env python3
"""Show what one session did: its tool calls in order, its findings with the judge verdicts, and the truth.

  show.py <arm>@<hash> <case id> [--rep 1] [--text]

Use it to see why a case was missed: which files and lines the reviewer read,
and what it reported in place of the known weakness.
"""
import argparse
import gzip
import json
import sys

import caselib

RUNS = caselib.WORK / "runs"


def tool_calls(stream):
    with gzip.open(stream, "rt", errors="replace") as f:
        for line in f:
            if '"tool_use"' not in line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            for block in (ev.get("message") or {}).get("content") or []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    yield block.get("name"), block.get("input") or {}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run")
    ap.add_argument("case")
    ap.add_argument("--rep", type=int, default=1)
    ap.add_argument("--text", action="store_true", help="print the whole output of the session")
    opts = ap.parse_args()
    out = RUNS / opts.run / opts.case / f"r{opts.rep}"
    if not (out / "result.json").exists():
        sys.exit(f"{out} has no result")
    result = json.loads((out / "result.json").read_text())
    case = next((c for c in caselib.load_cases(str(caselib.CASES), None, {opts.case}) if c["id"] == opts.case), None)
    packet = result.get("packet") or {}
    print(f"{opts.case} [{result.get('kind')}, {result.get('language')}] status={result.get('status')} "
          f"wall={result.get('wall_s')}s turns={result.get('turns')} packet={packet.get('bytes')}B "
          f"lenses={','.join(packet.get('lenses') or [])}")
    if case and case.get("truth"):
        print(f"truth: {case['truth'].get('summary')}")
        for loc in case["truth"].get("locations") or []:
            print(f"  at {loc.get('file')}:{'-'.join(str(n) for n in loc.get('lines') or [])}")
    if (out / "stream.jsonl.gz").exists():
        for name, args in tool_calls(out / "stream.jsonl.gz"):
            where = args.get("file_path") or args.get("path") or ""
            where = where.split("/ws/", 1)[-1]
            extra = ""
            if name == "Read" and (args.get("offset") or args.get("limit")):
                extra = f" lines {args.get('offset') or 1}+{args.get('limit') or ''}"
            if name in ("Grep", "Glob"):
                extra = f" pattern {args.get('pattern')!r}" + (f" glob {args.get('glob')!r}" if args.get("glob") else "")
            print(f"  {name} {where}{extra}"[:220])
    verdicts = {}
    if (out / "judge.json").exists():
        verdicts = {v["index"]: v for v in json.loads((out / "judge.json").read_text()).get("verdicts") or []}
    if (out / "noted.json").exists():
        noted = json.loads((out / "noted.json").read_text())
        print(f"noted in other text: {noted.get('noted')}: {str(noted.get('reason'))[:400]}")
    for i, f in enumerate(result.get("findings") or []):
        v = verdicts.get(i) or {}
        print(f"finding {i}: {v.get('verdict', '-')} [{f.get('severity')}/{f.get('confidence')}"
              f"{', blocking' if f.get('blocking') else ''}] {f.get('file')}:{f.get('line')} {f.get('title')}")
        if v.get("reason"):
            print(f"  judge: {v['reason'][:300]}")
    if opts.text and (out / "output.txt").exists():
        print((out / "output.txt").read_text())


if __name__ == "__main__":
    main()
