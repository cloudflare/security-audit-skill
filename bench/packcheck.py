#!/usr/bin/env python3
"""Checks the tree as a commit of the working tree would hold it.

  packcheck.py [--keep]

The command copies each file that git tracks, or does not track and does not ignore, into a new directory. In the
copy it runs the tests of the skill scripts, the import check of the bench, and the pipeline examples, and it checks
that each relative link of a Markdown file of the skill points to a file of the copy. No session and no network.

A test that passes in the working tree can read a file that git ignores. This command finds that before a commit.
"""
import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import caselib

LINK = re.compile(r"\]\(([^)\s]+)\)")


def files():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=caselib.ROOT, check=True, capture_output=True).stdout
    return [f for f in out.decode().split("\0") if f and (caselib.ROOT / f).is_file()]


def links(top):
    """Relative links of the Markdown files outside the bench whose target is not in the copy."""
    bad = []
    for md in sorted(top.rglob("*.md")):
        rel = md.relative_to(top)
        if rel.parts[0] == "bench":
            continue
        text = re.sub(r"```.*?```", "", md.read_text(errors="replace"), flags=re.S)
        for target in LINK.findall(text):
            if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            path = target.split("#", 1)[0]
            if not (md.parent / path).exists():
                bad.append(f"{rel}: {target}")
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep", action="store_true", help="keep the copy and print its path")
    opts = ap.parse_args()
    top = Path(tempfile.mkdtemp(prefix="packcheck-"))
    names = files()
    for name in names:
        dest = top / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(caselib.ROOT / name, dest)
    skill = "skills/security-audit"
    steps = [
        ("validator tests", f"node --test {skill}/*.test.cjs"),
        ("diff review and unit review tests", f"node --test {skill}/diff-review/*.test.cjs {skill}/unit-review/*.test.cjs"),
        ("bench import check", f"{sys.executable} bench/selfcheck.py"),
        ("pipeline examples", f"{sys.executable} bench/pipelines.py"),
    ]
    failed = 0
    print(f"{len(names)} files in the copy")
    for label, command in steps:
        p = subprocess.run(["bash", "-c", command], cwd=top, capture_output=True, text=True)
        lines = [l for l in (p.stdout + p.stderr).splitlines() if l.strip()]
        summary = next((l.strip() for l in reversed(lines) if re.search(r"^# pass|scripts import|scenarios as expected", l.strip())), lines[-1] if lines else "")
        print(f"{label}: exit {p.returncode} ({summary})")
        if p.returncode != 0:
            failed += 1
            print("\n".join(lines[-25:]), file=sys.stderr)
    bad = links(top)
    print(f"links of the Markdown files: {len(bad)} without a target")
    for row in bad:
        print(f"  {row}")
    if opts.keep or failed or bad:
        print(f"copy: {top}")
    else:
        shutil.rmtree(top, ignore_errors=True)
    sys.exit(1 if failed or bad else 0)


if __name__ == "__main__":
    main()
