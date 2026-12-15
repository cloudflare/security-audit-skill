#!/usr/bin/env python3
"""Curation helpers: turn a fixed advisory into benchmark cases.

  curate.py clone <owner/repo>
  curate.py fetch <owner/repo> <sha>
  curate.py deepen <owner/repo> <YYYY-MM-DD>
  curate.py fixinfo <owner/repo> <fix-sha> [<first-parent-sha>]
  curate.py blame <owner/repo> <fix-sha> [<first-parent-sha>]
  curate.py nearby <owner/repo> <sha> [--count N] [--path DIR]
  curate.py check <case.json> [...]
  curate.py leaks <case.json> [...]

All git data stays under the benchmark work directory.
"""
import argparse
import collections
import fcntl
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import caselib
from caselib import git

DEEPEN_FLOOR = "2021-01-01"
SECURITY_WORDS = re.compile(
    r"secur|vuln|cve-|ghsa|exploit|inject|xss|csrf|ssrf|travers|sanitiz|escap|overflow|"
    r"bypass|auth|permission|privilege|dos\b|denial|leak|harden|unsafe|malicious", re.I)
# Text in a diff that can state the weakness of a vulnerable case to the reviewer.
LEAK_WORDS = re.compile(
    r"GHSA-|CVE-\d|vulnerab|security (fix|issue|advisor)|exploit|injection|traversal|\bXSS\b|\bSSRF\b|"
    r"prototype pollution|\bDoS\b|denial.of.service|regression test", re.I)


def parent_of(repo, sha, parent=None):
    d = caselib.repo_dir(repo)
    return git(["rev-parse", parent or f"{sha}^1"], cwd=d).strip()


def cmd_clone(a):
    print(caselib.ensure_repo(a.repo))


def cmd_fetch(a):
    print(caselib.ensure_commit(a.repo, a.sha))


def cmd_deepen(a):
    """Move the clone boundary back to a date, for a blame that ends at the boundary."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", a.since) or a.since < DEEPEN_FLOOR:
        sys.exit(f"date must be YYYY-MM-DD and not before {DEEPEN_FLOOR}")
    d = caselib.ensure_repo(a.repo)
    with open(d / "bench.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        head = git(["symbolic-ref", "HEAD"], cwd=d).strip()
        git(["fetch", "--quiet", f"--filter=blob:limit={caselib.BLOB_LIMIT}", f"--shallow-since={a.since}",
             "origin", f"+{head}:{head}"], cwd=d)
    dates = git(["log", "--first-parent", "--format=%as", head], cwd=d).split()
    print(f"{len(dates)} first-parent commits on the default branch, oldest {dates[-1]}")


def cmd_fixinfo(a):
    caselib.ensure_repo(a.repo)
    fix = caselib.ensure_commit(a.repo, a.sha)
    d = caselib.repo_dir(a.repo)
    par = parent_of(a.repo, fix, a.parent)
    print(f"fix     {fix}\nparent  {par}")
    print(git(["log", "-1", "--format=author-date %aI%nsubject %s%n%b", fix], cwd=d).strip()[:1500])
    print("\nrole    +add  -del  path")
    for line in git(["diff", "--numstat", "--no-renames", par, fix], cwd=d).splitlines():
        add, dele, path = line.split("\t", 2)
        print(f"{caselib.path_role(path):7} {add:>5} {dele:>5}  {path}")


def cmd_blame(a):
    """Which earlier commits wrote the lines the fix replaced or sits next to."""
    caselib.ensure_repo(a.repo)
    fix = caselib.ensure_commit(a.repo, a.sha)
    d = caselib.repo_dir(a.repo)
    par = parent_of(a.repo, fix, a.parent)
    shallow = set()
    sh = d / "shallow"
    if sh.exists():
        shallow = set(sh.read_text().split())
    counts = collections.Counter()
    where = collections.defaultdict(set)
    diff = git(["diff", "-U0", "--no-renames", par, fix], cwd=d)
    path = None
    for line in diff.splitlines():
        if line.startswith("--- "):
            path = None if line.endswith("/dev/null") else line[6:]
        m = re.match(r"@@ -(\d+)(?:,(\d+))? \+", line)
        if not m or path is None or caselib.path_role(path) != "source":
            continue
        start, count = int(m.group(1)), int(m.group(2) or 1)
        if count == 0:  # pure insertion: blame the surrounding lines
            lo, hi = max(1, start - 2), start + 3
        else:
            lo, hi = start, start + count - 1
        p = git(["blame", "--line-porcelain", "-w", "-L", f"{lo},{hi}", par, "--", path], cwd=d, check=False)
        if p.returncode != 0:
            continue
        for bl in p.stdout.splitlines():
            if re.match(r"^[0-9a-f]{40} \d+ \d+", bl):
                sha = bl.split()[0]
                counts[sha] += 1
                where[sha].add(path)
    print("lines  commit        date        boundary  +add/-del files  subject")
    for sha, n in counts.most_common(12):
        meta = git(["log", "-1", "--format=%as\t%s", sha], cwd=d).strip().split("\t", 1)
        stat = git(["show", "--shortstat", "--format=", sha], cwd=d, check=False).stdout.strip()
        nums = re.findall(r"(\d+) (file|insertion|deletion)", stat)
        short = "/".join(f"{v}{k[0]}" for v, k in nums)
        flag = "SHALLOW " if sha in shallow else "-       "
        print(f"{n:5}  {sha[:12]}  {meta[0]}  {flag}  {short:16} {meta[1][:70]}")
        print(f"       files: {', '.join(sorted(where[sha]))[:160]}")
    print("\nSHALLOW = clone boundary; the real origin of those lines is older than the clone window.")


def cmd_nearby(a):
    """Ordinary commits before <sha>: candidates for benign cases."""
    caselib.ensure_repo(a.repo)
    sha = caselib.ensure_commit(a.repo, a.sha)
    d = caselib.repo_dir(a.repo)
    args = ["log", "--no-merges", "--first-parent", f"-{a.scan}", "--format=%H\t%as\t%s", sha]
    if a.path:
        args += ["--", a.path]
    shown = 0
    print("commit        date        src-files +add  -del  subject")
    for line in git(args, cwd=d).splitlines():
        h, date, subject = line.split("\t", 2)
        if h == sha:
            continue
        src = add = dele = 0
        for row in git(["show", "--numstat", "--no-renames", "--format=", h], cwd=d).splitlines():
            x, y, path = row.split("\t", 2)
            if caselib.path_role(path) == "source" and x != "-":
                src += 1
                add += int(x)
                dele += int(y)
        if src == 0 or not (a.min <= add + dele <= a.max):
            continue
        mark = "  [security-word]" if SECURITY_WORDS.search(subject) else ""
        print(f"{h[:12]}  {date}  {src:9} {add:5} {dele:5}  {subject[:80]}{mark}")
        shown += 1
        if shown >= a.count:
            break


def cmd_check(a):
    bad = 0
    for path in a.case:
        case = json.loads(Path(path).read_text())
        errs, warns, info = caselib.check_case(case)
        status = "FAIL" if errs else "ok"
        print(f"{status:4} {case.get('id', path)} {json.dumps(info)}")
        for e in errs:
            print(f"     error: {e}")
        for w in warns:
            print(f"     warn:  {w}")
        bad += bool(errs)
    sys.exit(1 if bad else 0)


def cmd_leaks(a):
    """Changed lines of vulnerable cases that can state the answer. A person decides the `answer-leak` flag."""
    for path in a.case:
        case = json.loads(Path(path).read_text())
        if not caselib.KINDS.get(case.get("kind")):
            continue
        caselib.ensure_repo(case["repo"])
        for side in ("base", "head"):
            for sha in filter(None, (case[side]["commit"], case[side].get("overlay_from"))):
                caselib.ensure_commit(case["repo"], sha)
        d, base, head = caselib.ensure_case_refs(case)
        diff = git(["diff", "--no-color", base, head], cwd=d, text=False).decode("utf-8", "replace")
        hits = [line for line in diff.splitlines()
                if line[:1] in "+-" and not line.startswith(("+++", "---")) and LEAK_WORDS.search(line)]
        if hits:
            print(f"{case['id']}: {len(hits)} lines")
            for line in hits[:a.show]:
                print(f"    {line[:170]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("clone"); s.add_argument("repo"); s.set_defaults(fn=cmd_clone)
    s = sub.add_parser("fetch"); s.add_argument("repo"); s.add_argument("sha"); s.set_defaults(fn=cmd_fetch)
    s = sub.add_parser("deepen"); s.add_argument("repo"); s.add_argument("since"); s.set_defaults(fn=cmd_deepen)
    for name, fn in (("fixinfo", cmd_fixinfo), ("blame", cmd_blame)):
        s = sub.add_parser(name); s.add_argument("repo"); s.add_argument("sha")
        s.add_argument("parent", nargs="?"); s.set_defaults(fn=fn)
    s = sub.add_parser("nearby"); s.add_argument("repo"); s.add_argument("sha")
    s.add_argument("--count", type=int, default=15); s.add_argument("--scan", type=int, default=150)
    s.add_argument("--min", type=int, default=25); s.add_argument("--max", type=int, default=600)
    s.add_argument("--path"); s.set_defaults(fn=cmd_nearby)
    s = sub.add_parser("check"); s.add_argument("case", nargs="+"); s.set_defaults(fn=cmd_check)
    s = sub.add_parser("leaks"); s.add_argument("case", nargs="+"); s.add_argument("--show", type=int, default=6)
    s.set_defaults(fn=cmd_leaks)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
