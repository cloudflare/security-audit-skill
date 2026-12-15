#!/usr/bin/env python3
"""Runs the pipeline examples of the skill on a small repository, with a stub in place of the agent.

  pipelines.py [--keep] [--only gitlab|github]

No model session and no network. The command makes a repository with a base branch and a change, then runs the
examples as the platform would: the script of a GitLab job as one shell script, the `run` steps of a GitHub job one
by one with their `if` conditions, step outputs, and working directory. A stub reads the prompt on stdin and gives
the reply that the scenario names. Stubs for `curl` and `gh` give the baseline artifact, or fail when the scenario
has none.

- `diff-review/examples/`: nothing to review, no finding, a blocking finding, a malformed reply, an agent that
  fails, the second check with each verdict, a baseline that is not available, and a review with the baseline of
  the audit example.
- `unit-review/examples/`: the first audit, a unit that fails, a push with no change after the last audit, a push
  with a change of one file, a scheduled audit with a baseline, and a repository with no file to review.

The GitLab jobs get the skill with their own lines from a git repository that the command makes from the skill of
the working tree.

The command tests that an example runs and gives the pipeline status that `DIFF-REVIEW.md` and `UNIT-REVIEW.md`
state. It does not test a platform: the checkout steps, the artifact steps, the rules of a job, and the comment job
are not run, and the answers of the platform to `curl` and `gh` are those of the stubs.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import caselib
import report

try:
    import yaml
except ImportError:  # the other bench scripts do not need it
    yaml = None

SKILL_DIR = caselib.ROOT / "skills" / "security-audit"
DIFF_EXAMPLES = SKILL_DIR / "diff-review" / "examples"
UNIT_EXAMPLES = SKILL_DIR / "unit-review" / "examples"

STUB = r'''#!/usr/bin/env python3
import json, os, re, sys
prompt = sys.stdin.read()
def log(text):
    if os.environ.get("STUB_LOG"):
        with open(os.environ["STUB_LOG"], "a") as f:
            f.write(text + "\n")
marker = "=== FINDINGS TO CHECK ==="
if marker in prompt:
    mode = os.environ.get("STUB_CHECK", "confirmed")
    log("check")
    if mode == "fail":
        sys.exit(1)
    if mode == "malformed":
        print("I could not complete the check.")
        sys.exit(0)
    ids = sorted(set(re.findall(r'"id":\s*"(F\d+-[0-9a-f]+)"', prompt.split(marker, 1)[1])))
    print(json.dumps({"verdicts": [{"id": i, "verdict": mode, "severity": "medium", "reason": "Stub verdict.", "evidence": "app.py:3"} for i in ids]}))
    sys.exit(0)
unit = re.search(r"^- Unit (u\d+), one of \d+\.", prompt, re.M)
if unit and "=== CHANGE DATA ===" not in prompt:
    # A packet of unit review mode: one finding for the unit, in app.py when the unit holds it.
    mode = os.environ.get("STUB_UNIT", "finding")
    own = re.findall(r"^- `([^`]+)` \(\d+ lines, this unit\)", prompt, re.M)
    log("unit " + unit.group(1))
    if mode == "fail-one" and "lib/m01.py" in own:
        sys.exit(1)
    file = "app.py" if "app.py" in own else own[0]
    print(json.dumps({"findings": [{"title": "Stub audit finding in " + file, "severity": "high", "confidence": "high",
                                    "category": "injection", "file": file, "line": 1, "attacker": "a remote user", "path": file + ":1",
                                    "missing_control": "none", "impact": "stub", "fix": "stub"}]}))
    sys.exit(0)
mode = os.environ.get("STUB_REVIEW", "none")
log("review")
if mode == "fail":
    sys.exit(1)
if mode == "malformed":
    print("I could not complete the review.")
    sys.exit(0)
findings = []
if mode != "none":
    severity, confidence = mode.split("/")
    findings.append({"title": "Stub finding", "severity": severity, "confidence": confidence, "change": "introduced",
                     "category": "injection", "file": "app.py", "line": 3, "attacker": "a remote user", "path": "app.py:3",
                     "missing_control": "none", "impact": "stub", "fix": "stub"})
reply = {"findings": findings}
known = prompt.split("## Known findings", 1)[1].split("## Diff", 1)[0] if "## Known findings" in prompt else ""
if known:
    reply["known"] = sorted(set(re.findall(r"^- (F-[0-9a-f]{10})\b", known, re.M)))
print(json.dumps(reply))
'''

# In place of the platform: the artifact of the audit job is the file that STUB_BASELINE names, when it exists.
STUB_CURL = r'''#!/usr/bin/env python3
import os, shutil, sys
args = sys.argv[1:]
source = os.environ.get("STUB_BASELINE", "")
if "/jobs/artifacts/" in args[-1] and "--output" in args and source and os.path.isfile(source):
    shutil.copyfile(source, args[args.index("--output") + 1])
    sys.exit(0)
sys.stderr.write("curl: (22) The requested URL returned error: 404\n")
sys.exit(22)
'''

STUB_GH = r'''#!/usr/bin/env python3
import os, shutil, sys
args = sys.argv[1:]
source = os.environ.get("STUB_BASELINE", "")
have = bool(source) and os.path.isfile(source)
if args[:2] == ["run", "list"]:
    print("7" if have else "")
    sys.exit(0)
if args[:2] == ["run", "download"] and have and args[args.index("--name") + 1] == "security-audit-baseline":
    target = args[args.index("--dir") + 1]
    os.makedirs(target, exist_ok=True)
    shutil.copyfile(source, os.path.join(target, "baseline.json"))
    sys.exit(0)
sys.stderr.write("no artifact\n")
sys.exit(1)
'''

# name, the change, variables, expected job status, text that the comment must hold (None: no comment file)
SCENARIOS = [
    ("nothing to review", "docs", {}, "success", None),
    ("no finding", "code", {"STUB_REVIEW": "none"}, "success", "no findings"),
    ("blocking finding", "code", {"STUB_REVIEW": "high/high"}, "failed", "Stub finding"),
    ("finding below the policy", "code", {"STUB_REVIEW": "medium/medium"}, "success", "Stub finding"),
    ("malformed reply", "code", {"STUB_REVIEW": "malformed"}, "failed", "not completed"),
    # The examples give the gate an empty reply when the agent command fails: the comment says so and the job fails.
    ("agent fails", "code", {"STUB_REVIEW": "fail"}, "failed", "not completed"),
    ("second check: refuted", "code", {"STUB_REVIEW": "medium/medium", "FAIL_ON": "medium", "SECOND_CHECK": "on", "STUB_CHECK": "refuted"},
     "success", "Second check: refuted"),
    ("second check: confirmed", "code", {"STUB_REVIEW": "medium/medium", "FAIL_ON": "medium", "SECOND_CHECK": "on", "STUB_CHECK": "confirmed"},
     "failed", "Second check: confirmed"),
    # Only a finding that the checker confirms blocks: `unclear` removes the block and stays in the comment.
    ("second check: unclear", "code", {"STUB_REVIEW": "medium/medium", "FAIL_ON": "medium", "SECOND_CHECK": "on", "STUB_CHECK": "unclear"},
     "success", "Second check: unclear"),
    ("second check: checker fails", "code", {"STUB_REVIEW": "medium/medium", "FAIL_ON": "medium", "SECOND_CHECK": "on", "STUB_CHECK": "fail"},
     "failed", "Stub finding"),
    ("second check: malformed verdicts", "code", {"STUB_REVIEW": "medium/medium", "FAIL_ON": "medium", "SECOND_CHECK": "on", "STUB_CHECK": "malformed"},
     "failed", "Stub finding"),
    ("second check: finding of confidence high", "code", {"STUB_REVIEW": "high/high", "FAIL_ON": "medium", "SECOND_CHECK": "on", "STUB_CHECK": "refuted"},
     "failed", "Stub finding"),
    # BASELINE is on and the platform has no artifact: the review runs without a baseline.
    ("baseline is not available", "code", {"STUB_REVIEW": "none", "BASELINE": "on"}, "success", "no findings"),
]


def git(args, cwd):
    return subprocess.run(["git", "-c", "user.name=bench", "-c", "user.email=bench@example.invalid", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


def make_skill_repo(top):
    """A git repository with the skill of the working tree, as the platform would serve it. Returns (directory, commit)."""
    repo = top / "skill-repo"
    shutil.copytree(SKILL_DIR, repo / "skills" / "security-audit")
    git(["init", "--quiet", "--initial-branch=main"], cwd=repo)
    git(["add", "-A"], cwd=repo)
    git(["commit", "--quiet", "-m", "skill"], cwd=repo)
    return repo, git(["rev-parse", "HEAD"], cwd=repo)


def make_checkout(root, change, modules=0):
    """A checkout of the change with `origin/main` as the target. Returns (directory, base commit).

    change: `docs` or `code` (the file that the change edits), or `empty` for a repository without code.
    modules: this number of files in `lib/`, so that an audit has more than one unit.
    """
    origin, work = root / "origin.git", root / "checkout"
    git(["init", "--quiet", "--bare", "--initial-branch=main", str(origin)], cwd=root)
    git(["clone", "--quiet", str(origin), str(work)], cwd=root)
    if change != "empty":
        (work / "app.py").write_text("import os\n\ndef run(name):\n    return name\n")
    if modules:
        (work / "lib").mkdir()
        for n in range(1, modules + 1):
            (work / "lib" / f"m{n:02d}.py").write_text(f"def f{n}(value):\n    return value + {n}\n")
    (work / "README.md").write_text("# Example\n")
    git(["add", "-A"], cwd=work)
    git(["commit", "--quiet", "-m", "base"], cwd=work)
    git(["push", "--quiet", "origin", "HEAD:main"], cwd=work)
    base = git(["rev-parse", "HEAD"], cwd=work)
    git(["checkout", "--quiet", "-b", "change"], cwd=work)
    if change == "code":
        (work / "app.py").write_text("import os\n\ndef run(name):\n    return os.popen(name).read()\n")
    else:
        (work / "README.md").write_text("# Example\n\nMore text.\n")
    git(["add", "-A"], cwd=work)
    git(["commit", "--quiet", "-m", "change"], cwd=work)
    return work, base


def shell(script, cwd, env):
    p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=cwd, env=env, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def base_env(root, variables):
    """The variables of a job. The stubs for `curl` and `gh` are first in PATH: no scenario reaches a network."""
    tools = root / "bin"
    if not tools.exists():
        tools.mkdir()
        (root / "stub.py").write_text(STUB)
        for name, text in (("curl", STUB_CURL), ("gh", STUB_GH)):
            (tools / name).write_text(text)
            (tools / name).chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "LANG", "TMPDIR")}
    env["PATH"] = f"{tools}{os.pathsep}{os.environ.get('PATH', '')}"
    env["REVIEW_AGENT"] = f"{sys.executable} {root / 'stub.py'}"
    env["STUB_LOG"] = str(root / "stub-calls.log")
    env.update(variables)
    return env


def calls(root, kind):
    """How many times the stub agent got a prompt of this kind (`review`, `check`, `unit`) in this scenario."""
    log = root / "stub-calls.log"
    return sum(1 for line in log.read_text().splitlines() if line.split()[0] == kind) if log.exists() else 0


def flat(script):
    """GitLab accepts a list in a list for `script` (a YAML anchor gives one)."""
    out = []
    for entry in script:
        out.extend(flat(entry) if isinstance(entry, list) else [entry])
    return out


def gitlab_job(example, name, root, work, skill, variables, ci):
    """Returns (status, log). GitLab runs the script entries of a job as one shell script."""
    doc = yaml.safe_load(example.read_text())
    job = doc[name]
    env = {k: str(v) for k, v in {**doc.get("variables", {}), **job.get("variables", {})}.items()}
    env.update(base_env(root, variables))
    env.update(SKILL_REPO_URL=str(skill[0]), SKILL_REF=skill[1], CI_API_V4_URL="https://gitlab.invalid/api/v4", CI_PROJECT_ID="1",
               CI_JOB_TOKEN="stub", CI_DEFAULT_BRANCH="main", CI_JOB_NAME=name, **ci)
    code, log = shell("\n".join(flat(job["script"])), work, env)
    allowed = job["allow_failure"].get("exit_codes", []) if isinstance(job.get("allow_failure"), dict) else []
    allowed = allowed if isinstance(allowed, list) else [allowed]
    return ("success" if code == 0 else "warning" if code in allowed else "failed"), log


def condition(text, outputs, failed):
    """The value of an `if` of a step. Knows only what the examples use: step outputs, ==, !=, &&, ||, brackets."""
    expr = re.sub(r"steps\.(\w+)\.outputs\.(\w+)", lambda m: repr(outputs.get((m.group(1), m.group(2)), "")), text)
    expr = expr.replace("&&", " and ").replace("||", " or ")
    if not re.fullmatch(r"[\w\s()'=!]*", expr):
        sys.exit(f"pipelines.py does not know this condition: {text}")
    # Without a status function a step runs only while no step before it failed.
    return not failed and bool(eval(expr, {"__builtins__": {}, "true": True, "false": False}))


def github_job(example, name, root, workspace, temp, variables, github):
    """Returns (status, log). Runs the `run` steps of the job; a `uses` step is not run."""
    doc = yaml.safe_load(example.read_text())
    job = doc["jobs"][name]
    cwd = workspace / ((job.get("defaults") or {}).get("run") or {}).get("working-directory", ".")
    temp.mkdir(exist_ok=True)
    env = {k: str(v) for k, v in doc.get("env", {}).items()}
    env.update(base_env(root, variables))
    env.update(RUNNER_TEMP=str(temp), GITHUB_WORKSPACE=str(workspace), GITHUB_REPOSITORY="example/example",
               GITHUB_WORKFLOW=str(doc.get("name", "")), **github)
    outputs, failed, log = {}, False, []
    for n, step in enumerate(job["steps"]):
        if "run" not in step:
            continue
        if not condition(str(step.get("if", "true")), outputs, failed):
            continue
        out_file = temp / f"github-output-{n}"
        out_file.write_text("")
        step_env = dict(env, GITHUB_OUTPUT=str(out_file))
        step_env.update({k: re.sub(r"\$\{\{.*?\}\}", "stub", str(v)) for k, v in step.get("env", {}).items()})
        code, text = shell(step["run"], cwd, step_env)
        log.append(f"[{step.get('name', n)}] exit {code} {text}")
        for line in out_file.read_text().splitlines():
            key, _, value = line.partition("=")
            if step.get("id"):
                outputs[(step["id"], key)] = value
        failed = failed or code != 0
    text = "\n".join(log)
    return ("failed" if failed else "warning" if "::warning::" in text else "success"), text


def diff_gitlab(root, work, base, skill, variables):
    """The review job of the diff review example. Returns (status, the comment file, log)."""
    status, log = gitlab_job(DIFF_EXAMPLES / "gitlab-ci.yml", "security-diff-review", root, work, skill, variables,
                             dict(CI_PIPELINE_SOURCE="merge_request_event", CI_MERGE_REQUEST_TARGET_BRANCH_NAME="main",
                                  CI_MERGE_REQUEST_DIFF_BASE_SHA=base))
    return status, work / "review-comment.md", log


def diff_github(root, work, _base, skill, variables):
    # The second checkout step of the example puts the skill repository here.
    if not (work / ".security-audit-skill").exists():
        (work / ".security-audit-skill").symlink_to(skill[0])
    temp = root / "runner-temp-diff"
    status, log = github_job(DIFF_EXAMPLES / "github-actions.yml", "review", root, work, temp, variables, dict(GITHUB_BASE_REF="main"))
    return status, temp / "review-comment.md", log


def audit_gitlab(root, work, skill, variables, event, run):
    """The audit job of the unit review example. Returns (status, the directory of the kept files, log)."""
    status, log = gitlab_job(UNIT_EXAMPLES / "gitlab-ci.yml", "security-unit-review", root, work, skill, variables,
                             dict(CI_PIPELINE_SOURCE=event, CI_COMMIT_BRANCH="main"))
    kept = root / f"artifacts-{run}"
    # The platform keeps the artifact paths and gives the next job a clean checkout.
    if (work / "security-audit-report").exists():
        shutil.move(str(work / "security-audit-report"), str(kept))
    return status, kept, log


def audit_github(root, work, skill, variables, event, run):
    # The two checkout steps of the example put the repository and the skill side by side.
    workspace = root / "workspace"
    if not workspace.exists():
        workspace.mkdir()
        (workspace / "repo").symlink_to(work)
        (workspace / "skill").symlink_to(skill[0])
    temp = root / f"runner-temp-{run}"
    status, log = github_job(UNIT_EXAMPLES / "github-actions.yml", "audit", root, workspace, temp, variables,
                             dict(GITHUB_EVENT_NAME=event, GITHUB_REF_NAME="main"))
    return status, temp / "audit" / "report", log


DIFF = {"gitlab": diff_gitlab, "github": diff_github}
AUDIT = {"gitlab": audit_gitlab, "github": audit_github}


def ids(directory):
    """The ids of the findings of a kept baseline, and whether the report and the SARIF file are there too."""
    try:
        baseline = json.loads((directory / "baseline.json").read_text())
    except (OSError, ValueError):
        return None
    if not all((directory / name).is_file() for name in ("report.md", "findings.json", "audit.sarif")):
        return None
    return sorted(f["id"] for f in baseline["findings"])


def audit_first(platform, root, skill):
    work, _ = make_checkout(root, "code", modules=13)
    git(["checkout", "--quiet", "main"], cwd=work)
    status, kept, log = AUDIT[platform](root, work, skill, {}, "push", 1)
    return work, status, kept, log


def s_first(platform, root, skill):
    _, status, kept, log = audit_first(platform, root, skill)
    found, units = ids(kept), calls(root, "unit")
    ok = found is not None and units >= 2 and len(found) == units
    return status, ok, f"{units} units, {len(found or [])} findings in the baseline", log


def s_unit_fails(platform, root, skill):
    work, _ = make_checkout(root, "code", modules=13)
    git(["checkout", "--quiet", "main"], cwd=work)
    status, kept, log = AUDIT[platform](root, work, skill, {"STUB_UNIT": "fail-one"}, "push", 1)
    found, units = ids(kept), calls(root, "unit")
    text = (kept / "report.md").read_text() if found is not None else ""
    ok = found is not None and len(found) == units - 1 and "Not reviewed" in text
    return status, ok, f"{units} units, {len(found or [])} findings, the report names the unit: {'yes' if 'Not reviewed' in text else 'no'}", log


def again(platform, root, skill, event, edit=False):
    """The first audit, then one more audit with its baseline. Returns (status, kept, log, ids before, units of each run)."""
    work, status, kept, log = audit_first(platform, root, skill)
    before, first = ids(kept), calls(root, "unit")
    if status != "success" or before is None:
        return status, kept, log, before, first, 0
    if edit:
        (work / "app.py").write_text("import os\n\ndef run(name):\n    return name.strip()\n")
        git(["commit", "--quiet", "-am", "edit"], cwd=work)
    status, kept, log = AUDIT[platform](root, work, skill, {"STUB_BASELINE": str(kept / "baseline.json")}, event, 2)
    return status, kept, log, before, first, calls(root, "unit") - first


def s_no_change(platform, root, skill):
    status, kept, log, before, _, second = again(platform, root, skill, "push")
    ok = second == 0 and before is not None and ids(kept) == before
    return status, ok, f"{second} units read again, the ids are {'kept' if ids(kept) == before else 'not kept'}", log


def s_one_file(platform, root, skill):
    status, kept, log, before, first, second = again(platform, root, skill, "push", edit=True)
    ok = 0 < second < first and before is not None and ids(kept) == before
    return status, ok, f"{second} of {first} units read again, the ids are {'kept' if ids(kept) == before else 'not kept'}", log


def s_schedule(platform, root, skill):
    status, kept, log, before, first, second = again(platform, root, skill, "schedule")
    ok = second == first and before is not None and ids(kept) == before
    return status, ok, f"{second} of {first} units read again, the ids are {'kept' if ids(kept) == before else 'not kept'}", log


def s_no_file(platform, root, skill):
    work, _ = make_checkout(root, "empty")
    git(["checkout", "--quiet", "main"], cwd=work)
    status, kept, log = AUDIT[platform](root, work, skill, {}, "push", 1)
    return status, not kept.exists() and calls(root, "unit") == 0, "no report" if not kept.exists() else "a report, none expected", log


def s_pair(platform, root, skill):
    """The audit of the target branch, then the diff review of the change with the baseline of that audit."""
    work, status, kept, log = audit_first(platform, root, skill)
    if status != "success" or ids(kept) is None:
        return status, False, "the audit gave no baseline", log
    base = git(["rev-parse", "HEAD"], cwd=work)
    git(["checkout", "--quiet", "change"], cwd=work)
    status, comment, log = DIFF[platform](root, work, base, skill, {"STUB_REVIEW": "none", "BASELINE": "on",
                                                                    "STUB_BASELINE": str(kept / "baseline.json")})
    text = comment.read_text(errors="replace") if comment.exists() else ""
    ok = "of the last audit that the reviewer saw again" in text and "Stub audit finding in app.py" in text
    return status, ok, "the comment names the known finding" if ok else "the comment does not name the known finding", log


# name, expected job status, the function that runs it
PAIR_SCENARIOS = [
    ("audit: first audit", "success", s_first),
    # Status 3 of the merge: the job shows a warning, and the report and the baseline are kept.
    ("audit: one unit fails", "warning", s_unit_fails),
    ("audit: push with no change after the last audit", "success", s_no_change),
    ("audit: push with a change of one file", "success", s_one_file),
    ("audit: schedule with a baseline", "success", s_schedule),
    ("audit: no file to review", "success", s_no_file),
    ("diff review with the baseline of the audit", "success", s_pair),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep", action="store_true", help="keep the directories of the scenarios and print the path")
    ap.add_argument("--only", choices=sorted(DIFF))
    opts = ap.parse_args()
    if yaml is None:
        sys.exit("pipelines.py needs the Python package `yaml` (PyYAML) to read the example files")
    top = Path(tempfile.mkdtemp(prefix="pipelines-"))
    skill = make_skill_repo(top)
    rows, wrong = [], 0

    def row(platform, name, want, status, ok, cell, root, log):
        nonlocal wrong
        ok = ok and status == want
        wrong += 0 if ok else 1
        rows.append([platform, name, want, status, cell, "ok" if ok else "WRONG"])
        if not ok:
            print(f"--- {platform}, {name}: {root}\n{log}\n", file=sys.stderr)

    for platform in ([opts.only] if opts.only else sorted(DIFF)):
        for n, (name, change, variables, want, text) in enumerate(SCENARIOS):
            root = top / f"{platform}-{n:02d}"
            root.mkdir()
            work, base = make_checkout(root, change)
            status, comment, log = DIFF[platform](root, work, base, skill, variables)
            if text is None:
                comment_ok = not comment.exists()
                cell = "no comment" if comment_ok else "a comment, none expected"
            else:
                comment_ok = comment.exists() and text.lower() in comment.read_text(errors="replace").lower()
                cell = "the comment is as expected" if comment_ok else f"the comment does not hold \"{text}\""
            row(platform, name, want, status, comment_ok, cell, root, log)
        for n, (name, want, run) in enumerate(PAIR_SCENARIOS, start=len(SCENARIOS)):
            root = top / f"{platform}-{n:02d}"
            root.mkdir()
            status, ok, cell, log = run(platform, root, skill)
            row(platform, name, want, status, ok, cell, root, log)
    print(report.table(rows, ["example", "scenario", "expected status", "status", "output", "result"]))
    print(f"{len(rows) - wrong} of {len(rows)} scenarios as expected")
    if opts.keep or wrong:
        print(f"directories: {top}")
    else:
        shutil.rmtree(top, ignore_errors=True)
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
