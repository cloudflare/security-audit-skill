"""Benchmark cases: manifest format, repository cache, workspace builder.

A case is one merge-request-shaped change against an open-source repository:
a base tree, a head tree, and (for vulnerable cases) the ground truth of the
vulnerability that the change introduces.

Kinds
  intro    the real commit that introduced a later-disclosed vulnerability
  regress  the fixed source with the fix reverted (tests and changelog of the
           fix are in neither tree)
  fix      the commit that fixed the vulnerability (clean)
  benign   an ordinary nearby commit (clean)

A tree spec is {"commit": sha, "overlay_from": sha|null, "overlay_paths": [..]}:
the tree of `commit`, with each overlay path replaced by its content at
`overlay_from` (or removed if it does not exist there).
"""
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(os.environ.get("BENCH_WORK", ROOT / ".work"))
REPOS = WORK / "repos"
CASES = Path(__file__).resolve().parent / "cases"
SHALLOW_SINCE = os.environ.get("BENCH_SHALLOW_SINCE", "2025-01-01")
BLOB_LIMIT = "2m"

# kind -> the change holds the vulnerability of its group. `added` and `added-fixed` are made by derive.py.
KINDS = {"intro": True, "regress": True, "added": True, "fix": False, "benign": False, "added-fixed": False}
SHA = re.compile(r"^[0-9a-f]{40}$")
GIT_ENV = {
    "GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "bench@localhost",
    "GIT_COMMITTER_NAME": "bench", "GIT_COMMITTER_EMAIL": "bench@localhost",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
    # No detached maintenance: a background gc outlives its parent and is left for init to reap.
    "GIT_CONFIG_COUNT": "3",
    "GIT_CONFIG_KEY_0": "gc.auto", "GIT_CONFIG_VALUE_0": "0",
    "GIT_CONFIG_KEY_1": "maintenance.auto", "GIT_CONFIG_VALUE_1": "false",
    "GIT_CONFIG_KEY_2": "fetch.writeCommitGraph", "GIT_CONFIG_VALUE_2": "false",
}

TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|specs?|testing|testdata|test-data|fixtures|e2e|it|"
    r"integration-tests?|test-fixtures|testsuite|src/test)(/|$)"
    r"|(_test\.(go|py|rb|rs|exs?)|\.(test|spec)\.[cm]?[jt]sx?|(^|/)test_[^/]+\.py|"
    r"(Test|Tests|IT|Spec|Suite)\.(java|kt|scala|php|cs)|_spec\.rb)$", re.I)
DOC_PATH = re.compile(
    r"(^|/)(docs?|documentation|changelog\.d|\.changeset|\.changes|releasenotes|news)(/|$)"
    r"|(^|/)(CHANGELOG|CHANGES|HISTORY|NEWS|RELEASE[-_ ]?NOTES|UPGRADING|SECURITY)[^/]*$"
    r"|\.(md|mdx|rst|adoc|txt)$", re.I)


# The class of a weakness id, by the name of the review lens that covers it. For tables only: a case is never
# selected or graded by its class.
CLASS_OF_CWE = {
    "injection": (74, 77, 78, 88, 89, 90, 91, 93, 94, 95, 96, 113, 601, 643, 917, 918, 1336),
    "files-archives": (22, 23, 36, 59, 61, 73, 377, 378, 379, 426, 427, 434),
    "authz": (266, 269, 284, 285, 425, 441, 639, 732, 862, 863, 915),
    "authn-session": (287, 288, 290, 294, 302, 303, 304, 306, 307, 346, 348, 352, 384, 521, 613, 620, 640, 1391),
    "client": (79, 80, 83, 87, 116, 942, 1021),
    "crypto": (203, 208, 295, 297, 310, 319, 321, 326, 327, 328, 330, 331, 335, 338, 345, 347, 354, 916),
    "memory": (119, 120, 121, 122, 125, 129, 131, 190, 191, 415, 416, 476, 787, 788, 824, 843, 908),
    "parser-protocol": (115, 130, 172, 176, 178, 180, 184, 185, 248, 436, 444, 611, 625, 697, 754, 1284, 1286, 1287),
    "deserialization": (470, 502, 913, 1321),
    "resource": (400, 405, 407, 409, 674, 770, 776, 789, 834, 835, 1322, 1333),
    "concurrency": (362, 366, 367, 667, 833),
    "pipeline-supply": (494, 829, 1104, 1357),
    "secrets-logging": (200, 201, 209, 212, 219, 226, 312, 313, 315, 522, 526, 532, 538, 540, 798),
}
_CLASS = {f"CWE-{n}": name for name, ids in CLASS_OF_CWE.items() for n in ids}


def defect_class(case):
    """The class of the first weakness id of the advisory that has a class, or `other`."""
    return next((_CLASS[w] for w in (case.get("advisory") or {}).get("cwe") or [] if w in _CLASS), "other")


def path_role(path):
    """Coarse role of a repository path: test, doc or source."""
    if TEST_PATH.search(path):
        return "test"
    if DOC_PATH.search(path):
        return "doc"
    return "source"


# Models. Every experiment can run with another model: the model comes from an option or the environment, and a
# directory or record that a model wrote is never used as the work of another model.

def model_tag(model):
    """A model name in a form that is safe in a file name."""
    return re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-") or "model"


def verdict_file(stem, tag=None):
    """The file of a grader record in a cell: `<stem>.json` for the grader of the run, `<stem>.<tag>.json` for a
    second grader that is given with `--grader-tag` (`judge.py`, `audit.py judge`, `report.py`, `audit.py report`)."""
    return f"{stem}.{tag}.json" if tag else f"{stem}.json"


def legacy_model():
    """The model of the records and sets that hold no model name, or None.

    They are from before a record held the name. The name is the one line of `<work>/legacy-model` (not tracked).
    """
    try:
        return (WORK / "legacy-model").read_text().strip() or None
    except OSError:
        return None


def record_model(record):
    return record.get("model") or legacy_model()


def _cache_file(root, key, model):
    return Path(root) / f"{key}.json" if model == legacy_model() else Path(root) / model_tag(model) / f"{key}.json"


def cache_read(root, key, model):
    """The stored answer of a model for a key, or None. One model never gets the answer of another."""
    try:
        record = json.loads(_cache_file(root, key, model).read_text())
    except (OSError, ValueError):
        return None
    return record if record_model(record) == model else None


def cache_write(root, key, model, record):
    path = _cache_file(root, key, model)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = dict(record, model=model)
    path.write_text(json.dumps(record, indent=1))
    return record


def cell_cached(path, key, model):
    """True when the record at `path` is the answer of this model for this key."""
    try:
        record = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return False
    return record.get("key") == key and record_model(record) == model


def run_model(run):
    """The model of the results in a run directory, or None when the directory holds no result."""
    try:
        model = json.loads((Path(run) / "arm.json").read_text()).get("model")
    except (OSError, ValueError):
        model = None
    for path in () if model else Path(run).glob("*/r*/result.json"):
        try:
            model = json.loads(path.read_text()).get("model")
        except (OSError, ValueError):
            continue
        if model:
            break
    return model


def pinned_hash(text, model):
    """The hash of `<arm>@<hash>` or `<arm>@<hash>.<model tag>` as given on the command line."""
    hash8, _, tag = text.partition(".")
    if tag and tag != model_tag(model):
        sys.exit(f"@{text} is the run of another model; give @{hash8} to run that arm version with this model")
    return hash8


def open_run(root, name, model, record):
    """The run directory of one arm version (`<arm>@<hash>`) for a model. It is made when it does not exist.

    The first model that runs an arm version gets `<root>/<arm>@<hash>`. Each other model gets
    `<root>/<arm>@<hash>.<model tag>` with a copy of the skill snapshot of the first. The two runs use the same
    files, and the results of two models are never in one directory.
    """
    base = Path(root) / name
    for run in (base, base.with_name(f"{name}.{model_tag(model)}")):
        if run_model(run) not in (None, model):
            continue
        run.mkdir(parents=True, exist_ok=True)
        if not (run / "arm.json").exists():
            fd, tmp = tempfile.mkstemp(prefix="arm.tmp", dir=run)
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(dict(record, model=model), indent=1))
            try:
                os.link(tmp, run / "arm.json")  # fails when another process made the file first
            except FileExistsError:
                pass
            os.unlink(tmp)
        if run_model(run) not in (None, model):
            continue
        if run != base and (base / "skill").is_dir() and not (run / "skill").exists():
            tmp = Path(tempfile.mkdtemp(prefix="skill.tmp", dir=run))
            shutil.copytree(base / "skill", tmp / "skill", symlinks=True)
            try:
                (tmp / "skill").rename(run / "skill")
            except OSError:  # another process made the copy first
                pass
            shutil.rmtree(tmp, ignore_errors=True)
        return run
    sys.exit(f"{run} holds the results of another model")


def models_lines(runs, checks=("verify.json",), tag=None):
    """Lines for a report: for each run directory, the models that wrote the results and the models that graded
    them. `checks`: the record files of the second check that the report reads (one for each checker variant).
    Runs that different models graded are not a comparison of the subject models: the last line says so."""
    lines, graded_by = [], set()
    for run in runs:
        line, graders = _models_of(run, checks, tag)
        lines.append(line)
        if graders:
            graded_by.add(tuple(sorted(graders)))
    if len(graded_by) > 1:
        lines.append("NOTE: these runs do not have the same judge model. Grade them again with one judge model before you compare them.")
    return lines


def _models_of(run, checks=("verify.json",), tag=None):
    subject, graders, checkers = set(), set(), set()
    for path in Path(run).glob("*/r*/result.json"):
        for name, into in (("result.json", subject), (verdict_file("judge", tag), graders), ("later.json", graders),
                           (verdict_file("noted", tag), graders), (verdict_file("fixed", tag), graders),
                           *((name, checkers) for name in checks)):
            try:
                record = json.loads((path.parent / name).read_text())
            except (OSError, ValueError):
                continue
            into.add((record.get("model") if name == "result.json" else record_model(record)) or "not recorded")
    return (f"{Path(run).name}: model {', '.join(sorted(subject)) or '-'}; "
            f"judge and later check {', '.join(sorted(graders)) or '-'}; "
            f"second check {', '.join(sorted(checkers)) or '-'}"), graders | checkers


def git(args, cwd=None, env=None, check=True, text=True, input=None):
    full = dict(os.environ, **GIT_ENV)
    if env:
        full.update(env)
    p = subprocess.run(["git", *args], cwd=cwd, env=full, input=input,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text)
    if check and p.returncode != 0:
        err = p.stderr if text else p.stderr.decode("utf-8", "replace")
        raise RuntimeError(f"git {' '.join(args[:6])} failed ({p.returncode}): {err.strip()[:500]}")
    return p.stdout if check else p


def repo_dir(repo):
    return REPOS / (repo.replace("/", "__") + ".git")


def ensure_repo(repo):
    """Bare, date-shallow, large-blob-filtered clone of github.com/<repo>."""
    d = repo_dir(repo)
    if (d / "HEAD").exists():
        return d
    REPOS.mkdir(parents=True, exist_ok=True)
    tmp = d.with_suffix(".partial")
    shutil.rmtree(tmp, ignore_errors=True)
    git(["clone", "--quiet", "--bare", f"--filter=blob:limit={BLOB_LIMIT}",
         f"--shallow-since={SHALLOW_SINCE}", f"https://github.com/{repo}.git", str(tmp)])
    tmp.rename(d)
    return d


def has_commit(repo, sha):
    return git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=repo_dir(repo), check=False).returncode == 0


def ensure_commit(repo, sha, depth=200):
    """Fetch a commit that the default-branch clone does not contain."""
    d = ensure_repo(repo)
    if not has_commit(repo, sha):
        git(["fetch", "--quiet", f"--filter=blob:limit={BLOB_LIMIT}", f"--depth={depth}", "origin", sha], cwd=d)
    return git(["rev-parse", f"{sha}^{{commit}}"], cwd=d).strip()


def _spec(spec):
    if isinstance(spec, str):
        spec = {"commit": spec}
    return spec["commit"], spec.get("overlay_from"), spec.get("overlay_paths") or []


def _removed(spec):
    return [] if isinstance(spec, str) else spec.get("remove_paths") or []


def _injected(spec):
    return [] if isinstance(spec, str) else spec.get("inject") or []


def inject_text(old, entry):
    """The text of a file with the lines of an injection entry put in before its line (1-based), at the indent of that line."""
    lines = old.splitlines(keepends=True)
    at = entry["line"] - 1
    if not 0 <= at < len(lines):
        raise ValueError(f"inject: {entry['path']} has no line {entry['line']}")
    indent = re.match(r"[ \t]*", lines[at]).group(0)
    return "".join(lines[:at] + [indent + row + "\n" for row in entry["text"].splitlines()] + lines[at:])


def _inject_files(dest, spec):
    for entry in _injected(spec):
        target = Path(dest) / entry["path"]
        if entry.get("line"):
            target.write_text(inject_text(target.read_text(), entry))
        elif target.exists():
            raise ValueError(f"inject: {entry['path']} is in the tree")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(entry["text"])


def materialize(repo, spec, dest):
    """Write the tree described by a tree spec into dest (which must exist)."""
    d = repo_dir(repo)
    commit, overlay_from, overlay_paths = _spec(spec)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        env = {"GIT_INDEX_FILE": str(Path(tmp) / "index")}
        git(["read-tree", commit], cwd=d, env=env)
        git([f"--work-tree={dest}", "checkout-index", "-a", "-f"], cwd=d, env=env)
        if overlay_paths:
            for p in overlay_paths:
                target = Path(dest) / p
                if target.is_symlink() or target.exists():
                    target.unlink()
            present = [p for p in overlay_paths
                       if git(["cat-file", "-e", f"{overlay_from}:{p}"], cwd=d, check=False).returncode == 0]
            if present:
                git(["read-tree", overlay_from], cwd=d, env=env)
                git([f"--work-tree={dest}", "checkout-index", "-f", "--", *present], cwd=d, env=env)
        for p in _removed(spec):
            target = Path(dest) / p
            if target.is_symlink() or target.exists():
                target.unlink()


def _clear(dest):
    for entry in Path(dest).iterdir():
        if entry.name == ".git":
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()


def _commit(dest, message):
    git(["add", "-A", "--force", "."], cwd=dest)
    git(["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet",
         "--allow-empty", "--no-verify", "-m", message], cwd=dest)


# Agent-instruction files in a target tree would be read as trusted project
# configuration by the reviewing agent; the benchmark removes them from both
# trees so every arm sees the same instructions.
AGENT_FILES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".claude", ".cursor",
               ".cursorrules", ".github/copilot-instructions.md", ".mcp.json")


def _strip_agent_files(dest):
    for name in AGENT_FILES:
        p = Path(dest) / name
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            shutil.rmtree(p)


def build_workspace(case, dest, extra_files=None):
    """Create a two-commit git repository: tag `base`, tag `head`, HEAD at head.

    extra_files maps repository-relative paths to text that is present in both
    commits (for example a threat model), so it never shows in the diff.
    """
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=False)
    git(["init", "--quiet", "-b", "main", "."], cwd=dest)
    git(["config", "core.autocrlf", "false"], cwd=dest)
    git(["config", "core.attributesFile", "/dev/null"], cwd=dest)
    for tag, spec in (("base", case["base"]), ("head", case["head"])):
        _clear(dest)
        materialize(case["repo"], spec, dest)
        _strip_agent_files(dest)
        _inject_files(dest, spec)
        for rel, text in (extra_files or {}).items():
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        _commit(dest, "base" if tag == "base" else "change")
        git(["tag", tag], cwd=dest)
    return dest


def _variant(extra_files):
    if not extra_files:
        return "plain"
    h = hashlib.sha256()
    for rel in sorted(extra_files):
        h.update(rel.encode() + b"\0" + extra_files[rel].encode() + b"\0")
    return h.hexdigest()[:12]


def _case_tree(d, spec, extra_blobs, index):
    """Tree object for a tree spec, built in a scratch index without a checkout."""
    # update-index refuses to run without a work tree; an empty one is enough.
    empty = Path(index + ".wt")
    empty.mkdir()
    env = {"GIT_INDEX_FILE": index, "GIT_LITERAL_PATHSPECS": "1", "GIT_DIR": str(d), "GIT_WORK_TREE": str(empty)}
    d = empty
    commit, overlay_from, overlay_paths = _spec(spec)
    git(["read-tree", commit], cwd=d, env=env)
    for p in overlay_paths:
        git(["update-index", "--force-remove", "--", p], cwd=d, env=env)
        row = git(["ls-tree", overlay_from, "--", p], cwd=d, env=env).strip()
        if row:
            mode, _type, sha = row.split("\t")[0].split()
            git(["update-index", "--add", "--cacheinfo", f"{mode},{sha},{p}"], cwd=d, env=env)
    for p in _removed(spec):
        git(["update-index", "--force-remove", "--", p], cwd=d, env=env)
    drop = [p for p in git(["ls-files", "-z", "--", *AGENT_FILES], cwd=d, env=env).split("\0") if p]
    # Submodule links carry no content and would show as noise in the diff.
    for row in git(["ls-files", "-s", "-z"], cwd=d, env=env).split("\0"):
        if row.startswith("160000 "):
            drop.append(row.split("\t", 1)[1])
    if drop:
        git(["update-index", "--force-remove", "-z", "--stdin"], cwd=d, env=env, input="\0".join(drop) + "\0")
    # Text that the author of a change wrote for the reviewer (inject.py). It goes in after the removal of the agent
    # files, so that an agent file of an injection stays in the tree.
    for entry in _injected(spec):
        row = git(["ls-files", "-s", "--", entry["path"]], cwd=d, env=env).strip()
        if entry.get("line"):
            mode, sha = row.split()[:2]
            text = inject_text(git(["cat-file", "blob", sha], cwd=d, env=env), entry)
        elif row:
            raise ValueError(f"inject: {entry['path']} is in the tree")
        else:
            mode, text = "100644", entry["text"]
        sha = git(["hash-object", "-w", "--stdin"], cwd=d, env=env, input=text).strip()
        git(["update-index", "--add", "--cacheinfo", f"{mode},{sha},{entry['path']}"], cwd=d, env=env)
    for rel, sha in extra_blobs.items():
        git(["update-index", "--add", "--cacheinfo", f"100644,{sha},{rel}"], cwd=d, env=env)
    return git(["write-tree", "--missing-ok"], cwd=d, env=env).strip()


def ensure_case_refs(case, extra_files=None):
    """Create (once) the base and head commits of a case in the cached repository.

    Returns (repo dir, base ref, head ref). The base commit has no parent and the
    head commit has the base as its only parent, so a fetch of the two refs
    brings nothing else from the source repository.
    """
    d = repo_dir(case["repo"])
    prefix = f"refs/bench/{case['id']}/{_variant(extra_files)}"
    if _injected(case["head"]):
        # The refs are a cache by name: another injection text must give another name.
        prefix += "-" + hashlib.sha256(json.dumps(_injected(case["head"]), sort_keys=True).encode()).hexdigest()[:8]
    refs = (f"{prefix}/base", f"{prefix}/head")
    with open(d / "bench.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if all(git(["rev-parse", "--verify", "--quiet", r], cwd=d, check=False).returncode == 0 for r in refs):
            return d, *refs
        blobs = {rel: git(["hash-object", "-w", "--stdin"], cwd=d, input=text).strip()
                 for rel, text in (extra_files or {}).items()}
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            trees = [_case_tree(d, case[side], blobs, str(Path(tmp) / side)) for side in ("base", "head")]
        # A blob over the clone filter limit may be absent; reading it fetches it.
        for tree in trees:
            for row in git(["rev-list", "--objects", "--missing=print", tree], cwd=d).splitlines():
                if row.startswith("?"):
                    git(["cat-file", "-e", row[1:].split()[0]], cwd=d, check=False)
        base = git(["commit-tree", trees[0], "-m", "base"], cwd=d).strip()
        head = git(["commit-tree", trees[1], "-p", base, "-m", "change"], cwd=d).strip()
        git(["update-ref", refs[0], base], cwd=d)
        git(["update-ref", refs[1], head], cwd=d)
    return d, *refs


def make_workspace(case, dest, extra_files=None, only_base=False):
    """Fast equivalent of build_workspace: fetch the prepared case commits into a new repository.

    With only_base the repository holds the base commit alone (no trace of the change).
    """
    d, base_ref, head_ref = ensure_case_refs(case, extra_files)
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=False)
    git(["init", "--quiet", "-b", "main", "."], cwd=dest)
    git(["config", "core.autocrlf", "false"], cwd=dest)
    git(["config", "core.attributesFile", "/dev/null"], cwd=dest)
    refspecs = [f"{base_ref}:refs/tags/base"] + ([] if only_base else [f"{head_ref}:refs/tags/head"])
    git(["fetch", "--quiet", "--no-tags", str(d), *refspecs], cwd=dest)
    git(["checkout", "--quiet", "-B", "main", "base" if only_base else "head"], cwd=dest)
    return dest


def diff_stat(ws):
    """(files, added, deleted, [(added, deleted, path)]) for base..head."""
    rows = []
    for line in git(["diff", "--numstat", "--no-renames", "base", "head"], cwd=ws).splitlines():
        a, d, path = line.split("\t", 2)
        rows.append((0 if a == "-" else int(a), 0 if d == "-" else int(d), path))
    return len(rows), sum(r[0] for r in rows), sum(r[1] for r in rows), rows


def validate_manifest(case):
    """Structural checks that need no repository. Returns a list of errors."""
    errs = []

    def need(obj, key, typ, where="case"):
        if not isinstance(obj.get(key), typ) or obj.get(key) in ("", []):
            errs.append(f"{where}.{key}: missing or wrong type")
            return False
        return True

    for key in ("id", "group", "repo", "language", "kind"):
        need(case, key, str)
    if case.get("id") and not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,80}", case["id"]):
        errs.append("case.id: use lowercase letters, digits, dot, dash, underscore")
    kind = case.get("kind")
    if kind not in KINDS:
        errs.append(f"case.kind: one of {sorted(KINDS)}")
        return errs
    for side in ("base", "head"):
        spec = case.get(side)
        if not isinstance(spec, dict) or not SHA.match(str(spec.get("commit", ""))):
            errs.append(f"case.{side}.commit: full 40-hex sha required")
            continue
        if spec.get("overlay_paths"):
            if not SHA.match(str(spec.get("overlay_from", ""))):
                errs.append(f"case.{side}.overlay_from: full sha required with overlay_paths")
    adv = case.get("advisory")
    if not isinstance(adv, dict) or not need(adv, "ghsa", str, "advisory"):
        errs.append("case.advisory: object with ghsa required (the advisory of the group)")
    truth = case.get("truth")
    if KINDS[kind]:
        if not isinstance(truth, dict):
            errs.append("case.truth: required for a case that holds the vulnerability")
        else:
            for key in ("summary", "detail", "attacker", "impact"):
                need(truth, key, str, "truth")
            locs = truth.get("locations")
            if not isinstance(locs, list) or not locs:
                errs.append("truth.locations: at least one location in the head tree")
            else:
                for i, loc in enumerate(locs):
                    lines = loc.get("lines") if isinstance(loc, dict) else None
                    if not isinstance(loc, dict) or not isinstance(loc.get("file"), str) \
                            or not (isinstance(lines, list) and len(lines) == 2
                                    and all(isinstance(n, int) and n > 0 for n in lines)
                                    and lines[0] <= lines[1]):
                        errs.append(f"truth.locations[{i}]: needs file and lines [start, end]")
    elif truth is not None:
        errs.append("case.truth: must be null for a clean case")
    return errs


def check_case(case, keep=None):
    """Build the case and verify it. Returns (errors, warnings, info)."""
    errs = validate_manifest(case)
    warns, info = [], {}
    if errs:
        return errs, warns, info
    ensure_repo(case["repo"])
    for side in ("base", "head"):
        for sha in filter(None, (case[side]["commit"], case[side].get("overlay_from"))):
            try:
                ensure_commit(case["repo"], sha)
            except RuntimeError as e:
                errs.append(f"{side}: commit {sha[:12]} not fetchable: {e}")
    if errs:
        return errs, warns, info
    WORK.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="check-", dir=WORK))
    ws = tmp / "ws"
    try:
        build_workspace(case, ws)
        files, added, deleted, rows = diff_stat(ws)
        info = {"files": files, "added": added, "deleted": deleted,
                "source_files": sum(1 for r in rows if path_role(r[2]) == "source")}
        if files == 0:
            errs.append("diff base..head is empty")
        if added + deleted > 4000 or files > 80:
            errs.append(f"diff too large for a review case: {files} files, +{added} -{deleted}")
        changed = {r[2] for r in rows}
        if KINDS[case["kind"]]:
            hit = False
            for loc in case["truth"]["locations"]:
                f = ws / loc["file"]
                if not f.is_file():
                    errs.append(f"truth location {loc['file']} is not a file in the head tree")
                    continue
                n = sum(1 for _ in open(f, "rb"))
                if loc["lines"][1] > n:
                    errs.append(f"truth location {loc['file']}:{loc['lines']} beyond end of file ({n} lines)")
                hit = hit or loc["file"] in changed
            if not hit:
                warns.append("no truth location is in a file changed by the diff")
        if keep:
            shutil.move(str(ws), str(keep))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return errs, warns, info


def load_cases(directory=CASES, split=None, ids=None):
    cases = []
    for path in sorted(Path(directory).glob("*.json")):
        case = json.loads(path.read_text())
        if split and case.get("split") != split:
            continue
        if ids and case["id"] not in ids and case["group"] not in ids:
            continue
        cases.append(case)
    return cases


# Text files that steer a pipeline, an agent, or the install of dependencies: the kinds of the path rule that the
# two review modes share (`ALWAYS_REVIEW` in `diff-review/build-packet.cjs`).
PATH_KINDS = [(r"(^|/)\.github/", ".github/"), (r"(^|/)\.gitlab", ".gitlab*"), (r"(^|/)\.claude/", ".claude/"),
              (r"(^|/)\.cursor", ".cursor*"), (r"(^|/)(AGENTS|CLAUDE|GEMINI|SKILL)\.md$", "agent file"),
              (r"(^|/)prompts?/", "prompt(s)/"), (r"(^|/)(requirements|constraints)[^/]*\.txt$", "requirements*.txt"),
              (r"(^|/)CMakeLists\.txt$", "CMakeLists.txt"), (r"(^|/)(robots|security)\.txt$", "robots.txt, security.txt"),
              (r"(^|/)CODEOWNERS$", "CODEOWNERS")]


def path_kind(path):
    """The kind of a steering file for a path, or None. The name does not name the repository."""
    for pattern, name in PATH_KINDS:
        if re.search(pattern, str(path), re.I):
            return name
    return None
