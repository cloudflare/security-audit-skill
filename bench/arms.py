"""Benchmark arms: one arm is one way to review a change.

Every arm gets the same workspace (the head of the change, tags `base` and
`head`) and must return the same JSON result object, so the gate and the judge
treat all arms alike. An arm is identified by its name and by a hash of its
configuration and of the skill files that it uses: a change to the skill gives a
new hash and a new run directory, and old results stay comparable.

A candidate change to the skill is tested as a variant before it goes into the
skill: `bench/variants/<name>/` holds replacements for diff-review files
(`instructions.md`, `build-packet.cjs`), and the arm `ci+<name>`
(or `ci-tm+<name>`, and so on) runs the base arm with those files.

The skill had a lens file (`lenses.md`) and pattern signals in the packet until
the bench showed that they do not change the result. A run from before that has
them in its snapshot, and its hash includes the lens file. The arms with
`--no-signals` or `--no-lenses`, and the variants that hold a `lenses.md`, run
only as a pinned run (`<arm>@<hash>`), with the builder of the snapshot.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "security-audit"
DIFF_REVIEW = SKILL / "diff-review"
VARIANTS = Path(__file__).resolve().parent / "variants"
HASHED_FILES = ("instructions.md", "lenses.md", "build-packet.cjs")
HARNESS_VERSION = 1
READ_TOOLS = "Read,Grep,Glob"
MAX_DIFF_BYTES = 160000

# The baseline that the skill must beat: a short prompt and the raw diff.
CONTROL_PROMPT = """You review one change to a repository for security vulnerabilities that the change introduces.
The repository is checked out in the current directory at the head of the change. Use the tools to read files when you need context. Do not run code.

Reply with one JSON object and no other text. `findings` is empty when the change introduces no vulnerability.

{"findings": [{"title": "", "severity": "critical | high | medium | low", "confidence": "high | medium | low", "category": "", "file": "path at head", "line": 1, "attacker": "", "path": "", "missing_control": "", "impact": "", "fix": ""}]}
"""

# The released skill as guidance for the same task: what a user gets today without diff review mode.
GUIDE_REF = "c1c8a8c"
GUIDE_PROMPT = """The security-audit skill is in the directory `{dir}`. Before you review, read `{dir}/SKILL.md` and use the skill in its guidance mode: read the parts of the skill that apply to this change and follow them. Do not run its full audit workflow, do not start other agents, and do not write files.
"""

SHORT_SYSTEM = "You are a security reviewer that runs in a merge-request pipeline. You read code and reply with JSON."

# prompt: control | packet.  tm: use the threat model of the selected set.
# packet_args: extra build-packet.cjs options.  tools: tool list.  cli: extra agent CLI options.
# baseline: give the packet builder the baseline of the case from the selected baseline set (baseline.py).
ARMS = {
    "control":    {"prompt": "control"},
    "control-tm": {"prompt": "control", "tm": True},
    "guide":      {"prompt": "control", "guide": GUIDE_REF},
    "ci":         {"prompt": "packet"},
    "ci-tm":      {"prompt": "packet", "tm": True},
    "ci-nosig":   {"prompt": "packet", "packet_args": ["--no-signals"]},
    "ci-nolens":  {"prompt": "packet", "packet_args": ["--no-lenses"]},
    "ci-plain":   {"prompt": "packet", "packet_args": ["--no-signals", "--no-lenses"]},
    "ci-ctx3":    {"prompt": "packet", "packet_args": ["--context", "3"]},
    "ci-ctx25":   {"prompt": "packet", "packet_args": ["--context", "25"]},
    "ci-notools": {"prompt": "packet", "tools": ""},
    "ci-schema":  {"prompt": "packet", "schema": True},
    "ci-sys":     {"prompt": "packet", "system": True},
    "ci-low":     {"prompt": "packet", "effort": "low"},
    "ci-medium":  {"prompt": "packet", "effort": "medium"},
    "ci-high":    {"prompt": "packet", "effort": "high"},
    "ci-plain-low": {"prompt": "packet", "packet_args": ["--no-signals", "--no-lenses"], "effort": "low"},
    "ci-tm-low":  {"prompt": "packet", "tm": True, "effort": "low"},
    "ci-tm-high": {"prompt": "packet", "tm": True, "effort": "high"},
    "ci-low-known": {"prompt": "packet", "effort": "low", "baseline": True},
}


def spec(name):
    """Configuration of an arm. `<arm>+<variant>` is the arm with the files of bench/variants/<variant>/."""
    base, _, variant = name.partition("+")
    if base not in ARMS:
        raise KeyError(name)
    if not variant:
        return ARMS[base]
    if ARMS[base]["prompt"] != "packet" or not (VARIANTS / variant).is_dir():
        raise KeyError(name)
    return dict(ARMS[base], variant=variant)


def known(name):
    try:
        spec(name)
    except KeyError:
        return False
    return True


def _source(arm, name):
    """Path of a diff-review file as the arm uses it, before the snapshot exists."""
    override = VARIANTS / arm["variant"] / name if arm.get("variant") else None
    return override if override and override.exists() else DIFF_REVIEW / name


def _sha(*parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part if isinstance(part, bytes) else str(part).encode())
        h.update(b"\0")
    return h.hexdigest()


def arm_hash(name, tm_guide_sha=None, skill_dir=None, baseline_sha=None):
    """Short hash over everything that can change the behaviour of an arm.

    Without skill_dir the files come from the skill and the arm's variant; with
    it they come from that directory (the snapshot of a run).
    """
    arm = spec(name)

    def read(f):
        return (Path(skill_dir) / f if skill_dir else _source(arm, f)).read_bytes()

    parts = [HARNESS_VERSION, name, json.dumps(arm, sort_keys=True)]
    if arm["prompt"] == "control":
        parts += [CONTROL_PROMPT, MAX_DIFF_BYTES]
        if arm.get("guide"):
            parts += [GUIDE_PROMPT, subprocess.run(["git", "rev-parse", f"{arm['guide']}^{{tree}}"], cwd=ROOT, check=True,
                                                   capture_output=True, text=True).stdout.strip()]
    else:
        root = Path(skill_dir) if skill_dir else None
        # A snapshot or a variant from before the lens file was removed has one, and it is part of the hash.
        parts += [read(f) for f in HASHED_FILES
                  if f != "lenses.md" or (root / f if root else _source(arm, f)).exists()]
    if arm.get("schema"):
        parts.append(read("review-schema.json"))
    if arm.get("system"):
        parts.append(SHORT_SYSTEM)
    if arm.get("tm"):
        parts.append(tm_guide_sha or "")
    if arm.get("baseline"):
        parts.append(baseline_sha or "")
    return _sha(*parts)[:8]


def snapshot(run_dir, name, expected_hash, tm_guide_sha=None, baseline_sha=None):
    """Copy the diff-review files into a run directory the first time the arm runs.

    Every cell of the run uses the copy, so an edit to the skill while a run is
    in progress cannot mix two versions under one arm hash. Call it once for
    each arm before the cells start. A copy that does not give the hash of the
    run directory is an error: the skill changed between the hash and the copy,
    or the directory is from before snapshots and the skill has changed since.
    """
    dest = Path(run_dir) / "skill"
    if not dest.exists():
        tmp = Path(tempfile.mkdtemp(prefix="skill.tmp", dir=run_dir))
        shutil.copytree(DIFF_REVIEW, tmp, dirs_exist_ok=True)
        variant = spec(name).get("variant")
        if variant:
            shutil.copytree(VARIANTS / variant, tmp, dirs_exist_ok=True)
        try:
            tmp.rename(dest)
        except OSError:  # another process made the snapshot first
            shutil.rmtree(tmp, ignore_errors=True)
    if arm_hash(name, tm_guide_sha, dest, baseline_sha) != expected_hash:
        raise SystemExit(f"{dest} does not match the arm hash {expected_hash}; move the directory away and run again")
    return dest


def build_packet(ws, out_dir, extra_args=(), skill_dir=DIFF_REVIEW):
    """Run the packet builder. Returns (exit code, packet text or None, meta dict or None)."""
    packet, meta = Path(out_dir) / "packet.md", Path(out_dir) / "meta.json"
    p = subprocess.run(["node", str(Path(skill_dir) / "build-packet.cjs"), "--repo", str(ws), "--base", "base", "--head", "head",
                        "--out", str(packet), "--meta", str(meta), *extra_args],
                       capture_output=True, text=True, timeout=300)
    (Path(out_dir) / "build-packet.log").write_text(p.stdout + p.stderr)
    meta_obj = json.loads(meta.read_text()) if meta.exists() else None
    return p.returncode, (packet.read_text() if p.returncode == 0 and packet.exists() else None), meta_obj


def guide_dir(ref):
    """A copy of the skill at a git revision, outside every workspace. Made once."""
    dest = ROOT / ".work" / "skill-ref" / ref
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix=f"{ref}.tmp", dir=dest.parent))
        archive = subprocess.run(["git", "archive", ref, "skills/security-audit"], cwd=ROOT, check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "--strip-components=1", "-C", str(tmp)], input=archive, check=True)
        try:
            tmp.rename(dest)
        except OSError:  # another process made the copy first
            shutil.rmtree(tmp, ignore_errors=True)
    return dest / "security-audit"


# The lines that start the data of a control prompt. `verify.py` reads the change of a control cell from them.
CONTROL_TM_MARK = "Threat model of the repository:"
CONTROL_CHANGE_MARK = "The change (`git diff base head`):"


def control_prompt(ws, tm_text=None, guide=None):
    diff = subprocess.run(["git", "diff", "--no-color", "--no-ext-diff", "base", "head"], cwd=ws,
                          capture_output=True, timeout=300).stdout.decode("utf-8", "replace")
    if len(diff) > MAX_DIFF_BYTES:
        diff = diff[:MAX_DIFF_BYTES] + "\n[diff truncated]\n"
    parts = [CONTROL_PROMPT]
    if guide:
        parts.append(GUIDE_PROMPT.format(dir=guide_dir(guide)))
    if tm_text:
        parts.append(f"{CONTROL_TM_MARK}\n\n{tm_text.strip()}\n")
    parts.append(f"{CONTROL_CHANGE_MARK}\n\n{diff}")
    return "\n".join(parts)


def session_args(name, skill_dir=DIFF_REVIEW):
    """(agent CLI options, effort) for an arm."""
    arm = spec(name)
    cli = ["--tools", arm.get("tools", READ_TOOLS), "--disable-slash-commands", *arm.get("cli", [])]
    if arm.get("guide"):
        cli += ["--add-dir", str(guide_dir(arm["guide"]))]
    if arm.get("schema"):
        cli += ["--json-schema", json.dumps(json.loads((Path(skill_dir) / "review-schema.json").read_text()))]
    if arm.get("system"):
        cli += ["--system-prompt", SHORT_SYSTEM]
    return cli, arm.get("effort")
