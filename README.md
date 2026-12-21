# security-audit

A coding-agent skill that turns your agent into a security auditor. It audits a whole codebase, reviews each change in CI against the result of that audit, and can go deeper with a six-phase workflow of isolated agents that reproduces findings in a sandbox.

This is the skill that seeded Cloudflare's vulnerability discovery harness, described in [Build your own vulnerability harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness). The harness grew into a multi-stage, fleet-wide system; this skill is the single-repo starting point it evolved from.

The first part is for the people who use the skill. The second part is for the agent that installs and runs it, and for anyone who wants the details.

## For humans

Ask your coding agent, and give it the path of the repository you want to check. Start the agent outside that repository: an agent that starts inside it loads the repository's own agent instructions and settings.

```
security audit this codebase
security review of this branch against main
write a threat model file for this repository
```

**Run it in a container.** The skill reads code that you may not trust, with an agent that can run commands as you. It works in a normal harness session on your machine, but we expect you to run the agent in a disposable container or VM, for example Docker or Podman (Docker in WSL2 on Windows). This is trivial to port to [Cloudflare Containers](https://developers.cloudflare.com/containers/). Mount the repository read-only, give the agent one writable output directory, allow network access only to your model provider (the kit does not do this by default; see `Network` in [Running in a container](containers/README.md#network)), and do not mount your home directory. See [Running in a container](containers/README.md).

The agent picks the workflow, reads the repository, and tells you what it plans to run, how many agents, how long, and what it will cost. It asks before it starts agents, before it sends public package names to an advisory database, and before it fetches dependency source. Your code goes only to the model provider of your harness.

What you get: a report of security defects, each with the attack path through the code, the impact, a fix, and the verdict of a second, independent check. Questions that only code outside the repository can answer are listed for the owners.

What to expect:

- A full audit of a medium repository takes about 1-2.5 hours and $17-51 at effort `medium`; a small one 20-40 minutes.
- Findings are strong leads from reading the code, not proof: the default audit runs no code. Confirm them before you act.
- Two runs find different defects. For important code, let the agent run it twice; it merges both runs into one report.

Needs: a coding agent with sub-agents (OpenCode, Claude Code, Codex, GitHub Copilot, or Pi / oh-my-pi; see the table under Install), Node.js 18 or later, and git.

To install it, give your agent this README and ask it to install the skill (`For agents`, `Install`).

Questions and feedback: security-ai-research@cloudflare.com

To contribute, read [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in the skill, read [SECURITY.md](SECURITY.md).

## For agents

### Install

Clone the repository:

```bash
git clone https://github.com/cloudflare/security-audit-skill.git ~/src/security-audit-skill
```

Copy the skill directory into the skills directory of your harness. Copy it, with links resolved, rather than linking to the clone: a skill that changes during an audit mixes two versions (`plan-units.cjs` warns about a symlink or uncommitted changes).

| Harness | Skills directory |
|---------|------------------|
| OpenCode | `~/.config/opencode/skills/` |
| Claude Code | `~/.claude/skills/` |
| Codex | `~/.codex/skills/` |
| Antigravity (`agy`) | `~/.gemini/config/skills/` |
| GitHub Copilot | `~/.copilot/skills/` (or `.github/skills/` per repository) |
| Pi / oh-my-pi (`omp`) | `~/.omp/agent/skills/` |

```bash
SKILLS=~/.config/opencode/skills   # the directory of your harness, from the table
mkdir -p "$SKILLS"
rm -rf "${SKILLS:?}/security-audit" && cp -rL ~/src/security-audit-skill/skills/security-audit "$SKILLS/security-audit"
ls "$SKILLS/security-audit/SKILL.md"   # check: the harness reads this file
```

In a container, copy the skill files into the image in the same way: `containers/Dockerfile` copies them.

If your harness version uses another directory, check its documentation; then start a new session and ask the agent which skills it has: `security-audit` must be in the list. To update, pull and copy again. The scripts need Node 18 or later and git; they have no other dependencies.

Tested on one small repository (5 units), with `gpt-6.1-sol` and `claude-opus-5-5` at effort `medium`, every step from the unit review to the final report, reviewers started by `delegate/run-agents.cjs`:

| Harness | Version | gpt-6.1-sol | claude-opus-5-5 | Setup |
|---------|---------|-------------|-----------------|-------|
| OpenCode | 1.18.34 | done, 40 min | done, 36 min | none |
| Claude Code | 2.1.318 | done, 19 min | done, 18 min | none |
| Codex | 0.166.0 | done, 26 min | not tested yet | driver with `--sandbox danger-full-access`, only inside a container or VM; see `DELEGATION.md`. In this container kit, Codex reviewers cannot start their own sandbox (Docker blocks user namespaces), so the Codex harness does not work here yet. Use OpenCode or Claude Code in the container. |
| Antigravity (`agy`) | - | not tested by the maintainers | not tested by the maintainers | `run-agents.cjs --harness agy`; run its self-test first and read the reply (`DELEGATION.md`) |
| GitHub Copilot | - | not tested by the maintainers | not tested by the maintainers | `run-agents.cjs --harness copilot`; run its self-test first and read the reply (`DELEGATION.md`) |
| Pi / oh-my-pi (`omp`) | 18.16.0 | done, 37 min | not tested yet | this run started the reviewers with `run-agents.cjs --harness opencode`; use the native OMP reviewers of `DELEGATION.md` instead |

All finished runs found the same core defects. Run time and findings vary between runs.

Settings: any capable model. Reasoning effort `high` gives the most depth; `medium` cuts the cost and the time. Use the same model and effort for the driver and every agent. `DELEGATION.md` (`Notes for each harness`) lists what to check in each harness before a large audit.

### What it does

The agent chooses the mode from the request (`SKILL.md`, `Choose a workflow`). A security question or a focused review uses guidance mode: the agent reads the parts of the skill that fit and writes no audit files. A request for a threat model file gets one draft (`THREAT-MODEL.md`). The other three are workflows. The first two are one design: they share the reviewer rules, the finding contract, and the repository's threat model, and each uses the output of the other.

| Workflow | Use | Agents | Output |
|----------|-----|--------|--------|
| Full audit: unit review (`UNIT-REVIEW.md`) | The default audit of a codebase or a part of one. A pipeline: the review of each unit, the second check of every finding, the cross-unit pass, and the passes that `advise.cjs` lists for the repository (dependency check, lifecycle, entry points, history, variants, chains) | One read-only reviewer for each unit of files, in parallel, then a few agents for each later step | `FINAL-REPORT.md`, `final.json`, `findings.json`, SARIF, and `baseline.json` |
| Diff review (`DIFF-REVIEW.md`) | One change, in CI or in a session | One read-only reviewer, one pass | A merge request comment, SARIF or Code Quality reports, and the pipeline status |
| Six-phase audit (`SKILL.md`) | A deeper audit of a scope: sandboxed reproduction, coverage ledger, independent verification | A parent with isolated hunters, critics, and verifiers | `REPORT.md`, `FINDINGS-DETAIL.md`, `NEEDS-VALIDATION.md`, `findings.json`, `coverage-ledger.json` |

How the first two work together:

1. The unit review reads the code that exists and writes a baseline: the content id of each reviewed file and the findings.
2. The diff review reads each change. With the baseline, it does not report again a defect that the audit already listed in the files of the change, and it never blocks a merge on one.
3. The next unit review reads only the units whose files changed. A finding that is still present keeps its id.

### Which workflow finds what

| Workflow | Finds | Cost (measured) |
|----------|-------|-----------------|
| Diff review | defects that one change brings | 1 agent |
| Unit review | defects inside a few files | one agent per unit (about 12 files each) |
| + second unit pass | what one pass missed (one third of the units, ranked by `advise.cjs --second-pass`, or all) | one agent per unit again |
| + second check | false positives, a severity that is off, and primitives, for the findings of every step | 1 agent per 10 findings |
| + cross-unit pass | answers to the questions of the units; defects that need another repository or a dependency (round 2) | 7-9 agents |
| + lifecycle pass | ended, expired, or rebound states that are still accepted; other paths that skip a check | about 20 agents |
| + dependency check | known defects of locked dependency versions that this code reaches (OSV advisories, then a reachability decision) | 1 network step, a few agents |
| + entry-point pass | a route that lacks the check of its peers, in any unit | about 1 + 10-25 agents |
| + variant search | other places with the root cause of each confirmed finding of severity medium or above | one agent per finding, up to 10 |
| + history lens, stated invariants | the root cause of a past security fix in other places; a path where a property that the docs state does not hold | up to 3 agents; none without git history |
| Six-phase audit | broad coverage by attack class, reproduction when the code can run | 120-150 agents, 6-9 h |

`advise.cjs --repo <dir>` reads a repository and prints which steps to run, the estimate, and what to ask the user. `SKILL.md` (`Choose a workflow`) gives the rules.

### Which setup to use

| When | Run | What it reads | Cost |
|------|-----|---------------|------|
| Each merge request or pull request | Diff review, with the baseline of the last audit | the change | 1 agent |
| Each push to the default branch, or each night | Incremental audit: the unit review with `--baseline` and `--stale-only` | the units whose files changed since the baseline; the findings of the other units are carried over | in our runs, about 13% of the units and 16-20% of the tokens of a full audit |
| Before a release, after a large feature, or each week | Full audit | every unit and every pass | the measured audits below |
| High-stakes code | Full audit with a second unit pass, or two full audits merged with `--also` | every unit, two times | up to 2 times a full audit |
| One part of the repository | Full audit with `--scope` | the units in the scope; every later pass stays in the scope | in proportion to the scope |

Start with a full audit: it writes the baseline that the diff review and the incremental audit use. The examples in `diff-review/examples/` and `unit-review/examples/` set up the first three rows in CI: the diff review, the incremental unit review on each push, and every unit on a schedule. The unit review examples do not run the second check or the later passes; add them from `UNIT-REVIEW.md`. Keep the report and the baseline private: they list defects that are not fixed yet. `--scope` is not an incremental audit: a defect between a file in the scope and a file outside it can need the cross-unit pass of the whole repository. For the changes since the last audit, use the incremental audit.

Measured full audits (all steps that `advise.cjs` listed, one model at effort `medium`, 3-6 agents at a time): about $17 and 1-1.7 h for a service of 47 units, about $20 and 2 h for one of 65 units, about $31 and 2.6 h for one of 56 units with much session and token code, and 225 agents, about $51 and 2.5 h for a framework of 183 units. A single run finds roughly half of what repeated runs find in total: for a high-stakes target, run it twice or add the second unit pass.

### Usage

Start your coding agent outside the codebase you want to audit, give it the path, then ask it to do a security audit:

```
security audit this codebase
```

```
find security vulnerabilities in ./src
```

```
do a security review, output to ~/audits/my-project
```

To review one change:

```
security review of this branch against main
```

To get a first version of the threat model file, which the owners then correct:

```
write a threat model file for this repository
```

Options of a full audit, in plain words:

```
security audit of ./services/auth only                 # --scope: a part of the repository
security audit this codebase, with a second unit pass  # more coverage for high-stakes code
security audit this codebase at medium effort          # lower cost and time; high is the default
security audit this codebase, the agents may read ../auth-service   # a repository that this code trusts
security audit of the changes since the last audit, baseline ~/audits/my-project/report/baseline.json   # incremental audit
```

Before it starts agents, the agent runs `advise.cjs` and shows you the steps, the number of agents, the time, and its questions. It asks before it starts agents, before the dependency check sends public package names and versions to OSV, and before it fetches the source of a dependency. Your code goes to the model provider of your harness and nowhere else.

**Run it more than once for important code.** One reviewer of one unit does not find everything, and two runs find different defects: in our runs one run found about half of what repeated runs found together. The second unit pass does this inside one audit: after the first unit review, new reviewers read the third of the units that the first pass left most open (or all units), and the merge joins both results before the later steps. The ranked third costs about a third of a full pass. To repeat every step, ask the agent to run the audit again: it runs a second full audit into another directory, at the cost of a full audit, and merges both into one report with `final-report.cjs --out <first dir> --also <second dir>`. The merged report keeps one finding for each defect, names the runs that found it, and counts how many findings all runs found and how many only one run found.

The skill activates automatically when the request matches its trigger (security audit, find vulnerabilities, pen-test the code, etc.). A direct codebase audit or pen-test request uses full audit mode: the unit review by default, and the six-phase audit when you ask for it or for sandboxed reproduction, a coverage ledger, or its report files. A request to review a diff, branch, or merge request uses diff review mode. A request for a threat model file gets one draft file, written by the procedure in `THREAT-MODEL.md`. Security questions and focused vulnerability work use guidance mode unless you request report artifacts. In a six-phase audit, an unspecified output directory defaults to `~/security-audit-skill/<repo-name>/run-<N>`. The workflow writes inside the target repository only when you explicitly select a directory that version control ignores.

### Reading the report

A full audit ends with `FINAL-REPORT.md` (and `final.json`) in the output directory. Its header says which steps ran, which did not, and every gap. It has four sections:

1. **Findings**, ranked by the severity of the second check. Each has the attacker, the path through the code, the missing control, the impact, a fix, and the verdict of the second check: `confirmed`, or `unclear` (marked). A finding marked **conditional** holds if one fact outside the repository is true (`Holds if: ...`); its severity is the one it has when that fact favours the attacker.
2. **Primitives**: real weaknesses that need another defect to do harm. The chain step looks for such pairs.
3. **Facts for the owners**: questions that only code or settings outside the repository can answer. Each names the fact and the place. Answer them, or give the agents the repository that holds the answer, and run the cross-unit pass again.
4. **Refuted and not security**, with the reason, so that you can check the checker.

Every finding is a model's claim from reading the source, checked by a second model; no code ran. Treat findings as strong leads and confirm them before you act. In our measurements most high findings were real, and about half of the medium and low ones were noise or overstated.

### Requirements and dependencies

- Recommended for every mode: a disposable container or VM for the agent session (see `containers/`). The six-phase audit also needs a sandbox for target code, described below. A container reduces the risk but is not a hard boundary; a VM is stronger.
- A coding agent with a model that supports tool use and parallel sub-agents (diff review mode needs tool use only, and one agent; unit review needs one read-only agent for each unit)
- Node.js for the zero-dependency validators, the packet builder, and the gate
- For diff review mode in CI: git history back to the merge base, and a headless agent command that can run with read-only tools
- For the six-phase audit: an OS-enforced sandbox for target-controlled builds, tests, processes, browsers, emulators, fuzzers, and fixtures. It must disable external networking, use a sanitized allowlisted environment, enforce resource limits, and allow writes only to assigned scratch paths. Without these controls, the workflow keeps the lead as `needs_validation` instead of executing target code.

### Design principles

- **Only confirm established boundary failures.** Keep a source-grounded blocked lead as `needs_validation` with its exact unresolved fact.
- **Adversarial validation.** The agent that checks a finding is never the agent that found it.
- **Severity requires impact.** Likelihood x impact, not deviation from a checklist.
- **Defense-in-depth gaps are not vulnerabilities.** If Layer A prevents the attack, the absence of Layer B is a hardening note.
- **Multiple runs improve coverage.** In our test runs, a single run found roughly half of the vulnerabilities that repeated runs found in total.

### Unit review mode

1. `unit-review/plan-units.cjs` divides the files into units and writes one review packet for each unit. Each packet holds the ordinary attack classes and up to 6 KB of the companion class files and More blocks that fit the code of the unit.
2. One agent with read-only tools reads each unit completely and returns one JSON object. The units are independent and run in parallel.
3. `unit-review/merge-units.cjs` checks each object and writes the report, the findings, and the baseline.
4. `unit-review/cross-unit.cjs` gives the merged results to a few agents that read the whole repository. They resolve the leads and open conditions, check the security properties that the documents of the repository state, group root causes, and report the defects that need two units to see. With `--history`, it gives the past security fixes of the git history to up to 3 agents, which look for the same root cause in other places.

Each reviewer makes two passes: one from the inputs to the operations that they reach, and one from the controls that the code must have to the control that is absent or that one path does not apply. It does not execute code. See `UNIT-REVIEW.md` for the steps, the incremental audit, and the optional second check of the findings. `unit-review/examples/` holds pipeline definitions that run the audit on the default branch and keep the baseline for the next audit and for diff review.

### Diff review mode

For one change (a merge request, a pull request, a branch, or uncommitted work) the skill has a small workflow that is made for CI:

1. `diff-review/build-packet.cjs` builds one prompt from the review rules, the attack classes with the companion sections that the changed files select, the repository's threat model, the diff, and (with `--baseline`) the findings that the last unit review has in the changed files.
2. One agent with read-only tools does one bounded pass and returns one JSON object.
3. `diff-review/gate.cjs` checks that object, writes a merge request comment and SARIF or Code Quality reports, and sets the pipeline status.

The review is guided by a threat model file that the owners keep in the repository. The file states who can attack the system, which properties must hold, which defects the owners want found, which they do not act on, and what a finding must show. It is strong guidance, not a hard filter: the reviewer goes against it when the code contradicts it or when a defect is serious enough, and says so. `THREAT-MODEL.md` gives the format and the steps to write a first version. The owners write the file, and it is optional: without it the review runs and states the attacker that it assumes. Every workflow reads the same file.

See `DIFF-REVIEW.md` for the steps, the gate policy, and the pipeline safety rules, and `diff-review/examples/` for GitLab CI and GitHub Actions definitions.

### Six-phase audit

The six-phase audit runs these phases:

1. **Reconnaissance** -- map architecture, trust boundaries, input surfaces, prior evidence, and deterministic coverage in `architecture.md` and `coverage-ledger.json`.
2. **Coverage-led hunting** -- assign isolated hunters from ledger units, record their checks, and use coverage critics to find gaps.
3. **Candidate validation** -- give every unique candidate to a fresh verifier that tries to disprove it.
4. **Structured output** -- write `confirmed`, `needs_validation`, and `rejected` records to `findings.json` and validate them against `report-schema.json`.
5. **Independent record verification** -- fresh agents verify final source claims. Material replacements receive another independent verifier.
6. **Target-neutral reporting** -- derive `REPORT.md`, `FINDINGS-DETAIL.md`, and `NEEDS-VALIDATION.md` from the verified records and coverage ledger.

The parent runs `validate-coverage-ledger.cjs` after creating the ledger and after each later ledger update. It runs `validate-findings.cjs` in Phase 4 and again after every Phase 5 replacement.

The verdicts are distinct: `confirmed` has a complete source trace and bounded observed result, `needs_validation` has an exact unresolved fact and no severity, and `rejected` records a disproved candidate.

Use it after a full audit, with a scope (the parts with high findings or open items), when the owners need findings reproduced in a sandbox, a coverage ledger, or an independent verification of each record. On our targets it cost several times a full audit and found fewer of the known defects; without execution, most of its results stay `needs_validation`.

Multiple runs against the same repo are additive. The skill uses prior ledgers and findings to target gaps, revalidate changed source, and carry forward current-source evidence without treating stale or unresolved work as covered.

### Files

| File | Purpose |
|------|---------|
| `SKILL.md` | Operating modes, core principles, platform terminology, six-phase setup and workflow, and audit anti-patterns |
| `RECONNAISSANCE.md` | Six-phase audit: Phase 1 reconnaissance prompts and synthesis instructions |
| `HUNTING.md` | Six-phase audit: Phase 2 orchestration, hunting methodology, and validation rules |
| `ATTACK-CLASSES.md` | Core, absent-control, wildcard, and obvious-things attack prompts |
| `MEMORY-SAFETY-AND-BINARY.md` | Memory-safety, binary, and kernel hunting classes for native targets |
| `AI-AND-LLM.md` | Prompt-injection, agent/tool, and output-handling hunting classes for LLM-backed targets |
| `WEB-PROTOCOL-AND-AUTH.md` | HTTP request-framing, cache, and authentication-protocol hunting classes for HTTP-protocol and auth targets |
| `CLIENT-SIDE.md` | DOM-injection, messaging-trust, UI-redress, and prototype-pollution hunting classes for client-side/browser targets |
| `SUPPLY-CHAIN-AND-RELEASE.md` | Dependency, CI, release, signing, update, plugin, and extension hunting classes |
| `CLOUD-AND-DEPLOYMENT.md` | IAM, infrastructure-as-code, container, serverless, ingress, and runtime-configuration hunting classes |
| `PROTOCOLS-RPC-AND-MESSAGING.md` | RPC, serialization, queue, broker, webhook, and streaming-protocol hunting classes |
| `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md` | Shared resource, quota, queue, worker, and operator-spend hunting classes |
| `DATA-ISOLATION-AND-LIFECYCLE.md` | Tenant isolation, cache, search, export, backup, migration, deletion, and restore hunting classes |
| `DESKTOP-MOBILE-AND-LOCAL-IPC.md` | Native app, deep-link, webview, exported-component, helper, daemon, and local-IPC hunting classes |
| `VALIDATION-AND-REPORTING.md` | Phases 3–6 candidate validation, structured output, record verification, and reporting |
| `report-schema.json` | JSON schema for all three `findings.json` verdicts |
| `validate-findings.cjs` | Zero-dependency validator for `findings.json` in Phases 4 and 5 |
| `validate-findings.test.cjs` | Findings-validator tests and producer-compatible fixture checks |
| `validate-coverage-ledger.cjs` | Zero-dependency validator for `coverage-ledger.json` in Phases 1–5 |
| `validate-coverage-ledger.test.cjs` | Coverage-ledger validator tests |
| `safe-open.cjs` | Zero-dependency helper that both validators use to open an input file without following a link |
| `safe-open.test.cjs` | Safe-open helper tests, with simulated Windows and other platforms |
| `UNIT-REVIEW.md` | Unit review mode: steps, reviewer settings, incremental audit, use of the baseline in diff review, optional second check, limits |
| `unit-review/instructions.md` | The unit reviewer's rules, two-pass method, severity scale, and output contract |
| `unit-review/plan-units.cjs` | Zero-dependency planner: divides the files into units and writes one packet for each |
| `unit-review/merge-units.cjs` | Zero-dependency merge: checks the reviewer outputs and writes the report, the findings, and the baseline; writes the prompts of the optional second check and puts its verdicts on the findings |
| `unit-review/verify.md` | Instructions for the optional second check of audit findings |
| `unit-review/candidate-rules.md` | Keep and drop rules that every reviewer and every later pass applies to a candidate |
| `prompt-parts.md` | The rules, scales, and finding fields that more than one prompt holds; the scripts put each part into the prompts in the place of `{{NAME}}` |
| `attack-classes.cjs` | Copies the attack-class blocks from the class files into each packet and prompt, so every workflow applies one text |
| `unit-review/cross-unit.cjs`, `unit-review/cross-unit.md` | The cross-unit pass after the merge: resolves leads, open conditions, and inferred steps across the repository, groups root causes, and follows state across units |
| `deps/scan-deps.cjs` | The dependency check: lists the locked versions of every ecosystem, asks OSV for advisories and the registries for newer releases (public packages only, after approval), and unpacks the affected sources for the reachability check |
| `deps/parsers.cjs` | The locked parsers of untrusted data, one list for each ecosystem; the dependency-parser step and `advise.cjs` read it |
| `unit-review/final-report.cjs` | Joins the reports of every step of an audit into one ranked report (`FINAL-REPORT.md`) with the gaps |
| `advise.cjs` | Reads a repository and advises which workflow and steps to run, with an estimate and the questions for the user |
| `ORG-CONTEXT-TEMPLATE.md`, `org-context.cjs` | The optional organisation context file: a template with placeholder topics, and the code that gives each packet the topics that its code selects |
| `FRAMEWORK-DEFAULTS.md`, `framework-defaults.cjs` | The security defaults of known frameworks and servers, and the files that detect their configuration; a unit or diff packet gets the section of each framework whose configuration the unit or the change holds |
| `unit-review/entry-inventory.md`, `unit-review/entry-group.md`, `unit-review/variant.md` | The entry-point pass (a map of entry points and their controls, then one agent for each peer group with an outlier) and the variant search (one agent for each confirmed finding of severity medium or above, up to 10) |
| `unit-review/lifecycle-inventory.md`, `unit-review/lifecycle-flow.md` | The lifecycle pass: one agent maps the stored states and flows, one agent for each state family checks end, expiry, races, binding, other paths, and identity changes |
| `unit-review/chain.md` | Instructions of the chain step, when the second checks found two or more primitives |
| `unit-review/dep-parser.md` | Instructions of the dependency-parser step |
| `safe-git.cjs` | Runs git on the audited repository with the target's own config programs disabled |
| `target-files.cjs` | Reads files of the audited repository without following a symbolic link unless the user accepted links |
| `DELEGATION.md`, `delegate/run-agents.cjs` | Starting the agents when the harness cannot start subagents: what to tell the user, the limits of each agent, and a reference script for one harness. It asks the user first. |
| `delegate/omp-audit-reader.md`, `delegate/omp-source.py` | Native Oh My Pi reviewers: the read-only agent definition, and the source tool that confines reads to the approved roots |
| `unit-review/plan-units.test.cjs`, `unit-review/merge-units.test.cjs` | Planner and merge tests |
| `unit-review/examples/` | A GitLab CI job and a GitHub Actions workflow that run the audit on the default branch and keep the baseline |
| `examples/sparse-checkout/` | A sparse-checkout fixture and its expected coverage ledger; the tests of `advise.cjs` and `plan-units.cjs` use it |
| `DIFF-REVIEW.md` | Diff review mode: steps, gate policy, known findings, reviewer settings, pipeline safety, limits |
| `THREAT-MODEL.md` | Format and rules of the threat model file in a reviewed repository, and how to write the first version |
| `diff-review/instructions.md` | The reviewer's rules, method, severity scale, and output contract |
| `diff-review/instructions.host.md` | Generated copy of `instructions.md` with every placeholder filled, for a host that reads one file directly |
| `diff-review/build-packet.cjs` | Zero-dependency builder of the review packet |
| `diff-review/gate.cjs` | Zero-dependency checker of the reviewer's output; writes reports and the pipeline status |
| `diff-review/review-schema.json` | JSON schema of the reviewer's output |
| `diff-review/verify.md` | Instructions for the optional second check of the blocking findings of one change |
| `diff-review/build-packet.test.cjs`, `diff-review/gate.test.cjs` | Builder and gate tests |
| `diff-review/host-contract.test.cjs` | Keeps the method in `instructions.md` usable by a host reviewer (see "Inside an existing reviewer" in DIFF-REVIEW.md) |
| `diff-review/examples/` | Pipeline definitions for GitLab CI and GitHub Actions, with an optional step that gets the baseline of the audit |

## License

MIT -- see [LICENSE](LICENSE).
