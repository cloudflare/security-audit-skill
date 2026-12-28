# Diff review mode

Diff review mode checks one change (a merge request, a pull request, a branch, or uncommitted work) for the security defects that the change introduces. It is one agent, one bounded pass, read only. It is made for a pipeline: it must be fast, cheap, and quiet on a safe change.

It is not a full audit. It makes no coverage claim about the repository, it does not execute code, and it writes none of the full-audit files. The full audit of the same design is unit review mode ([UNIT-REVIEW.md](UNIT-REVIEW.md)): it uses the same reviewer rules, finding contract, and threat model, and its baseline tells this mode which defects are already known.

## Parts

| File | Purpose |
|------|---------|
| `diff-review/build-packet.cjs` | Builds the review packet from the repository, the base, and the head. No dependencies. Reads through git only. |
| `diff-review/instructions.md` | The reviewer's rules, method, severity scale, and output contract. The packet starts with it, with the parts of `prompt-parts.md` in place. A host reviewer uses the part before `## Output` as `build-packet.cjs` `hostMethod` gives it (see "Inside an existing reviewer"). |
| `diff-review/instructions.host.md` | Generated: `instructions.md` with every placeholder filled, for a host that reads one file directly (see "Inside an existing reviewer"). |
| `diff-review/gate.cjs` | Checks the reviewer's output, writes the reports, and sets the pipeline status. No dependencies. |
| `diff-review/review-schema.json` | JSON schema of the reviewer's output, for agent platforms that can enforce one. |
| `diff-review/verify.md` | Instructions for the optional second check of the blocking findings. The gate puts them at the start of the prompt for the checker. |
| [THREAT-MODEL.md](THREAT-MODEL.md) | Format of the threat model file in the reviewed repository, and how to write the first version. |
| `diff-review/examples/` | Pipeline definitions to copy. `unit-review/examples/` holds the definitions of the audit that writes the baseline. |

## Steps

Run these from the root of a checkout that holds the head commit and the history back to the merge base. The commands use three variables:

- `SKILL_DIR` is the directory of this skill (the directory that holds this file). Use a pinned copy, or the copy of the target branch, not the copy at the head of the change.
- `TARGET_REF` is the branch or commit that the change merges into, for example `origin/main`. The builder reviews the change from the merge base of `TARGET_REF` and the head.
- `OUT` is a directory for the files of the review. The builder and the gate make the directory of an output file when it does not exist. In a pipeline it can be the job directory (`OUT=.`), so that the job can keep the files as artifacts: with a commit as the head, the packet builder reads the change through git, so these files are not part of a review. With `--head WORKTREE`, use a directory outside the checkout: a file that git does not track and does not ignore is part of the change.

1. **Build the packet.**

   ```bash
   node "$SKILL_DIR/diff-review/build-packet.cjs" --base "$TARGET_REF" --head HEAD \
     --out "$OUT/review-packet.md" --meta "$OUT/review-meta.json"
   ```

   On exit status 0 the builder prints one line that says what the packet holds: the number of changed files, the number whose diff is in the packet, the changed lines that the packet does not hold, the threat model file, and, with a baseline, the known findings. Exit status 10 means that the change holds nothing to review (only documentation, tests, lockfiles, generated or binary files). Pass the pipeline and stop. Exit status 2 is a usage, git, or file error: fail the job.

   For work that is not committed, use `--head WORKTREE`: the packet then holds the changes of the working tree against the base, with the files that git does not track yet and does not ignore. The other options: `--repo <dir>` for a checkout that is not the current directory, `--baseline <file>` for the findings of the last unit review (`Known findings`), `--threat-model <path>` for a file that is not at a standard path, `--max-diff-bytes <n>` and `--context <n>` for the size of the diff and of its context (set `--max-diff-bytes` for the context of the model; see "Diff budget" below), `--budget <n>` for the tool-call budget of the reviewer, `--instructions <file>` for other reviewer instructions, `--no-line-numbers`, and `--no-merge-base` to compare the base and the head directly. A changed file that is a symbolic link is shown as its link text with the note `not followed`, and the builder never stops for links; `--accept-symlinks` only lets a local `--head WORKTREE` run read a threat model file that is a link, when the user agrees. CI does not set it. `--skip-symlinks` is accepted for the same commands as in a unit review, and reads no link. Without `--base`, the builder takes the target of the merge request from the variables of GitLab CI or GitHub Actions, then from `origin/HEAD`. `--help` gives the defaults.

2. **Run the reviewer.** Give `$OUT/review-packet.md` to one agent as its whole prompt. Give the agent file read, file search, and content search tools on the checkout, and nothing else: no shell, no write, no network, no other skills. Save its final reply as `$OUT/review-output.txt`. The gate reads the JSON object, text that contains it, or the JSON or stream-JSON output of an agent command line.

3. **Run the gate.**

   ```bash
   node "$SKILL_DIR/diff-review/gate.cjs" --input "$OUT/review-output.txt" --meta "$OUT/review-meta.json" --repo . \
     --markdown "$OUT/review-comment.md" --sarif "$OUT/review.sarif" --json "$OUT/review-result.json"
   ```

   Each report option is optional. `--codequality <file>` writes a GitLab Code Quality report (the pipeline example uses the name `gl-code-quality-report.json`), and `--github-annotations` prints workflow annotations. `--help` lists all options.

   Exit status 0: pass. 1: at least one blocking finding. 2: the reviewer's output is missing or malformed, or a file argument cannot be read or written; treat it as "the review did not run", never as "no findings". With exit status 2 the gate writes only the comment, which says that the review was not completed. It writes no SARIF, Code Quality, or JSON file, and it removes a file of an earlier run at those paths. Exit status 3 occurs only with the options of the optional second check below. 4: no finding blocks, but the packet did not hold every changed line of the reviewed files (see "Diff budget" below). Treat it as a failure: the review covered only part of the change.

4. **Publish.** Post `review-comment.md` on the merge request. Upload the SARIF or Code Quality report if the platform shows them. The pipeline examples post one new comment for each run and do not change the comment of an earlier run.

When an agent runs this mode inside its own session (a user asks for a review of a diff, a branch, or a merge request), the agent uses a new directory outside the repository as `OUT`. It does step 1, then follows the packet itself as the reviewer with read-only tools, writes its JSON reply to `$OUT/review-output.txt`, and does step 3. It reports the gate's result and the comment text to the user. It does not start sub-agents for the review. For the second check (the user asks for it, or the first gate run of `Optional second check` gives exit status 3), it starts one read-only sub-agent with the prompt of the gate as the whole prompt, writes the reply to the verdicts file, and runs the gate again. The agent that wrote the findings does not write the verdicts: when it cannot start a sub-agent, it reports the result of the first gate run and says that the second check is not done.

## The threat model

The packet holds the repository's threat model file when one exists. The file states the principals, the surfaces with their invariants, the defects that the owners want found, the defects that they do not act on, and what a finding must show. The reviewer follows it as strong guidance: it decides where the reviewer looks first, which candidates are dropped, and how a candidate is validated. Two exceptions apply: a statement that the code contradicts, and a defect that is serious enough (`critical`, or `high` with confidence `high`). In both cases the output names the entry. [THREAT-MODEL.md](THREAT-MODEL.md) gives the format and the rules.

The packet builder reads the file from the base of the change. An edit to the threat model in a merge request takes effect after it merges, so a change cannot switch off its own review. When the file exists only at head, it is part of the change data: the reviewer uses it to understand the system and does not drop a candidate because of it.

Without a threat model the review still runs. The reviewer states the attacker that it assumes. Expect more findings that the owners do not act on.

The owners write the file. Do not let the pipeline generate it: a generated file states what the code already shows, so it makes the packet larger and does not change what the reviewer finds. The entries that change the result are the ones that only the owners know: the `Wanted` and `Not wanted` classes and the `Validation` rules.

An agent can write a draft for the owners to correct ([THREAT-MODEL.md](THREAT-MODEL.md), `Write the first version`). The packet shows a draft as it shows every threat model file: the builder cannot know who wrote the text. A draft becomes the owners' guidance when an owner has read it, corrected the `Wanted`, `Not wanted`, and `Validation` entries, and removed each `(assumed)` mark. Until then, run the gate with `--fail-on never`.

## Companion classes and framework defaults

After the ordinary attack classes, the packet holds the companion sections and the framework defaults that the changed files select at head, by the rules and caps of a unit packet (UNIT-REVIEW.md, "Companion sections"). The meta file lists them (`companions`, `frameworks`). A change with no signal gets neither section.

The packet also gets the topics of the organisation context file that the changed files select, at most 2 KB (SKILL.md, "Use the organisation context file"). The builder reads `.security-audit/context.md` from the base of the change, as it reads the threat model, so a change cannot rewrite its own guidance; `--org-context <file>` gives a file from outside the repository in its place. The section is untrusted repository-supplied data, placed below the change data marker and escaped as data. The meta file names the file, its hash, and the topics (`org_context`).

## Known findings

With `--baseline <file>` the packet lists the findings that the last unit review has in the files of the change. The reviewer does not report such a defect again. It names the id in the `known` list of its reply, and the gate never blocks on it. A defect that the change introduces is still reported, and so is a known defect that the change makes worse. [UNIT-REVIEW.md](UNIT-REVIEW.md) tells how to make and keep the baseline. Without a baseline the review runs the same way and can report a defect that was there before the change. The same is true for a file that the audit did not read (a file outside the scope of the audit, or a file of a unit that failed): the comment says how many of the files that the change edits are such files.

## Reviewer settings

- **Model.** Use the strongest model that the time and cost limits of the pipeline allow. The share of introduced defects that one pass finds changes much with the model.
- **Reasoning effort.** The skill sets none. Keep the default of the model. A lower effort makes the review shorter, and with some models it finds as much. With other models it loses a large part of the findings. Lower it only for a model on which you measured that the findings stay.
- **One pass.** Do not add a second reviewer pass to find more. Use the optional second check below to remove wrong blocking findings.

## Optional second check

The second check removes wrong blocks. A second read-only agent reads each blocking finding against the code and returns `confirmed`, `refuted`, or `unclear` for it. The check is two runs of the gate with the same input and the same policy options, and one agent session between them. It replaces step 3:

1. **Run the gate, first step.** Add two options to the command of step 3. The commands here block on `medium`: that is the policy that the check is for (see the end of this section).

   ```bash
   node "$SKILL_DIR/diff-review/gate.cjs" --input "$OUT/review-output.txt" --meta "$OUT/review-meta.json" --repo . \
     --fail-on medium --markdown "$OUT/review-comment.md" --sarif "$OUT/review.sarif" --json "$OUT/review-result.json" \
     --check-packet "$OUT/review-check.md" --packet "$OUT/review-packet.md"
   ```

   Exit status 0, 1, 2, and 4 are as in step 3, and the result is final. Exit status 3: findings block, and none of them has the confidence `high`. The gate writes the prompt for the checker to `$OUT/review-check.md` each time a finding blocks, so the file is also there with exit status 1. Only exit status 3 asks for the checker. The prompt holds the text of `diff-review/verify.md`, the blocking findings, the threat model, and the change. The reports of this run show each finding as blocking.

2. **Run the checker.** Only for exit status 3. Give `$OUT/review-check.md` to one agent as its whole prompt, with the tools and the limits of the reviewer. Save its final reply as `$OUT/review-verdicts.txt`.

3. **Run the gate, second step.** Use `--verdicts` in place of the two options of the first step:

   ```bash
   node "$SKILL_DIR/diff-review/gate.cjs" --input "$OUT/review-output.txt" --meta "$OUT/review-meta.json" --repo . \
     --fail-on medium --markdown "$OUT/review-comment.md" --sarif "$OUT/review.sarif" --json "$OUT/review-result.json" \
     --verdicts "$OUT/review-verdicts.txt"
   ```

   A finding now blocks only when the checker confirms it and does not rate it below `--fail-on`. The exit status is 0, 1, 2, or 4, and the reports replace those of the first step.

The rules of the check:

- It can only remove a block. It finds no new defect, and no verdict makes a finding block that the policy does not block.
- A finding that the checker does not confirm stays in the comment and the reports, with the verdict and the reason. The checker is a model too: a person can read the reason and decide.
- It fails closed. When the checker's reply is missing or malformed, each finding blocks as the reviewer reported it, and the comment says so. A finding without a verdict blocks.
- A change with a blocking finding of confidence `high` gets no check and stays blocked. A checker seldom refutes such a finding, so the session is not spent on it.
- The rules of [Pipeline safety](#pipeline-safety) apply to the checker as to the reviewer: read-only tools, the model credential and nothing else, and `verify.md` from a pinned copy of the skill.

Use the check when the gate blocks on `medium` (`--fail-on medium`). In our measurement on changes that the skill was not developed on, it removed about a fifth to a quarter of the wrong blocks and about a tenth of the correct ones. Do not use it with `--fail-on high`: there the wrong blocks are few without the check, and the checker rates a part of the correct findings below `high`, so about a quarter of the correct blocks are lost. The check does not find a defect that the reviewer rated below the policy. The session runs only for a part of the changes, but it reads each step of each path: at the default reasoning effort, one check takes about two times as long as one review at a low reasoning effort. A checker at a low reasoning effort takes about as long as that review, and it removes a few more of the correct blocks.

`--check-instructions <file>` uses other instructions than `verify.md`. The two pipeline definitions in `diff-review/examples/` run these steps when their variable `SECOND_CHECK` is `on`. Set their variable `FAIL_ON` to `medium` with it.

## Gate policy

| Option | Values | Default | Effect |
|--------|--------|---------|--------|
| `--fail-on` | `critical`, `high`, `medium`, `low`, `never` | `high` | Lowest severity that blocks |
| `--min-confidence` | `high`, `medium`, `low` | `medium` | Lowest confidence that blocks |
| `--scope` | `any`, `file`, `hunk` | `any` | Where a blocking finding must be: anywhere, in a changed file, or at a changed line |
| `--show-low` | `high`, `medium`, `low` | `high` | Lowest confidence at which a `low` finding is in the comment and the reports |

A finding below the policy is still in the comment and the reports. It does not change the exit status. The exception is a `low` finding below `--show-low`: the comment gives only the count, and the `--json` result holds it under `hidden`. The gate decision uses all findings. The comment and the reports show the most serious ones (at most 30), and the comment gives the count of the others.

A finding whose file does not exist at head, or whose line is past the end of the file, never blocks: when no other finding blocks, the exit status is 0 and the headline of the comment is "no blocking findings". The comment marks the finding and has a note about it below the findings, and the `--json` result holds it. The SARIF report, the Code Quality report, and the annotations bind each finding to a line, so they do not hold it. The gate still writes those files, and they can be empty. Read the finding: the reviewer saw a defect and gave a wrong location for it.

The SARIF level is `error` for `critical` and `high`, `warning` for `medium`, and `note` for `low`. The Code Quality scale has no level with the same names: `critical` becomes `blocker`, `high` becomes `critical`, `medium` becomes `major`, and `low` becomes `minor`.

Start a new repository with `--fail-on never` for a week, read the comments, write `Not wanted` entries for the classes that the owners close, then switch to `high`.

### Diff budget

The packet holds the diffs of the reviewed files in at most `--max-diff-bytes` (default 160000). When all of them fit, the packet holds all of them. When they do not fit, the smallest diffs go in first, one file gets at most half of the budget, and a hunk that does not fit is left out while a later hunk that fits goes in. The file list of the packet names each changed range that the packet does not hold, so that the reviewer can read it with its tools. The meta file records these lines for each file (`missing_lines`, `missing`) and in total (`coverage`).

A changed line that is not in the packet is a line that the review can miss. So the gate does not pass such a review: when no finding blocks, it gives exit status 4, the headline of the comment is "incomplete", and the comment names the files and the lines. The `--json` result holds them under `summary.coverage`. When a finding blocks, the exit status does not change, and the headline adds "review incomplete". `--allow-partial` gives exit status 0 in place of 4, for a pipeline that accepts a review of part of a change; the comment still names the lines.

Set `--max-diff-bytes` for the context of the model, with room for the threat model, the instructions, and the files that the reviewer reads: about a third of the context is a good start (one token is about 3.5 bytes of diff). A change that is larger than that is better split into several merge requests.

## Pipeline safety

The change under review is untrusted input, and so is every file in the checkout.

- The reviewer gets read-only tools. It has no shell and no network, so text in the change cannot make it act.
- Give the reviewer job the model credential and nothing else. Do not expose deploy keys, registry tokens, or a write token for the repository to that job. Post the comment from a separate step or job that reads `review-comment.md` as data.
- Take `build-packet.cjs`, `gate.cjs`, `instructions.md`, and `verify.md` from the target branch or from a pinned copy of the skill, not from the head of the change.
- For changes from forks, run the job only where the platform withholds secrets from fork pipelines, or after a maintainer approves the run. The two examples run the review only for a branch of the repository itself. On GitLab, the pipeline file of the merge request defines the jobs of its pipeline: read a change to that file before you start a pipeline in the parent project for a merge request from a fork.
- The gate escapes and limits the text of the reviewer and of the checker before it writes a report. A malformed reply of the reviewer fails closed with exit status 2.
- Set a job timeout. A review that does not finish is a failed job, not a pass.
- When the agent command fails, give the gate an empty reviewer output and run it all the same. The gate then writes the comment that says that the review was not completed, and gives exit status 2. The examples do that.

## Inside an existing reviewer

A merge-request reviewer that already has its own agents, change format, and comment format can run this method as one of its reviewers, without the builder and the gate.

- Vendor `LICENSE` and the method at a pinned commit of this skill. The method is the output of `node -e 'process.stdout.write(require("<skill>/diff-review/build-packet.cjs").hostMethod())'`: the text of `diff-review/instructions.md` before the heading `## Output`, with the shared parts of `prompt-parts.md` in place. Check their hashes when the host renders its prompt, and update them by a reviewed change of the host, not at review time.
- Give the reviewer the attack classes too: the output of `node -e 'process.stdout.write(require("<skill>/attack-classes.cjs").reviewerSection())'` at the same pinned commit, after the method. The method refers to them. To give the companion sections too, pass the changed files at head as `[{ path, text }]` to `companionSection(files, undefined, "change")` of `attack-classes.cjs` and to `frameworkSection(files, undefined, "change")` of `framework-defaults.cjs`, and add their `text` after the attack classes.
- Use the method as the reviewer's instructions: rules, what counts, the threat model, the method, earlier findings, and severity. It names no output format. Replace `{{BUDGET}}` with the number of tool calls that the host allows.
- Give the reviewer the change in the host's own format, and the threat model from the base of the change, as the builder does. Tell it that the host's change data takes the place of the section after `=== CHANGE DATA ===`, and that the host's list of earlier findings takes the place of `Known findings`.
- Keep the reviewer read-only, as in "Pipeline safety".
- Map the fields that the method names to the host's output: each finding with its severity, confidence, file, line, attacker, path, missing control, impact, and fix; `notes`; `known`; `threat_model_updates`; `threat_model_conflict`. Map `critical`, and `high` with confidence `medium` or more, to the host's blocking level.
- The host decides what it does when its reviewer does not finish. The builder's diff budget and the gate's exit status 4 do not apply: the host's own change format decides what the reviewer sees and what it reads with its tools.

`diff-review/host-contract.test.cjs` keeps this split valid: `## Output` is the last section, the method before it names no output format, and only `{{BUDGET}}` is left for the host.

A host that reads one instructions file directly reads `diff-review/instructions.host.md`: the whole of `instructions.md` with the parts of `prompt-parts.md`, the data marker, and a budget of 40 tool calls in place. The file is generated by `node diff-review/build-packet.cjs --write-host-instructions`, so edit only `instructions.md` and `prompt-parts.md`: `host-contract.test.cjs` fails when the file differs from what they give or holds a `{{` placeholder.

## Limits

- One pass finds a part of what repeated passes or a full audit find. A pass is not proof that a change is safe.
- The reviewer sees the diff and what it reads with its tool budget. A defect that needs knowledge of a distant part of the system is found only when the threat model states the invariant.
- A diff larger than the packet budget is cut, and the gate fails the review with exit status 4 (see "Diff budget").
- The builder decides by the path which files it does not show. The packet lists such a file with the reason and without its diff, also when the change edits the file by hand:
  - vendored: a directory `vendor`, `vendors`, `node_modules`, `third_party`, `third-party`, `thirdparty`, or `bower_components` at any depth, and `external/` at the top level;
  - generated or minified: `*.min.js`, `*.min.css`, `*.map`, `*.pb.go`, `*_pb2.py`, `*.pb.cc`, `*.pb.h`, `*.generated.*`, `*.g.dart`, `*.snap`, and a directory `dist`, `generated`, `__generated__`, `__snapshots__`, or `.yarn`;
  - lockfiles, translation files, and binary files (by the extension, or by the content).

  A directory with another name, for example `deps`, `lib`, or `contrib`, is reviewed. Tests and documentation are listed without their diff. A file that a rename moves from a reviewed path to one of these paths is still reviewed, and so is a file that a rename moves the other way. Files that steer a pipeline or an agent (for example `.github/`, `.gitlab-ci.yml`, `AGENTS.md`, `requirements*.txt`) are reviewed also when they look like documentation. An issue template or a pull request template under `.github/` is documentation.
- A threat model longer than 60,000 bytes is made shorter: each surface that the change does not touch is shown as
  its heading and `paths:` entry, and the other sections stay whole. A file that is still too long is cut, and a
  surface after the cut is not used. Give each surface a `paths:` entry so that a large file stays usable.
- The reviewer does not execute code. A finding is a source claim with a path, not a reproduced result.
