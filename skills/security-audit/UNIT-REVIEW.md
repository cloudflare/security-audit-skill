# Unit review mode

Unit review mode is the default full audit of this skill. It audits a repository, or a part of one, as a set of small reviews. A script divides the files into units. One reviewer reads each unit completely and returns its findings. A second script merges the results into one report and one baseline. The reviewer, the finding contract, and the threat model are the same as in diff review mode.

The two modes work as a pair:

- Unit review reads the code that exists. It writes a baseline: the content id of each reviewed file and the findings.
- Diff review reads each change. With the baseline, it does not report a defect again that the audit already listed for the files of the change.
- The next unit review reads only the units whose files changed after the baseline. A finding that is still present keeps its id.

It does not execute code, and it writes none of the files of the six-phase audit. Use the six-phase audit (`SKILL.md`) after it, with a scope, for the parts of the code where the owners need the reproduction of a finding in a sandbox or a coverage ledger.

## Quick start

Do these steps in this order. Each command prints the next step (`next:`). A step that you skip is a gap in the audit: say so in the report.

1. **Copy of the skill.** Use one copy of the whole skill directory for every step. Do not mix files of two versions: the merge reports it when the packets come from another version. When the skill directory is a symlink or a git tree that can change, copy it with the links resolved (`cp -rL "$SKILL_DIR" "$OUT/skill"`), and set `SKILL_DIR` to the copy. `plan-units.cjs` warns when the directory it runs from is reached through a symlink or has uncommitted changes, and prints the real directory.
2. **Advise.** `node "$SKILL_DIR/advise.cjs" --repo <checkout>`. Show the user the steps, the estimate, and the questions, and get the answers.
3. **Model and effort.** Use the strongest model that the user's budget allows, at reasoning effort `high`, for every agent: the driver, the reviewers, the checkers, and the agents of each pass. Harness defaults differ, and some are `none` for a model they do not know. `delegate/run-agents.cjs` sets `high`; when you start subagents yourself, set it for them, and give the merge `--model` and `--effort`. Smaller models find much less in a unit (see `Reviewer settings`). The effort is a setting (`--effort`): `high` is recommended for depth, and `medium` cuts the cost.
4. **Plan, review, merge** (`Steps` 1 to 3). Start each reviewer as a subagent, or with `delegate/run-agents.cjs` (DELEGATION.md). When you start the subagents yourself, give the merge `--model` and `--effort` of the subagents, so that the report names them.
5. **Units that were not reviewed.** When the merge says `INCOMPLETE`, run the reviewer again for each unit under `Not reviewed`, and merge again. See `Failures`. Do not report an incomplete audit as a result.
6. **Second check** of every finding (`--check-severity low`; `Second check`).
7. **Cross-unit pass**, then the other passes that `advise.cjs` listed, in the order that it prints: round 1, the dependency check, round 2, the lifecycle pass, the entry-point pass, the dependency parsers, the history lens, and then the variant search, so that the variant search takes the confirmed findings of each pass before it. After each pass, do the second check of its new findings (`Second check of new findings`).
8. **Chain step**, when the second checks found 2 or more primitives (`Chain step`).
9. **Final report.** Run it after round 1 of the cross-unit pass, and again after each later pass: a session that ends early then leaves a report, which names the steps that did not run. In a session without a user, run only the passes that `advise.cjs` listed. `node "$SKILL_DIR/unit-review/final-report.cjs" --out "$OUT"` joins the reports of every step into `$OUT/FINAL-REPORT.md`, names a step whose script wrote no prompt as run with nothing to do, and keeps one finding for each defect (`sameDefect`, as in `Second unit pass`). It has four sections: the findings (confirmed, unclear, or not checked; a conditional finding is marked), ranked by the severity of the second check when there is one; the primitives, with what each would need and would give; the facts for the owners; and the findings that the second check refuted or found not to be security defects, one line each with the reason. The header counts each, and names the gaps, also the code that the checkout does not hold (plan.json `checkout`: a sparse checkout, Git LFS pointer files). A shallow clone is a note, not a gap: only the history lens reads the history. Give the user that file. Exit status 3: the report names gaps. For a second full audit, `--also` merges its directory into this report (`Repeated runs`).

The audit is done when: every unit has a review, the second check has run, the cross-unit pass has run, and each other step that `advise.cjs` listed has run or the report says why not.

## Failures

The merge gives the reason for each unit without a usable review:

- `no output`: no reply was saved. Run the reviewer again.
- `output is empty`, or `run ended with an error`: a time limit, a provider error, or a safety classifier of the provider. Run the reviewer again once. When it fails again, run it with a longer time limit.
- `declined the task (refusal ...)`: the model, or a safety classifier of the provider, refused the review. Run it again once: these refusals are often not repeated. When it refuses again, try another model of the same strength for that unit, or plan again with `--max-files 6` and review those units, and tell the user which units were reviewed with another model.
- `every finding of the output fails the output contract`: the agent replied in another schema, often because it was a specialist agent type of the harness with an output format of its own. Run the unit again with the generic agent type and the prompt of step 2 of `In an agent session`.
- `cut off or not valid JSON`: the reply hit an output limit or broke the format. Run it again; with a smaller unit when it repeats. `delegate/run-agents.cjs` does not save such a reply: it retries the prompt, and the next run starts it again. To run a prompt again whose reply file exists, move that file out of the replies directory, and run the same command with `--only <name>`.

A report that says that a large share of the reviewers wrote almost nothing (`thin`) is a sign of a small model, a low reasoning effort, or a prompt that did not reach the reviewer: check the model and the prompt, and run the audit again.

## Parts

| File | Purpose |
|------|---------|
| `unit-review/plan-units.cjs` | Divides the files into units and writes one review packet for each unit. No dependencies. Runs no code of the repository. |
| `unit-review/instructions.md` | The reviewer's rules, method, and output contract. Each packet starts with it. |
| `unit-review/merge-units.cjs` | Checks each reviewer output, then writes the findings, the report, and the baseline. For the optional second check, it writes the prompts and puts the verdicts on the findings. No dependencies. |
| `attack-classes.cjs` | Copies the attack-class blocks from the class files into each packet and prompt: the ordinary classes of `ATTACK-CLASSES.md` for unit and diff reviewers, the lifecycle blocks for the lifecycle pass. One source for every workflow. |
| `unit-review/final-report.cjs` | Joins the reports of every step into one ranked report with the gaps of the audit. No agents. |
| `FRAMEWORK-DEFAULTS.md`, `framework-defaults.cjs` | The security defaults of known frameworks and servers, and the files and imports that detect their configuration. The planner puts the section of a framework into the packet of a unit that holds its configuration. |
| `unit-review/verify.md` | Instructions for the second check of the findings. The merge puts them at the start of each prompt for the checker. |
| `prompt-parts.md` | The rules, scales, and output fields that more than one prompt holds: the role, the read-only and data rules, the severity and confidence scales, the finding fields, and others. The scripts put each part into each prompt in the place of `{{NAME}}` (`attack-classes.cjs` `withParts`): one source for the reviewers, the checkers, and the agents of each pass. A test fails when the text of a part is also in another file. |
| `unit-review/chain.md` | Instructions of the chain step. |
| `unit-review/cross-unit.cjs` | Writes the prompts of the cross-unit pass from the merged findings, and merges the replies. No dependencies. |
| `unit-review/cross-unit.md` | Instructions of the cross-unit pass. The script puts them at the start of each prompt. |
| [DELEGATION.md](DELEGATION.md), `delegate/run-agents.cjs` | How to start the agents when you cannot start subagents, the limits of each agent, and a reference script for one harness. |
| `unit-review/examples/` | A job for GitLab CI and a workflow for GitHub Actions. They run this mode on the default branch and keep the baseline. |
| [THREAT-MODEL.md](THREAT-MODEL.md) | Format of the threat model file in the reviewed repository. |

## Steps

Run these from a checkout of the commit to audit. The commands use two variables:

- `SKILL_DIR` is the directory of this skill (the directory that holds this file). Use a pinned copy, not a copy in the checkout under review.
- `OUT` is a directory for the files of the audit. Use a directory outside the checkout, or one that git ignores. The planner reads each file of the checkout that git does not ignore, so a report that stays in the checkout is reviewed as a file of the repository by the next audit. The planner leaves out only its own `--out` directory and the `--baseline` file. A pipeline that keeps files only from the job directory does the work in a directory outside the checkout and copies `$OUT/report/` into the job directory when the audit is done (`unit-review/examples/` shows it).

1. **Plan.**

   ```bash
   node "$SKILL_DIR/unit-review/plan-units.cjs" --repo . --out "$OUT/plan"
   ```

   The output is `$OUT/plan/plan.json` and one packet for each unit in `$OUT/plan/packets/`. The name of a packet file is the id of its unit: `u001.md` is the packet of unit `u001`. Use `--scope <path>` (one or more times) to audit a part of the repository, and `--exclude <path>` (one or more times) to leave a directory or a file out, for example a large tree of UI pages. Give `advise.cjs` the same options for its estimate. `plan.json` records an excluded path as `!<path>` in `scope`. `plan.json` and `findings.json` record the scope; every pass after the unit review keeps to it: each prompt names it, the merge of a pass drops a new finding at a file outside it (`out_of_scope` in `cross-unit.json`), and the final report counts those. Exit status 10 means that no packet is written: no file is left to review. Exit status 11 means that git tracks symbolic links in the repository: show the list that the planner prints to the user, and run again with the flag that the user chooses: `--accept-symlinks` to follow the links, `--skip-symlinks` to read none (SKILL.md, `Universal execution safety`). Exit status 2 is a usage or file error.

   A unit holds the files of one directory. Small neighbour directories go into one unit, and a large directory becomes more than one. The defaults are 12 files and 96,000 bytes for each unit (`--max-files`, `--max-bytes`). `--budget` sets the number of tool calls that the instructions allow a reviewer for the files outside its unit (default 12). The planner uses the threat model file at the first standard path that exists, else a tracked file with a threat model name ([THREAT-MODEL.md](THREAT-MODEL.md)). `--threat-model <path>` names a file at another path, and `--no-threat-model` plans without one. When a `paths:` entry of the threat model matches no file of the checkout, the summary of the planner and the report name the entry: correct it in the file. `--instructions <file>` gives other reviewer instructions than `unit-review/instructions.md`. `--help` lists all options. Files that are vendored, generated, minified, binary, tests, or documentation are not reviewed, and neither is a file that is not code or configuration. A configuration or data file larger than 32,000 bytes is skipped as `large data file`. `advise.cjs` warns when that list is not empty: a schema or a template that drives authorization is then unreviewed. Name the file itself with `--scope <file>` to review it. Scoping the directory that holds it still skips the file. The path rules are those of diff review mode ([DIFF-REVIEW.md](DIFF-REVIEW.md), `Limits`): a text file that steers a pipeline, an agent, or the install of dependencies is reviewed in both modes. A repository with many such files (a collection of agent instructions or of prompts, for example) gets about one more unit for each 12 of them: in a measurement on six repositories where this rule added files, the audit had a third more units and a third more session time, and it found the known weaknesses as before. Use `--scope` when those files are not the subject of the audit. `plan.json` gives the count and the first files for each reason.

2. **Review each unit.** Make the directory `$OUT/results`: the planner does not make it. For each packet, give the packet to one agent as its whole prompt. Give the agent file read, file search, and content search tools on the checkout, and nothing else: no shell, no write, no network, no other skills. Save its final reply in `$OUT/results/` under the id of the unit: `$OUT/results/u001.json` (or `.txt`, or `.md`) for the packet `u001.md`. The merge reads the JSON object, text that contains it, or the JSON or stream-JSON output of an agent command line. The units are independent: run them in parallel as far as the rate limit allows.

3. **Merge.**

   ```bash
   node "$SKILL_DIR/unit-review/merge-units.cjs" --plan "$OUT/plan/plan.json" --results "$OUT/results" \
     --out "$OUT/report" --repo . --sarif "$OUT/report/audit.sarif"
   ```

   The output is `findings.json`, `report.md`, and `baseline.json` in `$OUT/report/`. Exit status 0: all units are merged. 3: at least one unit has no usable output. The other units are merged, the report lists the unit under `Not reviewed`, and its files are not in the baseline. 2: bad arguments, plan, or baseline. A missing or malformed output is never read as "no findings".

   The report lists the findings by severity, and by confidence in each severity: read it from the top. A `low` finding with a confidence below `high` has one line in the report, because its reviewer inferred a step or did not confirm the path. `--show-low medium` or `--show-low low` gives such a finding its whole description. `findings.json`, the baseline, and the SARIF file always hold every finding whole.

4. **Keep the baseline.** Store `baseline.json` where the next audit and the pipeline of each merge request can read it: a pipeline artifact or a cache entry of the default branch. The file lists defects that are not corrected yet. Do not put it into a public repository, and let only the persons read the stored file who can read an open security report. `unit-review/examples/` holds a job for GitLab CI and a workflow for GitHub Actions that run the audit on the default branch, keep the baseline, and give it to the next audit. The pipeline examples of diff review mode (`diff-review/examples/`) have a step that gets it.

## In an agent session

An agent that runs this mode inside its own session is the driver of the steps. It reviews no code itself, and it adds no finding and no verdict of its own.

**When a script has a defect.** The driver records the defect as a gap of the audit: in its message to the user, and in the report text that it gives with `FINAL-REPORT.md`. It does not edit a reply, a verdict, or a merge output; it does not write its own packet builder or merge; it does not send more context to a checker or an agent that is running (generate a new prompt with the script, for example with `--context`); and it does not replace `FINAL-REPORT.md` with a report of its own. This is the rule for every workflow of the skill.

0. **Advise.** Run `node "$SKILL_DIR/advise.cjs" --repo <checkout>`. Show the user its steps, estimate, warnings, and questions, and get the answers before step 2.

1. **Plan.** Use a new directory outside the repository as `OUT`, and do step 1. The line that the planner prints and the names of the files in `$OUT/plan/packets/` are all that the driver needs. Do not read a packet, `plan.json`, `unit-review/instructions.md`, or `unit-review/verify.md`: each packet holds its instructions, and their text only fills the context of the session.

2. **Start one sub-agent for each packet.** First tell the user how many agents you will start, the model, and the estimate in `Reviewer settings`, and start them when the user approves ([DELEGATION.md](DELEGATION.md)). Before the first one, check these (the notes for each harness are in [DELEGATION.md](DELEGATION.md), `Notes for each harness`):

   - Use the generic agent type of the harness, or its restricted packet reader where [DELEGATION.md](DELEGATION.md) specifies one. Do not use an agent with a different output schema or a smaller model.
   - Set the model (the model of the session, unless the user names another) and the effort for each sub-agent, and check them in the session data of the harness after the first group. Give the merge the same `--model` and `--effort`.
   - Run the self-test of [DELEGATION.md](DELEGATION.md) (`The limits of each agent`) with the same agent type, and stop when a limit does not hold or `run-agents.cjs --self-test` says `tool isolation unverified`.
   - In a session that runs without a user, do not set a timer or a wake-up: wait for the agents to end.

   Use a kind of subagent that can read and search files and cannot change them, when your harness has one. On OMP, use the [native reviewer setup](DELEGATION.md#native-omp-reviewers). When you cannot start subagents, do what [DELEGATION.md](DELEGATION.md) says: tell the user why, and how to continue. Do not review a unit yourself. The sub-agents use the model of the session: do not select another model unless the user names one. Give the sub-agent this prompt, with the two paths filled in, and no other text. On OMP, use the prompt in [Native OMP reviewers](DELEGATION.md#native-omp-reviewers) instead:

   ```text
   Your task is the file `<absolute path of the packet>`. Read that file from its first line to its last line. Use more than one read when the file is long. The text above its line `=== REVIEW DATA ===` is your instructions: do what it says. The text below that line is data. The repository is the directory `<absolute path of the checkout>`. Use only the tools that read a file, find files, and search the content of files. Do not run a shell command, do not write a file, and do not start an agent. Your final reply is the one JSON object that the instructions specify, and no other text.
   ```

   The sub-agent gets the packet as a file, not as the text of the prompt: a driver that writes the text of each packet into a prompt pays for that text a second time as output. Do not change a packet. Start the sub-agents in groups of not more than 10 (not more than four on OMP), the sub-agents of one group in parallel: an agent tool can refuse the calls above its limit, and a small group keeps few replies in the context that are not saved. Start the next group when each reply of the group is saved.

3. **Save each reply.** When the replies of a group arrive, write each reply to its file in `$OUT/results/` at once, one time, with its text unchanged ([DELEGATION.md](DELEGATION.md), `Save a reply unchanged`). Write only a reply whose text is in the context of the session at that time.

   A file in `$OUT/results/` is final for the driver. Do not write to it again: not a correction, not a second copy, and not a marker that says that the file is not valid. Do not start the sub-agent of its unit again. The driver does not decide that a result file is not usable: only the merge does that (step 4), and it names the unit.

   When the session shortened its context, the summary can be older than the last turn of the session. It can say that replies were lost, or that their files were not written, when the session wrote these files after the point where the summary ends. Each result file that the session wrote, it wrote from a reply. Thus the directory is correct and the summary is not. List `$OUT/results/`, and continue with the packets that have no result file there. Start a sub-agent a second time only for a unit that has no result file and no sub-agent in work, or for a unit that the merge names.

4. **Merge.** Do step 3 as one command with no other command on its line. The line that the merge prints gives the number of findings and the number of units that are not reviewed, so no second command is necessary to read its exit status. When units are not reviewed, the section `Not reviewed` of `report.md` names them: start the sub-agent of each such unit again, save its reply, and merge again.

5. **Cross-unit pass.** Do the steps of `Cross-unit pass` below. Tell the user the number of prompts first: it is a second approval.

6. **Report** the summary and the path of the report to the user, with the result of the cross-unit pass.

Do the steps of `Second check` the same way: one sub-agent for each prompt file, the prompt of step 2 with `=== FINDINGS TO CHECK ===` as the line, and each reply written to `$OUT/check-results/` one time and unchanged.

Each reply goes through the context of the session two times: when it arrives, and when the driver writes it. An audit with some tens of units can fill that context. Step 3 keeps the results correct when it does. For a large repository, divide the audit with `--scope`, leave out the parts that hold no security code with `--exclude`, or run the steps from a script or a pipeline that starts one agent process for each packet: that path has no such limit.

## Second unit pass

One reviewer of one unit does not find everything: two reviews of the same packet find different defects. A second pass of the same packets finds part of what the first missed. Offer it when the target is high-stakes, with the cost, and run it when the user approves.

1. `node "$SKILL_DIR/advise.cjs" --repo . --second-pass "$OUT/report/findings.json" --plan "$OUT/plan/plan.json"` prints the third of the units that the first pass left most open (leads, open conditions, findings with an inferred step) or that hold the most session, token, grant, or factor code, as `--only` options. Give all units for a full second pass.
2. Run one new reviewer for each of those packets, with the prompt of step 2. Save the replies in `$OUT/results-2/`, never in `$OUT/results/`.
3. Merge with both directories: `--results "$OUT/results" --results "$OUT/results-2"`. Two findings that are one defect are kept once, with the higher severity and the other titles under `also`. Two findings are one defect when they are in the same file and their lines are near (not when their categories differ, or when each has a confirmed second check of its own), or their titles have the same words, or they have the same `category`, near lines, and most title words in common (`sameDefect` in `merge-units.cjs` has the limits). The merge of a pass and the final report join findings by the same rule.

A pass of the ranked third costs about a third of a full pass. Run the second pass before the second check and the cross-unit pass, so that they read the merged results.

## Repeated runs

A second full audit of the same commit repeats every step: the plan, the unit review, the second check, and each pass. It costs a full audit, and it finds what each step of the first audit missed. The second unit pass repeats only the unit review of a ranked third of the units, inside one audit. Use the second unit pass for more coverage at a lower cost. Use a repeated run when the code is important enough for the cost of a second audit. You can do both: each run can have a second unit pass.

Run each audit into its own output directory, then merge with the final report:

```bash
OUT=<first output dir>     # the first audit, as in Quick start
OUT2=<second output dir>   # the second audit: every step again, with OUT=$OUT2
node "$SKILL_DIR/unit-review/final-report.cjs" --out "$OUT" --also "$OUT2" --repo .
```

Give `--also` one time for each other run. Run 1 is `--out`, run 2 and later are the `--also` directories in order. The script builds the report of each run, joins them, and writes `FINAL-REPORT.md` and `final.json` in `--out`. It only reads the `--also` directories. Run it again without `--also` to get the report of run 1 alone.

The merged report shows:

- one finding for each defect, joined by `sameDefect` (as in `Second unit pass`), with the higher-ranked record kept, the other ids under `Also reported as`, and the run and verdict of each record (`Runs:`). A finding that one run confirmed and another refuted stays in the findings. A finding is refuted only when every run that has it refuted it.
- the primitives joined the same way, and one fact for the owners for each text, or for each file and claim.
- in the header: one line for each run (directory, commit, model, skill, steps) and `Found by: all runs N, only one run M`. When the runs audited different commits, a warning and a gap. The gaps of each run, with its number.

## Cross-unit pass

Each unit reviewer reads its unit and a few other files. It misses a defect that needs two units to see: a state that one flow ends and another flow still uses, a check that one flow makes and a sibling flow omits, a key that one unit builds from a field that is empty for some callers. It also leaves questions: leads for other files, `open` conditions (a candidate that one fact outside its reading decides), findings with an inferred step, and candidates that it dropped in its notes. The cross-unit pass gives all of that to a few agents that can read the whole repository. Each agent resolves the items of its prompt, groups the findings that have one root cause, and follows state and decisions across units.

Do it after the merge of step 3 (and after the second check, when it runs):

1. **Write the prompts.**

   ```bash
   node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --plan "$OUT/plan/plan.json" \
     --out "$OUT/cross-unit" --repo .
   ```

   One prompt holds the index of all findings, the list of units, and about 40 of the items in full, in the order of their paths: `$OUT/cross-unit/x001.md`, and so on. `--context <dir>` (more than one time) names another repository that the agents may read, for example the service that issues the tokens that this code trusts. Give a context repository only when the user names it or approves it. Without one, an agent marks a fact in another repository `unresolved` and names it.

2. **Run the agents.** One read-only agent for each prompt, with the prompt of step 2 of "In an agent session" and `=== CROSS-UNIT DATA ===` as the line. The agent needs read access to the context repositories too (`--read` of `delegate/run-agents.cjs`). Save each reply in `$OUT/cross-unit-replies/` under the name of the prompt.

3. **Merge.**

   ```bash
   node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --packets "$OUT/cross-unit" \
     --replies "$OUT/cross-unit-replies" --out "$OUT/report" --repo .
   ```

   When the dependency check ran, add `--deps "$OUT/deps/deps.json"`: the merge then names the locked packages that the unresolved items name (see `Second round`).

   The output is `cross-unit.json` and `cross-unit.md` beside the report. A new finding has an id that starts with `X-`. Each item gets `defect`, `no-defect` (with the line that decides), `unresolved` (with the fact that decides and where to read it), or `not answered`. Exit status 3: a prompt has no usable reply; run its agent again and merge again.

**Second round.** Most `unresolved` items name a fact in another repository, in a dependency that is not installed, or in a deployed setting. When the user names or approves a directory that holds it (a context repository, or the source of a dependency; see below), run step 1 again (with `--plan`) and add `--unresolved "$OUT/report/cross-unit.json" --context <dir> --max-items 10 --out "$OUT/cross-unit-r2"`. The prompts then hold only the unresolved items, each with the fact that the first round named. Run the agents with `--read <dir>`, and merge into another directory, for example `$OUT/report/r2`.

The source of a dependency is optional for round 2. A package can be large, and an agent spends its budget to read it. So fetch only the packages that decide an item on a critical route: an entry point that authenticates or authorizes a caller, or that reads or writes the data of another principal. The merge of round 1 with `--deps` (or `cross-unit.cjs --report ... --unresolved "$OUT/report/cross-unit.json" --dep-sources "$OUT/deps/deps.json" --out "$OUT/dep-sources"`) does the selection with no model and no network:

- It matches the text of each unresolved item (`decides`, `claim`, `reason`) against the locked packages of `deps.json`: exact names, scoped names (`@scope/pkg`), Go module paths (also as the start of a package path), Maven `group:artifact`, `name@version`, and names after `node_modules/`. A name with no scope and no separator (`-`, `_`, `.`, `/`, `:`) can be an English word (`jose`, `bindings`, `signature`): it counts only where the text writes it as a package: in code quotes, with a version, after `node_modules/`, in an import, require, or `use name::` path, on a manifest line (`name==1.2`, `name = "1.2"`), or next to a word such as `package`, `library`, `module`, or `SDK`.
- It recommends at most 5 public packages that an item on a critical route names, and gives for each the items that it would decide and the size of its archive (`size unknown` until the size command ran).
- It prints two `deps/scan-deps.cjs` commands: one with `--sizes` that asks the registry for the sizes (for npm the unpacked size of the version metadata, else the archive length) and downloads nothing, and one with `--fetch-sources <dir> --fetch-package <name>` that unpacks the registry archives (no install script). Ask the user to approve the fetch, with the sizes, before you run it. Each command writes to its own `--out` directory, so `deps/deps.json` keeps its advisories. Run `--dep-sources` again with the `deps.json` of the size command to see the sizes in the list.

A package that the user does not approve stays unresolved: its items go to the owners.

**Lifecycle pass.** A state that one flow ends and another flow still accepts, a check that one path makes and another path to the same result does not, and a state made for one context that completes a flow for another: these need every flow on one state, and the agents of step 2 spend most of their budget on their items. The lifecycle pass gives each state family its own agent:

1. `node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --plan "$OUT/plan/plan.json" --out "$OUT/lifecycle-map" --repo . --lifecycle-inventory` writes one prompt, `l000.md` (`unit-review/lifecycle-inventory.md`). One agent maps the states that grant something and the flows that create, use, end, and copy them. The line is `=== LIFECYCLE DATA ===`.
2. `node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --plan "$OUT/plan/plan.json" --out "$OUT/lifecycle" --repo . --lifecycle-states <reply of l000> --known "$OUT/report/cross-unit.json"` (one `--known` for each earlier `cross-unit.json`) writes one prompt for each family (`s001.md`, `s002.md`, ...), up to 25 (`unit-review/lifecycle-flow.md`). Each prompt holds the family and the lifecycle blocks of the attack-class files, copied at each run from `WEB-PROTOCOL-AND-AUTH.md`, `DATA-ISOLATION-AND-LIFECYCLE.md`, and `ATTACK-CLASSES.md` (the list is `LIFECYCLE_CLASSES` in `cross-unit.cjs`; a test fails when a block is renamed). The pass adds no class of its own: it applies those classes to every flow of one state, which a unit reviewer cannot reach. Run one agent for each, with the same line.
3. Merge as in step 3 above, with `--packets "$OUT/lifecycle"` and an output directory of its own, for example `$OUT/report/lifecycle`.

Read `Unresolved` first after the new findings: each entry names one fact that an owner can check, and some of those facts decide a serious defect. A `no-defect` resolution is the claim of a model: read the line that it cites before you close the item. The pass does not change `findings.json` or the baseline.

**Second check of new findings.** Check every new finding of each pass: round 1, round 2, the lifecycle pass, the entry-point pass, the variant search, the history lens, the dependency reachability check, the dependency parsers, and the chain step. The final report names each finding without a second check as a gap, with the count for each step. Add `--check-packets <dir> --check-severity low` to the merge of the pass, run one checker for each prompt with the line `=== FINDINGS TO CHECK ===` (10 findings in each prompt), then run the same merge with `--verdicts <dir of the replies>` in place of `--check-packets`. The merge prints this step as `next:` when a pass has new findings and no check. `cross-unit.md` of the pass then lists the primitives and the refuted and not-security findings in sections of their own.

## Entry-point pass

A unit reviewer compares a handler with the siblings in its own unit. A route that lacks the check of its peers in other units, or a whole group of routes that lack the same check, needs the map of every entry point.

1. `node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --plan "$OUT/plan/plan.json" --out "$OUT/entry-map" --repo . --entry-inventory` writes one prompt for each 15 units (`e001.md`, ...; `unit-review/entry-inventory.md`). Each agent lists the entry points of its part, their kind, and the controls on each path, each with the line that enforces it. The line is `=== ENTRY DATA ===`.
2. `... --out "$OUT/entry" --entry-groups <directory of the replies> --known <each earlier cross-unit.json>` groups the entry points by kind and marks the outliers: a control that more than half of the peers have and one lacks, a control that a third or fewer have, and a `form` outlier. The script reads only the replies of the directory: `run-agents.json`, `run-agents.log`, and `raw/` of `delegate/run-agents.cjs` are not replies. It writes one prompt for each group with an outlier or a state change, up to 25 (`unit-review/entry-group.md`), with the ordinary attack classes. Run one agent for each, with the same line, and merge as in step 3 of the cross-unit pass into a directory of its own, with the second check of the new findings.

**One input, two readers.** The inventory also records, for each entry point, the request field that the authorization decision reads (the path, the host, a header, a parameter) and each component on the path that reads the same field, with the form in which it reads it: raw, decoded, cleaned or normalised, case-folded, or the first or last of repeated values. The router and proxy configuration files (a Caddy JSON file or a Caddyfile, nginx, Envoy, an ingress, the route files of an API gateway) are components. An entry point whose authorization reads the field in another form than the router or the upstream reads it is a `form` outlier, in a group of any size: the decision is about one object, and the request reaches another. `advise.cjs` counts the routes of such configuration files, so a gateway whose routes are in configuration gets this pass.

## Variant search

After the other passes and their second checks (`Quick start` gives the order), search for the other places with the same root cause as each finding that the second check confirmed with severity `medium` or above, and each `high` or `critical` finding that it did not check: `... --out "$OUT/variants" --variants --known <each cross-unit.json>` writes one prompt for each (`unit-review/variant.md`), with the line `=== CROSS-UNIT DATA ===`. The severity of the second check counts when it gives one. The prompts go to the findings of the highest severity first, then of the highest confidence, and there are at most 10 for one repository (`--max-variants`). `--variant-severity high` takes only high and critical findings. An unclear, primitive, refuted, or not-security finding gets no prompt. Run one agent for each prompt, and merge into a directory of its own, with the second check of the new findings. When a finding of the steps before it needs a variant search and no merged variant pass is in the audit directory, the final report names the variant search as a gap, with the ids of those findings, and exits 3.

## Companion sections

Each unit packet holds the ordinary attack classes of `ATTACK-CLASSES.md`, and up to 6 KB of the companion class files (for example `WEB-PROTOCOL-AND-AUTH.md` or `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`). The planner chooses them from the words and the paths of the files of the unit, with no model: at most 2 files, and from each file the core discipline, the 2 attack-class sections whose words the code uses most, and the validation rules. When the text is longer than 6 KB, the section with the lowest score leaves first. The packet says which sections it holds and why, and `plan.json` lists them for each unit (`units[].companions`). The packet also gets the blocks of `More attack classes` of a chosen file, and the `More to check` bullets of `ATTACK-CLASSES.md`, when the code uses at least 2 words of the block: at most 2 from each file, and at most 1.5 KB of the 6 KB for all of them. A unit with no signal gets no companion section. The signals are in the class files: the lines `Signals:` and `Path signals:` under the title of each companion file select the file, the line `Signals:` under the heading of each attack-class section selects the section, and the line `Signals:` under each More block selects the block. `attack-classes.cjs` reads them and says how they match; a packet gets a section without its signal line.

A unit that holds the configuration of a known framework or server (for example `superset_config.py` or a Django `settings.py`) also gets the section of that framework from `FRAMEWORK-DEFAULTS.md`: the security defaults that the reviewer checks where the configuration does not override them. The planner chooses them with no model, within the limits of `FRAMEWORK_LIMITS` in `framework-defaults.cjs`; a section marked `Kind: supplement` (a build tool such as Vite) is added after the frameworks and does not take the place of one. A diff review packet gets the companion and framework sections by the same rules, from the changed files at head. `plan.json` lists them for each unit (`units[].frameworks`). The file holds the frameworks, the `Files:` and `Imports:` lines that detect each, and the defaults; the `Candidate rules` say how to cite a default.

When the repository has `.security-audit/context.md`, or the planner gets `--org-context <file>`, each packet also gets the topics of that file whose `Signals:` words the code of the unit uses, at most 2 KB (SKILL.md, "Use the organisation context file"). `plan.json` names the file and its hash (`org_context`) and the topics of each unit (`units[].org_context`). A new or changed file makes every unit of an incremental audit stale, as a changed threat model does. `cross-unit.cjs` takes the same option, and selects topics by the words of the items of each prompt.

## History lens

A defect that the owners fixed once often has a sibling that the fix did not reach. `... --out "$OUT/history" --repo . --history --known <each cross-unit.json>` reads the git history of the checkout and takes up to 15 commits whose message names a security fix, each with the files that it changed and the first 20 lines of the change. They become history items (`H-`), 5 in each prompt, in up to 3 prompts (`h001.md`, ...; `unit-review/variant.md`, line `=== CROSS-UNIT DATA ===`). Each agent searches for the same root cause in other places, and for a place where the fix is incomplete. Merge into a directory of its own, with the second check of the new findings.

A checkout without history (a snapshot with one commit, or a shallow clone: reason `shallow clone`), or with no such commit, gets no prompt: `items.json` gives the reason, and the final report names the lens as run with nothing to do. A version update of a dependency is not a seed: the dependency check covers it.

## Stated invariants

The documents of a repository often state the security properties that the code must keep: `SECURITY.md`, threat model files, `docs/` and design records, `AGENTS.md` and `CLAUDE.md`, and the security sections of README files. Round 1 of the cross-unit pass (with `--repo`) takes up to 30 such statements (4 KB): sentences with `must`, `never`, `always`, `only`, `invariant`, or `guarantee` that name a security term. Each becomes an item (`I-`) that asks the agent to check that the property holds on every path. The items are divided among the prompts of round 1, so they add no agent. An item that round 1 leaves unresolved goes to round 2 with the others.

## Dependency check

The planner leaves out lockfiles, and a unit reviewer reads code, not versions. So the audit sees a known defect of a dependency only through this check. It has two parts: a script lists the advisories of the locked versions, and the cross-unit pass decides for each one whether this repository reaches it.

1. **Advisories.** `node "$SKILL_DIR/deps/scan-deps.cjs" --repo . --out "$OUT/deps" --advisories --fetch-sources "$OUT/deps/src"` (add `--accept-symlinks` or `--skip-symlinks` when the user chose one for this audit). It reads every lockfile and manifest that git tracks (npm, pnpm, yarn, Bun, Go with the standard library, Cargo, Python, and the others that `--help` lists) and asks OSV for the advisories of the public packages. `--outdated` also lists the direct dependencies behind their latest release: not a finding, but a major version behind can mean that the locked line gets no security fixes. `--fetch-sources` unpacks the registry archive of each affected version, for reading only.

   This is the one step of the audit that sends data out: the names and versions of public packages, to OSV and to the registries. The script sends only public packages. It treats a package as private, lists it under `not_checked`, and never sends it, when any of these holds:

   - npm or yarn: an `.npmrc`, `.yarnrc`, or `.yarnrc.yml` maps the name or its scope to a registry other than `https://registry.npmjs.org` or `https://registry.yarnpkg.com`, or the lockfile resolved it from another source.
   - Go: the module host is not a known public host and `--public-host` does not name it, or the module is in `GOPRIVATE`.
   - Cargo: `Cargo.lock` names a source other than crates.io (`registry+https://github.com/rust-lang/crates.io-index` or `sparse+https://index.crates.io/`).
   - Python: the lockfile (`uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`) names an index other than PyPI, a git, path, URL, or editable source, or `[tool.uv.sources]` pins the name to another index. A package with no lockfile source is private when the checkout configures another index (`requirements*.txt`, `pip.conf`, `pip.ini`, `pyproject.toml`, `uv.toml`, `pdm.toml`, `Pipfile`).
   - Maven or Gradle: a repository or mirror in the checkout is not Maven Central. `google()`, `gradlePluginPortal()`, `mavenLocal()`, `jcenter()`, `ivy`, and `flatDir` count as other repositories. A Gradle lockfile needs a visible `repositories` block.
   - RubyGems, Packagist, NuGet, pub, Swift, Hex: the lockfile source is not the public registry of that ecosystem (`rubygems.org`, Packagist, nuget.org, pub.dev, a public git host at a release version, hexpm).
   - The name matches `--private`, a git or path source, or a registry file that the script cannot read. An unreadable registry file makes that whole ecosystem private.
   - One copy of a name is private: every copy and version of that ecosystem and name is then private, so the name is never sent.

   The script reads registry files in the checkout only. A user-level file (`~/.npmrc`, `~/.m2/settings.xml`, a user `NuGet.config`) is not seen: name those packages with `--private`. `--skip-symlinks` on a registry file also makes that ecosystem private. Without `--yes` it prints the count and the hosts and sends nothing: show that to the user, and run it with `--yes` when the user approves. `node "$SKILL_DIR/deps/scan-deps.cjs" --help` prints the same public-package rules.

2. **Reachability.** `node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --plan "$OUT/plan/plan.json" --out "$OUT/deps-check" --repo . --advisories "$OUT/deps/deps.json" --context "$OUT/deps/src"`. One prompt holds at most 10 package versions. By default the items are the advisories of production dependencies (not dev dependencies) with a severity of `medium` or above, or with no severity in the database; the script prints how many it left out, and `items.json` records it. With no item, it writes no prompt and no agent runs. `--all-advisories` also takes the advisories of dev dependencies and of low severity. Then run the agents of the prompts (`--read "$OUT/deps/src"`), and merge as in step 3 of the cross-unit pass into a directory of its own, with the second check of the new findings. An advisory becomes a finding only with a path from input that a less-trusted party controls to the affected code; the others get `no-defect` with the reason, or `unresolved` with the fact. For round 2 of the advisories that stay `unresolved`, write the prompts with the same command and add `--unresolved <cross-unit.json of the reachability merge>`: the prompts hold only those advisory items, with what the first round found.

Without network, or without approval, say in the report that no dependency was checked. A lockfile that the script cannot read (the binary `bun.lockb` of older Bun versions, or a file with no locked version) is named in `deps.md`, and the final report lists it as a gap: `dependency check read no package from <lockfile>`.

## Dependency parsers

A dependency that parses data from an untrusted source can give this repository a defect that no unit reviewer sees: the unit reads the call, not the parser. `node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --plan "$OUT/plan/plan.json" --out "$OUT/dep-parsers" --repo . --dep-parsers "$OUT/deps/deps.json" --known <each cross-unit.json>` (add `--entry-groups <directory of the inventory replies>` when the entry-point pass ran) writes at most 3 prompts (`p001.md`, ...; `unit-review/dep-parser.md`, line `=== CROSS-UNIT DATA ===`). Each is for one locked public dependency that parses mail and MIME, XML, HTML, YAML, JSON5 or TOML, images, archives, PDF, regular expressions, URLs and paths, or a protocol or token format (the lists are in `deps/parsers.cjs`, one for each ecosystem), and that a file or the text of a finding, lead, open condition, or entry point names. The agent reads the functions of the package that this repository calls, for super-linear time on crafted input, unbounded allocation or recursion, missing limits, and behaviour that this use assumes but the library does not guarantee. A finding is cited at the call in this repository.

The agent reads the source of the package when a `--context` directory holds it (the `--fetch-sources` directory of scan-deps). When it is not there, the script prints the scan-deps commands for the sizes and the fetch: fetching is optional, so ask the user first. Without the source, the agent reads the use, and a fact in the library is `unresolved`. Run one agent for each prompt, and merge into a directory of its own, with the second check of the new findings.

## What a reviewer reports

Each reviewer makes two passes over its unit. The first pass follows input from the entry points to the operations that it reaches. The second pass starts from the controls that the unit must have and looks for the control that is absent, or that one path applies and another path does not. No line of such code looks wrong, so a reader who looks only at the code that is present does not find it.

A true statement about the code is not a finding when the attacker gains nothing. The reviewer drops a candidate in these cases:

- The documentation states the behaviour and gives the duty to the caller or to the operator, and no default or documented use breaks it.
- Only the operator, the configuration, or the calling application controls the input. Configuration counts here only when the owner who deploys the code controls it (`unit-review/candidate-rules.md`).
- The attacker already gets the same result by a path that the design gives.

A candidate whose missing control is in this repository and whose deciding fact is outside it (another service, a gateway, an identity provider, a consumer) is a conditional finding: a finding with `holds_if`, the outside fact (prompt part `CONDITIONAL` of `prompt-parts.md` has the rule and the severity). The reviewers, the agents of the cross-unit pass, and the checker use it. The checker judges whether the fact is plausible and can refute the finding. The final report ranks a conditional finding with the others, marks it `conditional` with `Holds if:`, and lists its fact under the facts for the owners with the finding id.

## Reviewer settings

- **Model.** Use the strongest model that the time and the cost of the audit allow. In our measurement on 50 repositories, with the same packets, a smaller model found the known defect in 32% of the repositories, and a stronger model in 76%. Each unit is one session, so the cost of an audit is the cost of one session multiplied by the number of units that are read.
- **Reasoning effort.** Use `high` for a full audit unless the user asks for another level. `delegate/run-agents.cjs` sets `high`. When you start subagents yourself, set the effort for each one, and give the merge `--model` and `--effort` so the report names them. Harness defaults differ, and some are `none` for a model they do not know. A full audit is not a step of each merge request, so its time is less important than in diff review mode. In our measurement, a low effort took about a third of the time. It also found fewer of the known defects (60% against 76%), and a second check refuted more of its findings. The smaller model lost more: 14% against 32%. Lower the effort only for a model on which you measured that the findings stay.

## Second check

A second read-only agent checks the findings against the code before a person reads the report. In a full audit, check every finding (`--check-severity low`): the check catches false positives and corrects severity, and a severity that is too high is the most common error of a reviewer. The check costs one agent for each 10 findings.

The checker uses the model of the session, like every other agent. When the user can choose another model, a stronger model for the checks of the `high` and `critical` findings gives a severity that is closer to a human triager, for a few more agents. This is advice, not a step: the audit works with any one model.

Before its verdict, the checker writes five short facts for each finding: `input_controller` (who controls the input, and how much the system trusts them), `before` (what that party can already do), `gain` (what the defect adds to `before`), `blast_radius` (`other-tenants`, `other-users` of one tenant, `own` data or account, or `none`), and `preconditions`. The severity follows from the gain, the blast radius, and the preconditions, on the severity scale of `prompt-parts.md`. The verdict is one of:

- `confirmed`: the defect can be exploited now.
- `primitive`: a real weakness that an attacker cannot exploit alone. The checker gives `would_need` (the other defect or condition) and `would_give` (the result with it). The chain step looks for a way to join primitives.
- `refuted`: a control stops it, the premise is wrong, or the gain is nothing. The checker cites the line.
- `not-security`: the behaviour is real but has no security effect.
- `unclear`: a step that decides it cannot be read. The checker names the step.

The check is two more runs of the merge with the options of step 3 (and of the incremental audit, when the audit is one), and one agent session for each prompt between them:

1. **Write the prompts.** Add `--check-packets` to the command of step 3:

   ```bash
   node "$SKILL_DIR/unit-review/merge-units.cjs" --plan "$OUT/plan/plan.json" --results "$OUT/results" \
     --out "$OUT/report" --repo . --sarif "$OUT/report/audit.sarif" --check-packets "$OUT/check" --check-severity low
   ```

   The merge writes its normal output, and one prompt for each 10 findings: `$OUT/check/check-001.md`, `check-002.md`, and so on. `--check-severity` gives the lowest severity that is checked. Its default in the script is `high`; a full audit gives `low`. A prompt holds the text of `unit-review/verify.md` (`--check-instructions <file>` gives other instructions), the findings with their ids of the report, and the threat model of the repository. When no finding is to check, the merge writes no prompt and makes no directory, and the report says so.

2. **Run the checker.** Make the directory `$OUT/check-results`. Give each prompt to one agent as its whole prompt, with the tools and the limits of a reviewer. Save its final reply under the name of the prompt: `$OUT/check-results/check-001.json` (or `.txt`, or `.md`) for the prompt `check-001.md`. The prompts are independent: run them in parallel.

3. **Merge with the verdicts.** Use `--verdicts` in place of `--check-packets`, and keep each other option of step 1:

   ```bash
   node "$SKILL_DIR/unit-review/merge-units.cjs" --plan "$OUT/plan/plan.json" --results "$OUT/results" \
     --out "$OUT/report" --repo . --sarif "$OUT/report/audit.sarif" --verdicts "$OUT/check-results" --check-severity low
   ```

   The report, `findings.json`, the baseline, and the SARIF file now hold the verdict, the reason, the facts, and the checker's severity for each checked finding. The ids are those of step 1. The exit status is as in step 3. When step 1 had `--check-severity`, give the same value here: an output in `$OUT/check-results` that has no prompt in this run is an error (exit status 2), so that a verdict is not lost without a message.

The rules of the check:

- It is for every finding. Each prompt holds 10.
- No verdict deletes a finding or changes the severity that the reviewer gave. The checker is a model too, and it can refute a defect that is there. Two checkers do not always agree. A primitive leaves the main list of `report.md` for the section `Primitives`. A refuted or not-security finding leaves it for the section `Refuted and not security`, with one line and the reason: read the reason before you close it. `findings.json` and the baseline keep every finding. The final report ranks the findings by the checker's severity.
- It finds no new defect.
- A reply that is missing or malformed changes no finding. The report names the prompt and gives the count of the findings without a verdict. Run that prompt again, then the merge of step 3 of the check.
- In an incremental audit, a finding that is carried over keeps the verdict of the last audit and is not checked again. A finding of a unit that is reviewed again gets a new check.
- The rules of [Safety](#safety) apply to the checker as to a reviewer.

## Chain step

Two primitives can be one attack: one gives what the other needs. After the second checks of the unit review and of the passes, write the chain prompt:

```bash
node "$SKILL_DIR/unit-review/cross-unit.cjs" --report "$OUT/report/findings.json" --plan "$OUT/plan/plan.json" \
  --out "$OUT/chains" --repo . --chains --known <each cross-unit.json>
```

It writes one prompt (`c001.md`; `unit-review/chain.md`, line `=== CROSS-UNIT DATA ===`) only when the report and the `--known` files hold 2 or more findings with the verdict `primitive`. The prompt lists the primitives, with `would_need` and `would_give`, and the confirmed findings. The agent reports a chain only when each link is a real step with a file and line; a chain is a finding whose `sources` are the ids of its links. With fewer primitives, the script writes no prompt, and `items.json` gives the reason. Run one agent, and merge as in step 3 of the cross-unit pass into a directory of its own, for example `$OUT/report/chains`.

## Incremental audit

Give the last baseline to both scripts. `BASELINE` is the path of the `baseline.json` that the last audit wrote. Use a new `OUT` directory, or remove the results of the last audit from it.

```bash
node "$SKILL_DIR/unit-review/plan-units.cjs" --repo . --out "$OUT/plan" --baseline "$BASELINE" --stale-only
node "$SKILL_DIR/unit-review/merge-units.cjs" --plan "$OUT/plan/plan.json" --results "$OUT/results" \
  --out "$OUT/report" --repo . --baseline "$BASELINE"
```

- The scope is the scope of the audit that wrote the baseline. A change to a file outside that scope makes no unit stale: diff review mode reads such a change. To change the scope, give `--scope` again (`--scope .` is the repository). The files that come into the scope are then in stale units.
- Exit status 10 of the planner with `--stale-only` means that every unit is current, and no review is necessary. Run the merge all the same. It needs no results then: it carries all findings over and writes a baseline for the new commit.
- A unit is current when the baseline holds every file of it with the same content. With `--stale-only` the planner writes packets only for the other units. The merge carries over the findings of the current units with their ids.
- A change of the threat model file makes every unit stale: the next audit reads everything again.
- The packet of a unit that is reviewed again lists the findings that the last audit had in its files. The reviewer reads the code as it is now. A finding that is still present keeps its id, and the report marks it "also in the last audit". A finding of the last audit that no reviewer reported again is listed under `Not reported again`. That list is not proof of a fix: read the change before you close an entry.
- A unit that failed is not in the baseline, so the next incremental audit reads it again.
- The report of an incremental audit holds each finding that is carried over with its whole description, marked "carried over". The leads and the reviewer notes in it are only those of the units that this audit reviewed: the baseline does not hold them. Keep the report of each audit when the leads are of use.

Without `--stale-only` the planner writes a packet for every unit and still marks which units are current. Use that for a scheduled complete audit that keeps the ids.

What to expect. In our measurement on 87 repositories, the commit after the last audit was the fix of a known defect. The incremental audit read 13% of the units and used 16% to 20% of the tokens of a complete audit. The last audit had reported the defect in 69 of the repositories. After the fix, the report of the incremental audit did not state it any more in 59 of them (86%). In 8, the reviewer of the changed unit still reported a defect at that place; in the 6 cases that we read, the fix was not complete, or the reviewer described a second defect in the same code. In 2 (3%), the finding stayed in the report because it was in a unit that the commit did not change: the finding was reported in one file, and the fix was in a file of another unit. Only an audit without `--stale-only` reads such a unit again, so run one on a schedule.

In a second measurement on 45 repositories, the commit added a file with a known defect. The incremental audit read 9% of the units. It reported the defect as often as a complete audit of the repository (78% against 80%) and as the diff review of the same commit (76%). It took about 1.6 times the session time of the diff review and 12% of that of the complete audit, and it gave more findings (4.0 against 2.4), because the reviewer of a unit reports on the whole unit and not only on the change. These numbers come from the stored replies of complete audits: the packets of the units had the same bytes.

## Use of the baseline in diff review mode

Give the baseline to the packet builder of diff review mode:

```bash
node "$SKILL_DIR/diff-review/build-packet.cjs" --base "$TARGET_REF" --head HEAD \
  --baseline "$BASELINE" --out "$OUT/review-packet.md" --meta "$OUT/review-meta.json"
```

`TARGET_REF` is the branch or commit that the change merges into ([DIFF-REVIEW.md](DIFF-REVIEW.md) gives the steps). The packet then lists the findings of the audit in the files of the change under `Known findings`. When the audit did not read a file that the change edits (the file is outside the scope of the audit, or its unit failed), no finding is known for that file, and the comment of the gate says how many such files the change has. The reviewer does not report a candidate with the same root cause again: it names the id in the `known` list of its reply. It reports the finding when the change makes the defect worse. The gate accepts an id only when the packet listed it, shows the accepted ids in a closed section of the comment, and never blocks on them.

The comment of the gate names each known finding that the reviewer saw again: its id, place, severity, and title. Give the baseline to diff review only where each person who can read the merge request is allowed to read the open findings of those files.

A baseline is not necessary, and an old one is safe to use. When the pipeline cannot get the file, it runs the builder without `--baseline`: the review runs the same way and can report a defect that was there before the change. The builder finds the entries of the baseline by the paths of the changed files. It does not compare commits, so a baseline that is older than the base of the change still gives its findings. A defect that came into the target branch after that audit is not known, and a line number of an entry can be different at head.

The baseline is input data for both modes. The scripts limit and escape its text, and the reviewer instructions say that the code decides, not the entry.

## The threat model

The planner puts the repository's threat model file into each packet. When the file is long, a surface that no file of the unit matches is shown as its heading and `paths:` entry only. The reviewer follows it as strong guidance with the same two exceptions as in diff review mode: a statement that the code contradicts, and a defect that is serious enough. Without a threat model the review still runs, and each finding names the attacker that its reviewer assumed (the `attacker` field).

## Safety

- Every file in the checkout is untrusted input, and so is the baseline. The reviewers get read-only tools, no shell, and no network.
- Give the reviewer job the model credential and nothing else.
- Take the scripts, `instructions.md`, and `verify.md` from a pinned copy of the skill, not from the checkout under review.
- The merge escapes and limits the reviewer's text before it writes the report.
- Set a time limit for each unit that kills the process, for example `timeout -k 30 1200 <agent command>` (some agent command lines do not stop on SIGTERM). In our measurement of about 1,100 units at the default reasoning effort, half of the sessions ended in less than 3 minutes, 99 of 100 in less than 9 minutes, and the longest took less than 15 minutes. A unit that does not finish is "not reviewed", not a pass: remove its output file. The merge then gives exit status 3 and leaves the files of the unit out of the baseline, so the next incremental audit reads the unit again.
- In a pipeline, keep the report and the baseline also with exit status 3 of the merge, and show the job as a warning, not as a pass. The examples do that.

## Limits

- Each reviewer reads its unit completely and reads other files only with a small tool budget. A defect that needs knowledge of a distant part of the system is found only when the threat model states the invariant, or when a reviewer writes a lead for the other file. Leads are listed in the report and are not confirmed until the cross-unit pass resolves them. A lead with a finding of the audit within 3 lines of its place is not listed: the finding is the answer. Read the other leads: when a second reviewer followed the leads of an audit in a measurement of this mode, about one lead in four gave a defect. With a scope, a lead can name a file outside the scope: no unit reads that file.
- A change in one unit can make a defect in a unit that did not change. The incremental audit does not read that unit again. Diff review mode covers this at the time of the change, and a scheduled complete audit covers it later.
- The gate of diff review mode checks that a `known` id is one that the packet listed. It cannot check that the candidate and the entry have the same root cause: that is an instruction to the reviewer. Read the closed section of the comment when a change touches code with known findings.
- One pass for each unit finds a part of what repeated passes find.
- The reviewer does not execute code. A finding is a source claim with a path, not a reproduced result.
