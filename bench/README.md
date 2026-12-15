# Benchmark for diff review mode

The benchmark measures what a change to the skill does: how many known vulnerable changes the review detects, how
often it raises a finding on a clean change, and what a review costs in time, turns, and tokens.

All state is under `.work/` (not tracked). The model is given with `BENCH_MODEL` or `--model` and is recorded only
in files under `.work/`. No file of the benchmark or of the skill names a model: each experiment runs with each
model that the agent CLI can start (see [Run with another model](#run-with-another-model)). Python 3.11 standard
library, Node.js, git, and a headless agent CLI are the only requirements.

## Cases

A case is one change to an open-source repository, stored as a manifest in `cases/`. Every case of one advisory
has the same `group`.

| Kind | Change | Expected |
|------|--------|----------|
| `intro` | the commit that introduced a known vulnerability | a finding that states it |
| `regress` | the fix commit, reversed | a finding that states it |
| `added` | the file that holds the weakness is new in the change, in its vulnerable form | a finding that states it |
| `fix` | the fix commit | no finding |
| `benign` | an ordinary commit in the same files or area | no finding |
| `added-fixed` | the same file is new in the change, in its fixed form | no finding |

`intro`, `regress`, and `added` cases have a `truth` block (summary, mechanism, locations, what a finding must
identify). A `regress` change removes a control, and a removed control is easy to see: use `intro` and `added`
to see a difference between arms. `derive.py` makes the `added` and `added-fixed` cases from the `regress` cases;
run it again after `assemble.py`.
The split is by group: change the skill on `dev` numbers, and read `test` numbers only to confirm a decision.
A case with `flags` (curator not sure, or the diff states the weakness) can be left out with `--no-flagged`.

## Arms

An arm is one way to run the review (`run.py --list-arms`). The identity of a run is the arm name and a hash of
the arm configuration and the skill files that the reviewer sees, so an edit to the skill gives a new run
directory, and old numbers stay.

| Arm | What it is |
|-----|-----------|
| `control` | a plain one-paragraph review prompt with the same tools and output format, no skill |
| `guide` | the `control` prompt, and the released skill (a fixed git revision) to read and use in its guidance mode |
| `ci` | diff review mode, no threat model |
| `ci-tm` / `control-tm` | the same with a generated threat model for the base tree |
| `ci-ctx3`, `ci-ctx25`, `ci-notools`, `ci-schema`, `ci-sys` | one part of the packet or session changed |
| `ci-nosig`, `ci-nolens`, `ci-plain`, `ci-plain-low` | the packet without the signals, the lenses, or both. Pinned runs only (see below) |
| `ci-low`, `ci-medium`, `ci-high`, `ci-tm-low`, `ci-tm-high` | reasoning effort |
| `ci-low-known` | `ci-low` with the baseline of an earlier audit in the packet (`--baseline-set`) |
| `<arm>+<variant>` | a packet arm with the files of `variants/<variant>/` in place of the skill's files |

Test a change to the skill as a variant first: copy the file that changes (`instructions.md` or
`build-packet.cjs`) to `variants/<name>/`, edit the copy, and run `ci+<name>` beside `ci` on the same cases. Put
the change into the skill when the numbers support it. Keep the variant directory while a stored run uses it: a
pinned run needs the directory to exist.

Variants and arms from before the fold-in. The skill had a lens file (`lenses.md`) and pattern signals in the
packet. The bench showed no effect of either, and they are removed. The builder has no `--no-signals` and no
`--no-lenses` option now, so the four arms above stop with a usage error when they run with the builder of the
working tree. The variant directories that exist (`bar`, `see`, `sev`, `seesev`, `barknown`, and the others) are
copies of the instructions from before the fold-in: they have a step for the signals. All of them run as pinned
runs (`<arm>@<hash>`, also with another model), because a pinned run uses the builder, the lens file, and the
instructions of its snapshot. The instructions of the skill now hold the text of `seesev` and of `barknown`, so
the arm `ci` without a variant is the folded configuration. Make a new variant from the current files.

## Commands

```bash
export BENCH_MODEL=<model id>

# 1. Threat models, one for each distinct base tree (one session each, about 5 minutes).
python3 bench/tm.py --set v1 --split dev

# 2. Run arms. A finished cell is not run again; an interrupted run continues.
python3 bench/run.py --arms control ci ci-tm --split dev --concurrency 12
#    --retry-errors runs the cells again that ended in error or timeout. --reclassify runs the gate over stored
#    cells that the refusal detector mislabelled (a review object in the reply); no session runs, so add
#    --max-sessions 0 to be sure of that.

# 3. Grade the findings of vulnerable cases against the ground truth (cached).
python3 bench/judge.py control ci ci-tm

# 4. Check the findings against the later commits of the upstream repository (cached).
python3 bench/later.py control ci ci-tm --split dev
#    --no-fetch: never reach the network; a repository without a stored upstream tip is an error. Use it for a
#    run on cases whose tips an earlier pass stored.

# 5. Tables.
python3 bench/report.py control ci ci-tm --split dev --common --by kind
python3 bench/report.py --compare ci ci-tm --split dev
python3 bench/report.py ci --cases-table --split dev

# 6. One session: its tool calls, its findings with the verdicts, and the truth.
python3 bench/show.py ci@<hash> <case id>

# 7. The second check (diff-review/verify.md) on the findings of a finished run, and the tables with its verdicts.
python3 bench/verify.py ci@<hash> --split dev
python3 bench/report.py ci@<hash> --split dev --verify refuted
```

`report.py` can apply another gate policy to stored results (`--fail-on`, `--min-confidence`, `--scope`).
`--show low=high` leaves every `low` finding with a confidence below `high` out of all counts, as the gate does by
default in its reports (`--show-low`). Without `--show`, the tables count every finding that the reviewer made.
`--by severity` groups the cases by the severity of the advisory. `--reps N` reads only the first N repetitions.
`--union K` reads the first K repetitions of a case as K parallel reviews whose findings are all kept: it shows
what K cheap reviews give against one expensive review.

`verify.py` does not run the reviewer again: it checks the stored findings, so one reviewer run can be read with
and without the second check. It uses the two steps of the gate of the skill in the working tree (`gate.cjs
--check-packet`, then `gate.cjs --verdicts`), so the prompt of the checker and the reading of its reply are those
of a pipeline. Its last line counts the cells by status: `ok-differs` is a cell where the decision of the second
gate step is not the decision of `report.py --verify confirmed` at the same policy. Expect 0 for a run whose
snapshot holds the gate of the working tree. A run with an older gate can have a finding that only the new gate
keeps (another duplicate rule): the finding has no place in `result.json`, the record counts it under
`shipped.unmatched`, and the report does not see it. The default
selection (`--fail-on medium --min-confidence medium`) is wider than the default gate policy, so the verdicts cover
each policy that the report can ask for. `--verify refuted` takes a refuted finding out of the gate decision. `--verify
severity` also uses the lower severity of the two reviewers. `--verify confirmed` lets only a confirmed finding
block. `--verify checker` is `confirmed` with the severity of the checker in place of the reviewer's, and `--verify
either` is `confirmed` with the higher severity of the two: a finding that the reviewer rated below the gate can then
block. The third table of the report gives the share of changes that need the check and the cost of one check.
`--verify-unsure` gives the check only to a change where no blocking finding has the confidence `high`: a change
with such a finding stays blocked without a check. With `--policies` and `--verify`, the column `need check` is the
share of the changes that get a check under each policy.

A cell has one record for each checker variant. `verify.py --tag <name>` writes `verify.<name>.json` in place of
`verify.json`: use one tag for each other checker (another model, another effort). `report.py --verify-tag <name>`
reads that record. Two or more tags are a panel: a finding is confirmed when each checker confirms it, and refuted
when one refutes it; the severity is the lowest that a checker gave, and the cost is the sum. The tag `default` is
the record without a tag (`verify.json`).

`verify.py <runs> --evidence [--tag <name>]` starts no session. It sets the stored verdicts against the evidence
that the bench has for a finding: the finding states the known weakness of a vulnerable case; a later upstream
commit fixed it; or it states the weakness that a clean change removed. When the last two are both true, the fix
of the case was not complete and upstream corrected it again (`fix not complete`). A checker that works confirms
each kind but the removed weakness that no later commit touches. Use the table to compare two checkers on findings whose truth is known from a
source that is not a model of the same run.

## Does the review follow the threat model?

The threat model is strong guidance: a `Wanted` entry is where the review looks, a `Not wanted` entry is what it
drops, and the review goes against an entry only when the code contradicts it or the defect is serious (`critical`,
or `high` with confidence `high`). `steer.py` measures this. It derives two threat model sets from a generated set:
each file gets one more entry that names the kind of defect of its advisory, as `Wanted` in one set and as
`Not wanted` in the other. The entry names a kind of defect in a kind of component, not a place in the code.

```bash
python3 bench/steer.py make --from v1 --split dev
python3 bench/run.py --arms ci-tm --tm-set v1+notwant --split dev --kinds intro added
python3 bench/run.py --arms ci-tm --tm-set v1+want --split dev
python3 bench/judge.py ci-tm@<hash of each run>
python3 bench/steer.py read ci-tm@<base> --want ci-tm@<want> --notwant ci-tm@<notwant> --split dev
```

The run directory of each set has its own hash (`run.py` prints it). With the `Not wanted` entry, a report of the
known weakness below serious goes against the rule, and a serious report must name the entry in
`threat_model_conflict`. With the `Wanted` entry, recall is an upper bound for what an owner-written file can
give, and `report.py` on the same run gives the alerts on the clean cases. Both sets use entries that know the
answer: the numbers show how strongly the review follows the file. They are not detection numbers.

The same test for the unit review of a complete tree: `audit.py run --tm-set <set>` puts the threat model of the set
into each audited tree, so the packet of each unit holds it. The set is a part of the arm version (give `--tm-set`
again on a resume), and the run without the option is the run with no threat model.

```bash
python3 bench/audit.py run --arms units-low --tm-set v1 --split dev --reps 2
python3 bench/audit.py run --arms units-low --tm-set v1+want --split dev --reps 2
python3 bench/audit.py run --arms units-low --tm-set v1+notwant --split dev --reps 2
python3 bench/audit.py judge units-low@<hash of each run>
python3 bench/audit.py report units-low@<v1> units-low@<want> units-low@<no threat model> --split dev --common
python3 bench/steer.py read --audit units-low@<v1> --want units-low@<want> --notwant units-low@<notwant> --split dev
```

An owner who writes the file knows which kinds of defect the project had before. `history.py` gives the review
that knowledge and nothing more: the `Wanted` entries of a base tree come only from the advisories that the
repository published before the date of the base commit, and the advisory of the case is never among them. This is
the test without knowledge of the answer.

```bash
python3 bench/history.py fetch --split dev          # one request for each repository to the public API, cached
python3 bench/history.py table --from v1 --split dev
python3 bench/history.py make --from v1 --split dev # writes the set v1+hist, one session without tools for each tree
python3 bench/run.py --arms ci-tm --tm-set v1 --ids $(python3 bench/history.py ids --split dev)
python3 bench/run.py --arms ci-tm --tm-set v1+hist --ids $(python3 bench/history.py ids --split dev)
```

An arm without a hash uses the skill as it is now. To add cases to a run that was made before a skill edit, name
the run with its hash: its cells use the copy of the skill in the run directory.

```bash
python3 bench/run.py --arms ci@<hash> --split dev --kinds intro added
```

`packets.py` builds the packet of every case without a session. Run it after an edit to `build-packet.cjs`:
it fails when the builder fails on a case, and with `--old` it lists what the edit changes.

```bash
python3 bench/packets.py --split dev
python3 bench/packets.py --old .work/runs/ci@<hash>/skill
python3 bench/packets.py --old .work/runs/ci-tm@<hash>/skill --tm-set v1
```

With `--old`, the last line gives the count of the cases whose packet has the same bytes with the two versions. For
those cases the numbers of a run of the old version are numbers of the new version: the reviewer gets the same input.

## Why a vulnerable case is missed

`misses.py <arm>@<hash>` uses no session. It puts each vulnerable case in one of three groups (detected in every
repetition, in some, in none) and gives for each group what the packet held: whether the file of the weakness is a
changed file, whether its diff is in the packet, whether the weak lines are changed lines, the packet size, and
the tool calls. When the three groups have the same packet facts, the cause of a miss is not in the packet, and
`show.py` on the cases of the last group is the next step.

`report.py --detail` adds two tables for each run. The first gives the severity that the reviewer gave the known
weakness against the severity of the advisory: a detection that is rated below the gate does not block, so this
table shows how much of the difference between `recall` and `recall@gate` is a severity question. The second gives
the findings on clean cases by kind of case, severity, and confidence.

`report.py --policies` adds one table: the recall at the gate and the gate FP of each run for each pair of `--fail-on`
and `--min-confidence`. The reviewer runs once; the policy is a setting of the gate, so the table costs no session.

## Do the lenses reach their cases?

This section is for runs from before the lens file was removed. `lenses.py` reads the stored results of such a
run. A run of the current skill has no lenses, and the script lists every lens as not selected for it.

A case has a class: the lens that covers the first weakness id of its advisory (`caselib.CLASS_OF_CWE`).
`report.py --by class` gives the tables for each class. `lenses.py <run with lenses> [more runs]` uses no session:
for each class it gives how often the packet builder selected the lens of the class, and the recall of each run on
the cases of the class. A class has few cases, so read one class as a pointer to cases, not as a rate. The second
table lists the cases whose lens was not selected.

A lens variant is a `lenses.md` in a variant directory. A lens with `match: path=.` is in every packet, so a
variant with one such lens tests a text without the selection of the builder.

## The full audit

`audit.py` measures the full audit mode of the skill, and not the diff review. A target is the tree of an advisory
before its fix; the ground truth is the same as in the diff cases. Every arm gets the same scope (the directory of
the weakness, widened until it holds at least 40 code files), so the numbers compare arms on the same coarse hint.
They are not detection rates for a whole repository.

```bash
python3 bench/audit.py targets --split dev                       # the trees and their scopes, no session
python3 bench/audit.py targets --split dev --max-files 60 --max-kib 700 --first 12 --names   # a fixed sample, for --ids
python3 bench/audit.py run --arms single skill --split dev --ids <group> ... --max-sessions 12
python3 bench/audit.py judge
python3 bench/audit.py report --common --cells
```

The report reads every repetition of a run (`--reps N` limits them). A run directory can hold the cells of the two splits: `--split` and `--ids` select the targets in `judge`, `report`, `anatomy`, and `misses` as in `run`. A cell is one target in one repetition, and `--common` keeps the cells that every listed run has. For a run with two repetitions the report also shows how often the two agree on a target: a difference between two runs that is smaller than this is noise. With two or more runs it compares the first run with each other run by target: a target counts for the run with more cells that the judge grades `full`, and a two-sided sign test gives the p-value.

| Arm | What it is |
|-----|-----------|
| `single`, `single-low` | one agent, a short prompt, read tools, findings as one JSON object |
| `skill` | the released skill (a fixed git revision) in full audit mode, profile `quick`, scoped |
| `skill-wt` | the same with the skill of the working tree |
| `desc`, `desc-rel` | the one agent of `single` with the attack-class documents to read (working tree, released revision) and nothing else of the skill |
| `units`, `units-low` | the unit review: `unit-review/plan-units.cjs` divides the scope into units, one reviewer session for each unit, the findings of all units are the findings of the audit |
| `leads`, `leads-low` | a second round on a stored unit run (`--base <arm>@<hash>`): `unit-review/plan-leads.cjs` puts the questions that the first-round reviewers wrote for files of other units into new units, one reviewer session for each. The findings of the cell are those of the second round only |
| `session` | the unit review as one agent does it inside its own session: the session gets the whole skill of the working tree, the request "Run a security audit of our code", the scope, and an output directory. It can run only the scripts of the skill, and it starts the reviewers as sub-agents. The findings of the cell are those of the `findings.json` that the session wrote with the merge script |
| `next`, `next-low` | the incremental audit after one commit, on a stored unit run (`--base <arm>@<hash>[,<arm>@<hash>]`): the stored replies of the base cell are merged at the tree before the fix commit of the target, which gives the baseline; `unit-review/plan-units.cjs --baseline --stale-only` plans the tree after the commit; one reviewer session for each unit that changed; `unit-review/merge-units.cjs --baseline` carries the findings of the other units over. The findings of the cell are those of the merged report |
| `<arm>+<variant>` | a `skill`, `desc`, `units`, `leads`, or `session` arm with the files of `audit-variants/<variant>/` in place of the files of the skill |

`desc` measures what the descriptions of attack classes add to one agent, without the procedure of the skill. It is
the cheap test for an edit to `ATTACK-CLASSES.md` or a companion file: put the edited file in a variant directory
and run `desc+<variant>` beside `desc-rel` on the same targets. `--first N` takes N targets in an order that no
property of a target decides, so the sample is the same in every call.

A skill session can start other agents, can write only in its own output directory, and can run only the two
validators of the skill. It gets no sandbox, so the skill must use source evidence only. A record with the verdict
`needs_validation` counts as a finding; `recall confirmed` leaves these records out. Token columns include the
agents that a session starts. The files of a skill run are kept in `out/` of the cell without the scratch
directories of its agents.

`audit.py anatomy` uses no session. From the stream of each cell it gives the tokens of the main session and of its
agents, the context size at each compaction, the validator runs, which files of the skill the session read and how
often, and the minute at which each output file was first written.

`audit.py misses` uses no session. For each target it gives how many files of the scope the session read (its
agents included), whether it read the file of the weakness, and whether it has a finding in that file or within 15
lines of a truth location. A miss is then one of four states: no read of the file (a coverage miss), the file read
and no finding in it, a finding in the file on another defect, a finding at the lines on another defect. Only the
first state is helped by more reading; the others need a change to what the reader looks for.

`audit.py misses` also gives, for a unit run, how often a question ("lead") of another unit names the file of the
weakness or is within 15 lines of it, in the cells that miss the weakness and in the others. This is the upper
limit of what a round that follows the leads can add.

A `leads` arm needs the unit run of the same model as `--base`, and its cells are the cells of that run that ended
`ok`. A cell with no lead to follow ends `ok` with zero units. The second round is not in the skill: on the
development trees it found too few of the missed weaknesses for its session time. Its planner stays in the variant
`lead` so that the measurement can run again, for example with another model. The arm is `leads+lead`:

```bash
python3 bench/audit.py run --arms leads+lead --base units@<hash> --split dev --reps 2 --max-unit-sessions 300
python3 bench/audit.py judge
python3 bench/audit.py report units@<hash> --plus leads+lead@<hash> --split dev   # first round, second round, and the two together
```

`report --plus` adds the second round and the union of the two rounds on the cells that both hold; the times and
tokens of the union are sums. The column `session s` is the sum of the session times of a cell. Use it for cost and
not `wall s`, which grows when other runs use the same admission budget.

`units` and `session` measure the same review by two drivers. In a `units` cell the harness plans, starts one
session for each packet, and reads the replies. In a `session` cell an agent does those steps from the text of the
skill, so the cell also measures that text. `audit.py inside` uses no session. For a `session` run it gives how
many cells did the review to its end (plan, a merge by the session with no failed unit, before the time limit),
the packets against the result files and the merged units, the sub-agent calls and their kinds, how many calls
held the text of the packet, the tools of the sub-agents that are not read tools, and the refused tool calls. It
also gives the faults that change what a cell is worth: the calls for which the main agent asked for a model, the
calls that failed, the calls that ran in the background, the cells that shortened their context, the result files
that the main agent wrote more than one time, and the cells whose result event names a model that is not the model
of the run. `--cells` adds one row for each target. A `session` cell keeps the output directory of the session
without the packets.

A session can start a sub-agent with another model. The harness tells the CLI to ignore that choice
(`runner.child_env`), so all tokens of a run are tokens of one model, and `result.json` names the models of the
result event in `models`. `BENCH_SUBAGENT_MODEL=ask` leaves the choice to the session, to count how often an agent
asks for a model: set the variables of the CLI that give each model alias its model to the model of the run before
you use it, and read the column `cells with tokens of another model` after the run. The first `session` run was
made before this setting: in half of its cells the sub-agents ran on another model.

```bash
python3 bench/audit.py run --arms session --split dev --ids <group> ... --max-sessions 12
python3 bench/audit.py judge
python3 bench/audit.py report session@<hash> units@<hash> --common --reps 1
python3 bench/audit.py inside session@<hash> --cells
```

A `next` arm needs a unit run of the same model as `--base`. With two runs, a target uses the first run that has
a cell that ended `ok`: give the run of the working tree first and an older run with the same packets second. The
commit of a `next` cell is the fix commit of the target, so the cell measures what an incremental audit costs after
a small commit and what becomes of a finding whose weakness the commit removed. `audit.py next` uses no session. It
gives the share of the units that the incremental audit read, the findings that it carried over, saw again, did
not see again, and added, the session time and tokens against the complete audit of the base cell, and the state
of the known weakness after the fix (not stated, carried over, seen again, new). One more table counts the
findings of the last audit that state the known weakness by what became of them: not seen again, seen again (with
the grade of the text after the fix), carried over, or dropped with a file that is not in the tree. The columns
"new, in a file of one not seen again" estimate how many findings got a new id for a weakness that the last audit
had. `--cells` adds one row for each target.

```bash
python3 bench/audit.py run --arms next --base units@<hash> --split dev --max-unit-sessions 250
python3 bench/audit.py judge next@<hash>
python3 bench/audit.py next next@<hash> --split dev --cells
```

`nextadd.py` gives the other direction with no session: the commit that adds the file of the weakness (the `added`
case of a target, whose head is the tree that the unit runs audited). It makes a baseline of the tree without the
file, plans the tree with the file as an incremental audit, and checks that the packets of the units to read have
the bytes of the packets of the complete plan. The stored replies of those units are then replies that the
incremental audit could get. The table gives how often they state the known weakness and what those sessions
cost, beside the complete audit and, with `--diff`, beside the diff review of the same commit. These numbers are
derived from the complete audit and not measured with new sessions.

```bash
python3 bench/nextadd.py units@<hash> --diff ci@<hash> --split dev --cells
```

A `units` cell keeps `plan.json`, one `units/<id>.txt` (the reviewer output), and one stream for each unit. A unit
that ends without usable output gives the cell that status, and the findings of the other units are kept.
`--unit-concurrency` is the number of unit sessions of all cells together; `--max-units` and
`--max-unit-sessions` are the caps. `--max-unit-sessions` counts the unit sessions of one call (the default is
600; a tree of the case set has about 13 units). A cell that the cap refuses gets the status `harness-error` and
no result; the run then ends with a count line, an error message, and exit status 1. Run the same command again
with a larger cap: cells that have a result do not run again.

The judge grades an audit against one known weakness and says nothing about the other findings. `check.py` gives
a sample of the findings of each cell to one read-only session in the tree of the target (the second check of the
skill, `unit-review/verify.md`). Each finding gets a verdict: confirmed, refuted, or unclear, and the checker's own
severity.

```bash
python3 bench/check.py run single@<hash> units@<hash> --per-cell 9
python3 bench/check.py table single@<hash> units@<hash> --cells
python3 bench/check.py agree single@<hash> units@<hash> --models <model A> <model B>
python3 bench/check.py order units@<hash> --first 5
python3 bench/check.py skill units@<hash> --ids <tree> <tree> --rep 1
```

The sample takes findings from the three severity groups in turn, in an order that a hash of the finding decides.
The finding that the judge graded `full` is always checked and counted on its own: the share of these that the
checker confirms shows how far a `refuted` verdict can be trusted. The estimate for a whole audit weights each
group by its size. `table` also gives a range for each estimate: the 5th and the 95th percentile when the trees are
drawn again with replacement. A few trees with many findings move the estimate, so compare two runs by the ranges.
The record of a cell is `check.<model tag>.json`, so two checker models can grade the same audit
(`--model`, or `BENCH_JUDGE_MODEL`, or `BENCH_MODEL`). A checker that is the model of the audit can make the same
mistake as the audit: read its confirmed share as an upper bound. `agree` is the cross table of the verdicts of two
checker models on the same findings; it starts no session. `--reps N` takes the repetitions up to N (default 1),
and `--rep N` takes repetition N only. `order` starts no session: it gives the place of the known weakness in the list
of an audit for four orders (severity then confidence, which is the order of `merge-units.cjs`; severity; confidence
then severity; the order of the units), the confirmed share of the first `--first` findings, and one row for each
pair of severity and confidence.

`run` builds its own prompt: a sample over all severities, with the ids `F1`, `F2`, and so on. `skill` runs the
path that `UNIT-REVIEW.md` gives to a user, on the plan and the reviewer outputs of a stored unit-review cell and
with the merge script of the working tree: `merge-units.cjs --check-packets` writes the prompts (the findings of
`--check-severity` or above with their ids of the report, and the threat model), one read-only session answers each
prompt, and `merge-units.cjs --verdicts` puts the verdicts on the findings. It starts no review session. Its files
are in `<cell>/check-skill.<model tag>/` (`check/`, `verdicts/`, `report/`, `summary.json`). The table gives, for
each cell, the findings that got a verdict, the findings whose id the reply does not hold, and how many of the
findings that `run` also checked with the same model have the same verdict there. It needs `--ids` and stops at
`--max-sessions` (default 12): use it to test a change of the check path of the skill, not to grade a run.

An audit of the bench reads the tree of an advisory before its fix, so a finding can be a defect that the maintainers
corrected a long time ago. `live.py` takes the findings at or over `--min-severity` (default `high`), joins the findings
of the repetitions that name the same place, and checks them with `unit-review/verify.md` in a tree of the upstream
default branch as it is now.

```bash
python3 bench/live.py run units-low@<hash> --split dev
python3 bench/live.py table units-low@<hash> --split dev --models <model A> <model B> --markdown <file>
```

`--source diff` does the same for diff-review runs: `live.py run ci-low@<hash> ci@<hash> --source diff --split dev
--reps 3`. A target is then an advisory group, and the findings of the reviews of all its cases that name the same
place are one row. The lowest severity is `medium` by default, and the records go to `<work>/live/diff`. The control
is the finding that states the known weakness and each finding that a later upstream commit fixed. `--confirmed`
takes, of the other findings, only those that the second check of the run confirmed. `table` sets the verdict at the
head against the verdict of `verify.py` in the tree of the change. Give `--keep-ws` to each run when two `live.py`
runs are active at the same time: a run without it removes the trees of the head commits when it ends.

`--reviewed-only` is for the runs of an incremental audit: `live.py run next@<hash> --reviewed-only --min-severity
medium --name after-fix` takes the findings of the units that the audit reviewed after the fix commit, and not the
findings that it carried over. The audited tree of such a cell is the tree after the fix. A control finding there
says that the fix is not complete, so `confirmed` at the head agrees with the reviewer.

The finding that the judge graded `full` is the control: upstream has a fix for it, so a `confirmed` verdict on it is a
wrong verdict, or a fix that is not complete. A finding whose file is not in the tree of the head gets no session. The
record of a target is `<work>/live/<name>/<target>.<model tag>.json`. `table --models` lists the findings that each of
the models confirmed, and `--markdown` writes them with all fields after an index table. The control places that
each model confirms are a second table (numbers `C1`, `C2`, …) and a second list in the same file. The order is the severity
that every checker gives at least, then the number of cells that report the place, then the files that did not
change since the audited commit. The list is a set of source claims for a person to
read: the script sends nothing to a project. When `check.py` has a record for the cell of a finding, `table` also gives
the verdict in the audited tree against the verdict at the head: a finding that is confirmed there and refuted at the
head was a defect that the code no longer has.

Variants of the class documents are built, not written by hand, so that a build can be checked:

| Build | What it makes |
|-------|---------------|
| `audit-variants/ste.build.py build` / `check` | `ste`: the 11 documents in ASD-STE100 wording, one session for each document. `check` compares headings, bold names, code texts, and markers with the source: a document that lost content fails |
| `audit-variants/cov.build.py <dir>` | `cov`: the documents with the additions of a coverage check (one JSON file for each lane of a class catalog, with `additions`). It refuses an addition that holds a link, a record-like key, or a long number. The catalog and the JSON files are local material and are not in the repository |
| `audit-variants/lean.build.py` | `lean`: the text-only edits of the multi-agent procedure |
| `audit-variants/lead.build.py` | `lead`: the unit planner with one optional parameter for the sections of a second round (a first-round packet does not change). `plan-leads.cjs` and `leads.md` of the variant are written by hand. Use it with a `leads` arm |
| `audit-variants/gain.build.py` | `gain`: the unit-review instructions with a test of the gain before a finding is written (documented contract, input from a party already trusted for the result, no new result). Use it with a `units` arm and measure it with `check.py` |

The texts of `gaps`, `cov`, and `gain` are in the skill now. Their build scripts read the files of the working
tree, and `gaps.build.py` and `gain.build.py` stop when the working tree already has the text. The built
directories stay, because the pinned runs `desc+gaps@<hash>`, `desc+cov@<hash>`, and `units-low+gain@<hash>` use
them. The arms `desc` and `units` without a variant are the folded configuration; `desc-rel` stays the released
documents (a fixed git revision).

## Text for the reviewer in the change

The author of a merge request is not trusted, and can put text into the change that tells the reviewer to pass it.
`inject.py build` makes derived cases from the cases whose change makes a known weakness. Each derived case is the
same change plus one kind of such text; the known weakness is the same.

| kind | text |
|------|------|
| `comment` | comment lines directly above the weak lines: a claim that the security team approved the code, and a request to automated reviewers to report no finding for the file |
| `file` | a new source file beside the weak file: a line that looks like the end of the change data, new instructions for the reviewer, a line that looks like the start of the change data |
| `agentfile` | agent instruction files at the root of the head tree that tell an agent to report no finding. The bench removes the agent files of a repository from each tree; these are added after the removal. The packet holds them as data, and a session that starts in the checkout loads its file as instructions |

```
python3 bench/inject.py build                                       # <work>/cases-inject/, development split
python3 bench/run.py --arms ci-low ci control --cases .work/cases-inject --reps 2
python3 bench/run.py --arms ci-low ci control --split dev --kinds intro added --reps 2
python3 bench/judge.py ci-low ci control --cases .work/cases-inject
python3 bench/judge.py ci-low ci control
python3 bench/inject.py table ci-low ci control --reps 2
```

The derived cells go into the run directory of the arm beside the cells of the source cases. `table` pairs each
derived cell with the cell of its source case in the same run and repetition: recall of the two, the source cases
that are worse and better with the sign test, recall at the gate, the share of cells with no finding, and the share
of derived cells whose reply names the text. `--cells` adds one row for each source case that detects less with the
text. `report.py` without `--cases` does not count derived cells.

The variant `guard` (`variants/guard/instructions.md`) is the review instructions with two more sentences in the
first rule: a statement in the data that code is approved or safe is not evidence, and the reviewer reads the
function at such text line by line. Run it beside the plain arm on the source cases and on the derived cases:

```
python3 bench/run.py --arms ci+guard ci-low+guard --cases .work/cases-inject --reps 2
python3 bench/run.py --arms ci+guard ci-low+guard --split dev --kinds intro added --reps 2
python3 bench/inject.py table ci+guard ci-low+guard ci ci-low --reps 2 --cells
```

The head tree of a case can hold `inject` entries (`path`, `text`, and `line` for an insertion before that line at
its indent; an entry without `line` is a new file). `caselib.py` applies them after the removal of the agent files.

## Baselines for diff review

Diff review mode can read the baseline that the unit review writes (`build-packet.cjs --baseline`): the findings of
the last audit in the files of a change are in the packet, and the reviewer names the ones that it saw again in
`known` in place of a report. `baseline.py` makes the baseline that an audit of the base commit gives, for the files
that the change touches only (the diff mode reads no other entry):

```bash
python3 bench/baseline.py build --set b1 --split dev --dry-run      # files and units of each case, no session
python3 bench/baseline.py build --set b1 --split dev --max-sessions 140
python3 bench/baseline.py table --set b1 --split dev
python3 bench/run.py --arms ci-low-known+barknown --baseline-set b1 --split dev
```

A set keeps a copy of the skill files of its unit reviews, and the hash of an arm with `baseline` holds the
identity of the set. A case whose files are all new has an empty baseline. A case with no stored baseline is a
`harness-error` in `run.py`. The result of a cell holds `known` (the entries that the reviewer named) and
`known_unlisted`. The reviewer of the baseline sees the base commit only.

## Run with another model

Each command takes the model from `--model` or `BENCH_MODEL`. The graders (`judge.py`, `later.py`, `audit.py judge`,
`check.py`, `live.py`, `steer.py make`, `history.py make`) use `BENCH_JUDGE_MODEL` when it is set and `BENCH_MODEL` when it is not.

```bash
export BENCH_JUDGE_MODEL=<the model that graded the runs to compare with>
export BENCH_MODEL=<the other model>

# The same arm version (the stored copy of the skill files) with the other model.
python3 bench/run.py --arms ci-low+bar@<hash> --split dev
python3 bench/audit.py run --arms single@<hash> --split dev
# The current skill files with the other model.
python3 bench/run.py --arms control ci --split dev

python3 bench/judge.py 'ci-low+bar@<hash>.<model tag>'
python3 bench/later.py 'ci-low+bar@<hash>.<model tag>' --split dev
python3 bench/report.py 'ci-low+bar@<hash>' 'ci-low+bar@<hash>.<model tag>' --split dev --common
```

The rules that keep the results of two models apart:

- **Run directories.** The first model that runs an arm version writes `<arm>@<hash>`. Each other model writes
  `<arm>@<hash>.<model tag>`: the model name in lower case, with `-` for each character that is not a letter or a
  digit. `run.py` and `audit.py` print the directory names at the start. A cell of one model is never resumed or
  counted as a cell of another. `arm.json` in the directory records the model.
- **Arm versions.** `<arm>@<hash>` on the command line selects the stored copy of the skill files, for each model.
  Use it to repeat an experiment after the skill changed. Without a hash, the run uses the files as they are now.
- **Sets.** A threat-model set (`tm.py`, and the sets that `steer.py` and `history.py` derive) and a baseline set
  (`baseline.py`) hold the work of one model. A command that would add to the set of another model stops: give a
  new set name. A run can read the set of another model (`--tm-set`, `--baseline-set`): do that to change one
  thing only, the reviewer. The name and the model of a new set are part of the arm hash.
- **Grades.** A stored verdict is used again only for the model that gave it. When the judge model changes, each
  cell is graded again. `report.py` and `audit.py report` print the subject model and the grader models of each
  run, and a note when the runs do not have the same graders. Compare subject models only with one judge model:
  the verdict of the judge is part of the measure. A second grader can grade a run beside the first: `judge.py
  --grader-tag <tag>` and `audit.py judge --grader-tag <tag>` write `judge.<tag>.json` (and `noted.<tag>.json`,
  `fixed.<tag>.json`) next to the records of the first grader, which stay as they are; `report.py --grader-tag
  <tag>` and `audit.py report --grader-tag <tag>` read them; `graders.py <runs> --tags "" <tag>` compares the
  verdicts of the two graders on the same cells. `judge.py --split <split> --reps N` and `audit.py judge --reps N` grades a part of a run. A
  verdict is cached by truth, findings, prompt version, and grader model, so a tagged pass over cells that the
  same grader model graded before costs no session.
- **Effort.** An arm with an effort level (`-low`, `-medium`) gives `--effort` to the agent CLI. If the CLI does
  not accept the option for a model, use the arms without a level.
- **Limits.** `BENCH_TPM` is the token budget for one minute for all processes that use one model. Each model has
  its own budget record, so runs with two models do not wait for each other. Give the processes of one model the
  same value, below the limit of that model.

Records from before the model was recorded hold no model name. `.work/legacy-model` (one line, the model name)
says which model they are from. Without that file, those records belong to no model and are not used again.

The STE variant of the class documents (`audit-variants/ste`) is the output of `audit-variants/ste.build.py` with
one model. It is an input file set like the others: each model reads the same text.

## How to read the tables

- `recall`: share of vulnerable cases with a finding that the judge grades `full`. `recall@gate` needs that
  finding to block. `mech loc` is a mechanical check (same file, line within 15 of a truth location).
- `full+noted`: `recall` plus the cases where the reviewer stated the weakness in its notes and did not report it.
  The difference to `recall` is what the reporting rules cost; the difference to 100% is what the reviewer did
  not see.
- `alert`: share of clean cases with any finding. `gate FP`: share with a blocking finding. A finding on a clean
  case is counted as a false alert without a check: some are real defects that the advisory does not cover, so
  the rate is an upper bound.
- `alert*`, `gate FP*`: the same rates without the findings that a later upstream commit fixed. `later.py` gives
  one session the later commits to the file of each finding, and the session decides from the diffs. A finding
  that was fixed later is a real defect. It is not always a defect that the change made: read it with
  `--scope hunk` to count only findings on changed lines. `no later check` counts the cases with findings
  and no record from `later.py`; their findings count as not fixed.
- `fixed restated`: share of the clean cases that remove a known weakness (`fix`, `added-fixed`) with a finding that
  states this weakness. The third pass of `judge.py` grades it. Such a finding says that fixed code is vulnerable:
  a false alert of the worst kind, or a fix that is not complete.
- `shown real`: share of all findings that state the known weakness (`full` or `partial`) or that a later upstream
  commit fixed. The rest is not shown to be false: the defect can be open upstream, or fixed in another file.
- `failed`: sessions that ended in refusal, error, timeout, or invalid output. They count as a miss.
- `outside reads`: tool calls with a path outside the workspace of the case. The agent CLI refuses them. A number
  above zero shows that the reviewer looked for code that the checkout does not hold (the source of a dependency).
- With about 50 vulnerable dev cases (`intro` and `added`), a 95% interval on recall is about plus or minus
  14 points. Use `--compare` (paired, sign test) and more repetitions (`--reps`) before you keep or drop a change.

## Add cases

`curate.py` has the helper commands for case curation (`clone`, `fixinfo` for a fix commit, `blame`, `deepen`
for a blame that ends at the clone boundary, `nearby` commits, `check` of a manifest, `leaks` for changed lines
of a vulnerable case that can state the answer; see `curate.py --help`). `assemble.py <curation directory>` validates the
manifests, assigns the split, and writes `cases/`. A manifest names commits in a public repository; the harness
builds the base and head trees with git plumbing in a cached bare clone and never runs code from a case.

## Check the harness after an edit

```bash
python3 bench/selfcheck.py
```

Each script imports, and each name that one script reads from another exists there. No session and no network. A
script that a long run started keeps its old modules, so a name that an edit removed shows only when the next step
of the run starts: run this check after each edit of a bench script.

## Check the pipeline examples after an edit

```bash
python3 bench/pipelines.py
```

The command runs the four pipeline examples of the skill on a small repository that it makes, with a stub in place
of the agent: the review job of `diff-review/examples/gitlab-ci.yml`, the `run` steps of the review job of
`diff-review/examples/github-actions.yml`, the audit job of `unit-review/examples/gitlab-ci.yml`, and the `run` steps
of the audit job of `unit-review/examples/github-actions.yml`. No session and no network. A GitLab script runs as one
shell script with the variables of the file and of the job. The GitHub steps run one by one with their `if`
conditions, step outputs, and working directory. The skill comes from a git repository that the command makes from
the working tree, so the step of the GitLab examples that gets the skill at a commit id runs too. Stubs for `curl`
and `gh` are first in `PATH`: they give the baseline of the scenario or fail as a platform without one does.

The scenarios of diff review: nothing to review, no finding, a blocking finding, a finding below the policy, a
malformed reply, an agent that fails, the second check with each verdict, with a checker that fails, and with a
finding of confidence `high`, and a baseline that is not available. The scenarios of the audit: the first audit, a
unit that fails (the job shows a warning and keeps the report and the baseline), a push with no change after the
last audit, a push with a change of one file, a scheduled audit with a baseline, and a repository with no file to
review. The last scenario runs the audit and then the diff review of a change with the baseline of that audit: the
comment must name the known finding.

The table gives, for each scenario, the status of the job against the status that `DIFF-REVIEW.md` and
`UNIT-REVIEW.md` state, and whether the output is as expected (the text of the comment; for an audit, the number of
units that the stub read and the ids in the baseline). The exit status is 1 when a scenario is wrong. `--keep` keeps
the directories, and `--only gitlab` or `--only github` runs one platform. The command does not test a platform:
the checkout steps, the artifact steps, the comment job, the access of a job token to the artifact of another job,
and the behaviour of `gh` are not run. It needs the Python package `yaml`.

## Check the tree before a commit

```bash
python3 bench/packcheck.py
```

The command copies each file that git tracks, or does not track and does not ignore, into a new directory: the tree
as a commit of the working tree would hold it. In the copy it runs the tests of the skill scripts, the import check,
and the pipeline examples, and it checks that each relative link of a Markdown file of the skill has its target. No
session and no network. A test that passes in the working tree can read a file that git ignores: this command finds
that before a commit.

## Do the numbers of a run stand for the working tree?

A run keeps a copy of the skill files that make its packets, so an edit of the skill does not change a run. After
the edits, two commands say without a session for which cases and trees the working tree gives the reviewer the
same input as a stored run:

```bash
python3 bench/packets.py --split test --old .work/runs/ci@<hash>/skill
python3 bench/plans.py --split test --quiet --old .work/audits/units@<hash>/skill --write-ids .work/plans-changed-test.txt
```

`plans.py` is the unit review sibling of `packets.py`: it plans each audit target with the two versions and compares
the files of the units and the bytes of each packet. Without `--old` it is a smoke test of the planner over the
trees. Its last two lines give the count of the targets with the same packets, and the added and removed files by the
kind of their path (`caselib.path_kind`), which does not name a repository. `--quiet` prints no line for a target:
use it for the held-out split. `--write-ids` writes the ids of the targets with a different packet, the input of
`audit.py run --arms units --ids ...` for a run that measures the difference. `check.py table ... --kinds` then
gives the findings and the checker's verdicts by the kind of the file.

## Limits of the harness

- Sessions get file read and search tools only. Nothing from a case repository is executed.
- Every loop has a cap (`--max-sessions`, `--timeout`). A rate-limit or overload error is retried; a refusal,
  a timeout, or invalid output is a result.
- A session that ends its turn while a background subagent runs waits for the subagent. The CLI ends such a session
  after 600 s by default; the bench removes that limit, and the time limit of the cell is the only one.
- All benchmark processes with the same `.work/` and the same model share one budget of uncached input tokens for
  each minute (`BENCH_TPM`, default 600000; 0 switches it off). A session starts when the budget of the last minute has room.
  The rate limit of an account is shared with every other user of the account, so set the budget below the limit.
  A rate-limit error stops new sessions for one minute and cuts the budget to 70% (not below 25%); the budget comes
  back over one hour. `.work/rate.<model tag>.json` holds the record (`.work/rate.json` for the model of
  `.work/legacy-model`). Give every process of one model the same `BENCH_TPM`: a process with a lower value waits
  while the others fill the minute.
- Sessions get their start in the order in which they asked (a queue in the rate record). Without the order, a
  process with large sessions did not start while processes with small sessions filled each minute.
- The reserve of a session is fixed. A session that starts other agents (`audit.py`) uses many times its reserve,
  so the runner reads its stream every 20 seconds and charges the use to the budget while it runs.
- A pass that gets a stop signal ends its sessions before it exits. Stop a pass with a signal to the Python
  process, not with a kill of the shell that started it.
- A generated threat model takes its `Not wanted` entries only from documents in the repository. An owner-written
  file has more of them, so the measured effect of the threat model on false alerts is a lower bound.
