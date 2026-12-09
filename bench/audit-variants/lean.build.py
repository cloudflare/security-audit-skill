#!/usr/bin/env python3
"""Build bench/audit-variants/lean/ from the working-tree skill. Every replacement must match exactly once."""
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "skills" / "security-audit"
DST = ROOT / "bench" / "audit-variants" / "lean"
FILES = ["SKILL.md", "HUNTING.md", "VALIDATION-AND-REPORTING.md", "RECONNAISSANCE.md"]


def rep(s, old, new):
    assert s.count(old) == 1, (s.count(old), old[:80])
    return s.replace(old, new)


def span(s, start, end, new):
    """Replace from the start anchor up to (not including) the end anchor."""
    assert s.count(start) == 1, (s.count(start), start[:80])
    assert s.count(end) == 1, (s.count(end), end[:80])
    a, b = s.index(start), s.index(end)
    assert a < b
    return s[:a] + new + s[b:]


def hunting(s):
    s = rep(s, "Hunters read source and parent-provided context, write only to their unique `scratch/`,",
            "Hunters read source, `architecture.md`, and the skill documents that their prompt names, write only to their unique `scratch/`,")
    s = span(s, "Every hunter prompt contains these parts in this order:\n",
             "The threat model entries reach the hunter inside `architecture.md`.",
             "Every hunter prompt is by reference: it names documents by path, and the hunter reads them. It contains these parts in this order:\n"
             "\n"
             "1. A two-sentence role preamble: the hunter's goal is to find source-grounded security invariant failures in its assigned units, and it must return exactly one JSON object matching the `Structured hunter result` section of `HUNTING.md`.\n"
             "2. The absolute paths of `<output-dir>/architecture.md` and of the skill directory, with the instruction to read `architecture.md` and every section that parts 4 and 5 name before it reads the target.\n"
             "3. The assigned units: for each, the coverage ID, subsystem, boundary, and repository-relative starting paths.\n"
             "4. Each unit's assignment block map from `coverage-ledger.json`, as references into the skill directory: `ATTACK-CLASSES.md#<class name>` for each selected ordinary attack-class block, and for each selected companion `<FILE>.md#Core discipline`, one `<FILE>.md#<class name>` for each chosen attack-class subsection, `<FILE>.md#Universal moves`, and `<FILE>.md#Validation rules`. Ordinary blocks are self-contained and carry no companion-style `Core discipline`, `Universal moves`, or `Validation rules` sections. A bare file or companion name is not a reference. Then the unit's `excluded_blocks` entries as the ledger records them.\n"
             "5. The sections of `HUNTING.md` that the hunter must read and follow: `Defensive vulnerability-finding method`, `Candidate gate`, `Local validation boundaries`, and `Structured hunter result`; and the `confirmed` and `needs_validation` branches of `report-schema.json` (the first and second entries of `items.oneOf`).\n"
             "6. Carried same-source prior confirmed exclusions, each limited to fingerprint, title, and root cause, plus peer-owned current coverage IDs that this hunter must not duplicate.\n"
             "7. The safe agent ID, the unique scratch and artifact paths, and the predeclared promotion allowlist and byte limits.\n"
             "\n"
             "The prompt carries no block text, no `architecture.md` text, no schema text, and no promotion procedure: the parent performs promotion, and the method block states the one rule that the hunter needs. A prompt in this form has a few thousand characters. Each companion file marks its `Core discipline` section for every agent prompt of its domain; the reference in part 4 meets that note, because the hunter reads the section in the file.\n"
             "\n")
    s = rep(s, "#### Core hunting method — include in every hunter prompt",
            "#### Core hunting method — every hunter reads this block in this file")
    s = rep(s,
            "only in scratch. After the sandbox and all its processes terminate, only trusted\n"
            "parent-side code may promote predeclared scratch-relative files, following the\n"
            "promotion procedure block included verbatim in this prompt. You and target code never\n"
            "write retained artifacts. If promotion is unavailable or fails for decisive evidence,\n"
            "return needs_validation with the exact promotion blocker.\n",
            "only in scratch. After the sandbox and all its processes terminate, only trusted\n"
            "parent-side code may promote predeclared scratch-relative files. You and target code\n"
            "never write retained artifacts. If promotion is unavailable or fails for decisive\n"
            "evidence, return needs_validation with the exact promotion blocker.\n")
    s = span(s, "#### Promotion procedure — copy this promotion procedure verbatim into every hunter prompt\n",
             "#### Core validation rules — include in every hunter prompt\n", "")
    s = rep(s, "#### Core validation rules — include in every hunter prompt",
            "#### Core validation rules — every hunter reads this block in this file")
    s = rep(s, '"invariant": "specific control checked for this unit",',
            '"invariant": "specific control checked for this unit, at most 150 characters",')
    s = rep(s, '"result": "what source or the bounded check established",',
            '"result": "the deciding fact that source or the bounded check established, at most 300 characters",')
    s = rep(s, '"hardening": ["concrete non-finding note"],',
            '"hardening": ["concrete non-finding note, at most 200 characters"],')
    s = rep(s, "\n## Parent consolidation and ledger update\n",
            "\nKeep `units` and `hardening` small, because the parent copies them into the ledger. Return one check for each invariant that the unit's boundary depends on: no check for each path, and no check that repeats another. `invariant` has at most 150 characters. `result` has at most 300 characters: the deciding source fact with one `file:line`, not the reading history. `hardening` has at most five notes of at most 200 characters each. These limits do not apply to `candidates`: a candidate carries every field of its schema branch in full.\n"
            "\n## Parent consolidation and ledger update\n")
    s = rep(s,
            "Copy the unit's `reviewed_paths`, its `checks` into the unit's `local_checks`, linked artifact paths, candidate fingerprints, and unresolved facts into the ledger. Retain each hunter's `hardening` list in a parent bookkeeping field on the relevant units (outside the semantic fields) so Phase 6 can report it.",
            "Copy the unit's `reviewed_paths`, its `checks` into the unit's `local_checks`, linked artifact paths, candidate fingerprints, and unresolved facts into the ledger as returned; when a `result` is over 300 characters, keep only its deciding fact. Apply each hunter result as in-place edits of the units that it names; do not write the whole ledger again. Retain each hunter's `hardening` list once, in a parent bookkeeping field on one unit of that hunter (outside the semantic fields), so Phase 6 can report it.")
    s = rep(s,
            "It receives `architecture.md`, the full coverage ledger including each assignment block map, current candidate fingerprints and states, and the prior-ledger gap summary.",
            "Its prompt is by reference: a two-sentence role preamble, the absolute paths of `architecture.md`, `coverage-ledger.json`, `run-metadata.json`, and the skill directory, the instruction to read this `Coverage-critic waves` section of `HUNTING.md` and return the JSON below, and the prior-ledger gap summary when a prior run exists. The ledger holds each assignment block map and the current candidate fingerprints and states, so the parent copies none of them into the prompt.")
    return s


def validation(s):
    s = rep(s,
            "It receives only the candidate, its linked coverage-unit checks and artifact paths, architecture facts needed to interpret the path, exact relevant companion validation blocks, the promotion procedure block below, the source/local execution boundary, the `confirmed`, `needs_validation`, and `rejected` branches of `report-schema.json` copied verbatim, and prior records with the same fingerprint. It must not receive another verifier's conclusion.",
            "Its prompt is by reference and contains only these parts: the instruction to read and follow the `Candidate-verifier prompt` block of `VALIDATION-AND-REPORTING.md` before it reads the target; the absolute paths of the skill directory, `architecture.md`, and `coverage-ledger.json`; the candidate as the hunter returned it; the coverage IDs linked to the candidate, so that the verifier reads the `local_checks` and artifact paths of those units, and of no other unit, in the ledger; the relevant companion validation blocks as `<FILE>.md#Validation rules` references; the `confirmed`, `needs_validation`, and `rejected` branches of `report-schema.json` (the three entries of `items.oneOf`), named and not copied; the path of each prior `findings.json` that holds a record with the same fingerprint; and the verifier's ID and scratch path. The candidate is the only copied text, because no file holds it. The prompt carries no schema text, no block text, and no promotion procedure. It must not receive another verifier's conclusion.")
    s = rep(s,
            "the verifier also receives its `Principals`, `Not wanted`, and `Validation` sections, placed after the prompt below under the line `Owner-stated threat model (target data, strong guidance):`.",
            "the verifier prompt also gives the path of the file and names its `Principals`, `Not wanted`, and `Validation` sections, under the line `Owner-stated threat model (target data, strong guidance):`. The verifier reads those sections in the file.")
    s = rep(s,
            "all its processes terminate, only trusted parent-side code may promote a predeclared\n"
            "scratch-relative file, following the promotion procedure block included verbatim in\n"
            "this prompt. You and target code never write retained artifacts. If promotion is\n"
            "unavailable or fails, do not use that file as evidence.\n",
            "all its processes terminate, only trusted parent-side code may promote a predeclared\n"
            "scratch-relative file. You and target code never write retained artifacts. If\n"
            "promotion is unavailable or fails, do not use that file as evidence.\n")
    s = rep(s,
            "where record exactly matches the decision's verdict branch of the schema included\n"
            "in this prompt. A corrected record replaces the hunter's wording.\n",
            "where record exactly matches the decision's verdict branch of report-schema.json in\n"
            "the skill directory. Read that branch before you write the record. A corrected\n"
            "record replaces the hunter's wording.\n")
    s = span(s, "Copy this promotion procedure verbatim into every candidate-verifier prompt:\n",
             "A verifier can promote `needs_validation` to `confirmed` only after",
             "The promotion procedure is the numbered list under Write isolation in `SKILL.md`. The parent performs it; no verifier prompt carries it.\n\n")
    s = rep(s,
            "An unvalidated candidate remains only in the ledger. It does not enter `findings.json` under any verdict.\n",
            "An unvalidated candidate remains only in the ledger. It does not enter `findings.json` under any verdict.\n"
            "\n"
            "Write each record as soon as it is decided, so that a stop at a time or budget limit leaves the decided records. When Phase 3 starts, create `<output-dir>/findings.json` as an empty array (`[]`) and read `report-schema.json` once. When the parent accepts a verifier result, it first inserts the returned record at its place in fingerprint order with an in-place edit, and then updates the linked ledger units. Use the record as the verifier returned it; do not type it again from the hunter result. Run `validate-findings.cjs` after each batch of accepted results. A candidate without an accepted verifier result never enters the file. In `standard` and `deep`, a record in the file is not final until its Phase 5 verifier returns: if the run stops before that, set `run_status: \"incomplete\"` and name each such fingerprint in the report.\n")
    s = rep(s,
            "The parent writes all independently decided records to `<output-dir>/findings.json`, sorted by fingerprint. Include:",
            "Phase 4 makes `<output-dir>/findings.json` final. Phase 3 wrote each record when its verifier result was accepted; here the parent checks that the file holds exactly one record for each independently decided fingerprint, sorted by fingerprint, and corrects the file with in-place edits. Do not type the records again. The file includes:")
    s = rep(s, "Read `report-schema.json` immediately before writing.", "Read `report-schema.json` before writing the first record.")
    s = rep(s,
            "Fix every structural and semantic error before continuing.",
            "Fix every structural and semantic error before continuing: act on the `ERROR:` lines that a validator prints, and do not read the source of a validator. Two format facts: the records are in ascending fingerprint order by character code (digits, then uppercase, then lowercase), and a trace or evidence `file` is a repository-relative path with no line number (the line is the separate positive-integer `line` field).")
    s = rep(s,
            "This verifier checks the structured record, not the hunter write-up, and remains inside source/local boundaries.",
            "This verifier checks the structured record, not the hunter write-up, and remains inside source/local boundaries. Its prompt is by reference: the absolute paths of `findings.json`, `architecture.md`, and the skill directory, the fingerprint of its record, and the instruction to read this Phase 5 section of `VALIDATION-AND-REPORTING.md` and the record's branch of `report-schema.json`.")
    s = rep(s,
            "4. Each confirmed finding: repository source location, lower-trust principal, target-native bounded reproduction, conditions, actual result, impact, priority rationale, and smallest source fix.",
            "4. Each confirmed finding in a few lines: repository source location, lower-trust principal, conditions, actual result, impact, priority rationale, and smallest source fix. Give the target-native bounded reproduction here only for a `low` or `informational` record; for a `medium`, `high`, or `critical` record, name its section of `FINDINGS-DETAIL.md`.")
    s = rep(s,
            "5. A separate `NEEDS VALIDATION` table. Give each lead's title, repository trace, exact blocker, bounded local next step, and safe owner-observed deployment check. Do not assign severity or call it a confirmed vulnerability.",
            "5. A separate `NEEDS VALIDATION` table with one row for each lead: title, fingerprint, sink location, and exact blocker. The trace and the validation plans are in `NEEDS-VALIDATION.md`; name that file and do not repeat them here. Do not assign severity or call it a confirmed vulnerability.")
    s = rep(s,
            "For every unresolved record, copy the source trace, verified evidence, exact blocker, affected boundary, and each applicable bounded local or owner-observed resolution plan.",
            "For every unresolved record, give the fingerprint, the source trace as an ordered `file:line` list, the exact blocker, the affected boundary, and each applicable bounded local or owner-observed resolution plan. For the evidence descriptions, name the record in `findings.json` by its fingerprint; do not copy them.")
    return s


def recon(s):
    s = rep(s,
            "Launch several `research` agents in parallel. They return structured facts to the parent and do not write files.",
            "Launch the four baseline `research` agents below in parallel. They return structured facts to the parent and do not write files.\n"
            "\n"
            "Small scope: in a `quick` run whose in-scope source is about 60 files or fewer, launch one `research` agent in place of the four. Its prompt gives the target path, the scope paths, and the absolute path of this file, and tells the agent to do the work of the four prompt blocks below and to return the four fact sets in one result under the headings `1a`, `1b`, `1c`, and `1d`, each in about 500 words or fewer. It is one agent invocation.")
    s = rep(s, "materially distinct deployment modes or subsystems that these four do not map.",
            "materially distinct deployment modes or subsystems that the baseline does not map.")
    s = rep(s,
            "- Add its text to the prompts of Agents 1b and 1c under the line `Owner-stated threat model. Check each statement against source; report every statement that the source contradicts.`",
            "- Give its path to Agents 1b and 1c (or to the one agent of a small scope) under the line `Owner-stated threat model. Check each statement against source; report every statement that the source contradicts.` The agent reads the file.")
    s = rep(s, "Every hunter receives `architecture.md`, so this is how", "Every hunter reads `architecture.md`, so this is how")
    s = rep(s,
            "Keep the assignment-level ordinary block, selected companion blocks, and excluded blocks with reasons in each ledger unit, not in `architecture.md`. This keeps the architecture cap valid for large runs and makes the exact hunter prompt map machine-checkable.",
            "Keep the assignment-level ordinary block, selected companion blocks, and unit-specific excluded blocks in each ledger unit, not in `architecture.md`. Record a companion file that the run does not select once, in `run-metadata.json` as `excluded_companions` (one `{file, reason}` entry for each file), and not in the units. This keeps the architecture cap valid for large runs, keeps the ledger small, and makes the exact hunter prompt map machine-checkable.")
    s = rep(s,
            "`excluded_blocks` records every considered but unselected block and the source fact that excludes it.",
            "`excluded_blocks` records only the exclusions that are specific to the unit: an ordinary class, or a class of a selected companion file, that the unit's surface and boundary could suggest and that the unit does not use. Each `reason` is one source fact in at most 120 characters. Do not repeat a run-wide exclusion in the units; an empty `excluded_blocks` array is valid and is the usual value.")
    s = rep(s,
            "Fix every error before assigning work or making a coverage claim.\n",
            "Fix every error before assigning work or making a coverage claim.\n"
            "\n"
            "Act on the `ERROR:` lines that the validator prints; do not read its source. Format facts that a first writer gets wrong:\n"
            "\n"
            "- Every unit holds every field of the example above, also when the value is empty or null.\n"
            "- `starting_paths` is never empty, in any status.\n"
            "- A path in `starting_paths` or `reviewed_paths` is repository-relative with `/` separators. It has no line number, no `:`, no trailing `/`, and no `.` or `..` segment.\n"
            "- Every text value has 1 to 4,096 characters and no leading or trailing whitespace. A canonical reference has at most 1,024 characters.\n"
            "- The units are in ascending `coverage_id` order in the file, by character code: `%`, `-`, `.`, digits, uppercase, `_`, lowercase, `~`.\n"
            "- One unit cannot have the same block in `selected_companion_blocks` and in `excluded_blocks`.\n"
            "- When a `coverage_id` is wrong, the error message gives the expected value. Use that value.\n")
    return s


def skill(s):
    s = rep(s,
            "[HUNTING.md](HUNTING.md) and [VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md) carry this procedure as one identical fenced block for hunter and verifier prompts; it states the same rules in the same order as this list.",
            "This list is the only statement of the procedure. The parent performs it, and no agent prompt carries it. The hunter and verifier instructions in [HUNTING.md](HUNTING.md) and [VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md) state the one rule that an agent needs: it writes only to `scratch/`, and a file that the parent did not promote is not evidence.")
    s = rep(s, "selected companion files, prior-run paths,",
            "selected companion files, `excluded_companions` (one `{file, reason}` entry for each companion file that the run does not select), prior-run paths,")
    s = rep(s,
            "Do not launch a follow-up hunter wave: record the critic's accepted discoveries and reassignments as `deferred`.",
            "Do not launch a follow-up hunter wave: record the critic's accepted discoveries and reassignments as `deferred`. When the in-scope source is about 60 files or fewer, one reconnaissance agent returns the four baseline fact sets in place of four agents.")
    s = rep(s, "Reserve the four baseline reconnaissance calls,",
            "Reserve the baseline reconnaissance calls (four, or one for a `quick` run with a small scope),")
    s = rep(s,
            "give every candidate to a fresh source verifier as defined in [VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md).",
            "give every candidate to a fresh source verifier as defined in [VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md). Write each record to `findings.json` when its verifier result is accepted, so that a stop leaves the decided records.")
    s = rep(s,
            "4. **Structured output** — write all final `confirmed`, `needs_validation`, and `rejected` records to `findings.json`; validate it",
            "4. **Structured output** — make `findings.json` final with every decided `confirmed`, `needs_validation`, and `rejected` record; validate it")
    s = rep(s,
            "Never stop mid-phase.\n",
            "Never stop mid-phase.\n"
            "\n"
            "Agent prompts are by reference. A prompt names the skill documents, their sections, and the run files by path, and the agent reads them. The parent copies into a prompt only text that no file holds: the assigned units, a candidate, and prior exclusions. The parent runs the two validators and acts on the `ERROR:` lines that they print; it does not read the source of a validator. After the first write of `coverage-ledger.json` or `findings.json`, the parent changes the file with in-place edits of the affected entries and does not write the whole file again.\n")
    s = rep(s,
            "10. Writing the report before independent verification or letting prose and JSON disagree.\n",
            "10. Writing the report before independent verification or letting prose and JSON disagree.\n"
            "11. Copying a block, `architecture.md`, a schema branch, or a run-wide list into an agent prompt or into every ledger unit when the reader can open it by path.\n")
    return s


EDITS = {"SKILL.md": skill, "HUNTING.md": hunting, "VALIDATION-AND-REPORTING.md": validation, "RECONNAISSANCE.md": recon}

DST.mkdir(parents=True, exist_ok=True)
for name in FILES:
    shutil.copyfile(SRC / name, DST / name)
    text = (DST / name).read_text()
    out = EDITS[name](text)
    assert out != text
    (DST / name).write_text(out)
    print(f"{name}: {len(text)} -> {len(out)} characters")
