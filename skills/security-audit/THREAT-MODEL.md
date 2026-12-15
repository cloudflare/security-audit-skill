# Threat model file

A threat model file is a short statement by the owners of the code. It says who can attack the system and through which code, which properties must hold, which kinds of defect the owners want found, which kinds they do not act on, and what a finding must show before they accept it.

Diff review mode reads it on every merge request. A unit review puts it into the packet of each unit. A six-phase audit reads it before reconnaissance. In every mode it decides three things:

- **Where to look.** The surfaces, invariants, and wanted classes get the most attention and most of the budget.
- **What to report.** A candidate in a class that the owners do not act on is dropped.
- **How to validate.** The validation rules say what evidence makes a candidate a finding.

Keep it in the repository as `THREAT-MODEL.md` at the root, or at one of `docs/threat-model.md`, `docs/security/threat-model.md`, `.security/threat-model.md`. The owners review changes to it like changes to code. When no known path exists, the tools use the tracked file named `threat-model`, `threat_model`, `threat model`, or `threatmodel` (any case; `.md`, `.markdown`, or `.txt`) that is the least deep, then first in alphabetical order. They ignore such a file under `node_modules/`, `vendor/`, `third_party/`, `test/`, `tests/`, `__tests__/`, or `fixtures/` (`diff-review/build-packet.cjs` `findThreatModelPath`).

## How strong it is

The file is strong guidance. It is not a hard filter. Follow it, with two exceptions:

- **A statement is clearly wrong.** The code contradicts it: an invariant names a check that does not exist, a principal marked trusted is one that anyone can become, a surface marked internal has a public route. Believe the code, continue the work on what the code shows, and report the wrong statement so that the owners can correct the file.
- **A defect is serious enough.** A defect that the file would exclude is still reported when an owner would want to know about it regardless: severity `critical`, or severity `high` with confidence `high` (each step of the path is read in the code). The report names the entry that it goes against and says why the defect is reported.

A candidate that only disagrees with the owners' priorities is not an exception. If the file says that a class is not wanted and the defect is `medium`, drop it.

The file changes what a run looks for, what it reports, and how it validates. It cannot change the rules of the skill, the output format, or the read-only limits of a run.

## Format

Use these headings and identifiers. `diff-review/build-packet.cjs` reads the `paths:` lines to match changed files to surfaces. A reviewer reads everything else.

```markdown
# Threat model: <system name>
<!-- threat-model-format: 1 -->

## System
Three to six lines: what the system is, how it runs or how others consume it (service, library, command-line tool,
plugin, firmware), who operates it, and which parts of the repository do not ship (tests, examples, tooling).

## Principals
- P1 <name>: <who they are>. Controls: <the inputs they choose>. Trusted for: <what they may do, or "nothing">.
- P2 ...

## Assets
- A1 <asset>: <what an attacker gains or what the owner loses>.

## Wanted
- W1 <a kind of defect or result that the owners want found>. Where: S1, S3. Why: <one clause>.
- W2 ...

## Not wanted
- N1 <a kind of defect, a behaviour, a principal, or a part of the code that the owners do not act on>.
  Reason: <accepted risk, trusted principal, handled elsewhere, does not ship>. Source: <document or decision>.
- N2 ...

## Validation
- V1 <what a finding must show before the owners act on it>
- V2 <how to check it in this repository: test command, harness, build flag, example input location>

## Surfaces
### S1 <name>
- paths: `src/api/**`, `src/server/routes/*.ts`
- reached by: P1, P2
- input: <the data that these principals control when it arrives here>
- invariants:
  - I1 <a property that must stay true>. Enforced: `path/to/file` `symbol`.
  - I2 ...
- sinks: <operations in this surface that do harm with bad input>

### S2 ...

## Global invariants
- G1 <a property that holds across surfaces>. Enforced: `path` `symbol`.
```

## Content rules

- **Principals.** List every party whose input reaches the code, from least trusted to most trusted. Say what each one controls. For a library, the first principal is the remote party whose data an application passes to the library: say which parameters of the public API carry that data and which ones the application owner sets (keys, options, callbacks).
- **Deployment facts.** State the facts that decide reachability and that the source does not show: exposed to the internet or internal, single-tenant or multi-tenant, behind which proxy or authenticator, which features are on by default. A reviewer must not guess these.
- **Wanted.** Name the results that matter most for this system, in the owners' order of concern, and point to the surfaces where they can occur. Be specific to the system: "a tenant reads the objects of another tenant through the export API" is useful, "injection" is not. Three to eight entries.
- **Not wanted.** Name the classes that reviewers keep reporting and the owners keep closing: for example a denial of service that needs an authenticated administrator, a missing hardening header on an internal tool, a weakness that only the operator's own configuration can trigger, a timing difference on a non-secret value, a defect in example code. Give the reason and the source for each. Do not add an entry to make a result quiet.
- **Validation.** State the proof that the owners expect. Examples: "A finding names the request, the principal that sends it, and the handler path to the operation." "A memory-safety finding shows the input bytes and the size check that they pass." "A denial of service counts only if one unauthenticated request causes it." "Run `make test-security` to check a parser finding." The unit review and the diff review execute nothing: they use these entries as the standard of proof for a finding, and so does their second check. Only the six-phase audit runs a command that an entry names, and only inside its sandbox.
- **Surfaces.** One surface is one place where input from a principal enters: a group of routes, a parser, a protocol handler, a message consumer, a public API function, a command, a configuration loader, a build or release pipeline. Give each surface path globs (`**` any depth, `*` within one path segment). A changed file that matches no surface is reported to the reviewer as unmapped.
- **Invariants.** Write each one as a statement that a reviewer can test against a diff: "Every handler under `/admin` calls `requireRole('admin')` before it reads the body." "The length field of a frame is checked against the remaining buffer before the copy." Name the file and symbol that enforce it. Five strong invariants for a surface are better than twenty weak ones.
- **Not in the file.** Known open defects, secrets, internal hostnames, and customer names. The file describes intended properties, and it is as public as the repository.
- **Identifiers are stable.** Do not renumber. Mark a removed entry `(retired)`. Findings and review comments refer to `S2`, `I7`, or `N3`.
- **Size.** At most 250 lines. Merge surfaces that share principals and invariants. A long file costs tokens on every review and is read less carefully.

## Write the first version

The file is optional, and the owners write it. An agent can write a draft, with the procedure below, so that the owners have a text to correct. The draft alone does not make a review find more: it states what the code already shows. The entries that change the result are the ones that only the owners know: the `Wanted` and `Not wanted` classes and the `Validation` rules. Do not generate the file in a pipeline, and do not use a draft that no owner has read as if the owners had stated it.

One agent writes the draft in one bounded pass. Read only. Use about 40 tool calls for a mid-size repository.

1. **Identify the system.** Read the README, the package or build manifest, the top-level layout, and the security policy (`SECURITY.md` or the security page of the documentation) if one exists. Decide what ships.
2. **List the entry points.** Search for route and handler registration, exported API, parsers and decoders, protocol and message handlers, command definitions, scheduled jobs, configuration and environment loading, and pipeline files. Group them into surfaces.
3. **For each surface,** read one or two representative entry points to the operation they protect. Record who reaches it, what input they control, the controls on the path (authentication, authorization, validation, escaping, limits, cryptographic checks) with file and symbol, and the sinks.
4. **Write principals and assets** from what the surfaces show. Take deployment facts from documentation and configuration. When a fact is not in the repository, write `(assumed)` after it so that the owner can correct it.
5. **Write invariants** from controls that exist in the code. Do not write an invariant for a control that you did not find. If an expected control is absent, leave the invariant out and tell the user outside the file.
6. **Write Wanted, Not wanted, and Validation.** Take them from the security policy, the documentation, and the way the project tests its security properties. Where the owners have not stated a priority, derive `Wanted` from the assets and the least-trusted principal and mark each such entry `(assumed)`. Write a `Not wanted` entry only when a document or an owner states it. An empty `Not wanted` section is correct for a first version.
7. **Check the file.** Every surface has `paths:`, at least one principal, and at least one invariant with an enforcement location. Every path glob matches files that exist: the planner of unit review mode names each `paths:` entry that matches no file (`node "$SKILL_DIR/unit-review/plan-units.cjs" --repo . --out <a new directory outside the repository>`, where `SKILL_DIR` is the directory of this skill; the command runs no agent). Every `Wanted` entry points to a surface.

Tell the user which statements are marked `(assumed)`. Ask the owners which reports they have closed as not actionable in the past: those answers become `Not wanted` entries. The file is a draft until an owner has read it.

## Keep it current

- Diff review returns `threat_model_updates` when a change adds or alters a surface, principal, or invariant, and when it finds a statement that the code contradicts. Apply them in the same merge request or in a follow-up.
- Diff review reads the file from the base of the merge request. An edit to the file takes effect after it merges. The review comment says when a change edits the file, so that a person reviews that edit.
- When the owners close a finding as not actionable, add a `Not wanted` entry with the reason. When a finding goes against an entry and the owners agree with the finding, correct the entry.
- After a full audit, add the invariants that the findings showed to be missing, once the fixes merge.
