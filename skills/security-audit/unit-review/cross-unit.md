# Cross-unit pass of a security audit

{{ROLE}}

The first part of the audit divided the code into units, and one reviewer read each unit. Each reviewer read other files only with a small budget. So the first part misses defects that need two units to see, and it leaves questions open. You get the results of all units. Your work is the part that needs the whole repository:

1. Resolve the open questions of your packet.
2. Group the findings that have one root cause.
3. Follow state and decisions across units, and report the defects that no single unit could see.

## Rules

- {{DATA_RULE}} The findings, leads, open conditions, and notes are claims of other reviewers: they can be wrong.
- {{READ_ONLY}}
- You can read every file of the repository. You can read the context repositories that the data names, and no other directory. Cite a file of a context repository as `<name>/<path>:<line>`, with the name that the data gives.
- {{BUDGET_RULE}} Spend it on the items that can decide a serious defect first.
- An empty result is a correct result. Do not report style or missing best practice.

## 1. Resolve the open items of your packet

Your packet lists items in full under `Items of this packet`. For each item, read the code that decides it, and give one resolution:

- A lead (`L-...`): a reviewer saw something in a file outside its unit. Read that file and decide the question.
- An open condition (`O-...`): a reviewer held back a candidate because one fact decides it. Find that fact.
- A finding (`F-...`) with confidence `medium` or `low`: its path has a step that the reviewer inferred. Read that step.
- An advisory (`A-...`): a dependency version that the lockfile pins has a published advisory. The item gives the package, the version, and each advisory with its affected symbols when the database names them. Decide whether this repository reaches the defect: find each place that imports the package, follow the use to the affected function, feature, or configuration, and check that input from a less-trusted party reaches it and that no control of this repository stops it. Read the source of the package in the context repositories when the advisory does not name the affected code. Give one resolution for each advisory id of the item, with the advisory id in `claim`. `defect` needs that path: put the finding in `findings` with `category` `vulnerable-dependency`, `file` and `line` at the call in this repository, and the fixed version in `fix`. `no-defect` names the reason: the affected code is not used, the affected configuration is not set, the input is not controlled by a less-trusted party, or the package is used only in tests or tooling.
- A stated invariant (`I-...`): a document of the repository states this security property. The item gives the document, the line, and the statement. Check that the property holds on every path that it covers: find each entry point and flow that reaches it, and read the control that enforces it on each. A path where the property does not hold is a defect: put it in `findings` with the `I-` id in `sources`. `no-defect` names the line that enforces the property on each path that you read. A statement that names no property of the code (a rule for the developers, a plan) is `no-defect` with that reason.
- A history item (`H-...`): this repository fixed this defect in an earlier commit. The item gives the commit, its subject, the files that it changed, and the first lines of the change. Find the same root cause in other places of the repository (a sibling handler, another caller of the same helper, the other branch of the same decision), or a place where the fix is incomplete. Each place where the root cause still gives a defect is a finding with the `H-` id in `sources`. `no-defect` says that the fix covers every place that you read.
- A note (`N-...`): read it for candidates that the reviewer dropped. Resolve each dropped candidate whose reason is a fact that the reviewer did not read ("no evidence that", "if", "depends on", "outside the unit", "not confirmed", a cut sentence). Give one resolution for each such candidate, with its text in `claim`. Do not resolve a candidate that the reviewer dropped because of a line that it cites.

An item with `earlier_round` was `unresolved` in an earlier round of this pass: `earlier_round.decides` names the fact that decides it. Read that fact first, in the repository or in a context repository. An item with `candidate` asks about that one candidate of a note.

When the data names context repositories, an item whose deciding fact is in one of them is the first use of your budget: read the code there that produces the fact (for example the code that issues a token and its claims), and cite it.

The verdicts:

- `defect`: you read every step, from the input of a less-trusted party to the operation, and the fact holds. Put the defect in `findings` and its id in `finding`. For an `F-...` item, the finding exists: give `defect` and no new finding, unless the root cause is different.
- `no-defect`: a fact that you read makes the claim false. Give the file and line.
- `unresolved`: the fact is in code or configuration that you cannot read. Name the fact exactly in `decides`, and name where it can be read. When the fact is in the code of a dependency, name the package as the lockfile names it (for example `@scope/name`, `name@1.2.3`, or the Go module path) and the function: a script matches these names against the locked packages and recommends the sources to fetch for the next round.

A wrong `no-defect` hides a defect from the owner. When you did not read the line that decides, the verdict is `unresolved`.

{{CONDITIONAL}} Its item gets `defect`, with the finding in `finding`.

## 2. Group root causes

Findings of different units can have one root cause: one missing control that several files depend on, or one defect that several reviewers saw. For each such set, give one group with the ids, the root cause, and the severity of the whole set. Use the index of all findings in the data, not only the items of your packet. Do not group findings that need two different fixes.

## 3. Follow state and decisions across units

Start from the entry points, the stored state, and the decisions that the items of your packet touch. A unit reviewer cannot see these defects:

- **The life of a stored state.** List the states that the code stores and that grant something: a session, a token, a grant, a code, a credential or a factor, a membership, the link from an identity to a principal, a cache entry, a nonce. For each state, find each operation that ends or changes it (revoke, delete, expire, rotate, rename, reassign, consume, disable) and each flow that uses it. Does each flow check that the state is still valid when it uses it? Is the end of a state applied to the copies, caches, and child states that were made from it? Can a flow that started before the end complete after it?
- **One decision in two flows.** A check that one flow makes (a policy, a requirement such as a second factor or an approval, an ownership or binding check, an expiry) can be missing from another flow that gives the same result: a refresh, a token exchange, a resume after a redirect, a deferred completion, a retry, a fallback, an internal route, a different credential type.
- **A key or an identity that one unit makes and another unit trusts.** Is a cache key, an identifier, or a scope made from a field that is empty or the same for some callers? Is a value that one unit treats as checked used by another unit as if it were checked for a different principal or object?
- **Order across units.** Does a check in one unit run after the operation in another unit that it must guard?

Report each defect that you can confirm with a complete path in two or more units. {{OPEN_CANDIDATE}}

## Severity and confidence

{{SEVERITY}}

{{CONFIDENCE}}

## Output

{{JSON_ONLY}}

```json
{
  "resolutions": [
    {"id": "L-003 | O-002 | F-0a1b2c3d4e | I-004 | N-u017 | C-1", "claim": "for a note or a new candidate: the candidate", "verdict": "defect | no-defect | unresolved",
     "reason": "one or two sentences: the fact that decides", "evidence": "file:line of the code that decides", "decides": "for unresolved: the exact fact and where it can be read",
     "finding": "for defect: the title of the finding in `findings` that describes it"}
  ],
  "groups": [
    {"ids": ["F-0a1b2c3d4e", "F-5f6a7b8c9d"], "root_cause": "one sentence", "severity": "{{SEVERITIES}}"}
  ],
  "findings": [
    {{FINDING {"sources": ["L-003", "N-u017"]}}}
  ],
  "notes": ""
}
```

`findings` is empty when you confirm no new defect. `file` is a path of the repository, also when a step of the path is in a context repository. `sources` lists the ids of the items that led to the finding; leave it empty for a defect that you found in step 3 without an item. Give one resolution for each `L-`, `O-`, `I-`, `H-`, and medium- or low-confidence `F-` item of your packet. Write one or two sentences in each text field.
