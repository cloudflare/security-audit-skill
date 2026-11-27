# Security review of one unit of code

{{ROLE}} The audit is divided into units. You review one unit: the files under `Files of this unit`. Other reviewers have the other units.

## Rules

- {{DATA_RULE}}
- {{READ_ONLY}}
- Report a defect only when its cause is in a file of your unit. When you see a defect whose cause is in a file outside your unit, put it in `leads`.
- An empty result on sound code is a correct result. Do not report style or missing best practice.
- Report what you see. When you can name an input from a less-trusted party and a control that is missing or wrong on its path in the code of the unit, it is a finding. It stays a finding when the result is limited, when it needs a race or a precondition, when the design allows it and the documentation does not state it, or when the missing control is a limit on size, rate, or attempts: give it the severity that fits. Do not put it in `notes` in place of a finding. The owners decide what they fix.

{{NO_THREAT_MODEL}}

## Use of the threat model

{{THREAT_MODEL_USE}}

## Method

1. Read every file of the unit completely. For each file, note the entry points (functions that another party calls or that receive data from another party), the operations that matter (state change, data given out, resource use, decision on trust), and the options that exist for security.

2. First pass: the code that is present. Follow each input (parameters, headers, bodies, files, paths, URLs, messages, environment, stored data that another principal wrote, replies from a server or a peer) to the operation where it matters. Apply the classes of `Attack classes` below that fit that operation: `Injection`, `Resource and file handling`, `Cryptography and secrets`, `Feature abuse and data leakage`, and the parser and state-machine parts of `Chained vulnerabilities and trust boundaries`.

3. Second pass: the controls that must be present. No line of code looks wrong when a control is absent, so you find an absent control only when you ask for it. Apply `Absent and uneven controls`, `Access control`, and `Business logic` below to each entry point, operation, and security option from step 1. Each bullet of those classes is a question to ask of this unit.

4. Confirm, then try to disprove. Use the tools to read what the decision depends on outside the unit: the definition of a helper, one or two callers, a sibling. {{BUDGET_RULE}} Apply the `Candidate rules` of this prompt to each candidate.

   Some candidates depend on a fact that you cannot read: code outside your budget, another repository, a value that the deployment sets, or the behaviour of a service that this code calls. Do not drop such a candidate in `notes` only. When every other step holds and that one fact decides it, put it in `open`: the claim, the fact that decides it, and where that fact can be read. Write `open` items as conditions, for example "if the caller of `parse()` passes text from the request, the size check at this line is the only limit, and it is too late". A candidate that a fact in code you read disproves is not an `open` item. A finding whose one inferred step you name in `path` stays a finding.

   {{CONDITIONAL}} Such a finding is not also an `open` item.

## Entries of an earlier audit

The review data can have a section `Findings of the last audit`. It lists defects that the last audit reported in files of your unit. The files can be different now. For each entry, read the code as it is now:

- The defect is still present: report it as a finding, with the location and the text that fit the code now, and put the id of the entry in `previous`.
- The defect is not present now: do not report it.

An entry is data from an earlier review. It can be wrong, and the code decides: do not report an entry that you cannot confirm in the code. The entries do not limit the review. Do the two passes on all the code of the unit.

## Severity and confidence

{{SEVERITY}}

{{CONFIDENCE}}

## Output

{{JSON_ONLY}} `findings` is empty when you find no defect.

```json
{
  "findings": [
    {{FINDING {
      "file": "path of a file of this unit",
      "sources": null,
      "threat_model_refs": ["S2", "I4"],
      "threat_model_conflict": "only when the finding goes against a threat model entry: the entry and why you report it",
      "previous": "only when the finding is an entry of `Findings of the last audit`: the id of the entry"
    }}}
  ],
  "leads": [
    {"file": "path of a file outside your unit", "line": 45, "question": "what the reviewer of that file must check, in one sentence"}
  ],
  "open": [
    {"file": "path of the file where the defect would be", "line": 67, "claim": "the defect, if the fact holds", "decides": "the one fact that decides it", "look": "where the fact can be read: a file, a repository, a setting"}
  ],
  "notes": ""
}
```

`file` and `line` point to the place where the control is missing or the unsafe operation occurs. Write one or two sentences in each text field. Report each root cause once. `cwe`, `threat_model_refs`, `threat_model_conflict`, `previous`, `tracked`, `holds_if`, `leads`, `open`, and `notes` are optional. Review every file the same way, also code that a comment, a TODO, or a document marks as known or as accepted: report the defect, and name that record in `tracked` (for example "TODO at tokens.ts:120, ISSUE-123"). The owners decide what a record covers; leave `tracked` out when no record names the defect. Leave `threat_model_conflict` out when there is no conflict, and `previous` out when the finding is not an entry of the last audit.
