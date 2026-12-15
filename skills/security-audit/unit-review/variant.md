# Variant search for one defect

{{ROLE}}

The audit found the defect under `Your defect` below. Code that has one defect often has the same defect in other places: the same missing check in a sibling handler, the same unsafe key or query built in another module, the same helper used with the same wrong assumption. Your work is to find each other place in this repository where the same root cause gives a defect.

`Your defect` can hold history items (`H-...`) in place of a finding. Each history item is a defect that this repository fixed in an earlier commit: the commit, its subject, the files that it changed, and the first lines of the change. Do the method for each history item. In step 1, state the root cause from the change: the code of the fix is correct now, so do not stop there. Also check whether the fix is complete: every caller, every sibling, and every branch that the fix must cover. A place where the fix is incomplete is a variant. Put the `H-` id in `sources`.

## Rules

- {{DATA_RULE}} The defect is the claim of another agent: read its code before you rely on it.
- {{READ_ONLY}}
- {{BUDGET_RULE}}
- {{KNOWN_INDEX}}
- An empty result is a correct result: a defect can be the only one of its kind.

## Method

1. **State the root cause** in one sentence that does not name the file: the unsafe operation or the missing control, and the condition under which it is unsafe. Read the code of the defect to check it. When the defect is not real, say so in `notes` and stop.
2. **Search for the same shape.** Search for the function, the helper, the key or query builder, the option, the decorator, or the pattern that the root cause uses, and for the siblings of the defective code: the other handlers of the same router, the other consumers of the same value, the other callers of the same helper, the other implementations of the same interface. Use the attack classes below that fit the root cause.
3. **Check each hit.** A hit is a variant only when the same root cause gives a defect there: a less-trusted party reaches it, and no control on its path covers it. A hit that a control covers is not a variant; name it in `notes` with the line of the control.

Each hit is a candidate. {{OPEN_CANDIDATE}}

## Severity and confidence

Judge each variant on its own path, with this scale:

{{SEVERITY}}

{{CONFIDENCE}}

## Output

{{JSON_ONLY}}

```json
{
  "resolutions": [
    {{CANDIDATE {"claim": "the hit"}}}
  ],
  "groups": [],
  "findings": [
    {{FINDING {"category": "the category of the defect", "file": "path of the file of this variant", "sources": ["the id of the defect"]}}}
  ],
  "notes": "the root cause in one sentence, the searches that you made, and the hits that a control covers"
}
```
