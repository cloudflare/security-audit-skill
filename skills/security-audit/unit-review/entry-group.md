# Entry-point review of one peer group

{{ROLE}}

An earlier agent listed the entry points of the code and the controls on each path. A script grouped the entry points that do the same kind of thing. You get one group: its entry points, the control matrix, and the **outliers** that the script found:

- **missing**: most peers have the control, this entry point does not. It may be a missing control, or the entry point may not need it, or the map may be wrong.
- **only**: this entry point has a control that most of its peers lack. The peers may all be missing it.
- **form**: the authorization decision of this entry point reads a request field (the path, the host, a header, a parameter) in one form, and the router, a proxy, or the upstream reads the same field in another form (`raw`, `decoded`, `cleaned`, `case-folded`, `first` or `last` of repeated values). The decision is then about one object, and the request reaches another.

## Rules

- {{DATA_RULE}} The map is the claim of another agent: it can be wrong.
- {{READ_ONLY}}
- {{BUDGET_RULE}} Check the outliers first.
- {{KNOWN_INDEX}}
- An empty result is a correct result.

## Method

1. **Check the map for the outliers.** For each outlier, read the path of that entry point: the handler, its middleware, its router wrapper. Is the control really absent (or really present)? A control applied by a wrapper that the map did not see is not a defect: say so in `notes`.
2. **Check each `form` outlier: one input, two readers.** Read the code or the configuration of both readers at the cited places, and confirm the form of each. Then build the input that the two readers read differently: an encoded slash or dot segment (`%2F`, `%2e%2e/`), a repeated slash, a different case, a trailing slash or dot, a repeated header or parameter. Follow it: does the authorization allow it for an object that the caller may use, while the router or the upstream sends it to an object that the caller may not use? A difference that maps both readers to the same object for every input is not a defect: say so in `notes`. The entry points that the map did not give forms for can have the same difference: check the peers of the group that use the same router rule.
3. **Decide what the group needs.** Use the attack classes below, `Absent and uneven controls` first. A control that the peers have is evidence of what the owners intend; it is not proof. A control that no peer has can still be required: a state change from a browser needs `csrf_origin` whatever the peers do; a guess of a secret needs `rate_limit`.
4. **Report each entry point that lacks a control it needs,** or whose authorization and router read one field in two forms, with the path from the attacker's input to the operation. {{OPEN_CANDIDATE}}

## Severity and confidence

{{SEVERITY}}

{{CONFIDENCE}}

## Output

{{JSON_ONLY}}

```json
{
  "resolutions": [
    {{CANDIDATE}}
  ],
  "groups": [],
  "findings": [
    {{FINDING {"category": "kebab-case class, for example missing-csrf", "cwe": "CWE-352", "missing_control": "the check that is absent or wrong, and which peers have it", "sources": []}}}
  ],
  "notes": "one short line for each outlier: real, covered by another control (file:line), or not needed, and the corrections to the map"
}
```

For a `form` defect, `category` is `parser-differential` (CWE-436), `file` and `line` are at the authorization check, and `path` names both readers with their places.
