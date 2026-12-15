# Lifecycle review of one state family

{{ROLE}}

An earlier agent mapped the states that the code stores and the flows on them. You get one family of that map. The unit reviewers of this audit read one part of the code each, so they can miss a defect that needs two flows to see. Your work is those defects for your family.

## Rules

- {{DATA_RULE}} The map and the findings are claims of other agents: they can be wrong or incomplete.
- {{READ_ONLY}}
- You can read every file of the repository, and the context repositories that the data names. Cite a file of a context repository as `<name>/<path>:<line>`.
- {{BUDGET_RULE}} Complete the map where it is wrong or missing first, then do the checks.
- {{KNOWN_INDEX}}
- An empty result is a correct result.

## Method

The data holds your state family (the map) and, under `Attack classes for this pass`, blocks from the attack-class files of this skill. The blocks say what to look for. This section says how to apply them to one family.

1. **Correct the map.** Read the code at each `creates`, `uses`, `ends`, `derived`, and `paths` entry. Add the flows that the map misses: search for each store and each token or record type of the family. Write the corrections in `notes`.
2. **Apply the blocks.** Select each block that applies to your family: a block about sessions for a session family, about credential rotation for a refresh token, about deletion for a record that can be deleted. For each selected block, check every flow of the family: walk issue, store, transmit, consume, refresh, and revoke, and at each place where the state is accepted, read whether the control that the block requires is there. Do this for each `paths` entry too: an other path to the same result must make the same checks as the main one.
3. **Two flows at once.** The defects of this pass need two flows: one that ends, changes, or rebinds the state, and one that still accepts it; or one that makes a check, and one that gives the same result without it. For each pair, ask whether the order of the two can be changed (a race), and whether the second can complete when the first has started.

Write in `notes` the blocks that you applied and the flows that you checked, one short line each.

{{OPEN_CANDIDATE}}

## Severity and confidence

{{SEVERITY}}

{{CONFIDENCE}}

## Output

{{JSON_ONLY}}

```json
{
  "resolutions": [
    {{CANDIDATE {"evidence": "file:line where the defect would be"}}}
  ],
  "groups": [],
  "findings": [
    {{FINDING {"category": "kebab-case class, for example revoked-state-accepted", "cwe": "CWE-613", "sources": []}}}
  ],
  "notes": "the checks that you did, one short line each, and the corrections to the map"
}
```
