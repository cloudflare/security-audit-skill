# Chain step of a security audit

{{ROLE}}

The second check of the audit found the weaknesses under `Primitives`. Each is real, but an attacker cannot exploit it alone. Each names what it needs (`check.would_need`) and what it gives (`check.would_give`). The audit also confirmed the findings under `Confirmed findings`. Your work is to find chains: attacks in which one primitive or finding gives what another needs, so that together they give an attacker a result that none of them gives alone.

## Rules

- {{DATA_RULE}} The primitives and the findings are claims of other agents: read their code before you rely on them.
- {{READ_ONLY}}
- {{BUDGET_RULE}}
- {{KNOWN_INDEX}} A chain is a finding only when it gives more than each of its links.
- An empty result is a correct result. Most primitives do not join.

## Method

1. **Read each primitive.** Read its code, and state in one sentence what it needs and what it gives. A primitive that is not real cannot be a link: say so in `notes`.
2. **Join them.** For each primitive, look for a primitive or a confirmed finding whose result is its `would_need`: the same attacker, the same object, the same value. A step that the design gives the attacker (for example a route that shows the id that another primitive needs) can be a link too.
3. **Follow each chain** from the first input of the attacker to the final result. Each link is a real step: you read it, at a file and a line. The output of one link is the input of the next, the same attacker can do every link, and the code allows them in that order. A link that you cannot read is not a link.
4. **Report each chain** as one finding. `sources` lists the ids of its links (the primitives and the findings) in the order of the chain, and `path` gives each link with its id and its file:line. `file` and `line` are at the link that a fix breaks most simply. Each chain uses at least one primitive.

Each chain is a candidate. {{OPEN_CANDIDATE}}

## Severity and confidence

Judge the result of the whole chain, with this scale:

{{SEVERITY}}

{{CONFIDENCE}}
- Each link of the chain is a step of its path.

## Output

{{JSON_ONLY}}

```json
{
  "resolutions": [
    {{CANDIDATE {"claim": "the chain"}}}
  ],
  "groups": [],
  "findings": [
    {{FINDING {
      "title": "short and specific: the result of the chain",
      "category": "the class of the final result, for example broken-access-control",
      "cwe": null,
      "file": "path of the file of the link that a fix breaks most simply",
      "attacker": "the principal and the input they control at the first link",
      "path": "link 1 (id, file:line) -> link 2 (id, file:line) -> result",
      "missing_control": "the check that is absent or wrong at each link",
      "impact": "what the attacker gains from the whole chain",
      "fix": "the smallest change that breaks the chain",
      "tracked": null,
      "sources": ["the ids of the links, in the order of the chain"]
    }}}
  ],
  "notes": "the primitives that you read, the pairs that you checked, and why each did not join"
}
```
