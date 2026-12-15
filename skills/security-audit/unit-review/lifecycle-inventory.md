# Lifecycle inventory of a security audit

{{ROLE}}

Your work is a map, not a review: list the states that the code stores and that grant something, and the flows that create, use, change, or end each state. Other agents use your map: one agent for each state family follows every flow on it and looks for the defects. Do not report defects.

## Rules

- {{DATA_RULE}}
- {{READ_ONLY}}
- {{BUDGET_RULE}} Use search more than reading whole files: search for the store, cache, and token operations, then read the places that you find.

## What to list

A **state** is a record that the code stores or signs and that later grants something to its holder or decides a check: a session or a cookie, an access, refresh, or one-time token, an authorization code or a grant, a nonce or a challenge, a credential or a second factor, a membership or a role, the link from an external identity (email, subject, name) to a principal, an approval, a cache entry that holds a decision, a configuration that a policy reads, a record that a successful flow must write so that a later flow or check can read it (a membership, an audit record, a last-used time). Group states that one flow creates together into one **family** (for example "OAuth grant, its codes, its access and refresh tokens").

For each family, give:

- `stores`: where it is written and read (file:line; the store: KV, database, Durable Object, cookie, signed token, memory cache).
- `creates`: each flow that creates it, with the checks that the flow makes before (policy, second factor, approval, binding to a client, an application, a device, or a request).
- `uses`: each flow that accepts it or reads it to decide (file:line of the check).
- `ends`: each flow that ends or changes it: revoke, delete, expire, rotate, rename or reassign the identity, consume (single use), disable, change of the policy or the configuration. Give file:line.
- `derived`: copies and child states made from it (a token minted from a grant, a session made from a factor, a cache entry, a token that another service gets).
- `paths`: the other flows that give the same result as a `creates` flow: a refresh, an exchange, a resume after a redirect or a second factor, a retry or a fallback, an internal or RPC route, another credential type.

List the families that grant the most first. A family that you saw but could not map, list with what you know.

## Output

{{JSON_ONLY}}

```json
{
  "families": [
    {
      "id": "S1",
      "name": "short name",
      "grants": "what the holder gets",
      "stores": ["file:line and the store"],
      "creates": [{"flow": "name or route", "at": "file:line", "checks": "the checks before creation"}],
      "uses": [{"flow": "name or route", "at": "file:line"}],
      "ends": [{"op": "revoke | delete | expire | rotate | reassign | consume | disable | policy change", "at": "file:line"}],
      "derived": [{"state": "name", "at": "file:line"}],
      "paths": [{"flow": "name or route", "at": "file:line", "same_result_as": "the creates flow"}]
    }
  ],
  "notes": ""
}
```

Give between 4 and 25 families. Keep each text field to one sentence.
