# Security context: <organisation or repository name>

<!--
A template for the optional organisation context file of this skill (org-context.cjs). Copy it to
`.security-audit/context.md` in a repository, or give its path with `--org-context <file>` to
unit-review/plan-units.cjs, diff-review/build-packet.cjs, and unit-review/cross-unit.cjs.

Each `## ` section is one topic. The `Signals:` line under its heading holds the words that select the topic, in
lower case, with `_` for a word break: a word matches each word of the code that starts with it. A packet gets the
topics whose words its code uses most, at most 2 KB in all. Put facts that a reviewer cannot read in the code, each
with the question to ask. The skill does not read comments, and a topic without a Signals: line is not used.

Replace each topic below with your own, and delete the topics that you do not use.
-->

## <Values that your proxies or gateways set>
Signals: replace_me, replace_me_too
- <The headers or fields that a proxy sets, overwrites, or removes, and the requests on which it does not.> Does the code read such a value only on a path where the proxy sets it?

## <Internal channels that carry identity>
Signals: replace_me, replace_me_too
- <The internal calls, queues, or metadata that carry a user, tenant, or service identity.> Can a party with less trust set this value on any path?

## <Token and permission model>
Signals: replace_me, replace_me_too
- <The principal types, the resource scopes, and the place where each route is mapped to a permission.> Does the code check the permission that the map gives for this route and resource?

## <Severity rules for shared systems>
Signals: replace_me, replace_me_too
- <How to rate a defect in a process or store that more than one tenant shares.> Which tenants does the result reach?
