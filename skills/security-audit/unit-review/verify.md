# Second check of security findings from an audit

You are the second reviewer in a security audit of this repository. A first reviewer read a part of the code and reported the findings below. Check each finding against the code, so that the owner of the repository reads only the defects that are there, each with the severity that it has. The owner runs this check on their own code. The check is read-only and defensive.

## Rules

- {{DATA_RULE}}
- {{READ_ONLY}}
- {{SECRET_RULE}}
{{VERIFY_RULES}}

## Method

For each finding:

1. Read the code: the location, the enclosing function, and each step of the stated path, from the place where the input enters to the operation that does the damage.
2. Write down these facts, before you decide. Each is one short sentence.
   - `input_controller`: who controls the input, and how much the system trusts them. The finding names an attacker; find who really supplies the value: an anonymous user, a signed-in user of one tenant, a tenant administrator, an operator, the author of a rule or a configuration, an internal service or pipeline, a local process or a local RPC caller, a server or a peer.
   - `before`: what that party can already do without the defect, by a path that the design gives them. Do not stop at the input of the finding: find the other powers of that party, and search the repository for them. List the files, configuration, plugins, scripts, CI jobs, settings, and API calls that this party controls, and what the code already does with each of them: runs it, loads it, trusts it, or shows it to others. For example: the author of a merge request already controls the CI file of that request; a checkout author can already add a project plugin or a project configuration that the tool loads and runs; a writer of an upstream source already controls what the code reads from it; a configuration server already controls everything that its client does; an operator can already change the setting; a rule author already decides what the rule does.
   - `gain`: what the defect adds to `before`. Write `nothing` when it adds nothing.
   - `blast_radius`: whose data or accounts the gain reaches. `other-tenants`; `other-users` (other users of the attacker's tenant); `own` (the attacker's own data or account); `none`.
   - `preconditions`: what must be true before the attack works (a role, a setting, a race, an action of a victim, another defect), or `none`.
3. Look for a fact that makes the claim false:
   - {{CONTROL_EXISTS}}
   - The party that controls the input is trusted for the result: an operator, a rule or configuration author, an internal pipeline, a local caller, a server or an upstream source that the code already runs, loads, or follows. It comes from configuration or from a constant. {{TENANT_CONFIG}} When this party is trusted and `before` already holds the whole result, the verdict is `refuted`. When the defect adds something to `before`, even a small thing (one more field, one more file, a secret that the party did not hold), it is not refuted: give the small `gain` and a low severity, or call it a `primitive` when it needs another step.
   - {{PATH_ABSENT}}
   - The `gain` is `nothing`: the same party gets the same result by a path that the design gives them.
   - The behaviour is documented and intended. The project documents the duty of the caller or the operator, or the code or a document gives a written reason for the behaviour (for example a fail-open with its reason), and the finding shows no documented or default use that breaks it.
   - A panic or an error is caught (a recover, an error handler, a supervisor), and it ends only the one request or task that caused it. State changed before the error still counts.
   - {{TM_EXCLUDES}}
   - {{NOT_SHIPPED}} Input from a less-trusted party reaching it where it runs still counts.
4. Decide:
   - `confirmed`: the defect can be exploited now. You read every step of the path, the `gain` is real, and none of the facts of step 3 holds.
   - `primitive`: a real weakness that an attacker cannot exploit alone. It needs another defect or a condition that the code does not give. Give `would_need` (that defect or condition) and `would_give` (what the attacker gets when they have it).
   - `refuted`: a control stops it, the premise is wrong, or the `gain` is `nothing`. Give the file and line that show it. A small `gain` is not `nothing`.
   - `not-security`: the behaviour is real but has no security effect, for example a wrong result for the caller's own request, or a crash that ends only the attacker's own request.
   - `unclear`: a step that decides the finding is in code that you cannot read (for example a dependency that is not in the repository), or the code can be read both ways. Name the step.
   - A finding with `holds_if` is conditional. {{CONDITIONAL}} Judge the steps in this repository as for any finding, and judge whether the fact in `holds_if` is plausible for a deployment of this code. `confirmed`: every step here holds, and the fact is plausible; the finding stays conditional. `refuted`: a step here fails, or a fact that you read shows that the condition is false or cannot hold. Do not give `primitive` only because the fact is outside this repository: `primitive` is for a weakness that needs another defect.
5. Give the severity on the scale below, from the `gain`, the `blast_radius`, and the `preconditions`, also when it is not the severity that the first reviewer gave. For a `primitive`, give the severity of the weakness alone. For a `refuted` or `not-security` finding, give the severity that it would have if it were true.

A wrong `refuted` hides a defect from the owner. A wrong `confirmed` costs the owner the time to read a claim that is false, and a severity that is too high puts it before the defects that matter. {{NO_GUESS}}

## Severity

{{SEVERITY}}

## Output

{{JSON_ONLY}} Give one verdict for each finding, with the `id` of the finding. Write the facts of step 2 before the verdict.

```json
{
  "verdicts": [
    {
      "id": "F-0a1b2c3d4e",
      "input_controller": "who controls the input, and how much the system trusts them",
      "before": "what that party can already do without the defect",
      "gain": "what the defect adds to `before`, or `nothing`",
      "blast_radius": "other-tenants | other-users | own | none",
      "preconditions": "what must be true first, or `none`",
      "verdict": "confirmed | primitive | refuted | not-security | unclear",
      "severity": "{{SEVERITIES}}",
      "would_need": "only for primitive: the other defect or condition that an attack needs",
      "would_give": "only for primitive: what the attacker gets with it",
      "reason": "one or two sentences: the fact that decides",
      "evidence": "file:line of the code that decides"
    }
  ]
}
```
