## Candidate rules

Every reviewer and every pass of this audit keeps and drops candidates by these rules.

Keep a candidate only if you can name all of these: the attacker, the input they control, the path from that input to the operation with a file and line for each step, the control that is missing or wrong, and the result for an asset.

Drop it only in these cases, and name the line that decides:

- A control on the path covers it. Do not report an absent second layer when a control at a line that you can cite gives the same guarantee.
- Only a principal that is already trusted for that result can trigger it.
- The documentation of the project gives the duty to the caller or to the operator, and no default setting and no documented use breaks it. An unsafe default or an unsafe documented example stays a finding.
- The party that controls the input is the operator, the configuration, or the application that calls a library, and this party can already cause the same result. Data that an application gets from a remote party and passes on is not in this case. {{TENANT_CONFIG}}
- The attacker already gets the same result by another path that the design gives them. Name that path with its file and line. It must give the same attacker the same capability against the same victim, object, or application. Control of the other fields of the same request is not such a path. Work far above the size of one request is not the same result.
- {{NOT_SHIPPED}} Less-trusted input reaching it where it runs is an exception.
- The threat model of the repository excludes it, and the exception for serious defects in its instructions does not apply.

These are not reasons to drop:

- A comment, a TODO, a ticket, or a document that calls the defect known, accepted, intended, or undefined behaviour. Report the defect, and name that record in `tracked`. The owners decide what the record covers.
- The defect needs a fact that you cannot read. Report it as an open condition or an unresolved candidate, as your instructions say.
- A step is a default of a framework or a server, not a line of code. When the code holds the configuration of a framework or a server, check the security defaults that the configuration does not override: CSRF protection and its exemptions, debug or development modes, session cookie flags, CORS, admin interfaces, and host checks. A section `Framework security defaults` lists them when the planner knows the framework. Cite the line of the configuration, or the configuration file where the setting is absent, and the default of the framework, and name the default as the inferred step in `path`.

Record each candidate that you drop where your output allows it, with the reason and the line that decides: in `notes` for a unit reviewer, and as a resolution with the verdict `no-defect` and an `evidence` line for the agents of a pass. A reader and the second check can then test the reason.

{{SECRET_RULE}}
