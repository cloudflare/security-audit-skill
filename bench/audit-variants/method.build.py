#!/usr/bin/env python3
"""Build the audit variant `method`: a short attack-class document that is read in two passes.

The head of the document (framing and the list of companion files) is the head of the working tree. The classes
are written again, each in a few lines, with the class `Absent and uneven controls` of the variant `gaps`. The
variant tests whether a short text with the second pass does the same as the long text with the new class. Run
from the repository root; the result is `audit-variants/method/`.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "skills" / "security-audit" / "ATTACK-CLASSES.md"
DEST = Path(__file__).resolve().parent / "method" / "ATTACK-CLASSES.md"
ANCHOR = "**Injection** (subagent_type: `general`)\n"

BODY = """Read the code in two passes. Pass 1 starts from code that is present: follow untrusted input to the place where it has an effect. Pass 2 starts from a control that must be present: before you read an implementation, write down what each entry point and each security option needs, then find the line that applies it. A weakness of pass 2 has no line that looks wrong, so a reader who only follows input reads the file and reports nothing.

**Injection** (subagent_type: `general`)
Untrusted input that reaches an interpreter: query, HTML, shell, template, file path, redirect, deserializer, log, format string. Include names and metadata (field names, keys, headers, sort columns), stored data that other code uses later, and secondary systems (logs, caches, search indexes). Value escaping does not protect a name: a name needs a check against the set of registered names.

**Access control** (subagent_type: `general`)
A caller acts outside its authority. Confirm that each path uses the right permission for the right resource. Look for a second path to the same state change with a weaker check, a request field that overrides a restricted value, authentication without authorization, and bulk, export, or import operations without a check for each item.

**Resource and file handling** (subagent_type: `general`)
Path traversal (symlinks, encoded sequences), server-side requests to a destination that the caller chooses (redirects, a change of name resolution, parser differences), unsafe deserialization, archive extraction, temporary files, check-then-use races on files, and memory safety where the language permits unsafe access.

**Cryptography and secrets** (subagent_type: `general`)
Weak randomness for tokens, keys, and nonces. Secrets in source, logs, errors, URLs, and responses. An absent check of a MAC or signature, nonce reuse, a comparison of secrets that is not constant-time, encryption without authentication. An error path that continues without the cryptographic check.

**Business logic** (subagent_type: `general`)
For each workflow: steps skipped, repeated, or done out of order; partial failure without rollback; check-then-act that is not atomic; negative, zero, overflowing, and coerced values; the edges of expiry and time windows; the security posture when configuration is absent, a flag is off, or a dependency fails.

**Feature abuse and data leakage** (subagent_type: `general`)
A feature that works as designed and gives a result that was not intended: an export or backup above the level of the caller, an import that goes around validation, search, filter, or sort as an oracle, differences in errors, timing, or size that reveal existence, preview or draft tokens with a wide scope, a URL set by the caller that the server fetches.

**Chained vulnerabilities and trust boundaries** (subagent_type: `general`)
One component relies on a guarantee that another does not give. Compare the exact guarantee that the first produces with what the second assumes (truncation, coercion, normalization, tenant scope). Look for stored data that is used later in a stronger context, capabilities that grow after delegation, refresh, caching, or a role change, and stale state that is accepted after revoke, delete, restore, or rollback.

**Absent and uneven controls** (subagent_type: `general`)
This class is pass 2. For each item, name the control and the line that applies it, or report its absence:
- **Sibling comparison**: handlers, methods, message types, or wrappers that do the same kind of work. Does one have fewer checks (authentication, authorization, validation, wrapping, size limit, attempt limit) than the others?
- **One option, every path**: does each security option (proxy, name resolution, TLS settings, host allow-list, redirect limit, timeout, strict mode) reach every transport, protocol version, redirect, retry, and fallback? Does it survive a copy, merge, clone, or serialization of the options object?
- **Limits before authentication**: failed attempts at a login, token, code, or reset check; size of a body, message, or frame; number of items; nesting depth.
- **Values from the peer against local state**: identifiers, indexes, lengths, sequence numbers, and state names from the other side, checked against what this side created, owns, or expects. This applies to a client that reads from a server too.
- **Setup and first-run paths**: a decision "not set up yet" and an action in a separate step; an endpoint that stays open after setup.
- **Helpers written for trusted input**: a parser, expander, loader, or merge function for operator input, with convenience features (environment expansion, file inclusion, interpolation), called on data from a package, image, manifest, repository, request, or peer.
- **Authority given to a callee**: the environment, descriptors, credentials, working directory, and globals that a child process, plugin, hook, template, or sandboxed code gets, against what it needs.
- **Check and use on the same form**: a value checked in one form (raw, encoded, mixed case, not normalized) and used in another; a serializer whose output does not parse back to the same structure.
- **Indirect reach of a filtered property**: a filter that examines one element, key, or node at a time, and another element that can set, target, alias, or reference the filtered property.

An absent control is a finding only with a concrete boundary: name the caller who reaches the path, the control that is absent, the sibling or path that has it when one exists, and the result. Do not report an absent second layer when a control at a cited line gives the same guarantee.

**Wildcard** (subagent_type: `general`)
No category is given. Read code that looks boring, unfinished, experimental, or that exists for compatibility or as a fallback. Use the API in ways that the client never does. Combine features that were not designed together. Compare what the tests cover with what they do not cover. When something looks strange, read until you can state whether it is safe, and verify a comment that says that code is safe.

**Obvious things** (subagent_type: `general`)
Literal checks: secrets or default credentials in the source, comments that record an open security task, a debug mode that production can reach, debug, admin, or metrics endpoints without protection, dynamic code execution with input, permissive CORS with credentials, cookie attributes, open redirects, errors that show internals, dependencies without a pin. A flag is not a finding: trace the effect before you report it.
"""


def main():
    text = SOURCE.read_text()
    assert text.count(ANCHOR) == 1, "anchor not found exactly once"
    head = text[:text.index(ANCHOR)]
    DEST.parent.mkdir(parents=True, exist_ok=True)
    DEST.write_text(head + BODY)
    print(f"{DEST}: {len(DEST.read_text())} characters ({len(text)} in the source)")


if __name__ == "__main__":
    main()
