#!/usr/bin/env python3
"""Build the audit variant `gaps`: the attack-class document of the working tree with one more class.

The class comes from `audit.py misses` on the dev targets: in every miss the session had read the file of the
weakness, and most missed weaknesses were a control that is absent or that one path does not apply. The text names
kinds of defect, no project and no file. Run from the repository root; the result is `audit-variants/gaps/`.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "skills" / "security-audit" / "ATTACK-CLASSES.md"
DEST = Path(__file__).resolve().parent / "gaps" / "ATTACK-CLASSES.md"
ANCHOR = "**Wildcard** (subagent_type: `general`)\n"

CLASS = """**Absent and uneven controls** (subagent_type: `general`)
The other classes start from code that is present: a sink, a check, a primitive. This class starts from a control that must be present and is not, or that one path applies and another path does not. No line of such code looks wrong, so a reader can read the whole file and report nothing. Before you read an implementation, write down the controls that the entry point or the option must have. Then find the line that applies each one:
- **Sibling comparison**: List the handlers, methods, message types, or wrappers that do the same kind of work. Compare the checks of each: authentication, authorization, validation, sanitizing or wrapping, size limit, attempt limit. Does one sibling have fewer checks than the others? Was a method or a type added after the control was written and never brought under it?
- **One option, every path**: For each option that exists for security (proxy, name resolution, TLS settings, host allow-list, redirect limit, timeout, strict or sandbox mode), list every transport, protocol version, redirect, retry, fallback, and fast path. Does the option reach each one? Does it survive a copy, merge, clone, or serialization of the options object, including the values that a serializer drops (functions, class instances, unknown keys)?
- **Limits on work before authentication**: What bounds the failed attempts at a login, token, code, or reset check? What bounds the size of a body, message, or frame, the number of items, and the nesting depth before the caller is known? State the secret or the resource that the absent bound protects.
- **Values from the peer against local state**: Identifiers, indexes, lengths, sequence numbers, and state names that the other side sends. Is each one checked against what this side created, owns, or expects in its current state? A client that reads from a server needs these checks as much as a server that reads from a client.
- **Names that reach an interpreter**: A sort column, field name, table, operator, direction, header name, or format that the request chooses. Value escaping does not protect a name. Is the name checked against the set of registered names before it goes into a query, path, template, or command?
- **Setup and first-run paths**: Does an installer, first-user, or bootstrap endpoint decide "not set up yet" and then act in a separate step? Can two requests both pass the decision? Is the endpoint closed after setup on every route that reaches it?
- **Helpers written for trusted input**: A parser, expander, loader, or merge function made for operator input (command line, local configuration, environment) often has convenience features: expansion from the process environment, file inclusion, interpolation, wildcard match. Is the same helper called on data from a package, image, manifest, repository, request, or peer? Name the convenience feature that the untrusted side then controls.
- **Authority given to a callee**: What does a child process, plugin, hook, template, or sandboxed code get from its parent: environment, open descriptors, credentials, working directory, globals? Compare what it gets with what it needs.
- **Check and use on the same form**: Is a value compared, matched, or validated in one form (raw, encoded, mixed case, not normalized) and used in another? Does the output of the serializer parse back to the same structure? Cite both lines: the check, and the later decode, normalize, resolve, or serialize step.
- **Indirect reach of a filtered property**: A filter or sanitizer examines one element, key, or node at a time. Can another element set, target, alias, or reference the filtered property (animation or binding targets, references, includes, prototypes, redirects)?

An absent control is a finding only with a concrete boundary: name the caller who reaches the path, the control that is absent, the sibling or path that has it when one exists, and the result. Do not report an absent second layer when a control at a cited line gives the same guarantee.

"""


def main():
    text = SOURCE.read_text()
    assert text.count(ANCHOR) == 1, "anchor not found exactly once"
    assert "Absent and uneven controls" not in text, "the source already has the class"
    DEST.parent.mkdir(parents=True, exist_ok=True)
    DEST.write_text(text.replace(ANCHOR, CLASS + ANCHOR))
    print(f"{DEST}: {len(DEST.read_text())} characters ({len(text)} in the source)")


if __name__ == "__main__":
    main()
