#!/usr/bin/env python3
"""Build the audit variant `gain`: the unit-review instructions with a test of the gain before a finding is written.

The text comes from `check.py` on the unit-review runs of the dev targets: most findings that the second check refuted
had a true code fact and no gain. The behaviour was the documented contract, the party that controls the input was
already trusted for the result, or the attacker could already do the same. The variant names these three facts as
reasons to drop a candidate. The text names kinds of fact, no project and no file. Run from the repository root; the
result is `audit-variants/gain/`.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "skills" / "security-audit" / "unit-review" / "instructions.md"
DEST = Path(__file__).resolve().parent / "gain" / "unit-review" / "instructions.md"

EDITS = [
    ("when it needs a race or a precondition, when the design allows it, or when",
     "when it needs a race or a precondition, when the design allows it and the documentation does not state it, or when"),
    (" Do not report an absent second layer when a control at a line that you can cite gives the same guarantee.",
     " Do not report an absent second layer when a control at a line that you can cite gives the same guarantee."
     "\n\n   A true code fact is not a finding when the attacker gains nothing. Drop the candidate also in these three cases:"
     "\n   - The documentation of the project states the behaviour and gives the duty to the caller or to the operator, "
     "and no default setting and no documented use breaks it. Read the documentation before you decide. An unsafe default "
     "or an unsafe documented example stays a finding."
     "\n   - The party that controls the input is the operator, the configuration, or the code of the application that "
     "calls a library, and this party can already cause the same result. Data that an application gets from a remote "
     "party and passes to the library is not in this case."
     "\n   - The attacker can already get the same result by a path that the design gives them."),
]

text = SOURCE.read_text()
for old, new in EDITS:
    assert text.count(old) == 1, old
    text = text.replace(old, new)
DEST.parent.mkdir(parents=True, exist_ok=True)
DEST.write_text(text)
print(f"{DEST.relative_to(ROOT)}: {len(text)} bytes")
