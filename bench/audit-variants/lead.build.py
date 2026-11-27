#!/usr/bin/env python3
"""Build the audit variant `lead`: a second round of the unit review that follows the leads of the first round.

A unit reviewer writes a lead when it sees a possible defect in a file outside its unit. `audit.py misses` shows that
in many audits that miss the known weakness, a lead of another unit is at its lines. The variant adds a planner for a
second round (`unit-review/plan-leads.cjs`, with the rules in `unit-review/leads.md`): units of the files that the
leads name, with the questions of the leads and the findings of the first round in the packet.

`plan-leads.cjs` and `leads.md` are files of the variant directory. This script writes the third file: the planner of
the skill with two edits that do not change a packet of the first round (the packet function takes text for a second
round, and the module gives two more functions to other scripts). Run from the repository root; use the variant with
a `leads` arm (`audit.py run --arms leads+lead --base <unit run>`).
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "skills" / "security-audit" / "unit-review" / "plan-units.cjs"
DEST = Path(__file__).resolve().parent / "lead" / "unit-review" / "plan-units.cjs"

EDITS = [
    ("function renderPacket(instructions, plan, units, unit, tm, surfaces, opts, previous = []) {",
     "function renderPacket(instructions, plan, units, unit, tm, surfaces, opts, previous = [], round = null) {"),
    ("  out.push(`- Unit ${unit.id}, one of ${units.length}. ${unit.files.length} file",
     "  out.push(`- Unit ${unit.id}, ${round ? round.audit : `one of ${units.length}`}. ${unit.files.length} file"),
    ('  out.push("## Files of this unit", "");\n',
     '  if (round) out.push(...round.sections);\n  out.push("## Files of this unit", "");\n'),
    ("module.exports = { DATA_MARKER, EXIT_NOTHING_TO_REVIEW, LIMITS, THREAT_MODEL_PATHS, blobId, build, inScope, inspect, makeUnits, parseArgs, roleOfPath };",
     "module.exports = { DATA_MARKER, EXIT_NOTHING_TO_REVIEW, LIMITS, THREAT_MODEL_PATHS, blobId, build, findThreatModel, inScope, inspect, makeUnits, parseArgs, renderPacket, roleOfPath };"),
]

text = SOURCE.read_text()
for old, new in EDITS:
    assert text.count(old) == 1, old
    text = text.replace(old, new)
DEST.parent.mkdir(parents=True, exist_ok=True)
DEST.write_text(text)
print(f"{DEST.relative_to(ROOT)}: {len(text)} bytes")
