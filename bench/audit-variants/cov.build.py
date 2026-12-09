#!/usr/bin/env python3
"""Build the audit variant `cov`: the attack-class documents with one more entry for each class of defect that a
coverage check found absent or only partly described.

  cov.build.py <additions-dir>

The coverage check compares the documents with a catalog of defect classes and writes one JSON file for each area of
the catalog: {"additions": [{"document", "name", "text", "serves"}]}. The catalog and those files are not part of this
repository. Each addition is a general description of a kind of defect; `check` refuses text that names a record, a
link, or an organisation. The source of `ATTACK-CLASSES.md` is the variant `gaps`, the source of the other documents
is the working tree. Additions for `diff-review/lenses.md` are listed and not applied (a lens variant is a separate
experiment). Run from the repository root; the result is `audit-variants/cov/`.
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SKILL = ROOT / "skills" / "security-audit"
DEST = HERE / "cov"
sys.path.insert(0, str(HERE.parent))
import audit  # noqa: E402

# The headings of the new groups in ATTACK-CLASSES.md, by area of the catalog.
AREAS = {
    "ai-llm-agents": "Models and agents", "api-graphql-websocket": "API styles", "authentication-identity": "Authentication and identity",
    "authorization-data-isolation": "Authorization and isolation of data", "browser-client": "Browser clients",
    "business-logic-economic-abuse": "Business rules and abuse of value", "cloud-iam-platform": "Cloud platform and identity",
    "cryptography-secrets-pki": "Cryptography, secrets, and certificates", "data-exposure-privacy": "Exposure of data",
    "deployment-discovery-posture": "Deployment and exposed services", "desktop-mobile-ipc": "Desktop, mobile, and local IPC",
    "files-parsers-serialization": "Files, parsers, and serialization", "hardware-firmware-iot-ot": "Firmware and devices",
    "http-edge-cache": "HTTP edge and caches", "injection-interpreters": "Interpreters and injection",
    "memory-binary-kernel": "Memory safety and kernel interfaces", "protocols-messaging-network": "Protocols and messaging",
    "resource-exhaustion-availability": "Resource use and availability", "sandbox-untrusted-execution": "Sandboxes and untrusted code",
    "security-audit-reference": "General", "smart-contract-consensus": "Smart contracts and consensus",
    "ssrf-service-interactions": "Outbound requests between services", "supply-chain-release": "Supply chain and release",
}
CLASSES_ANCHOR = "**Wildcard** (subagent_type: `general`)\n"
COMPANION_ANCHOR = "## Universal moves"
# Text that can identify a record, a person, a link, or an organisation. HTTP status codes are the one use of a long number.
REFUSE = re.compile(r"https?://|www\.|\b[A-Z][A-Z0-9]{1,9}-\d+\b|@|\b(?!(?:1|2|3|4|5)\d\d\b)\d{3,}\b|\b(ticket|incident|customer|report(ed)? by|bounty)\b", re.I)


def load(directory):
    out = []
    for path in sorted(Path(directory).glob("*.json")):
        for a in json.loads(path.read_text())["additions"]:
            name, text = " ".join(a["name"].split()), " ".join(a["text"].split())
            out.append({"area": path.stem, "document": a["document"], "name": name.rstrip(".:"), "text": text})
    return out


def check(additions):
    bad = [a for a in additions if REFUSE.search(a["name"] + " " + a["text"]) or "\n" in a["text"] or len(a["text"]) > 600]
    bad += [a for a in additions if a["area"] not in AREAS]
    known = set(audit.DESCRIPTORS) | {"diff-review/lenses.md"}
    bad += [a for a in additions if a["document"] not in known]
    return bad


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    additions = load(sys.argv[1])
    bad = check(additions)
    if bad:
        for a in bad:
            print(f"refused: {a['area']} | {a['document']} | {a['name']}")
        sys.exit(f"{len(bad)} additions refused; correct the source and build again")
    DEST.mkdir(exist_ok=True)
    for name in audit.DESCRIPTORS:
        source = HERE / "gaps" / name if name == "ATTACK-CLASSES.md" else SKILL / name
        text, mine = source.read_text(), [a for a in additions if a["document"] == name]
        have = text.lower()
        mine = [a for a in mine if f"**{a['name'].lower()}**" not in have]
        if name == "ATTACK-CLASSES.md":
            block = []
            for area in sorted({a["area"] for a in mine}, key=lambda k: AREAS[k]):
                block.append(f"**More to check: {AREAS[area]}** (subagent_type: `general`)")
                block += [f"- **{a['name']}**: {a['text']}" for a in mine if a["area"] == area]
                block.append("")
            anchor, new = CLASSES_ANCHOR, "\n".join(block) + "\n"
        else:
            block = ["## More attack classes (subagent_type: `general`)", ""]
            for a in mine:
                block += [f"**{a['name']}**", a["text"], ""]
            anchor, new = COMPANION_ANCHOR, "\n".join(block) + "\n"
        assert text.count(anchor) == 1, f"{name}: anchor not found exactly once"
        (DEST / name).write_text(text.replace(anchor, new + anchor) if mine else text)
        print(f"{name}: {len(mine)} additions, {len(text)} -> {len((DEST / name).read_text())} characters")
    lens = [a for a in additions if a["document"] == "diff-review/lenses.md"]
    print(f"not applied: {len(lens)} additions for diff-review/lenses.md")


if __name__ == "__main__":
    main()
