"use strict";

/**
 * The attack-class blocks of this skill, read from the class files at each run, so that every workflow applies one
 * text: unit review, diff review, the lifecycle pass, and the six-phase hunters. A name that starts with "## " is a
 * whole section; another name is a bold block (to the next bold block or section) or a bold bullet.
 */

const fs = require("fs");
const path = require("path");

// The ordinary classes of ATTACK-CLASSES.md that every reviewer applies.
const ORDINARY = Object.freeze([["ATTACK-CLASSES.md", [
  "Injection", "Access control", "Resource and file handling", "Cryptography and secrets", "Business logic",
  "Feature abuse and data leakage", "Chained vulnerabilities and trust boundaries", "Absent and uneven controls",
]]]);

// The lifecycle blocks that the lifecycle pass applies to each state family.
const LIFECYCLE = Object.freeze([
  ["WEB-PROTOCOL-AND-AUTH.md", [
    "## Core discipline (include in every agent prompt for this domain)",
    "Session fixation and invalidation", "OAuth/OIDC request and callback binding", "SAML signed-object and assertion binding",
    "MFA enrollment and assurance downgrade", "Step-up binding and bypass", "WebAuthn and passkey verification",
    "Account linking and identity collision", "Account lifecycle and identifier reassignment", "Replayable credential rotation and verifier caches",
    "Device enrollment and attestation binding", "Device identity lifecycle", "Certificate lifecycle fallback",
    "Invite, referral, and transfer acceptance", "Attempt counters and lockout abuse",
    "## Universal moves (apply across the above)",
  ]],
  ["DATA-ISOLATION-AND-LIFECYCLE.md", ["## Deletion, revocation, and lifecycle attack classes (subagent_type: `general`)"]],
  ["ATTACK-CLASSES.md", ["State machine violations", "Race conditions with business impact", "Time-based logic", "Timing and ordering",
    "Scope and capability growth", "Rollback and recovery"]],
]);

// The companion class files. The signals that select each file and each of its sections are in the file itself
// (companionParts reads them); in case of the same score, the file that comes first here wins.
const COMPANION_FILES = Object.freeze([
  "WEB-PROTOCOL-AND-AUTH.md", "RESOURCE-EXHAUSTION-AND-AVAILABILITY.md", "MEMORY-SAFETY-AND-BINARY.md", "PROTOCOLS-RPC-AND-MESSAGING.md",
  "CLOUD-AND-DEPLOYMENT.md", "CLIENT-SIDE.md", "AI-AND-LLM.md", "SUPPLY-CHAIN-AND-RELEASE.md", "DATA-ISOLATION-AND-LIFECYCLE.md",
  "DESKTOP-MOBILE-AND-LOCAL-IPC.md",
]);
// A unit gets at most `files` companion files, each with a score of at least `threshold`, and from each file at most
// `sections` attack-class sections. One word counts at most `perWord` times; each path that matches counts `pathWeight`,
// for at most `paths` paths. The whole companion text of one packet is at most `bytes`.
// A "More" block (a block of "More attack classes" of a chosen companion file, or a "More to check" bullet of
// MORE_FILE) is chosen when the code uses at least `moreWords` of its words: at most `more` from each file, and at most
// `moreBytes` of the `bytes` for all of them.
const COMPANION_LIMITS = Object.freeze({ files: 2, sections: 2, bytes: 6144, threshold: 12, perWord: 8, pathWeight: 4, paths: 4, more: 2, moreWords: 2, moreBytes: 1536 });
// The ordinary class file. Its "More to check" bullets are not in ORDINARY; each has its own Signals: line.
const MORE_FILE = "ATTACK-CLASSES.md";
// The signal lines of a companion file. Each holds terms that ", " separates.
// - `Signals:` under the title: the terms of the code that select the file. A term is a regular expression without
//   case; a term that starts with a letter, a digit, or `_` matches only at the start of a word, and a term that
//   starts with `*` (which is not part of it) also inside a word.
// - `Path signals:` under the title: regular expressions without case for the paths of the files of the unit.
// - `Signals:` under the heading of each attack-class section: the words that select the section. A word matches each
//   word of the code that starts with it; the code is split at camelCase, `_`, and other signs, and a word with `_`
//   or camelCase also matches as one word (`innerHTML` gives `inner`, `html`, `inner_html`, and `innerhtml`).
// - `Signals:` under the title of each block of "More attack classes", and indented under each bullet of a
//   "More to check" block of MORE_FILE: the words that select that block, in the same form.
const SIGNAL_LINE = /^(Signals|Path signals): ?(.*)$/;
const terms = (line) => line.split(", ").map((t) => t.trim()).filter(Boolean);

const isBoldStart = (line) => /^\*\*[^*]+\*\*/.test(line);

/** One block of a class file, by name. Throws when the name is not in the file: the lists above must follow the files. */
function classBlock(text, name, file) {
  const lines = text.split("\n");
  if (name.startsWith("## ")) {
    const start = lines.findIndex((l) => l.trim() === name);
    if (start < 0) throw new Error(`${file}: no section ${name}`);
    const end = lines.findIndex((l, i) => i > start && l.startsWith("## "));
    // The signal lines select a section or a block for a packet; they are not part of the class.
    return lines.slice(start, end < 0 ? lines.length : end).filter((l) => !SIGNAL_LINE.test(l.trim())).join("\n").trim();
  }
  const bold = lines.findIndex((l) => l.startsWith(`**${name}**`));
  if (bold >= 0) {
    const end = lines.findIndex((l, i) => i > bold && (isBoldStart(l) || l.startsWith("## ")));
    // The agent-role note of six-phase is not part of the class.
    const block = lines.slice(bold, end < 0 ? lines.length : end).filter((l) => !SIGNAL_LINE.test(l.trim())).join("\n").trim();
    return block.replace(/^(\*\*[^*]+\*\*) \(subagent_type: `[a-z]+`\)/, "$1");
  }
  const bullet = lines.find((l) => l.trim().startsWith(`- **${name}**`));
  if (bullet) return bullet.trim();
  throw new Error(`${file}: no block ${name}`);
}

/** The blocks of a list, as one markdown text with a heading for each file. */
function render(list, dir = __dirname) {
  const out = [];
  for (const [file, names] of list) {
    const text = fs.readFileSync(path.join(dir, file), "utf8");
    out.push(`### From ${file}`, "");
    for (const name of names) out.push(classBlock(text, name, file).replace(/^## /, "#### "), "");
  }
  return out.join("\n").trim();
}

const companionCache = new Map();

/** The words of the Signals: line at `lines[i]` (indented or not), or a throw that names the block. */
function blockWords(lines, i, file, name) {
  const match = SIGNAL_LINE.exec((lines[i] || "").trim());
  const list = match && match[1] === "Signals" ? terms(match[2]) : [];
  if (!list.length) throw new Error(`${file}: the block ${name} has no Signals: line with words under it`);
  return list;
}

/** The blocks of the "More attack classes" section of a companion file: [{ name, text, words }]. */
function moreBlocks(lines, file) {
  const start = lines.findIndex((l) => l.startsWith("## More attack classes"));
  if (start < 0) return [];
  const end = lines.findIndex((l, i) => i > start && l.startsWith("## "));
  const out = [];
  for (let i = start + 1; i < (end < 0 ? lines.length : end); i += 1) {
    if (!isBoldStart(lines[i])) continue;
    const name = /^\*\*([^*]+)\*\*/.exec(lines[i])[1];
    const words = blockWords(lines, i + 1, file, name);
    const stop = lines.findIndex((l, j) => j > i && (isBoldStart(l) || l.startsWith("## ")));
    const text = lines.slice(i, stop < 0 ? lines.length : stop).filter((l) => !SIGNAL_LINE.test(l.trim())).join("\n").trim();
    out.push({ name, text, words });
  }
  return out;
}

const moreCache = new Map();

/**
 * The "More to check" bullets of MORE_FILE: [{ name, group, text, words }], in the order of the file. Read once for each
 * skill directory. Throws when a bullet has no Signals: line.
 */
function moreChecks(dir = __dirname) {
  if (moreCache.has(dir)) return moreCache.get(dir);
  const lines = fs.readFileSync(path.join(dir, MORE_FILE), "utf8").split("\n");
  const out = [];
  let group = null;
  lines.forEach((l, i) => {
    if (isBoldStart(l) || l.startsWith("## ")) group = (/^\*\*More to check: ([^*]+)\*\*/.exec(l) || [])[1] || null;
    else if (group && l.startsWith("- **")) {
      const name = /^- \*\*([^*]+)\*\*/.exec(l)[1];
      out.push({ name, group, text: l.trim(), words: blockWords(lines, i + 1, MORE_FILE, name) });
    }
  });
  moreCache.set(dir, out);
  return out;
}

/**
 * The parts of each companion file that a unit packet can hold: the signals of the file, the core discipline, each
 * attack-class section with its words, each block of "More attack classes" with its words, and the validation rules.
 * Read once for each skill directory. Throws when a signal line is missing or has no term.
 */
function companionParts(dir = __dirname) {
  if (companionCache.has(dir)) return companionCache.get(dir);
  const parts = new Map();
  for (const file of COMPANION_FILES) {
    const text = fs.readFileSync(path.join(dir, file), "utf8");
    const lines = text.split("\n");
    // The signal lines of the file are the lines after its title.
    const line = (name) => {
      const found = lines.slice(1).find((l, i) => i < 3 && SIGNAL_LINE.test(l) && SIGNAL_LINE.exec(l)[1] === name);
      const list = found ? terms(SIGNAL_LINE.exec(found)[2]) : [];
      if (!list.length) throw new Error(`${file}: no ${name}: line with terms under the title`);
      return list;
    };
    const words = new RegExp(`(?:${line("Signals").map((t) => (t.startsWith("*") ? t.slice(1) : /^\w/.test(t) ? `\\b${t}` : t)).join("|")})`, "gi");
    const paths = new RegExp(`(?:${line("Path signals").join("|")})`, "i");
    const headings = lines.filter((l) => l.startsWith("## ")).map((l) => l.trim());
    const core = headings.find((h) => h.startsWith("## Core discipline"));
    const rules = headings.find((h) => h.startsWith("## Validation rules"));
    if (!core || !rules) throw new Error(`${file}: no Core discipline or Validation rules section`);
    const sections = headings.filter((h) => /classes \(subagent_type/.test(h) && !h.startsWith("## More attack classes")).map((h) => {
      const name = h.replace(/^## /, "").replace(/ \([^)]*\)$/, "");
      const next = lines[lines.findIndex((l) => l.trim() === h) + 1] || "";
      const match = SIGNAL_LINE.exec(next);
      const list = match && match[1] === "Signals" ? terms(match[2]) : [];
      if (!list.length) throw new Error(`${file}: the section ${name} has no Signals: line with words under its heading`);
      return { name, text: classBlock(text, h, file), words: list };
    });
    parts.set(file, { words, paths, core: classBlock(text, core, file), rules: classBlock(text, rules, file), sections, more: moreBlocks(lines, file) });
  }
  companionCache.set(dir, parts);
  return parts;
}

/** The score of each companion file for the files of one unit ([{ path, text }]), highest first. */
function companionScores(files, dir = __dirname) {
  const text = files.map((f) => f.text).join("\n");
  const parts = companionParts(dir);
  return COMPANION_FILES.map((file, order) => {
    const { words, paths } = parts.get(file);
    const counts = new Map();
    for (const m of text.match(words) || []) counts.set(m.toLowerCase(), (counts.get(m.toLowerCase()) || 0) + 1);
    const top = [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const pathHits = Math.min(files.filter((f) => paths.test(f.path)).length, COMPANION_LIMITS.paths);
    const score = top.reduce((n, [, c]) => n + Math.min(c, COMPANION_LIMITS.perWord), 0) + pathHits * COMPANION_LIMITS.pathWeight;
    return { file, order, score, words: top.slice(0, 3).map(([w, c]) => `${w} ${c}`), paths: pathHits };
  }).sort((a, b) => b.score - a.score || a.order - b.order);
}

/** The words of the code of a unit with their counts: each word, and the parts of a word with `_` or camelCase. */
function codeWords(files) {
  const counts = new Map();
  for (const f of files) {
    for (const raw of `${f.path}\n${f.text}`.match(/[A-Za-z0-9_]+/g) || []) {
      const token = raw.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
      const parts = token.split("_").filter(Boolean);
      const words = new Set(parts.length > 1 ? [token.replace(/^_+|_+$/g, ""), raw.toLowerCase().replace(/^_+|_+$/g, ""), ...parts] : parts);
      for (const w of words) counts.set(w, (counts.get(w) || 0) + 1);
    }
  }
  return counts;
}

// What a reviewer does with the `confirmed` and `needs_validation` of a class file, for each kind of packet.
const OPEN_FACT = {
  unit: "a candidate that one fact outside your reading decides is an `open` item",
  change: "a step that you cannot read lowers the confidence, as your instructions say",
};

function renderCompanions(picks, checks, target) {
  const why = picks.map((p) => `${p.file} (score ${p.score}: ${[...p.words, ...(p.paths ? [`${p.paths} path${p.paths === 1 ? "" : "s"}`] : [])].join(", ")})`).join("; ");
  const chosen = [
    ...(picks.length ? [`Chosen for this ${target} from the words and paths of its files: ${why}.`] : []),
    ...(checks.length ? [`The \`More to check\` blocks of ${MORE_FILE} are chosen by their words.`] : []),
  ].join(" ");
  const out = ["## Companion attack classes", "",
    `${chosen} Apply these sections too, to the code that they fit. They say what to look for; the rules and the output format above still decide what you report. Where a section says \`confirmed\` or \`needs_validation\`, use the output format above: ${OPEN_FACT[target]}.`, ""];
  for (const p of picks) {
    out.push(`### From ${p.file}`, "");
    for (const block of [p.core, ...p.sections.map((s) => s.text)]) out.push(block.replace(/^## (.*?)(?: \([^)]*\))?$/m, "#### $1"), "");
    if (p.more.length) out.push("#### More attack classes", "", ...p.more.flatMap((m) => [m.text, ""]));
    out.push(p.rules.replace(/^## (.*?)(?: \([^)]*\))?$/m, "#### $1"), "");
  }
  if (checks.length) out.push(`### From ${MORE_FILE}`, "", "#### More to check", "", ...checks.map((c) => c.text), "");
  return out.join("\n").trim();
}

/**
 * The companion attack classes for one unit or one change ([{ path, text }]): the companion files with the highest
 * scores above the threshold, and from each the core discipline, the attack-class sections whose words (their Signals:
 * line) the code uses most, the "More attack classes" blocks whose words the code uses, and the validation rules; and
 * the "More to check" bullets of MORE_FILE whose words the code uses. The More blocks get at most
 * COMPANION_LIMITS.moreBytes: the block with the lowest score leaves first. When the text is longer than
 * COMPANION_LIMITS.bytes, the section with the lowest score leaves first; a file without a section leaves with its More
 * blocks. Deterministic: the same files give the same text. `target` is "unit" or "change": the packet that holds the text.
 * Returns { text, chosen }: text is "" when nothing is chosen.
 */
function companionSection(files, dir = __dirname, target = "unit") {
  if (!OPEN_FACT[target]) throw new Error(`companionSection: unknown target ${target}`);
  const scored = companionScores(files, dir).filter((s) => s.score >= COMPANION_LIMITS.threshold).slice(0, COMPANION_LIMITS.files);
  const parts = companionParts(dir);
  const words = codeWords(files);
  const known = [...words.keys()];
  const uses = new Map();
  const count = (w) => {
    if (!uses.has(w)) uses.set(w, Math.min(known.reduce((n, k) => n + (k.startsWith(w) ? words.get(k) : 0), 0), COMPANION_LIMITS.perWord));
    return uses.get(w);
  };
  // The More blocks of a list that the code uses at least COMPANION_LIMITS.moreWords words of, highest score first.
  const usedBlocks = (blocks) => blocks.map((b, order) => ({ ...b, order, used: b.words.filter((w) => count(w) > 0).length, score: b.words.reduce((n, w) => n + count(w), 0) }))
    .filter((b) => b.used >= COMPANION_LIMITS.moreWords).sort((a, b) => b.score - a.score || a.order - b.order).slice(0, COMPANION_LIMITS.more);
  let picks = [];
  for (const s of scored) {
    const part = parts.get(s.file);
    const ranked = part.sections.map((sec, order) => ({ ...sec, order, score: sec.words.reduce((n, w) => n + count(w), 0) }))
      .filter((sec) => sec.score > 0).sort((a, b) => b.score - a.score || a.order - b.order).slice(0, COMPANION_LIMITS.sections);
    if (!ranked.length) continue;
    // A section of a file with a higher score weighs more; the best section of each file has the score of its file.
    for (const sec of ranked) sec.weight = (s.score * sec.score) / ranked[0].score;
    picks.push({ ...s, core: part.core, rules: part.rules, sections: ranked, more: usedBlocks(part.more) });
  }
  let checks = usedBlocks(moreChecks(dir));
  // The More blocks share COMPANION_LIMITS.moreBytes: the block with the lowest score leaves first, then the last.
  const pool = [...picks.flatMap((p) => p.more), ...checks].map((b, i) => ({ b, i })).sort((x, y) => y.b.score - x.b.score || x.i - y.i);
  while (pool.reduce((n, x) => n + Buffer.byteLength(x.b.text) + 1, 0) > COMPANION_LIMITS.moreBytes) pool.pop();
  const kept = new Set(pool.map((x) => x.b));
  for (const p of picks) p.more = p.more.filter((b) => kept.has(b));
  checks = checks.filter((b) => kept.has(b));
  const draw = () => (picks.length || checks.length ? renderCompanions(picks, checks, target) : "");
  let text = draw();
  while (picks.length && Buffer.byteLength(text) > COMPANION_LIMITS.bytes) {
    let low = null;
    for (const p of picks) for (const sec of p.sections) if (!low || sec.weight < low.sec.weight) low = { p, sec };
    low.p.sections = low.p.sections.filter((sec) => sec !== low.sec);
    picks = picks.filter((p) => p.sections.length);
    text = draw();
  }
  const chosen = picks.map((p) => ({ file: p.file, score: p.score, words: p.words, sections: p.sections.map((sec) => sec.name), more: p.more.map((b) => b.name) }));
  if (checks.length) chosen.push({ file: MORE_FILE, more: checks.map((b) => b.name) });
  return { text, chosen };
}

/** The section that a reviewer packet carries after its instructions. */
function reviewerSection(dir = __dirname) {
  return ["## Attack classes", "",
    "These are the ordinary attack classes of this skill (ATTACK-CLASSES.md). Apply each class that fits the code to it, as the method says. They say what to look for; the rules and the output format above still decide what you report.", "",
    render(ORDINARY, dir)].join("\n");
}

/** The keep and drop rules that every reviewer and every pass applies (unit-review/candidate-rules.md), with its parts. */
function candidateRules(dir = __dirname) {
  return withParts(fs.readFileSync(path.join(dir, "unit-review", "candidate-rules.md"), "utf8").trim(), {}, dir);
}

// The parts that more than one prompt holds (prompt-parts.md), by name.
const PARTS_FILE = "prompt-parts.md";
const partsCache = new Map();

/**
 * The parts of prompt-parts.md: each `## NAME` section, as { text }, or as { json, oneLine } when it is a `json` block.
 * Read once for each skill directory.
 */
function promptParts(dir = __dirname) {
  if (partsCache.has(dir)) return partsCache.get(dir);
  const parts = new Map();
  for (const block of fs.readFileSync(path.join(dir, PARTS_FILE), "utf8").split(/\n(?=## )/).slice(1)) {
    const [head, ...body] = block.split("\n");
    const name = head.replace(/^## /, "").trim();
    if (!/^[A-Z_]+$/.test(name)) throw new Error(`${PARTS_FILE}: the part name ${name} is not in capitals`);
    const text = body.join("\n").trim();
    const json = /^```json\n([\s\S]*?)\n```$/.exec(text);
    parts.set(name, json ? { text: json[1], json: JSON.parse(json[1]), oneLine: !json[1].includes("\n") } : { text });
  }
  partsCache.set(dir, parts);
  return parts;
}

/** The text of one part of prompt-parts.md (a JSON part as it is written there). */
function promptPart(name, dir = __dirname) {
  const part = promptParts(dir).get(name);
  if (!part) throw new Error(`${PARTS_FILE}: no part ${name}`);
  return part.text;
}

/** A JSON part as a prompt shows it: one field on each line, or all on one line, with the indent of its place. */
function renderJson(object, oneLine, indent) {
  const value = (v) => (Array.isArray(v) ? `[${v.map((x) => JSON.stringify(x)).join(", ")}]` : JSON.stringify(v));
  const fields = Object.entries(object).map(([k, v]) => `${JSON.stringify(k)}: ${value(v)}`);
  return oneLine ? `{${fields.join(", ")}}` : `{\n${fields.map((f) => `${indent}  ${f}`).join(",\n")}\n${indent}}`;
}

/**
 * The text of a prompt file with each `{{NAME}}` of prompt-parts.md in its place, and then each value of `vars`
 * (for example MARKER and BUDGET) and the levels SEVERITIES and CONFIDENCES of gate.cjs. `{{NAME {...}}}` changes the
 * fields of a JSON part: a field with null leaves, a new field comes at the end. A name that is neither stays.
 */
function withParts(text, vars = {}, dir = __dirname) {
  const parts = promptParts(dir);
  const filled = text.replace(/\{\{([A-Z_]+)(\s+\{[\s\S]*?\})?\}\}/g, (all, name, change, at, whole) => {
    const part = parts.get(name);
    if (!part) return all;
    if (!part.json) {
      if (change) throw new Error(`{{${name}}} is not a JSON part: it takes no fields`);
      return part.text;
    }
    const object = { ...part.json };
    for (const [k, v] of Object.entries(change ? JSON.parse(change) : {})) {
      if (v === null) delete object[k];
      else object[k] = v;
    }
    const indent = /[ \t]*$/.exec(whole.slice(whole.lastIndexOf("\n", at - 1) + 1, at))[0];
    return renderJson(object, part.oneLine, indent);
  });
  // The levels are those of the gate, which checks every reply (loaded here, so that the gate can load this file).
  const gate = require("./diff-review/gate.cjs");
  const values = { SEVERITIES: [...gate.SEVERITIES].reverse().join(" | "), CONFIDENCES: [...gate.CONFIDENCES].reverse().join(" | "), ...vars };
  return filled.replace(/\{\{([A-Z_]+)\}\}/g, (all, name) => (Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : all));
}

/**
 * A short hash of the text of the skill that unit packets hold: the reviewer instructions, the candidate rules, the
 * prompt parts, the attack classes, the companion files with their signals, and the framework defaults. A packet and a merge of another version of the skill have another hash.
 */
function skillVersion(dir = __dirname) {
  const h = require("crypto").createHash("sha256");
  h.update(fs.readFileSync(path.join(dir, "unit-review", "instructions.md")));
  h.update(candidateRules(dir));
  h.update(fs.readFileSync(path.join(dir, PARTS_FILE)));
  h.update(reviewerSection(dir));
  // The companion files, which hold their signals: a change changes the companion sections of a packet.
  for (const file of COMPANION_FILES) h.update(file).update(fs.readFileSync(path.join(dir, file)));
  // The class file, which holds the "More to check" bullets with their signals.
  h.update(fs.readFileSync(path.join(dir, MORE_FILE)));
  h.update(JSON.stringify(COMPANION_LIMITS));
  // The framework defaults: a change of the file or its limits changes the framework section of a packet.
  const frameworks = require("./framework-defaults.cjs");
  h.update(fs.readFileSync(path.join(dir, frameworks.FILE))).update(JSON.stringify(frameworks.FRAMEWORK_LIMITS));
  return h.digest("hex").slice(0, 12);
}

module.exports = { COMPANION_FILES, COMPANION_LIMITS, LIFECYCLE, MORE_FILE, ORDINARY, candidateRules, codeWords, companionParts, companionScores, companionSection, moreChecks, promptPart, promptParts, skillVersion, classBlock, render, reviewerSection, withParts };
