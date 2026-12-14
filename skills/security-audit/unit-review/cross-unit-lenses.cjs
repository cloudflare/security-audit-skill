"use strict";

// Lenses 2 and 3 of the cross-unit pass: the security fixes in the git history of the checkout, and the security
// properties that the repository's own documents state. They live here, apart from cross-unit.cjs, so that every
// file of the skill stays under the 100,000-character limit that some skill platforms enforce.

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");
const planner = require("./plan-units.cjs");
const targetFiles = require("../target-files.cjs");

// Lens 2: the security fixes in the history of the repository. A commit qualifies when its subject names a security
// term (FIX_STRONG), or a weaker term (FIX_WEAK) together with a fix word, or when its message names an advisory or a
// security ticket (FIX_TICKET). It must change at least one file that a unit reviewer reads, other than a manifest,
// and not be a version update of a dependency (DEP_BUMP).
const HISTORY = Object.freeze({ commits: 15, perPrompt: 5, prompts: 3, diffLines: 20, files: 10, scan: 5000, tries: 200, line: 200, body: 300 });
const FIX_GREP = "security|vuln|CVE-|GHSA-|xss|csrf|ssrf|inject|bypass|auth|escape|sanitiz|overflow|traversal|leak";
const FIX_STRONG = /(security|vuln|xss|csrf|ssrf|traversal|bypass|sanitiz)/i;
const FIX_WEAK = /(inject|auth(?!or)|escap|overflow|leak)/i;
const FIX_WORD = /\b(fix|prevent|harden|patch|restrict|reject|deny|denies|validat|check|block|close|guard|enforc|protect|limit|require)/i;
const FIX_TICKET = /\b(CVE-\d{4}-\d+|GHSA-[\w-]+)/i;
// A version update of a dependency is a fix with no root cause in this code: the dependency check covers it.
const DEP_BUMP = /\b(bump|update|upgrade)s?\b[^:]*\b(packages?|dependenc|versions?|to v?\d)/i;
const MANIFEST = /(^|\/)(package\.json|go\.(mod|sum)|Cargo\.toml|requirements[^/]*\.txt|pyproject\.toml|Gemfile|pom\.xml|build\.gradle(\.kts)?|[^/]*\.lock|\.nvmrc|\.node-version|\.tool-versions)$/;

function gitText(repo, args) {
  try { return execFileSync("git", ["-C", repo, ...args], { maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] }).toString("utf8"); } catch (error) {
    planner.gitStartWarning(error, "cross-unit");
    throw error;
  }
}

/**
 * The history items (H-) of a checkout: up to HISTORY.commits commits that name a security fix, each with the files
 * that it changed and the first HISTORY.diffLines lines of its change. Returns { commits, seeds, reason }: `commits`
 * is the length of the history; `reason` says why there is no seed.
 */
function historySeeds(repo) {
  let commits = 0;
  try { commits = Number(gitText(repo, ["rev-list", "--count", "HEAD"]).trim()) || 0; } catch { return { commits: 0, seeds: [], reason: "not a git checkout" }; }
  if (commits < 2) return { commits, seeds: [], reason: "no history (one commit)" };
  let log;
  try { log = gitText(repo, ["log", "--no-merges", "-i", "-E", `--grep=${FIX_GREP}`, "-n", String(HISTORY.scan), "--date=short", "--format=%H%x1f%ad%x1f%s%x1f%b%x1e"]); } catch { return { commits, seeds: [], reason: "git log failed" }; }
  const candidates = [];
  log.split("\x1e").forEach((record, order) => {
    const [sha, date, subject = "", body = ""] = record.replace(/^\n+/, "").split("\x1f");
    if (!/^[0-9a-f]{40,64}$/.test(sha || "")) return;
    const score = (FIX_TICKET.test(`${subject}\n${body}`) ? 3 : 0) + (FIX_STRONG.test(subject) ? 2 : 0) + (FIX_WEAK.test(subject) && FIX_WORD.test(subject) ? 1 : 0);
    if (score && !DEP_BUMP.test(subject)) candidates.push({ sha, date, subject, body, score, order });
  });
  // The strongest first; among equals, the most recent.
  candidates.sort((a, b) => b.score - a.score || a.order - b.order);
  const seeds = [];
  for (const c of candidates.slice(0, HISTORY.tries)) {
    if (seeds.length >= HISTORY.commits) break;
    const files = gitText(repo, ["show", "--format=", "--name-only", "-z", c.sha]).split("\0").filter(Boolean);
    const code = files.filter((f) => planner.roleOfPath(f).review && !MANIFEST.test(f));
    if (!code.length) continue;
    const diff = [];
    for (const line of gitText(repo, ["show", "--format=", "--no-color", "--unified=1", c.sha, "--", ...code.slice(0, HISTORY.files)]).split("\n")) {
      if (diff.length >= HISTORY.diffLines) break;
      if (line.startsWith("+++ ")) diff.push(`file ${line.replace(/^\+\+\+ (b\/)?/, "")}`);
      else if (/^(@@|[+-])/.test(line) && !line.startsWith("--- ")) diff.push(line.slice(0, HISTORY.line));
    }
    const id = `H-${String(seeds.length + 1).padStart(3, "0")}`;
    seeds.push({ id, kind: "history", sort: "", record: { id, commit: c.sha.slice(0, 12), date: c.date, subject: c.subject.slice(0, HISTORY.line),
      ...(c.body.trim() ? { message: c.body.replace(/\s+/g, " ").trim().slice(0, HISTORY.body) } : {}),
      files: code.slice(0, HISTORY.files).join(", ") + (code.length > HISTORY.files ? `, and ${code.length - HISTORY.files} more` : ""), diff } });
  }
  return { commits, seeds, reason: seeds.length ? null : "no commit names a security fix" };
}

// Lens 3: the security properties that the documents of the repository state.
const INVARIANTS = Object.freeze({ statements: 30, bytes: 4096, length: 300, files: 400, fileBytes: 200000 });
const INVARIANT_WORD = /\b(must|never|always|only|invariants?|guarantee[sd]?)\b/i;
const SECURITY_TERM = /\b(auth\w*|permissions?|privilege\w*|tenants?|accounts?|owner\w*|secrets?|tokens?|keys?|credentials?|passwords?|sessions?|cookies?|csrf|xss|inject\w*|sanitiz\w*|escap\w*|encrypt\w*|decrypt\w*|signatures?|signed|verif\w*|validat\w*|trust\w*|untrusted|access|admins?|roles?|scopes?|isolat\w*|leak\w*|expos\w*|sensitive|pii|tls|https|certificates?|hash\w*|nonces?|replay\w*|origins?|cors|rate.?limit\w*|attackers?|security)\b/i;
const DOC_EXT = /\.(md|markdown|mdx|rst|txt|adoc)$/i;
// The kinds of documents. The statements are taken in turn from each kind, so that a large docs directory does not
// take every place.
const DOC_KINDS = [
  (f) => /^security$/i.test(path.posix.basename(f)) || /(^|[-_])security\.(md|markdown|mdx|rst|txt|adoc)$/i.test(path.posix.basename(f)),
  (f) => /threat[-_ ]?model/i.test(path.posix.basename(f)) && DOC_EXT.test(f),
  (f) => /(^|\/)(docs?|design|adrs?|rfcs?|architecture|decisions)\//i.test(f) && DOC_EXT.test(f),
  (f) => /^(AGENTS|CLAUDE)\.md$/i.test(path.posix.basename(f)),
  (f) => /^readme(\.(md|markdown|rst|txt|adoc))?$/i.test(path.posix.basename(f)),
];
const README_KIND = 4;

/**
 * The statements of security properties in the documents of a checkout: SECURITY files, threat models, AGENTS.md and
 * CLAUDE.md, docs and design records, and the security sections of README files. A statement is a sentence of a line,
 * a paragraph, or a bullet that has an invariant word and names a security term. At most INVARIANTS.statements, and
 * INVARIANTS.bytes of text. The line of a statement is the first line of its paragraph or bullet.
 * A document that is a symbolic link is read only with `acceptLinks` (plan.json `symlinks.accepted`); else its path
 * goes into `skipped`.
 */
function statedInvariants(repo, { acceptLinks = false, skipped = [] } = {}) {
  const docs = [];
  for (const f of planner.listFiles(repo).files) {
    if (/(^|\/)(node_modules|vendor|third_party|\.git)\//.test(f) || /changelog/i.test(f)) continue;
    const kind = DOC_KINDS.findIndex((test) => test(f));
    if (kind >= 0) docs.push({ file: f, kind, depth: f.split("/").length });
  }
  docs.sort((a, b) => a.kind - b.kind || a.depth - b.depth || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  const byKind = DOC_KINDS.map(() => []);
  const seen = new Set();
  for (const doc of docs.slice(0, INVARIANTS.files)) {
    if (byKind[doc.kind].length >= INVARIANTS.statements) continue;
    const read = targetFiles.readTarget(repo, doc.file, { maxBytes: INVARIANTS.fileBytes, acceptLinks });
    if (read.text === undefined) { if (read.skip === targetFiles.SKIP_LINK) skipped.push(doc.file); continue; }
    const text = read.text;
    // A block is a paragraph, a bullet with its continuation lines, or a table row; a statement is one sentence of it.
    const blocks = [];
    let fence = false;
    let section = "";
    let block = null;
    const flush = () => { if (block) blocks.push(block); block = null; };
    for (const [i, raw] of text.split("\n").entries()) {
      if (/^\s*(```|~~~)/.test(raw)) { flush(); fence = !fence; continue; }
      if (fence) continue;
      const heading = raw.match(/^\s{0,3}#{1,6}\s+(.*)$/);
      if (heading) { flush(); section = heading[1]; continue; }
      if (!raw.trim()) { flush(); continue; }
      if (doc.kind === README_KIND && !/secur|threat/i.test(section)) continue;
      const bullet = /^\s*(>\s*)*([-*+]|\d+[.)])\s+/.test(raw) || /^\s*\|/.test(raw);
      const line = raw.replace(/^\s*(>\s*)*(([-*+]|\d+[.)])\s+)?/, "").replace(/\|/g, " ");
      if (bullet || !block) { flush(); block = { line: i + 1, text: line }; } else block.text += ` ${line}`;
    }
    flush();
    for (const b of blocks) {
      for (const sentence of b.text.replace(/\s+/g, " ").trim().split(/(?<=[.!?])\s+(?=[A-Z`*(\[])/)) {
        if (sentence.length < 20 || !INVARIANT_WORD.test(sentence) || !SECURITY_TERM.test(sentence)) continue;
        const statement = sentence.slice(0, INVARIANTS.length);
        const key = statement.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        byKind[doc.kind].push({ doc, line: b.line, statement });
      }
    }
  }
  // One statement of each kind in turn, while the limits allow; then in the order of the documents.
  const chosen = [];
  let bytes = 0;
  for (let round = 0; chosen.length < INVARIANTS.statements && byKind.some((list) => list.length > round); round += 1) {
    for (const list of byKind) {
      const s = list[round];
      if (!s || chosen.length >= INVARIANTS.statements || bytes + Buffer.byteLength(s.statement) > INVARIANTS.bytes) continue;
      chosen.push(s);
      bytes += Buffer.byteLength(s.statement);
    }
  }
  const order = (s) => docs.indexOf(s.doc);
  chosen.sort((a, b) => order(a) - order(b) || a.line - b.line);
  const out = chosen.map((s, i) => {
    const id = `I-${String(i + 1).padStart(3, "0")}`;
    return { id, kind: "invariant", sort: s.doc.file, record: { id, file: s.doc.file, line: s.line, statement: s.statement } };
  });
  return out;
}

module.exports = { HISTORY, historySeeds, INVARIANTS, statedInvariants };
