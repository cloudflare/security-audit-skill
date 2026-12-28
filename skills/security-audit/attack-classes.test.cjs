const assert = require("node:assert/strict");
const test = require("node:test");
const { LIFECYCLE, ORDINARY, render, reviewerSection } = require("./attack-classes.cjs");
// Files that a script generates from the sources (diff-review/host-contract.test.cjs keeps them in sync): they are
// not a second source of a shared text.
const GENERATED = new Set(["diff-review/instructions.host.md"]);

test("every named block is in the class files, and no line is longer than a read tool shows", () => {
  for (const list of [ORDINARY, LIFECYCLE]) {
    const text = render(list);
    for (const [, names] of list) for (const name of names) assert.ok(text.includes(name.replace(/^## /, "")), name);
    assert.ok(text.split("\n").every((l) => l.length <= 2000));
  }
});

test("the reviewer section holds each ordinary class once, without the six-phase agent note", () => {
  const text = reviewerSection();
  for (const name of ORDINARY[0][1]) assert.equal(text.split(`**${name}**`).length - 1, 1, name);
  assert.doesNotMatch(text, /subagent_type/);
  assert.match(text, /Failure paths/);
});

const { COMPANION_FILES, COMPANION_LIMITS, companionParts, companionSection } = require("./attack-classes.cjs");

const OAUTH = [
  "export async function oauthCallback(request, env) {",
  "  const { code, state } = parseQuery(request.url);",
  "  const session = await loadSession(request.headers.get('cookie'));",
  "  if (state !== session.oauthState) throw new Error('csrf');",
  "  const token = await exchange(code, env.OIDC_CLIENT_SECRET, session.redirect_uri);",
  "  const claims = verifyJwt(token.id_token, jwks, { issuer, audience });",
  "  return login(session, claims.sub);",
  "}",
].join("\n");

test("each companion file has its signal lines, and each attack-class section a Signals: line with words; a missing or empty line is an error", () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const path = require("node:path");
  const parts = companionParts();
  for (const file of COMPANION_FILES) {
    const part = parts.get(file);
    assert.ok(part.sections.length >= 3, file);
    for (const sec of part.sections) {
      assert.ok(sec.words.length && sec.words.every((w) => /^[a-z0-9_]+$/.test(w)), `${file}: ${sec.name}`);
      assert.doesNotMatch(sec.text, /^(Signals|Path signals):/m, "a packet gets the section without its signal line");
    }
  }
  const copy = (edit) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "signals-"));
    for (const file of COMPANION_FILES) fs.writeFileSync(path.join(dir, file), fs.readFileSync(path.join(__dirname, file), "utf8"));
    const file = path.join(dir, "CLIENT-SIDE.md");
    fs.writeFileSync(file, edit(fs.readFileSync(file, "utf8")));
    return dir;
  };
  assert.ok(companionParts(copy((t) => t)).get("CLIENT-SIDE.md"), "an unchanged copy reads");
  const section = /^(## DOM and object-state attack classes[^\n]*\n)Signals: [^\n]*\n/m;
  assert.throws(() => companionParts(copy((t) => t.replace(section, "$1"))), /CLIENT-SIDE\.md: the section DOM and object-state attack classes has no Signals: line/);
  assert.throws(() => companionParts(copy((t) => t.replace(section, "$1Signals: \n"))), /has no Signals: line with words/);
  assert.throws(() => companionParts(copy((t) => t.replace(/^Signals: [^\n]*\n/m, ""))), /CLIENT-SIDE\.md: no Signals: line with terms under the title/);
  assert.throws(() => companionParts(copy((t) => t.replace(/^Path signals: [^\n]*$/m, "Path signals:"))), /no Path signals: line/);
});

test("a unit with OAuth code gets sections of WEB-PROTOCOL-AND-AUTH.md; a plain arithmetic unit gets none", () => {
  const auth = companionSection([{ path: "src/auth/oauth_callback.ts", text: OAUTH }]);
  assert.equal(auth.chosen[0].file, "WEB-PROTOCOL-AND-AUTH.md");
  assert.ok(auth.chosen[0].sections.includes("Federated-identity attack classes"));
  assert.match(auth.text, /^## Companion attack classes\n\nChosen for this unit from the words and paths of its files: WEB-PROTOCOL-AND-AUTH\.md \(score \d+: /);
  assert.match(auth.text, /^#### Core discipline$/m);
  assert.match(auth.text, /^#### Federated-identity attack classes$/m);
  assert.match(auth.text, /^#### Validation rules$/m);
  assert.match(auth.text, /\*\*OAuth\/OIDC request and callback binding\*\*/);
  assert.doesNotMatch(auth.text, /subagent_type|^\s*Signals:/m);
  assert.deepEqual(companionSection([{ path: "src/auth/oauth_callback.ts", text: OAUTH }]), auth, "the same files give the same sections");
  const plain = companionSection([{ path: "src/math.py", text: "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n" }]);
  assert.deepEqual(plain, { text: "", chosen: [] });
});

test("a More block reaches a packet when the code uses two of its words: blocks of a chosen companion file, and More to check bullets of ATTACK-CLASSES.md", () => {
  const { MORE_FILE, moreChecks } = require("./attack-classes.cjs");
  const code = `${OAUTH}\nconst dpop = req.headers.get('dpop'); const jkt = thumbprint(dpop.jwk); if (claims.cnf.jkt !== jkt) throw new Error('proof');\nconst coupon = await redeemVoucher(user, req.body.coupon); applyPromo(order, coupon);\n`;
  const r = companionSection([{ path: "src/auth/oauth_callback.ts", text: code }]);
  const web = r.chosen.find((c) => c.file === "WEB-PROTOCOL-AND-AUTH.md");
  assert.ok(web.more.includes("Sender-constrained token and proof binding") && web.more.length <= COMPANION_LIMITS.more, web.more.join(", "));
  assert.match(r.text, /^#### More attack classes\n\n\*\*/m);
  assert.match(r.text, /^\*\*Sender-constrained token and proof binding\*\*\nVerifiers of sender-constrained tokens/m);
  const checks = r.chosen.find((c) => c.file === MORE_FILE);
  assert.deepEqual(checks.more, ["Atomic benefit redemption"]);
  assert.match(r.text, /^### From ATTACK-CLASSES\.md\n\n#### More to check\n\n- \*\*Atomic benefit redemption\*\*/m);
  assert.doesNotMatch(r.text, /^\s*Signals:/m, "a packet gets a block without its signal line");
  // One word is not enough: `redirect` alone selects no bullet.
  assert.ok(!companionSection([{ path: "a.js", text: "redirect(next);\n" }]).chosen.length);
  // A unit with only bullet words gets the bullets, without a companion file.
  const only = companionSection([{ path: "src/shop.js", text: "const coupon = redeem(req.body.coupon);\n" }]);
  assert.deepEqual(only.chosen, [{ file: MORE_FILE, more: ["Atomic benefit redemption"] }]);
  assert.match(only.text, /^## Companion attack classes\n\nThe `More to check` blocks of ATTACK-CLASSES\.md are chosen by their words\. Apply/);
  assert.ok(moreChecks().length >= 50);
});

test("the More blocks of a packet stay within their part of the byte cap, and a diff packet gets its own sentence for facts that it cannot read", () => {
  const { MORE_FILE, moreChecks } = require("./attack-classes.cjs");
  // The words of every bullet: far more than the More part of the cap.
  const text = moreChecks().map((b) => b.words.join(" ")).join("\n");
  const r = companionSection([{ path: "src/all.js", text }]);
  const more = r.chosen.flatMap((c) => c.more || []);
  assert.ok(more.length >= 1);
  const bytes = more.reduce((n, name) => n + Buffer.byteLength(moreChecks().concat(...[...companionParts().values()].map((p) => p.more)).find((b) => b.name === name).text) + 1, 0);
  assert.ok(bytes <= COMPANION_LIMITS.moreBytes, `${bytes} bytes`);
  assert.ok(Buffer.byteLength(r.text) <= COMPANION_LIMITS.bytes);
  assert.ok(r.chosen.find((c) => c.file === MORE_FILE).more.length <= COMPANION_LIMITS.more);
  const change = companionSection([{ path: "src/auth/oauth_callback.ts", text: OAUTH }], undefined, "change");
  assert.match(change.text, /Chosen for this change from the words/);
  assert.match(change.text, /a step that you cannot read lowers the confidence/);
  assert.doesNotMatch(change.text, /`open` item/);
  assert.throws(() => companionSection([], undefined, "other"), /unknown target/);
});

test("each More block has its Signals: line; a missing line is an error that names the block", () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const path = require("node:path");
  const { MORE_FILE, moreChecks } = require("./attack-classes.cjs");
  for (const part of companionParts().values()) for (const b of part.more) assert.ok(b.words.every((w) => /^[a-z0-9_]+$/.test(w)), b.name);
  for (const b of moreChecks()) assert.ok(b.words.length && b.words.every((w) => /^[a-z0-9_]+$/.test(w)), b.name);
  // A block needs two of its words: a word that starts another word of the block would count one code word twice.
  for (const b of [...moreChecks(), ...[...companionParts().values()].flatMap((p) => p.more)]) {
    for (const w of b.words) assert.ok(!b.words.some((v) => v !== w && v.startsWith(w)), `${b.name}: ${w}`);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "more-"));
  for (const file of [...COMPANION_FILES, MORE_FILE]) fs.writeFileSync(path.join(dir, file), fs.readFileSync(path.join(__dirname, file), "utf8"));
  const edit = (file, from, to) => fs.writeFileSync(path.join(dir, file), fs.readFileSync(path.join(__dirname, file), "utf8").replace(from, to));
  edit("CLIENT-SIDE.md", /(\*\*Cookie[^\n]*\*\*\n|\*\*Sanitizer output re-interpretation\*\*\n)Signals: [^\n]*\n/, "$1");
  assert.throws(() => companionParts(dir), /CLIENT-SIDE\.md: the block Sanitizer output re-interpretation has no Signals: line/);
  edit(MORE_FILE, /(- \*\*Atomic benefit redemption\*\*[^\n]*\n)  Signals: [^\n]*\n/, "$1");
  assert.throws(() => moreChecks(dir), /ATTACK-CLASSES\.md: the block Atomic benefit redemption has no Signals: line/);
});

test("the companion text of a packet stays within the byte cap: the section with the lowest score leaves first", () => {
  // Strong signals for several files: their sections together are far above the cap.
  const text = `${OAUTH}\n${"const reply = await openai.chat.completions.create({ prompt, tool_call, embedding, mcp, agent, system_prompt, markdown });\n".repeat(20)}`;
  const files = [{ path: "src/auth/llm_login.ts", text }, { path: "src/llm/prompt_tools.ts", text }];
  const r = companionSection(files);
  assert.ok(Buffer.byteLength(r.text) <= COMPANION_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.ok(r.chosen.length >= 1 && r.chosen.length <= COMPANION_LIMITS.files);
  for (const c of r.chosen) assert.ok(c.sections.length >= 1 && c.sections.length <= COMPANION_LIMITS.sections, c.file);
  const all = r.chosen.reduce((n, c) => n + c.sections.length, 0);
  assert.ok(all < COMPANION_LIMITS.files * COMPANION_LIMITS.sections, "the cap removed at least one section");
});

test("one file holds the severity scales: no prompt has its own, each prompt that rates has one placeholder, and each written prompt gets the scale once", () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const path = require("node:path");
  const { promptPart, withParts } = require("./attack-classes.cjs");
  const scale = promptPart("SEVERITY");
  assert.match(scale, /^- `critical`:/m);
  assert.match(promptPart("DIFF_SEVERITY"), /^- `critical`:/m);
  const own = /^\s*-\s*`(critical|high|medium|low)`\s*:/m;
  for (const dir of ["unit-review", "diff-review"]) {
    for (const name of fs.readdirSync(path.join(__dirname, dir)).filter((n) => n.endsWith(".md") && !GENERATED.has(`${dir}/${n}`))) {
      assert.doesNotMatch(fs.readFileSync(path.join(__dirname, dir, name), "utf8"), own, `${dir}/${name} has its own severity scale: put {{SEVERITY}} in its place (prompt-parts.md)`);
    }
  }
  const dir = path.join(__dirname, "unit-review");
  for (const name of ["verify.md", "instructions.md", "cross-unit.md", "lifecycle-flow.md", "entry-group.md", "variant.md", "dep-parser.md", "chain.md"]) {
    const text = fs.readFileSync(path.join(dir, name), "utf8");
    assert.equal(text.split("{{SEVERITY}}").length - 1, 1, name);
    assert.equal(withParts(text).split(scale).length - 1, 1, name);
  }
  for (const name of ["instructions.md", "verify.md"]) assert.equal(fs.readFileSync(path.join(__dirname, "diff-review", name), "utf8").split("{{DIFF_SEVERITY}}").length - 1, 1, name);
  // The prompts that the scripts write hold the scale once, and no placeholder at all.
  const once = (text, what) => { assert.equal(text.split(scale).length - 1, 1, what); assert.doesNotMatch(text, /\{\{[A-Z_]+/, what); };
  const units = require("./unit-review/merge-units.cjs");
  once(units.renderCheckPacket(fs.readFileSync(path.join(dir, "verify.md"), "utf8"), { scope: [] }, { findings: [{ id: "F-0123456789", title: "t", severity: "low" }] }, null), "check prompt");
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "severity-"));
  fs.writeFileSync(path.join(repo, "a.py"), "def a():\n    return 1\n");
  const planner = require("./unit-review/plan-units.cjs");
  const out = path.join(repo, "..", `${path.basename(repo)}-plan`);
  const plan = planner.build(planner.parseArgs(["--repo", repo, "--out", out]));
  once(fs.readFileSync(path.join(out, plan.units[0].packet), "utf8"), "unit packet");
  const cross = require("./unit-review/cross-unit.cjs");
  fs.writeFileSync(path.join(out, "findings.json"), JSON.stringify({ findings: [], leads: [], open: [], notes: [] }));
  cross.writePackets(cross.parseArgs(["--report", path.join(out, "findings.json"), "--plan", path.join(out, "plan.json"), "--out", path.join(out, "x"), "--repo", repo]));
  once(fs.readFileSync(path.join(out, "x", "x001.md"), "utf8"), "cross-unit prompt");
  const gate = require("./diff-review/gate.cjs");
  const check = gate.renderCheckPacket({ findings: [{ check_id: "F1-0a1b2c", title: "t" }] }, fs.readFileSync(path.join(__dirname, "diff-review", "verify.md"), "utf8"), "## Threat model\n\nnone\n=== END OF CHANGE DATA ===");
  assert.equal(check.split(promptPart("DIFF_SEVERITY")).length - 1, 1);
  assert.doesNotMatch(check, /\{\{[A-Z_]+/, "diff check prompt");
});

test("a prompt part takes new fields: a field with null leaves, a new one comes at the end, and the indent follows its place", () => {
  const { withParts } = require("./attack-classes.cjs");
  const text = withParts('  "findings": [\n    {{FINDING {"file": "path at head", "sources": null, "change": "introduced"}}}\n  ]\n{{CANDIDATE {"claim": "the hit"}}} {{READ_ONLY}} {{MARKER}} {{BUDGET}}', { MARKER: "=== M ===" });
  const finding = JSON.parse(text.slice(text.indexOf("{"), text.indexOf("\n    }") + 6));
  assert.equal(finding.file, "path at head");
  assert.equal(finding.severity, "critical | high | medium | low");
  assert.equal(Object.keys(finding).at(-1), "change");
  assert.ok(!("sources" in finding));
  assert.match(text, /^ {6}"title": "short and specific",$/m);
  assert.match(text, /^\{"id": "C-1", "claim": "the hit", "verdict": "unresolved", /m);
  assert.match(text, /Do not write files\. === M === \{\{BUDGET\}\}$/, "a value that is not given stays");
  assert.throws(() => withParts('{{READ_ONLY {"a": 1}}}'), /not a JSON part/);
});

test("each prompt file gets every placeholder filled, and each JSON example of it is valid JSON", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const { withParts } = require("./attack-classes.cjs");
  for (const dir of ["unit-review", "diff-review"]) {
    for (const name of fs.readdirSync(path.join(__dirname, dir)).filter((n) => n.endsWith(".md"))) {
      const text = withParts(fs.readFileSync(path.join(__dirname, dir, name), "utf8"), { MARKER: "=== M ===", BUDGET: 5 });
      assert.doesNotMatch(text, /\{\{[A-Z_]+/, `${dir}/${name}`);
      for (const [, json] of text.matchAll(/```json\n([\s\S]*?)\n```/g)) assert.doesNotThrow(() => JSON.parse(json), `${dir}/${name}`);
    }
  }
});

test("each shared text has one source: no fragment of a prompt part or of the candidate rules is in another file, and each data marker is in one script", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const { execFileSync } = require("node:child_process");
  const { promptParts } = require("./attack-classes.cjs");
  const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "*.md", "*.cjs"], { cwd: __dirname, encoding: "utf8" })
    .split("\n").filter((f) => f && !f.endsWith(".test.cjs") && !GENERATED.has(f) && fs.existsSync(path.join(__dirname, f)));
  // A fragment is one sentence or one JSON value of 30 or more characters.
  const fragments = (text) => new Set(text.split("\n")
    .map((l) => l.trim().replace(/^- /, "").replace(/^\{?"[a-z_]+": "?/, "").replace(/"?,?\}?$/, ""))
    .flatMap((l) => l.split(/(?<=\.)\s+/)).map((f) => f.trim()).filter((f) => f.length >= 30 && !f.includes("{{")));
  const text = Object.fromEntries(files.map((f) => [f, fs.readFileSync(path.join(__dirname, f), "utf8")]));
  const sources = { "prompt-parts.md": [...promptParts().values()].map((p) => p.text).join("\n"), "unit-review/candidate-rules.md": text["unit-review/candidate-rules.md"] };
  for (const [source, shared] of Object.entries(sources)) {
    for (const fragment of fragments(shared)) {
      const copies = files.filter((f) => f !== source && fragments(text[f]).has(fragment));
      assert.deepEqual(copies, [], `"${fragment}" of ${source} is also in ${copies.join(", ")}: use the part in its place`);
    }
  }
  // The levels of a finding in a prompt come from gate.cjs ({{SEVERITIES}}): no markdown file writes them as a list.
  assert.deepEqual(files.filter((f) => f.endsWith(".md") && /critical \| high \| medium \| low/.test(text[f])), []);
  // The data markers: each is defined in one script and is in no prompt file; the prompts have {{MARKER}}.
  const prompts = files.filter((f) => /^(unit-review|diff-review)\/[^/]+\.md$/.test(f) || f === "prompt-parts.md");
  for (const marker of ["=== REVIEW DATA ===", "=== CROSS-UNIT DATA ===", "=== LIFECYCLE DATA ===", "=== ENTRY DATA ===", "=== CHANGE DATA ===", "=== FINDINGS TO CHECK ==="]) {
    assert.deepEqual(files.filter((f) => f.endsWith(".cjs") && text[f].includes(`= "${marker}"`)).length, 1, marker);
    assert.deepEqual(prompts.filter((f) => text[f].includes(marker)), [], marker);
  }
});

test("configuration that one tenant of a shared system writes is not trusted input: one part, in each prompt that drops or refutes on trusted input", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const { candidateRules, promptPart, withParts } = require("./attack-classes.cjs");
  const rule = promptPart("TENANT_CONFIG");
  assert.match(rule, /owner who deploys this code/);
  assert.match(rule, /another tenant, the platform, or the operator/);
  assert.equal(candidateRules().split(rule).length - 1, 1, "candidate rules");
  for (const name of ["unit-review/candidate-rules.md", "unit-review/verify.md", "diff-review/verify.md", "diff-review/instructions.md"]) {
    const text = fs.readFileSync(path.join(__dirname, name), "utf8");
    assert.equal(text.split("{{TENANT_CONFIG}}").length - 1, 1, name);
    assert.ok(!text.includes(rule), `${name} holds the placeholder, not a copy`);
    assert.equal(withParts(text).split(rule).length - 1, 1, name);
  }
});

test("the broadened classes reach the packets: the ordinary bullets in every packet, and the promoted blocks in selectable sections", () => {
  const text = reviewerSection();
  for (const name of ["Values that a trusted hop sets", "Every path to the same effect", "State that outlives its request", "Plan and entitlement"]) {
    assert.equal(text.split(`- **${name}**`).length - 1, 1, name);
  }
  const sections = (file) => companionParts().get(file).sections;
  const holds = (file, section, block) => assert.ok(sections(file).find((s) => s.name === section).text.includes(`**${block}**`), `${file}: ${block}`);
  holds("CLOUD-AND-DEPLOYMENT.md", "Name and route ownership attack classes", "Registration, advertisement, and mapping origin");
  holds("CLOUD-AND-DEPLOYMENT.md", "Serverless, edge, and stateful-object attack classes", "Objects addressed by name");
  holds("CLOUD-AND-DEPLOYMENT.md", "Serverless, edge, and stateful-object attack classes", "Service-binding callee trust");
  holds("WEB-PROTOCOL-AND-AUTH.md", "MFA, passkey, and account-transition attack classes", "Device enrollment and attestation binding");
  holds("WEB-PROTOCOL-AND-AUTH.md", "Routing and body-parser agreement attack classes", "Path normalization and route-selection confusion");
});

test("a signal word can match: a camelCase word of the code also counts joined, and each section or block word is in the form of a code word", () => {
  const { codeWords, companionParts } = require("./attack-classes.cjs");
  const words = codeWords([{ path: "a.jsx", text: "el.innerHTML = x; <div dangerouslySetInnerHTML={y} /> obj.__proto__" }]);
  for (const w of ["inner", "html", "inner_html", "innerhtml", "dangerously_set_inner_html", "dangerouslysetinnerhtml", "proto"]) assert.ok(words.has(w), w);
  assert.equal(words.get("innerhtml"), 1);
  for (const [file, p] of companionParts()) {
    for (const w of [...p.sections.flatMap((s) => s.words), ...p.more.flatMap((m) => m.words || [])]) assert.match(w, /^[a-z0-9]+(_[a-z0-9]+)*$/, `${file}: ${w}`);
  }
});

test("conditional findings: one part, in the unit packet, the cross-unit prompt, and the check prompt; the finding field holds_if", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const { promptPart, withParts } = require("./attack-classes.cjs");
  const rule = promptPart("CONDITIONAL");
  assert.match(rule, /is a conditional finding/);
  assert.match(rule, /rate it one level lower/);
  for (const name of ["unit-review/instructions.md", "unit-review/cross-unit.md", "unit-review/verify.md"]) {
    const text = fs.readFileSync(path.join(__dirname, name), "utf8");
    assert.equal(text.split("{{CONDITIONAL}}").length - 1, 1, name);
    assert.ok(!text.includes(rule), `${name} holds the placeholder, not a copy`);
    assert.equal(withParts(text).split(rule).length - 1, 1, name);
  }
  assert.match(withParts("{{FINDING}}"), /"holds_if": "only for a conditional finding/);
  assert.doesNotMatch(withParts(fs.readFileSync(path.join(__dirname, "diff-review", "instructions.md"), "utf8")), /holds_if/, "diff review has no conditional findings");
});

test("the mode-flag bullet reaches code gated on a mode flag, and not code that only names an environment or a device", () => {
  const picks = (files) => companionSection(files).text.includes("**Mode flags as security gates**");
  assert.ok(picks([{ path: "src/api/routes.ts", text: "export const app = new Hono();\nif (import.meta.env.DEV) {\n  app.post('/_dev/reset', reset);\n}\n" }]), "a Vite DEV gate");
  assert.ok(picks([{ path: "server/index.js", text: "const isDev = process.env.NODE_ENV !== 'production';\nif (isDev) app.use('/debug', debugRouter);\n" }]), "an isDev gate");
  assert.ok(!picks([{ path: "Dockerfile", text: "FROM node:22\nENV NODE_ENV=production\nRUN npm ci\n" }]), "a production NODE_ENV in an image");
  assert.ok(!picks([{ path: "src/config.ts", text: "export const port = Number(process.env.PORT ?? 8080);\nexport const dbUrl = process.env.DATABASE_URL;\n" }]), "an environment loader");
  assert.ok(!picks([{ path: "pkg/usb/device.go", text: "func Open(p string) (*Device, error) { slog.Debug(\"open\", \"device\", p); return &Device{}, nil }\n" }]), "a device driver with debug logging");
});

test("the new More bullets reach their code and not look-alike code", () => {
  const has = (files, title) => companionSection(files).text.includes(`**${title}**`);
  assert.ok(has([{ path: "lib/convert.js", text: "const { exec } = require('child_process');\nexports.thumb = (input) => exec(`convert ${input} out.png`);\n" }], "Command strings passed to a shell"), "child_process.exec with a template string");
  assert.ok(!has([{ path: "src/util/regex.ts", text: "export function escape(s: string) { return s.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&'); }\nexport const raw = String.raw;\nexport const safe = (s: string) => escape(raw`${s}`);\n" }], "Output-context encoding in server templates"), "a regex utility");
  assert.ok(has([{ path: "app/views.py", text: "from django.utils.safestring import mark_safe\ndef bio(request, u):\n    return HttpResponse(mark_safe(u.bio))\n" }], "Output-context encoding in server templates"), "Django mark_safe");
  assert.ok(!has([{ path: "src/main/java/a/UserRepo.java", text: "class UserRepo { JdbcTemplate jdbcTemplate; User find(String id) { return jdbcTemplate.queryForObject(Q, UUID.fromString(id)); } }\n" }], "Template source from input"), "a JdbcTemplate repository");
  assert.ok(has([{ path: "web/app.py", text: "from flask import render_template_string\nfrom jinja2 import Template\ndef page(name):\n    return render_template_string('<h1>' + name + '</h1>')\n" }], "Template source from input"), "Flask render_template_string");
});

test("skill modules have no circular require dependencies", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const root = __dirname;
  const files = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".cjs") && !entry.name.endsWith(".test.cjs")) files.push(full);
    }
  };
  walk(root);

  const deps = new Map();
  for (const file of files) {
    const src = fs.readFileSync(file, "utf8");
    const list = [];
    for (const match of src.matchAll(/\brequire\(\s*["'](\.\.?\/[^"']+)["']\s*\)/g)) {
      const target = path.resolve(path.dirname(file), match[1]);
      if (fs.existsSync(target)) list.push(target);
    }
    deps.set(file, list);
  }

  const state = new Map();
  const stack = [];
  const cycles = [];
  const visit = (file) => {
    state.set(file, 1);
    stack.push(file);
    for (const dep of deps.get(file) || []) {
      const s = state.get(dep);
      if (s === 1) {
        const cycle = stack.slice(stack.indexOf(dep)).concat(dep).map((f) => path.relative(root, f));
        cycles.push(cycle.join(" -> "));
      } else if (!s) {
        visit(dep);
      }
    }
    stack.pop();
    state.set(file, 2);
  };
  for (const file of files) {
    if (!state.get(file)) visit(file);
  }
  assert.deepEqual(cycles, []);
});

