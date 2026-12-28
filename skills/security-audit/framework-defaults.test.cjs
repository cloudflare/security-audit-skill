const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { FRAMEWORK_LIMITS, frameworkParts, frameworkSection } = require("./framework-defaults.cjs");

const SUPERSET = "WTF_CSRF_ENABLED = True\nWTF_CSRF_EXEMPT_LIST = ['superset.views.core.log']\nSECRET_KEY = 'x'\n";

test("each section of FRAMEWORK-DEFAULTS.md has a Files: line and defaults to check", () => {
  const { intro, sections } = frameworkParts();
  assert.match(intro, /Candidate rules/);
  assert.ok(sections.length >= 9);
  for (const s of sections) assert.ok(s.files.length && s.defaults.length, s.name);
});

test("a unit with superset_config.py gets the Superset section; a plain unit gets none", () => {
  const r = frameworkSection([{ path: "docker/pythonpath/superset_config.py", text: SUPERSET }, { path: "src/app.py", text: "x = 1\n" }]);
  assert.deepEqual(r.chosen.map((c) => [c.framework, c.files]), [["Superset", ["docker/pythonpath/superset_config.py"]]]);
  assert.match(r.text, /^## Framework security defaults\n/);
  assert.match(r.text, /^### Superset\n\nConfiguration in this unit: `docker\/pythonpath\/superset_config\.py`\.$/m);
  assert.match(r.text, /WTF_CSRF_EXEMPT_LIST/);
  assert.doesNotMatch(r.text, /^(Files|Imports):/m, "the detection lines stay in the markdown file");
  assert.deepEqual(frameworkSection([{ path: "src/math.py", text: "def add(a, b):\n    return a + b\n" }]), { text: "", chosen: [] });
});

test("a repository path in the framework section is escaped inside its code span", () => {
  const r = frameworkSection([{ path: "dir/`x`\n###/superset_config.py", text: SUPERSET }]);
  assert.deepEqual(r.chosen.map((c) => c.framework), ["Superset"]);
  assert.match(r.text, /^Configuration in this unit: `dir\/\\u0060x\\u0060\\u000a\\u0023\\u0023\\u0023\/superset_config\.py`\.$/m);
  assert.doesNotMatch(r.text, /^###$/m);
});

test("a file name needs its import when the section names one: settings.py of Django, a Flask app, an Express app", () => {
  const pick = (files) => frameworkSection(files).chosen.map((c) => c.framework);
  assert.deepEqual(pick([{ path: "app/settings.py", text: "TIMEOUT = 3\n" }]), []);
  assert.deepEqual(pick([{ path: "app/settings.py", text: "INSTALLED_APPS = ['django.contrib.admin']\n" }]), ["Django"]);
  assert.deepEqual(pick([{ path: "web/__init__.py", text: "from flask import Flask\napp = Flask(__name__)\n" }]), ["Flask"]);
  assert.deepEqual(pick([{ path: "src/server.ts", text: "import express from 'express';\nconst app = express();\n" }]), ["Express"]);
  assert.deepEqual(pick([{ path: "src/routes.ts", text: "const r = express.Router();\n" }]), [], "a router file is not the app setup");
  assert.deepEqual(pick([{ path: "config/environments/production.rb", text: "Rails.application.configure do\nend\n" }]), ["Rails"]);
  assert.deepEqual(pick([{ path: "src/main/resources/application-prod.yml", text: "server:\n  port: 8080\n" }]), ["Spring Boot"]);
  assert.deepEqual(pick([{ path: "deploy/Caddyfile", text: "example.com {\n}\n" }]), ["Caddy"]);
});

test("the framework text stays within the byte cap and the framework limit", () => {
  const files = [
    { path: "superset_config.py", text: SUPERSET }, { path: "settings.py", text: "INSTALLED_APPS = []\n" },
    { path: "nginx.conf", text: "server { listen 80; server_name a; location / { proxy_pass http://b; } }\n" },
    { path: "Caddyfile", text: "a {\n}\n" }, { path: "envoy.yaml", text: "static_resources:\n  listeners: []\n" },
  ];
  const r = frameworkSection(files);
  assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.ok(r.chosen.length >= 1 && r.chosen.length <= FRAMEWORK_LIMITS.frameworks);
  assert.deepEqual(frameworkSection(files), r, "the same files give the same text");
  // A cap below one section keeps the first defaults of the first framework only.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "frameworks-"));
  const long = `# T\n\nIntro.\n\n## Big\nFiles: big.conf\n\n${Array.from({ length: 60 }, (_, i) => `- Default ${i}: ${"x".repeat(80)}`).join("\n")}\n`;
  fs.writeFileSync(path.join(dir, "FRAMEWORK-DEFAULTS.md"), long);
  const big = frameworkSection([{ path: "big.conf", text: "" }], dir);
  assert.ok(Buffer.byteLength(big.text) <= FRAMEWORK_LIMITS.bytes);
  assert.ok(big.chosen[0].defaults > 1 && big.chosen[0].defaults < 60);
});

test("a supplement comes after the frameworks and does not take their places: Vite code next to Express and nginx", () => {
  const vite = { path: "src/components/Feed.tsx", text: "export function Feed() { if (import.meta.env.DEV) console.log('feed'); return null; }\n" };
  const express = { path: "src/server.ts", text: "import express from 'express';\nconst app = express();\n" };
  const nginx = { path: "nginx.conf", text: "server { listen 80; server_name a; location / { proxy_pass http://b; } }\n" };
  const many = Array.from({ length: 4 }, (_, i) => ({ ...vite, path: `src/components/Feed${i}.tsx` }));
  const both = frameworkSection([express, ...many]);
  assert.deepEqual(both.chosen.map((c) => [c.framework, Boolean(c.supplement)]), [["Express", false], ["Vite-transformed code", true]], "four Vite files do not outrank one Express file");
  assert.ok(both.text.indexOf("### Express") < both.text.indexOf("### Vite-transformed code"), "the supplement comes last");
  const full = frameworkSection([express, nginx, ...many]);
  assert.deepEqual(full.chosen.filter((c) => !c.supplement).map((c) => c.framework), ["Express", "nginx"], "the supplement takes no place of a framework");
  for (const r of [both, full]) assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.deepEqual(frameworkSection([vite]).chosen.map((c) => c.framework), ["Vite-transformed code"], "alone, the supplement is the section");
  assert.deepEqual(frameworkSection([{ path: "src/a.ts", text: "const mode = process.env.MODE;\n" }]).chosen, [], "no Vite flag, no section");
});

test("the byte cap shortens and drops a supplement before any framework", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "frameworks-"));
  const lines = (n, w) => Array.from({ length: n }, (_, i) => `- ${w} ${i}: ${"x".repeat(90)}`).join("\n");
  fs.writeFileSync(path.join(dir, "FRAMEWORK-DEFAULTS.md"), `# T\n\nIntro.\n\n## A\nFiles: a.conf\n\n${lines(12, "A")}\n\n## B\nFiles: b.conf\n\n${lines(12, "B")}\n\n## S\nFiles: *.ts\nImports: FLAG\nKind: supplement\n\n${lines(12, "S")}\n`);
  const r = frameworkSection([{ path: "a.conf", text: "" }, { path: "b.conf", text: "" }, { path: "x.ts", text: "FLAG" }], dir);
  assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes);
  assert.deepEqual(r.chosen.filter((c) => !c.supplement).map((c) => [c.framework, c.defaults]), [["A", 12], ["B", 12]], "the frameworks keep every default");
  assert.ok(!r.chosen.some((c) => c.supplement && c.defaults === 12), "the supplement shrank or left");
  const odd = fs.mkdtempSync(path.join(os.tmpdir(), "frameworks-"));
  fs.writeFileSync(path.join(odd, "FRAMEWORK-DEFAULTS.md"), "# T\n\nIntro.\n\n## A\nFiles: a.conf\nKind: other\n\n- d\n");
  assert.throws(() => frameworkParts(odd), /A has an unknown Kind: other/);
});

test("a section without a Files: line or without a default is an error", () => {
  for (const [body, error] of [["## A\n\n- d\n", /A has no Files: line/], ["## A\nFiles: a.conf\n", /A has no default/]]) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "frameworks-"));
    fs.writeFileSync(path.join(dir, "FRAMEWORK-DEFAULTS.md"), `# T\n\nIntro.\n\n${body}`);
    assert.throws(() => frameworkParts(dir), error);
  }
});

test("the planner puts the framework section into the packet of a unit that holds the configuration, and lists it in plan.json", () => {
  const planner = require("./unit-review/plan-units.cjs");
  const plan = (files) => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), "frameworks-repo-"));
    for (const [name, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true });
      fs.writeFileSync(path.join(repo, name), text);
    }
    const out = `${repo}-plan`;
    const p = planner.build(planner.parseArgs(["--repo", repo, "--out", out]));
    return { unit: p.units[0], text: fs.readFileSync(path.join(out, p.units[0].packet), "utf8") };
  };
  const superset = plan({ "docker/superset_config.py": SUPERSET, "docker/run.py": "print(1)\n" });
  assert.deepEqual(superset.unit.frameworks.map((c) => c.framework), ["Superset"]);
  const at = superset.text.indexOf("### Superset");
  assert.ok(at > 0 && at < superset.text.indexOf("\n=== REVIEW DATA ===\n"), "the section is in the instructions, above the data");
  const plain = plan({ "lib/math.py": "def add(a, b):\n    return a + b\n" });
  assert.deepEqual(plain.unit.frameworks, []);
  assert.doesNotMatch(plain.text, /^## Framework security defaults$/m);
  assert.match(superset.text, /^## Framework security defaults$/m);
});

const WORKER = "import { WorkerEntrypoint } from 'cloudflare:workers';\nexport default { async fetch(request, env, ctx) { ctx.waitUntil(log(request)); return new Response('ok'); } };\n";
const WRANGLER = '{\n  "name": "api",\n  "main": "src/index.ts",\n  "compatibility_date": "2026-01-01",\n  "routes": [{ "pattern": "api.example.com", "custom_domain": true }]\n}\n';
const CLOUDFLARED = "tunnel: 6ff42ae2\ncredentials-file: /etc/cloudflared/6ff42ae2.json\ningress:\n  - hostname: app.example.com\n    service: http://localhost:8000\n  - service: http_status:404\n";

test("Cloudflare platform projects get their sections; a plain Node project gets none", () => {
  const pick = (files) => frameworkSection(files).chosen.map((c) => c.framework);
  assert.deepEqual(pick([{ path: "src/index.ts", text: WORKER }, { path: "wrangler.jsonc", text: WRANGLER }]), ["Cloudflare Workers (wrangler)", "Cloudflare Workers runtime"]);
  assert.deepEqual(pick([{ path: "wrangler.toml", text: 'name = "api"\nworkers_dev = true\n' }]), ["Cloudflare Workers (wrangler)"]);
  assert.deepEqual(pick([
    { path: "public/_headers", text: "/*\n  X-Frame-Options: DENY\n" }, { path: "public/_routes.json", text: '{"version":1,"include":["/*"],"exclude":["/static/*"]}\n' },
    { path: "functions/api/[id].ts", text: "export const onRequest: PagesFunction = async (context) => new Response('x');\n" },
  ]), ["Cloudflare Pages and static assets", "Cloudflare Workers runtime"]);
  assert.deepEqual(pick([{ path: "deploy/cloudflared/config.yml", text: CLOUDFLARED }]), ["cloudflared"]);
  assert.deepEqual(pick([{ path: "config.yml", text: "port: 8080\nlog: debug\n" }]), [], "a config.yml without a tunnel is not cloudflared");
  assert.deepEqual(pick([{ path: "infra/access.tf", text: 'resource "cloudflare_zero_trust_access_policy" "p" {\n  decision = "bypass"\n}\n' }]), ["Terraform (cloudflare provider)"]);
  assert.deepEqual(pick([{ path: "infra/aws.tf", text: 'resource "aws_s3_bucket" "b" {}\n' }]), []);
  assert.deepEqual(pick([{ path: "src/room.ts", text: "export class Room extends DurableObject {}\nconst stub = env.ROOM.getByName(name);\n" }]), ["Durable Objects"]);
  assert.deepEqual(pick([{ path: "src/room.ts", text: "import { DurableObject } from 'cloudflare:workers';\nexport class Room extends DurableObject {}\n" }]),
    ["Durable Objects", "Cloudflare Workers runtime"], "with the same number of files, a specific section comes before the runtime section");
  assert.deepEqual(pick([{ path: "src/chat.ts", text: "import { AIChatAgent } from 'agents/ai-chat-agent';\n" }]), ["Workers AI and AI Gateway"]);
  assert.deepEqual(pick([{ path: "src/mail.ts", text: "export default { async email(message: ForwardableEmailMessage) {} };\n" }]), ["Cloudflare Workers services"]);
  assert.deepEqual(pick([{ path: ".github/workflows/deploy.yml", text: "steps:\n  - uses: cloudflare/wrangler-action@v3\n" }]), ["Cloudflare API in CI"]);
  assert.deepEqual(pick([
    { path: "package.json", text: '{"dependencies":{"hono":"4"}}\n' }, { path: "src/server.ts", text: "import { Hono } from 'hono';\nimport { serve } from '@hono/node-server';\n" },
    { path: "src/db.ts", text: "export const query = (sql) => pool.query(sql);\n" }, { path: "config.yaml", text: "port: 3000\n" },
  ]), [], "a plain Node project");
});

test("the platform sections stay within the byte cap: two short sections fit, more leave", () => {
  const files = [
    { path: "src/index.ts", text: `${WORKER}export class Room extends DurableObject {}\nenv.AI.run('@cf/meta/llama');\n` }, { path: "wrangler.jsonc", text: WRANGLER },
    { path: "public/_headers", text: "/*\n  X-Frame-Options: DENY\n" }, { path: "cloudflared/config.yml", text: CLOUDFLARED }, { path: "main.tf", text: 'provider "cloudflare" {}\nresource "cloudflare_record" "a" {}\n' },
  ];
  const r = frameworkSection(files);
  assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.equal(r.chosen.length, FRAMEWORK_LIMITS.frameworks);
  for (const c of r.chosen) assert.ok(c.defaults >= 5, `${c.framework} keeps its defaults`);
  assert.doesNotMatch(r.text, /<!--|developers\.cloudflare\.com/, "the source comments stay in the markdown file");
});

test("the planner reviews Cloudflare configuration files as config and gives a Pages unit the Pages section", () => {
  const planner = require("./unit-review/plan-units.cjs");
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "frameworks-cf-"));
  const files = {
    "site/public/_headers": "/*\n  X-Frame-Options: DENY\n", "site/public/_redirects": "/go/* :splat 302\n",
    "site/public/_routes.json": '{"version":1,"include":["/*"],"exclude":["/static/*"]}\n', "site/wrangler.jsonc": WRANGLER,
    "tunnel/config.yml": CLOUDFLARED, "infra/main.tf": 'resource "cloudflare_record" "a" {}\n',
  };
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true });
    fs.writeFileSync(path.join(repo, name), text);
  }
  const out = `${repo}-plan`;
  const p = planner.build(planner.parseArgs(["--repo", repo, "--out", out]));
  // A .tf file is program text (kind code); the others are configuration.
  for (const name of Object.keys(files)) assert.equal((p.files[name] || {}).kind, name.endsWith(".tf") ? "code" : "config", name);
  assert.deepEqual(Object.values(p.skipped).flatMap((s) => s.files), []);
  const site = p.units.find((u) => u.frameworks.some((c) => c.framework === "Cloudflare Pages and static assets"));
  assert.ok(site, "a unit gets the Pages section");
  assert.match(fs.readFileSync(path.join(out, site.packet), "utf8"), /^### Cloudflare Pages and static assets$/m);
});

test("a platform without a section of its own gets the generic questions", () => {
  const r = frameworkSection([{ path: "web/vercel.json", text: "{}" }]);
  assert.deepEqual(r.chosen.map((c) => c.framework), ["Other serverless and static-hosting platforms"]);
  assert.match(r.text, /^- Static paths: /m);
});
