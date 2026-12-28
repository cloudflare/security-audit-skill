#!/usr/bin/env node

/**
 * Checks the reviewer's output in diff review mode, writes the reports, and sets the pipeline status.
 *
 * Usage: node gate.cjs --input <file> [options]
 *   --input <file>           reviewer output: the JSON object, text that contains it, or the
 *                            agent CLI's JSON or stream-JSON envelope
 *   --meta <file>            the --meta file from build-packet.cjs (changed lines, threat model state)
 *   --repo <dir>             checkout at head; finding locations are checked against it
 *   --fail-on <severity>     critical | high | medium | low | never (default high)
 *   --min-confidence <c>     high | medium | low (default medium)
 *   --scope <scope>          any | file | hunk: where a blocking finding must be (default any)
 *   --show-low <c>           high | medium | low: the confidence that a `low` finding needs to be
 *                            in the reports (default high)
 *   --markdown <file>        comment for the merge request
 *   --sarif <file>           SARIF 2.1.0
 *   --codequality <file>     GitLab Code Quality report
 *   --json <file>            normalised result
 *   --github-annotations     print workflow annotations to stdout
 *   --allow-partial          pass when the packet did not hold every changed line of the reviewed files (see
 *                            exit status 4). The comment still names the lines
 *   --check-packet <file>    second check, step 1: write the prompt for the checker (needs --packet)
 *   --packet <file>          the review packet from build-packet.cjs: the checker gets its threat model
 *                            and its change data. A file without the heading `## Threat model` is used whole.
 *   --check-instructions <file>  instructions for the checker (default: verify.md next to this script)
 *   --verdicts <file>        second check, step 2: the checker's output, in the input shapes of --input
 *   --help                   print this text
 *
 * Exit status: 0 pass, 1 at least one blocking finding, 2 the output is missing or malformed,
 * or a file argument cannot be read or written, 4 no finding blocks, but the --meta file says that the packet
 * did not hold every changed line of the reviewed files. A malformed output is never read as "no findings":
 * the gate then writes only the --markdown comment ("not completed") and removes a file of an earlier
 * run at the --sarif, --codequality, and --json paths. A review of part of the change is never read as a review
 * of all of it: with status 4 the gate writes all reports, and the comment says "incomplete" and names the lines.
 *
 * The second check is optional. It is two runs of the gate with the same input and the same policy options.
 * Step 1, with --check-packet: when a finding blocks, the gate writes the prompt for a second read-only agent.
 * The exit status is 3 in place of 1 when no blocking finding has the confidence `high`: run the checker for
 * status 3. The reports of step 1 show each finding as blocking. The annotations are not printed with status 3.
 * Step 2, with --verdicts: a finding blocks only when the checker confirms it and does not rate it below
 * --fail-on. A finding that the checker refutes or cannot confirm stays in the reports with the reason. A
 * finding without a verdict blocks. When the checker's output is missing or malformed, each finding blocks as
 * in step 1, and the comment says so. The id of a finding in the prompt holds its place in the list and a part
 * of its fingerprint (file, category, title): a verdict that was made for another finding matches nothing.
 *
 * A finding must have title, impact, severity, confidence, file, and line. The other text fields of
 * the schema can be empty: an incomplete description does not stop the pipeline.
 * The gate decision uses all findings. The reports show the most serious ones (at most 30).
 * `known` in the reviewer output names findings of the last audit that the reviewer saw again and did not
 * report. The gate keeps an id only when the --meta file lists it for this change. Such an entry does not block.
 * A `low` finding below --show-low is only in the --json result, under `hidden`.
 * A finding at a location that does not exist in the checkout does not block. It is in the comment and the
 * --json result, and not in the reports that bind a finding to a line (SARIF, Code Quality, annotations).
 * Code Quality severity: critical = blocker, high = critical, medium = major, low = minor.
 *
 * Text from the reviewer is data. It is length-limited and escaped before it is written to a report.
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SEVERITIES = ["low", "medium", "high", "critical"];
const CONFIDENCES = ["low", "medium", "high"];
const CHANGES = ["introduced", "reopened", "exposed"];
const SCOPES = ["any", "file", "hunk"];
const EXIT_SECOND_CHECK = 3;
const EXIT_INCOMPLETE = 4;
const KNOWN_ID = /^F-[0-9a-f]{10}(-\d{1,3})?$/;
const VERDICTS = ["confirmed", "refuted", "unclear"];
// The fields of a finding that the checker gets. The fix is not one of them: the checker decides on the defect.
const CHECK_FIELDS = ["title", "severity", "confidence", "change", "category", "file", "line", "attacker", "path", "missing_control", "impact", "threat_model_conflict"];
const CHECK_MARKER = "=== FINDINGS TO CHECK ===";
// The layout of a packet from build-packet.cjs: the reviewer's instructions, then the threat model and the change data.
const CHANGE_MARKER = "=== CHANGE DATA ===";
const PACKET_DATA_START = /^## Threat model$/m;
// The line that ends the data of a prompt that starts after `marker`.
const endMarker = (marker) => marker.replace("=== ", "=== END OF ");
const PACKET_DATA_END = endMarker(CHANGE_MARKER);
const TEXT_FIELDS = ["title", "category", "attacker", "path", "missing_control", "impact", "fix"];
const LIMITS = Object.freeze({
  inputBytes: 32 * 1024 * 1024,
  findings: 30,          // findings in the reports
  findingsRead: 300,     // findings that the gate reads; more than this is a malformed output
  fieldChars: 1200,
  titleChars: 160,
  listItems: 30,
  sourceFileBytes: 8 * 1024 * 1024,
  hunkSlack: 10,
  reasonChars: 600,      // the reason of a verdict of the second check
  evidenceChars: 200,
  coverageFiles: 30,     // files with changed lines that the packet did not hold, in the reports
  coverageRanges: 50,    // their line ranges in the comment
});

class UsageError extends Error {}
class OutputError extends Error {}

function parseArgs(argv) {
  const opts = {
    input: null, meta: null, repo: null, failOn: "high", minConfidence: "medium", scope: "any",
    showLow: "high", markdown: null, sarif: null, codequality: null, json: null, githubAnnotations: false,
    packet: null, checkPacket: null, checkInstructions: null, verdicts: null, allowPartial: false,
  };
  const takesValue = {
    "--input": "input", "--meta": "meta", "--repo": "repo", "--fail-on": "failOn", "--min-confidence": "minConfidence",
    "--scope": "scope", "--show-low": "showLow", "--markdown": "markdown", "--sarif": "sarif", "--codequality": "codequality", "--json": "json",
    "--packet": "packet", "--check-packet": "checkPacket", "--check-instructions": "checkInstructions", "--verdicts": "verdicts",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (Object.prototype.hasOwnProperty.call(takesValue, arg)) {
      if (i + 1 >= argv.length) throw new UsageError(`${arg} needs a value`);
      opts[takesValue[arg]] = argv[i += 1];
    } else if (arg === "--github-annotations") opts.githubAnnotations = true;
    else if (arg === "--allow-partial") opts.allowPartial = true;
    else if (arg === "--help" || arg === "-h") opts.help = true;
    else throw new UsageError(`unknown argument: ${arg}`);
  }
  if (opts.help) return opts;
  if (!opts.input) throw new UsageError("--input is required");
  if (opts.failOn !== "never" && !SEVERITIES.includes(opts.failOn)) throw new UsageError(`--fail-on: one of ${SEVERITIES.join(", ")}, never`);
  if (!CONFIDENCES.includes(opts.minConfidence)) throw new UsageError(`--min-confidence: one of ${CONFIDENCES.join(", ")}`);
  if (!SCOPES.includes(opts.scope)) throw new UsageError(`--scope: one of ${SCOPES.join(", ")}`);
  if (!CONFIDENCES.includes(opts.showLow)) throw new UsageError(`--show-low: one of ${CONFIDENCES.join(", ")}`);
  if (opts.checkPacket && opts.verdicts) throw new UsageError("--check-packet and --verdicts are two steps: give one of them");
  if (opts.checkPacket && !opts.packet) throw new UsageError("--check-packet needs --packet");
  return opts;
}

function tryParse(text) {
  try { return JSON.parse(text); } catch (error) { return undefined; }
}

/** A test for the result object of an agent: an object with the array `field`. */
function hasList(field) {
  return (value) => value !== null && typeof value === "object" && !Array.isArray(value) && Array.isArray(value[field]);
}

/** Finds balanced top-level JSON objects in free text. Strings and escapes are honoured. */
function embeddedObjects(text) {
  const found = [];
  let depth = 0;
  let start = -1;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"' && depth > 0) inString = true;
    else if (c === "{") { if (depth === 0) start = i; depth += 1; }
    else if (c === "}" && depth > 0) {
      depth -= 1;
      if (depth === 0) found.push(text.slice(start, i + 1));
    }
  }
  return found;
}

/** Returns the review object from any of the accepted input shapes, or throws OutputError. */
function extractReview(raw) {
  return extractObject(raw, "findings", "reviewer");
}

/** The object with the array `field` in the output of an agent (`who`), from any of the accepted input shapes. */
function extractObject(raw, field, who) {
  const wanted = hasList(field);
  const text = raw.replace(/^\uFEFF/, "").trim();
  if (!text) throw new OutputError(whyNoObject("", field, who));
  let value = tryParse(text);
  if (value === undefined && text.includes("\n")) {
    // Stream-JSON: one event per line; Copilot and OpenCode streams carry the reply in message/text events, while
    // Claude Code carries the reply in the last `result` event.
    const events = text.split("\n").map(tryParse).filter((e) => e && typeof e === "object");
    if (events.some(isCopilotEvent)) return extractObject(copilotReply(events, who), field, who);
    const result = events.filter((e) => e.type === "result").pop();
    const agyResult = events.filter((e) => e.event === "result" && e.result && typeof e.result === "object").pop();
    if (result) value = result;
    else if (agyResult) value = agyResult.result;
    else if (events.some(isOpencodeEvent)) return extractObject(opencodeReply(events, who), field, who);
  }
  if (value && typeof value === "object" && !Array.isArray(value) && isCopilotEvent(value)) return extractObject(copilotReply([value], who), field, who);
  if (value && typeof value === "object" && !Array.isArray(value) && isOpencodeEvent(value)) return extractObject(opencodeReply([value], who), field, who);
  if (value && typeof value === "object" && !Array.isArray(value) && value.event === "result" && value.result && typeof value.result === "object") value = value.result;
  if (Array.isArray(value)) value = value.filter((e) => e && e.type === "result").pop();
  // Antigravity CLI (`agy --output-format json` / `stream-json`): { conversation_id, status, response, error, structured_output }.
  const agyEnvelope = value && typeof value === "object" && !Array.isArray(value)
    && typeof value.status === "string" && ("conversation_id" in value || (!wanted(value) && ("response" in value || "error" in value)));
  if (agyEnvelope) {
    if (value.status !== "SUCCESS") throw new OutputError(`the ${who} run ended with an error (${cleanText(value.error || value.status, 80)})`);
    if (wanted(value.structured_output)) return value.structured_output;
    if (typeof value.response !== "string") throw new OutputError(`the ${who} run has no result text`);
    return extractObject(value.response, field, who);
  }
  // The envelope of the agent CLI comes before the review object: an error envelope is never a review.
  const envelope = value && typeof value === "object" && !Array.isArray(value)
    && (value.type === "result" || value.is_error === true || "structured_output" in value || (!wanted(value) && "result" in value));
  if (envelope) {
    if (value.stop_reason === "refusal") throw new OutputError(`the ${who} declined the task (refusal: the safety classifier of the provider stopped the reply)`);
    if (value.is_error) throw new OutputError(`the ${who} run ended with an error (${cleanText(value.subtype || value.api_error_status || "unknown", 80)})`);
    if (wanted(value) && !("result" in value) && !("structured_output" in value)) return value;
    if (wanted(value.structured_output)) return value.structured_output;
    if (wanted(value.result)) return value.result;
    if (typeof value.result !== "string") throw new OutputError(`the ${who} run has no result text`);
    return extractObject(value.result, field, who);
  }
  if (wanted(value)) return value;
  // Some harnesses wrap the reply of a subagent in an object of their own, with the result as a JSON string in one
  // field (for example {summary, files, report: "{\"findings\": ...}"}). Take it when the fields that hold one agree.
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const inner = Object.entries(value).filter(([, v]) => typeof v === "string" && v.includes(`"${field}"`)).map(([k, v]) => [k, tryParse(v)]).filter(([, v]) => wanted(v));
    // The same object in two fields (a summary and a report) is one result; when they differ, the field that names
    // the result wins.
    if (inner.length && inner.every(([, x]) => JSON.stringify(x) === JSON.stringify(inner[0][1]))) return inner[0][1];
    const named = inner.filter(([k]) => /^(result|report|output|answer|final)$/i.test(k));
    if (named.length === 1) return named[0][1];
  }
  const candidates = embeddedObjects(text).map(tryParse).filter(wanted);
  if (candidates.length === 1) return candidates[0];
  if (candidates.length > 1) throw new OutputError(`the ${who} output holds more than one result object`);
  throw new OutputError(whyNoObject(text, field, who));
}

// Text of a model that declined the task. A safety classifier of the provider can also return such text or nothing.
const REFUSAL = /\b(I can(?:not|'t|’t) (?:help|assist|comply|do (?:that|this)|provide|continue)|I(?:'m| am) (?:not able|unable) to|I won(?:'t|’t) (?:help|be able)|I will not|unable to (?:help|assist|comply)|(?:against|violates?) (?:my|our|the) (?:usage )?(?:policy|policies|guidelines)|I must decline|I(?:'m| am) declining)/i;

/** Why a reply holds no result object: empty, declined, cut off, or other text. The words are stable for counting. */
function whyNoObject(text, field, who) {
  const t = String(text || "").trim();
  if (!t) return `the ${who} output is empty (a time limit, a provider error, or a safety classifier of the provider)`;
  if (REFUSAL.test(t) && !t.includes(`"${field}"`)) return `the ${who} declined the task (refusal: the model or a safety classifier of the provider): ${cleanText(t, 120)}`;
  if (t.includes(`"${field}"`)) return `the ${who} output has a \`${field}\` object that is cut off or not valid JSON (an output limit or a format error)`;
  return `the ${who} output holds no JSON object with a \`${field}\` array`;
}

// The array of the result object of each kind of prompt: reviewers and pass agents (findings), checkers (verdicts),
// cross-unit agents (resolutions), lifecycle and entry-point inventories (families, entries), and the six-phase
// hunters (units) and coverage critics (missing_units) of HUNTING.md.
const RESULT_FIELDS = ["findings", "verdicts", "resolutions", "families", "entries", "units", "missing_units"];

// A result object is never an event, even when it has these fields.
function wantedAny(e) {
  return RESULT_FIELDS.some((f) => Array.isArray(e[f]));
}

// Only Copilot event names identify its JSONL stream, not arbitrary dotted metadata from other CLIs.
function isCopilotEvent(e) {
  if (typeof e.type !== "string" || wantedAny(e)) return false;
  if (["assistant.message", "assistant.message_delta", "session.error", "tool.execution_start", "tool.execution_complete"].includes(e.type)
    && e.data !== null && typeof e.data === "object" && !Array.isArray(e.data)) return true;
  if (e.type === "abort" && e.data !== null && typeof e.data === "object" && typeof e.data.reason === "string") return true;
  return e.type === "result" && typeof e.sessionId === "string" && typeof e.exitCode === "number" && !("result" in e) && !("structured_output" in e);
}

/**
 * The final reply in a GitHub Copilot CLI JSONL event stream: the last root turn's `assistant.message` (or
 * accumulated `assistant.message_delta` chunks when no full message event is present). The run must
 * finish without a `session.error`, `abort`, or non-zero exit code.
 */
function copilotReply(events, who, { exitCode } = {}) {
  const root = events.filter((e) => !e.agentId);
  const error = root.find((e) => e.type === "session.error");
  if (error) {
    const d = (error.data && typeof error.data === "object") ? error.data : {};
    const code = d.errorCode || d.errorType || "";
    const msg = d.message || "";
    if (d.errorType === "policy" || /content.?filter|refus|cyber_policy|policy_violation/i.test(`${code} ${msg}`)) {
      throw new OutputError(`the ${who} declined the task (refusal: the safety classifier of the provider stopped the reply)`);
    }
    throw new OutputError(`the ${who} run ended with an error (${cleanText(code || msg || "unknown", 80)})`);
  }
  const aborted = root.find((e) => e.type === "abort");
  if (aborted) throw new OutputError(`the ${who} run did not finish (aborted: ${cleanText((aborted.data && aborted.data.reason) || "unknown", 40)})`);
  if (exitCode === "killed" || exitCode === null) throw new OutputError(`the ${who} run did not finish (killed)`);
  const result = root.findLast((e) => e.type === "result" && typeof e.exitCode === "number");
  // A launcher can fail after Copilot has already printed a successful result.
  const status = exitCode || result?.exitCode;
  if (status) throw new OutputError(`the ${who} run did not finish (exit ${cleanText(status, 20)})`);
  const start = root.findLastIndex((e) => e.type === "assistant.turn_start" || e.type === "tool.execution_start");
  const turn = root.slice(start + 1);
  const replyAt = turn.findLastIndex((e) => e.type === "assistant.message" || e.type === "assistant.message_delta");
  const reply = turn[replyAt];
  const tail = turn.slice(replyAt + 1);
  const finished = tail.some((e) => e === result || e.type === "assistant.idle" || e.type === "session.idle");
  if (!finished && (reply?.data?.toolRequests?.length || !tail.some((e) => e.type === "assistant.turn_end"))) {
    throw new OutputError(`the ${who} run did not finish`);
  }
  const id = reply?.data?.messageId;
  const full = turn.findLast((e) => e.type === "assistant.message" && (e === reply || (id && e.data?.messageId === id)));
  if (typeof full?.data?.content === "string" && full.data.content) {
    if (full.data.apiCallId && full.data.chunkCount > 1) {
      return turn.filter((e) => e.type === "assistant.message" && e.data?.apiCallId === full.data.apiCallId).map((e) => e.data.content).join("");
    }
    return full.data.content;
  }
  const text = turn.filter((e) => e.type === "assistant.message_delta" && e.data?.messageId === id && typeof e.data?.deltaContent === "string")
    .map((e) => e.data.deltaContent).join("");
  if (text) return text;
  throw new OutputError(`the ${who} run has no result text`);
}

// An event of `opencode run --format json`: { type, sessionID, part }.
function isOpencodeEvent(e) {
  return typeof e.type === "string" && typeof e.sessionID === "string" && !wantedAny(e) && (e.part === undefined || (e.part !== null && typeof e.part === "object"));
}

/**
 * The final reply in an opencode event stream: the text of the last message that has text. The run must end with a
 * step that the model stopped (reason `stop`); a run that ended with an error, a time limit, or a pending tool call is
 * not a reply. opencode 2.x does not print the `step_finish` of the last step: a text after the last `step_finish` is
 * the reply, unless the caller gives an exit status (`exitCode`) that is not 0.
 */
function opencodeReply(events, who, { exitCode } = {}) {
  const error = events.find((e) => e.type === "error");
  if (error) throw new OutputError(`the ${who} run ended with an error (${cleanText((error.error && (error.error.name || error.error.message)) || "unknown", 80)})`);
  const finish = events.filter((e) => e.type === "step_finish").pop();
  if (finish && finish.part && /content.?filter|refus/i.test(String(finish.part.reason))) throw new OutputError(`the ${who} declined the task (refusal: the safety classifier of the provider stopped the reply)`);
  const textAfterFinish = events.map((e) => e.type === "text").lastIndexOf(true) > events.indexOf(finish);
  if (textAfterFinish && exitCode !== undefined && exitCode !== 0) throw new OutputError(`the ${who} run did not finish (exit ${cleanText(exitCode, 20)})`);
  if (!textAfterFinish && (!finish || !finish.part || finish.part.reason !== "stop")) throw new OutputError(`the ${who} run did not finish (last step: ${cleanText(finish ? finish.part.reason : "none", 40)})`);
  const texts = events.filter((e) => e.type === "text" && e.part && typeof e.part.text === "string");
  if (!texts.length) throw new OutputError(`the ${who} run has no result text`);
  const last = texts[texts.length - 1].part.messageID;
  return texts.filter((e) => e.part.messageID === last).map((e) => e.part.text).join("");
}

// Characters that a report must not carry: control characters, soft hyphen, zero-width and
// bidirectional controls, and the Unicode tag block (text that a person does not see).
const INVISIBLE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB\u{E0000}-\u{E007F}]/gu;

function cleanText(value, max) {
  return String(value).replace(INVISIBLE, "").replace(/\s+/g, " ").trim().slice(0, max);
}

function normaliseFinding(input, index, errors) {
  const where = `findings[${index}]`;
  if (input === null || typeof input !== "object" || Array.isArray(input)) { errors.push(`${where}: not an object`); return null; }
  const finding = {};
  for (const field of TEXT_FIELDS) {
    if (typeof input[field] !== "string" || !input[field].trim()) {
      if (field === "title" || field === "impact") errors.push(`${where}.${field}: required text`);
      finding[field] = "";
    } else finding[field] = cleanText(input[field], field === "title" ? LIMITS.titleChars : LIMITS.fieldChars);
  }
  finding.category = finding.category.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "uncategorised";
  const severity = typeof input.severity === "string" ? input.severity.trim().toLowerCase() : "";
  if (!SEVERITIES.includes(severity)) errors.push(`${where}.severity: one of ${SEVERITIES.join(", ")}`);
  finding.severity = severity;
  const confidence = typeof input.confidence === "string" ? input.confidence.trim().toLowerCase() : "";
  if (!CONFIDENCES.includes(confidence)) errors.push(`${where}.confidence: one of ${CONFIDENCES.join(", ")}`);
  finding.confidence = confidence;
  const change = typeof input.change === "string" ? input.change.trim().toLowerCase() : "";
  finding.change = CHANGES.includes(change) ? change : "introduced";
  if (typeof input.file !== "string" || !input.file.trim()) errors.push(`${where}.file: required path`);
  finding.file = typeof input.file === "string" ? cleanText(input.file, 400).replace(/^\.\//, "") : "";
  const line = typeof input.line === "string" && /^\d+$/.test(input.line.trim()) ? Number(input.line) : input.line;
  if (!Number.isInteger(line) || line < 1) errors.push(`${where}.line: positive integer`);
  finding.line = line;
  if (typeof input.cwe === "string" && /^CWE-\d{1,5}$/i.test(input.cwe.trim())) finding.cwe = input.cwe.trim().toUpperCase();
  if (Array.isArray(input.threat_model_refs)) {
    finding.threat_model_refs = input.threat_model_refs.filter((r) => typeof r === "string" && /^[A-Za-z]{1,3}\d{1,3}$/.test(r.trim()))
      .map((r) => r.trim()).slice(0, 12);
  }
  if (typeof input.threat_model_conflict === "string" && input.threat_model_conflict.trim()) {
    finding.threat_model_conflict = cleanText(input.threat_model_conflict, LIMITS.fieldChars);
  }
  // The repository already records the defect (a TODO, a ticket id, a known-issues list): the finding stays, labelled.
  if (typeof input.tracked === "string" && input.tracked.trim()) finding.tracked = cleanText(input.tracked, 300);
  // A conditional finding (prompt part CONDITIONAL): the fact outside the code under review under which it holds.
  if (typeof input.holds_if === "string" && input.holds_if.trim()) finding.holds_if = cleanText(input.holds_if, LIMITS.fieldChars);
  return finding;
}

function textList(value, name, errors) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) { errors.push(`${name}: array of text`); return []; }
  return value.filter((v) => typeof v === "string" && v.trim()).slice(0, LIMITS.listItems).map((v) => cleanText(v, 400));
}

function normaliseReview(review) {
  const errors = [];
  if (review.findings.length > LIMITS.findingsRead) throw new OutputError(`the reviewer output holds ${review.findings.length} findings (limit ${LIMITS.findingsRead})`);
  const findings = review.findings.map((f, i) => normaliseFinding(f, i, errors));
  const result = {
    findings: findings.filter(Boolean),
    not_reviewed: textList(review.not_reviewed, "not_reviewed", errors),
    threat_model_updates: textList(review.threat_model_updates, "threat_model_updates", errors),
    notes: typeof review.notes === "string" ? cleanText(review.notes, 1500) : "",
    known: [...new Set(textList(review.known, "known", errors))],
    dropped: 0,
  };
  if (errors.length > 0) throw new OutputError(`the reviewer output does not match the contract:\n  ${errors.slice(0, 20).join("\n  ")}`);
  return result;
}

/** Resolves a reported path inside the checkout. Returns null when it leaves the checkout or is not a file. */
function resolveInRepo(repo, file) {
  if (!file || path.isAbsolute(file) || file.split(/[\\/]/).includes("..")) return null;
  let root;
  let real;
  try {
    root = fs.realpathSync(repo);
    real = fs.realpathSync(path.join(root, file));
  } catch (error) { return null; }
  if (real !== root && !real.startsWith(root + path.sep)) return null;
  try { return fs.statSync(real).isFile() ? real : null; } catch (error) { return null; }
}

/**
 * Resolves a reported path in a dependency source or context directory: a path relative to one, a path that starts
 * with the name of one (`<name>/<path>`, as the cross-unit pass cites a context repository), or an absolute path in
 * one. Returns { real, dir } or null.
 */
function resolveInSources(sources, file) {
  if (!file) return null;
  for (const dir of sources || []) {
    let root;
    try { root = fs.realpathSync(dir); } catch (error) { continue; }
    const name = path.basename(root);
    let abs = file;
    if (path.isAbsolute(file)) { try { abs = fs.realpathSync(file); } catch (error) { abs = file; } }
    const tries = path.isAbsolute(file) ? [path.relative(root, abs)] : [file, file.startsWith(`${name}/`) ? file.slice(name.length + 1) : null];
    for (const rel of tries) {
      const real = rel ? resolveInRepo(root, rel) : null;
      if (real) return { real, dir: root };
    }
  }
  return null;
}

function countLines(file) {
  const stat = fs.statSync(file);
  if (stat.size > LIMITS.sourceFileBytes) return Infinity;
  const data = fs.readFileSync(file);
  let lines = 0;
  for (let i = 0; i < data.length; i += 1) if (data[i] === 10) lines += 1;
  if (data.length > 0 && data[data.length - 1] !== 10) lines += 1;
  return lines;
}

// A `file:line` or `file:line-line` reference in free text. It starts a token: a URL or a member chain is not one.
const PATH_REF = /(?<![\w./:@$-])((?:[\w.-]+\/)*[\w-][\w.-]*\.[A-Za-z][A-Za-z0-9]{0,9}):(\d+)(?:\s*[-–]\s*(\d+))?/g;
// An identifier in backticks: `checkAuth`, `orgKnocks.recordDecision`, `Foo::bar()`. The last name is searched.
const BACKTICK_IDENT = /`([A-Za-z_$][\w$]*(?:(?:\.|::|->)[A-Za-z_$][\w$]*)*)(?:\(\))?`/g;
const NOT_IDENT = new Set(["true", "false", "null", "nil", "none", "undefined", "this", "self"]);
const IDENT_WINDOW = 40;
const REPO_INDEX_FILES = 200000;
const repoIndexes = new Map();

/** The files of a checkout by base name, and their extensions. `links` has the base name of each link. Symbolic links and .git/node_modules are not read. `complete` is false when the limit stopped the walk, or a directory cannot be read. */
function repoIndex(root) {
  if (repoIndexes.has(root)) return repoIndexes.get(root);
  const byName = new Map();
  const extensions = new Set();
  const stack = [""];
  let count = 0;
  const links = [];
  let partial = false;
  while (stack.length && count < REPO_INDEX_FILES) {
    const rel = stack.pop();
    let entries;
    try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch (error) { partial = true; continue; }
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { if (e.name !== ".git" && e.name !== "node_modules") stack.push(child); continue; }
      if (!e.isFile()) { links.push(e.name); continue; }
      count += 1;
      if (!byName.has(e.name)) byName.set(e.name, []);
      byName.get(e.name).push(child);
      extensions.add(path.extname(e.name).toLowerCase());
    }
  }
  const index = { byName, extensions, links, complete: !stack.length && !partial };
  repoIndexes.set(root, index);
  return index;
}

/** True when a citation of `name` can mean the file `base`: the same name, also after a version (`1_`, `V2__`, `2026_01_01_`). */
const canMean = (base, name) => base.endsWith(name) && /^(v?\d[\d_.-]*)?$/i.test(base.slice(0, -name.length));

/**
 * The path in the checkout for a cited `file` that is the name of an SQL migration without its timestamp: `init.sql`,
 * or `db/migrations/init.sql`, for `db/migrations/20260101000000_init.sql`. Returns `file` unchanged when that is not
 * sure: `file` is in the checkout or in `sources`; the checkout does not have exactly one file that the name can mean,
 * or that one is not `migrations/<digits>_<name>`; a link, or a file of `sources`, can have that name; or a directory
 * cannot be read or is too large for the index.
 * Each script calls it when it reads a citation, before it compares files (scope, sameDefect, fingerprint).
 */
function migrationPath(repo, file, sources = []) {
  if (!/\.sql$/i.test(file) || resolveInRepo(repo, file) || resolveInSources(sources, file)) return file;
  let indexes;
  try { indexes = [repo, ...sources].map((dir) => repoIndex(fs.realpathSync(dir))); } catch (error) { return file; }
  const cited = path.posix.normalize(file);
  const name = path.posix.basename(cited);
  const dir = path.posix.dirname(cited);
  if (indexes.some((index) => !index.complete || index.links.some((base) => canMean(base, name)))) return file;
  const [own, ...others] = indexes.map((index) => [...index.byName].filter(([base]) => canMean(base, name)).flatMap(([, rels]) => rels));
  if (others.some((rels) => rels.length)) return file;
  const same = own.filter((rel) => path.posix.dirname(rel) === dir);
  const found = same.length ? same : own.filter((rel) => dir === "." || path.posix.dirname(rel).endsWith(`/${dir}`));
  return found.length === 1 && /(^|\/)migrations\/\d+_$/.test(found[0].slice(0, -name.length)) ? found[0] : file;
}

/**
 * Checks the locations that a finding cites against the checkout, with no model: `file` must be a file in the
 * checkout (a symbolic link must not leave it), `line` must be in it, and each `file:line` reference in `path`
 * must name a file of the checkout and a line in it. A reference can be a base name or the end of a path
 * (`handler.ts:273`): it holds when one file of that name has the line. A token whose extension no file of the
 * checkout has is not a reference (`api.example.com:443`). Both can be the name of a migration without its timestamp
 * (migrationPath). An identifier in backticks in `title` or `path` must be
 * in the cited file within IDENT_WINDOW lines of the cited line, or near a `path` reference; else it is a soft problem.
 * `sources` are dependency source and context directories: a file that is not in the checkout but is in one of them
 * is not a bad location. Its status is "dependency", with `source` the directory; its line is checked in that file.
 * Returns { status: "ok" | "soft" | "dependency" | "bad", problems: [text], source? }.
 */
function checkLocation(repo, finding, sources = []) {
  const problems = [];
  let bad = false;
  const fail = (text) => { bad = true; problems.push(text); };
  const cited = String(finding.file || "");
  const file = finding.location === "in-context" ? cited : migrationPath(repo, cited, sources);
  const inRepo = resolveInRepo(repo, file) || resolveInRepo(repo, file.replace(/^[ab]\//, ""));
  const dep = inRepo ? null : resolveInSources(sources, file);
  const real = inRepo || (dep && dep.real);
  const contents = new Map();
  const linesOf = (f) => {
    if (!contents.has(f)) {
      let text = null;
      try { if (fs.statSync(f).size <= LIMITS.sourceFileBytes) text = fs.readFileSync(f, "utf8").split("\n"); } catch (error) { text = null; }
      contents.set(f, text);
    }
    return contents.get(f);
  };
  const near = [];
  if (!real) fail(`no such file in the checkout: ${cleanText(file, 200)}`);
  else if (!Number.isInteger(finding.line) || finding.line < 1) fail("the line is not a positive integer");
  else {
    const count = countLines(real);
    if (finding.line > count) fail(`line ${finding.line} is past the end of ${cleanText(file, 200)} (${count} lines)`);
    else near.push([real, finding.line]);
  }
  let root = null;
  try { root = fs.realpathSync(repo); } catch (error) { root = null; }
  const text = String(finding.path || "");
  const seen = new Set();
  for (const m of root ? text.matchAll(PATH_REF) : []) {
    const ref = m[1].replace(/^\.\//, "");
    const first = Number(m[2]);
    const last = m[3] ? Math.max(first, Number(m[3])) : first;
    const label = `${ref}:${m[2]}${m[3] ? `-${m[3]}` : ""}`;
    if (seen.has(label)) continue;
    seen.add(label);
    const index = repoIndex(root);
    const candidates = new Set();
    const direct = [ref, ref.replace(/^[ab]\//, "")];
    if (file) direct.push(path.posix.normalize(path.posix.join(path.posix.dirname(file), ref)));
    for (const d of direct) { const r = resolveInRepo(repo, d); if (r) candidates.add(r); }
    for (const rel of index.byName.get(path.posix.basename(ref)) || []) {
      if (rel === ref || rel.endsWith(`/${ref}`)) { const r = resolveInRepo(repo, rel); if (r) candidates.add(r); }
    }
    for (const d of candidates.size ? [] : [ref, dep && path.join(path.dirname(path.relative(dep.dir, dep.real)), ref)]) {
      const r = d && resolveInSources(dep ? [dep.dir, ...sources] : sources, d);
      if (r) candidates.add(r.real);
    }
    const migration = candidates.size ? null : resolveInRepo(repo, migrationPath(repo, ref, sources));
    if (migration) candidates.add(migration);
    if (!candidates.size && !index.extensions.has(path.extname(ref).toLowerCase())) continue;
    if (!candidates.size) { fail(`path reference ${cleanText(label, 200)}: no such file in the checkout`); continue; }
    const fits = [...candidates].filter((c) => first >= 1 && last <= countLines(c));
    if (!fits.length) { fail(`path reference ${cleanText(label, 200)}: the line is past the end of the file`); continue; }
    for (const c of fits) near.push([c, first, last]);
  }
  const idents = new Set();
  for (const field of [finding.title, finding.path]) {
    for (const m of String(field || "").matchAll(BACKTICK_IDENT)) {
      const name = m[1].split(/\.|::|->/).pop();
      if (name.length >= 3 && !NOT_IDENT.has(name.toLowerCase())) idents.add(name);
    }
  }
  if (near.length) {
    for (const name of idents) {
      const pattern = new RegExp(`(?<![\\w$])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w$])`);
      const found = near.some(([f, from, to = from]) => {
        const lines = linesOf(f);
        return lines && lines.slice(Math.max(0, from - 1 - IDENT_WINDOW), to + IDENT_WINDOW).some((l) => pattern.test(l));
      });
      if (!found) problems.push(`identifier \`${name}\` not near the cited line`);
    }
  }
  if (dep && !bad) return { status: "dependency", problems: [`in dependency source: ${cleanText(dep.dir, 300)}`, ...problems], source: dep.dir };
  return { status: bad ? "bad" : problems.length ? "soft" : "ok", problems };
}

function locate(finding, opts, meta) {
  // The diff shows paths as a/<path> and b/<path>; accept a path that kept the prefix.
  const stripped = finding.file.replace(/^[ab]\//, "");
  if (stripped !== finding.file) {
    const known = (file) => Boolean((meta && Array.isArray(meta.files) && meta.files.some((f) => f.path === file))
      || (opts.repo && resolveInRepo(opts.repo, file)));
    if (!known(finding.file) && known(stripped)) finding.file = stripped;
  }
  // The citation can mean a file that the change deletes or moves: that path is not at head. A new number is no move.
  const matches = (p) => typeof p === "string" && canMean(path.posix.basename(p), path.posix.basename(finding.file));
  const atHead = (p) => Boolean(resolveInRepo(opts.repo, p));
  const deleted = (f) => !(matches(f.path) && atHead(f.path)) && [f.path, f.old_path].some((p) => matches(p) && !atHead(p));
  if (opts.repo && !(meta && Array.isArray(meta.files) && meta.files.some(deleted))) finding.file = migrationPath(opts.repo, finding.file);
  finding.location = "unchecked";
  if (opts.repo) {
    const real = resolveInRepo(opts.repo, finding.file);
    if (!real) finding.location = "no-such-file";
    else finding.location = finding.line <= countLines(real) ? "ok" : "line-out-of-range";
  }
  finding.in_diff = "unknown";
  if (meta && Array.isArray(meta.files)) {
    const entry = meta.files.find((f) => f.path === finding.file);
    if (!entry) finding.in_diff = "outside";
    else {
      const near = (entry.ranges || []).some(([s, e]) => finding.line >= s - LIMITS.hunkSlack && finding.line <= e + LIMITS.hunkSlack);
      finding.in_diff = near ? "hunk" : "file";
    }
  }
}

/**
 * Removes a finding that a reviewer gave two times: the same file, category, and title on lines near each other.
 * A blocking finding is kept before one that does not block.
 * Two findings with different titles stay, also at one line: a reviewer that gives two findings for one place usually found two defects.
 */
function dedupe(findings) {
  const rank = (f) => (f.blocking ? 100 : 0) + SEVERITIES.indexOf(f.severity) * 10 + CONFIDENCES.indexOf(f.confidence);
  const kept = [];
  for (const finding of [...findings].sort((a, b) => rank(b) - rank(a))) {
    const twin = kept.find((k) => k.file === finding.file && k.category === finding.category && Math.abs(k.line - finding.line) <= 5
      && k.title.toLowerCase() === finding.title.toLowerCase());
    if (!twin) kept.push(finding);
  }
  return kept;
}

function decide(findings, opts) {
  for (const f of findings) {
    const reasons = [];
    if (opts.failOn === "never") reasons.push("gate off");
    else if (SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(opts.failOn)) reasons.push(`severity below ${opts.failOn}`);
    if (CONFIDENCES.indexOf(f.confidence) < CONFIDENCES.indexOf(opts.minConfidence)) reasons.push(`confidence below ${opts.minConfidence}`);
    if (f.location === "no-such-file" || f.location === "line-out-of-range") reasons.push("the location does not exist at head");
    if (opts.scope !== "any" && f.in_diff !== "unknown") {
      if (f.in_diff === "outside") reasons.push("outside the changed files");
      else if (opts.scope === "hunk" && f.in_diff === "file") reasons.push("outside the changed lines");
    }
    f.blocking = reasons.length === 0;
    if (!f.blocking) f.not_blocking_because = reasons;
  }
}

function fingerprint(f) {
  return crypto.createHash("sha256").update(`${f.file}\n${f.category}\n${f.title.toLowerCase()}`).digest("hex").slice(0, 32);
}

/**
 * The verdicts of the second check by finding id: { byId }, or { error } when the output is not usable.
 * A row without a known verdict is ignored, and so are two rows for one id: that finding then has no verdict.
 * `opts.verdicts` is the list of known verdicts (default VERDICTS). `opts.fields` lists more text fields to keep,
 * and `opts.radius` the values of `blast_radius` to keep (unit review); a field that is empty or unknown is left out.
 */
function readVerdicts(raw, opts = {}) {
  const known = opts.verdicts || VERDICTS;
  let rows;
  try { rows = extractObject(raw, "verdicts", "checker").verdicts; } catch (error) {
    if (error instanceof OutputError) return { error: error.message };
    throw error;
  }
  const byId = new Map();
  for (const row of rows.slice(0, LIMITS.findingsRead)) {
    if (row === null || typeof row !== "object" || typeof row.id !== "string") continue;
    const verdict = typeof row.verdict === "string" ? row.verdict.trim().toLowerCase().replace(/[\s_]+/g, "-") : "";
    if (!known.includes(verdict)) continue;
    const id = row.id.trim().toLowerCase();
    if (byId.has(id)) { byId.set(id, null); continue; }
    const severity = typeof row.severity === "string" ? row.severity.trim().toLowerCase() : "";
    const entry = {
      verdict, severity: SEVERITIES.includes(severity) ? severity : null,
      reason: typeof row.reason === "string" ? cleanText(row.reason, LIMITS.reasonChars) : "",
      evidence: typeof row.evidence === "string" ? cleanText(row.evidence, LIMITS.evidenceChars) : "",
    };
    for (const k of opts.fields || []) if (typeof row[k] === "string" && row[k].trim()) entry[k] = cleanText(row[k], LIMITS.reasonChars);
    const radius = typeof row.blast_radius === "string" ? row.blast_radius.trim().toLowerCase().replace(/[\s_]+/g, "-") : "";
    if ((opts.radius || []).includes(radius)) entry.blast_radius = radius;
    byId.set(id, entry);
  }
  return { byId };
}

/**
 * Applies the verdicts to the findings that went to the second check. Only a verdict can remove a block:
 * a finding without one blocks as before. Returns the counts for the summary.
 */
function applyVerdicts(findings, check, opts) {
  const counts = { checked: 0, confirmed: 0, refuted: 0, unclear: 0, missing: 0 };
  for (const f of findings.filter((x) => x.check_id)) {
    counts.checked += 1;
    const row = check.byId ? check.byId.get(f.check_id.toLowerCase()) : null;
    if (!row) { counts.missing += 1; continue; }
    counts[row.verdict] += 1;
    f.check = row;
    const reason = row.verdict === "refuted" ? "the second check refuted it"
      : row.verdict === "unclear" ? "the second check did not confirm it"
        : row.severity && SEVERITIES.indexOf(row.severity) < SEVERITIES.indexOf(opts.failOn) ? `the second check rates it ${row.severity}, below ${opts.failOn}` : null;
    if (reason) { f.blocking = false; f.not_blocking_because = [reason]; }
  }
  return check.error && counts.checked > 0 ? { ...counts, error: cleanText(check.error, 200) } : counts;
}

/** The threat model and the change data of a review packet, without the reviewer's instructions. */
function packetData(packet) {
  const start = packet.search(PACKET_DATA_START);
  const data = start >= 0 ? packet.slice(start) : packet;
  const end = data.lastIndexOf(PACKET_DATA_END);
  return (end >= 0 ? data.slice(0, end + PACKET_DATA_END.length) : data).trim();
}

/** The prompt for the checker: its instructions, then the findings to check and the data of the change. */
function renderCheckPacket(result, instructions, packet) {
  const rows = result.findings.filter((f) => f.check_id)
    .map((f) => ({ id: f.check_id, ...Object.fromEntries(CHECK_FIELDS.filter((k) => f[k] !== undefined && f[k] !== "").map((k) => [k, f[k]])) }));
  // The prompt parts (prompt-parts.md); loaded here, because attack-classes.cjs loads this file.
  const text = require("../attack-classes.cjs").withParts(instructions.trim(), { MARKER: CHECK_MARKER }, path.join(__dirname, ".."));
  return `${text}\n\n${CHECK_MARKER}\n\n${JSON.stringify(rows, null, 1)}\n\n${packetData(packet)}\n\nCheck the findings now. Reply with the JSON object only.\n`;
}

// Markdown for a merge-request comment. Reviewer text cannot add markup, links, or mentions.
// A zero-width space breaks each form that a renderer turns into a link (scheme://, www., mailto:) or a mention.
// The entities that an agent or a driver can write for these characters: text is escaped one time, so an entity in the
// input is read as its character first (a `-&gt;` of a reply shows as `->`, not as `&amp;gt;`).
const ENTITIES = Object.freeze({ lt: "<", gt: ">", amp: "&", quot: '"' });

function md(text) {
  return String(text)
    .replace(/&(lt|gt|amp|quot);/g, (_, name) => ENTITIES[name])
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/([\\`*_[\]()!|#~])/g, "\\$1")
    .replace(/@/g, "@\u200b")
    .replace(/\b([a-z][a-z0-9+.-]*):\/\//gi, "$1:\u200b//")
    .replace(/\b(mailto|xmpp|tel):/gi, "$1:\u200b")
    .replace(/\bwww\./gi, "www\u200b.");
}

// A path or name as inline code: one line, and no backtick that ends the code span.
function code(text) {
  return `\`${cleanText(text, 400).replace(/`/g, "'")}\``;
}

const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const isRange = (r) => Array.isArray(r) && r.length === 2 && r.every((n) => Number.isSafeInteger(n) && n > 0) && r[0] <= r[1];

/**
 * The changed lines of the reviewed files that the packet did not hold, from the --meta file of build-packet.cjs.
 * Null when the meta file has neither a list of files nor `coverage`. A meta file of an earlier builder has no
 * `missing_lines`: a reviewed file in it that is `partial`, or `listed` with changed lines, misses lines whose
 * count is not known. The reports hold at most LIMITS.coverageRanges ranges of a file, and `ranges_total`.
 */
function packetCoverage(meta) {
  if (!meta || typeof meta !== "object") return null;
  const declared = meta.coverage !== null && typeof meta.coverage === "object" && meta.coverage.complete === false;
  if (!Array.isArray(meta.files)) return declared ? { complete: false, missing_files: 0, missing_lines: 0, files: [] } : null;
  const files = [];
  for (const f of meta.files) {
    if (f === null || typeof f !== "object" || f.role !== "review" || typeof f.path !== "string") continue;
    const changed = (isCount(f.added) ? f.added : 0) + (isCount(f.deleted) ? f.deleted : 0);
    const lines = isCount(f.missing_lines) ? f.missing_lines
      : f.included === "partial" || (f.included === "listed" && changed > 0) ? null : 0;
    if (lines === 0) continue;
    const ranges = lines !== null && Array.isArray(f.missing) ? f.missing.filter(isRange) : [];
    files.push({ path: f.path.slice(0, 400), lines, ranges: ranges.slice(0, LIMITS.coverageRanges), ranges_total: ranges.length });
  }
  return {
    complete: files.length === 0 && !declared, missing_files: files.length,
    missing_lines: files.reduce((n, f) => n + (f.lines || 0), 0), files: files.slice(0, LIMITS.coverageFiles),
  };
}

/** The part of the comment that names the changed lines that the packet did not hold. */
function coverageNotes(coverage, opts) {
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const amount = coverage.missing_lines > 0 ? plural(coverage.missing_lines, "changed line") : "changed lines";
  const lines = [`The review packet did not hold ${amount} of ${plural(coverage.missing_files, "reviewed file")}. The review of these lines is not complete:`, ""];
  for (const f of coverage.files) {
    const where = f.ranges.map(([s, e]) => (s === e ? `${s}` : `${s}-${e}`)).join(", ");
    const more = f.ranges_total > f.ranges.length ? `, and ${f.ranges_total - f.ranges.length} more ranges` : "";
    lines.push(`- ${code(f.path)}${f.lines ? `: ${plural(f.lines, "line")}` : ""}${where ? `${f.lines ? "," : ":"} at head ${where}${more}` : ""}`);
  }
  if (coverage.missing_files > coverage.files.length) lines.push(`- and ${coverage.missing_files - coverage.files.length} more files`);
  lines.push("", opts.allowPartial ? "The gate passes a partial review (`--allow-partial`)."
    : "This result is not a pass. Make the change smaller, or give the packet builder a larger `--max-diff-bytes`.", "");
  return lines;
}

function renderMarkdown(result, meta, opts) {
  const lines = [];
  const blocking = result.findings.filter((f) => f.blocking);
  const other = result.findings.filter((f) => !f.blocking);
  const coverage = packetCoverage(meta);
  const partial = coverage !== null && !coverage.complete;
  let status = blocking.length > 0 ? `${blocking.length} blocking finding${blocking.length === 1 ? "" : "s"}`
    : result.findings.length > 0 ? "no blocking findings" : "no findings";
  if (partial) status = blocking.length > 0 ? `${status}, review incomplete` : "incomplete";
  lines.push(`### Security review of this change: ${status}`, "");
  if (partial) lines.push(...coverageNotes(coverage, opts));
  const block = (f) => {
    lines.push(`**${f.severity.toUpperCase()}: ${md(f.title)}**  `);
    lines.push(`${code(`${f.file}:${f.line}`)} · confidence ${f.confidence} · ${f.change} · ${md(f.category)}${f.cwe ? ` · ${f.cwe}` : ""}${f.threat_model_refs && f.threat_model_refs.length ? ` · threat model ${f.threat_model_refs.join(", ")}` : ""}`, "");
    if (f.attacker) lines.push(`- Attacker: ${md(f.attacker)}`);
    if (f.path) lines.push(`- Path: ${md(f.path)}`);
    if (f.missing_control) lines.push(`- Missing control: ${md(f.missing_control)}`);
    lines.push(`- Impact: ${md(f.impact)}`);
    if (f.fix) lines.push(`- Fix: ${md(f.fix)}`);
    if (f.threat_model_conflict) lines.push(`- Goes against the threat model: ${md(f.threat_model_conflict)}`);
    if (f.check) lines.push(`- Second check: ${f.check.verdict}${f.check.severity && f.check.severity !== f.severity ? `, severity ${f.check.severity}` : ""}${f.check.reason ? `. ${md(f.check.reason)}` : ""}${f.check.evidence ? ` (${code(f.check.evidence)})` : ""}`);
    if (!f.blocking && f.not_blocking_because) lines.push(`- Not blocking: ${f.not_blocking_because.join("; ")}`);
    lines.push("");
  };
  blocking.forEach(block);
  if (other.length > 0) {
    lines.push(`<details><summary>${other.length} finding${other.length === 1 ? "" : "s"} that ${other.length === 1 ? "does" : "do"} not block</summary>`, "");
    other.forEach(block);
    lines.push("</details>", "");
  }
  const notes = [];
  if (meta) {
    const tm = meta.threat_model || {};
    if (!tm.path) notes.push("The repository has no threat model file. The reviewer inferred the attackers from the code. A threat model makes this review more accurate.");
    else if (tm.source === "head") notes.push(`The threat model ${code(tm.path)} is new in this change. A person must review it.`);
    else if (tm.changed_in_diff) notes.push(`This change edits the threat model ${code(tm.path)}. The review used the version from the base. A person must review the edit.`);
    for (const warning of (meta.warnings || []).slice(0, 5)) if (!/threat model/.test(warning)) notes.push(md(cleanText(warning, 300)));
  }
  if (result.not_reviewed.length > 0) notes.push(`Not reviewed: ${result.not_reviewed.slice(0, 10).map(md).join("; ")}`);
  const hidden = (result.hidden || []).length;
  if (hidden > 0) notes.push(`${hidden} finding${hidden === 1 ? "" : "s"} of severity low with confidence below ${opts.showLow} ${hidden === 1 ? "is" : "are"} not shown.`);
  if (result.dropped > 0) notes.push(`${result.dropped} more finding${result.dropped === 1 ? " was" : "s were"} over the limit and ${result.dropped === 1 ? "is" : "are"} not shown.`);
  if (result.notes) notes.push(`Reviewer note: ${md(result.notes)}`);
  const nowhere = result.findings.filter((f) => f.location === "no-such-file" || f.location === "line-out-of-range").length;
  if (nowhere > 0) notes.push(`${nowhere} finding${nowhere === 1 ? " names" : "s name"} a file or a line that does not exist at head. Such a finding does not block, and the reports that bind a finding to a line do not hold it. Read ${nowhere === 1 ? "it" : "them"} in this comment.`);
  const audit = meta && meta.baseline;
  if (audit && Number.isInteger(audit.files_at_base) && Number.isInteger(audit.files_in_audit) && audit.files_in_audit < audit.files_at_base) {
    const unread = audit.files_at_base - audit.files_in_audit;
    notes.push(`The last audit did not read ${unread} of the ${audit.files_at_base} file${audit.files_at_base === 1 ? "" : "s"} that this change edits. For ${unread === 1 ? "that file" : "those files"} the review cannot tell a defect that was there before the change from a new one.`);
  }
  const unlisted = (result.summary || {}).known_unlisted || 0;
  if (unlisted > 0) notes.push(`The reviewer named ${unlisted} known finding${unlisted === 1 ? "" : "s"} that the last audit does not list for the files of this change. ${unlisted === 1 ? "It is" : "They are"} ignored.`);
  const check = (result.summary || {}).second_check || {};
  if (check.error) notes.push(`The second check did not complete (${md(check.error)}). Each finding blocks as the reviewer reported it.`);
  else if (check.missing > 0) notes.push(`The second check gave no verdict for ${check.missing} finding${check.missing === 1 ? ". It blocks" : "s. They block"} as the reviewer reported ${check.missing === 1 ? "it" : "them"}.`);
  if (notes.length > 0) lines.push(...notes.map((n) => `- ${n}`), "");
  const known = result.known || [];
  if (known.length > 0) {
    lines.push(`<details><summary>${known.length} finding${known.length === 1 ? "" : "s"} of the last audit that the reviewer saw again in these files (not from this change)</summary>`, "");
    for (const k of known) lines.push(`- ${code(k.id)} ${code(k.line ? `${k.file}:${k.line}` : k.file)} ${k.severity}: ${md(k.title)}`);
    lines.push("", "</details>", "");
  }
  if (result.threat_model_updates.length > 0) {
    lines.push("<details><summary>Suggested threat model updates</summary>", "", ...result.threat_model_updates.map((u) => `- ${md(u)}`), "", "</details>", "");
  }
  lines.push(`<sub>Automated review of the diff. Gate: severity ${opts.failOn}, confidence ${opts.minConfidence}${check.checked === undefined ? "" : ", second check"}. It does not replace human review.</sub>`);
  return `${lines.join("\n")}\n`;
}

/** The findings for a report that binds each finding to a line of a file: the location must exist. */
function located(result) {
  return result.findings.filter((f) => f.location !== "no-such-file" && f.location !== "line-out-of-range");
}

/** Text fields as sentences: each part ends with a full stop, so two fields do not read as one. */
function sentences(parts) {
  return parts.filter(Boolean).map((part) => (/[.!?:]$/.test(part) ? part : `${part}.`)).join(" ");
}

function renderSarif(result) {
  const findings = located(result);
  const level = { critical: "error", high: "error", medium: "warning", low: "note" };
  const score = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0" };
  const rules = new Map();
  for (const f of findings) {
    if (!rules.has(f.category)) {
      rules.set(f.category, { id: f.category, name: f.category, shortDescription: { text: f.category },
        properties: f.cwe ? { tags: ["security", `external/cwe/${f.cwe.toLowerCase()}`] } : { tags: ["security"] } });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "security-audit-diff-review", rules: [...rules.values()] } },
      results: findings.map((f) => ({
        ruleId: f.category,
        level: level[f.severity],
        message: { text: sentences([f.title, f.impact, f.missing_control && `Missing control: ${f.missing_control}`, f.fix && `Fix: ${f.fix}`]) },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file.split("/").map(encodeURIComponent).join("/") }, region: { startLine: f.line } } }],
        partialFingerprints: { primaryLocationLineHash: fingerprint(f) },
        properties: { severity: f.severity, confidence: f.confidence, change: f.change, blocking: f.blocking, "security-severity": score[f.severity],
          ...(f.check ? { second_check: f.check.verdict } : {}) },
      })),
    }],
  };
}

function renderCodeQuality(result) {
  const severity = { critical: "blocker", high: "critical", medium: "major", low: "minor" };
  return located(result).map((f) => ({
    description: `${f.title}: ${f.impact}`.slice(0, 500),
    check_name: `security/${f.category}`,
    fingerprint: fingerprint(f),
    severity: severity[f.severity],
    location: { path: f.file, lines: { begin: f.line } },
  }));
}

function renderAnnotations(result) {
  const data = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
  const prop = (s) => data(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
  return located(result).map((f) => {
    const kind = f.blocking ? "error" : f.severity === "low" ? "notice" : "warning";
    return `::${kind} file=${prop(f.file)},line=${f.line},title=${prop(`${f.severity.toUpperCase()}: ${f.title}`)}::${data(`${f.impact} ${f.fix ? `Fix: ${f.fix}` : ""}`.trim())}`;
  }).join("\n");
}

/** `check` is the result of readVerdicts() in step 2 of the second check, and absent in every other run. */
function evaluate(raw, opts, meta, check) {
  const result = normaliseReview(extractReview(raw));
  // An id counts only when the packet builder listed it for this change: the reviewer cannot make a known finding.
  const listed = new Map();
  for (const k of (meta && Array.isArray(meta.known) ? meta.known : [])) {
    if (k === null || typeof k !== "object" || typeof k.id !== "string" || !KNOWN_ID.test(k.id) || typeof k.file !== "string") continue;
    listed.set(k.id, {
      id: k.id, file: cleanText(k.file, 400), line: Number.isInteger(k.line) && k.line > 0 ? k.line : null,
      severity: SEVERITIES.includes(k.severity) ? k.severity : "low", category: cleanText(k.category || "", 60), title: cleanText(k.title || "", LIMITS.titleChars),
    });
  }
  const unlisted = result.known.filter((id) => !listed.has(id)).length;
  result.known = result.known.filter((id) => listed.has(id)).map((id) => listed.get(id));
  for (const finding of result.findings) locate(finding, opts, meta);
  // Decide first: the duplicate filter and the report limit must not remove a finding that blocks.
  decide(result.findings, opts);
  result.findings = dedupe(result.findings);
  const order = (a, b) => Number(b.blocking) - Number(a.blocking) || SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity)
    || CONFIDENCES.indexOf(b.confidence) - CONFIDENCES.indexOf(a.confidence);
  result.findings.sort(order);
  let secondCheck = null;
  if (opts.checkPacket || check) {
    // The second check gets the blocking findings that the reports show. One after the limit keeps its block.
    const blockers = result.findings.filter((f) => f.blocking);
    blockers.slice(0, LIMITS.findings).forEach((f, i) => { f.check_id = `F${i + 1}-${fingerprint(f).slice(0, 6)}`; });
    if (check) {
      secondCheck = applyVerdicts(result.findings, check, opts);
      result.findings.sort(order);
    } else {
      secondCheck = { to_check: Math.min(blockers.length, LIMITS.findings), needed: blockers.length > 0 && !blockers.some((f) => f.confidence === "high") };
    }
  }
  const blocking = result.findings.filter((f) => f.blocking).length;
  // A `low` finding that the reviewer is not sure of is noise in a comment. It stays in the JSON result.
  // A finding with a verdict of the second check is always shown: a person can then read the reason.
  const hide = (f) => !f.blocking && !f.check && f.severity === "low" && CONFIDENCES.indexOf(f.confidence) < CONFIDENCES.indexOf(opts.showLow);
  result.hidden = result.findings.filter(hide);
  result.findings = result.findings.filter((f) => !hide(f));
  result.dropped = Math.max(0, result.findings.length - LIMITS.findings);
  result.findings = result.findings.slice(0, LIMITS.findings);
  result.summary = {
    findings: result.findings.length,
    blocking,
    hidden: result.hidden.length,
    known: result.known.length,
    known_unlisted: unlisted,
    by_severity: Object.fromEntries(SEVERITIES.map((s) => [s, result.findings.filter((f) => f.severity === s).length])),
    gate: { fail_on: opts.failOn, min_confidence: opts.minConfidence, scope: opts.scope, show_low: opts.showLow },
  };
  if (secondCheck) result.summary.second_check = secondCheck;
  const coverage = packetCoverage(meta);
  if (coverage) result.summary.coverage = coverage;
  return result;
}

function writeReport(file, text) {
  try {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
    fs.writeFileSync(file, text);
  } catch (error) { throw new UsageError(`cannot write ${file} (${error.code || "error"})`); }
}

function removeStale(file) {
  try { fs.rmSync(file, { force: true }); } catch (error) { process.stderr.write(`gate: cannot remove ${file} (${error.code || "error"})\n`); }
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
    if (opts.help) {
      process.stdout.write(`${fs.readFileSync(__filename, "utf8").split("*/")[0].replace(/^#!.*\n\n\/\*\*\n?/, "").replace(/^ \* ?/gm, "")}\n`);
      return 0;
    }
    let raw;
    try {
      if (fs.statSync(opts.input).size > LIMITS.inputBytes) throw new OutputError("the reviewer output is larger than the input limit");
      raw = fs.readFileSync(opts.input, "utf8");
    } catch (error) {
      if (error instanceof OutputError) throw error;
      throw new OutputError(`cannot read the reviewer output ${opts.input}: the review step did not produce it`);
    }
    let meta = null;
    if (opts.meta) {
      let text;
      try { text = fs.readFileSync(opts.meta, "utf8"); } catch (error) { throw new UsageError(`cannot read --meta ${opts.meta} (${error.code || "error"})`); }
      meta = tryParse(text);
      if (!meta || typeof meta !== "object" || Array.isArray(meta)) throw new UsageError(`--meta is not a JSON object: ${opts.meta}`);
    }
    let packet = null;
    if (opts.checkPacket) {
      const read = (flag, file) => {
        try { return fs.readFileSync(file, "utf8"); } catch (error) { throw new UsageError(`cannot read ${flag} ${file} (${error.code || "error"})`); }
      };
      packet = { data: read("--packet", opts.packet), instructions: read("--check-instructions", opts.checkInstructions || path.join(__dirname, "verify.md")) };
    }
    let check;
    if (opts.verdicts) {
      // A checker output that cannot be read is not a reason to stop: the findings then block as the reviewer reported them.
      try {
        if (fs.statSync(opts.verdicts).size > LIMITS.inputBytes) check = { error: "the checker output is larger than the input limit" };
        else check = readVerdicts(fs.readFileSync(opts.verdicts, "utf8"));
      } catch (error) { check = { error: "the checker step did not produce its output" }; }
    }
    const result = evaluate(raw, opts, meta, check);
    const second = result.summary.second_check || {};
    if (opts.checkPacket) {
      if (second.to_check > 0) writeReport(opts.checkPacket, renderCheckPacket(result, packet.instructions, packet.data));
      // A prompt of an earlier run at the same path is not for this run.
      else removeStale(opts.checkPacket);
    }
    if (opts.markdown) writeReport(opts.markdown, renderMarkdown(result, meta, opts));
    if (opts.sarif) writeReport(opts.sarif, `${JSON.stringify(renderSarif(result), null, 2)}\n`);
    if (opts.codequality) writeReport(opts.codequality, `${JSON.stringify(renderCodeQuality(result), null, 2)}\n`);
    if (opts.json) writeReport(opts.json, `${JSON.stringify(result, null, 2)}\n`);
    // With `needed` the decision is not final: step 2 prints the annotations.
    if (opts.githubAnnotations && !second.needed && located(result).length > 0) process.stdout.write(`${renderAnnotations(result)}\n`);
    const { findings, blocking, hidden } = result.summary;
    const total = findings + hidden;
    process.stderr.write(`gate: ${total} finding${total === 1 ? "" : "s"}, ${blocking} blocking${hidden > 0 ? `, ${hidden} not shown` : ""}${result.summary.known > 0 ? `, ${result.summary.known} known from the last audit` : ""} (fail on ${opts.failOn}, confidence ${opts.minConfidence})\n`);
    if (second.error) process.stderr.write(`gate: the second check did not complete (${second.error}); each finding blocks as the reviewer reported it\n`);
    else if (second.checked !== undefined) process.stderr.write(`gate: second check of ${second.checked}: ${second.confirmed} confirmed, ${second.refuted} refuted, ${second.unclear} unclear${second.missing > 0 ? `, ${second.missing} without a verdict` : ""}\n`);
    else if (second.needed) process.stderr.write("gate: no blocking finding has the confidence high; run the second check, then the gate with --verdicts\n");
    const coverage = result.summary.coverage;
    const partial = Boolean(coverage) && !coverage.complete;
    if (partial) {
      const lines = coverage.missing_lines > 0 ? `${coverage.missing_lines} changed line${coverage.missing_lines === 1 ? "" : "s"}` : "changed lines";
      process.stderr.write(`gate: the packet did not hold ${lines} of ${coverage.missing_files} reviewed file${coverage.missing_files === 1 ? "" : "s"}; ${opts.allowPartial ? "--allow-partial passes the partial review" : "the review is incomplete, not a pass"}\n`);
    }
    if (blocking > 0) return second.needed ? EXIT_SECOND_CHECK : 1;
    return partial && !opts.allowPartial ? EXIT_INCOMPLETE : 0;
  } catch (error) {
    if (error instanceof OutputError) {
      process.stderr.write(`gate: ${error.message}\ngate: the review did not complete; this is a failure, not a pass\n`);
      if (opts && opts.markdown) {
        try {
          writeReport(opts.markdown, "### Security review of this change: not completed\n\nThe reviewer output was missing or malformed, so this change was not reviewed. Run the job again. Do not treat this as a pass.\n");
        } catch (writeError) { process.stderr.write(`gate: ${writeError.message}\n`); }
      }
      // A report of an earlier run at the same path must not be read as the result of this run.
      [opts && opts.sarif, opts && opts.codequality, opts && opts.json, opts && opts.checkPacket].filter(Boolean).forEach(removeStale);
      return 2;
    }
    if (error instanceof UsageError) {
      process.stderr.write(`gate: ${error.message}\n`);
      return 2;
    }
    throw error;
  }
}

module.exports = {
  CHANGES, CHANGE_MARKER, CHECK_MARKER, CONFIDENCES, KNOWN_ID, PACKET_DATA_END, checkLocation, endMarker, migrationPath, EXIT_INCOMPLETE, EXIT_SECOND_CHECK, LIMITS, SEVERITIES, VERDICTS, OutputError, cleanText, decide, dedupe, embeddedObjects,
  REFUSAL, RESULT_FIELDS, copilotReply, evaluate, extractObject, extractReview, whyNoObject, fingerprint, isCopilotEvent, isOpencodeEvent, md, normaliseReview, opencodeReply, packetData, parseArgs, readVerdicts, renderAnnotations, renderCheckPacket,
  packetCoverage, renderCodeQuality, renderMarkdown, renderSarif, resolveInRepo, resolveInSources,
};

// After the exports: the prompt parts (attack-classes.cjs) read the levels of this file while main runs.
if (require.main === module) process.exitCode = main(process.argv.slice(2));
