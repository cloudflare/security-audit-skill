"use strict";

/**
 * The git options of every git command that a script of this skill runs on a checkout. The checkout can come from
 * the party under audit, with its own .git/config: git would then run the programs that it names (core.fsmonitor,
 * hooks such as post-index-change, filter and diff drivers, an external diff, signature checks) as the user who runs
 * the audit. `configArgs(repo)` returns `-c` options that switch each of these off: a value given with `-c` wins over
 * the config files. The driver names come from `git config --list` of the checkout, which runs no program.
 */

const { execFileSync } = require("child_process");

const STATIC = Object.freeze([
  "core.fsmonitor=false",
  `core.hooksPath=${process.platform === "win32" ? "NUL" : "/dev/null"}`,
  "log.showSignature=false",
  "diff.external=",
  "core.pager=cat",
  "color.ui=false",
  // No fetch of a missing object from a promisor remote: no network and no credential helper.
  "protocol.allow=never",
]);

const asArgs = (list) => list.flatMap((v) => ["-c", v]);
const cache = new Map();

/** The `-c` options for git commands on `repo`. */
function configArgs(repo) {
  const key = String(repo);
  if (cache.has(key)) return cache.get(key);
  const extra = [];
  let keys = [];
  try {
    keys = execFileSync("git", ["-C", repo, ...asArgs(STATIC), "config", "-z", "--name-only", "--list"], { stdio: ["ignore", "pipe", "ignore"], maxBuffer: 16 * 1024 * 1024 })
      .toString("utf8").split("\0").filter(Boolean);
  } catch (_) { keys = []; }
  for (const name of new Set(keys)) {
    let m = /^filter\.(.+)\.(clean|smudge|process)$/i.exec(name);
    if (m) { extra.push(`filter.${m[1]}.${m[2]}=`, `filter.${m[1]}.required=false`); continue; }
    m = /^diff\.(.+)\.(textconv|command)$/i.exec(name);
    if (m) { extra.push(`diff.${m[1]}.${m[2]}=`); continue; }
    m = /^merge\.(.+)\.driver$/i.exec(name);
    if (m) extra.push(`merge.${m[1]}.driver=`);
  }
  const out = asArgs([...STATIC, ...new Set(extra)]);
  cache.set(key, out);
  return out;
}

module.exports = { STATIC, configArgs };
