"use strict";

/**
 * Parses JSONC: JSON with // and /* *\/ comments and trailing commas, as opencode and VS Code read it. Strings are
 * kept as they are, comments become white space, and a comma before `}` or `]` (also with comments or white space
 * between) is dropped. It throws as JSON.parse does when the rest is not JSON.
 */
function parseJsonc(text) {
  const src = String(text).replace(/^﻿/, "");
  let noComments = "";
  for (let i = 0; i < src.length; i += 1) {
    const c = src[i];
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') j += src[j] === "\\" ? 2 : 1;
      noComments += src.slice(i, j + 1);
      i = j;
    } else if (c === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i += 1;
      noComments += "\n";
    } else if (c === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      if (end < 0) throw new SyntaxError("JSONC: a block comment is not closed");
      noComments += " ";
      i = end + 1;
    } else noComments += c;
  }
  let out = "";
  for (let i = 0; i < noComments.length; i += 1) {
    const c = noComments[i];
    if (c === '"') {
      let j = i + 1;
      while (j < noComments.length && noComments[j] !== '"') j += noComments[j] === "\\" ? 2 : 1;
      out += noComments.slice(i, j + 1);
      i = j;
    } else if (c === ",") {
      let j = i + 1;
      while (/\s/.test(noComments[j] || "")) j += 1;
      if (noComments[j] !== "}" && noComments[j] !== "]") out += c;
    } else out += c;
  }
  return JSON.parse(out);
}

module.exports = { parseJsonc };
