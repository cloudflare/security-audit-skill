"use strict";

/**
 * Reads a file of a checkout that the party under audit controls. A tracked path can be a symbolic link to a file
 * outside the checkout, a device such as /dev/zero, or a FIFO: `readInRepo` reads only a regular file that is not a
 * link, whose directory resolves inside the checkout, and at most `maxBytes` of it. It throws an Error whose message
 * names the reason and never the content of the target.
 */

const fs = require("fs");
const path = require("path");

const NOFOLLOW = fs.constants.O_NOFOLLOW || 0;
const NONBLOCK = fs.constants.O_NONBLOCK || 0;

function readInRepo(repo, file, maxBytes) {
  if (!file || path.isAbsolute(file) || String(file).split(/[\\/]/).includes("..")) throw new Error("not a path in the checkout");
  const full = path.join(repo, file);
  const stat = fs.lstatSync(full);
  if (stat.isSymbolicLink()) throw new Error("symbolic link: not read");
  if (!stat.isFile()) throw new Error("not a regular file: not read");
  if (stat.size > maxBytes) throw new Error(`larger than ${maxBytes} bytes: not read`);
  const root = fs.realpathSync(repo);
  const dir = fs.realpathSync(path.dirname(full));
  if (dir !== root && !dir.startsWith(root + path.sep)) throw new Error("outside the checkout: not read");
  const fd = fs.openSync(full, fs.constants.O_RDONLY | NOFOLLOW | NONBLOCK);
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.ino !== stat.ino || opened.dev !== stat.dev) throw new Error("the file changed while it was read");
    const buf = Buffer.alloc(Math.min(opened.size, maxBytes) + 1);
    let n = 0;
    while (n < buf.length) {
      const got = fs.readSync(fd, buf, n, buf.length - n, n);
      if (got === 0) break;
      n += got;
    }
    if (n > maxBytes) throw new Error(`larger than ${maxBytes} bytes: not read`);
    return buf.subarray(0, n).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

module.exports = { readInRepo };
