// Offline operator requests can contain MFA secrets. Read them only through a
// pinned owner-private path, including every ancestor, and reject replaced
// leaves instead of following a symlink in an intermediate directory.
import { constants } from "node:fs";
import { closeSync, fstatSync, lstatPrivateLeaf, openPrivateLeaf, readPrivateBytes } from "./remote-private-fs.ts";
import type { PrivateFileStat } from "./remote-private-fs.ts";

const safe = (s: PrivateFileStat, limit: number): boolean =>
  s.isFile() && s.uid === process.geteuid?.() && s.nlink === 1 &&
  !(s.mode & 0o077) && s.size >= 2 && s.size <= limit;

const unchanged = (a: PrivateFileStat, b: PrivateFileStat): boolean =>
  a.dev === b.dev && a.ino === b.ino && a.size === b.size &&
  a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs &&
  a.mode === b.mode && a.uid === b.uid && a.nlink === b.nlink;

export function readPrivateJsonRequest(path: string, limit: number): unknown {
  if (!Number.isSafeInteger(limit) || limit < 2) throw Error("Invalid private request limit");
  const before = lstatPrivateLeaf(path);
  if (!safe(before, limit)) throw Error("Unsafe private request");
  // O_NONBLOCK also prevents a substituted FIFO/device from hanging an
  // offline recovery command before its descriptor can be validated.
  const fd = openPrivateLeaf(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const opened = fstatSync(fd);
    if (!safe(opened, limit) || !unchanged(before, opened)) throw Error("Unsafe private request");
    const bytes = readPrivateBytes(fd, opened.size);
    try {
      if (!unchanged(opened, fstatSync(fd)) ||
          !unchanged(opened, lstatPrivateLeaf(path))) throw Error("Private request changed during read");
      try {
        return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes)) as unknown;
      } catch {
        throw Error("Invalid private JSON request");
      }
    } finally { bytes.fill(0); }
  } finally { closeSync(fd); }
}
