// Local durable audit foundation. A SHA-256 chain detects accidental record
// modification/gaps but is NOT a keyed proof against a privileged attacker.
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { remoteAuditEvents, remoteAuditTimestamp } from "./remote-audit.ts";
import type { RemoteEvent } from "./remote-audit.ts";
import { assertPrivateParent, closeSync, fstatSync, fsyncSync, lstatPrivateLeaf, openPrivateLeaf, readPrivateBytes,
  syncPrivateParent, writeSync } from "./remote-private-fs.ts";
import type { PrivateDescriptor } from "./remote-private-fs.ts";

const maxBytes = 8 * 1024 * 1024;
const zeroHash = "0".repeat(64);
type Row = { schema: 1; sequence: number; previous: string; event: RemoteEvent; at: string; digest: string };
const eventNames: ReadonlySet<string> = new Set(remoteAuditEvents);

// Explicit first-installation only. Normal startup must never replace a lost
// audit chain with an empty file (which would conceal missing security events).
export function initializeRemoteAuditStore(path: string): void {
  assertPrivateParent(path);
  const fd = openPrivateLeaf(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try { fsyncSync(fd); }
  finally { closeSync(fd); }
  syncPrivateParent(path);
}

function digest(sequence: number, previous: string, event: RemoteEvent, at: string): string {
  return createHash("sha256").update(JSON.stringify([1, sequence, previous, event, at])).digest("hex");
}

function readRow(line: string, sequence: number, previous: string): string {
  let value: unknown;
  try { value = JSON.parse(line); }
  catch { throw new Error("Invalid audit record"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid audit record");
  const item = value as Record<string, unknown>;
  if (Object.keys(item).length !== 6 ||
      item.schema !== 1 || item.sequence !== sequence || item.previous !== previous ||
      typeof item.event !== "string" || !eventNames.has(item.event) ||
      typeof item.at !== "string")
    throw new Error("Invalid audit record or sequence gap");
  const event = item.event as RemoteEvent;
  const time = Date.parse(item.at);
  if (!Number.isSafeInteger(time) || time < 0 || remoteAuditTimestamp(event, time) !== item.at)
    throw new Error("Invalid audit record timestamp");
  const expectedDigest = digest(sequence, previous, event, item.at);
  if (item.digest !== expectedDigest) throw new Error("Invalid audit record or digest");
  // Restore tooling can emit the same fields in a different order. Every
  // validated key and value is space-free, so ignore JSON whitespace while
  // still rejecting duplicate fields hidden by JSON.parse.
  if (JSON.stringify(item) !== line.replace(/[ \t\r]/g, "")) throw new Error("Invalid audit record");
  return expectedDigest;
}

function inspectAuditFile(path: string, fd: PrivateDescriptor, limitBytes: number) {
  const opened = fstatSync(fd), named = lstatPrivateLeaf(path);
  if (!opened.isFile() || !named.isFile() || named.dev !== opened.dev || named.ino !== opened.ino ||
      opened.uid !== process.geteuid?.() || opened.nlink !== 1 || (opened.mode & 0o077) ||
      named.uid !== opened.uid || named.nlink !== opened.nlink || named.mode !== opened.mode ||
      named.size !== opened.size || opened.size > limitBytes) return undefined;
  return opened;
}

function readAuditChain(path: string, fd: PrivateDescriptor, limitBytes: number) {
  const opened = inspectAuditFile(path, fd, limitBytes);
  if (!opened) throw new Error("Unsafe or full audit file");
  const bytes = readPrivateBytes(fd, opened.size);
  try {
    const text = bytes.toString("utf8");
    if (text.length && !text.endsWith("\n")) throw new Error("Truncated audit record");
    let sequence = 0, previous = zeroHash;
    for (const line of text ? text.slice(0, -1).split("\n") : []) {
      previous = readRow(line, sequence + 1, previous);
      sequence++;
    }
    const latest = inspectAuditFile(path, fd, limitBytes);
    if (!latest || latest.size !== opened.size || latest.mtimeMs !== opened.mtimeMs ||
        latest.ctimeMs !== opened.ctimeMs) throw new Error("Audit file changed during verification");
    return { sequence, previous, size: opened.size };
  } finally { bytes.fill(0); }
}

export function openRemoteAuditStore(path: string, limitBytes = maxBytes) {
  assertPrivateParent(path);
  // Production always uses 8 MiB. A lower fixed limit permits deterministic
  // disposable boundary tests without writing tens of thousands of fsyncs.
  if (!Number.isSafeInteger(limitBytes) || limitBytes < 512 || limitBytes > maxBytes)
    throw new Error("Invalid audit capacity");
  const fd = openPrivateLeaf(path, constants.O_RDWR | constants.O_APPEND | constants.O_NONBLOCK);
  let current: ReturnType<typeof readAuditChain>;
  try {
    current = readAuditChain(path, fd, limitBytes);
    syncPrivateParent(path);
  } catch (error) { closeSync(fd); throw error; }
  let healthy = true, dropped = 0, closed = false;

  const append = (event: RemoteEvent, milliseconds: number): void => {
    if (!healthy || closed) throw new Error("Audit sink unavailable");
    try {
      const at = remoteAuditTimestamp(event, milliseconds);
      const sequence = current.sequence + 1, previous = current.previous;
      const row: Row = { schema: 1, sequence, previous, event, at,
        digest: digest(sequence, previous, event, at) };
      const payload = Buffer.from(JSON.stringify(row) + "\n", "utf8");
      try {
        const opened = inspectAuditFile(path, fd, limitBytes);
        const size = current.size + payload.length;
        if (!opened || opened.size !== current.size || size > limitBytes)
          throw new Error("Audit sink rotated, corrupted or full");
        if (writeSync(fd, payload) !== payload.length) throw new Error("Incomplete audit write");
        fsyncSync(fd);
        current = { sequence, previous: row.digest, size };
      } finally { payload.fill(0); }
    } catch (error) {
      healthy = false;
      dropped++;
      throw error;
    }
  };
  const verify = (): boolean => {
    if (!healthy || closed) return false;
    // The append path checks inode/size before writes. This separate bounded
    // scan catches an in-place rewrite of an existing row of the *same* size,
    // including during an otherwise idle authentication period.
    try {
      const fresh = readAuditChain(path, fd, limitBytes);
      if (fresh.size !== current.size || fresh.sequence !== current.sequence ||
          fresh.previous !== current.previous) throw Error("Audit tail changed");
      return true;
    } catch {
      healthy = false;
      dropped++;
      return false;
    }
  };
  return {
    append,
    verify,
    health: () => ({ healthy: healthy && !closed, dropped, sequence: current.sequence }),
    // Only a local operator signal; never projected to authenticated browsers.
    capacity: () => ({ used_bytes: current.size, limit_bytes: limitBytes,
      near_limit: current.size >= Math.floor(limitBytes * 0.75) }),
    close: () => { if (!closed) { closed = true; closeSync(fd); } },
  };
}
