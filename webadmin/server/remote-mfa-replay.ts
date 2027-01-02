import { constants } from "node:fs";
import { closeSync, fstatSync, fsyncSync, lstatPrivateLeaf, openPrivateLeaf, readSync, syncPrivateParent } from "./remote-private-fs.ts";
import type { PrivateDescriptor, PrivateFileStat } from "./remote-private-fs.ts";
import { fingerprint, parsePrivateCatalog } from "./private-catalog-integrity.ts";

const actorPattern = /^[1-9][0-9]{0,18}$/;
export const safeActor = (actor: string): boolean => actorPattern.test(actor) && BigInt(actor) <= 9223372036854775807n;
export const ledgerLimit = 1024 * 1024;
const noncePattern = /^[0-9a-f]{32}$/;

type ReplayEntry = { actor: string; step: number; nonce?: string };
export type ReplayPrefix = { size: number; digest: string };

export function visitReplayLedger(fd: PrivateDescriptor, visit: (entry: ReplayEntry) => void, prior?: ReplayPrefix): ReplayPrefix {
  const size = fstatSync(fd).size;
  if (size > ledgerLimit) throw new Error("MFA replay ledger full");
  if (prior && size < prior.size) throw new Error("MFA replay history changed; restart required");
  // An explicit offset is essential: O_APPEND advances the shared descriptor
  // on write, so readFileSync(fd) would miss records written by another process.
  const bytes = Buffer.alloc(size);
  try {
    let offset = 0;
    while (offset < size) {
      const count = readSync(fd, bytes, offset, size - offset, offset);
      if (count === 0) throw new Error("Truncated MFA replay ledger");
      offset += count;
    }
    // Independent verifiers may append concurrently. Every byte already
    // observed by this verifier must survive those appends unchanged.
    if (prior && fingerprint(bytes.subarray(0, prior.size)) !== prior.digest)
      throw new Error("MFA replay history changed; restart required");
    const text = bytes.toString("utf8");
    if (text && !text.endsWith("\n")) throw new Error("Incomplete MFA replay ledger");
    // A single trailing newline is canonical; an empty interior record is
    // evidence of damaged or edited state and must not be silently skipped.
    const lines = text ? text.slice(0, -1).split("\n") : [];
    for (const line of lines) {
      if (!line) throw new Error("Invalid MFA replay entry: empty record");
      const record: unknown = JSON.parse(line);
      if (!record || typeof record !== "object" || Array.isArray(record)) throw new Error("Invalid MFA replay ledger");
      const row = record as Record<string, unknown>;
      if (typeof row.actor !== "string" || !safeActor(row.actor) || !Number.isSafeInteger(row.step) ||
        (row.step as number) < 0 || ("nonce" in row &&
        (typeof row.nonce !== "string" || !noncePattern.test(row.nonce))) ||
        Object.keys(row).length !== ("nonce" in row ? 3 : 2)) throw new Error("Invalid MFA replay entry");
      visit({ actor: row.actor, step: row.step as number,
        ...("nonce" in row ? { nonce: row.nonce as string } : {}) });
    }
    return { size, digest: fingerprint(bytes) };
  } finally { bytes.fill(0); }
}

function checkPrivateFile(file: PrivateFileStat): void {
  if (!file.isFile() || file.uid !== process.geteuid?.() || file.nlink !== 1 || (file.mode & 0o077))
    throw new Error("Unsafe MFA file");
}

export function readEnrollment(path: string) {
  const identity = lstatPrivateLeaf(path);
  checkPrivateFile(identity);
  if (identity.size > 16_384) throw new Error("MFA enrollment file too large");
  return { identity, ...parsePrivateCatalog(path, identity) };
}

export function privateFile(path: string, flags: number, create = false): PrivateDescriptor {
  const fd = openPrivateLeaf(path, flags, create ? 0o600 : undefined);
  try {
    checkPrivateFile(fstatSync(fd));
    return fd;
  } catch (error) { closeSync(fd); throw error; }
}

// First-installation-only operation. A missing replay ledger on a previously
// active gateway must be restored from the matched backup, not reinitialized.
// O_EXCL ensures that this tool cannot erase an existing history.
export function initializeTotpReplay(replayPath: string): void {
  const fd = privateFile(replayPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, true);
  try { fsyncSync(fd); }
  finally { closeSync(fd); }
  syncPrivateParent(replayPath);
}
