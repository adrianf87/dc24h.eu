// Read and fingerprint a bounded, already-validated private file using an O_NOFOLLOW
// descriptor. Metadata alone cannot identify same-length in-place edits when
// an outside writer restores the previous mtime. This is an in-process
// consistency guard, NOT an offline authenticity signature or a recovery MAC.
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { closeSync, fstatSync, lstatPrivateLeaf, openPrivateLeaf, readSync } from "./remote-private-fs.ts";
import type { PrivateFileStat } from "./remote-private-fs.ts";

const same = (a: PrivateFileStat, b: PrivateFileStat): boolean =>
  a.isFile() && b.isFile() && a.dev === b.dev && a.ino === b.ino &&
  a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs &&
  a.uid === b.uid && a.gid === b.gid && a.mode === b.mode && a.nlink === b.nlink;

export const fingerprint = (bytes: Buffer | string): string =>
  createHash("sha256").update(bytes).digest("hex");

function inspectPrivateCatalog<T>(path: string, identity: PrivateFileStat, inspect: (bytes: Buffer) => T): T {
  const fd = openPrivateLeaf(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd);
    if (!same(identity, before)) throw Error("Private catalog changed outside gateway");
    // The caller already bounded the size in identity. Read only those bytes
    // even if the file grows while the descriptor is open.
    const bytes = Buffer.alloc(identity.size);
    try {
      let offset = 0;
      while (offset < bytes.length) {
        const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
        if (count === 0) throw Error("Private catalog truncated during read");
        offset += count;
      }
      if (!same(identity, fstatSync(fd)) || !same(identity, lstatPrivateLeaf(path)))
        throw Error("Private catalog changed during read");
      return inspect(bytes);
    } finally { bytes.fill(0); }
  } finally { closeSync(fd); }
}

export function fingerprintPrivateFile(path: string, identity: PrivateFileStat): string {
  return inspectPrivateCatalog(path, identity, fingerprint);
}

export function parsePrivateCatalog(path: string, identity: PrivateFileStat): { document: unknown; digest: string } {
  return inspectPrivateCatalog(path, identity, bytes => ({
    document: JSON.parse(bytes.toString("utf8")),
    digest: fingerprint(bytes),
  }));
}
