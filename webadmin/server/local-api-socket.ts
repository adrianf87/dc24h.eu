import { closeSync, constants, fstatSync, lstatSync, openSync } from "node:fs";
import type { BigIntStats } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

export const configurationError = () => new Error("Invalid local API adapter configuration");

export function trustedDirectories(path: string, uid: bigint) {
  // A root-owned sticky directory protects entries owned by root or the adapter UID.
  for (let directory = path; ; directory = dirname(directory)) {
    const stat = lstatSync(directory, { bigint: true });
    const sticky = stat.uid === 0n && (stat.mode & 0o1000n) !== 0n;
    if (!stat.isDirectory() || (stat.uid !== 0n && stat.uid !== uid) ||
        ((stat.mode & 0o022n) !== 0n && !sticky)) {
      throw configurationError();
    }
    if (dirname(directory) === directory) return;
  }
}

function identity(stat: BigIntStats) {
  return [stat.dev, stat.ino, stat.ctimeNs].join(":");
}

export function socketIdentity(socket: string) {
  const uid = process.geteuid?.();
  if (uid === undefined || !isAbsolute(socket) || resolve(socket) !== socket) {
    throw configurationError();
  }
  const owner = BigInt(uid);
  const directory = dirname(socket);
  trustedDirectories(directory, owner);
  const endpoint = lstatSync(socket, { bigint: true });
  const parent = lstatSync(directory, { bigint: true });
  if (!endpoint.isSocket() || endpoint.uid !== owner || endpoint.mode & 0o077n ||
      !parent.isDirectory() || parent.uid !== owner || parent.mode & 0o077n) {
    throw configurationError();
  }
  return { parent: [parent.dev, parent.ino].join(":"), endpoint: identity(endpoint) };
}

export function pinLocalSocket(socket: string) {
  const pinned = socketIdentity(socket);
  const matches = () => {
    const current = socketIdentity(socket);
    return current.parent === pinned.parent && current.endpoint === pinned.endpoint;
  };
  let descriptor: number | undefined;
  if (process.platform === "linux") {
    // Node does not expose Linux O_PATH. Holding the inode prevents recycling
    // until the adapter releases it, including on filesystems with coarse timestamps.
    const pathOnly = 0o10000000;
    descriptor = openSync(socket, pathOnly | constants.O_NOFOLLOW);
    try {
      const opened = fstatSync(descriptor, { bigint: true });
      if (!opened.isSocket() || identity(opened) !== pinned.endpoint || !matches()) {
        throw configurationError();
      }
    } catch (reason) {
      closeSync(descriptor);
      throw reason;
    }
  }
  let closed = false;
  return {
    isCurrent() {
      if (closed) return false;
      try { return matches(); }
      catch { return false; }
    },
    close() {
      if (closed) return;
      closed = true;
      if (descriptor !== undefined) closeSync(descriptor);
    },
  };
}
