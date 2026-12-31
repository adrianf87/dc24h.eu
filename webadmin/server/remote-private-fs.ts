import * as fs from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as posix from "./remote-private-path.ts";

type WindowsDescriptor = { readonly kind: "windows-private-file" };
export type PrivateDescriptor = number | WindowsDescriptor;
type WindowsIdentity = { dev: number; ino: bigint; size: number; mtimeMs: bigint; ctimeMs: bigint };
export type PrivateFileStat = Pick<fs.Stats, "dev" | "ino" | "size" | "mtimeMs" | "ctimeMs" | "uid" | "gid" | "mode" | "nlink" | "isFile"> |
  (WindowsIdentity & { uid?: undefined; gid?: undefined; mode: number; nlink: number; isFile(): boolean });

type Native = {
  directory(path: string): void;
  stat(path: string): WindowsIdentity;
  open(path: string, mode: "read" | "create" | "append"): WindowsDescriptor;
  lease(directory: string): WindowsDescriptor;
  serviceIdentity(): void;
  eventLog(level: 0 | 1 | 2, message: string): void;
  adoptEnrollment(path: string): void;
  fdStat(file: WindowsDescriptor): WindowsIdentity;
  close(file: WindowsDescriptor): void;
  flush(file: WindowsDescriptor): void;
  read(file: WindowsDescriptor, bytes: Buffer, offset: number, length: number, position: number): number;
  write(file: WindowsDescriptor, bytes: Buffer, offset: number, length: number, position: number): number;
  rename(from: string, to: string, mode: "replace" | "publish"): void;
  unlink(path: string): void;
};

let native: Native | undefined;
function windows(): Native {
  const module = fileURLToPath(new URL("../bin/dc24h-remote-files.node", import.meta.url));
  return native ??= createRequire(import.meta.url)(module) as Native;
}
const onWindows = process.platform === "win32";

export function isRemoteOperatorCommand(moduleUrl: string, name: string): boolean {
  const file = process.argv[1];
  return !!file && [name + ".ts", name + ".mjs"].includes(basename(file)) && pathToFileURL(file).href === moduleUrl;
}

export const windowsRemoteServiceIdentity = () => windows().serviceIdentity();
export const windowsRemoteEvent = (level: 0 | 1 | 2, message: string) => windows().eventLog(level, message.trimEnd());
export const adoptWindowsRemoteEnrollment = (path: string) => { if (onWindows) windows().adoptEnrollment(path); };
export function withWindowsRemoteLease<T>(directory: string, task: () => T): T {
  if (!onWindows) return task();
  const lease = windows().lease(directory);
  try { return task(); }
  finally { windows().close(lease); }
}

export function takeWindowsRemoteLease(directory: string): () => void {
  const lease = windows().lease(directory);
  return () => windows().close(lease);
}

export function withWindowsRemoteFileLease<T>(files: string[], task: () => T): T {
  if (!onWindows) return task();
  const [directory, ...others] = files.map(dirname);
  if (!directory || others.some(path => path !== directory)) throw Error("One remote state directory is required");
  return withWindowsRemoteLease(directory, task);
}

// The native implementation has already checked the complete handle identity,
// the NTFS owner and DACL, and the single-link regular-file contract.
const checkedStat = (identity: WindowsIdentity): PrivateFileStat => ({ ...identity, mode: 0o600, nlink: 1, isFile: () => true });

export const assertPrivateDirectory = (path: string) => onWindows ? windows().directory(path) : posix.assertPrivateDirectory(path);
export const assertPrivateParent = (path: string) => onWindows ? windows().directory(dirname(path)) : posix.assertPrivateParent(path);
export const lstatPrivateLeaf = (path: string): PrivateFileStat => onWindows ? checkedStat(windows().stat(path)) : posix.lstatPrivateLeaf(path);
export const openPrivateLeaf = (path: string, flags: number, mode?: number): PrivateDescriptor => !onWindows ?
  posix.openPrivateLeaf(path, flags, mode) : windows().open(path,
    flags & fs.constants.O_CREAT ? "create" : flags & fs.constants.O_APPEND ? "append" : "read");
export const renamePrivateLeaf = (from: string, to: string) => onWindows ? windows().rename(from, to, "replace") : posix.renamePrivateLeaf(from, to);
export const publishPrivateLeafNoReplace = (from: string, to: string) => onWindows ?
  windows().rename(from, to, "publish") : posix.publishPrivateLeafNoReplace(from, to);
export const unlinkPrivateLeaf = (path: string) => onWindows ? windows().unlink(path) : posix.unlinkPrivateLeaf(path);
// On NTFS, the native publish operation completes a same-volume write-through
// rename and flush of the file. POSIX synchronizes the directory separately.
export const syncPrivateParent = (path: string) => onWindows ? assertPrivateParent(path) : posix.syncPrivateParent(path);

export const fstatSync = (file: PrivateDescriptor): PrivateFileStat => typeof file === "number" ?
  fs.fstatSync(file) : checkedStat(windows().fdStat(file));
export const closeSync = (file: PrivateDescriptor) => typeof file === "number" ? fs.closeSync(file) : windows().close(file);
export const fsyncSync = (file: PrivateDescriptor) => typeof file === "number" ? fs.fsyncSync(file) : windows().flush(file);
export const readSync = (file: PrivateDescriptor, bytes: Buffer, offset: number, length: number, position: number | null) =>
  typeof file === "number" ? fs.readSync(file, bytes, offset, length, position) : windows().read(file, bytes, offset, length, position ?? -1);
export const writeSync = (file: PrivateDescriptor, bytes: Buffer, offset = 0, length = bytes.length - offset) =>
  typeof file === "number" ? fs.writeSync(file, bytes, offset, length) : windows().write(file, bytes, offset, length, -1);

// The caller validates the size before reading and checks file identity again
// afterwards. Concurrent growth cannot make this read exceed that size.
export function readPrivateBytes(file: PrivateDescriptor, size: number): Buffer {
  const bytes = Buffer.alloc(size);
  try {
    let offset = 0;
    while (offset < size) {
      const count = readSync(file, bytes, offset, size - offset, offset);
      if (!count) throw Error("Private file truncated during read");
      offset += count;
    }
    return bytes;
  } catch (error) { bytes.fill(0); throw error; }
}

export function readFileSync(file: PrivateDescriptor): Buffer {
  if (typeof file === "number") return fs.readFileSync(file);
  const bytes = Buffer.alloc(fstatSync(file).size);
  try {
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(file, bytes, offset, bytes.length - offset, null);
      if (!count) throw Error("Private file truncated during read");
      offset += count;
    }
    return bytes;
  } catch (error) { bytes.fill(0); throw error; }
}
