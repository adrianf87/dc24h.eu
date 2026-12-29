// Bundle into a disposable Windows fixture's webadmin directory. Its bin
// directory contains the built addon and its runtime DLLs. The supplied NTFS
// directory belongs only to the fixture operator, SYSTEM and Administrators.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { constants, linkSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { archiveStoppedRemoteAudit } from "../server/remote-audit-archive.ts";
import { openRemoteAuditStore } from "../server/remote-audit-store.ts";
import { compactTotpReplay, loadTotpVerifier, totpCodeForTest } from "../server/remote-mfa.ts";
import { openPasskeyStore } from "../server/remote-passkeys.ts";
import { closeSync, lstatPrivateLeaf, openPrivateLeaf, takeWindowsRemoteLease } from "../server/remote-private-fs.ts";
import { initializeRemotePrivateState } from "../server/remote-private-init.ts";
import { openRemoteRateLimitStore } from "../server/remote-rate-limit-store.ts";

const directory = process.argv[2];
if (process.platform !== "win32" || !directory || process.argv.length !== 3) throw Error("A disposable NTFS directory is required");
const seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const path = (name: string) => join(directory, name);
const now = Date.now();
writeFileSync(path("mfa.json"), JSON.stringify({ schema: 1, accounts: { "7": seed } }) + "\n", { flag: "wx" });
const release = takeWindowsRemoteLease(directory);
try {
  assert.throws(() => takeWindowsRemoteLease(directory));
  initializeRemotePrivateState(directory, "localhost");
  const first = loadTotpVerifier(path("mfa.json"), path("replay.jsonl"));
  const second = loadTotpVerifier(path("mfa.json"), path("replay.jsonl"));
  try {
    assert.equal(first.verify("7", totpCodeForTest(seed, now), now), true);
    assert.equal(second.verify("7", totpCodeForTest(seed, now), now), false);
  } finally { second.close(); first.close(); }
  compactTotpReplay(path("replay.jsonl"), true);
  const after = loadTotpVerifier(path("mfa.json"), path("replay.jsonl"));
  try { assert.equal(after.verify("7", totpCodeForTest(seed, now), now), false); }
  finally { after.close(); }

  const firstCatalog = openPasskeyStore(path("passkeys.json"), "localhost");
  const handle = firstCatalog.userHandle("7");
  assert.equal(openPasskeyStore(path("passkeys.json"), "localhost").userHandle("7"), handle);
  const key = "a".repeat(64);
  assert.equal(openRemoteRateLimitStore(path("rate-limits.json"), key).hit("login:7", 1, now), false);
  assert.equal(openRemoteRateLimitStore(path("rate-limits.json"), key).hit("login:7", 1, now), true);
  const audit = openRemoteAuditStore(path("audit.jsonl"));
  try { audit.append("login_ok", now); assert.equal(audit.verify(), true); }
  finally { audit.close(); }
  assert.equal(archiveStoppedRemoteAudit(path("audit.jsonl"), path("archive.jsonl"), "OWNER_STOPPED_WRITER_ACK").source_retained, true);
  assert.throws(() => archiveStoppedRemoteAudit(path("audit.jsonl"), path("archive.jsonl"), "OWNER_STOPPED_WRITER_ACK"));
  const read = openPrivateLeaf(path("mfa.json"), constants.O_RDONLY);
  closeSync(read);
  linkSync(path("mfa.json"), path("alias.json"));
  assert.throws(() => lstatPrivateLeaf(path("mfa.json")));
  assert.throws(() => lstatPrivateLeaf(path("mfa.json:extra")));
  const broad = path("broad.json");
  writeFileSync(broad, "{}", { flag: "wx" });
  execFileSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "icacls.exe"),
    [broad, "/grant", "*S-1-1-0:(R)"], { stdio: "ignore", windowsHide: true });
  assert.throws(() => lstatPrivateLeaf(broad));
  mkdirSync(path("other"));
  writeFileSync(join(path("other"), "file.json"), "{}", { flag: "wx" });
  symlinkSync(path("other"), path("junction"), "junction");
  assert.throws(() => lstatPrivateLeaf(join(path("junction"), "file.json")));
} finally { release(); }
console.log("Windows remote durable state fixture passed");
