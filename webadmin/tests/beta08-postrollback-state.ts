// VM-only verifier over the newly restored private destination after a real
// C++ package downgrade. No browser, live operator accounts or raw secrets.
import assert from "node:assert/strict";
import { isAbsolute, join } from "node:path";
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync } from "node:fs";
import { loadTotpVerifier, totpCodeForTest } from "../server/remote-mfa.ts";
import { openPasskeyStore } from "../server/remote-passkeys.ts";
import { openRemoteAuditStore } from "../server/remote-audit-store.ts";
import { openRemoteRateLimitStore } from "../server/remote-rate-limit-store.ts";

// Match the C++ Stage IV guest authorization without claiming Ubuntu runner
// identity. The per-boot marker is installed by cloud-init only for this mode.
function authorizedDebianGuest(): boolean {
  const sha = process.env.SOURCE_SHA ?? "";
  if (process.env.DC24H_DEBIAN_STAGE4 !== "1" ||
      process.env.GITHUB_ACTIONS === "true" ||
      process.env.RUNNER_ENVIRONMENT === "github-hosted" ||
      process.platform !== "linux" || !/^[0-9a-f]{40}$/.test(sha) || /^0+$/.test(sha)) return false;
  try {
    const marker = "/run/dc24h-debian-stage4";
    const info = lstatSync(marker);
    if (!info.isFile() || info.uid !== 0 || info.gid !== 0 || (info.mode & 0o7777) !== 0o444 ||
        info.size !== 40 || readFileSync(marker, "utf8") !== sha) return false;
    const release = readFileSync("/etc/os-release", "utf8");
    if (!/^ID=(?:debian|"debian")$/m.test(release) ||
        !/^VERSION_ID=(?:1[123]|"1[123]")$/m.test(release) ||
        readFileSync("/proc/1/comm", "utf8") !== "systemd\n") return false;
    return execFileSync("/usr/bin/systemd-detect-virt", [], {
      encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"],
    }) === "kvm\n";
  } catch {
    return false;
  }
}
const directory = process.argv[2];
const nativeHosted = process.env.GITHUB_ACTIONS === "true" &&
    process.env.RUNNER_ENVIRONMENT === "github-hosted" && process.env.RUNNER_OS === "Linux";
const authorized = process.env.DC24H_DEBIAN_STAGE4 === "1" ? authorizedDebianGuest() : nativeHosted;
if (!directory || !isAbsolute(directory) || process.env.CI !== "true" || !authorized)
  throw Error("Isolated hosted or authorized Debian KVM rollback fixture required");

const at = 1_763_856_000_000;
const replay = loadTotpVerifier(join(directory, "mfa.json"), join(directory, "replay.jsonl"));
try {
  const code = totpCodeForTest("A".repeat(32), at);
  const firstUseExpected = process.argv[3] !== "--expect-consumed";
  assert.equal(replay.verify("7", code, at), firstUseExpected);
  assert.equal(replay.verify("7", code, at), false, "consumed TOTP step must remain denied");
} finally { replay.close(); }
const passkeys = openPasskeyStore(join(directory, "passkeys.json"), "localhost");
assert.equal(passkeys.epoch("7"), 2);
assert.equal(passkeys.forActor("7").length, 0, "revoked synthetic credential must remain denied");
const audit = openRemoteAuditStore(join(directory, "audit.jsonl"));
try { assert.equal(audit.verify(), true); assert.equal(audit.health().sequence, 1); }
finally { audit.close(); }
const limits = openRemoteRateLimitStore(join(directory, "rate-limits.json"), "a".repeat(64));
assert.equal(limits.healthy(), true);
process.stdout.write("Restored Node TOTP/replay, revoked passkey, audit and budget state accepted\n");
